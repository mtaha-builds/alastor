<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Persistence;

use Alastor\Core\Audit;
use Alastor\Core\Budget;
use Alastor\Core\Findings;
use Alastor\Core\Job;
use Alastor\Core\Paths;
use Alastor\Core\StartableJob;
use Alastor\Core\StepResult;

defined( 'ABSPATH' ) || exit;

/**
 * Goes through the surfaces one by one. The first complete pass of a surface becomes its snapshot.
 */
final class CheckJob implements StartableJob {

	public const TYPE = 'persistence.check';

	public function type(): string {
		return self::TYPE;
	}

	public function label(): string {
		return __( 'Check of the return paths', 'alastor' );
	}

	/** It only reads, so the screen may start it. */
	public function scope( array $input ): array|\WP_Error {
		$want = array_values( array_filter( (array) ( $input['surfaces'] ?? [] ), 'is_string' ) );
		if ( array_diff( $want, array_map( static fn( $s ) => $s->id(), array_values( Surfaces::all() ) ) ) ) {
			return new \WP_Error( 'alastor_invalid', __( 'Unknown surface.', 'alastor' ), [ 'status' => 400 ] );
		}
		return array_filter( [ 'surfaces' => $want, 'quick' => ! empty( $input['quick'] ) ] );
	}

	/** Scope: surfaces (list of ids), or quick (only the cheap ones); nothing means all. */
	public function start( Job $job ): array {
		$all   = Surfaces::all();
		$want  = array_filter( array_map( 'strval', (array) ( $job->scope['surfaces'] ?? [] ) ) );
		$queue = array_keys( array_filter( $all, static fn( $s ) => $want ? in_array( $s->id(), $want, true ) : ( empty( $job->scope['quick'] ) || $s->quick() ) ) );
		return [ 'queue' => $queue, 'i' => 0, 'state' => [], 'count' => 0, 'skipped' => [], 'more' => 0, 'broken' => false, 'items' => 0, 'problems' => [], 'snapshots' => 0 ];
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		$all  = Surfaces::all();
		$warn = [];
		$name = '';
		do {
			$id      = $c['queue'][ $c['i'] ] ?? null;
			$surface = $all[ $id ] ?? null;
			if ( null === $id ) {
				break;
			}
			$name  = $surface ? $surface->label() : $id;
			$first = empty( Store::states()[ $id ]['snapshot_at'] );
			$try   = null;
			try {
				$try = $surface ? $surface->scan( $c['state'], $budget ) : [ 'items' => [], 'state' => [], 'done' => true, 'problem' => __( 'This part of ALASTOR is not loaded.', 'alastor' ) ];
				Store::record( $surface ?? new MuPlugins(), $try['items'], $job->id, $first );
			} catch ( \Throwable $e ) {
				$try = [ 'items' => [], 'state' => [], 'done' => true, 'problem' => sprintf( /* translators: %s: error message. */ __( 'The check failed: %s', 'alastor' ), $e->getMessage() ) ];
			}
			$c['count'] += count( $try['items'] );
			$c['items'] += count( $try['items'] );
			foreach ( $try['skipped'] ?? [] as $s ) {
				$c['broken'] = $c['broken'] || ! in_array( $s['reason'], [ 'link', 'gone' ], true );
				if ( count( $c['skipped'] ) < 20 ) {
					$c['skipped'][] = [ 'path' => Paths::rel( $s['path'] ), 'reason' => $s['reason'] ];
				} else {
					++$c['more'];
				}
			}
			$c['state'] = $try['state'];
			if ( $try['done'] ) {
				$problem = (string) ( $try['problem'] ?? '' );
				$clean   = '' === $problem && ! $c['broken'];
				$state   = [ 'checked_at' => time(), 'count' => $c['count'], 'skipped' => $c['skipped'], 'skipped_more' => $c['more'], 'problem' => $problem, 'complete' => $clean ];
				if ( $first ) {
					$state['snapshot_at'] = time();
					++$c['snapshots'];
				}
				Store::set_state( $id, $state );
				if ( $clean ) {
					Store::close( $id, $job->id );
					Findings::resolve_missing( 'persistence', $job->id, [ 'persistence.' . $id ] );
				} else {
					$c['problems'][] = $id;
					$warn[]          = $name . ': ' . ( $problem ?: __( 'Some files or folders could not be read.', 'alastor' ) );
				}
				++$c['i'];
				$c = [ 'state' => [], 'count' => 0, 'skipped' => [], 'more' => 0, 'broken' => false ] + $c;
			}
		} while ( $budget->ok() );
		$result = isset( $c['queue'][ $c['i'] ] ) ? StepResult::next( $c, $c['i'], count( $c['queue'] ), $all[ $c['queue'][ $c['i'] ] ]?->label() ?? $name ) : StepResult::done( $c );
		foreach ( $warn as $w ) {
			$result->warn( $w );
		}
		return $result;
	}

	/** Changes when ALASTOR or the rules of this check change. An older check may have missed what a newer one finds. */
	public static function version(): string {
		return substr( sha1( ALASTOR_VERSION . (string) wp_json_encode( \Alastor\Core\Rules::versions( 'persistence' ) ) ), 0, 12 );
	}

	public function finish( Job $job, array $c ): array {
		$open = Findings::query( [ 'module' => 'persistence', 'status' => 'open', 'per_page' => 1 ] )['total'];
		$out  = [ 'places' => count( $c['queue'] ), 'items' => $c['items'], 'open' => $open, 'incomplete' => count( $c['problems'] ), 'snapshot' => $c['snapshots'] > 0, 'engine' => self::version() ];
		if ( 'manual' === $job->source || $c['snapshots'] || $c['problems'] ) {
			Audit::log( 'persistence.checked', 'persistence', $c['problems'] ? 'partial' : 'success', $out );
		}
		return $out;
	}
}
