<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\LogExport;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Audit;
use Alastor\Core\Budget;
use Alastor\Core\Findings;
use Alastor\Core\Job;
use Alastor\Core\StartableJob;
use Alastor\Core\StepResult;

defined( 'ABSPATH' ) || exit;

/**
 * Reads the copy back from the owner's second site or hub and compares it with
 * the log here.
 */
final class CompareJob implements StartableJob {

	public const TYPE = 'logexport.compare';

	private const MAX = 10000000; // A place that never comes to an end must not keep the job running for ever.

	public function type(): string {
		return self::TYPE;
	}

	public function label(): string {
		return __( 'Comparison of the log with its copy', 'alastor' );
	}

	/** It only reads. "target_id" 0 or missing means every place that can be read back. */
	public function scope( array $input ): array|\WP_Error {
		$id = is_numeric( $input['target_id'] ?? 0 ) ? (int) ( $input['target_id'] ?? 0 ) : -1;
		return self::targets( $id ) ? [ 'target_id' => $id ] : new \WP_Error( 'alastor_no_copy', __( 'There is no copy that ALASTOR can read back by itself. Upload a file instead.', 'alastor' ), [ 'status' => 409 ] );
	}

	/** @return array[] */
	public static function targets( int $only = 0 ): array {
		return array_values( array_filter( Targets::all(), static fn( $t ) => $t['started_at'] && ( 0 === $only || $only === $t['id'] ) && Targets::visible( $t )['can_fetch'] ) );
	}

	public function start( Job $job ): array {
		return [ 'todo' => array_column( self::targets( (int) ( $job->scope['target_id'] ?? 0 ) ), 'id' ), 'at' => 0, 'state' => null, 'done' => 0, 'results' => [] ];
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		Targets::allow_hosts();
		while ( $c['todo'] ) {
			$t = Targets::get( $c['todo'][0] );
			if ( ! $t ) {
				array_shift( $c['todo'] );
				$c['state'] = null;
				$c['at']    = 0;
				continue;
			}
			$c['state'] ??= Compare::begin( $t['start_id'] );
			$part         = 'site' === $t['type'] ? Inbox::fetch( $t, $c['at'] ) : Hub::fetch( $t, $c['at'] );
			if ( is_wp_error( $part ) ) {
				/* translators: 1: name of the place, 2: error text. */
				throw new \RuntimeException( sprintf( __( 'The copy at "%1$s" could not be read: %2$s', 'alastor' ), $t['name'], $part->get_error_message() ) );
			}
			if ( $part['days'] > 0 ) {
				// The other place drops old entries. What it no longer has to have is not missing there.
				$c['state']['kept'] = max( $c['state']['kept'], time() - $part['days'] * DAY_IN_SECONDS + HOUR_IN_SECONDS );
			}
			if ( $c['done'] > self::MAX ) {
				throw new \RuntimeException( sprintf( /* translators: %s: name of the place. */ __( 'The copy at "%s" sends more entries than a log can have, so the comparison was stopped.', 'alastor' ), $t['name'] ) );
			}
			if ( $part['docs'] && $part['next'] > $c['at'] ) {
				$c['state'] = Compare::add( $c['state'], array_values( array_filter( array_map( [ Compare::class, 'of' ], array_filter( $part['docs'], 'is_array' ) ) ) ), $t );
				$c['at']    = $part['next'];
				$c['done'] += count( $part['docs'] );
			} else {
				$c['results'][] = [ 'target_id' => $t['id'], 'name' => $t['name'] ] + Compare::finish( $c['state'], $t );
				array_shift( $c['todo'] );
				$c['state'] = null;
				$c['at']    = 0;
			}
			if ( ! $budget->ok() ) {
				break;
			}
		}
		return $c['todo'] ? StepResult::next( $c, $c['done'], null, __( 'Reading the copy', 'alastor' ) ) : StepResult::done( $c );
	}

	/** A dismissal ends when this changes, so it never covers a later change. */
	private static function mark( array $what ): string {
		return hash( 'sha256', (string) wp_json_encode( $what ) );
	}

	public function finish( Job $job, array $c ): array {
		$differ = 0;
		foreach ( $c['results'] as $r ) {
			$differ += $r['differ'];
			$type    = 'log_copy_' . $r['target_id'];
			if ( $r['differ'] ) {
				Findings::upsert( [
					'module'         => 'logexport',
					'type'           => $type,
					'rule_id'        => 'logexport.compare',
					'rule_version'   => '1',
					'title'          => __( 'The activity log differs from its copy outside this site', 'alastor' ),
					'severity'       => 'high',
					'confidence'     => 'high',
					'method'         => 'integrity',
					'object_type'    => 'setting',
					'object'         => $r['name'],
					'reason'         => $r['text'],
					'evidence'       => [ 'first_difference' => $r['first'], 'changed' => $r['changed'], 'only_in_copy' => $r['missing'], 'only_here' => $r['extra'], 'sha256' => self::mark( [ $r['changed'], $r['missing'], $r['extra'], array_column( $r['list'], 'id' ) ] ) ],
					'recommendation' => __( 'Trust the copy more than the log on this site. Look at the first difference and at what happened around that time, then check who can reach the database.', 'alastor' ),
					'limitation'     => __( 'A database that was restored from a backup, or a clean-up plugin that deletes rows, has the same effect.', 'alastor' ),
					'scan_id'        => $job->id,
				] );
			} elseif ( $r['same'] ) {
				Findings::resolve_missing( 'logexport', $job->id, [ $type ] );
			}
			// Deleting old entries is a function of ALASTOR. The owner may use it, and so may someone who got in.
			if ( $r['removed'] ) {
				Findings::upsert( [
					'module'         => 'logexport',
					'type'           => $type . '_deleted',
					'rule_id'        => 'logexport.deleted',
					'rule_version'   => '1',
					'title'          => __( 'Entries of the activity log were deleted here, but are still in the copy', 'alastor' ),
					'severity'       => 'medium',
					'confidence'     => 'confirmed',
					'method'         => 'integrity',
					'object_type'    => 'setting',
					'object'         => $r['name'],
					'reason'         => $r['text'],
					'evidence'       => [ 'only_in_copy' => $r['removed'], 'deleted_by' => $r['removed_by'], 'deleted_at' => gmdate( 'c', $r['removed_at'] ), 'sha256' => self::mark( $r['removed_in'] ) ],
					'recommendation' => __( 'If that was you, dismiss this finding. If not, someone else can use an administrator account of this site. Read the deleted entries in the copy.', 'alastor' ),
					'scan_id'        => $job->id,
				] );
			} elseif ( $r['same'] ) {
				Findings::resolve_missing( 'logexport', $job->id, [ $type . '_deleted' ] );
			}
		}
		Audit::log( 'logexport.compared', 'alastor_events', $differ ? 'failed' : 'success', [ 'places' => count( $c['results'] ), 'differences' => $differ ], $differ ? 'warning' : 'info' );
		return [ 'results' => $c['results'], 'differ' => $differ, 'text' => implode( ' ', array_column( $c['results'], 'text' ) ) ];
	}
}
