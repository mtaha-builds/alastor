<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Checkup;

use Alastor\Core\Budget;
use Alastor\Core\Findings;
use Alastor\Core\Job;
use Alastor\Core\JobCleanup;
use Alastor\Core\Jobs;
use Alastor\Core\Settings;
use Alastor\Core\StartableJob;
use Alastor\Core\StepResult;

defined( 'ABSPATH' ) || exit;

/**
 * Runs the checks of the other modules one after another through their own jobs.
 */
final class CheckupJob implements StartableJob, JobCleanup {

	public const TYPE    = 'checkup.run';
	public const RESULTS = 'alastor_checkup_results';
	private const KEEP   = 10;
	private const IDS    = 2000;

	public function type(): string {
		return self::TYPE;
	}

	public function label(): string {
		return __( 'Full check-up', 'alastor' );
	}

	public function scope( array $input ): array|\WP_Error {
		$mode = $input['mode'] ?? Settings::get( 'checkup.scan', 'quick' );
		return in_array( $mode, [ 'quick', 'full' ], true ) ? [ 'mode' => $mode ] : new \WP_Error( 'alastor_invalid', __( 'Unknown kind of scan.', 'alastor' ), [ 'status' => 400 ] );
	}

	public function start( Job $job ): array {
		return [ 'i' => 0, 'child' => 0, 'own' => false, 'jobs' => [], 'rows' => [], 'mode' => $job->scope['mode'] ?? 'quick' ];
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		$ids = array_keys( Stages::all() );
		$id  = $ids[ $c['i'] ] ?? null;
		if ( null === $id ) {
			return StepResult::done( $c );
		}
		$stage = Stages::all()[ $id ];
		$next  = static function ( array $row ) use ( &$c, $ids, $stage ): StepResult {
			$c['rows'][] = $row;
			$c['i']++;
			$c['child'] = 0;
			$c['own']   = false;
			return StepResult::next( $c, $c['i'], count( $ids ), $stage['label'] );
		};
		if ( ! $c['child'] ) {
			$why = Stages::missing( $id );
			if ( '' !== $why ) {
				return $next( Stages::row( $id, 'unknown', $why ) );
			}
			if ( '' === $stage['job'] ) {
				return $next( Stages::now( $id ) );
			}
			if ( isset( $c['jobs'][ $stage['job'] ] ) ) {
				return $next( Stages::from_job( $id, Jobs::get( $c['jobs'][ $stage['job'] ] ) ) ); // Accounts and database are part of the check for ways back in.
			}
			$scope = Stages::scope( $id, $c['mode'] );
			if ( is_wp_error( $scope ) ) {
				return $next( Stages::row( $id, 'problem', $scope->get_error_message() ) );
			}
			$child = Jobs::dispatch( $stage['job'], $scope, 'checkup' );
			if ( is_wp_error( $child ) ) {
				// A check of this kind may be under way already. Its result counts as well, unless it covers only a part.
				$open = (int) ( $child->get_error_data()['job_id'] ?? 0 );
				$busy = $open ? Jobs::get( $open ) : null;
				if ( ! $busy || 'paused' === $busy->state || ! self::covers( $busy, $scope ) ) {
					return $next( Stages::row( $id, 'unknown', $busy ? __( 'Another check of this kind is paused or covers only a part. Finish or stop it, then run the check-up again.', 'alastor' ) : $child->get_error_message() ) );
				}
				$child = $open;
			} else {
				$c['own'] = true;
			}
			$c['child']                 = $child;
			$c['jobs'][ $stage['job'] ] = $child;
			return StepResult::next( $c, $c['i'], count( $ids ), $stage['label'] );
		}
		$child = Jobs::run( $c['child'], new Budget( max( 1.0, min( 8.0, $budget->remaining() ) ) ) );
		if ( $child && 'paused' === $child->state ) {
			// Somebody paused only the check inside. Waiting for it would never end.
			if ( ! $c['own'] ) {
				return $next( Stages::row( $id, 'unknown', __( 'Another check of this kind is paused or covers only a part. Finish or stop it, then run the check-up again.', 'alastor' ) ) );
			}
			Jobs::pause( $job->id );
			return StepResult::next( $c, $c['i'], count( $ids ), $stage['label'] );
		}
		if ( $child && $child->active() ) {
			if ( 'running' !== $child->state || $budget->remaining() > 1 ) {
				usleep( 300000 ); // Another process works on it, or it waits.
			}
			$detail = '' !== $child->phase ? $stage['label'] . ': ' . $child->phase : $stage['label'];
			return StepResult::next( $c, $c['i'], count( $ids ), $detail );
		}
		return $next( Stages::from_job( $id, $child, 'backup' === $id ? Stages::backup_time( $child ) : 0 ) );
	}

	/** Whether a check that somebody else started looks at everything that this one would. */
	public static function covers( Job $busy, array $scope ): bool {
		$has = $busy->scope;
		return 'custom' !== ( $has['mode'] ?? '' ) && empty( $has['part'] ) && empty( $has['surfaces'] ) && empty( $has['quick'] )
			&& ( 'full' !== ( $scope['mode'] ?? '' ) || 'full' === ( $has['mode'] ?? '' ) )
			&& ( ! isset( $scope['backup_id'] ) || (int) ( $has['backup_id'] ?? 0 ) === (int) $scope['backup_id'] );
	}

	public function finish( Job $job, array $c ): array {
		$old  = self::results()[0] ?? null;
		$open = [];
		foreach ( range( 1, self::IDS / 200 ) as $page ) {
			$found = Findings::query( [ 'status' => 'open', 'per_page' => 200, 'page' => $page ] );
			foreach ( $found['items'] as $f ) {
				$open[ (int) $f['id'] ] = $f['severity'];
			}
			if ( count( $open ) >= $found['total'] ) {
				break;
			}
		}
		$now         = [ 'job_id' => $job->id, 'at' => time(), 'source' => $job->source, 'mode' => $c['mode'], 'rows' => $c['rows'], 'open' => $open ];
		$now['diff'] = self::compare( $old, $now );
		$list        = array_filter( self::results(), static fn( $r ) => $r['job_id'] !== $job->id );
		array_unshift( $list, $now );
		update_option( self::RESULTS, array_slice( $list, 0, self::KEEP ), false );
		$n = array_count_values( array_column( $c['rows'], 'state' ) );
		return [ 'checked' => count( $c['rows'] ) - ( $n['unknown'] ?? 0 ), 'not_checked' => $n['unknown'] ?? 0, 'problems' => $n['problem'] ?? 0, 'open' => count( $open ), 'worse' => $now['diff']['worse'] ?? false ];
	}

	/** A stopped check-up also stops the check that it started. */
	public function cleanup( Job $job, array $c ): void {
		if ( ! empty( $c['own'] ) && ! empty( $c['child'] ) ) {
			Jobs::cancel( (int) $c['child'] );
		}
	}

	/** @return array[] Newest first. */
	public static function results(): array {
		$r = get_option( self::RESULTS, [] );
		return is_array( $r ) ? array_values( array_filter( $r, 'is_array' ) ) : [];
	}

	/** What changed between two check-ups. A check that did not run is no improvement. */
	public static function compare( ?array $old, array $now ): ?array {
		if ( ! $old ) {
			return null;
		}
		$new    = array_diff_key( $now['open'], $old['open'] );
		$gone   = array_diff_key( $old['open'], $now['open'] );
		$before = array_column( $old['rows'], 'state', 'id' );
		$rank   = [ 'ok' => 0, 'attention' => 1, 'problem' => 2 ];
		$rows   = [];
		$worse  = (bool) array_intersect( $new, [ 'critical', 'high', 'medium' ] );
		foreach ( $now['rows'] as $r ) {
			$was = $before[ $r['id'] ] ?? 'unknown';
			if ( $was !== $r['state'] ) {
				$rows[] = [ 'id' => $r['id'], 'label' => $r['label'], 'from' => $was, 'to' => $r['state'] ];
				$worse  = $worse || ( 'problem' === $r['state'] && isset( $rank[ $was ] ) ) || ( 'unknown' === $r['state'] && isset( $rank[ $was ] ) );
			}
		}
		return [ 'at' => $old['at'], 'before' => count( $old['open'] ), 'after' => count( $now['open'] ), 'new' => array_slice( array_keys( $new ), 0, 100 ), 'gone' => array_slice( array_keys( $gone ), 0, 100 ), 'rows' => $rows, 'worse' => $worse ];
	}
}
