<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\OutsideScan;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\{Budget, Job, JobCleanup, JobHandler, StepResult};

defined( 'ABSPATH' ) || exit;

/**
 * Stores the findings of a checked result in small steps. A server that stops PHP after 30 seconds, or a closed
 * browser, does not leave half an import behind: the job goes on at the last saved point. The result itself is
 * saved only at the very end.
 */
final class ImportJob implements JobHandler, JobCleanup {

	public const TYPE  = 'outside_scan.import';
	private const STEP = 20;

	public function type(): string {
		return self::TYPE;
	}

	public function label(): string {
		return __( 'Import of an outside scan', 'alastor' );
	}

	public function start( Job $job ): array {
		if ( Queue::count( $job->scope['batch'] ) !== $job->scope['total'] + 1 ) {
			throw new \RuntimeException( self::gone() );
		}
		return [ 'seq' => 0, 'seen' => 0, 'unknown' => 0, 'hidden' => 0, 'last_id' => Queue::last_finding(), 'to_close' => null, 'closed_id' => 0 ];
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		$total = $job->scope['total'];
		if ( $c['seq'] < $total ) {
			$rows = Queue::read( $job->scope['batch'], $c['seq'], self::STEP );
			$rows || throw new \RuntimeException( self::gone() );
			foreach ( $rows as $seq => $finding ) {
				++$c[ Import::store( $finding, $job->scope['finished'], $job->id ) ];
				$c['seq'] = $seq;
				if ( ! $budget->ok() ) {
					break;
				}
			}
			return StepResult::next( $c, $c['seq'], $total, __( 'Storing the findings', 'alastor' ) );
		}
		// Only a scan that checked everything, with rules this ALASTOR knows, can say that an older finding is gone.
		if ( ! $job->scope['complete'] || $c['unknown'] ) {
			return StepResult::done( $c );
		}
		$c['to_close'] ??= Queue::left_over( $job->id );
		$ids             = Queue::left_over_ids( $job->id, $c['closed_id'], self::STEP );
		if ( ! $ids ) {
			return StepResult::done( $c );
		}
		foreach ( $ids as $id ) {
			Import::close( $id );
			$c['closed_id'] = $id;
			if ( ! $budget->ok() ) {
				break;
			}
		}
		return StepResult::next( $c, $total + max( 0, $c['to_close'] - Queue::left_over( $job->id ) ), $total + $c['to_close'], __( 'Closing what is gone', 'alastor' ) );
	}

	public function finish( Job $job, array $c ): array {
		$closed = null === $c['to_close'] ? 0 : max( 0, $c['to_close'] - Queue::left_over( $job->id ) );
		$sum    = Import::save( $job, $c['last_id'], $c['unknown'], $c['hidden'], $closed );
		$sum || throw new \RuntimeException( self::gone() );
		Queue::forget( $job->scope['batch'] );
		return [ 'imported' => $sum['imported'], 'added' => $sum['added'], 'closed' => $sum['closed'], 'complete' => $sum['complete'] ];
	}

	public function cleanup( Job $job, array $c ): void {
		Queue::forget( $job->scope['batch'] );
	}

	private static function gone(): string {
		return __( 'The uploaded result is no longer stored. Import the file again.', 'alastor' );
	}
}
