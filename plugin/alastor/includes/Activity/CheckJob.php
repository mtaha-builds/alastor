<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Activity;

use Alastor\Core\Audit;
use Alastor\Core\Budget;
use Alastor\Core\Findings;
use Alastor\Core\Job;
use Alastor\Core\StartableJob;
use Alastor\Core\StepResult;

defined( 'ABSPATH' ) || exit;

/**
 * Walks the whole chain and reports entries that were changed or removed.
 */
final class CheckJob implements StartableJob {

	public const TYPE = 'activity.check';

	public function type(): string {
		return self::TYPE;
	}

	public function label(): string {
		return __( 'Check of the activity log', 'alastor' );
	}

	/** It only reads, so the screen may start it. There is nothing to choose. */
	public function scope( array $input ): array {
		return [];
	}

	public function start( Job $job ): array {
		Chain::seal( 5000 );
		return Chain::begin() + [ 'total' => Chain::links() ];
	}

	public function step( Job $job, array $checkpoint, Budget $budget ): StepResult {
		do {
			$checkpoint = Chain::verify( $checkpoint );
			if ( ! empty( $checkpoint['end'] ) ) {
				return StepResult::done( Chain::check_end( $checkpoint ) );
			}
		} while ( $budget->ok() );
		return StepResult::next( $checkpoint, $checkpoint['checked'], max( $checkpoint['checked'], $checkpoint['total'] ), __( 'Comparing entries with their seal', 'alastor' ) );
	}

	public function finish( Job $job, array $c ): array {
		$changed = count( $c['changed'] ) + $c['changed_count'];
		$missing = count( $c['missing'] ) + $c['missing_count'];
		$broken  = $changed || $missing || $c['relinked'] || $c['cut'];
		$parts   = [];
		if ( $changed ) {
			/* translators: %d: number of entries. */
			$parts[] = sprintf( _n( '%d entry was changed.', '%d entries were changed.', $changed, 'alastor' ), $changed );
		}
		if ( $missing ) {
			/* translators: %d: number of entries. */
			$parts[] = sprintf( _n( '%d entry was deleted.', '%d entries were deleted.', $missing, 'alastor' ), $missing );
		}
		if ( $c['relinked'] ) {
			$parts[] = __( 'Links of the seal are missing or were replaced.', 'alastor' );
		}
		if ( $c['cut'] ) {
			$parts[] = __( 'The newest links of the seal are gone.', 'alastor' );
		}
		if ( ! $parts ) {
			/* translators: %d: number of entries. */
			$parts[] = 0 === $c['checked'] ? __( 'There was nothing to check yet.', 'alastor' ) : sprintf( _n( '%d entry matches its seal.', '%d entries match their seal.', $c['checked'] - $c['unverifiable'], 'alastor' ), $c['checked'] - $c['unverifiable'] );
		}
		if ( $c['unverifiable'] ) {
			/* translators: %d: number of entries. */
			$parts[] = sprintf( _n( '%d entry cannot be checked, because the WordPress security keys changed after it was written.', '%d entries cannot be checked, because the WordPress security keys changed after they were written.', $c['unverifiable'], 'alastor' ), $c['unverifiable'] );
		}
		$text = implode( ' ', $parts );
		if ( $broken ) {
			Findings::upsert( [
				'module'         => 'activity',
				'type'           => 'log_changed',
				'rule_id'        => 'activity.seal',
				'rule_version'   => '1',
				'title'          => __( 'The activity log was changed outside ALASTOR', 'alastor' ),
				'severity'       => 'high',
				'confidence'     => 'high',
				'method'         => 'integrity',
				'object_type'    => 'setting',
				'object'         => 'alastor_events',
				'reason'         => $text,
				'evidence'       => [ 'changed_entries' => $c['changed'], 'deleted_entries' => $c['missing'], 'first_broken_link_at_entry' => $c['link_at'] ?? null ],
				'recommendation' => __( 'Someone with access to the database, or another plugin, may have edited or deleted entries. Look at the entries around the gap, check who has database access, and change the database password if you cannot explain it.', 'alastor' ),
				'limitation'     => __( 'Restoring only the events table from a backup, or clean-up plugins that delete rows, have the same effect.', 'alastor' ),
				'scan_id'        => $job->id,
			] );
		} elseif ( $c['checked'] > 0 ) {
			Findings::resolve_missing( 'activity', $job->id, [ 'log_changed' ] );
		}
		Audit::log( 'activity.checked', 'alastor_events', $broken ? 'failed' : 'success', [ 'checked' => $c['checked'], 'changed' => $changed, 'deleted' => $missing ], $broken ? 'warning' : 'info' );
		return [ 'text' => $text, 'broken' => (bool) $broken, 'checked' => $c['checked'], 'changed' => $c['changed'], 'missing' => $c['missing'], 'unverifiable' => $c['unverifiable'], 'erased' => $c['erased'] ];
	}
}
