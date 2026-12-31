<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

use Alastor\Core\Audit;
use Alastor\Core\Budget;
use Alastor\Core\Job;
use Alastor\Core\JobCleanup;
use Alastor\Core\JobHandler;
use Alastor\Core\Settings;
use Alastor\Core\StepResult;

defined( 'ABSPATH' ) || exit;

final class CreateJob implements JobHandler, JobCleanup {

	public function type(): string {
		return 'backup.create';
	}

	public function label(): string {
		return __( 'Backup', 'alastor' );
	}

	public function start( Job $job ): array {
		$s     = $job->scope;
		$texts = static fn( $list ) => array_values( array_filter( array_map( 'strval', array_filter( (array) $list, 'is_scalar' ) ), 'strlen' ) );
		return Maker::start( [
			'what'   => (string) ( $s['what'] ?? 'both' ),
			'paths'  => $texts( $s['paths'] ?? [] ),
			'tables' => $texts( $s['tables'] ?? [] ) ?: null,
			'note'   => (string) ( $s['note'] ?? '' ),
			'kind'   => in_array( $s['kind'] ?? '', [ 'scheduled', 'update' ], true ) ? $s['kind'] : 'manual',
			'job_id' => $job->id,
		] );
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		$row = Store::get( $c['id'] );
		if ( ! $row || 'failed' === $row['state'] ) {
			throw new \RuntimeException( 'This backup was given up and its files were removed. Start a new one.' );
		}
		if ( 'end' === $c['phase'] ) {
			return $this->look( $row, $c, $budget );
		}
		$m                       = Maker::step( $c, $budget );
		[ $done, $total, $text ] = $m->progress();
		$result                  = StepResult::next( $m->s, $done, $total, $text );
		foreach ( $m->warnings as $w ) {
			$result->warn( $w );
		}
		return $result;
	}

	/** The backup is complete. What the malware scan knows about its content is kept with it. */
	private function look( array $row, array $c, Budget $budget ): StepResult {
		if ( 'update' === $c['kind'] ) {
			return StepResult::done( $c ); // The update waits, and such a copy holds only a part of the site.
		}
		try {
			$c['look'] = Look::step( $row, $c['look'] ?? Look::start( $row, false ), $budget );
		} catch ( \Throwable $e ) {
			$c['look'] = null; // The backup is good all the same. It counts as not checked.
			return StepResult::done( $c );
		}
		return 'end' === $c['look']['phase']
			? StepResult::done( $c )
			: StepResult::next( $c, $c['look']['known'] + $c['look']['read'], $row['files'] ?: null, __( 'Comparing with the last malware scan', 'alastor' ) );
	}

	public function finish( Job $job, array $c ): array {
		$row = Store::get( $c['id'] );
		if ( $row ) {
			Clean::save( $c['id'], ( empty( $c['look'] ) ? [] : Look::facts( $row, $c['look'] ) ) + [ 'open' => Clean::open_now() ] );
		}
		if ( 'none' !== Settings::get( 'backup.destination', 'none' ) && $row && Targets::may_send( $row ) ) {
			Store::update( $c['id'], [ 'remote_error' => Module::WAITING ] );
		}
		$removed = Store::prune();
		Audit::log( 'backup.created', $c['uid'], 'success', [ 'kind' => $c['kind'], 'size' => $row['size'] ?? 0, 'files' => $c['files'], 'tables' => count( $c['tables'] ), 'removed_old' => $removed ] );
		return [
			/* translators: 1: number of files, 2: number of tables, 3: size. */
			'text'      => sprintf( __( 'Saved in %3$s, then read back and compared. Files: %1$s, tables: %2$s.', 'alastor' ), number_format_i18n( $c['files'] ), number_format_i18n( count( $c['tables'] ) ), size_format( $row['size'] ?? 0, 1 ) ),
			'backup_id' => $c['id'],
			'size'      => $row['size'] ?? 0,
			'files'     => $c['files'],
			'tables'    => count( $c['tables'] ),
			'rows'      => $c['rows_total'],
			'removed'   => $removed,
		];
	}

	public function cleanup( Job $job, array $c ): void {
		if ( 'end' === $c['phase'] ) {
			$this->finish( $job, [ 'look' => null ] + $c ); // Only the comparison was stopped.
			return;
		}
		Maker::abort( $c, $job->error ?: __( 'Stopped before it was complete.', 'alastor' ) );
	}
}
