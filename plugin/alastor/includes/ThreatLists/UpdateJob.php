<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\ThreatLists;

use Alastor\Core\Budget;
use Alastor\Core\Job;
use Alastor\Core\JobHandler;
use Alastor\Core\StepResult;
use Alastor\Geo\Files;
use Alastor\Geo\RangeFile;

defined( 'ABSPATH' ) || exit;

/**
 * Downloads address lists, one list per step. A failed list keeps its old copy.
 */
final class UpdateJob implements JobHandler {

	public function type(): string {
		return 'threatlists_update';
	}

	public function label(): string {
		return __( 'Address list update', 'alastor' );
	}

	public function start( Job $job ): array {
		$want = array_filter( (array) ( $job->scope['lists'] ?? array_keys( Sources::all() ) ), 'is_string' );
		$ids  = array_values( array_filter( $want, static fn( $id ) => Sources::get( $id ) && 'off' !== Lists::config( $id )['state'] ) );
		return [ 'todo' => $ids, 'all' => count( $ids ), 'ok' => [], 'failed' => [] ];
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		$id = array_shift( $c['todo'] );
		if ( null === $id ) {
			return StepResult::done( $c );
		}
		$label = Sources::get( $id )['label'];
		$warn  = '';
		// Switched off while the job was waiting: contact nobody.
		if ( 'off' !== Lists::config( $id )['state'] ) {
			Lists::save( $id, [ 'tried_at' => time() ] );
			try {
				$got  = Sources::fetch( $id );
				$file = Files::new_name( 'list-' . $id );
				RangeFile::from_list( $got['ranges'], $file );
				[ $v4, $v6 ] = RangeFile::counts( $file );
				Lists::save( $id, [ 'file' => $file, 'fetched_at' => time(), 'v4' => $v4, 'v6' => $v6, 'date' => $got['date'], 'copyright' => $got['copyright'], 'dropped' => $got['dropped'], 'error' => '' ] );
				Files::clean( 'list-' . $id, $file );
				$c['ok'][] = $id;
			} catch ( \RuntimeException $e ) {
				Lists::save( $id, [ 'error' => $e->getMessage() ] );
				$c['failed'][] = $id;
				$warn          = $label . ': ' . $e->getMessage();
			}
		}
		$done   = $c['all'] - count( $c['todo'] );
		$result = $c['todo'] ? StepResult::next( $c, $done, $c['all'], $label ) : StepResult::done( $c );
		return '' === $warn ? $result : $result->warn( $warn );
	}

	public function finish( Job $job, array $c ): array {
		return [ 'updated' => count( $c['ok'] ), 'failed' => count( $c['failed'] ) ];
	}
}
