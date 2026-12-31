<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Integrity;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Budget;
use Alastor\Core\Job;
use Alastor\Core\JobCleanup;
use Alastor\Core\Jobs;
use Alastor\Core\Settings;
use Alastor\Core\StartableJob;
use Alastor\Core\StepResult;

defined( 'ABSPATH' ) || exit;

/**
 * Checks all parts of the site, or the one named in the scope ("part"). With
 * "refresh" the official lists are fetched again.
 */
final class CheckJob implements StartableJob, JobCleanup {

	public const TYPE = 'integrity.check';

	public function type(): string {
		return self::TYPE;
	}

	public function label(): string {
		return __( 'File integrity check', 'alastor' );
	}

	public function scope( array $input ): array|\WP_Error {
		$part = $input['part'] ?? '';
		if ( ! is_string( $part ) || ( '' !== $part && ! isset( Targets::all()[ $part ] ) ) ) {
			return new \WP_Error( 'alastor_not_found', __( 'This part is not installed.', 'alastor' ), [ 'status' => 404 ] );
		}
		return array_filter( [ 'part' => $part, 'refresh' => true === ( $input['refresh'] ?? false ) ] );
	}

	public function start( Job $job ): array {
		$keys = array_keys( Targets::all() );
		$one  = (string) ( $job->scope['part'] ?? '' );
		if ( '' !== $one ) {
			if ( ! in_array( $one, $keys, true ) ) {
				throw new \RuntimeException( __( 'This part is no longer installed.', 'alastor' ) );
			}
			$keys = [ $one ];
		} else {
			Store::retire( $keys );
		}
		return [ 'keys' => $keys, 'i' => 0, 'at' => null, 'files' => 0, 'failed' => 0, 'full' => '' === $one, 'started' => time(), 'mark' => Store::untold(), 'first' => ! Jobs::last_completed( self::TYPE ) ];
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		$total = count( $c['keys'] );
		if ( $c['i'] >= $total ) {
			return StepResult::done( $c );
		}
		$def = Targets::get( $c['keys'][ $c['i'] ] );
		if ( ! $def ) {
			++$c['i']; // Removed while the check was running. The next full check retires it.
			$c['at'] = null;
			return StepResult::next( $c, $c['i'], $total );
		}
		$warn = '';
		if ( null === $c['at'] ) {
			$c['at'] = Checker::open( $def, $job->id, ! empty( $job->scope['refresh'] ) );
			if ( 'unavailable' === $c['at']['origin'] ) {
				++$c['failed'];
				/* translators: 1: plugin or theme name, 2: error message. */
				$warn = sprintf( __( '%1$s was not checked, because WordPress.org could not be asked: %2$s', 'alastor' ), $def['name'], Store::by_id( $c['at']['id'] )['error'] );
			}
		} elseif ( Checker::advance( $def, $c['at'], $budget ) ) {
			Checker::close( $def, $c['at'] );
			$c['files'] += $c['at']['ok'];
			$c['at']     = null;
			++$c['i'];
		}
		$read = $c['files'] + ( $c['at']['ok'] ?? 0 );
		/* translators: 1: name of a plugin, theme or folder, 2: number of files. */
		$result = StepResult::next( $c, $c['i'], $total, sprintf( __( '%1$s, %2$s files read', 'alastor' ), $def['name'], number_format_i18n( $read ) ) );
		return '' === $warn ? $result : $result->warn( $warn );
	}

	public function finish( Job $job, array $c ): array {
		Store::prune( (int) Settings::get( 'integrity.history_days', 180 ) );
		$n = Store::counts();
		Store::tell( (int) ( $c['mark'] ?? 0 ), ! empty( $c['first'] ) );
		return [
			'files'       => $c['files'],
			'parts'       => count( $c['keys'] ),
			'failed'      => $c['failed'],
			'full'        => $c['full'],
			'modified'    => $n['modified'],
			'missing'     => $n['missing'],
			'unexpected'  => $n['unexpected'],
			'unreadable'  => $n['unreadable'],
			'unchecked'   => $n['unchecked'],
			'changes_new' => Store::changes_since( $c['started'] ),
		];
	}

	public function cleanup( Job $job, array $c ): void {
		if ( ! empty( $c['at']['id'] ) ) {
			Store::drop_list( 'work:' . $c['at']['id'] );
		}
	}
}
