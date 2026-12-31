<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SafeUpdate;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Backup\Maker;
use Alastor\Backup\Store as Copies;
use Alastor\Core\Audit;
use Alastor\Core\Budget;
use Alastor\Core\Db;
use Alastor\Core\Job;
use Alastor\Core\JobCleanup;
use Alastor\Core\JobHandler;
use Alastor\Core\Jobs;
use Alastor\Core\StepResult;
use Alastor\Vulnerability\Watch;

defined( 'ABSPATH' ) || exit;

/**
 * An update with a way back: copy, look at the site, let WordPress update, look again. The name starts with
 * "backup.", so it never runs beside a backup or a restore.
 *
 * The update, the look after it and, if nobody can log in any more, the way back happen in one request. After
 * an update that stops PHP there may be no second one.
 */
final class UpdateJob implements JobHandler, JobCleanup {

	public const TYPE = 'backup.update';

	public function type(): string {
		return self::TYPE;
	}

	public function label(): string {
		return __( 'Update with a copy', 'alastor' );
	}

	public function start( Job $job ): array {
		$s     = $job->scope;
		$paths = Updater::paths( $s['kind'], $s['file'] );
		if ( ! $paths ) {
			throw new \RuntimeException( 'The files of this part were not found.' );
		}
		$maker = Maker::start( [
			'what'   => empty( $s['database'] ) ? 'files' : 'both',
			'paths'  => $paths,
			'kind'   => 'update',
			/* translators: 1: name, 2: version, 3: version. */
			'note'   => sprintf( __( '%1$s %2$s, before the update to %3$s', 'alastor' ), $s['name'], $s['from'], $s['to'] ),
			'job_id' => $job->id,
		] );
		return [ 'phase' => 'copy', 'maker' => $maker, 'backup' => $maker['id'], 'paths' => $paths, 'key' => Records::key(), 'plan' => null, 'before' => null, 'stop' => '' ];
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		if ( 'copy' !== $c['phase'] && Watcher::foreign() ) {
			sleep( 2 );
			return StepResult::next( $c, (int) ( $c['maker']['files_done'] ?? 0 ) ); // Another request goes on.
		}
		$warnings = [];
		match ( $c['phase'] ) {
			'copy'   => $c = $this->copy( $c, $budget, $warnings ),
			'before' => $c = $this->before( $c ),
			'update' => $c = $this->update( $job, $c ),
			default  => null,
		};
		$result = 'end' === $c['phase'] ? StepResult::done( $c ) : StepResult::next( $c, (int) ( $c['maker']['files_done'] ?? 0 ), null, match ( $c['phase'] ) {
			'copy'   => __( 'Saving a copy of the version before', 'alastor' ),
			'before' => __( 'Opening a few pages before the update', 'alastor' ),
			default  => __( 'WordPress installs the update, then the pages are opened again', 'alastor' ),
		} );
		foreach ( $warnings as $w ) {
			$result->warn( $w );
		}
		return $result;
	}

	private function copy( array $c, Budget $budget, array &$warnings ): array {
		try {
			$m = Maker::step( $c['maker'], $budget );
		} catch ( \Alastor\Backup\Damaged $e ) {
			return $this->give_up( $c, $e->getMessage() ); // For example a full disk. Another try would end the same way.
		}
		$c['maker'] = $m->s;
		$warnings   = $m->warnings;
		if ( array_filter( array_diff_key( $m->s['skipped'], [ 'gone' => 1 ] ) ) ) {
			return $this->give_up( $c, __( 'Some files could not be saved, so the copy would not be complete. The warnings name them.', 'alastor' ) );
		}
		if ( 'end' === $m->s['phase'] ) {
			$row = Copies::get( $c['backup'] );
			Audit::log( 'backup.created', $m->s['uid'], 'success', [ 'kind' => 'update', 'size' => $row['size'] ?? 0, 'files' => $m->s['files'], 'tables' => count( $m->s['tables'] ) ] );
			$c['maker'] = [ 'files_done' => $m->s['files_done'] ];
			$c['phase'] = 'before';
		}
		return $c;
	}

	/** Ends without having changed anything. */
	private function give_up( array $c, string $why ): array {
		if ( isset( $c['maker']['uid'] ) ) {
			Maker::abort( $c['maker'], $why );
		}
		return [ 'maker' => [], 'phase' => 'end', 'stop' => $why ] + $c;
	}

	private function before( array $c ): array {
		Errors::watch(); // On, so that the asked pages know this check.
		$c['plan']   = Pages::plan();
		$c['before'] = Pages::look( $c['plan'] );
		Shop::tidy( $c['before']['session'] );
		$c['phase']  = 'update';
		return $c;
	}

	/** The lock is held until the result is stored, and it ends with its process. So nobody touches the files while a slow update is still at work. */
	private function update( Job $job, array $c ): array {
		$done = Db::locked( 'safe_update_run', fn() => $this->install( $job, $c ), 0, true );
		null === $done && sleep( 3 );
		return $done ?? $c;
	}

	private function install( Job $job, array $c ): array {
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 600 ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- A long job that the owner started.
		}
		ignore_user_abort( true );
		$s     = $job->scope;
		$entry = Records::get( $c['key'] );
		$again = (bool) $entry; // A request before this one had begun the update and was stopped.
		if ( ! $again ) {
			$copy = Copies::get( $c['backup'] );
			if ( Updater::installed( $s['kind'], $s['file'] ) !== $s['from'] || ! BackJob::is_same( $copy, $c['paths'], $copy['created_at'] ?? 0 ) ) {
				Copies::delete( $c['backup'] ); // It may hold old and new files.
				return $this->give_up( $c, __( 'The files changed after the copy was begun, for example through another update. Start again.', 'alastor' ) );
			}
		}
		$entry ??= Records::save( [ 'key' => $c['key'], 'at' => time(), 'user' => $job->actor_id, 'backup_id' => $c['backup'], 'before' => $c['before'], 'active' => Updater::is_active( $s['kind'], $s['file'] ) ] + array_intersect_key( $s, array_flip( [ 'kind', 'file', 'name', 'from', 'to', 'database', 'holes' ] ) ) );
		if ( 'updating' !== $entry['state'] ) {
			return [ 'phase' => 'end' ] + $c;
		}
		$again && Updater::end_maintenance( $entry['at'] );
		$done = $again ? ! empty( $entry['installed'] ) : Updater::run( $s['kind'], $s['file'], $s['from'], $s['to'] );
		if ( true !== $done ) {
			$entry['error'] = is_wp_error( $done ) ? $done->get_error_message() : '';
			if ( BackJob::is_same( Copies::get( $c['backup'] ), $c['paths'] ) ) {
				Records::save( [ 'state' => 'failed' ] + $entry );
				Audit::log( 'component.updated', $s['name'], 'failed', [ 'from' => $s['from'], 'to' => $s['to'], 'error' => $entry['error'] ], 'notice' );
				return [ 'phase' => 'end' ] + $c;
			}
			// The version number is copied early, so it does not show that all files are there.
			BackJob::now( Records::save( [ 'state' => 'interrupted' ] + $entry ), 'interrupted', $c['plan'] );
			return [ 'phase' => 'end' ] + $c;
		}
		$entry['to'] = Updater::installed( $s['kind'], $s['file'] ) ?: $s['to'];
		$entry       = Records::save( [ 'installed' => true ] + $entry );
		Audit::log( 'component.updated', $s['name'], 'success', [ 'from' => $s['from'], 'to' => $entry['to'] ], 'notice' );
		$entry = self::look_again( $entry, $c['plan'] );
		if ( 'broken' === $entry['state'] && Pages::locks_out( $entry['compared'] ) && '' === Records::no_way_back( $entry ) ) {
			BackJob::now( $entry, 'auto', $c['plan'] );
		}
		return [ 'phase' => 'end' ] + $c;
	}

	/** Opens the pages after an update. A difference counts only when it is there a second time. */
	public static function look_again( array $entry, array $plan ): array {
		Errors::watch();
		$after = Pages::look( $plan );
		if ( 'broken' === Pages::compare( $entry['before'], $after )['state'] ) {
			self::later( $after['session'] );
			sleep( 4 ); // A page can fail for a moment while old and new files are both in memory.
			$after = Pages::look( $plan );
		}
		self::later( $after['session'] );
		return Records::settle( $entry, $after );
	}

	/** The visitor cart goes away in a request that has loaded the new files. */
	public static function later( string $session ): void {
		'' !== $session && wp_schedule_single_event( time() + MINUTE_IN_SECONDS, 'alastor_safe_update_tidy', [ $session ] );
	}

	public function finish( Job $job, array $c ): array {
		Copies::prune();
		Records::prune();
		if ( class_exists( Watch::class ) ) {
			Watch::settle();
		}
		if ( '' !== $c['stop'] ) {
			/* translators: %s: reason. */
			return [ 'ok' => false, 'text' => sprintf( __( 'The update was not started, because there would be no way back. %s', 'alastor' ), $c['stop'] ), 'key' => '' ];
		}
		$e = Records::get( $c['key'] );
		return [ 'ok' => 'ok' === ( $e['state'] ?? '' ), 'text' => $e ? $e['name'] . ': ' . Records::text( $e ) : '', 'key' => $c['key'], 'state' => $e['state'] ?? '' ];
	}

	public function cleanup( Job $job, array $c ): void {
		if ( isset( $c['maker']['uid'] ) ) {
			Maker::abort( $c['maker'], $job->error ?: __( 'Stopped before it was complete.', 'alastor' ) );
			return;
		}
		$e = Records::get( $c['key'] );
		if ( $e && 'updating' === $e['state'] ) {
			Records::save( [ 'state' => 'interrupted' ] + $e );
		} elseif ( ! $e ) {
			Copies::delete( $c['backup'] ); // Nothing was updated, so nothing needs this copy.
		}
	}
}
