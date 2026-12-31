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

/** Copies a backup to the storage (push), checks the copy there (check) or brings it back (pull). */
final class CopyJob implements JobHandler, JobCleanup {

	public function type(): string {
		return 'backup.copy';
	}

	public function label(): string {
		return __( 'Backup copy', 'alastor' );
	}

	public function start( Job $job ): array {
		$row  = Store::get( (int) ( $job->scope['backup_id'] ?? 0 ) );
		$mode = (string) ( $job->scope['mode'] ?? '' );
		if ( ! $row || 'ready' !== $row['state'] || ! in_array( $mode, [ 'push', 'check', 'pull' ], true ) || ( 'push' === $mode && ! $row['local'] ) || ( 'push' !== $mode && '' === $row['remote'] ) ) {
			throw new \RuntimeException( 'This backup is not available for that.' );
		}
		if ( 'push' === $mode && ! Targets::may_send( $row ) ) {
			throw new \RuntimeException( 'This backup is not encrypted, and the backup settings do not allow to send such backups. Make a new one with encryption.' );
		}
		$c = Copier::start();
		if ( 'check' === $mode ) {
			$c['phase'] = 'read';
		}
		return [ 'id' => $row['id'], 'mode' => $mode, 'c' => $c, 'v' => null, 'read_back' => (bool) Settings::get( 'backup.read_back', true ) ];
	}

	private function target( array $c, array $row ): Target {
		$t = Targets::current();
		if ( ! $t || ( 'push' !== $c['mode'] && $t->id() !== $row['remote'] ) ) {
			throw new \RuntimeException( 'The storage of this backup is not set up here.' );
		}
		return $t;
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		$row   = Store::get( $c['id'] ) ?? throw new \RuntimeException( 'The backup was deleted.' );
		$total = max( 1, $row['size'] );
		if ( null !== $c['v'] ) {
			$c['v'] = Verifier::step( Reader::of( $row ), $c['v'], $budget );
			return 'end' === $c['v']['phase'] ? StepResult::done( $c ) : StepResult::next( $c, $total, $total, __( 'Verifying the files that came back', 'alastor' ) );
		}
		$target = $this->target( $c, $row );
		$c['c'] = match ( $c['mode'] ) {
			'push'  => Copier::push( $row, $target, $c['c'], $c['read_back'], $budget ),
			'check' => Copier::check( $row, $target, null, $c['c'], $budget ),
			'pull'  => Copier::pull( $row, $target, $c['c'], $budget ),
		};
		if ( 'end' === $c['c']['phase'] ) {
			if ( 'pull' !== $c['mode'] ) {
				return StepResult::done( $c );
			}
			$c['v'] = Verifier::start();
		}
		$twice = 'push' === $c['mode'] && $c['read_back'] ? 2 : 1;
		$text  = 'read' === $c['c']['phase'] ? __( 'Reading the copy back from the storage', 'alastor' ) : ( 'pull' === $c['mode'] ? __( 'Downloading from the storage', 'alastor' ) : __( 'Sending to the storage', 'alastor' ) );
		return StepResult::next( $c, min( $c['c']['bytes'], $total * $twice ), $total * $twice, $text );
	}

	public function finish( Job $job, array $c ): array {
		$row = Store::get( $c['id'] );
		$now = time();
		if ( 'pull' === $c['mode'] ) {
			Store::update( $c['id'], [ 'local' => 1, 'verified_at' => $now, 'verify_error' => '', 'files' => $c['v']['files'], 'tables_n' => $c['v']['tables'] ] );
			$text = __( 'The backup is on this server again. All files match their hashes.', 'alastor' );
		} elseif ( 'check' === $c['mode'] ) {
			Store::update( $c['id'], [ 'remote_ok_at' => $now, 'remote_error' => '' ] );
			$text = __( 'The copy in the storage was read completely and matches.', 'alastor' );
		} else {
			$checked = $c['read_back'];
			Store::update( $c['id'], [ 'remote' => $this->target( $c, $row )->id(), 'remote_at' => $now, 'remote_ok_at' => $checked ? $now : 0, 'remote_error' => '' ] );
			$text = $checked ? __( 'The copy was sent, read back and matches.', 'alastor' ) : __( 'The copy was sent. Only its size was compared.', 'alastor' );
			if ( $checked && ! Settings::get( 'backup.keep_local', true ) ) {
				Store::remove_local( $row['uid'] );
				Store::update( $c['id'], [ 'local' => 0 ] );
				$text .= ' ' . __( 'The files on this server were removed, as set.', 'alastor' );
			}
		}
		Audit::log( 'backup.copy_' . [ 'push' => 'sent', 'check' => 'checked', 'pull' => 'fetched' ][ $c['mode'] ], $row['uid'], 'success', [ 'bytes' => $c['c']['bytes'] ] );
		return [ 'text' => $text, 'backup_id' => $c['id'], 'bytes' => $c['c']['bytes'] ];
	}

	/** Also called after the last failed try. */
	public function cleanup( Job $job, array $c ): void {
		$row = Store::get( $c['id'] );
		if ( ! $row ) {
			return;
		}
		$text = $job->error ?: __( 'Stopped before it was complete.', 'alastor' );
		if ( 'pull' === $c['mode'] ) {
			Store::remove_local( $row['uid'] );
		} else {
			Store::update( $row['id'], [ 'remote_error' => $text ] + ( 'check' === $c['mode'] ? [ 'remote_ok_at' => 0 ] : [] ) );
		}
		if ( 'push' === $c['mode'] && $c['c']['up'] ) {
			$f = array_merge( $row['meta']['parts'], [ $row['meta']['index'] ] )[ $c['c']['n'] ]['file'] ?? 'manifest.json';
			$this->target( $c, $row )->abort( $row['uid'] . '/' . $f, $c['c']['up'] );
		}
	}
}
