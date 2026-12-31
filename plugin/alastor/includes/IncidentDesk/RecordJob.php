<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\IncidentDesk;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Budget;
use Alastor\Core\Db;
use Alastor\Core\Job;
use Alastor\Core\JobCleanup;
use Alastor\Core\JobHandler;
use Alastor\Core\Jobs;
use Alastor\Core\Paths;
use Alastor\Core\StepResult;

defined( 'ABSPATH' ) || exit;

/**
 * Makes a record: facts first, then every file, then a backup if the owner wants one.
 */
final class RecordJob implements JobHandler, JobCleanup {

	public const TYPE    = 'desk.record';
	private const FILES  = 300000;
	private const ANY    = 1048576;  // Files of any kind up to this size are hashed.
	private const CODE   = 20971520; // Files that can hold code are hashed up to this size.
	private const LIKE_CODE = '/\.(php\d?|phtml|phar|inc|m?js|css|html?|svg|htaccess|ini|json|xml|txt|sh|py|pl|cgi|rb|so|exe|dll)$|(^|\/)[^.\/]+$/i';

	public function type(): string {
		return self::TYPE;
	}

	public function label(): string {
		return __( 'Record of the site', 'alastor' );
	}

	public function start( Job $job ): array {
		global $wpdb;
		$id = (int) ( $job->scope['record_id'] ?? 0 );
		if ( ! Records::get( $id ) ) {
			throw new \RuntimeException( __( 'The ticket of this record was deleted.', 'alastor' ) );
		}
		$wpdb->delete( Db::table( 'desk_files' ), [ 'record_id' => $id ] );
		// Stored at once, so that the accounts and settings are those of the beginning.
		$facts = Snapshot::take();
		$wpdb->update( Db::table( 'desk_records' ), [ 'facts' => Db::encode( $facts ) ], [ 'id' => $id ] );
		return [
			'record'  => $id,
			'log'     => Snapshot::log_range(),
			'phase'   => 'files',
			'roots'   => array_values( Paths::roots() ),
			'root'    => 0,
			'walk'    => [],
			'todo'    => [],
			'end'     => false,
			'last'    => 0,
			'digest'  => '',
			'n'       => 0,
			'hashed'  => 0,
			'bytes'   => 0,
			'skipped' => [],
			'reasons' => [],
			'child'   => 0,
			'backup'  => null,
		];
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		if ( ! Records::get( $c['record'] ) ) {
			throw new \RuntimeException( __( 'The ticket of this record was deleted.', 'alastor' ) );
		}
		if ( 'files' === $c['phase'] ) {
			$c = $this->files( $c, $budget );
			if ( 'files' === $c['phase'] ) {
				return StepResult::next( $c, $c['n'], null, __( 'Recording files', 'alastor' ) );
			}
		}
		return empty( $job->scope['backup'] ) ? StepResult::done( $c ) : $this->backup( $c, $budget );
	}

	private function files( array $c, Budget $budget ): array {
		global $wpdb;
		$table = Db::table( 'desk_files' );
		// Lines that a stopped step wrote after the last saved point are written again.
		$wpdb->query( $wpdb->prepare( "DELETE FROM $table WHERE record_id = %d AND id > %d", $c['record'], $c['last'] ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		do {
			if ( ! $c['todo'] ) {
				if ( $c['end'] ) {
					$c['end']  = false;
					$c['walk'] = [];
					++$c['root'];
				}
				if ( $c['root'] >= count( $c['roots'] ) || $c['n'] >= self::FILES ) {
					if ( $c['n'] >= self::FILES ) {
						$c['reasons']['limit'] = 1;
					}
					$c['phase'] = 'backup';
					$c['walk']  = [];
					return $c;
				}
				$w         = Paths::walk( $c['roots'][ $c['root'] ], $c['walk'], $budget, [ 'max' => 200 ] );
				$c['walk'] = $w['state'];
				$c['end']  = $w['done'];
				$c['todo'] = array_map( [ Paths::class, 'rel' ], $w['files'] );
				foreach ( $w['skipped'] as $s ) {
					$c = self::skip( $c, Paths::rel( $s['path'] ), $s['reason'] );
				}
			}
			$rows = [];
			$vals = [];
			while ( $c['todo'] && ( ! $rows || $budget->ok() ) ) {
				$rel  = array_shift( $c['todo'] );
				$path = Paths::safe( $rel );
				$size = $path && is_file( $path ) ? @filesize( $path ) : false; // phpcs:ignore
				if ( false === $size ) {
					$c = self::skip( $c, $rel, 'gone' );
					continue;
				}
				$sha = '';
				if ( $size <= self::ANY || $size <= self::CODE && preg_match( self::LIKE_CODE, $rel ) ) {
					$sha = is_readable( $path ) ? (string) @hash_file( 'sha256', $path ) : ''; // phpcs:ignore
					if ( '' === $sha ) {
						$c = self::skip( $c, $rel, 'unreadable' );
					} else {
						++$c['hashed'];
						$c['bytes'] += $size;
					}
				}
				$mtime       = (int) @filemtime( $path ); // phpcs:ignore
				$c['digest'] = Records::chain( $c['digest'], $rel, $sha, $size, $mtime );
				$rows[]      = '(%d,%s,%s,%s,%d,%d)';
				array_push( $vals, $c['record'], sha1( $rel ), $rel, $sha, $size, $mtime );
				++$c['n'];
			}
			if ( $rows && false === $wpdb->query( $wpdb->prepare( "INSERT INTO $table (record_id,path_hash,path,sha256,size,mtime) VALUES " . implode( ',', $rows ), $vals ) ) ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
				throw new \RuntimeException( 'The list of files could not be saved: ' . $wpdb->last_error );
			}
		} while ( $budget->ok() );
		$c['last'] = (int) $wpdb->get_var( $wpdb->prepare( "SELECT MAX(id) FROM $table WHERE record_id = %d", $c['record'] ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $c;
	}

	/** Keeps the first 100 names and counts the rest. */
	private static function skip( array $c, string $path, string $why ): array {
		$c['reasons'][ $why ] = ( $c['reasons'][ $why ] ?? 0 ) + 1;
		if ( count( $c['skipped'] ) < 100 ) {
			$c['skipped'][] = [ 'path' => $path, 'reason' => $why ];
		}
		return $c;
	}

	/** Runs the backup of the backup module. If it cannot be made, the record says so and is sealed all the same. */
	private function backup( array $c, Budget $budget ): StepResult {
		$name = __( 'Making a backup', 'alastor' );
		if ( ! $c['child'] ) {
			if ( ! isset( Jobs::handlers()['backup.create'] ) ) {
				$c['backup'] = [ 'ok' => false, 'text' => __( 'The backup part of ALASTOR is not available.', 'alastor' ) ];
				return StepResult::done( $c );
			}
			$ticket = Records::get( $c['record'] )['ticket_id'];
			/* translators: %d: ticket number. */
			$child = Jobs::dispatch( 'backup.create', [ 'what' => 'both', 'note' => sprintf( __( 'Before the clean-up, ticket %d. It can contain harmful code.', 'alastor' ), $ticket ) ], 'desk' );
			if ( is_wp_error( $child ) ) {
				$c['backup'] = [ 'ok' => false, 'text' => $child->get_error_message() ];
				return StepResult::done( $c )->warn( __( 'No backup was made:', 'alastor' ) . ' ' . $child->get_error_message() );
			}
			$c['child'] = $child;
			return StepResult::next( $c, $c['n'], null, $name );
		}
		$job = Jobs::run( $c['child'], new Budget( max( 1.0, min( 8.0, $budget->remaining() ) ) ) );
		if ( $job && $job->active() && 'paused' !== $job->state ) {
			if ( 'running' !== $job->state || $budget->remaining() > 1 ) {
				usleep( 300000 ); // Another process works on it, or it waits.
			}
			return StepResult::next( $c, $c['n'], null, '' !== $job->phase ? $name . ': ' . $job->phase : $name );
		}
		$ok          = $job && in_array( $job->state, [ 'completed', 'completed_with_warnings' ], true );
		$text        = $ok ? (string) ( $job->summary['text'] ?? '' ) : ( $job && '' !== $job->error ? $job->error : __( 'The backup was stopped.', 'alastor' ) );
		$c['backup'] = [ 'ok' => $ok, 'text' => $text, 'backup_id' => $ok ? (int) ( $job->summary['backup_id'] ?? 0 ) : 0 ];
		$done        = StepResult::done( $c );
		return $ok ? $done : $done->warn( __( 'No backup was made:', 'alastor' ) . ' ' . $text );
	}

	public function finish( Job $job, array $c ): array {
		$row = Records::get( $c['record'] );
		if ( 'ready' !== $row['state'] ) {
			$row = Records::seal( $c['record'], Records::facts( $c['record'] ), [
				'log'         => $c['log'],
				'hashed'      => $c['hashed'],
				'not_hashed'  => $c['n'] - $c['hashed'],
				'bytes'       => $c['bytes'],
				'reasons'     => $c['reasons'],
				'skipped'     => $c['skipped'],
				'backup'      => $c['backup'],
				'backup_seen' => Snapshot::backup(),
			], $c['n'], $c['digest'] );
		}
		return [ 'record_id' => $row['id'], 'files' => $c['n'], 'hashed' => $c['hashed'], 'fingerprint' => $row['fingerprint'], 'backup' => $c['backup']['ok'] ?? null ];
	}

	/** After a stop: the lines are useless without the rest, and a backup that was started here stops too. */
	public function cleanup( Job $job, array $c ): void {
		global $wpdb;
		$row = Records::get( (int) ( $c['record'] ?? 0 ) );
		if ( $row && 'ready' === $row['state'] ) {
			return;
		}
		if ( ! empty( $c['child'] ) ) {
			Jobs::cancel( (int) $c['child'] );
		}
		$wpdb->delete( Db::table( 'desk_files' ), [ 'record_id' => (int) ( $c['record'] ?? 0 ) ] );
	}
}
