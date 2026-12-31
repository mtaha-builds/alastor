<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

use Alastor\Core\Audit;
use Alastor\Core\Budget;
use Alastor\Core\Db;
use Alastor\Core\Job;
use Alastor\Core\JobCleanup;
use Alastor\Core\JobHandler;
use Alastor\Core\StepResult;

defined( 'ABSPATH' ) || exit;

/**
 * Checks of an existing backup. "verify" reads all of it back and
 * compares hashes. "test" also loads every table into temporary tables,
 * compares the rows, and removes the tables again. "scan" reads what is in it
 * with the rules of the malware scan.
 */
final class CheckJob implements JobHandler, JobCleanup {

	public function __construct( private string $mode ) {}

	public function type(): string {
		return 'backup.' . $this->mode;
	}

	public function label(): string {
		return match ( $this->mode ) {
			'test'  => __( 'Test restore of the database', 'alastor' ),
			'scan'  => __( 'Look for harmful code in a backup', 'alastor' ),
			default => __( 'Backup verification', 'alastor' ),
		};
	}

	public function start( Job $job ): array {
		$row = Store::get( (int) ( $job->scope['backup_id'] ?? 0 ) );
		if ( ! $row || 'ready' !== $row['state'] || ! $row['local'] ) {
			throw new \RuntimeException( 'This backup is not on this server.' );
		}
		$c = [ 'id' => $row['id'], 'error' => '', 'v' => Verifier::start(), 'l' => null, 'total' => $row['files'] + $row['tables_n'] ];
		if ( 'scan' === $this->mode ) {
			$c['look'] = Look::start( $row, true );
		}
		if ( 'test' === $this->mode ) {
			$names = array_map( 'strval', array_keys( Reader::of( $row )->tables() ) );
			if ( ! $names ) {
				throw new \RuntimeException( 'This backup has no database tables.' );
			}
			$c['l']     = Loader::start( $names, bin2hex( random_bytes( 4 ) ) );
			$c['total'] = count( $names );
		}
		return $c;
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		$row = Store::get( $c['id'] ) ?? throw new \RuntimeException( 'The backup was deleted.' );
		try {
			$reader = Reader::of( $row );
			if ( 'test' === $this->mode ) {
				$c['l'] = Loader::step( $reader, $c['l'], $budget );
				$end    = $c['l']['end'];
				$done   = $c['l']['i'];
				/* translators: %s: table name. */
				$text   = sprintf( __( 'Loading and comparing table %s', 'alastor' ), $c['l']['names'][ $done ] ?? '' );
			} elseif ( 'scan' === $this->mode ) {
				$c['look'] = Look::step( $row, $c['look'], $budget );
				$end       = 'end' === $c['look']['phase'];
				$done      = min( $c['total'], $c['look']['known'] + $c['look']['read'] );
				$text      = 'files' === $c['look']['phase'] ? __( 'Reading the files in the backup', 'alastor' ) : __( 'Reading the database in the backup', 'alastor' );
			} else {
				$c['v'] = Verifier::step( $reader, $c['v'], $budget );
				$end    = 'end' === $c['v']['phase'];
				$done   = $c['v']['done'];
				$text   = __( 'Reading the backup and comparing hashes', 'alastor' );
			}
		} catch ( \Throwable $e ) {
			// Losing the database for a moment is not a fault of the backup.
			if ( 'test' !== $this->mode && ! $e instanceof Damaged && ! str_contains( $e->getMessage(), 'manifest' ) && ! str_contains( $e->getMessage(), 'damaged' ) && ! str_contains( $e->getMessage(), 'missing' ) && ! str_contains( $e->getMessage(), 'incomplete' ) ) {
				throw $e;
			}
			if ( ! empty( $c['look']['loader'] ) ) {
				Look::drop( $c['look'] );
			}
			$c['error'] = Db::text( $e->getMessage(), 500 );
			return StepResult::done( $c )->warn( $c['error'] );
		}
		return $end ? StepResult::done( $c ) : StepResult::next( $c, $done, max( $done, $c['total'] ), $text );
	}

	public function finish( Job $job, array $c ): array {
		$this->cleanup( $job, $c );
		$ok = '' === $c['error'];
		if ( 'scan' === $this->mode && $ok ) {
			return $this->looked( $c );
		}
		Store::update( $c['id'], 'test' === $this->mode
			? [ 'tested_at' => $ok ? time() : 0, 'test_error' => $c['error'] ]
			: [ 'verified_at' => $ok ? time() : 0, 'verify_error' => $c['error'] ] );
		$row = Store::get( $c['id'] );
		Audit::log( 'test' === $this->mode ? 'backup.tested' : 'backup.verified', $row['uid'], $ok ? 'success' : 'failed', array_filter( [ 'error' => $c['error'] ] ), $ok ? 'info' : 'warning' );
		if ( ! $ok ) {
			return [ 'ok' => false, 'backup_id' => $c['id'], 'text' => $c['error'] ];
		}
		return [
			'ok'        => true,
			'backup_id' => $c['id'],
			'text'      => 'test' === $this->mode
				/* translators: 1: number of tables, 2: number of rows. */
				? sprintf( __( '%1$d tables with %2$s rows were loaded, compared row by row and removed again.', 'alastor' ), count( $c['l']['done'] ), number_format_i18n( array_sum( array_column( $c['l']['done'], 'rows' ) ) ) )
				/* translators: 1: number of files, 2: number of tables. */
				: sprintf( __( 'Read back and equal to their hashes. Files: %1$s, tables: %2$s.', 'alastor' ), number_format_i18n( $c['v']['files'] ), number_format_i18n( $c['v']['tables'] ) ),
		];
	}

	private function looked( array $c ): array {
		$row = Store::get( $c['id'] );
		Clean::save( $c['id'], [ 'open' => Clean::open_at( $row ), 'later' => [] ] + Look::facts( $row, $c['look'] ) );
		$now = Clean::review( [ Store::get( $c['id'] ) ] )[0]['clean'];
		Audit::log( 'backup.looked', $row['uid'], 'success', [ 'result' => $now['level'], 'files' => $c['look']['known'] + $c['look']['read'], 'rows' => $c['look']['rows'], 'hits' => count( $c['look']['hits'] ) ], 'problems' === $now['level'] ? 'warning' : 'info' );
		return [ 'ok' => 'problems' !== $now['level'], 'level' => $now['level'], 'backup_id' => $c['id'], 'text' => $now['text'] . ( 'clean' === $now['level'] ? ' ' . __( 'No harmful code was found.', 'alastor' ) : '' ) ];
	}

	public function cleanup( Job $job, array $c ): void {
		if ( $c['l'] ) {
			Loader::drop( $c['l'] );
		}
		if ( ! empty( $c['look'] ) ) {
			Look::drop( $c['look'] );
		}
	}
}
