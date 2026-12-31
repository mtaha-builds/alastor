<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

use Alastor\Core\Budget;
use Alastor\Core\Db;
use Alastor\Core\Job;
use Alastor\Core\JobCleanup;
use Alastor\Core\JobHandler;
use Alastor\Core\Jobs;
use Alastor\Core\Settings;
use Alastor\Core\StepResult;
use Alastor\Detection\Engine;
use Alastor\Scanner\ScanJob;

defined( 'ABSPATH' ) || exit;

/**
 * Looks for harmful code in each new backup of the whole site, without a click. Without that nobody knows whether
 * it is clean, and there is nothing to go back to. The work is that of CheckJob; here is only when it runs.
 *
 * It is the least important work of all: it starts only when no other job is at work, and it steps aside as soon as
 * one starts. The type does not begin with "backup.", so no backup, restore or update waits for it or is refused.
 * Copies made before an update or a restore hold a part of the site. They are never the way back, so they are left out.
 */
final class AutoLook implements JobHandler, JobCleanup {

	public const TYPE    = 'look.auto';
	public const OPTION  = 'alastor_backup_auto';
	public const TRIES   = 8;
	/** The copy to the storage of the owner goes first. */
	private const SOON   = 5 * MINUTE_IN_SECONDS;
	/** Seconds of work before the job looks again whether something else has started. */
	private const STEP   = 2.0;
	/** The posts, comments and options of a backup are loaded into tables of their own to read them. More than this only when somebody asks. */
	private const LARGE  = 200 * MB_IN_BYTES;

	private CheckJob $look;
	/** @var array{0:int,1:array<int,int>}|null */
	private static ?array $running = null;

	public function __construct() {
		$this->look = new CheckJob( 'scan' );
	}

	public static function hooks(): void {
		add_action( 'alastor_job_finished', [ self::class, 'finished' ] );
	}

	public static function on(): bool {
		return (bool) Settings::get( 'backup.check_new', true );
	}

	/* ---------- Which backups wait ---------- */

	/** @return array{items:array<int,array>,reread:int} */
	private static function state(): array {
		$s = get_option( self::OPTION );
		return ( is_array( $s ) ? $s : [] ) + [ 'items' => [], 'reread' => 0 ];
	}

	/** Changes the list as it is now, also when another process has written to it. */
	private static function change( callable $do ): void {
		Db::locked( 'backup.auto', static function () use ( $do ): void {
			wp_cache_delete( self::OPTION, 'options' );
			wp_cache_delete( 'notoptions', 'options' );
			$s = $do( self::state() );
			krsort( $s['items'] );
			$s['items'] = array_slice( $s['items'], 0, 100, true );
			update_option( self::OPTION, $s, false );
		} );
	}

	private static function set( int $id, ?array $item ): void {
		self::change( static function ( array $s ) use ( $id, $item ): array {
			unset( $s['items'][ $id ] );
			return $item ? [ 'items' => [ $id => $item ] + $s['items'] ] + $s : $s;
		} );
	}

	private static function waiting( int $after ): array {
		return [ 'state' => 'waiting', 'at' => time() + $after, 'tries' => 0 ];
	}

	/** A job has ended: a new backup waits for its check, or a check is over. */
	public static function finished( ?Job $job ): void {
		self::$running = null;
		$id            = (int) ( $job->summary['backup_id'] ?? $job->scope['backup_id'] ?? 0 );
		if ( ! $id ) {
			return;
		}
		$ok = str_starts_with( $job->state, 'completed' );
		if ( 'backup.create' === $job->type && $ok && self::on() ) {
			$row = Store::get( $id );
			if ( $row && Clean::whole( $row ) ) {
				self::set( $id, self::waiting( self::SOON ) );
			}
		} elseif ( 'backup.scan' === $job->type && $ok ) {
			self::set( $id, null ); // Somebody asked for it and has the answer.
		} elseif ( self::TYPE === $job->type && 'failed' === $job->state ) {
			if ( null !== $job->checkpoint ) {
				( new self() )->cleanup( $job, $job->checkpoint );
			}
			self::set( $id, [ 'state' => 'failed', 'error' => Db::text( $job->error, 300 ) ] );
		} elseif ( self::TYPE === $job->type && 'cancelled' === $job->state && ( self::state()['items'][ $id ]['aside'] ?? 0 ) !== $job->id ) {
			self::set( $id, [ 'state' => 'stopped' ] ); // By a person. It does not come back for this backup.
		}
	}

	/** Every 15 minutes: starts one check at most. Reads only the lists when there is nothing to do. */
	public static function tick(): void {
		if ( ! self::on() ) {
			return;
		}
		$old = Jobs::history( self::TYPE, 1 )[0] ?? null;
		if ( $old && ( 'stale' === $old->state || ( 'paused' === $old->state && $old->heartbeat_at < time() - DAY_IN_SECONDS ) ) ) {
			if ( 'stale' === $old->state ) {
				self::aside( $old->id, (int) ( $old->scope['backup_id'] ?? 0 ), $old->checkpoint ?? [] ); // The server stopped it. That counts as a try.
			}
			Jobs::cancel( $old->id );
		} elseif ( $old && $old->active() ) {
			return;
		}
		self::newest_again();
		foreach ( self::state()['items'] as $id => $item ) {
			if ( 'waiting' !== $item['state'] || $item['at'] > time() ) {
				continue;
			}
			$row = Store::get( $id );
			if ( ! $row || 'ready' !== $row['state'] || '' !== self::cause( $row ) ) {
				self::set( $id, null ); // Nothing to read here. The list of backups says why.
				continue;
			}
			if ( self::too_large( $row ) ) {
				self::set( $id, [ 'state' => 'large' ] );
				continue;
			}
			$free = Store::free();
			if ( null !== $free && self::too_large( $row, $free - max( 20, (int) Settings::get( 'backup.reserve_mb', 200 ) ) * MB_IN_BYTES ) ) {
				self::set( $id, [ 'state' => 'space', 'rules' => ( new Engine() )->version() ] ); // The site needs the rest of the disk more than this check does.
				continue;
			}
			if ( self::busy() || is_wp_error( Jobs::dispatch( self::TYPE, [ 'backup_id' => $id ], 'auto' ) ) ) {
				self::later( $id, [] );
			}
			return;
		}
	}

	/** New rules, or a backup nobody has looked into: the newest backup of the whole site is read again, once a day at most. */
	private static function newest_again(): void {
		$s = self::state();
		if ( $s['reread'] > time() - DAY_IN_SECONDS ) {
			return;
		}
		$row = array_values( array_filter( Store::all( 100 ), [ Clean::class, 'whole' ] ) )[0] ?? null;
		if ( ! $row || '' !== self::cause( $row ) ) {
			return;
		}
		$rules = ( new Engine() )->version();
		$item  = $s['items'][ $row['id'] ] ?? null;
		$clean = $row['meta']['clean'] ?? [];
		if ( ( $item && ( ! in_array( $item['state'], [ 'busy', 'space', 'memory' ], true ) || $rules === $item['rules'] ) ) || ( 'inside' === ( $clean['how'] ?? '' ) && $rules === ( $clean['engine'] ?? '' ) ) ) {
			return;
		}
		$item = self::waiting( 0 );
		self::change( static fn( array $s ) => [ 'items' => [ $row['id'] => $item ] + $s['items'], 'reread' => time() ] );
	}

	/** Is anything else at work: another job, or an update by WordPress itself? */
	private static function busy( int $own = 0 ): bool {
		foreach ( Jobs::active() as $j ) {
			if ( $own !== $j->id && 'paused' !== $j->state ) {
				return true;
			}
		}
		return max( (int) get_option( 'auto_updater.lock' ), (int) get_option( 'core_updater.lock' ) ) > time() - HOUR_IN_SECONDS;
	}

	/** Try again later, each time a little later. Only tries that got nowhere are counted, and after the last one it is given up. */
	private static function later( int $id, array $more ): void {
		self::change( static function ( array $s ) use ( $id, $more ): array {
			$was   = $s['items'][ $id ] ?? [];
			$got   = static fn( array $i ) => (int) ( $i['look']['known'] ?? 0 ) + (int) ( $i['look']['read'] ?? 0 );
			$tries = $got( $more ) > $got( $was ) ? 0 : (int) ( $was['tries'] ?? 0 ) + 1;
			$item  = $tries >= self::TRIES
				? array_intersect_key( $more, [ 'aside' => 1 ] ) + [ 'state' => 'busy', 'rules' => ( new Engine() )->version() ]
				: $more + [ 'state' => 'waiting', 'tries' => $tries, 'at' => time() + min( 6 * HOUR_IN_SECONDS, 30 * MINUTE_IN_SECONDS * 2 ** max( 0, $tries - 1 ) ) ] + $was;
			return [ 'items' => [ $id => $item ] + $s['items'] ] + $s;
		} );
	}

	/** Remembers that this job was not stopped by a person, and how far it came with the files. */
	private static function aside( int $job, int $id, array $c ): void {
		$look = $c['files'] ?? $c['look'] ?? null;
		self::later( $id, [ 'aside' => $job ] + ( isset( $c['files'] ) || 'files' === ( $look['phase'] ?? '' ) ? [ 'look' => $look ] : [] ) );
	}

	/** The tables that would be loaded, as large as they can be when unpacked. */
	private static function too_large( array $row, int $limit = self::LARGE ): bool {
		try {
			$blocks = 0;
			foreach ( Reader::of( $row )->tables() as $name => $t ) {
				$blocks += preg_match( '/_(' . implode( '|', ScanJob::TABLES ) . ')$/', (string) $name ) ? count( $t['s'] ) : 0;
			}
			return $blocks * Reader::SEGMENT > $limit;
		} catch ( \RuntimeException $e ) {
			return false; // The check finds out what is wrong with it and says so.
		}
	}

	/* ---------- The job ---------- */

	public function type(): string {
		return self::TYPE;
	}

	public function label(): string {
		return __( 'Look for harmful code in the new backup', 'alastor' );
	}

	public function start( Job $job ): array {
		self::$running = null;
		$id            = (int) ( $job->scope['backup_id'] ?? 0 );
		$row           = Store::get( $id );
		if ( ! $row || ! $row['local'] ) {
			return [ 'id' => $id, 'gone' => true, 'l' => null ];
		}
		$c    = $this->look->start( $job );
		$kept = self::state()['items'][ $id ]['look'] ?? null;
		if ( $kept && $kept['engine'] === $c['look']['engine'] ) {
			$c['look'] = $kept;
		}
		return $c;
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		$row = Store::get( $c['id'] );
		if ( ! empty( $c['gone'] ) || ! $row || ! $row['local'] ) {
			return StepResult::done( [ 'gone' => true ] + $c );
		}
		if ( ! self::on() || self::busy( $job->id ) ) {
			self::aside( $job->id, $c['id'], $c );
			Jobs::cancel( $job->id ); // This slice still has the lock, so it ends right after this step.
			return StepResult::next( $c, $job->done, $job->total, $job->phase );
		}
		if ( memory_get_usage() > Budget::limit() * 0.6 ) { // Every request could read one file only, so a large site would need thousands of them.
			self::set( $c['id'], [ 'state' => 'memory', 'aside' => $job->id, 'rules' => ( new Engine() )->version() ] );
			Jobs::cancel( $job->id );
			return StepResult::next( $c, $job->done, $job->total, $job->phase );
		}
		if ( 'tables' === $c['look']['phase'] && null === $c['look']['names'] ) {
			$c['files'] = $c['look']; // All files are done. A later try goes on from here.
		}
		$from = microtime( true );
		$r    = $this->look->step( $job, $c, new Budget( max( 0.5, min( self::STEP, $budget->remaining() ) ) ) );
		if ( 'cli' !== PHP_SAPI && ! $r->finished ) {
			usleep( (int) min( 1000000, ( microtime( true ) - $from ) * 500000 ) ); // A third of the time is left to the visitors.
		}
		return $r;
	}

	public function finish( Job $job, array $c ): array {
		$this->cleanup( $job, $c ); // Also when the backup was deleted meanwhile: no copy of its texts may stay in the database.
		$out = empty( $c['gone'] ) && Store::get( $c['id'] ) ? $this->look->finish( $job, $c ) : [ 'backup_id' => $c['id'], 'text' => __( 'This backup is no longer on this server.', 'alastor' ) ];
		self::set( $c['id'], null );
		return $out;
	}

	public function cleanup( Job $job, array $c ): void {
		$this->look->cleanup( $job, $c );
	}

	/* ---------- What the list of backups says ---------- */

	/** Id of the job that reads this backup now, started by hand or not. 0 when there is none. One of its own that is paused counts too, because only then it can be resumed or stopped in the list. */
	public static function checking( int $id ): int {
		if ( null === self::$running || self::$running[0] !== time() ) {
			self::$running = [ time(), [] ];
			foreach ( Jobs::active() as $j ) {
				if ( self::TYPE === $j->type || ( 'backup.scan' === $j->type && 'paused' !== $j->state ) ) {
					self::$running[1][ (int) ( $j->scope['backup_id'] ?? 0 ) ] = $j->id;
				}
			}
		}
		return self::$running[1][ $id ] ?? 0;
	}

	/** Why this backup cannot be read here. Nothing is fetched and no passphrase is asked for to change that. */
	private static function cause( array $row ): string {
		return match ( true ) {
			! $row['local'] => __( 'It is only in your storage. ALASTOR does not fetch it by itself.', 'alastor' ),
			$row['encrypted'] && null === Sealer::kept( $row['data_key'] ) => __( 'It is encrypted, and its passphrase is not known on this site.', 'alastor' ),
			'' !== $row['verify_error'] => __( 'Its files could not be read completely.', 'alastor' ),
			default => '',
		};
	}

	/** The answer about a backup, and while there is none also why. */
	public static function note( array $row ): ?array {
		$clean = $row['clean'] ?? null;
		if ( 'unknown' !== ( $clean['level'] ?? '' ) || ! Clean::whole( $row ) ) {
			return $clean;
		}
		$text = self::cause( $row );
		$item = self::state()['items'][ $row['id'] ] ?? [];
		if ( '' === $text && self::on() && ! self::checking( $row['id'] ) ) {
			$text = match ( $item['state'] ?? '' ) {
				'waiting' => __( 'ALASTOR checks it by itself as soon as nothing else is running.', 'alastor' ),
				'stopped' => __( 'The check was stopped.', 'alastor' ),
				'busy'    => __( 'Something else was running each time ALASTOR wanted to check it. You can start the check yourself.', 'alastor' ),
				'large'   => __( 'Its database is too large to be checked without asking. Start the check yourself when few people visit the site.', 'alastor' ),
				'space'   => __( 'There was not enough free disk space for the check. Free some space, then start it yourself.', 'alastor' ),
				'memory'  => __( 'PHP has too little free memory on this server to check it in the background. You can start the check yourself, but it can take very long.', 'alastor' ),
				/* translators: %s: reason. */
				'failed'  => sprintf( __( 'The check did not finish: %s', 'alastor' ), $item['error'] ),
				default   => '',
			};
		}
		if ( '' !== $text ) {
			$clean['reasons'][] = $text;
		}
		return $clean;
	}
}
