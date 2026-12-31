<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.

defined( 'ABSPATH' ) || exit;

/**
 * Background work in short slices. A slice can be started by WP-Cron, by a
 * request the site sends to itself, by "wp alastor run" or by the open admin
 * page. A lock with an expiry makes sure only one of them works at a time.
 *
 * queued -> running -> completed | completed_with_warnings | failed
 * queued | running <-> paused
 * queued | running | paused | stale -> cancelling -> cancelled
 * no sign of life for six hours: stale; stale, failed and paused can resume.
 */
final class Jobs {

	public const ACTIVE = [ 'queued', 'running', 'paused', 'cancelling' ];
	public const HOOK   = 'alastor_jobs_run';
	private const RUN   = [ 'queued', 'running', 'cancelling' ];
	private const LOCK  = 300;
	private const TRIES = 4;
	private const STALE = 6 * HOUR_IN_SECONDS;

	/** @var array<string,JobHandler>|null */
	private static ?array $handlers = null;
	/** @var array<int,true> */
	private static array $kick = [];
	/** @var array{id:int,token:string,at:int,held:bool}|null The job this process works on. */
	private static ?array $working = null;

	public static function hooks(): void {
		add_action( self::HOOK, [ self::class, 'run_due' ] );
		add_action( 'wp_ajax_alastor_jobs', [ self::class, 'loopback' ] );
		add_action( 'wp_ajax_nopriv_alastor_jobs', [ self::class, 'loopback' ] );
	}

	/** @return array<string,JobHandler> */
	public static function handlers(): array {
		if ( null === self::$handlers ) {
			self::$handlers = [];
			foreach ( Plugin::modules() as $module ) {
				foreach ( (array) Plugin::guard( $module->id() . ' jobs', static fn() => $module->jobs(), [] ) as $handler ) {
					self::register( $handler );
				}
			}
		}
		return self::$handlers;
	}

	public static function register( JobHandler $handler ): void {
		self::$handlers ??= self::handlers();
		self::$handlers[ $handler->type() ] = $handler;
	}

	public static function label( string $type ): string {
		return isset( self::handlers()[ $type ] ) ? self::handlers()[ $type ]->label() : $type;
	}

	/** @return int|\WP_Error Job id. The error "alastor_job_active" carries job_id in its data. */
	public static function dispatch( string $type, array $scope = [], string $source = 'manual' ): int|\WP_Error {
		global $wpdb;
		if ( ! isset( self::handlers()[ $type ] ) ) {
			return new \WP_Error( 'alastor_job_unknown', __( 'This kind of job does not exist.', 'alastor' ), [ 'status' => 400 ] );
		}
		self::mark_stale();
		$t   = Db::table( 'jobs' );
		$now = time();
		$id  = self::exclusive( $type, static function () use ( $wpdb, $t, $now, $type, $scope, $source ): int {
			$ok = $wpdb->query( $wpdb->prepare( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				"INSERT INTO $t (type, state, scope, source, actor_id, created_at, heartbeat_at)
				SELECT %s, 'queued', %s, %s, %d, %d, %d FROM DUAL
				WHERE NOT EXISTS (SELECT 1 FROM $t WHERE type = %s AND state IN ('queued','running','paused','cancelling'))", // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				$type, Db::encode( $scope ), substr( $source, 0, 20 ), get_current_user_id(), $now, $now, $type
			) );
			return $ok ? (int) $wpdb->insert_id : 0;
		} );
		if ( ! $id ) {
			$active = self::active( $type )[0] ?? null;
			if ( $active && 'schedule' === $source && 'paused' === $active->state && ! get_transient( 'alastor_refused_' . md5( $type ) ) ) {
				set_transient( 'alastor_refused_' . md5( $type ), 1, DAY_IN_SECONDS );
				Audit::log( 'job.refused', $type, 'denied', [ 'job_id' => $active->id, 'reason' => 'A paused job of this kind blocks the scheduled one. Resume or cancel it.' ], 'warning' );
			}
			return $active
				? new \WP_Error( 'alastor_job_active', __( 'This job is already running or paused. Wait for it, resume it or cancel it.', 'alastor' ), [ 'status' => 409, 'job_id' => $active->id ] )
				: new \WP_Error( 'alastor_job_store', __( 'The job could not be saved in the database.', 'alastor' ), [ 'status' => 500 ] );
		}
		Audit::log( 'job.queued', $type, 'success', [ 'job_id' => $id, 'source' => $source ] );
		self::kick( $id );
		return $id;
	}

	public static function get( int $id ): ?Job {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'jobs' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? Job::from_row( $row ) : null;
	}

	/** @return Job[] Newest first. An empty type means all types. */
	public static function history( string $type = '', int $limit = 20 ): array {
		return self::select( '' === $type ? '1=1' : 'type = %s', '' === $type ? [] : [ $type ], $limit );
	}

	/** @return Job[] Jobs that are queued, running, paused or being cancelled. */
	public static function active( string $type = '' ): array {
		$sql = "state IN ('queued','running','paused','cancelling')";
		return self::select( '' === $type ? $sql : "$sql AND type = %s", '' === $type ? [] : [ $type ], 50 );
	}

	/** Last job of a type that ended with a result, or null. */
	public static function last_completed( string $type ): ?Job {
		return self::select( "type = %s AND state IN ('completed','completed_with_warnings')", [ $type ], 1 )[0] ?? null;
	}

	public static function pause( int $id ): bool|\WP_Error {
		return self::control( $id, [ 'queued', 'running' ], 'paused', 'job.paused' );
	}

	public static function resume( int $id ): bool|\WP_Error {
		$ok = self::exclusive( self::get( $id )->type ?? '', static function () use ( $id ): bool|\WP_Error {
			$job = self::get( $id );
			if ( $job && in_array( $job->state, [ 'stale', 'failed' ], true ) && self::active( $job->type ) ) {
				return new \WP_Error( 'alastor_job_active', __( 'Another job of this kind is active. Cancel it or wait for it first.', 'alastor' ), [ 'status' => 409 ] );
			}
			return self::control( $id, [ 'paused', 'stale', 'failed' ], $job && null !== $job->checkpoint ? 'running' : 'queued', 'job.resumed', [ 'attempts' => 0, 'error' => '', 'finished_at' => 0 ] );
		} );
		if ( true === $ok ) {
			self::kick( $id );
		}
		return $ok;
	}

	public static function cancel( int $id ): bool|\WP_Error {
		$ok = self::control( $id, [ 'queued', 'running', 'paused', 'stale' ], 'cancelling', 'job.cancel_requested' );
		if ( true === $ok ) {
			// Finishes at once unless a slice holds the lock; that slice then sees the new state.
			self::run( $id, new Budget( 1 ) );
		}
		return $ok;
	}

	/** Works on a job for one slice. Returns the job as it is afterwards; does nothing when another process has it. */
	public static function run( int $id, ?Budget $budget = null ): ?Job {
		global $wpdb;
		$t     = Db::table( 'jobs' );
		$token = bin2hex( random_bytes( 16 ) );
		$now   = time();
		// A token that is still there means the last slice died, so it counts as an attempt.
		$claimed = $wpdb->query( $wpdb->prepare( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			"UPDATE $t SET attempts = attempts + IF(lock_token <> '', 1, 0), lock_token = %s, lock_until = %d, heartbeat_at = %d
			WHERE id = %d AND state IN ('queued','running','cancelling') AND (lock_token = '' OR lock_until < %d)", // phpcs:ignore
			$token, $now + self::LOCK, $now, $id, $now
		) );
		$job = self::get( $id );
		if ( ! $claimed || ! $job ) {
			return $job;
		}
		$soon     = true;
		$budget ??= new Budget( (float) Settings::get( 'general.job_seconds', 8 ) );
		$handler  = self::handlers()[ $job->type ] ?? null;
		if ( 'cancelling' === $job->state ) {
			self::end( $job, $token, 'cancelled', $handler );
		} elseif ( ! $handler ) {
			self::end( $job, $token, 'failed', null, __( 'The part of ALASTOR that does this work is not available. Check Diagnostics.', 'alastor' ) );
		} elseif ( $job->attempts >= self::TRIES ) {
			self::end( $job, $token, 'failed', $handler, __( 'The server stopped this job several times at the same point. Lower the work per step in Settings or raise the PHP time and memory limits, then resume.', 'alastor' ) );
		} else {
			$outer         = self::$working;
			self::$working = [ 'id' => $id, 'token' => $token, 'at' => time(), 'held' => true ];
			try {
				$soon = self::work( $job, $token, $handler, $budget );
			} finally {
				self::$working = $outer;
			}
		}
		$job = self::get( $id );
		if ( $job && in_array( $job->state, self::RUN, true ) ) {
			if ( $soon ) {
				self::kick( $id );
			} else {
				self::ensure_cron(); // After an error the next try waits for WP-Cron instead of following at once.
			}
		}
		return $job;
	}

	/**
	 * Keeps the lock of the running job during one long piece of work, for example a large copy. Call it as
	 * often as you like; it writes every 20 seconds. False means that another process has taken the job
	 * over, so stop at once. True outside a job.
	 */
	public static function beat(): bool {
		global $wpdb;
		$w = self::$working;
		if ( ! $w || time() - $w['at'] < 20 ) {
			return ! $w || $w['held'];
		}
		$t    = Db::table( 'jobs' );
		$now  = time();
		$rows = (int) $wpdb->query( $wpdb->prepare( "UPDATE $t SET lock_until = %d, heartbeat_at = %d WHERE id = %d AND lock_token = %s", $now + self::LOCK, $now, $w['id'], $w['token'] ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		self::$working['at']   = $now;
		self::$working['held'] = $rows > 0 || (string) $wpdb->get_var( $wpdb->prepare( "SELECT lock_token FROM $t WHERE id = %d", $w['id'] ) ) === $w['token']; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return self::$working['held'];
	}

	/** Keeps going until the job stops or the seconds are used up. For the command line. */
	public static function run_to_end( int $id, int $seconds = 3600, ?callable $tick = null ): ?Job {
		$end = time() + $seconds;
		do {
			$job = self::run( $id );
			if ( $tick && $job ) {
				$tick( $job );
			}
			if ( $job && in_array( $job->state, self::RUN, true ) && self::locked_elsewhere( $id ) ) {
				sleep( 1 );
			}
		} while ( $job && in_array( $job->state, self::RUN, true ) && time() < $end );
		return $job;
	}

	/** WP-Cron entry: one slice for each waiting job. */
	public static function run_due(): void {
		self::mark_stale();
		$budget = new Budget( 20 );
		foreach ( array_reverse( self::active() ) as $job ) {
			if ( 'paused' !== $job->state && $budget->ok() ) {
				self::run( $job->id );
				self::ensure_cron();
			}
		}
	}

	/** The request the site sends to itself. Signed, so nobody else can use it. */
	public static function loopback(): void {
		$id   = (int) ( $_POST['job'] ?? 0 ); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- signed below.
		$time = (int) ( $_POST['time'] ?? 0 ); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The request is signed; the signature is checked below. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$sig  = (string) wp_unslash( $_POST['sig'] ?? '' ); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The request is signed; the signature is checked below. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		if ( abs( time() - $time ) > 300 || ! hash_equals( Crypto::hmac( "$id|$time", 'loopback' ), $sig ) ) {
			status_header( 403 );
			exit;
		}
		nocache_headers();
		if ( 0 === $id ) {
			exit( 'alastor-ok' );
		}
		ignore_user_abort( true );
		Audit::$own = true;
		self::run( $id );
		exit;
	}

	/** Body of a signed request to the loopback address. Id 0 is the connection test. */
	public static function loopback_args( int $id ): array {
		$time = time();
		return [
			'body'      => [ 'action' => 'alastor_jobs', 'job' => $id, 'time' => $time, 'sig' => Crypto::hmac( "$id|$time", 'loopback' ) ],
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- A name of WordPress itself, used the way WordPress does.
			'sslverify' => apply_filters( 'https_local_ssl_verify', false ), // The site's own address, as WordPress does for cron.
		];
	}

	/** Deletes finished jobs beyond the newest 200. */
	public static function prune(): void {
		global $wpdb;
		$t   = Db::table( 'jobs' );
		$min = (int) $wpdb->get_var( "SELECT id FROM $t ORDER BY id DESC LIMIT 1 OFFSET 200" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( $min ) {
			$wpdb->query( $wpdb->prepare( "DELETE FROM $t WHERE id <= %d AND state IN ('completed','completed_with_warnings','failed','cancelled','stale')", $min ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
	}

	/** Pauses everything, for example when the plugin is switched off. Returns the ids of the jobs it paused. */
	public static function pause_all(): array {
		$ids = [];
		foreach ( self::active() as $job ) {
			if ( 'paused' !== $job->state && true === self::pause( $job->id ) ) {
				$ids[] = $job->id;
			}
		}
		return $ids;
	}

	/** @return Job[] Jobs that have been paused for longer than a day. While they wait, no other job of their kind can start. */
	public static function forgotten(): array {
		return self::select( "state = 'paused' AND heartbeat_at < %d", [ time() - DAY_IN_SECONDS ], 20 );
	}

	public static function mark_stale(): void {
		global $wpdb;
		$t = Db::table( 'jobs' );
		$wpdb->query( $wpdb->prepare( "UPDATE $t SET state = 'stale', error = %s, lock_token = '' WHERE state IN ('queued','running','cancelling') AND heartbeat_at < %d", __( 'Nothing happened for six hours. Background requests may be blocked on this server. Resume to continue from the same point.', 'alastor' ), time() - self::STALE ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** One process at a time for a kind of job, whatever the isolation level of the database is. */
	private static function exclusive( string $type, callable $code ): mixed {
		return Db::locked( 'job|' . $type, $code );
	}

	/** False when the next slice should wait a little. */
	private static function work( Job $job, string $token, JobHandler $handler, Budget $budget ): bool {
		$checkpoint = $job->checkpoint;
		$attempts   = $job->attempts;
		try {
			if ( null === $checkpoint ) {
				if ( 'queued' === $job->state && ! self::move( $job->id, $token, 'queued', 'running', [ 'started_at' => time() ] ) ) {
					self::release( $job->id, $token );
					return true;
				}
				$job->state = 'running';
				$checkpoint = $handler->start( $job );
				if ( ! self::save( $job, $token, [ 'checkpoint' => Db::encode( $checkpoint ) ] ) ) {
					return true; // The lock ran out and another process took over.
				}
				Audit::log( 'job.started', $job->type, 'success', [ 'job_id' => $job->id ] );
			} elseif ( 'queued' === $job->state ) {
				self::move( $job->id, $token, 'queued', 'running' );
			}
			do {
				$result           = $handler->step( $job, $checkpoint, $budget );
				$checkpoint       = $result->checkpoint;
				$job->checkpoint  = $checkpoint;
				$job->done        = $result->done ?? ( $result->finished ? $job->total : null ) ?? $job->done;
				$job->total       = $result->finished ? $job->total : $result->total;
				$job->phase       = $result->phase ?? $job->phase;
				$job->warnings    = array_slice( array_merge( $job->warnings, array_map( static fn( $w ) => Db::text( Redact::text( (string) $w ), 500 ), $result->warnings ) ), 0, 200 );
				$attempts         = $result->finished ? $attempts : 0; // finish() still follows; its failures have to add up.
				if ( ! self::save( $job, $token, [
					'checkpoint' => Db::encode( $checkpoint ),
					'done'       => $job->done,
					'total'      => $job->total,
					'phase'      => Db::text( $job->phase, 190 ),
					'warnings'   => Db::encode( $job->warnings ),
					'attempts'   => $attempts,
				] ) ) {
					return true; // The lock ran out and another process took over.
				}
				$state = self::state( $job->id );
				if ( 'cancelling' === $state ) {
					self::end( $job, $token, 'cancelled', $handler );
					return true;
				}
				if ( 'running' !== $state ) {
					break;
				}
				if ( $result->finished ) {
					$job->summary = $handler->finish( $job, $checkpoint );
					self::end( $job, $token, $job->warnings ? 'completed_with_warnings' : 'completed', $handler );
					return true;
				}
			} while ( $budget->ok() );
			self::release( $job->id, $token );
			return true;
		} catch ( \Throwable $e ) {
			ErrorLog::add( 'job ' . $job->type, $e );
			if ( $attempts + 1 >= self::TRIES ) {
				self::end( $job, $token, 'failed', $handler, Redact::paths( $e->getMessage() ) );
			} else {
				self::save( $job, $token, [ 'attempts' => $attempts + 1, 'lock_token' => '', 'lock_until' => 0 ] );
			}
			return false;
		}
	}

	private static function end( Job $job, string $token, string $state, ?JobHandler $handler, string $error = '' ): void {
		if ( 'cancelled' === $state && $handler instanceof JobCleanup && null !== $job->checkpoint ) {
			Plugin::guard( 'cleanup ' . $job->type, static fn() => $handler->cleanup( $job, $job->checkpoint ), null );
		}
		$saved = self::save( $job, $token, [
			'state'       => $state,
			'summary'     => Db::encode( $job->summary ),
			'error'       => Db::text( $error, 1000 ),
			'finished_at' => time(),
			'lock_token'  => '',
			'lock_until'  => 0,
			'attempts'    => 0,
		] + ( in_array( $state, [ 'failed' ], true ) ? [] : [ 'checkpoint' => null ] ) );
		if ( ! $saved ) {
			return;
		}
		$failed = 'failed' === $state;
		Audit::log( 'job.' . $state, $job->type, $failed ? 'failed' : 'success', array_filter( [ 'job_id' => $job->id, 'error' => $error, 'warnings' => count( $job->warnings ) ] ), $failed ? 'warning' : 'info' );
		do_action( 'alastor_job_finished', self::get( $job->id ) );
	}

	/** Writes only while this process still holds the lock. */
	private static function save( Job $job, string $token, array $data ): bool {
		global $wpdb;
		$now   = time();
		$data += [ 'lock_until' => $now + self::LOCK ];
		$data['heartbeat_at'] = $now;
		$sets  = [];
		$vals  = [];
		foreach ( $data as $k => $v ) {
			if ( null === $v ) {
				$sets[] = "$k = NULL";
			} else {
				$sets[] = "$k = " . ( is_int( $v ) ? '%d' : '%s' );
				$vals[] = $v;
			}
		}
		$vals[] = $job->id;
		$vals[] = $token;
		$t      = Db::table( 'jobs' );
		$done   = $wpdb->query( $wpdb->prepare( "UPDATE $t SET " . implode( ', ', $sets ) . ' WHERE id = %d AND lock_token = %s', $vals ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		if ( false === $done ) {
			throw new \RuntimeException( 'The job could not be saved: ' . $wpdb->last_error );
		}
		// Zero rows can also mean that nothing changed within the same second.
		return $done > 0 || (string) $wpdb->get_var( $wpdb->prepare( "SELECT lock_token FROM $t WHERE id = %d", $job->id ) ) === $token; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	private static function move( int $id, string $token, string $from, string $to, array $data = [] ): bool {
		global $wpdb;
		return (bool) $wpdb->update( Db::table( 'jobs' ), [ 'state' => $to ] + $data, [ 'id' => $id, 'lock_token' => $token, 'state' => $from ] );
	}

	private static function release( int $id, string $token ): void {
		global $wpdb;
		$wpdb->update( Db::table( 'jobs' ), [ 'lock_token' => '', 'lock_until' => 0 ], [ 'id' => $id, 'lock_token' => $token ] );
	}

	private static function state( int $id ): string {
		global $wpdb;
		return (string) $wpdb->get_var( $wpdb->prepare( 'SELECT state FROM ' . Db::table( 'jobs' ) . ' WHERE id = %d', $id ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	private static function locked_elsewhere( int $id ): bool {
		global $wpdb;
		return (bool) $wpdb->get_var( $wpdb->prepare( 'SELECT 1 FROM ' . Db::table( 'jobs' ) . " WHERE id = %d AND lock_token <> '' AND lock_until >= %d", $id, time() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	private static function control( int $id, array $from, string $to, string $event, array $data = [] ): bool|\WP_Error {
		global $wpdb;
		$job = self::get( $id );
		if ( ! $job ) {
			return new \WP_Error( 'alastor_not_found', __( 'This job no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		foreach ( in_array( $job->state, $from, true ) ? $from : [] as $state ) {
			if ( $wpdb->update( Db::table( 'jobs' ), [ 'state' => $to, 'heartbeat_at' => time() ] + $data, [ 'id' => $id, 'state' => $state ] ) ) {
				Audit::log( $event, $job->type, 'success', [ 'job_id' => $id ] );
				return true;
			}
		}
		/* translators: %s: state of the job, for example "completed". */
		return new \WP_Error( 'alastor_job_state', sprintf( __( 'Not possible: the job is %s.', 'alastor' ), str_replace( '_', ' ', $job->state ) ), [ 'status' => 409 ] );
	}

	/** @return Job[] */
	private static function select( string $where, array $vals, int $limit ): array {
		global $wpdb;
		$vals[] = max( 1, min( 500, $limit ) );
		$rows   = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'jobs' ) . " WHERE $where ORDER BY id DESC LIMIT %d", $vals ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return array_map( [ Job::class, 'from_row' ], (array) $rows );
	}

	private static function ensure_cron(): void {
		if ( ! wp_next_scheduled( self::HOOK ) ) {
			wp_schedule_single_event( time() + 30, self::HOOK );
		}
	}

	/** Makes sure the next slice happens without a browser. */
	private static function kick( int $id ): void {
		self::ensure_cron();
		if ( ! self::$kick ) {
			add_action( 'shutdown', [ self::class, 'send_kicks' ], 100 );
		}
		self::$kick[ $id ] = true;
	}

	/** @internal */
	public static function send_kicks(): void {
		$ids        = array_keys( self::$kick );
		self::$kick = [];
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return;
		}
		if ( function_exists( 'fastcgi_finish_request' ) ) {
			fastcgi_finish_request();
		}
		foreach ( $ids as $id ) {
			if ( in_array( self::state( $id ), self::RUN, true ) ) {
				wp_remote_post( admin_url( 'admin-ajax.php' ), self::loopback_args( $id ) + [ 'blocking' => false, 'timeout' => 0.5 ] );
			}
		}
	}
}
