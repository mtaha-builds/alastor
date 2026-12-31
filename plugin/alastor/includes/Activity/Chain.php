<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Activity;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Crypto;
use Alastor\Core\Db;
use Alastor\Core\Jobs;
use Alastor\Core\Privacy;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Seals the log. Each entry gets a keyed digest, and each link holds the hash
 * of the one before it. The key comes from a stored random key plus the salts
 * in wp-config.php, so database access alone is not enough to forge a link.
 *
 * What it cannot show: a complete rollback to an older database copy, or a
 * change by someone who can also read wp-config.php.
 */
final class Chain {

	private const HEAD  = 'alastor_chain_head';   // Newest link, so entries cut off at the end are noticed.
	private const START = 'alastor_chain_start';  // Where the chain begins after old entries were removed.
	private const FIRST = '0000000000000000000000000000000000000000000000000000000000000000';

	private static bool $due = false;

	public static function hooks(): void {
		if ( ! Settings::get( 'activity.chain' ) ) {
			return;
		}
		add_action( 'alastor_event', static function (): void {
			if ( ! self::$due ) {
				self::$due = true;
				add_action( 'shutdown', static fn() => self::seal(), 1000 );
			}
		} );
		// After the core removed entries that are older than the retention time.
		add_action( 'alastor_core_daily', [ self::class, 'trim' ], 30 );
		// The core eraser clears names and addresses. The seal must learn about it.
		add_filter( 'wp_privacy_personal_data_erasers', static function ( array $list ): array {
			if ( isset( $list['alastor'] ) ) {
				$list['alastor']['callback'] = [ self::class, 'erase' ];
			}
			return $list;
		}, 20 );
	}

	/** Adds links for entries that have none. Safe to call from several requests at once. */
	public static function seal( int $max = 500 ): int {
		global $wpdb;
		if ( ! self::lock() ) {
			return 0;
		}
		$c    = Db::table( 'event_chain' );
		$e    = Db::table( 'events' );
		$done = 0;
		try {
			$last = $wpdb->get_row( "SELECT seq, hash FROM $c ORDER BY seq DESC LIMIT 1", ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$head = self::head();
			if ( ! $last && $head && $head['seq'] > self::start()['seq'] ) {
				return 0; // All links are gone although there were some. The check reports that; do not cover it up.
			}
			$prev  = $last['hash'] ?? self::start()['hash'];
			$floor = (int) self::start()['event_id'];
			$rows  = (array) $wpdb->get_results( $wpdb->prepare( "SELECT e.* FROM $e e LEFT JOIN $c c ON c.event_id = e.id WHERE c.seq IS NULL AND e.id > %d ORDER BY e.id LIMIT %d", $floor, $max ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$kid   = self::kid();
			$seq   = 0;
			foreach ( $rows as $row ) {
				$digest = self::digest( $row );
				$hash   = self::link( $prev, $digest, (int) $row['id'], (int) $row['created_at'], $kid );
				if ( ! $wpdb->insert( $c, [ 'event_id' => $row['id'], 'created_at' => $row['created_at'], 'kid' => $kid, 'digest' => $digest, 'hash' => $hash ] ) ) {
					break;
				}
				$seq  = (int) $wpdb->insert_id;
				$prev = $hash;
				++$done;
			}
			if ( $seq ) {
				update_option( self::HEAD, self::signed( [ 'seq' => $seq, 'hash' => $prev, 'at' => time() ] ), false );
			}
		} finally {
			self::unlock();
		}
		return $done;
	}

	/** Drops links whose entries were removed because of their age, and remembers where the chain now starts. */
	public static function trim(): void {
		self::cut( time() - DAY_IN_SECONDS * (int) Settings::get( 'general.event_retention_days', 90 ) );
	}

	/** Deletes entries older than a moment on request of the owner, with their links. */
	public static function delete_before( int $time ): int {
		global $wpdb;
		self::seal( 20000 );
		$n = (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'events' ) . ' WHERE created_at < %d', $time ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		self::cut( $time );
		return $n;
	}

	private static function cut( int $before ): void {
		global $wpdb;
		if ( ! self::lock() ) {
			return;
		}
		$c = Db::table( 'event_chain' );
		$e = Db::table( 'events' );
		try {
			// The first link to keep: the oldest one whose entry is newer than the limit, or still there.
			$keep = $wpdb->get_row( $wpdb->prepare( "SELECT c.seq FROM $c c LEFT JOIN $e e ON e.id = c.event_id WHERE c.created_at >= %d OR e.id IS NOT NULL ORDER BY c.seq LIMIT 1", $before ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$last = $wpdb->get_row( $keep // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				? $wpdb->prepare( "SELECT * FROM $c WHERE seq < %d ORDER BY seq DESC LIMIT 1", $keep['seq'] ) // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				: "SELECT * FROM $c ORDER BY seq DESC LIMIT 1", ARRAY_A ); // phpcs:ignore
			if ( ! $last ) {
				return;
			}
			$start = self::start();
			$n     = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $c WHERE seq <= %d", $last['seq'] ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			update_option( self::START, self::signed( [ 'seq' => (int) $last['seq'], 'hash' => $last['hash'], 'event_id' => max( (int) $last['event_id'], $start['event_id'] ), 'removed' => $start['removed'] + $n, 'at' => time() ] ), false );
			$wpdb->query( $wpdb->prepare( "DELETE FROM $c WHERE seq <= %d", $last['seq'] ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			if ( ! $keep ) {
				update_option( self::HEAD, self::signed( [ 'seq' => (int) $last['seq'], 'hash' => $last['hash'], 'at' => time(), 'empty' => 1 ] ), false );
			}
		} finally {
			self::unlock();
		}
	}

	/** WordPress eraser: clears name and address, and signs that this change was made on purpose. */
	public static function erase( string $email, int $page = 1 ): array {
		$user = get_user_by( 'email', $email );
		$ids  = [];
		if ( $user ) {
			self::seal( 20000 );
			$ids = array_values( array_filter( Privacy::ids( $user ), [ self::class, 'intact' ] ) ); // An altered entry must not become valid this way.
		}
		$result = Privacy::erase( $email, $page );
		foreach ( $ids as $id ) {
			self::resign( $id );
		}
		return $result;
	}

	/** Starts a new seal over the entries as they are now. What was broken before can no longer be shown. */
	public static function restart(): void {
		global $wpdb;
		if ( self::lock() ) {
			$last = (int) $wpdb->get_var( 'SELECT MAX(seq) FROM ' . Db::table( 'event_chain' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$wpdb->query( 'DELETE FROM ' . Db::table( 'event_chain' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			delete_option( self::HEAD );
			update_option( self::START, self::signed( [ 'seq' => $last, 'hash' => self::FIRST, 'event_id' => 0, 'removed' => 0, 'at' => time() ] ), false );
			self::seal( 100000 ); // Still under the lock, so no other request can add the first link.
			self::unlock();
		}
	}

	/** True when the entry still matches its link. */
	public static function intact( int $id ): bool {
		global $wpdb;
		$row  = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'events' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$link = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'event_chain' ) . ' WHERE event_id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row && $link && self::content_ok( $row, $link );
	}

	private static function resign( int $id ): void {
		global $wpdb;
		$row  = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'events' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$link = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'event_chain' ) . ' WHERE event_id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( $row && $link && $link['kid'] === self::kid() ) {
			$now = self::digest( $row );
			$wpdb->update( Db::table( 'event_chain' ), [ 'erased' => $now, 'erased_sig' => self::erased_sig( $link, $now ) ], [ 'seq' => $link['seq'] ] );
		}
	}

	/**
	 * Checks a run of links. State in, state out, so a job can stop and go on.
	 *
	 * @param array $s seq, hash (of the link before), checked, erased, unverifiable, changed[], missing[], relinked.
	 */
	public static function verify( array $s, int $limit = 500 ): array {
		global $wpdb;
		$c    = Db::table( 'event_chain' );
		$e    = Db::table( 'events' );
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $c WHERE seq > %d ORDER BY seq LIMIT %d", $s['seq'], $limit ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( ! $rows ) {
			return [ 'end' => true ] + $s;
		}
		$ids    = implode( ',', array_map( static fn( $r ) => (int) $r['event_id'], $rows ) );
		$events = array_column( (array) $wpdb->get_results( "SELECT * FROM $e WHERE id IN ($ids)", ARRAY_A ), null, 'id' ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$kid    = self::kid();
		$limit_age = time() - DAY_IN_SECONDS * (int) Settings::get( 'general.event_retention_days', 90 );
		foreach ( $rows as $link ) {
			++$s['checked'];
			if ( $link['kid'] !== $kid ) {
				++$s['unverifiable']; // Sealed before the WordPress keys changed.
			} else {
				if ( ! hash_equals( self::link( $s['hash'], $link['digest'], (int) $link['event_id'], (int) $link['created_at'], $kid ), $link['hash'] ) ) {
					++$s['relinked'];
					$s['link_at'] ??= (int) $link['event_id'];
				}
				$row = $events[ $link['event_id'] ] ?? null;
				if ( ! $row ) {
					if ( (int) $link['created_at'] >= $limit_age ) {
						$s['missing'][] = (int) $link['event_id'];
					}
				} elseif ( ! self::content_ok( $row, $link ) ) {
					$s['changed'][] = (int) $link['event_id'];
				} elseif ( '' !== trim( $link['erased'] ) ) {
					++$s['erased'];
				}
				foreach ( [ 'missing', 'changed' ] as $k ) {
					$s[ $k . '_count' ] = ( $s[ $k . '_count' ] ?? 0 ) + max( 0, count( $s[ $k ] ) - 50 );
					$s[ $k ]            = array_slice( $s[ $k ], 0, 50 );
				}
			}
			$s['hash'] = $link['hash'];
			$s['seq']  = (int) $link['seq'];
		}
		return $s;
	}

	/** First state for verify(). */
	public static function begin(): array {
		$start = self::start();
		return [ 'seq' => $start['seq'], 'hash' => $start['hash'], 'checked' => 0, 'erased' => 0, 'unverifiable' => 0, 'relinked' => 0, 'changed' => [], 'missing' => [], 'changed_count' => 0, 'missing_count' => 0, 'cut' => false ];
	}

	/** The last step: does the chain end where it ended when the newest link was written? */
	public static function check_end( array $s ): array {
		$raw  = self::stored( self::HEAD );
		$head = self::head();
		if ( is_array( $raw ) && ! $head && ( $raw['kid'] ?? '' ) === self::kid() ) {
			$s['cut'] = true; // The stored end was changed.
		} elseif ( $head && $head['seq'] > $s['seq'] ) {
			$s['cut'] = true;
		}
		return $s;
	}

	public static function links(): int {
		global $wpdb;
		return (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Db::table( 'event_chain' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** For the screen. */
	public static function status(): array {
		$job = Jobs::last_completed( CheckJob::TYPE );
		return [
			'enabled'    => (bool) Settings::get( 'activity.chain' ),
			'sealed'     => self::links(),
			'removed'    => self::start()['removed'],
			'last_check' => $job ? [ 'at' => $job->finished_at ] + $job->summary + [ 'broken' => false, 'text' => '' ] : null,
		];
	}

	/** For one entry: sealed, erased, changed, waiting, unverifiable or off. */
	public static function state_of( array $row ): array {
		global $wpdb;
		$link = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'event_chain' ) . ' WHERE event_id = %d', $row['id'] ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( ! $link ) {
			return [ 'state' => Settings::get( 'activity.chain' ) ? 'waiting' : 'off' ];
		}
		$state = $link['kid'] !== self::kid() ? 'unverifiable' : ( ! self::content_ok( $row, $link ) ? 'changed' : ( '' !== trim( $link['erased'] ) ? 'erased' : 'sealed' ) );
		return [ 'state' => $state, 'seq' => (int) $link['seq'], 'hash' => $link['hash'] ];
	}

	private static function content_ok( array $row, array $link ): bool {
		$now = self::digest( $row );
		return hash_equals( $link['digest'], $now )
			|| ( '' !== trim( $link['erased'] ) && hash_equals( $link['erased'], $now ) && hash_equals( self::erased_sig( $link, $now ), $link['erased_sig'] ) );
	}

	/** "notify" is left out: the core changes it after a message was sent. */
	private static function digest( array $row ): string {
		$parts = [];
		foreach ( [ 'id', 'created_at', 'level', 'action', 'object', 'outcome', 'actor_id', 'actor_label', 'ip', 'source', 'context' ] as $k ) {
			$v       = (string) ( $row[ $k ] ?? '' );
			$parts[] = strlen( $v ) . ':' . $v;
		}
		return Crypto::hmac( implode( '|', $parts ), 'activity-entry' );
	}

	private static function link( string $prev, string $digest, int $id, int $time, string $kid ): string {
		return Crypto::hmac( "$prev|$digest|$id|$time|$kid", 'activity-link' );
	}

	private static function erased_sig( array $link, string $now ): string {
		return Crypto::hmac( $link['seq'] . '|' . $link['digest'] . '|' . $now, 'activity-erased' );
	}

	/** Changes when the WordPress salts change. */
	private static function kid(): string {
		return substr( Crypto::hmac( 'key id', 'activity-kid' ), 0, 12 );
	}

	private static function signed( array $data ): array {
		$data['kid'] = self::kid();
		ksort( $data );
		$data['sig'] = Crypto::hmac( (string) wp_json_encode( $data ), 'activity-anchor' );
		return $data;
	}

	/** Straight from the database: another request may have moved the ends of the chain since this one started. */
	private static function stored( string $option ): ?array {
		global $wpdb;
		$raw  = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $option ) );
		$data = is_string( $raw ) ? @unserialize( $raw, [ 'allowed_classes' => false ] ) : null; // phpcs:ignore -- own option, no objects.
		return is_array( $data ) ? $data : null;
	}

	private static function read( string $option ): ?array {
		$data = self::stored( $option );
		if ( ! isset( $data['sig'] ) ) {
			return null;
		}
		$sig = (string) $data['sig'];
		unset( $data['sig'] );
		ksort( $data );
		return hash_equals( Crypto::hmac( (string) wp_json_encode( $data ), 'activity-anchor' ), $sig ) ? $data : null;
	}

	private static function head(): ?array {
		return self::read( self::HEAD );
	}

	private static function start(): array {
		return ( self::read( self::START ) ?? [] ) + [ 'seq' => 0, 'hash' => self::FIRST, 'event_id' => 0, 'removed' => 0 ];
	}

	private static function lock(): bool {
		global $wpdb;
		return '1' === (string) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 2)', self::lock_name() ) );
	}

	private static function unlock(): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', self::lock_name() ) );
	}

	private static function lock_name(): string {
		global $wpdb;
		return 'alastor_chain_' . substr( md5( DB_NAME . $wpdb->prefix ), 0, 16 );
	}
}
