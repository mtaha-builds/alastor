<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SessionGuard;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Crypto;
use Alastor\Core\Db;

defined( 'ABSPATH' ) || exit;

/**
 * One row for each watched session, and the record of what was noticed. The row
 * is found by a keyed hash, the same one that names a session under Login security.
 */
final class Store {

	private const BROWSERS = 5;
	private const PLACES   = 8;
	private const MAX_LOG  = 50000;
	public const OUTCOMES  = [ 'noted', 'would_ask', 'asked', 'confirmed', 'wrong', 'ended', 'would_confirm', 'held' ];

	public static function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_session_guard (
  id char(24) NOT NULL DEFAULT '',
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  state longtext NOT NULL,
  print char(40) NOT NULL DEFAULT '',
  ip varchar(45) NOT NULL DEFAULT '',
  paused_at bigint(20) unsigned NOT NULL DEFAULT 0,
  score tinyint(3) unsigned NOT NULL DEFAULT 0,
  reasons text NULL,
  fails int(10) unsigned NOT NULL DEFAULT 0,
  confirmed_at bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  seen_at bigint(20) unsigned NOT NULL DEFAULT 0,
  expires_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY user_id (user_id),
  KEY expires_at (expires_at)
) $charset;",
			"CREATE TABLE {$prefix}alastor_session_log (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  same char(40) NOT NULL DEFAULT '',
  session char(24) NOT NULL DEFAULT '',
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  name varchar(60) NOT NULL DEFAULT '',
  outcome varchar(15) NOT NULL DEFAULT '',
  what varchar(20) NOT NULL DEFAULT '',
  score tinyint(3) unsigned NOT NULL DEFAULT 0,
  reasons text NULL,
  browser varchar(80) NOT NULL DEFAULT '',
  ip varchar(45) NOT NULL DEFAULT '',
  country char(2) NOT NULL DEFAULT '',
  asn bigint(20) unsigned NOT NULL DEFAULT 0,
  hits int(10) unsigned NOT NULL DEFAULT 1,
  first_at bigint(20) unsigned NOT NULL DEFAULT 0,
  last_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY same (same),
  KEY last_at (last_at),
  KEY user_id (user_id),
  KEY outcome (outcome,last_at)
) $charset;",
		];
	}

	public static function id( int $user_id, string $token ): string {
		return self::named( $user_id, hash( 'sha256', $token ) );
	}

	/** $verifier: the form in which WordPress stores a token. */
	private static function named( int $user_id, string $verifier ): string {
		return substr( Crypto::hmac( $user_id . '|' . $verifier, 'session' ), 0, 24 );
	}

	public static function get( string $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'session_guard' ) . ' WHERE id = %s', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::typed( $row ) : null;
	}

	/** Stores a session as it looks now. */
	public static function bind( string $id, int $user_id, array $now, int $expires, array $keep = [] ): array {
		global $wpdb;
		$time = time();
		$row  = $keep + [
			'id'           => $id,
			'user_id'      => $user_id,
			'state'        => self::learn( [ 'browsers' => [], 'places' => [], 'mark' => $now['mark'], 'mark_seen' => false, 'last' => '' ], $now, $time ),
			'print'        => $now['print'],
			'ip'           => \Alastor\Core\Ip::client(),
			'paused_at'    => 0,
			'score'        => 0,
			'reasons'      => [],
			'fails'        => 0,
			'confirmed_at' => 0,
			'created_at'   => $time,
			'seen_at'      => $time,
			'expires_at'   => $expires,
		];
		$row['id'] = $id;
		$wpdb->replace( Db::table( 'session_guard' ), [ 'state' => (string) wp_json_encode( $row['state'] ), 'reasons' => (string) wp_json_encode( $row['reasons'] ) ] + $row ); // phpcs:ignore
		return $row;
	}

	/** Columns to change. "state" and "reasons" are given as arrays. */
	public static function update( string $id, array $new ): void {
		global $wpdb;
		foreach ( [ 'state', 'reasons' ] as $key ) {
			if ( isset( $new[ $key ] ) ) {
				$new[ $key ] = (string) wp_json_encode( $new[ $key ] );
			}
		}
		$wpdb->update( Db::table( 'session_guard' ), $new, [ 'id' => $id ] ); // phpcs:ignore
	}

	/** Counts a wrong answer in one statement and returns the new number. */
	public static function fail( string $id ): int {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'session_guard' ) . ' SET fails = fails + 1 WHERE id = %s', $id ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT fails FROM ' . Db::table( 'session_guard' ) . ' WHERE id = %s', $id ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** The browser, its mark and the place become known, and so do the places of the last ten minutes. */
	public static function accept( array $state, array $now, int $time, bool $trial = false ): array {
		foreach ( array_reverse( $state['places'] ) as $place ) {
			if ( ! $place['ok'] && $place['at'] >= $time - Score::PARALLEL ) {
				$state = self::visit( $state, $place, $place['at'], true, $trial );
			}
		}
		$state = self::learn( $state, $now, $time, $trial );
		if ( $trial ) {
			$state['mark_trial'] = $now['mark'];
		} elseif ( $state['mark'] !== $now['mark'] ) {
			$state['mark']      = $now['mark'];
			$state['mark_seen'] = false;
		}
		$state['moves'] = [];
		unset( $state['pending'] );
		return $state;
	}

	/** Adds the browser and the place to what is known. $trial marks entries that were only accepted while watching. */
	public static function learn( array $state, array $now, int $time, bool $trial = false ): array {
		return self::visit( self::browser( $state, $now['browser'], $trial ), $now['place'], $time, true, $trial );
	}

	/** Puts a browser first in the list. A newer version takes the place of the older one. Null: how it became known stays as it is. */
	public static function browser( array $state, array $new, ?bool $trial = null ): array {
		$rest = [];
		foreach ( $state['browsers'] as $b ) {
			if ( [ $b['family'], $b['system'], $b['brand'] ] === [ $new['family'], $new['system'], $new['brand'] ] ) {
				$trial = false !== $trial && ! empty( $b['trial'] ); // Known for good already; only its version changed.
			} else {
				$rest[] = $b;
			}
		}
		$state['browsers'] = array_slice( [ [ 'trial' => (bool) $trial ] + $new, ...$rest ], 0, self::BROWSERS );
		return $state;
	}

	/** Notes that the session was used in a place. $ok: the place counts as known from now on. */
	public static function visit( array $state, array $place, int $time, bool $ok = false, bool $trial = false ): array {
		$places = array_column( $state['places'], null, 'key' );
		$last   = $places[ $state['last'] ] ?? null;
		if ( $last && Score::abroad( $last, $place ) ) {
			$state['moves'] = array_slice( [ ...array_filter( $state['moves'] ?? [], static fn( $t ) => $t >= $time - Score::PARALLEL ), $time ], -6 );
		}
		$old = $places[ $place['key'] ] ?? [ 'ok' => false, 'trial' => false ];
		unset( $places[ $place['key'] ] );
		$new = [ 'at' => $time, 'ok' => $ok || $old['ok'], 'trial' => $ok && ! $trial ? false : ( $old['ok'] ? $old['trial'] : $trial ) ] + $place;
		array_unshift( $places, $new );
		$state['places'] = array_slice( array_values( $places ), 0, self::PLACES );
		// The place where the session began must not fall out of the list while others only passed by.
		if ( ! array_filter( $state['places'], static fn( $p ) => $p['ok'] ) ) {
			$known = array_values( array_filter( $places, static fn( $p ) => $p['ok'] ) );
			if ( $known ) {
				$state['places'][ self::PLACES - 1 ] = $known[0];
			}
		}
		$state['last'] = $place['key'];
		return $state;
	}

	/** Forgets what was accepted only while watching. */
	public static function without_trials( array $state ): array {
		unset( $state['mark_trial'] );
		$state['browsers'] = array_values( array_filter( $state['browsers'], static fn( $b ) => empty( $b['trial'] ) ) );
		$state['places']   = array_map( static fn( $p ) => empty( $p['trial'] ) ? $p : [ 'ok' => false, 'trial' => false ] + $p, $state['places'] );
		return $state;
	}

	public static function delete( string $id ): void {
		global $wpdb;
		$wpdb->delete( Db::table( 'session_guard' ), [ 'id' => $id ] ); // phpcs:ignore
	}

	public static function delete_user( int $user_id ): void {
		global $wpdb;
		$wpdb->delete( Db::table( 'session_guard' ), [ 'user_id' => $user_id ] ); // phpcs:ignore
	}

	/** Ends all pauses, or those of one user or address. What led to a pause is known from then on, so it does not start again. */
	public static function release( int $user_id = 0, string $ip = '' ): int {
		global $wpdb;
		$sql  = 'SELECT * FROM ' . Db::table( 'session_guard' ) . ' WHERE paused_at > 0';
		$vals = [];
		if ( $user_id ) {
			$sql   .= ' AND user_id = %d';
			$vals[] = $user_id;
		} elseif ( '' !== $ip ) {
			$sql   .= ' AND ip = %s';
			$vals[] = $ip;
		}
		$rows = array_map( [ self::class, 'typed' ], $wpdb->get_results( $vals ? $wpdb->prepare( $sql, $vals ) : $sql, ARRAY_A ) ?: [] ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		foreach ( $rows as $row ) {
			self::let_go( $row );
		}
		return count( $rows );
	}

	public static function let_go( array $row ): void {
		$seen  = $row['state']['pending'] ?? null;
		$state = self::without_trials( $row['state'] );
		self::update( $row['id'], [ 'state' => $seen ? self::accept( $state, $seen, time() ) : $state, 'reasons' => [], 'paused_at' => 0, 'fails' => 0, 'score' => 0 ] );
	}

	/** Watched sessions that have not expired, the last used first. */
	public static function sessions( int $limit = 200 ): array {
		global $wpdb;
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'session_guard' ) . ' WHERE expires_at > %d ORDER BY paused_at > 0 DESC, seen_at DESC LIMIT %d', time(), $limit ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return array_map( [ self::class, 'typed' ], $rows ?: [] );
	}

	public static function paused(): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Db::table( 'session_guard' ) . ' WHERE paused_at > 0 AND expires_at > %d', time() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	// The record.

	/** One row for each session, outcome, action, set of reasons and day, with a counter. */
	public static function log( string $session, \WP_User $user, string $outcome, array $now, int $score = 0, array $reasons = [], string $what = '' ): void {
		global $wpdb;
		$time = time();
		$same = sha1( implode( '|', [ gmdate( 'Ymd', $time ), $session, $outcome, $what, implode( ',', array_column( $reasons, 'code' ) ), $now['place']['key'] ] ) );
		$wpdb->query( $wpdb->prepare( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			'INSERT INTO ' . Db::table( 'session_log' ) . ' (same,session,user_id,name,outcome,what,score,reasons,browser,ip,country,asn,hits,first_at,last_at) VALUES (%s,%s,%d,%s,%s,%s,%d,%s,%s,%s,%s,%d,1,%d,%d) ON DUPLICATE KEY UPDATE hits=hits+1, last_at=VALUES(last_at), ip=VALUES(ip)', // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$same, $session, $user->ID, Db::text( $user->user_login, 60 ), $outcome, $what, $score, (string) wp_json_encode( $reasons ), Db::text( Signals::name( $now['browser'] ), 80 ), \Alastor\Core\Ip::client(), $now['place']['country'], $now['place']['asn'], $time, $time
		) );
	}

	/** @return array{items:array[],total:int} */
	public static function query( array $args ): array {
		global $wpdb;
		$table = Db::table( 'session_log' );
		$where = [ '1=1' ];
		$vals  = [];
		$want  = array_values( array_intersect( self::OUTCOMES, array_filter( (array) ( $args['outcome'] ?? [] ), 'is_string' ) ) );
		if ( $want ) {
			$where[] = 'outcome IN (' . implode( ',', array_fill( 0, count( $want ), '%s' ) ) . ')';
			$vals    = $want;
		}
		if ( '' !== (string) ( $args['search'] ?? '' ) ) {
			$like    = '%' . $wpdb->esc_like( (string) $args['search'] ) . '%';
			$where[] = '(name LIKE %s OR ip LIKE %s OR browser LIKE %s)';
			array_push( $vals, $like, $like, $like );
		}
		$where = implode( ' AND ', $where );
		$by    = in_array( $args['orderby'] ?? '', [ 'last_at', 'hits', 'score', 'name' ], true ) ? $args['orderby'] : 'last_at';
		$dir   = 'asc' === strtolower( (string) ( $args['order'] ?? '' ) ) ? 'ASC' : 'DESC';
		$per   = max( 1, min( 100, (int) ( $args['per_page'] ?? 25 ) ) );
		$from  = ( max( 1, (int) ( $args['page'] ?? 1 ) ) - 1 ) * $per;
		$count = "SELECT COUNT(*) FROM $table WHERE $where";
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $table WHERE $where ORDER BY $by $dir, id DESC LIMIT %d OFFSET %d", [ ...$vals, $per, $from ] ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		return [
			'items' => array_map( static function ( $r ) {
				unset( $r['same'] );
				foreach ( [ 'id', 'user_id', 'score', 'asn', 'hits', 'first_at', 'last_at' ] as $k ) {
					$r[ $k ] = (int) $r[ $k ];
				}
				$r['reasons'] = self::explain( (array) json_decode( (string) $r['reasons'], true ) );
				$r['network'] = $r['asn'] && class_exists( \Alastor\Networks\Data::class ) ? \Alastor\Networks\Data::label( $r['asn'] ) : '';
				return $r;
			}, $rows ?: [] ),
			'total' => (int) $wpdb->get_var( $vals ? $wpdb->prepare( $count, $vals ) : $count ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		];
	}

	/** Reasons with a sentence for each. */
	public static function explain( array $reasons ): array {
		return array_map( static fn( $r ) => [ 'code' => $r['code'], 'points' => $r['points'], 'text' => Score::text( $r ) ], $reasons );
	}

	/** Entries and different users for each outcome. @return array<string,array{times:int,users:int}> */
	public static function totals( int $since ): array {
		global $wpdb;
		$out = array_fill_keys( self::OUTCOMES, [ 'times' => 0, 'users' => 0 ] );
		foreach ( $wpdb->get_results( $wpdb->prepare( 'SELECT outcome, SUM(hits) times, COUNT(DISTINCT user_id) users FROM ' . Db::table( 'session_log' ) . ' WHERE last_at >= %d GROUP BY outcome', $since ), ARRAY_A ) ?: [] as $row ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$out[ $row['outcome'] ] = [ 'times' => (int) $row['times'], 'users' => (int) $row['users'] ];
		}
		return $out;
	}

	/** Time of the oldest entry or session, which is when watching began at the latest. */
	public static function first(): int {
		global $wpdb;
		return (int) $wpdb->get_var( 'SELECT MIN(t) FROM (SELECT MIN(first_at) t FROM ' . Db::table( 'session_log' ) . ' UNION ALL SELECT MIN(created_at) FROM ' . Db::table( 'session_guard' ) . ') x WHERE t IS NOT NULL' ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** False when the session has ended. A site that keeps its sessions elsewhere cannot tell, so they count as alive. */
	public static function alive( array $row ): bool {
		if ( class_exists( \Alastor\Login\Sessions::class ) && ! \Alastor\Login\Sessions::supported() ) {
			return true;
		}
		$all = get_user_meta( $row['user_id'], 'session_tokens', true );
		foreach ( is_array( $all ) ? array_keys( $all ) : [] as $verifier ) {
			if ( hash_equals( self::named( $row['user_id'], (string) $verifier ), $row['id'] ) ) {
				return true;
			}
		}
		return false;
	}

	public static function clear_log(): int {
		global $wpdb;
		return (int) $wpdb->query( 'DELETE FROM ' . Db::table( 'session_log' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function prune( int $days ): void {
		global $wpdb;
		$log = Db::table( 'session_log' );
		$wpdb->query( $wpdb->prepare( "DELETE FROM $log WHERE last_at < %d", time() - max( 1, $days ) * DAY_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$over = (int) $wpdb->get_var( "SELECT COUNT(*) FROM $log" ) - self::MAX_LOG; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( $over > 0 ) {
			$wpdb->query( $wpdb->prepare( "DELETE FROM $log ORDER BY last_at ASC LIMIT %d", $over ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'session_guard' ) . ' WHERE expires_at < %d', time() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	private static function typed( array $row ): array {
		foreach ( [ 'user_id', 'paused_at', 'score', 'fails', 'confirmed_at', 'created_at', 'seen_at', 'expires_at' ] as $key ) {
			$row[ $key ] = (int) $row[ $key ];
		}
		$state          = json_decode( (string) $row['state'], true );
		$row['state']   = ( is_array( $state ) ? $state : [] ) + [ 'browsers' => [], 'places' => [], 'mark' => '', 'mark_seen' => false, 'last' => '' ];
		$row['reasons'] = (array) json_decode( (string) $row['reasons'], true );
		return $row;
	}
}
