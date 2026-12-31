<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Ip;
use Alastor\Core\Jetpack;
use Alastor\Core\Recovery;

defined( 'ABSPATH' ) || exit;

/**
 * Temporary bans and the counters behind them.
 */
final class Bans {

	/** Autoloaded: the end of the longest ban. Without one, no request asks the database. */
	private const LAST = 'alastor_fw_ban_until';

	/** @return array|null The active ban of an address. */
	public static function find( string $ip ): ?array {
		global $wpdb;
		if ( '' === $ip || (int) get_option( self::LAST, 0 ) <= time() ) {
			return null;
		}
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'fw_bans' ) . ' WHERE ip = %s AND until > %d', $ip, time() ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::row( $row ) : null;
	}

	/**
	 * Bans an address for a while. Addresses of administrators, private ones and
	 * a proxy that is not set up are never banned, and automatic bans leave out
	 * the ranges of Jetpack while it is connected.
	 */
	public static function add( string $ip, string $reason, int $seconds, string $rule = '', string $source = 'automatic' ): bool {
		global $wpdb;
		$ip = Ip::normalize( $ip );
		if ( '' === $ip || Recovery::protects_ip( $ip ) || 'allow' === Lists::find( $ip ) || ( 'automatic' === $source && ( ! Ip::is_public( $ip ) || Proxy::unclear() || Ip::normalize( (string) ( $_SERVER['SERVER_ADDR'] ?? '' ) ) === $ip || Jetpack::protects_ip( $ip ) ) ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			return false;
		}
		$table = Db::table( 'fw_bans' );
		$old   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $table WHERE ip = %s", $ip ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$times = $old && $old['created_at'] > time() - WEEK_IN_SECONDS ? (int) $old['times'] + 1 : 1;
		if ( 'automatic' === $source ) {
			$seconds = min( DAY_IN_SECONDS, $seconds * 2 ** min( 8, $times - 1 ) );
		}
		$until = time() + max( 60, $seconds );
		$ok    = $wpdb->query( $wpdb->prepare( "INSERT INTO $table (ip, reason, rule_id, source, times, created_at, until) VALUES (%s, %s, %s, %s, %d, %d, %d) ON DUPLICATE KEY UPDATE reason = VALUES(reason), rule_id = VALUES(rule_id), source = VALUES(source), times = VALUES(times), created_at = VALUES(created_at), until = GREATEST(until, VALUES(until))", $ip, Db::text( $reason, 250 ), $rule, $source, $times, time(), $until ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( false === $ok ) {
			return false;
		}
		if ( $until > (int) get_option( self::LAST, 0 ) ) {
			update_option( self::LAST, $until, true );
		}
		Audit::log( 'firewall.ip_banned', $ip, 'blocked', [ 'reason' => $reason, 'until' => $until, 'times' => $times, 'source' => $source ], 'notice' );
		do_action( 'alastor_ip_banned', $ip, $reason, $until );
		if ( $times >= 3 && 'automatic' === $source ) {
			self::report( $ip, $times, $reason );
		}
		return true;
	}

	private static function report( string $ip, int $times, string $reason ): void {
		Findings::upsert( [
			'module'         => 'firewall',
			'type'           => 'firewall.repeated_attacks',
			'rule_id'        => 'AL-FW-REPEAT',
			'rule_version'   => '1',
			/* translators: %s: IP address. */
			'title'          => sprintf( __( '%s keeps attacking this site', 'alastor' ), $ip ),
			'severity'       => 'low',
			'confidence'     => 'high',
			'method'         => 'behaviour',
			'object_type'    => 'request',
			'object'         => $ip,
			/* translators: 1: number of bans, 2: reason of the last one. */
			'reason'         => sprintf( __( 'This address was banned %1$d times within a week. Last reason: %2$s', 'alastor' ), $times, $reason ),
			'evidence'       => [ 'ip' => $ip, 'bans' => $times ],
			'recommendation' => __( 'The bans work, so nothing is urgent. You can block the address for longer.', 'alastor' ),
			'limitation'     => __( 'An address can belong to many people, and attackers change theirs.', 'alastor' ),
			'actions'        => [ 'firewall_block_ip' ],
		] );
	}

	/** @return array[] */
	public static function active( int $limit = 500 ): array {
		global $wpdb;
		return array_map( [ self::class, 'row' ], (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'fw_bans' ) . ' WHERE until > %d ORDER BY created_at DESC LIMIT %d', time(), $limit ), ARRAY_A ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function count(): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Db::table( 'fw_bans' ) . ' WHERE until > %d', time() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function get( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'fw_bans' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::row( $row ) : null;
	}

	/** Lifts the ban of one address, or all with ''. */
	public static function lift( string $ip = '' ): void {
		global $wpdb;
		do_action( 'alastor_ip_unbanned', $ip );
		$bans = Db::table( 'fw_bans' );
		$hits = Db::table( 'fw_hits' );
		if ( '' === $ip ) {
			$wpdb->query( "DELETE FROM $bans" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$wpdb->query( "DELETE FROM $hits" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			delete_option( self::LAST );
			return;
		}
		$wpdb->query( $wpdb->prepare( "DELETE FROM $bans WHERE ip = %s", $ip ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		foreach ( [ 'strike', 'rate', 'probe' ] as $name ) {
			$wpdb->query( $wpdb->prepare( "DELETE FROM $hits WHERE k = %s", md5( $name . '|' . $ip ) ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
	}

	/** Adds one to a counter and returns its value in the current window. */
	public static function hit( string $name, string $what, int $window ): int {
		global $wpdb;
		$table = Db::table( 'fw_hits' );
		$now   = time();
		$rows  = $wpdb->query( $wpdb->prepare( "INSERT INTO $table (k, n, until) VALUES (%s, 1, %d) ON DUPLICATE KEY UPDATE n = LAST_INSERT_ID(IF(until <= %d, 1, n + 1)), until = IF(until <= %d, VALUES(until), until)", md5( $name . '|' . $what ), $now + $window, $now, $now ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return 1 === $rows ? 1 : (int) $wpdb->insert_id;
	}

	public static function clean(): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'fw_hits' ) . ' WHERE until < %d', time() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'fw_bans' ) . ' WHERE until < %d AND created_at < %d', time(), time() - WEEK_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	private static function row( array $r ): array {
		foreach ( [ 'id', 'times', 'created_at', 'until' ] as $k ) {
			$r[ $k ] = (int) $r[ $k ];
		}
		return $r;
	}
}
