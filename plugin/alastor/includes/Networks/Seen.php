<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Networks;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Db;

defined( 'ABSPATH' ) || exit;

/** Groups the addresses of the sign-in log by network, so the owner can see which ones matter here. */
final class Seen {

	/** At most this many addresses are looked up for one answer. */
	private const MAX = 2000;

	/** Networks of failed and successful sign-ins, the ones with most failures first. */
	public static function top( int $days = 30, int $limit = 25 ): array {
		$out = [];
		foreach ( self::rows( $days ) as $row ) {
			$asn = Data::asn( $row['ip'] );
			if ( ! $asn ) {
				continue;
			}
			$out[ $asn ] ??= [ 'asn' => $asn, 'failed' => 0, 'signed_in' => 0, 'addresses' => 0 ];
			$out[ $asn ]['failed']    += (int) $row['failed'];
			$out[ $asn ]['signed_in'] += (int) $row['good'];
			++$out[ $asn ]['addresses'];
		}
		usort( $out, static fn( $a, $b ) => [ $b['failed'], $b['addresses'] ] <=> [ $a['failed'], $a['addresses'] ] );
		return array_map( static fn( $r ) => $r + [ 'name' => Data::name( $r['asn'] ), 'country' => Data::get( $r['asn'] )['country'] ?? '' ], array_slice( $out, 0, $limit ) );
	}

	/** Names of the accounts that signed in from a network. */
	public static function accounts( int $asn, int $days = 30 ): array {
		global $wpdb;
		$rows = self::table() ? $wpdb->get_results( $wpdb->prepare( 'SELECT DISTINCT user_id, ip FROM ' . Db::table( 'login_log' ) . " WHERE result = 'success' AND user_id > 0 AND created_at > %d ORDER BY id DESC LIMIT %d", time() - $days * DAY_IN_SECONDS, self::MAX ), ARRAY_A ) : []; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$ids  = [];
		foreach ( $rows ?: [] as $row ) {
			if ( ! isset( $ids[ $row['user_id'] ] ) && Data::asn( $row['ip'] ) === $asn ) {
				$ids[ $row['user_id'] ] = get_userdata( (int) $row['user_id'] )->user_login ?? '';
			}
		}
		return array_values( array_filter( $ids ) );
	}

	private static function rows( int $days ): array {
		global $wpdb;
		return self::table() ? (array) $wpdb->get_results( $wpdb->prepare( 'SELECT ip, SUM(result <> %s) failed, SUM(result = %s) good FROM ' . Db::table( 'login_log' ) . " WHERE created_at > %d AND ip <> '' GROUP BY ip ORDER BY failed DESC LIMIT %d", 'success', 'success', time() - $days * DAY_IN_SECONDS, self::MAX ), ARRAY_A ) : []; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	private static function table(): bool {
		return class_exists( \Alastor\Login\Store::class );
	}
}
