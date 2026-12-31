<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Login;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Db;

defined( 'ABSPATH' ) || exit;

/**
 * Sign-in log and known devices in the export and erase tools of WordPress.
 */
final class PersonalData {

	private const STEP = 200;

	public static function hooks(): void {
		add_filter( 'wp_privacy_personal_data_exporters', static function ( $list ) {
			$list['alastor-login'] = [ 'exporter_friendly_name' => __( 'ALASTOR sign-in log and devices', 'alastor' ), 'callback' => [ self::class, 'export' ] ];
			return $list;
		} );
		add_filter( 'wp_privacy_personal_data_erasers', static function ( $list ) {
			$list['alastor-login'] = [ 'eraser_friendly_name' => __( 'ALASTOR sign-in log and devices', 'alastor' ), 'callback' => [ self::class, 'erase' ] ];
			return $list;
		} );
	}

	public static function export( string $email, int $page = 1 ): array {
		global $wpdb;
		$user = get_user_by( 'email', $email );
		if ( ! $user ) {
			return [ 'data' => [], 'done' => true ];
		}
		$data = [];
		$row  = static fn( string $group, string $label, string $id, array $values ) => [
			'group_id'    => $group,
			'group_label' => $label,
			'item_id'     => $id,
			'data'        => array_map( static fn( $name, $value ) => [ 'name' => $name, 'value' => (string) $value ], array_keys( $values ), $values ),
		];
		$rows = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'login_log' ) . ' WHERE user_id = %d ORDER BY id LIMIT %d OFFSET %d', $user->ID, self::STEP, ( max( 1, $page ) - 1 ) * self::STEP ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		foreach ( $rows as $r ) {
			$data[] = $row( 'alastor-logins', __( 'Sign-in log', 'alastor' ), 'alastor-login-' . $r['id'], [
				__( 'Time', 'alastor' )       => gmdate( 'c', (int) $r['created_at'] ),
				__( 'User name', 'alastor' )  => $r['name'],
				__( 'IP address', 'alastor' ) => $r['ip'],
				__( 'Browser', 'alastor' )    => $r['agent'],
				__( 'Result', 'alastor' )     => $r['result'] . ', ' . Store::reason( $r['reason'] ),
			] );
		}
		foreach ( 1 === $page ? Devices::all( $user->ID ) : [] as $i => $d ) {
			$data[] = $row( 'alastor-devices', __( 'Known devices', 'alastor' ), 'alastor-device-' . $i, [
				__( 'Device', 'alastor' )     => $d['name'],
				__( 'IP address', 'alastor' ) => $d['ip'],
				__( 'First used', 'alastor' ) => gmdate( 'c', (int) $d['first'] ),
				__( 'Last used', 'alastor' )  => gmdate( 'c', (int) $d['last'] ),
			] );
		}
		return [ 'data' => $data, 'done' => count( $rows ) < self::STEP ];
	}

	/** The time and the result of a sign-in stay for the statistics, without anything that points to the person. */
	public static function erase( string $email, int $page = 1 ): array {
		global $wpdb;
		$user = get_user_by( 'email', $email );
		if ( ! $user ) {
			return [ 'items_removed' => false, 'items_retained' => false, 'messages' => [], 'done' => true ];
		}
		$n       = (int) $wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'login_log' ) . " SET name = '', user_id = 0, ip = '', agent = '' WHERE user_id = %d", $user->ID ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$devices = count( Devices::all( $user->ID ) );
		Devices::forget( $user->ID );
		// A lock that is in force stays, or an erasure would let an attacker go on.
		$locks = (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'login_locks' ) . ' WHERE user_id = %d AND locked_until <= %d', $user->ID, time() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$kept  = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Db::table( 'login_locks' ) . ' WHERE user_id = %d', $user->ID ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [
			'items_removed'  => $n + $devices + $locks > 0,
			'items_retained' => $kept > 0,
			'messages'       => $kept ? [ __( 'ALASTOR keeps the lock of this account, which was made after failed sign-ins. It is deleted a week after it ends.', 'alastor' ) ] : [],
			'done'           => true,
		];
	}
}
