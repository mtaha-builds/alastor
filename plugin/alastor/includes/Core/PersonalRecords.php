<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

defined( 'ABSPATH' ) || exit;

/**
 * Records of single features in the export and erase tools of WordPress: the
 * firewall log, the session guard, passkeys and the list of administrators. A table is read only
 * if it exists, so this also works while a feature is off or missing.
 *
 * Entries that hold only an IP address are not given to anybody and not
 * erased: many people can share an address, so nobody knows whose they are.
 */
final class PersonalRecords {

	private const STEP      = 200;
	private const ONLY_IP   = [ 'fw_events', 'fw_bans', 'geo_log', 'tripwire_hits' ];
	private const OF_PERSON = "((surface = 'admins' AND item_key = %s) OR (surface = 'app_passwords' AND item_key LIKE %s))";

	public static function hooks(): void {
		add_filter( 'wp_privacy_personal_data_exporters', static function ( $list ) {
			$list['alastor-records'] = [ 'exporter_friendly_name' => __( 'ALASTOR firewall log, session guard, passkeys and administrators', 'alastor' ), 'callback' => [ self::class, 'export' ] ];
			return $list;
		} );
		add_filter( 'wp_privacy_personal_data_erasers', static function ( $list ) {
			$list['alastor-records'] = [ 'eraser_friendly_name' => __( 'ALASTOR firewall log, session guard, passkeys and administrators', 'alastor' ), 'callback' => [ self::class, 'erase' ] ];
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
		$add  = static function ( string $group, string $label, string $id, array $values ) use ( &$data ): void {
			$data[] = [
				'group_id'    => $group,
				'group_label' => $label,
				'item_id'     => $id,
				'data'        => array_map( static fn( $name, $value ) => [ 'name' => $name, 'value' => (string) $value ], array_keys( $values ), $values ),
			];
		};
		$time = static fn( $t ) => $t ? gmdate( 'c', (int) $t ) : '';
		$rows = self::has( 'fw_events' ) ? (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'fw_events' ) . ' WHERE user_id = %d ORDER BY id LIMIT %d OFFSET %d', $user->ID, self::STEP, ( max( 1, $page ) - 1 ) * self::STEP ), ARRAY_A ) : []; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		foreach ( $rows as $r ) {
			$add( 'alastor-firewall', __( 'Firewall log', 'alastor' ), 'alastor-firewall-' . $r['id'], [
				__( 'Time', 'alastor' )       => $time( $r['created_at'] ),
				__( 'Reason', 'alastor' )     => $r['title'],
				__( 'Page', 'alastor' )       => $r['path'],
				__( 'IP address', 'alastor' ) => $r['ip'],
				__( 'Browser', 'alastor' )    => $r['agent'],
			] );
		}
		$log = self::has( 'session_log' ) ? (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'session_log' ) . ' WHERE user_id = %d ORDER BY id LIMIT %d OFFSET %d', $user->ID, self::STEP, ( max( 1, $page ) - 1 ) * self::STEP ), ARRAY_A ) : []; // phpcs:ignore
		foreach ( $log as $r ) {
			$add( 'alastor-session-log', __( 'Record of the session guard', 'alastor' ), 'alastor-session-log-' . $r['id'], [
				__( 'First seen', 'alastor' ) => $time( $r['first_at'] ),
				__( 'Last seen', 'alastor' )  => $time( $r['last_at'] ),
				__( 'IP address', 'alastor' ) => $r['ip'],
				__( 'Browser', 'alastor' )    => $r['browser'],
				__( 'Country', 'alastor' )    => $r['country'],
			] );
		}
		if ( 1 === $page && self::has( 'session_guard' ) ) {
			foreach ( (array) $wpdb->get_results( $wpdb->prepare( 'SELECT id, state, ip, created_at, seen_at FROM ' . Db::table( 'session_guard' ) . ' WHERE user_id = %d', $user->ID ), ARRAY_A ) as $r ) { // phpcs:ignore
				$d = Db::decode( $r['state'] ) ?? [];
				$add( 'alastor-sessions', __( 'Sessions that the session guard watches', 'alastor' ), 'alastor-session-' . $r['id'], [
					__( 'First seen', 'alastor' )      => $time( $r['created_at'] ),
					__( 'Last seen', 'alastor' )       => $time( $r['seen_at'] ),
					__( 'Last IP address', 'alastor' ) => $r['ip'],
					__( 'Browsers', 'alastor' )        => implode( ', ', array_map( static fn( $b ) => trim( ( $b['family'] ?? '' ) . ' ' . ( $b['system'] ?? '' ) ), (array) ( $d['browsers'] ?? [] ) ) ),
					__( 'Countries', 'alastor' )       => implode( ', ', array_unique( array_filter( array_column( (array) ( $d['places'] ?? [] ), 'country' ) ) ) ),
				] );
			}
		}
		if ( 1 === $page && self::has( 'passkeys' ) ) {
			foreach ( (array) $wpdb->get_results( $wpdb->prepare( 'SELECT id, name, created_at, last_used_at, last_ip FROM ' . Db::table( 'passkeys' ) . ' WHERE user_id = %d', $user->ID ), ARRAY_A ) as $r ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				$add( 'alastor-passkeys', __( 'Passkeys', 'alastor' ), 'alastor-passkey-' . $r['id'], [
					__( 'Name', 'alastor' )            => $r['name'],
					__( 'Added', 'alastor' )           => $time( $r['created_at'] ),
					__( 'Last used', 'alastor' )       => $time( $r['last_used_at'] ),
					__( 'Last IP address', 'alastor' ) => $r['last_ip'],
				] );
			}
		}
		if ( 1 === $page && self::has( 'persistence_items' ) ) {
			foreach ( (array) $wpdb->get_results( $wpdb->prepare( 'SELECT id, label, data, first_seen, last_seen FROM ' . Db::table( 'persistence_items' ) . ' WHERE ' . self::OF_PERSON, 'user:' . $user->ID, $user->ID . ':%' ), ARRAY_A ) as $r ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
				$d = array_filter( Db::decode( $r['data'] ) ?? [], 'is_scalar' );
				$add( 'alastor-administrators', __( 'List of accounts with administrative rights and of application passwords', 'alastor' ), 'alastor-administrator-' . $r['id'], array_filter( [
					__( 'Name', 'alastor' )          => $r['label'],
					__( 'User name', 'alastor' )     => $d['login'] ?? '',
					__( 'Email address', 'alastor' ) => $d['email'] ?? '',
					__( 'Roles', 'alastor' )         => $d['roles'] ?? '',
					__( 'First seen', 'alastor' )    => $time( $r['first_seen'] ),
					__( 'Last seen', 'alastor' )     => $time( $r['last_seen'] ),
				] ) );
			}
		}
		return [ 'data' => $data, 'done' => count( $rows ) < self::STEP && count( $log ) < self::STEP ];
	}

	public static function erase( string $email, int $page = 1 ): array {
		global $wpdb;
		$user = get_user_by( 'email', $email );
		if ( ! $user ) {
			return [ 'items_removed' => false, 'items_retained' => false, 'messages' => [], 'done' => true ];
		}
		$n    = 0;
		$kept = [];
		// phpcs:disable WordPress.DB
		if ( self::has( 'fw_events' ) ) {
			// Rule, page and time stay for the statistics. The matched text can be something the person typed.
			$n += (int) $wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'fw_events' ) . " SET user_id = 0, ip = '', agent = '', matches = '[]' WHERE user_id = %d", $user->ID ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
		if ( self::has( 'session_log' ) ) {
			$n += (int) $wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'session_log' ) . " SET user_id = 0, name = '', session = '', ip = '', browser = '', country = '', asn = 0 WHERE user_id = %d", $user->ID ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- The name of the table comes from a fixed list in the code; the value is prepared.
		}
		// Deleting the record of an open session would also end its pause.
		if ( self::has( 'session_guard' ) && $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM ' . Db::table( 'session_guard' ) . ' WHERE user_id = %d LIMIT 1', $user->ID ) ) ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- The name of the table comes from a fixed list in the code; the value is prepared.
			$kept[] = __( 'ALASTOR keeps the records of the open sessions of this account, with browser, IP address, country and network, to notice when somebody else uses the login. They go when the session ends.', 'alastor' );
		}
		if ( self::has( 'passkeys' ) ) {
			$n += (int) $wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'passkeys' ) . " SET last_ip = '' WHERE user_id = %d AND last_ip <> ''", $user->ID ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			if ( $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM ' . Db::table( 'passkeys' ) . ' WHERE user_id = %d LIMIT 1', $user->ID ) ) ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				$kept[] = __( 'ALASTOR keeps the passkeys of this account, because the person logs in with them. They go when the person removes them in the profile or when the account is deleted.', 'alastor' );
			}
		}
		if ( self::has( 'persistence_items' ) ) {
			$table = Db::table( 'persistence_items' );
			$who   = $wpdb->prepare( self::OF_PERSON, 'user:' . $user->ID, $user->ID . ':%' ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			// Rights that somebody removed on purpose stay noted: if they come back, that is a warning.
			$n += (int) $wpdb->query( "DELETE FROM $table WHERE state = 'gone' AND removed_at = 0 AND $who" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			if ( $wpdb->get_var( "SELECT id FROM $table WHERE $who LIMIT 1" ) ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				$kept[] = __( 'ALASTOR keeps this person in the list of accounts with administrative rights, with name and email address, to notice changes to these accounts.', 'alastor' );
			}
		}
		foreach ( self::ONLY_IP as $name ) {
			if ( self::has( $name ) && $wpdb->get_var( 'SELECT id FROM ' . Db::table( $name ) . " WHERE ip <> '' LIMIT 1" ) ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				$kept[] = __( 'ALASTOR also has records with an IP address but no user: in the firewall log, the blocked addresses, the log of country rules or the tripwires. An address can belong to many people, so these records were not erased. They are deleted when their time is over.', 'alastor' );
				break;
			}
		}
		// phpcs:enable
		return [ 'items_removed' => $n > 0, 'items_retained' => (bool) $kept, 'messages' => $kept, 'done' => true ];
	}

	private static function has( string $name ): bool {
		return in_array( strtolower( Db::table( $name ) ), array_map( 'strtolower', Db::tables() ), true );
	}
}
