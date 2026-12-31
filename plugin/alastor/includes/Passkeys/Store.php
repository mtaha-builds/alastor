<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Passkeys;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Db;
use Alastor\Core\Ip;

defined( 'ABSPATH' ) || exit;

/** Passkeys and open challenges in the database. */
final class Store {

	public const MAX_PER_USER = 10;
	public const TTL          = 5 * MINUTE_IN_SECONDS;
	private const OPEN_PER_IP = 60;
	private const HANDLE      = '_alastor_passkey_handle';

	/**
	 * A new challenge: 32 random bytes, stored only as a hash, valid for five
	 * minutes, for one kind of ceremony and for one holder.
	 */
	public static function challenge( string $kind, string $holder ): string|\WP_Error {
		global $wpdb;
		$t   = Db::table( 'passkey_challenges' );
		$now = time();
		$ip  = self::network( Ip::client() );
		$wpdb->query( $wpdb->prepare( "DELETE FROM $t WHERE expires_at < %d LIMIT 1000", $now ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $t WHERE ip = %s", $ip ) ) >= self::OPEN_PER_IP ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			return new \WP_Error( 'alastor_passkey_busy', __( 'Too many attempts from your address. Wait five minutes, or use your password.', 'alastor' ), [ 'status' => 429 ] );
		}
		$raw = random_bytes( 32 );
		$ok  = $wpdb->insert( $t, [ 'hash' => hash( 'sha256', $raw ), 'kind' => $kind, 'holder' => self::holder( $holder ), 'ip' => $ip, 'expires_at' => $now + self::TTL ] );
		return $ok ? $raw : new \WP_Error( 'alastor_passkey_store', __( 'The site could not start this step. Use your password.', 'alastor' ), [ 'status' => 500 ] );
	}

	/** Uses a challenge up. Only the request that removes the row gets true, so two at the same moment cannot both pass. */
	public static function take( string $raw, string $kind, string $holder ): bool {
		global $wpdb;
		return 1 === $wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'passkey_challenges' ) . ' WHERE hash = %s AND kind = %s AND holder = %s AND expires_at >= %d', hash( 'sha256', $raw ), $kind, self::holder( $holder ), time() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Someone with IPv6 has a whole /64 network, so that is what counts as one address. */
	private static function network( string $ip ): string {
		$raw = str_contains( $ip, ':' ) ? inet_pton( $ip ) : false;
		return false === $raw ? $ip : inet_ntop( substr( $raw, 0, 8 ) . str_repeat( "\0", 8 ) ) . '/64';
	}

	private static function holder( string $holder ): string {
		return hash( 'sha256', $holder );
	}

	/** Random name of the account for authenticators; it says nothing about the user. */
	public static function handle( int $user_id, bool $create = false ): string {
		$saved = (string) get_user_meta( $user_id, self::HANDLE, true );
		if ( '' === $saved && $create ) {
			add_user_meta( $user_id, self::HANDLE, WebAuthn::pack( random_bytes( 32 ) ), true );
			$saved = (string) get_user_meta( $user_id, self::HANDLE, true );
		}
		return $saved;
	}

	public static function add( int $user_id, string $name, array $key, array $transports ): int|\WP_Error {
		global $wpdb;
		$shown = $wpdb->suppress_errors( true ); // A second row with the same ID is refused by the database.
		$ok    = $wpdb->insert( Db::table( 'passkeys' ), [
			'user_id'       => $user_id,
			'id_hash'       => hash( 'sha256', $key['id'] ),
			'credential_id' => WebAuthn::pack( $key['id'] ),
			'alg'           => $key['alg'],
			'public_key'    => $key['pem'],
			'sign_count'    => $key['count'],
			'eligible'      => (int) $key['eligible'],
			'synced'        => (int) $key['synced'],
			'transports'    => implode( ',', $transports ),
			'name'          => $name,
			'created_at'    => time(),
		] );
		$wpdb->suppress_errors( $shown );
		if ( $ok ) {
			return (int) $wpdb->insert_id;
		}
		return self::find( $key['id'] )
			? new \WP_Error( 'alastor_passkey_known', __( 'This passkey is already registered.', 'alastor' ), [ 'status' => 409 ] )
			: new \WP_Error( 'alastor_passkey_store', __( 'The site could not save the passkey. Try again with another name.', 'alastor' ), [ 'status' => 500 ] );
	}

	public static function find( string $credential_id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'passkeys' ) . ' WHERE id_hash = %s', hash( 'sha256', $credential_id ) ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::typed( $row ) : null;
	}

	public static function get( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'passkeys' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::typed( $row ) : null;
	}

	/** Saves a sign-in. False when another request used a newer counter in the meantime. */
	public static function used( int $id, int $count, bool $synced ): bool {
		global $wpdb;
		return 1 === $wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'passkeys' ) . ' SET sign_count = %d, synced = %d, last_used_at = %d, last_ip = %s, uses = uses + 1 WHERE id = %d AND (sign_count < %d OR (sign_count = 0 AND %d = 0))', $count, (int) $synced, time(), Ip::client(), $id, $count, $count ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** @return array[] */
	public static function of( int $user_id ): array {
		global $wpdb;
		return array_map( [ self::class, 'typed' ], $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'passkeys' ) . ' WHERE user_id = %d ORDER BY id', $user_id ), ARRAY_A ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** One page of all passkeys, with the names of their users. */
	public static function query( array $a ): array {
		global $wpdb;
		$t     = Db::table( 'passkeys' );
		$per   = min( 100, max( 1, (int) ( $a['per_page'] ?? 25 ) ) );
		$from  = ( max( 1, (int) ( $a['page'] ?? 1 ) ) - 1 ) * $per;
		$by    = [ 'user' => 'u.user_login', 'name' => 'p.name', 'created_at' => 'p.created_at', 'last_used_at' => 'p.last_used_at' ][ $a['orderby'] ?? '' ] ?? 'p.created_at';
		$dir   = 'asc' === strtolower( (string) ( $a['order'] ?? '' ) ) ? 'ASC' : 'DESC';
		$like  = '%' . $wpdb->esc_like( (string) ( $a['search'] ?? '' ) ) . '%';
		$body  = $wpdb->prepare( "FROM $t p LEFT JOIN {$wpdb->users} u ON u.ID = p.user_id WHERE (u.user_login LIKE %s OR u.display_name LIKE %s OR p.name LIKE %s)", $like, $like, $like ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$items = $wpdb->get_results( "SELECT p.*, u.user_login, u.display_name $body ORDER BY $by $dir, p.id DESC " . $wpdb->prepare( 'LIMIT %d OFFSET %d', $per, $from ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- prepared above; order from a fixed list.
		return [
			'items' => array_map( static fn( $r ) => self::visible( self::typed( $r ) ) + [ 'user_id' => (int) $r['user_id'], 'user' => (string) $r['user_login'], 'display_name' => (string) $r['display_name'] ], $items ),
			'total' => (int) $wpdb->get_var( "SELECT COUNT(*) $body" ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		];
	}

	/** What may leave the server. The key and its ID stay here. */
	public static function visible( array $r ): array {
		return [ 'id' => $r['id'], 'name' => $r['name'], 'created_at' => $r['created_at'], 'last_used_at' => $r['last_used_at'], 'last_ip' => $r['last_ip'], 'synced' => $r['synced'] ];
	}

	/** The login page asks this, also right after an update, when the table may not be there yet. Then nobody has a passkey. */
	public static function any(): bool {
		global $wpdb;
		$shown = $wpdb->suppress_errors( true );
		$found = (bool) $wpdb->get_var( 'SELECT 1 FROM ' . Db::table( 'passkeys' ) . ' LIMIT 1' ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$wpdb->suppress_errors( $shown );
		return $found;
	}

	/** @return array{keys:int,users:int} */
	public static function totals(): array {
		global $wpdb;
		$row = $wpdb->get_row( 'SELECT COUNT(*) k, COUNT(DISTINCT user_id) u FROM ' . Db::table( 'passkeys' ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [ 'keys' => (int) ( $row['k'] ?? 0 ), 'users' => (int) ( $row['u'] ?? 0 ) ];
	}

	public static function delete( int $id, int $user_id ): bool {
		global $wpdb;
		return 1 === $wpdb->delete( Db::table( 'passkeys' ), [ 'id' => $id, 'user_id' => $user_id ] );
	}

	public static function delete_user( int $user_id ): int {
		global $wpdb;
		return (int) $wpdb->delete( Db::table( 'passkeys' ), [ 'user_id' => $user_id ] );
	}

	private static function typed( array $r ): array {
		foreach ( [ 'id', 'user_id', 'alg', 'sign_count', 'created_at', 'last_used_at', 'uses' ] as $key ) {
			$r[ $key ] = (int) $r[ $key ];
		}
		$r['eligible'] = (bool) $r['eligible'];
		$r['synced']   = (bool) $r['synced'];
		return $r;
	}
}
