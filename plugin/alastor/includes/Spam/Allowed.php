<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Spam;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Crypto;
use Alastor\Core\Db;

defined( 'ABSPATH' ) || exit;

/**
 * Email addresses that always pass, and domains that do not count as short-lived.
 * Of an address only a keyed hash and a shortened form are stored.
 */
final class Allowed {

	public const MAX = 5000;

	public static function schema( string $charset, string $prefix ): string {
		return "CREATE TABLE {$prefix}alastor_spam_allowed (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  kind varchar(10) NOT NULL DEFAULT '',
  hash char(64) NOT NULL DEFAULT '',
  label varchar(190) NOT NULL DEFAULT '',
  source varchar(10) NOT NULL DEFAULT '',
  added_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY entry (kind,hash)
) $charset;";
	}

	private static function hash( string $kind, string $value ): string {
		return Crypto::hmac( $kind . '|' . strtolower( trim( $value ) ), 'spam-allowed' );
	}

	public static function has( string $kind, string $value ): bool {
		global $wpdb;
		if ( '' === trim( $value ) ) {
			return false;
		}
		return (bool) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM ' . Db::table( 'spam_allowed' ) . ' WHERE kind = %s AND hash = %s', $kind, self::hash( $kind, $value ) ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Adds an email address or a domain. */
	public static function add( string $value, string $source = 'owner' ): true|\WP_Error {
		global $wpdb;
		$value = strtolower( trim( $value ) );
		$kind  = str_contains( $value, '@' ) ? 'email' : 'domain';
		$fine  = 'email' === $kind ? is_email( $value ) : preg_match( '/^(?=.{4,190}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/D', $value );
		if ( ! $fine ) {
			$text = __( 'Enter an email address or a domain, for example anna@example.org or example.org.', 'alastor' );
			return new \WP_Error( 'alastor_invalid', $text, [ 'status' => 400, 'fields' => [ 'value' => $text ] ] );
		}
		if ( self::count() >= self::MAX && ! self::has( $kind, $value ) ) {
			return new \WP_Error( 'alastor_full', __( 'The list is full. Remove entries first.', 'alastor' ), [ 'status' => 409 ] );
		}
		$done = $wpdb->query( $wpdb->prepare( 'INSERT IGNORE INTO ' . Db::table( 'spam_allowed' ) . ' (kind,hash,label,source,added_at) VALUES (%s,%s,%s,%s,%d)', $kind, self::hash( $kind, $value ), 'email' === $kind ? self::mask( $value ) : $value, $source, time() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return false === $done ? new \WP_Error( 'alastor_db', __( 'The database did not accept the entry.', 'alastor' ), [ 'status' => 500 ] ) : true;
	}

	public static function mask( string $email ): string {
		$at = (int) strrpos( $email, '@' );
		return Db::text( mb_substr( $email, 0, 1 ) . '...' . substr( $email, $at ), 190 );
	}

	public static function forget( string $kind, string $value ): int {
		global $wpdb;
		return (int) $wpdb->delete( Db::table( 'spam_allowed' ), [ 'kind' => $kind, 'hash' => self::hash( $kind, $value ) ] );
	}

	public static function remove( int $id ): bool {
		global $wpdb;
		return (bool) $wpdb->delete( Db::table( 'spam_allowed' ), [ 'id' => $id ], [ '%d' ] );
	}

	public static function count(): int {
		global $wpdb;
		return (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Db::table( 'spam_allowed' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** @return array{items:array[],total:int} */
	public static function query( int $page, int $per ): array {
		global $wpdb;
		$per  = max( 1, min( 100, $per ) );
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT id,kind,label,source,added_at FROM ' . Db::table( 'spam_allowed' ) . ' ORDER BY id DESC LIMIT %d OFFSET %d', $per, ( max( 1, $page ) - 1 ) * $per ), ARRAY_A ) ?: []; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [ 'items' => array_map( static fn( $r ) => [ 'id' => (int) $r['id'], 'added_at' => (int) $r['added_at'] ] + $r, $rows ), 'total' => self::count() ];
	}
}
