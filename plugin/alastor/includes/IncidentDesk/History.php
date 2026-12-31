<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\IncidentDesk;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Crypto;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Redact;

defined( 'ABSPATH' ) || exit;

/**
 * History of a ticket. Lines are only added. The same table holds the
 * conversation with a helper and the helper's visits.
 */
final class History {

	private const KEY = 'alastor_desk_key';

	/**
	 * Kinds: note, change, task, record, statement, invite, mail, message (to the helper), answer (from the helper), visit.
	 *
	 * @param bool $redact Off only for the words of a helper, because advice can hold code.
	 */
	public static function add( int $ticket, string $kind, string $title, string $detail = '', array $data = [], int $invite = 0, string $name = '', bool $redact = true ): int {
		global $wpdb;
		$wpdb->insert( Db::table( 'desk_history' ), [
			'ticket_id'  => $ticket,
			'invite_id'  => $invite,
			'kind'       => $kind,
			'title'      => Db::text( $redact ? Redact::text( $title ) : $title, 255 ),
			'detail'     => Db::text( $redact ? Redact::text( $detail ) : $detail, 8000 ),
			'data'       => Db::encode( $data ),
			'actor_id'   => '' === $name ? get_current_user_id() : 0,
			'actor_name' => Db::text( $name, 100 ),
			'created_at' => time(),
		] );
		$id = (int) $wpdb->insert_id;
		if ( 'visit' !== $kind ) {
			$wpdb->update( Db::table( 'desk_tickets' ), [ 'updated_at' => time() ], [ 'id' => $ticket ] );
		}
		return $id;
	}

	/** Newest first. */
	public static function of( int $ticket, array $kinds = [], int $invite = 0, int $limit = 1000 ): array {
		global $wpdb;
		$sql  = 'SELECT * FROM ' . Db::table( 'desk_history' ) . ' WHERE ticket_id = %d';
		$vals = [ $ticket ];
		if ( $kinds ) {
			$sql .= ' AND kind IN (' . implode( ',', array_fill( 0, count( $kinds ), '%s' ) ) . ')';
			$vals = array_merge( $vals, $kinds );
		}
		if ( $invite ) {
			$sql   .= ' AND invite_id = %d';
			$vals[] = $invite;
		}
		$vals[] = $limit;
		return array_map( static fn( $r ) => [
			'id'         => (int) $r['id'],
			'invite_id'  => (int) $r['invite_id'],
			'kind'       => $r['kind'],
			'title'      => $r['title'],
			'detail'     => (string) $r['detail'],
			'data'       => (object) ( Db::decode( $r['data'] ) ?? [] ),
			'actor'      => '' !== $r['actor_name'] ? $r['actor_name'] : Findings::user_name( (int) $r['actor_id'] ),
			'created_at' => (int) $r['created_at'],
		], (array) $wpdb->get_results( $wpdb->prepare( $sql . ' ORDER BY id DESC LIMIT %d', $vals ), ARRAY_A ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function count( int $ticket ): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Db::table( 'desk_history' ) . ' WHERE ticket_id = %d', $ticket ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Keyed checksum. The key does not depend on the WordPress salts, because a clean-up replaces those. */
	public static function mac( string $text ): string {
		return hash_hmac( 'sha256', $text, Crypto::stored_key( self::KEY ) );
	}

	/** Date and time in the format and time zone of the site. */
	public static function when( int $t ): string {
		return $t ? (string) wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $t ) : '';
	}
}
