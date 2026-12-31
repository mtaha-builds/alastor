<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\IncidentDesk;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Db;

defined( 'ABSPATH' ) || exit;

/**
 * Shows what is different between two records of a ticket.
 */
final class Compare {

	private const SECRET = [ 'password', 'key', 'content' ];

	/** The record before the clean-up and the newest one after it. @return array{0:array,1:array}|\WP_Error */
	private static function pair( int $ticket ): array|\WP_Error {
		$a = Records::ready( $ticket, 'before' );
		$b = Records::ready( $ticket, 'after' );
		return $a && $b ? [ $a, $b ] : new \WP_Error( 'alastor_no_pair', __( 'A comparison needs a finished record from before and one from after the clean-up.', 'alastor' ), [ 'status' => 409 ] );
	}

	public static function of( int $ticket ): array|\WP_Error {
		$pair = self::pair( $ticket );
		if ( is_wp_error( $pair ) ) {
			return $pair;
		}
		[ $a, $b ] = $pair;
		return [
			'before' => $a,
			'after'  => $b,
			'parts'  => self::facts( Records::facts( $a['id'] ), Records::facts( $b['id'] ) ),
			'files'  => self::counts( $a['id'], $b['id'] ),
			'log'    => self::log( $a ),
		];
	}

	/** Differences of the facts, part by part. A part without a difference is listed too, so that its absence means something. */
	public static function facts( array $old, array $new ): array {
		$names = Snapshot::fields();
		$out   = [];
		foreach ( Snapshot::titles() as $id => $title ) {
			$a       = (array) ( $old[ $id ] ?? [] );
			$b       = (array) ( $new[ $id ] ?? [] );
			$changed = [];
			foreach ( array_intersect_key( $b, $a ) as $key => $row ) {
				$lines = [];
				foreach ( $row['v'] as $field => $value ) {
					$was = (string) ( $a[ $key ]['v'][ $field ] ?? '' );
					if ( $was !== (string) $value ) {
						$lines[] = [ 'label' => $names[ $field ] ?? $field ] + ( in_array( $field, self::SECRET, true ) ? [ 'from' => '', 'to' => '', 'secret' => true ] : [ 'from' => $was, 'to' => (string) $value, 'secret' => false ] );
					}
				}
				if ( $lines ) {
					$changed[] = [ 'name' => $row['name'], 'fields' => $lines ];
				}
			}
			$brief = static function ( array $rows ) use ( $names ): array {
				$out = [];
				foreach ( $rows as $r ) {
					$v = array_filter( array_diff_key( $r['v'], array_flip( self::SECRET ) ), 'strlen' );
					$out[] = [ 'name' => $r['name'], 'detail' => implode( ', ', array_map( static fn( $k, $x ) => ( $names[ $k ] ?? $k ) . ': ' . $x, array_keys( $v ), $v ) ) ];
				}
				return $out;
			};
			$out[] = [
				'id'      => $id,
				'title'   => $title,
				'count'   => count( $b ),
				'added'   => $brief( array_diff_key( $b, $a ) ),
				'removed' => $brief( array_diff_key( $a, $b ) ),
				'changed' => $changed,
			];
		}
		return $out;
	}

	/** Files whose hash is known on both sides are compared by hash, the others by size and date. */
	private static function sql( string $kind, int $a, int $b ): string {
		$t = Db::table( 'desk_files' );
		return match ( $kind ) {
			'added'   => "FROM $t n LEFT JOIN $t o ON o.record_id = $a AND o.path_hash = n.path_hash WHERE n.record_id = $b AND o.id IS NULL",
			'removed' => "FROM $t n LEFT JOIN $t o ON o.record_id = $b AND o.path_hash = n.path_hash WHERE n.record_id = $a AND o.id IS NULL",
			default   => "FROM $t n JOIN $t o ON o.record_id = $a AND o.path_hash = n.path_hash WHERE n.record_id = $b AND ( ( n.sha256 <> '' AND o.sha256 <> '' AND n.sha256 <> o.sha256 ) OR ( ( n.sha256 = '' OR o.sha256 = '' ) AND ( n.size <> o.size OR n.mtime <> o.mtime ) ) )",
		};
	}

	/** @return array{added:int,removed:int,changed:int} */
	private static function counts( int $a, int $b ): array {
		global $wpdb;
		$out = [];
		foreach ( [ 'added', 'removed', 'changed' ] as $kind ) {
			$out[ $kind ] = (int) $wpdb->get_var( 'SELECT COUNT(*) ' . self::sql( $kind, $a, $b ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- numbers only.
		}
		return $out;
	}

	/** One page of the file list. @return array{items:array,total:int}|\WP_Error */
	public static function files( int $ticket, string $kind, string $search, int $page, int $per ): array|\WP_Error {
		global $wpdb;
		$pair = self::pair( $ticket );
		if ( is_wp_error( $pair ) ) {
			return $pair;
		}
		$sql = self::sql( $kind, $pair[0]['id'], $pair[1]['id'] );
		if ( '' !== $search ) {
			$sql .= $wpdb->prepare( ' AND n.path LIKE %s', '%' . $wpdb->esc_like( $search ) . '%' );
		}
		$old  = 'changed' === $kind ? 'o.size was_size, o.mtime was_mtime, o.sha256 was_sha256,' : '';
		$rows = (array) $wpdb->get_results( "SELECT $old n.id, n.path, n.size, n.mtime, n.sha256 $sql ORDER BY n.path ASC " . $wpdb->prepare( 'LIMIT %d OFFSET %d', $per, ( $page - 1 ) * $per ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [
			'items' => array_map( static fn( $r ) => [
				'id'       => (int) $r['id'],
				'path'     => $r['path'],
				'size'     => (int) $r['size'],
				'mtime'    => (int) $r['mtime'],
				'sha256'   => $r['sha256'],
				'was_size' => isset( $r['was_size'] ) ? (int) $r['was_size'] : null,
				'sure'     => '' !== $r['sha256'] && '' !== ( $r['was_sha256'] ?? 'x' ),
			], $rows ),
			'total' => (int) $wpdb->get_var( "SELECT COUNT(*) $sql" ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		];
	}

	/** Are the log entries from the time of the first record still the same? */
	private static function log( array $before ): array {
		$l = (array) ( $before['summary']['log'] ?? [] );
		if ( empty( $l['sha256'] ) || empty( $l['hashed'] ) ) {
			return [ 'same' => null, 'text' => __( 'The activity log was empty when the first record was made.', 'alastor' ) ];
		}
		$now  = Snapshot::log_digest( (int) $l['hashed_from'], (int) $l['to'] );
		$same = hash_equals( $l['sha256'], $now['sha256'] );
		return [ 'same' => $same, 'text' => $same
			/* translators: %d: number of entries. */
			? sprintf( _n( '%d entry of the activity log from before the clean-up is unchanged.', '%d entries of the activity log from before the clean-up are unchanged.', $l['hashed'], 'alastor' ), $l['hashed'] )
			/* translators: 1: number of entries then, 2: number of entries now. */
			: sprintf( __( 'Entries of the activity log from before the clean-up were changed or deleted since: there were %1$d, now there are %2$d. The retention time of the log can be the reason.', 'alastor' ), $l['hashed'], $now['hashed'] ) ];
	}
}
