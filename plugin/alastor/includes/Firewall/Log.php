<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Db;

defined( 'ABSPATH' ) || exit;

/**
 * The event list. The same request from the same address within ten minutes is
 * one row with a counter, so an attack cannot fill the database.
 */
final class Log {

	public const ACTIONS = [ 'blocked', 'monitored', 'noted' ];

	/** @return string Reference number shown on the block page. */
	public static function add( Request $r, array $verdict, int $user = 0 ): string {
		global $wpdb;
		$top  = $verdict['matches'][0];
		$same = md5( implode( '|', [ $r->ip, $top['id'], $r->path, $verdict['action'], intdiv( time(), 600 ), defined( 'NONCE_SALT' ) ? NONCE_SALT : DB_NAME ] ) );
		$ref  = strtoupper( substr( $same, 0, 4 ) . '-' . substr( $same, 4, 4 ) . '-' . substr( $same, 8, 4 ) );
		$rows = array_map( static fn( $m ) => array_intersect_key( $m, array_flip( [ 'id', 'title', 'category', 'severity', 'score', 'where', 'field', 'value', 'mode', 'quote' ] ) ), array_slice( $verdict['matches'], 0, 12 ) );
		$wpdb->query( $wpdb->prepare( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			'INSERT INTO ' . Db::table( 'fw_events' ) . ' (same, ref, created_at, last_at, action, category, rule_id, title, score, matches, ip, method, path, agent, user_id, partial, hits) VALUES (%s, %s, %d, %d, %s, %s, %s, %s, %d, %s, %s, %s, %s, %s, %d, %d, 1) ON DUPLICATE KEY UPDATE hits = hits + 1, last_at = VALUES(last_at)', // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$same, $ref, time(), time(), $verdict['action'], $top['category'], $top['id'], Db::text( $top['title'], 200 ), min( 65000, $verdict['score'] ), Db::encode( $rows ),
			$r->ip, Db::text( $r->method, 20 ), Db::text( $r->path, 500 ), Db::text( sanitize_text_field( $r->agent() ), 300 ), $user, $r->partial ? 1 : 0
		) );
		return $ref;
	}

	public static function get( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'fw_events' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::row( $row ) : null;
	}

	/** @return array{items:array,total:int} */
	public static function query( array $a ): array {
		global $wpdb;
		$where = [ '1=1' ];
		$args  = [];
		foreach ( [ 'action', 'category', 'review', 'rule_id', 'ip' ] as $col ) {
			$values = array_values( array_filter( (array) ( $a[ $col ] ?? [] ), static fn( $v ) => is_scalar( $v ) && '' !== (string) $v ) );
			if ( $values ) {
				$where[] = "$col IN (" . implode( ',', array_fill( 0, count( $values ), '%s' ) ) . ')';
				array_push( $args, ...$values );
			}
		}
		if ( ! empty( $a['from'] ) ) {
			$where[] = 'last_at >= %d';
			$args[]  = (int) $a['from'];
		}
		$search = trim( (string) ( $a['search'] ?? '' ) );
		if ( '' !== $search ) {
			$like    = '%' . $wpdb->esc_like( $search ) . '%';
			$where[] = '(ip LIKE %s OR path LIKE %s OR title LIKE %s OR ref LIKE %s)';
			array_push( $args, $like, $like, $like, $like );
		}
		$table = Db::table( 'fw_events' );
		$sql   = " FROM $table WHERE " . implode( ' AND ', $where );
		$per   = min( 200, max( 1, (int) ( $a['per_page'] ?? 25 ) ) );
		$page  = max( 1, (int) ( $a['page'] ?? 1 ) );
		$by    = in_array( $a['orderby'] ?? '', [ 'last_at', 'score', 'hits', 'ip' ], true ) ? $a['orderby'] : 'last_at';
		$dir   = 'asc' === ( $a['order'] ?? '' ) ? 'ASC' : 'DESC';
		$total = (int) $wpdb->get_var( $args ? $wpdb->prepare( 'SELECT COUNT(*)' . $sql, $args ) : 'SELECT COUNT(*)' . $sql ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		$rows  = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT *' . $sql . " ORDER BY $by $dir, id DESC LIMIT %d OFFSET %d", [ ...$args, $per, ( $page - 1 ) * $per ] ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		return [ 'items' => array_map( [ self::class, 'row' ], $rows ), 'total' => $total ];
	}

	public static function review( int $id, string $state ): void {
		global $wpdb;
		$wpdb->update( Db::table( 'fw_events' ), [ 'review' => $state ], [ 'id' => $id ] ); // phpcs:ignore
	}

	/** Requests per site-time day and action, and the most frequent rules. */
	public static function summary( int $days ): array {
		global $wpdb;
		$table  = Db::table( 'fw_events' );
		$offset = (int) wp_timezone()->getOffset( new \DateTimeImmutable() );
		$from   = strtotime( gmdate( 'Y-m-d', time() + $offset ) . ' UTC' ) - $offset - ( $days - 1 ) * DAY_IN_SECONDS;
		$out    = [];
		for ( $i = 0; $i < $days; $i++ ) {
			$out[ gmdate( 'Y-m-d', $from + $offset + $i * DAY_IN_SECONDS + 43200 ) ] = [ 'blocked' => 0, 'monitored' => 0 ];
		}
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT FLOOR((created_at - %d) / 86400) AS d, action, SUM(hits) AS n FROM $table WHERE created_at >= %d GROUP BY d, action", $from, $from ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$top  = (array) $wpdb->get_results( $wpdb->prepare( "SELECT rule_id, MAX(title) AS title, SUM(hits) AS n FROM $table WHERE created_at >= %d AND action IN ('blocked','monitored') GROUP BY rule_id ORDER BY n DESC LIMIT 5", $from ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$open = (int) $wpdb->get_var( "SELECT COUNT(*) FROM $table WHERE review = 'new' AND action IN ('blocked','monitored')" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$keys = array_keys( $out );
		foreach ( $rows as $row ) {
			$day = $keys[ (int) $row['d'] ] ?? null;
			if ( $day && isset( $out[ $day ][ $row['action'] ] ) ) {
				$out[ $day ][ $row['action'] ] += (int) $row['n'];
			}
		}
		$list = [];
		foreach ( $out as $day => $n ) {
			$list[] = [ 'day' => $day ] + $n;
		}
		return [ 'days' => $list, 'top' => array_map( static fn( $t ) => [ 'n' => (int) $t['n'] ] + $t, $top ), 'open' => $open ];
	}

	public static function count( string $action, int $from ): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COALESCE(SUM(hits), 0) FROM ' . Db::table( 'fw_events' ) . ' WHERE action = %s AND last_at >= %d', $action, $from ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function clean( int $days ): void {
		global $wpdb;
		$table = Db::table( 'fw_events' );
		$wpdb->query( $wpdb->prepare( "DELETE FROM $table WHERE last_at < %d", time() - $days * DAY_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$last = (int) $wpdb->get_var( "SELECT id FROM $table ORDER BY id DESC LIMIT 1 OFFSET 50000" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( $last ) {
			$wpdb->query( $wpdb->prepare( "DELETE FROM $table WHERE id <= %d", $last ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
	}

	private static function row( array $r ): array {
		foreach ( [ 'id', 'created_at', 'last_at', 'score', 'user_id', 'hits' ] as $k ) {
			$r[ $k ] = (int) $r[ $k ];
		}
		$r['partial'] = (bool) $r['partial'];
		$r['matches'] = Db::decode( $r['matches'] ) ?? [];
		unset( $r['same'] );
		return $r;
	}
}
