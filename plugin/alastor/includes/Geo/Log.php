<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Geo;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Db;

defined( 'ABSPATH' ) || exit;

/**
 * Requests that a country rule or an address list matched. One row per address,
 * rule and day, with a counter, so an attack cannot fill the database quickly.
 */
final class Log {

	public const ACTIONS = [ 'blocked', 'challenged', 'would_block', 'would_challenge' ];
	private const MAX    = 50000;

	public static function schema( string $charset, string $prefix ): string {
		return "CREATE TABLE {$prefix}alastor_geo_log (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  same char(40) NOT NULL DEFAULT '',
  kind varchar(10) NOT NULL DEFAULT '',
  source varchar(20) NOT NULL DEFAULT '',
  action varchar(20) NOT NULL DEFAULT '',
  area varchar(10) NOT NULL DEFAULT '',
  ip varchar(45) NOT NULL DEFAULT '',
  country char(2) NOT NULL DEFAULT '',
  path varchar(190) NOT NULL DEFAULT '',
  hits int(10) unsigned NOT NULL DEFAULT 1,
  first_at bigint(20) unsigned NOT NULL DEFAULT 0,
  last_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY same (same),
  KEY last_at (last_at),
  KEY action (action,last_at)
) $charset;";
	}

	/** @param array{kind:string,source:string,area:string,country:string} $match */
	public static function add( array $match, string $action, string $ip, string $path ): void {
		global $wpdb;
		$now  = time();
		$same = sha1( implode( '|', [ gmdate( 'Ymd', $now ), $match['kind'], $match['source'], $action, $match['area'], $ip ] ) );
		$path = Db::text( $path, 190 );
		$wpdb->query( $wpdb->prepare( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			'INSERT INTO ' . Db::table( 'geo_log' ) . ' (same,kind,source,action,area,ip,country,path,hits,first_at,last_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,1,%d,%d) ON DUPLICATE KEY UPDATE hits=hits+1, last_at=VALUES(last_at), path=VALUES(path)', // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$same, $match['kind'], $match['source'], $action, $match['area'], $ip, $match['country'], $path, $now, $now
		) );
	}

	/** @return array{items:array[],total:int} */
	public static function query( array $args ): array {
		global $wpdb;
		$table = Db::table( 'geo_log' );
		$where = [ '1=1' ];
		$vals  = [];
		foreach ( [ 'kind', 'source', 'action', 'area', 'country' ] as $key ) {
			$want = array_values( array_filter( (array) ( $args[ $key ] ?? [] ), static fn( $v ) => is_string( $v ) && '' !== $v ) );
			if ( 'source' === $key && in_array( 'network', $want, true ) ) { // Every network has a source of its own, its number.
				$where[] = '(kind = %s OR source IN (' . implode( ',', array_fill( 0, count( $want ), '%s' ) ) . '))';
				$vals    = array_merge( $vals, [ 'network' ], $want );
			} elseif ( $want ) {
				$where[] = $key . ' IN (' . implode( ',', array_fill( 0, count( $want ), '%s' ) ) . ')';
				$vals    = array_merge( $vals, $want );
			}
		}
		if ( '' !== (string) ( $args['search'] ?? '' ) ) {
			$like    = '%' . $wpdb->esc_like( (string) $args['search'] ) . '%';
			$where[] = '(ip LIKE %s OR path LIKE %s)';
			array_push( $vals, $like, $like );
		}
		$where = implode( ' AND ', $where );
		$by    = in_array( $args['orderby'] ?? '', [ 'last_at', 'hits', 'country', 'ip' ], true ) ? $args['orderby'] : 'last_at';
		$dir   = 'asc' === strtolower( (string) ( $args['order'] ?? '' ) ) ? 'ASC' : 'DESC';
		$per   = max( 1, min( 100, (int) ( $args['per_page'] ?? 25 ) ) );
		$from  = ( max( 1, (int) ( $args['page'] ?? 1 ) ) - 1 ) * $per;
		$count = "SELECT COUNT(*) FROM $table WHERE $where";
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT id,kind,source,action,area,ip,country,path,hits,first_at,last_at FROM $table WHERE $where ORDER BY $by $dir, id DESC LIMIT %d OFFSET %d", [ ...$vals, $per, $from ] ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		return [
			'items' => array_map( static function ( $r ) {
				foreach ( [ 'id', 'hits', 'first_at', 'last_at' ] as $k ) {
					$r[ $k ] = (int) $r[ $k ];
				}
				/** Name of a source that this module does not know, such as the network "AS13335". */
				$r['source_name'] = (string) apply_filters( 'alastor_geo_source_name', '', $r['source'], $r['kind'] );
				return $r;
			}, $rows ?: [] ),
			'total' => (int) $wpdb->get_var( $vals ? $wpdb->prepare( $count, $vals ) : $count ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		];
	}

	/**
	 * Requests and different addresses per action.
	 *
	 * @return array<string,array{hits:int,addresses:int}>
	 */
	public static function totals( int $since, string $kind = '', string $source = '', array $areas = [] ): array {
		global $wpdb;
		$out  = array_fill_keys( self::ACTIONS, [ 'hits' => 0, 'addresses' => 0 ] );
		$sql  = 'SELECT action, SUM(hits) hits, COUNT(DISTINCT ip) addresses FROM ' . Db::table( 'geo_log' ) . ' WHERE last_at >= %d';
		$vals = [ $since ];
		foreach ( [ 'kind' => $kind, 'source' => $source ] as $key => $value ) {
			if ( '' !== $value ) {
				$sql   .= " AND $key = %s";
				$vals[] = $value;
			}
		}
		if ( $areas ) {
			$sql .= ' AND area IN (' . implode( ',', array_fill( 0, count( $areas ), '%s' ) ) . ')';
			$vals = array_merge( $vals, $areas );
		}
		foreach ( $wpdb->get_results( $wpdb->prepare( $sql . ' GROUP BY action', $vals ), ARRAY_A ) ?: [] as $row ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
			$out[ $row['action'] ] = [ 'hits' => (int) $row['hits'], 'addresses' => (int) $row['addresses'] ];
		}
		return $out;
	}

	/** Countries with the most matched requests. */
	public static function countries( int $since, int $limit = 8 ): array {
		global $wpdb;
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT country, SUM(hits) hits FROM ' . Db::table( 'geo_log' ) . " WHERE last_at >= %d AND country <> '' GROUP BY country ORDER BY hits DESC LIMIT %d", $since, $limit ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return array_map( static fn( $r ) => [ 'country' => $r['country'], 'hits' => (int) $r['hits'] ], $rows ?: [] );
	}

	public static function first(): int {
		global $wpdb;
		return (int) $wpdb->get_var( 'SELECT MIN(first_at) FROM ' . Db::table( 'geo_log' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function prune( int $days ): int {
		global $wpdb;
		$table = Db::table( 'geo_log' );
		$gone  = (int) $wpdb->query( $wpdb->prepare( "DELETE FROM $table WHERE last_at < %d", time() - max( 1, $days ) * DAY_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$over  = (int) $wpdb->get_var( "SELECT COUNT(*) FROM $table" ) - self::MAX; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( $over > 0 ) {
			$gone += (int) $wpdb->query( $wpdb->prepare( "DELETE FROM $table ORDER BY last_at ASC LIMIT %d", $over ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
		return $gone;
	}

	public static function clear(): int {
		global $wpdb;
		return (int) $wpdb->query( 'DELETE FROM ' . Db::table( 'geo_log' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}
}
