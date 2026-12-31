<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Scanner;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\{Db, Findings, Jobs, Paths};

defined( 'ABSPATH' ) || exit;

/**
 * What the scanner remembers: state of each file, results of each scan, and what could not be checked.
 */
final class Store {

	private const KEEP = 30;

	public static function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_scan_files (
  path_hash char(40) NOT NULL DEFAULT '',
  path text NULL,
  size bigint(20) unsigned NOT NULL DEFAULT 0,
  mtime bigint(20) NOT NULL DEFAULT 0,
  ctime bigint(20) NOT NULL DEFAULT 0,
  sha256 char(64) NOT NULL DEFAULT '',
  engine varchar(20) NOT NULL DEFAULT '',
  hits int(10) unsigned NOT NULL DEFAULT 0,
  read_at bigint(20) unsigned NOT NULL DEFAULT 0,
  scan_id bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (path_hash),
  KEY scan_id (scan_id)
) $charset;",
			"CREATE TABLE {$prefix}alastor_scan_hits (
  scan_id bigint(20) unsigned NOT NULL DEFAULT 0,
  fingerprint char(40) NOT NULL DEFAULT '',
  finding_id bigint(20) unsigned NOT NULL DEFAULT 0,
  rule_id varchar(100) NOT NULL DEFAULT '',
  title varchar(255) NOT NULL DEFAULT '',
  severity varchar(10) NOT NULL DEFAULT '',
  confidence varchar(10) NOT NULL DEFAULT '',
  object_type varchar(20) NOT NULL DEFAULT '',
  object text NULL,
  PRIMARY KEY  (scan_id,fingerprint)
) $charset;",
			"CREATE TABLE {$prefix}alastor_scan_skips (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  scan_id bigint(20) unsigned NOT NULL DEFAULT 0,
  path_hash char(40) NOT NULL DEFAULT '',
  path text NULL,
  reason varchar(20) NOT NULL DEFAULT '',
  PRIMARY KEY  (id),
  UNIQUE KEY scan_path (scan_id,path_hash),
  KEY scan_reason (scan_id,reason)
) $charset;",
		];
	}

	/** @param string[] $rels @return array<string,array> Rows by path. */
	public static function files( array $rels ): array {
		global $wpdb;
		if ( ! $rels ) {
			return [];
		}
		$hashes = array_map( 'sha1', $rels );
		$rows   = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'scan_files' ) . ' WHERE path_hash IN (' . implode( ',', array_fill( 0, count( $hashes ), '%s' ) ) . ')', $hashes ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return array_column( $rows, null, 'path_hash' );
	}

	public static function save_file( array $row ): void {
		global $wpdb;
		$wpdb->replace( Db::table( 'scan_files' ), [ 'path_hash' => sha1( $row['path'] ), 'path' => Db::text( $row['path'], 4000 ) ] + $row );
	}

	/**
	 * Saves many files with one query. If the database refuses it, each file is saved alone.
	 *
	 * @param array[] $rows
	 */
	public static function save_files( array $rows ): void {
		global $wpdb;
		if ( ! $rows ) {
			return;
		}
		$vals = [];
		foreach ( $rows as $r ) {
			array_push( $vals, sha1( $r['path'] ), Db::text( $r['path'], 4000 ), $r['size'], $r['mtime'], $r['ctime'], $r['sha256'], $r['engine'], $r['hits'], $r['read_at'], $r['scan_id'] );
		}
		$ok = $wpdb->query( $wpdb->prepare( 'REPLACE INTO ' . Db::table( 'scan_files' ) . ' (path_hash, path, size, mtime, ctime, sha256, engine, hits, read_at, scan_id) VALUES ' . implode( ',', array_fill( 0, count( $rows ), '(%s, %s, %d, %d, %d, %s, %s, %d, %d, %d)' ) ), $vals ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		if ( false === $ok ) {
			array_map( [ self::class, 'save_file' ], $rows );
		}
	}

	/** @param string[] $hashes */
	public static function seen( array $hashes, int $scan ): void {
		global $wpdb;
		if ( $hashes ) {
			$wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'scan_files' ) . ' SET scan_id = %d WHERE path_hash IN (' . implode( ',', array_fill( 0, count( $hashes ), '%s' ) ) . ')', array_merge( [ $scan ], $hashes ) ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
	}

	public static function skip( int $scan, string $path, string $reason ): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'INSERT IGNORE INTO ' . Db::table( 'scan_skips' ) . ' (scan_id, path_hash, path, reason) VALUES (%d, %s, %s, %s)', $scan, sha1( $path ), Db::text( $path, 4000 ), $reason ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Number of entries that were not checked, per reason. */
	public static function skipped( int $scan ): array {
		global $wpdb;
		$rows = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT reason, COUNT(*) AS n FROM ' . Db::table( 'scan_skips' ) . ' WHERE scan_id = %d GROUP BY reason', $scan ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return array_map( 'intval', array_column( $rows, 'n', 'reason' ) );
	}

	public static function skips( int $scan, string $reason, string $search, int $page, int $per ): array {
		global $wpdb;
		$t    = Db::table( 'scan_skips' );
		$sql  = 'scan_id = %d' . ( '' !== $reason ? ' AND reason = %s' : '' ) . ( '' !== $search ? ' AND path LIKE %s' : '' );
		$vals = array_merge( [ $scan ], '' !== $reason ? [ $reason ] : [], '' !== $search ? [ '%' . $wpdb->esc_like( $search ) . '%' ] : [] );
		return [
			'items' => (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, path, reason FROM $t WHERE $sql ORDER BY id LIMIT %d OFFSET %d", array_merge( $vals, [ $per, ( $page - 1 ) * $per ] ) ), ARRAY_A ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
			'total' => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $t WHERE $sql", $vals ) ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		];
	}

	/** Stores a hit as a finding and as a result of this scan. */
	public static function hit( array $hit, string $object_type, string $object, int $scan, array $facts = [], string $field = '' ): int {
		global $wpdb;
		$print = Findings::fingerprint( 'scanner', $hit['rule_id'], $object . ( '' !== $field ? '#' . $field : '' ) );
		$id    = Findings::upsert( [
			'module'      => 'scanner',
			'object_type' => $object_type,
			'object'      => $object,
			'fingerprint' => $print,
			'scan_id'     => $scan,
			'evidence'    => $hit['evidence'] + $facts,
		] + $hit );
		if ( $scan ) {
			$wpdb->replace( Db::table( 'scan_hits' ), [
				'scan_id'     => $scan,
				'fingerprint' => $print,
				'finding_id'  => $id,
				'rule_id'     => $hit['rule_id'],
				'title'       => $hit['title'],
				'severity'    => $hit['severity'],
				'confidence'  => $hit['confidence'],
				'object_type' => $object_type,
				'object'      => Db::text( $object, 4000 ),
			] );
		}
		return $id;
	}

	/** Results of one scan, worst first, with the present status of each finding. */
	public static function hits( int $scan ): array {
		global $wpdb;
		$h    = Db::table( 'scan_hits' );
		$f    = Db::table( 'findings' );
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT h.*, f.status FROM $h h LEFT JOIN $f f ON f.id = h.finding_id WHERE h.scan_id = %d ORDER BY FIELD(h.severity,'critical','high','medium','low','info'), h.object LIMIT 5000", $scan ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return array_map( static fn( $r ) => [ 'id' => $r['fingerprint'], 'finding_id' => null === $r['status'] ? 0 : (int) $r['finding_id'] ] + $r, $rows );
	}

	/**
	 * Closes findings that this scan looked at again and did not see any more. What the scan did not cover stays open.
	 *
	 * @param string[] $tables Database parts that were read completely.
	 */
	public static function close( int $scan, array $tables ): int {
		global $wpdb;
		$n    = 0;
		$open = Findings::query( [ 'module' => 'scanner', 'status' => 'open', 'per_page' => 5000 ] )['items'];
		$open = array_filter( $open, static fn( $f ) => (int) $f['scan_id'] < $scan );
		$rows = self::files( array_column( array_filter( $open, static fn( $f ) => 'file' === $f['object_type'] ), 'object' ) );
		foreach ( $open as $f ) {
			$why = '';
			if ( 'file' === $f['object_type'] ) {
				clearstatcache();
				if ( ! file_exists( Paths::abs( $f['object'] ) ) ) {
					$why = __( 'The file is gone.', 'alastor' );
				} elseif ( $scan === (int) ( $rows[ sha1( $f['object'] ) ]['scan_id'] ?? 0 ) ) {
					$why = __( 'The newest scan read the file again and no longer finds it.', 'alastor' );
				}
			} else {
				$need = [ 'option' => [ 'options' ], 'post' => [ 'posts', 'postmeta' ], 'url' => [ 'comments' ] ][ $f['object_type'] ] ?? [ '-' ];
				if ( ! array_diff( $need, $tables ) ) {
					$why = __( 'The newest scan read the database again and no longer finds it.', 'alastor' );
				}
			}
			if ( '' !== $why && true === Findings::set_status( (int) $f['id'], 'resolved', $why ) ) {
				++$n;
			}
		}
		return $n;
	}

	/** Difference between two scans. @return array{added:array,gone:array,same:int} */
	public static function compare( int $old, int $new ): array {
		$a = array_column( self::hits( $old ), null, 'id' );
		$b = array_column( self::hits( $new ), null, 'id' );
		return [
			'added' => array_values( array_diff_key( $b, $a ) ),
			'gone'  => array_values( array_diff_key( $a, $b ) ),
			'same'  => count( array_intersect_key( $a, $b ) ),
		];
	}

	/** Keeps the details of the newest scans, and forgets files that were not there for the last ones. */
	public static function prune(): void {
		global $wpdb;
		$jobs = Jobs::history( ScanJob::TYPE, self::KEEP + 1 );
		if ( count( $jobs ) > self::KEEP ) {
			$min = $jobs[ self::KEEP - 1 ]->id;
			foreach ( [ 'scan_hits', 'scan_skips', 'scan_files' ] as $t ) {
				$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( $t ) . ' WHERE scan_id < %d', $min ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			}
		}
	}
}
