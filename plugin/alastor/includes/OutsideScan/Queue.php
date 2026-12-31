<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\OutsideScan;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\{Db, Findings};

defined( 'ABSPATH' ) || exit;

/** A checked result that waits to be imported: row 0 is the summary, the others are one finding each. */
final class Queue {

	public static function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_outside_queue (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  batch char(32) NOT NULL DEFAULT '',
  seq int(10) unsigned NOT NULL DEFAULT 0,
  data longtext NULL,
  PRIMARY KEY  (id),
  UNIQUE KEY batch_seq (batch,seq)
) $charset;",
		];
	}

	/** @return string Name of the batch, or an empty text when the database did not take it. */
	public static function put( array $summary, array $findings ): string {
		global $wpdb;
		$t     = Db::table( 'outside_queue' );
		$batch = bin2hex( random_bytes( 16 ) );
		$rows  = array_merge( [ $summary ], array_values( $findings ) );
		foreach ( array_chunk( $rows, 50, true ) as $part ) {
			$vals = [];
			foreach ( $part as $seq => $row ) {
				array_push( $vals, $batch, $seq, Db::encode( $row ) );
			}
			if ( ! $wpdb->query( $wpdb->prepare( "INSERT INTO $t (batch, seq, data) VALUES " . implode( ',', array_fill( 0, count( $part ), '(%s,%d,%s)' ) ), $vals ) ) ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
				self::forget( $batch );
				return '';
			}
		}
		return $batch;
	}

	public static function count( string $batch ): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Db::table( 'outside_queue' ) . ' WHERE batch = %s', $batch ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** @return array<int,array> Findings after a position, by position. A row that cannot be read stops the import. */
	public static function read( string $batch, int $after, int $limit ): array {
		global $wpdb;
		$rows = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT seq, data FROM ' . Db::table( 'outside_queue' ) . ' WHERE batch = %s AND seq > %d ORDER BY seq LIMIT %d', $batch, $after, $limit ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return array_map( static fn( $data ) => Db::decode( $data ) ?? throw new \RuntimeException( __( 'The uploaded result is damaged in the database. Import the file again.', 'alastor' ) ), array_column( $rows, 'data', 'seq' ) );
	}

	public static function summary( string $batch ): ?array {
		global $wpdb;
		return Db::decode( $wpdb->get_var( $wpdb->prepare( 'SELECT data FROM ' . Db::table( 'outside_queue' ) . ' WHERE batch = %s AND seq = 0', $batch ) ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function forget( string $batch ): void {
		global $wpdb;
		$wpdb->delete( Db::table( 'outside_queue' ), [ 'batch' => $batch ] );
	}

	/** Removes what earlier imports left behind when they failed. */
	public static function forget_others( string $batch ): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'outside_queue' ) . ' WHERE batch <> %s', $batch ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Highest number of a finding, to tell new findings from known ones afterwards. */
	public static function last_finding(): int {
		global $wpdb;
		return (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'findings' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Findings this import stored or saw again. */
	public static function stored( int $job, int $after = 0 ): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Db::table( 'findings' ) . ' WHERE scan_id = %d AND module = %s AND id > %d', $job, Import::MODULE, $after ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Open findings of earlier results that are not in this one. */
	public static function left_over( int $job ): int {
		return self::left( 'COUNT(*)', $job, 0, 1 )[0] ?? 0;
	}

	/** @return int[] */
	public static function left_over_ids( int $job, int $after, int $limit ): array {
		return self::left( 'id', $job, $after, $limit );
	}

	/** @return int[] */
	private static function left( string $what, int $job, int $after, int $limit ): array {
		global $wpdb;
		$open = implode( ',', array_fill( 0, count( Findings::OPEN ), '%s' ) );
		return array_map( 'intval', (array) $wpdb->get_col( $wpdb->prepare( "SELECT $what FROM " . Db::table( 'findings' ) . " WHERE module = %s AND scan_id <> %d AND id > %d AND status IN ($open) ORDER BY id LIMIT %d", array_merge( [ Import::MODULE, $job, $after ], Findings::OPEN, [ $limit ] ) ) ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
	}
}
