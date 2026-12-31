<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\General;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Activity\Chain;
use Alastor\Core\Audit;
use Alastor\Core\Db;

defined( 'ABSPATH' ) || exit;

/**
 * Stored records the owner can delete by hand, with their size and age.
 */
final class Data {

	/** kind => table, time column, extra condition, label. */
	private static function kinds(): array {
		return [
			'events'     => [ 'events', 'created_at', '1=1', __( 'Activity log', 'alastor' ) ],
			'findings'   => [ 'findings', 'resolved_at', "status = 'resolved' AND resolved_at > 0", __( 'Resolved findings', 'alastor' ) ],
			'deliveries' => [ 'deliveries', 'created_at', '1=1', __( 'Delivery log of notifications', 'alastor' ) ],
			'reports'    => [ 'reports', 'created_at', '1=1', __( 'Reports', 'alastor' ) ],
			'jobs'       => [ 'jobs', 'finished_at', "state NOT IN ('queued','running','paused','cancelling') AND finished_at > 0", __( 'History of finished jobs', 'alastor' ) ],
		];
	}

	public static function list(): array {
		global $wpdb;
		$out = [];
		foreach ( self::kinds() as $id => [ $table, $time, $where, $label ] ) {
			$row   = $wpdb->get_row( 'SELECT COUNT(*) AS n, MIN(' . $time . ') AS oldest FROM ' . Db::table( $table ) . " WHERE $where", ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$out[] = [ 'id' => $id, 'label' => $label, 'count' => (int) ( $row['n'] ?? 0 ), 'oldest' => (int) ( $row['oldest'] ?? 0 ) ?: null ];
		}
		return $out;
	}

	public static function preview( string $kind, int $days ): array|\WP_Error {
		global $wpdb;
		if ( ! isset( self::kinds()[ $kind ] ) ) {
			return new \WP_Error( 'alastor_not_found', __( 'This kind of data does not exist.', 'alastor' ), [ 'status' => 404 ] );
		}
		[ $table, $time, $where, $label ] = self::kinds()[ $kind ];
		$n = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Db::table( $table ) . " WHERE $where AND $time < %d", self::before( $days ) ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [
			/* translators: 1: number of records, 2: kind of data. */
			'summary'    => $n ? sprintf( _n( '%1$s record is deleted for good: %2$s.', '%1$s records are deleted for good: %2$s.', $n, 'alastor' ), number_format_i18n( $n ), $label ) : __( 'No record is that old. Nothing is deleted.', 'alastor' ),
			/* translators: %d: number of days. */
			'changes'    => [ $days ? sprintf( _n( 'Records older than %d day', 'Records older than %d days', $days, 'alastor' ), $days ) : __( 'All records of this kind', 'alastor' ) ],
			'reversible' => false,
			'warnings'   => 'events' === $kind ? [ __( 'Without the log you can no longer see who did what before. Export it first if you may need it.', 'alastor' ) ] : [],
		];
	}

	public static function delete( string $kind, int $days ): array|\WP_Error {
		global $wpdb;
		if ( ! isset( self::kinds()[ $kind ] ) ) {
			return new \WP_Error( 'alastor_not_found', __( 'This kind of data does not exist.', 'alastor' ), [ 'status' => 404 ] );
		}
		[ $table, $time, $where ] = self::kinds()[ $kind ];
		$before = self::before( $days );
		if ( 'events' === $kind && class_exists( Chain::class ) ) {
			$n = Chain::delete_before( $before ); // Keeps the seal of the remaining entries valid.
		} else {
			$n = (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( $table ) . " WHERE $where AND $time < %d", $before ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
		Audit::log( 'events' === $kind ? 'events.deleted' : 'data.deleted', $kind, 'success', [ 'records' => $n, 'older_than_days' => $days ], 'warning' );
		/* translators: %s: number of records. */
		return [ 'ok' => true, 'message' => sprintf( _n( '%s record was deleted.', '%s records were deleted.', $n, 'alastor' ), number_format_i18n( $n ) ) ];
	}

	private static function before( int $days ): int {
		return $days > 0 ? time() - $days * DAY_IN_SECONDS : time() + 1;
	}
}
