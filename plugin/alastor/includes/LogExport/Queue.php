<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\LogExport;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Activity\Chain;
use Alastor\Activity\Labels;
use Alastor\Core\Db;

defined( 'ABSPATH' ) || exit;

/**
 * What still has to leave the site, one row for each entry and place. The row
 * holds the number of the entry, not its text. The text is read when it is
 * sent, so an entry that was deleted while it waited is reported as missing.
 *
 * Kinds: event (event_id is the number in the log), summary (event_id is the
 * day, 20261228) and notice (event_id is a time; the text is in "data").
 */
final class Queue {

	/** Above this number nothing is added. The log itself keeps the rest, and it follows when there is room. */
	public const MAX = 20000;

	public const LATE = 900; // Seconds in which an entry with a lower number may still appear.

	/** Adds entries that are new since the last time. Call it while holding the lock of the sender. */
	public static function fill( array $t, int $limit = 1000 ): array {
		global $wpdb;
		$q = Db::table( 'export_queue' );
		$e = Db::table( 'events' );
		$t = self::summary( $t );
		$t = self::areas( $t );
		if ( 'email' === $t['type'] || self::waiting( $t['id'] ) >= self::max() ) {
			return $t;
		}
		$end = (int) $wpdb->get_var( "SELECT MAX(id) FROM $e" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( '' !== $wpdb->last_error ) {
			return $t;
		}
		if ( $end < $t['read_to'] ) {
			// The newest entries are gone, or the table was emptied and counts from the start again.
			self::notice( $t['id'], Format::own( 'log.entry_missing', sprintf( 'Entries %d to %d', $end + 1, $t['read_to'] ), [ 'log_ends_at' => $end, 'was_read_to' => $t['read_to'] ], 'critical' ) );
			$wpdb->query( $wpdb->prepare( "DELETE FROM $q WHERE target_id = %d AND kind = 'event' AND state <> 'waiting' AND event_id > %d", $t['id'], $end ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$t['read_to']  = $end;
			$t['start_id'] = min( $t['start_id'], $end );
			Targets::set( $t['id'], [ 'read_to' => $t['read_to'], 'start_id' => $t['start_id'] ] );
		}
		$first = $t['read_to'] > 0 && $end > $t['read_to'] ? (int) $wpdb->get_var( "SELECT MIN(id) FROM $e" ) : 0; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( $first > $t['read_to'] + 1 ) {
			// The log lost its oldest entries before they were read, for example in a flood while the place was down.
			self::notice( $t['id'], Format::own( 'log.entry_missing', sprintf( 'Entries %d to %d', $t['read_to'] + 1, $first - 1 ), [ 'log_starts_at' => $first, 'was_read_to' => $t['read_to'] ], 'critical' ) );
			$t['read_to'] = $first - 1;
			Targets::set( $t['id'], [ 'read_to' => $t['read_to'] ] );
		}
		$low  = max( $t['start_id'], $t['read_to'] - 200 );
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, action, level FROM $e WHERE id > %d AND ( id > %d OR created_at > %d ) ORDER BY id LIMIT %d", $low, $t['read_to'], time() - self::LATE, $limit ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$add  = [];
		foreach ( $rows as $row ) {
			if ( self::matches( $row, $t ) ) {
				$add[] = (int) $row['id'];
			}
		}
		foreach ( array_chunk( $add, 200 ) as $ids ) {
			$values = implode( ',', array_map( static fn( $id ) => $wpdb->prepare( "(%d,'event',%d,'waiting',%d)", $t['id'], $id, time() ), $ids ) );
			if ( false === $wpdb->query( "INSERT IGNORE INTO $q (target_id,kind,event_id,state,queued_at) VALUES $values" ) ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				return $t; // read_to stays, so they are added the next time.
			}
		}
		$last = $rows ? (int) end( $rows )['id'] : 0;
		if ( $last > $t['read_to'] ) {
			$t['read_to'] = $last;
			Targets::set( $t['id'], [ 'read_to' => $last ] );
		}
		return $t;
	}

	/** Does the owner want this entry at this place? What concerns the copy itself always goes. */
	public static function matches( array $row, array $t ): bool {
		if ( str_starts_with( $row['action'], 'logexport.' ) || in_array( $row['action'], [ 'activity.seal_restarted', 'plugin.deactivated' ], true ) ) {
			return true;
		}
		return array_search( $row['level'], Targets::LEVELS, true ) >= array_search( $t['min_level'], Targets::LEVELS, true )
			&& ( ! $t['areas'] || ! class_exists( Labels::class ) || in_array( Labels::area( $row['action'] ), $t['areas'], true ) );
	}

	/**
	 * A seal for the finished days since the last one. Normally that is yesterday. If nothing ran for some
	 * days, or the place was off, one seal covers all of them, so no day is left out.
	 */
	private static function summary( array $t ): array {
		if ( ! $t['started_at'] ) {
			return $t;
		}
		$day   = (int) ( new \DateTimeImmutable( 'yesterday', wp_timezone() ) )->format( 'Ymd' );
		$first = $t['sealed_to'] ? (int) \DateTimeImmutable::createFromFormat( '!Ymd', (string) $t['sealed_to'], wp_timezone() )->modify( '+1 day' )->format( 'Ymd' ) : (int) wp_date( 'Ymd', $t['started_at'] );
		if ( $first > $day ) {
			return $t;
		}
		if ( class_exists( Chain::class ) && \Alastor\Core\Settings::get( 'activity.chain' ) ) {
			Chain::seal( 5000 );
		}
		if ( ! self::add( $t['id'], 'summary', $day, Seal::days( (string) $first, (string) $day ) ) ) {
			return $t; // Not stored, so it is tried again.
		}
		Targets::set( $t['id'], [ 'sealed_to' => $day ] );
		$t['sealed_to'] = $day;
		return $t;
	}

	/**
	 * An update of ALASTOR can move an action to another area. Entries from before were chosen by the old
	 * areas, so a comparison must not ask for them by the new ones.
	 */
	private static function areas( array $t ): array {
		if ( ! class_exists( Labels::class ) ) {
			return $t;
		}
		$map = substr( md5( (string) wp_json_encode( array_map( static fn( $a ) => Labels::prefixes( [ $a['id'] ] ), Labels::areas() ) ) ), 0, 8 );
		if ( $t['areas'] && $t['map'] !== $map ) {
			$set = [ 'map' => $map ] + ( '' !== $t['map'] ? [ 'start_id' => max( $t['start_id'], $t['read_to'] ) ] : [] );
			Targets::set( $t['id'], $set );
			$t = $set + $t;
		}
		return $t;
	}

	public static function notice( int $target, array $row ): void {
		self::add( $target, 'notice', (int) ( microtime( true ) * 1000 ), $row );
	}

	private static function add( int $target, string $kind, int $number, array $data ): bool {
		global $wpdb;
		return false !== $wpdb->query( $wpdb->prepare( 'INSERT IGNORE INTO ' . Db::table( 'export_queue' ) . " (target_id,kind,event_id,state,queued_at,data) VALUES (%d,%s,%d,'waiting',%d,%s)", $target, $kind, $number, time(), Db::encode( $data ) ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** The next rows in order. Nothing overtakes an entry that waits. */
	public static function next( int $target, int $limit ): array {
		global $wpdb;
		return (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'export_queue' ) . " WHERE target_id = %d AND state = 'waiting' ORDER BY id LIMIT %d", $target, $limit ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/**
	 * The documents for these rows, in the same order.
	 *
	 * @return array<int,array>
	 */
	public static function docs( array $rows, string $people ): array {
		global $wpdb;
		$ids    = array_map( static fn( $r ) => (int) $r['event_id'], array_filter( $rows, static fn( $r ) => 'event' === $r['kind'] ) );
		$events = $ids ? array_column( (array) $wpdb->get_results( 'SELECT * FROM ' . Db::table( 'events' ) . ' WHERE id IN (' . implode( ',', $ids ) . ')', ARRAY_A ), null, 'id' ) : []; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( '' !== $wpdb->last_error ) {
			throw new \RuntimeException( 'The log could not be read: ' . $wpdb->last_error ); // Not the same as "gone".
		}
		$out = [];
		foreach ( $rows as $r ) {
			$row = match ( $r['kind'] ) {
				'event'   => $events[ $r['event_id'] ] ?? Format::own( 'log.entry_missing', 'Entry ' . $r['event_id'], [ 'entry' => (int) $r['event_id'], 'waiting_since' => gmdate( 'c', (int) $r['queued_at'] ) ], 'critical' ),
				'summary' => Seal::row( Db::decode( $r['data'] ) ?? [] ),
				default   => ( Db::decode( $r['data'] ) ?? [] ) + Format::own( 'log.test', '' ),
			};
			$out[] = Format::ecs( $row, $people );
		}
		return $out;
	}

	/** False when the database did not store it. Then the caller must stop, or it would send the same rows again. */
	public static function mark( array $rows, string $state, string $error = '' ): bool {
		global $wpdb;
		$ids = implode( ',', array_map( static fn( $r ) => (int) $r['id'], $rows ) );
		return '' === $ids || false !== $wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'export_queue' ) . " SET state = %s, tries = tries + 1, sent_at = %d, error = %s WHERE id IN ($ids)", $state, 'waiting' === $state ? 0 : time(), Db::text( $error, 300 ) ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function waiting( int $target ): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Db::table( 'export_queue' ) . " WHERE target_id = %d AND state = 'waiting'", $target ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** For the list of places. */
	public static function numbers( array $t ): array {
		global $wpdb;
		$q = Db::table( 'export_queue' );
		$r = (array) $wpdb->get_row( $wpdb->prepare( "SELECT SUM(state='waiting') AS waiting, SUM(state='refused') AS refused, MIN(CASE WHEN state='waiting' THEN queued_at END) AS oldest FROM $q WHERE target_id = %d", $t['id'] ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		// Entries that were not looked at yet. While the place is on, this is more than zero only when the queue is full.
		$rest = $t['started_at'] && 'email' !== $t['type'] ? (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Db::table( 'events' ) . ' WHERE id > %d', $t['read_to'] ) ) : 0; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [ 'waiting' => (int) ( $r['waiting'] ?? 0 ), 'refused' => (int) ( $r['refused'] ?? 0 ), 'oldest' => (int) ( $r['oldest'] ?? 0 ) ?: null, 'unread' => $rest ];
	}

	/** @return array{items:array,total:int} */
	public static function query( array $a ): array {
		global $wpdb;
		$q     = Db::table( 'export_queue' );
		$where = [ '1=1' ];
		$vals  = [];
		if ( ! empty( $a['target_id'] ) ) {
			$where[] = 'q.target_id = %d';
			$vals[]  = (int) $a['target_id'];
		}
		if ( ! empty( $a['state'] ) && is_string( $a['state'] ) ) {
			$where[] = 'q.state = %s';
			$vals[]  = $a['state'];
		}
		$sql  = implode( ' AND ', $where );
		$per  = max( 1, min( 200, (int) ( $a['per_page'] ?? 25 ) ) );
		$skip = ( max( 1, (int) ( $a['page'] ?? 1 ) ) - 1 ) * $per;
		$n    = "SELECT COUNT(*) FROM $q q WHERE $sql";
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT q.id, q.target_id, q.kind, q.event_id, q.state, q.tries, q.queued_at, q.sent_at, q.error, t.name AS target, e.action, e.object FROM $q q LEFT JOIN " . Db::table( 'export_targets' ) . ' t ON t.id = q.target_id LEFT JOIN ' . Db::table( 'events' ) . " e ON q.kind = 'event' AND e.id = q.event_id WHERE $sql ORDER BY q.id DESC LIMIT %d OFFSET %d", array_merge( $vals, [ $per, $skip ] ) ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		foreach ( $rows as &$row ) {
			foreach ( [ 'id', 'target_id', 'event_id', 'tries', 'queued_at', 'sent_at' ] as $k ) {
				$row[ $k ] = (int) $row[ $k ];
			}
			$row['title'] = match ( $row['kind'] ) {
				'event'   => $row['action'] ? Format::title( $row['action'] ) : __( 'No longer in the log', 'alastor' ),
				'summary' => Format::title( 'log.summary' ),
				default   => __( 'Note about the log', 'alastor' ),
			};
			if ( 'summary' === $row['kind'] ) {
				$row['object'] = substr_replace( substr_replace( (string) $row['event_id'], '-', 6, 0 ), '-', 4, 0 );
			}
			$row['target'] = (string) $row['target'];
			$row['object'] = (string) $row['object'];
		}
		return [ 'items' => $rows, 'total' => (int) $wpdb->get_var( $vals ? $wpdb->prepare( $n, $vals ) : $n ) ]; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** An entry that the place refused goes back into the queue. */
	public static function again( int $id ): bool {
		global $wpdb;
		return (bool) $wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'export_queue' ) . " SET state = 'waiting', tries = 0, sent_at = 0, error = '' WHERE id = %d AND state = 'refused'", $id ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** The same for everything that this place refused. They go first, in their old order. */
	public static function again_all( int $target ): int {
		global $wpdb;
		return (int) $wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'export_queue' ) . " SET state = 'waiting', tries = 0, sent_at = 0, error = '' WHERE target_id = %d AND state = 'refused'", $target ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function prune(): void {
		global $wpdb;
		$q   = Db::table( 'export_queue' );
		$end = time() + 20;
		foreach ( [ 'sent' => WEEK_IN_SECONDS, 'refused' => 30 * DAY_IN_SECONDS ] as $state => $age ) {
			do {
				$n = (int) $wpdb->query( $wpdb->prepare( "DELETE FROM $q WHERE state = %s AND sent_at < %d LIMIT 10000", $state, time() - $age ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			} while ( 10000 === $n && time() < $end );
		}
	}

	public static function max(): int {
		return max( 100, (int) apply_filters( 'alastor_log_export_max_waiting', self::MAX ) );
	}
}
