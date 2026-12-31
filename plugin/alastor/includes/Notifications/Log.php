<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Notifications;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Crypto;
use Alastor\Core\Db;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * What happened to each message. "Accepted" means the mail server or service
 * took it, which is all a sender can know.
 */
final class Log {

	public const RETRY  = 'alastor_channels_retry';
	private const WAITS = [ 300, 1800, 7200 ]; // Seconds before the second, third and fourth attempt.

	public static function add( string $channel, array $m, string $state, ?\WP_Error $error ): int {
		global $wpdb;
		$data  = $error ? (array) $error->get_error_data() : [];
		$again = 'failed' === $state && 'test' !== $m['kind'] && self::worth_retrying( (int) ( $data['http_status'] ?? 0 ), $error );
		$next  = $again ? time() + max( self::WAITS[0], min( DAY_IN_SECONDS, (int) ( $data['retry_after'] ?? 0 ) ) ) : 0;
		$wpdb->insert( Db::table( 'deliveries' ), [
			'created_at'  => time(),
			'updated_at'  => time(),
			'channel'     => $channel,
			'kind'        => $m['kind'],
			'subject'     => Db::text( $m['subject'], 255 ),
			'items'       => count( $m['items'] ),
			'state'       => $again ? 'waiting' : $state,
			'attempts'    => 'skipped' === $state ? 0 : 1,
			'http_status' => (int) ( $data['http_status'] ?? 0 ),
			'error'       => $error ? Db::text( $error->get_error_message(), 500 ) : '',
			'next_try'    => $next,
			'payload'     => 'failed' === $state && 'test' !== $m['kind'] && 'email' !== $channel ? Crypto::encrypt( (string) wp_json_encode( [ 'items' => array_slice( $m['items'], 0, 100 ) ] + $m ) ) : null,
		] );
		if ( $again ) {
			self::schedule();
		}
		return (int) $wpdb->insert_id;
	}

	/** Email is sent by the core, which reports the result as an event. */
	public static function on_event( array $event ): void {
		if ( 'email' !== $event['object'] || ! in_array( $event['action'], [ 'notification.sent', 'notification.failed' ], true ) ) {
			return;
		}
		$c     = $event['context'];
		$kinds = [
			'alert'  => __( 'Alert', 'alastor' ),
			'digest' => __( 'Summary', 'alastor' ),
			'test'   => __( 'Test message', 'alastor' ),
		];
		$sent = 'notification.sent' === $event['action'];
		self::insert_plain( 'email', (string) ( $c['kind'] ?? 'alert' ), (string) ( $c['subject'] ?? '' ) ?: ( $kinds[ $c['kind'] ?? '' ] ?? __( 'Message', 'alastor' ) ), (int) ( $c['items'] ?? 0 ), $sent ? 'accepted' : 'failed', (string) ( $c['error'] ?? '' ) );
	}

	/** For mail that other parts send, such as reports. */
	public static function insert_plain( string $channel, string $kind, string $subject, int $items, string $state, string $error = '' ): void {
		global $wpdb;
		$wpdb->insert( Db::table( 'deliveries' ), [
			'created_at' => time(),
			'updated_at' => time(),
			'channel'    => $channel,
			'kind'       => $kind,
			'subject'    => Db::text( $subject, 255 ),
			'items'      => $items,
			'state'      => $state,
			'attempts'   => 1,
			'error'      => Db::text( $error, 500 ),
		] );
	}

	/** @return array{items:array,total:int} */
	public static function query( array $a ): array {
		global $wpdb;
		$t     = Db::table( 'deliveries' );
		$where = [ '1=1' ];
		$vals  = [];
		foreach ( [ 'channel', 'state' ] as $key ) {
			if ( ! empty( $a[ $key ] ) && is_string( $a[ $key ] ) ) {
				$where[] = "$key = %s";
				$vals[]  = $a[ $key ];
			}
		}
		$sql  = implode( ' AND ', $where );
		$per  = max( 1, min( 200, (int) ( $a['per_page'] ?? 25 ) ) );
		$skip = ( max( 1, (int) ( $a['page'] ?? 1 ) ) - 1 ) * $per;
		$n    = "SELECT COUNT(*) FROM $t WHERE $sql";
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT id,created_at,updated_at,channel,kind,subject,items,state,attempts,http_status,error,next_try,(payload IS NOT NULL) AS can_retry FROM $t WHERE $sql ORDER BY id DESC LIMIT %d OFFSET %d", array_merge( $vals, [ $per, $skip ] ) ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		foreach ( $rows as &$row ) {
			foreach ( [ 'id', 'created_at', 'updated_at', 'items', 'attempts', 'http_status', 'next_try' ] as $k ) {
				$row[ $k ] = (int) $row[ $k ];
			}
			$row['can_retry']     = (bool) $row['can_retry'] && in_array( $row['state'], [ 'failed', 'waiting' ], true );
			$row['channel_label'] = Channels::label( $row['channel'] );
		}
		return [ 'items' => $rows, 'total' => (int) $wpdb->get_var( $vals ? $wpdb->prepare( $n, $vals ) : $n ) ]; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function waiting(): int {
		global $wpdb;
		return (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Db::table( 'deliveries' ) . " WHERE state = 'waiting'" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function failed_since( int $time ): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Db::table( 'deliveries' ) . " WHERE state = 'failed' AND kind <> 'test' AND updated_at >= %d", $time ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Sends one stored message again. */
	public static function retry( int $id ): array|\WP_Error {
		global $wpdb;
		$t   = Db::table( 'deliveries' );
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $t WHERE id = %d", $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( ! $row ) {
			return new \WP_Error( 'alastor_not_found', __( 'This entry no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		if ( ! in_array( $row['state'], [ 'failed', 'waiting' ], true ) ) {
			return new \WP_Error( 'alastor_conflict', __( 'This message does not need another attempt.', 'alastor' ), [ 'status' => 409 ] );
		}
		$m = $row['payload'] ? json_decode( (string) Crypto::decrypt( $row['payload'] ), true ) : null;
		if ( ! is_array( $m ) ) {
			return new \WP_Error( 'alastor_gone', __( 'The content of this message is no longer stored, so it cannot be sent again.', 'alastor' ), [ 'status' => 409 ] );
		}
		// Takes the row, so two runs do not send it twice.
		$mine = $wpdb->query( $wpdb->prepare( "UPDATE $t SET state = 'sending', updated_at = %d WHERE id = %d AND state = %s", time(), $id, $row['state'] ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( ! $mine ) {
			return new \WP_Error( 'alastor_conflict', __( 'This message is being sent right now.', 'alastor' ), [ 'status' => 409 ] );
		}
		$result = Channels::send( $row['channel'], $m );
		$tries  = (int) $row['attempts'] + 1;
		$data   = is_wp_error( $result ) ? (array) $result->get_error_data() : [];
		$wait   = self::WAITS[ $tries - 1 ] ?? 0;
		$again  = is_wp_error( $result ) && $wait && self::worth_retrying( (int) ( $data['http_status'] ?? 0 ), $result );
		$wpdb->update( $t, [
			'state'       => true === $result ? 'accepted' : ( $again ? 'waiting' : 'failed' ),
			'attempts'    => $tries,
			'updated_at'  => time(),
			'http_status' => (int) ( $data['http_status'] ?? 0 ),
			'error'       => is_wp_error( $result ) ? Db::text( $result->get_error_message(), 500 ) : '',
			'next_try'    => $again ? time() + max( $wait, min( DAY_IN_SECONDS, (int) ( $data['retry_after'] ?? 0 ) ) ) : 0,
			'payload'     => true === $result ? null : $row['payload'],
		], [ 'id' => $id ] );
		Audit::log( true === $result ? 'notification.sent' : 'notification.failed', $row['channel'], true === $result ? 'success' : 'failed', [ 'kind' => $row['kind'], 'subject' => $row['subject'], 'attempt' => $tries ], true === $result ? 'info' : 'warning' );
		self::schedule();
		return is_wp_error( $result ) ? $result : [ 'ok' => true, 'message' => __( 'The service accepted the message.', 'alastor' ) ];
	}

	/** Single cron event: everything whose waiting time is over. */
	public static function run_due(): void {
		global $wpdb;
		$t   = Db::table( 'deliveries' );
		$ids = (array) $wpdb->get_col( $wpdb->prepare( "SELECT id FROM $t WHERE state = 'waiting' AND next_try <= %d ORDER BY id LIMIT 10", time() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		foreach ( $ids as $id ) {
			self::retry( (int) $id );
		}
		self::schedule();
	}

	public static function daily(): void {
		global $wpdb;
		$t = Db::table( 'deliveries' );
		$wpdb->query( $wpdb->prepare( "UPDATE $t SET state = 'failed', next_try = 0 WHERE state = 'sending' AND updated_at < %d", time() - HOUR_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$wpdb->query( $wpdb->prepare( "UPDATE $t SET payload = NULL WHERE state = 'failed' AND updated_at < %d", time() - 3 * DAY_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$wpdb->query( $wpdb->prepare( "DELETE FROM $t WHERE created_at < %d LIMIT 20000", time() - DAY_IN_SECONDS * (int) Settings::get( 'channels.log_days', 60 ) ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		self::schedule();
	}

	/** The WordPress salts change: waiting messages are encrypted again with the new key. */
	public static function rekey( callable $convert ): void {
		global $wpdb;
		$t = Db::table( 'deliveries' );
		foreach ( (array) $wpdb->get_results( "SELECT id, payload FROM $t WHERE payload IS NOT NULL", ARRAY_A ) as $row ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$new = $convert( $row['payload'] );
			if ( null !== $new ) {
				$wpdb->update( $t, [ 'payload' => $new ], [ 'id' => $row['id'] ] );
			}
		}
	}

	private static function schedule(): void {
		global $wpdb;
		$next = (int) $wpdb->get_var( 'SELECT MIN(next_try) FROM ' . Db::table( 'deliveries' ) . " WHERE state = 'waiting'" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$have = wp_next_scheduled( self::RETRY );
		if ( $next && ( ! $have || $have > $next + 60 ) ) {
			wp_clear_scheduled_hook( self::RETRY );
			wp_schedule_single_event( max( time() + 5, $next ), self::RETRY );
		}
	}

	/** A wrong address or a revoked token does not get better by waiting. */
	private static function worth_retrying( int $status, ?\WP_Error $error ): bool {
		return 'alastor_not_set_up' !== $error?->get_error_code() && ( 0 === $status || 408 === $status || 429 === $status || $status >= 500 );
	}
}
