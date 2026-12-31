<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

defined( 'ABSPATH' ) || exit;

/**
 * The activity log.
 */
final class Audit {

	/** @internal True in a request the site sends to itself to go on with a planned job. No visitor did that. */
	public static bool $own = false;

	/**
	 * @param string $action  Dotted name, for example "file.quarantined".
	 * @param string $object  What it was done to.
	 * @param string $outcome success, failed, blocked, partial, denied or info.
	 * @param string $level   info, notice, warning or critical.
	 * @param ?\WP_User $actor Who did it, when WordPress does not know that yet, as at the moment of a sign-in.
	 */
	public static function log( string $action, string $object, string $outcome, array $context = [], string $level = 'info', ?\WP_User $actor = null ): void {
		global $wpdb;
		$user = $actor ?? ( function_exists( 'wp_get_current_user' ) && did_action( 'set_current_user' ) ? wp_get_current_user() : null );
		if ( ! $user && function_exists( 'is_user_logged_in' ) && did_action( 'init' ) ) {
			$user = wp_get_current_user();
		}
		$event = [
			'created_at'  => time(),
			'level'       => in_array( $level, [ 'info', 'notice', 'warning', 'critical' ], true ) ? $level : 'info',
			'action'      => Db::text( $action, 80 ),
			'object'      => Db::text( Redact::text( $object ), 500 ),
			'outcome'     => Db::text( $outcome, 20 ),
			'actor_id'    => $user ? (int) $user->ID : 0,
			'actor_label' => $user && $user->ID ? Db::text( $user->user_login, 100 ) : '',
			'ip'          => Ip::client(),
			'source'      => self::source(),
			'context'     => Redact::data( $context ),
		];
		$row           = $event;
		$row['notify'] = Notifier::wants_event( $event ) ? 1 : 0;
		$json          = Db::encode( $event['context'] );
		$row['context'] = strlen( $json ) > 16384 ? Db::encode( [ 'note' => 'Details were longer than 16 KB and were not stored.' ] ) : $json;
		$shown         = $wpdb->suppress_errors( true );
		$ok            = $wpdb->insert( Db::table( 'events' ), $row );
		$wpdb->suppress_errors( $shown );
		$event['id'] = $ok ? (int) $wpdb->insert_id : 0;
		do_action( 'alastor_event', $event );
	}

	/**
	 * Filters: action (exact, or a prefix that ends in a dot or "*"), actions (list), level (list),
	 * outcome, object, actor_id, ip, source, search, from, to, page, per_page.
	 *
	 * @return array{items:array,total:int}
	 */
	public static function query( array $args = [] ): array {
		global $wpdb;
		$where = [ '1=1' ];
		$vals  = [];
		$names = array_filter( array_merge( (array) ( $args['actions'] ?? [] ), (array) ( $args['action'] ?? [] ) ), 'strlen' );
		if ( $names ) {
			$or = [];
			foreach ( $names as $name ) {
				if ( str_ends_with( $name, '*' ) || str_ends_with( $name, '.' ) ) {
					$or[]   = 'action LIKE %s';
					$vals[] = $wpdb->esc_like( rtrim( $name, '*' ) ) . '%';
				} else {
					$or[]   = 'action = %s';
					$vals[] = $name;
				}
			}
			$where[] = '(' . implode( ' OR ', $or ) . ')';
		}
		foreach ( [ 'level', 'outcome', 'object', 'ip', 'source' ] as $key ) {
			$list = array_values( array_filter( (array) ( $args[ $key ] ?? [] ), static fn( $v ) => '' !== $v && null !== $v ) );
			if ( $list ) {
				$where[] = "$key IN (" . implode( ',', array_fill( 0, count( $list ), '%s' ) ) . ')';
				$vals    = array_merge( $vals, array_map( 'strval', $list ) );
			}
		}
		if ( isset( $args['actor_id'] ) && '' !== $args['actor_id'] ) {
			$where[] = 'actor_id = %d';
			$vals[]  = (int) $args['actor_id'];
		}
		if ( ! empty( $args['from'] ) ) {
			$where[] = 'created_at >= %d';
			$vals[]  = (int) $args['from'];
		}
		if ( ! empty( $args['to'] ) ) {
			$where[] = 'created_at <= %d';
			$vals[]  = (int) $args['to'];
		}
		if ( ! empty( $args['search'] ) ) {
			$like    = '%' . $wpdb->esc_like( (string) $args['search'] ) . '%';
			$where[] = '(object LIKE %s OR action LIKE %s OR actor_label LIKE %s OR ip LIKE %s)';
			array_push( $vals, $like, $like, $like, $like );
		}
		$table = Db::table( 'events' );
		$sql   = implode( ' AND ', $where );
		$per   = min( 5000, max( 1, (int) ( $args['per_page'] ?? 50 ) ) );
		$skip  = ( max( 1, (int) ( $args['page'] ?? 1 ) ) - 1 ) * $per;
		$count = "SELECT COUNT(*) FROM $table WHERE $sql";
		$total = (int) $wpdb->get_var( $vals ? $wpdb->prepare( $count, $vals ) : $count ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$rows  = (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $table WHERE $sql ORDER BY id DESC LIMIT %d OFFSET %d", array_merge( $vals, [ $per, $skip ] ) ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		return [
			'items' => array_map( [ self::class, 'shape' ], $rows ),
			'total' => $total,
		];
	}

	public static function shape( array $row ): array {
		return [
			'id'         => (int) $row['id'],
			'created_at' => (int) $row['created_at'],
			'level'      => $row['level'],
			'action'     => $row['action'],
			'object'     => $row['object'],
			'outcome'    => $row['outcome'],
			'actor_id'   => (int) $row['actor_id'],
			'actor'      => $row['actor_label'],
			'ip'         => $row['ip'],
			'source'     => $row['source'],
			'context'    => (object) ( Db::decode( $row['context'] ) ?? [] ),
		];
	}

	/**
	 * Deletes events older than the retention time, and the oldest ones beyond 500,000 so that a flood of
	 * events cannot fill the database (filter: alastor_max_events). Returns the number removed.
	 */
	public static function prune(): int {
		global $wpdb;
		$days = (int) Settings::get( 'general.event_retention_days', 90 );
		$end  = time() + 20;
		$all  = 0;
		if ( $days > 0 ) {
			do {
				$n    = (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'events' ) . ' WHERE created_at < %d LIMIT 10000', time() - $days * DAY_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				$all += $n;
			} while ( 10000 === $n && time() < $end );
		}
		$before = self::cap_time( max( 1000, (int) apply_filters( 'alastor_max_events', 500000 ) ) );
		if ( $before > 0 && time() < $end ) {
			// The activity module signs the entries, so it has to know that these were removed on purpose.
			$n    = class_exists( \Alastor\Activity\Chain::class ) && Plugin::module( 'activity' )
				? (int) Plugin::guard( 'events limit', static fn() => \Alastor\Activity\Chain::delete_before( $before ), 0 )
				: (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'events' ) . ' WHERE created_at < %d', $before ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$all += $n;
			self::log( 'events.limited', 'events', 'success', [ 'removed' => $n ], 'warning' );
		}
		return $all;
	}

	/** @internal Entries older than this moment are more than the limit; 0 when there are fewer. */
	public static function cap_time( int $max ): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT created_at FROM ' . Db::table( 'events' ) . ' ORDER BY created_at DESC LIMIT 1 OFFSET %d', $max ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	private static function source(): string {
		return match ( true ) {
			defined( 'WP_CLI' ) && WP_CLI            => 'cli',
			wp_doing_cron() || self::$own            => 'cron',
			defined( 'REST_REQUEST' ) && REST_REQUEST => 'rest',
			'cli' === PHP_SAPI                       => 'cli',
			default                                  => 'web',
		};
	}
}
