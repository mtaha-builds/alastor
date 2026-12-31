<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Budget;
use Alastor\Core\Db;
use Alastor\Core\Findings;

defined( 'ABSPATH' ) || exit;

/**
 * Return watch: looks at the same indicators again 1 hour, 1 day and 7 days
 * after a clean-up and says whether something came back.
 */
final class Watch {

	public const STAGES = [ 'hour' => HOUR_IN_SECONDS, 'day' => DAY_IN_SECONDS, 'week' => WEEK_IN_SECONDS ];

	/** Starts a watch, or adds the findings to one that has not checked anything yet. */
	public static function start( array $findings, int $incident_id = 0 ): int {
		global $wpdb;
		$table = Db::table( 'incident_watches' );
		$new   = array_column( array_map( [ self::class, 'baseline' ], $findings ), null, 'finding_id' );
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $table WHERE incident_id = %d AND state = 'active' ORDER BY id DESC LIMIT 1", $incident_id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( $row && ! array_filter( Db::decode( $row['checks'] ) ?? [], static fn( $c ) => empty( $c['manual'] ) ) && ( $incident_id || $row['started_at'] > time() - HOUR_IN_SECONDS ) ) {
			// A later clean-up starts the times again, so the last one is watched for the full period too.
			$wpdb->update( $table, [ 'indicators' => Db::encode( array_values( array_replace( array_column( Db::decode( $row['indicators'] ) ?? [], null, 'finding_id' ), $new ) ) ), 'started_at' => time(), 'next_at' => time() + HOUR_IN_SECONDS ], [ 'id' => $row['id'] ] );
			return (int) $row['id'];
		}
		if ( $row && $incident_id ) {
			$new = array_replace( array_column( Db::decode( $row['indicators'] ) ?? [], null, 'finding_id' ), $new );
			$wpdb->update( $table, [ 'state' => 'replaced', 'next_at' => 0 ], [ 'id' => $row['id'] ] );
		}
		$wpdb->insert( $table, [
			'incident_id' => $incident_id,
			'state'       => 'active',
			'started_at'  => time(),
			'next_at'     => time() + HOUR_IN_SECONDS,
			'indicators'  => Db::encode( array_values( $new ) ),
			'checks'      => Db::encode( [] ),
			'created_by'  => get_current_user_id(),
		] );
		$id = (int) $wpdb->insert_id;
		Audit::log( 'watch.started', $incident_id ? 'incident:' . $incident_id : 'watch:' . $id, 'success', [ 'indicators' => count( $new ) ] );
		if ( $incident_id ) {
			Incidents::log( $incident_id, 'watch', __( 'Return watch started', 'alastor' ), __( 'Checks follow after 1 hour, 1 day and 7 days.', 'alastor' ) );
		}
		return $id;
	}

	/** Runs the checks that are due. Called every 15 minutes. */
	public static function run_due( ?Budget $budget = null ): int {
		global $wpdb;
		$budget ??= new Budget( 10 );
		$ids      = (array) $wpdb->get_col( $wpdb->prepare( 'SELECT id FROM ' . Db::table( 'incident_watches' ) . " WHERE state = 'active' AND next_at > 0 AND next_at <= %d ORDER BY next_at ASC LIMIT 50", time() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$done     = 0;
		foreach ( $ids as $id ) {
			if ( ! $budget->ok() ) {
				break;
			}
			$watch = self::get( (int) $id );
			if ( $watch && self::check( $watch, $watch['next_stage'] ) ) {
				++$done;
			}
		}
		return $done;
	}

	/** Checks an incident now, with a running watch or without one. */
	public static function check_now( int $incident_id ): array|\WP_Error {
		$incident = Incidents::get( $incident_id );
		if ( ! $incident ) {
			return new \WP_Error( 'alastor_not_found', __( 'This incident does not exist.', 'alastor' ), [ 'status' => 404 ] );
		}
		$watch = self::for_incident( $incident_id );
		$known = $watch ? array_column( $watch['indicators'], null, 'finding_id' ) : [];
		$add   = array_filter( $incident['findings'], static fn( $f ) => ! isset( $known[ $f['id'] ] ) && empty( $f['archived'] ) );
		if ( ! $watch || 'active' !== $watch['state'] || $add ) {
			self::start( $incident['findings'], $incident_id );
			$watch = self::for_incident( $incident_id );
		}
		return self::check( $watch, 'now' ) ?? new \WP_Error( 'alastor_watch', __( 'The check could not be saved.', 'alastor' ), [ 'status' => 500 ] );
	}

	/** @return array|null The check, with a result per indicator. */
	private static function check( array $watch, string $stage ): ?array {
		global $wpdb;
		$table = Db::table( 'incident_watches' );
		$items = array_map( [ self::class, 'compare' ], $watch['indicators'] );
		$count = array_count_values( array_column( $items, 'state' ) );
		$check = [
			'stage'      => $stage,
			'manual'     => 'now' === $stage,
			'due_at'     => 'now' === $stage ? time() : $watch['next_at'],
			'checked_at' => time(),
			'total'      => count( $items ),
			'returned'   => $count['returned'] ?? 0,
			'present'    => $count['present'] ?? 0,
			'changed'    => $count['changed'] ?? 0,
			'unknown'    => $count['unknown'] ?? 0,
			'items'      => $items,
		];
		$checks   = $watch['checks'];
		$checks[] = $check;
		$row      = [ 'checks' => Db::encode( array_slice( $checks, -20 ) ) ];
		if ( 'now' !== $stage ) {
			// If the site had no visitors for days, stages that are overdue are answered by this one check.
			$next = null;
			$seen = false;
			foreach ( self::STAGES as $name => $after ) {
				$seen = $seen || $name === $stage;
				if ( $seen && $name !== $stage && $watch['started_at'] + $after > time() ) {
					$next = $watch['started_at'] + $after;
					break;
				}
			}
			$row += [ 'next_at' => (int) $next, 'state' => $next ? 'active' : 'done' ];
		}
		if ( ! $wpdb->update( $table, $row, [ 'id' => $watch['id'], 'next_at' => $watch['next_at'] ] ) ) {
			return null;
		}
		foreach ( $items as $item ) {
			if ( 'returned' === $item['state'] ) {
				self::reopen( $item );
			}
		}
		$object = $watch['incident_id'] ? 'incident:' . $watch['incident_id'] : 'watch:' . $watch['id'];
		Audit::log( $check['returned'] ? 'watch.returned' : 'watch.checked', $object, $check['returned'] ? 'failed' : 'success', [ 'stage' => $stage, 'indicators' => $check['total'], 'returned' => $check['returned'], 'changed' => $check['changed'], 'unknown' => $check['unknown'] ], $check['returned'] ? 'critical' : 'info' );
		if ( $watch['incident_id'] ) {
			Incidents::log( $watch['incident_id'], 'watch', self::sentence( $check ), '', [ 'stage' => $stage, 'returned' => $check['returned'] ] );
			if ( $check['returned'] ) {
				Incidents::reopen( $watch['incident_id'], __( 'The return watch found an indicator again.', 'alastor' ) );
			}
		}
		return $check;
	}

	/** One line about a check, without claiming more than was looked at. */
	public static function sentence( array $check ): string {
		$name = [
			'hour' => __( 'Check after 1 hour', 'alastor' ),
			'day'  => __( 'Check after 1 day', 'alastor' ),
			'week' => __( 'Check after 7 days', 'alastor' ),
			'now'  => __( 'Check by hand', 'alastor' ),
		][ $check['stage'] ] ?? $check['stage'];
		if ( $check['returned'] ) {
			/* translators: 1: name of the check, 2: number that came back, 3: number checked. */
			return sprintf( __( '%1$s: %2$d of %3$d indicators came back', 'alastor' ), $name, $check['returned'], $check['total'] );
		}
		$rest = [];
		if ( $check['present'] ) {
			/* translators: %d: number. */
			$rest[] = sprintf( __( '%d still there', 'alastor' ), $check['present'] );
		}
		if ( $check['changed'] ) {
			/* translators: %d: number. */
			$rest[] = sprintf( __( '%d changed, look at them', 'alastor' ), $check['changed'] );
		}
		if ( $check['unknown'] ) {
			/* translators: %d: number. */
			$rest[] = sprintf( __( '%d could not be checked', 'alastor' ), $check['unknown'] );
		}
		/* translators: 1: name of the check, 2: number checked. */
		return sprintf( __( '%1$s: none of %2$d indicators came back', 'alastor' ), $name, $check['total'] ) . ( $rest ? ' (' . implode( ', ', $rest ) . ')' : '' );
	}

	/** State of an indicator right after the clean-up. Later checks are compared with it. */
	private static function baseline( array $finding ): array {
		$state = Indicator::state( $finding );
		return [
			'finding_id'  => $finding['id'],
			'title'       => $finding['title'],
			'object_type' => $finding['object_type'],
			'object'      => $finding['object'],
			'open'        => (bool) $finding['open'],
			'known'       => $state['known'],
			'existed'     => $state['exists'] ?? false,
			'sha256'      => $state['sha256'] ?? '',
			'bad'         => array_values( array_diff( Evidence::hashes( $finding['id'] ), $finding['open'] ? [] : [ $state['sha256'] ?? '' ] ) ),
		];
	}

	/**
	 * gone: not there. clean: there, unchanged since the clean-up. returned: the bad state is back.
	 * present: was never removed. changed: different from both. unknown: cannot be checked here.
	 */
	private static function compare( array $was ): array {
		$out     = [ 'finding_id' => $was['finding_id'], 'title' => $was['title'], 'object_type' => $was['object_type'], 'object' => $was['object'] ];
		$finding = Findings::get( $was['finding_id'] );
		/**
		 * Lets the module that made a finding run its own rule again.
		 *
		 * @param array|null $result  state (gone|clean|returned|present|changed|unknown) and detail.
		 * @param array|null $finding The finding, or null when it was removed by the retention time.
		 * @param array      $was     State after the clean-up.
		 */
		$own = apply_filters( 'alastor_recheck_finding', null, $finding, $was );
		if ( is_array( $own ) && in_array( $own['state'] ?? '', [ 'gone', 'clean', 'returned', 'present', 'changed', 'unknown' ], true ) ) {
			return $out + [ 'state' => $own['state'], 'detail' => (string) ( $own['detail'] ?? '' ) ];
		}
		if ( $finding && 'dismissed' === $finding['status'] ) {
			return $out + [ 'state' => 'clean', 'detail' => __( 'You dismissed this finding.', 'alastor' ) ];
		}
		if ( ! $was['open'] && $finding && 'reopened' === $finding['status'] ) {
			return $out + [ 'state' => 'returned', 'detail' => __( 'A scan reported it again.', 'alastor' ) ];
		}
		$now = Indicator::state( $was );
		if ( ! $now['known'] ) {
			return $out + ( $finding && $finding['open']
				? [ 'state' => 'present', 'detail' => __( 'The finding is still open.', 'alastor' ) ]
				: [ 'state' => 'unknown', 'detail' => __( 'Only the check that reported it can look again. Run that scan.', 'alastor' ) ] );
		}
		if ( ! empty( $now['unreadable'] ) ) {
			return $out + [ 'state' => 'unknown', 'detail' => __( 'The server does not let ALASTOR read it.', 'alastor' ) ];
		}
		if ( ! $now['exists'] ) {
			return $out + [ 'state' => 'gone', 'detail' => __( 'Not there.', 'alastor' ) ];
		}
		if ( $finding && $finding['open'] && $was['open'] ) {
			return $out + [ 'state' => 'present', 'detail' => __( 'It was not removed yet.', 'alastor' ) ];
		}
		$sha = (string) ( $now['sha256'] ?? '' );
		if ( '' !== $sha && in_array( $sha, $was['bad'], true ) ) {
			return $out + [ 'state' => 'returned', 'detail' => __( 'The same content as before the clean-up.', 'alastor' ) ];
		}
		if ( ! $was['existed'] ) {
			return $out + [ 'state' => 'returned', 'detail' => 'file' === $was['object_type'] ? __( 'A file is there again, with other content.', 'alastor' ) : __( 'It is there again.', 'alastor' ) ];
		}
		return $out + ( $sha === $was['sha256'] && '' !== $sha
			? [ 'state' => 'clean', 'detail' => __( 'Unchanged since the clean-up.', 'alastor' ) ]
			: [ 'state' => 'changed', 'detail' => __( 'Changed since the clean-up. An update can be the reason.', 'alastor' ) ] );
	}

	/** Reports the finding again the normal way, so its counters and alerts work. */
	private static function reopen( array $item ): void {
		$finding = Findings::get( $item['finding_id'] );
		if ( ! $finding ) {
			$finding = Evidence::first( $item['finding_id'] )['finding'] ?? null;
		}
		if ( $finding && 'resolved' === $finding['status'] ) {
			try {
				Findings::upsert( $finding );
			} catch ( \InvalidArgumentException $e ) {
				\Alastor\Core\ErrorLog::add( 'incident watch', $e );
			}
		}
	}

	public static function get( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'incident_watches' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::shape( $row ) : null;
	}

	/** Newest watch of an incident. */
	public static function for_incident( int $incident_id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'incident_watches' ) . " WHERE incident_id = %d AND state <> 'replaced' ORDER BY id DESC LIMIT 1", $incident_id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::shape( $row ) : null;
	}

	/** Newest check of an incident made after its last change, or null. */
	public static function last_check( int $incident_id ): ?array {
		$watch = self::for_incident( $incident_id );
		$check = $watch && $watch['checks'] ? end( $watch['checks'] ) : null;
		return $check && $check['checked_at'] >= $watch['started_at'] ? $check : null;
	}

	public static function list( int $limit = 50 ): array {
		global $wpdb;
		return array_map( [ self::class, 'shape' ], (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'incident_watches' ) . " WHERE state <> 'replaced' ORDER BY id DESC LIMIT %d", $limit ), ARRAY_A ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function stop( int $id ): bool {
		global $wpdb;
		$ok = (bool) $wpdb->update( Db::table( 'incident_watches' ), [ 'state' => 'stopped', 'next_at' => 0 ], [ 'id' => $id, 'state' => 'active' ] );
		if ( $ok ) {
			Audit::log( 'watch.stopped', 'watch:' . $id, 'success', [], 'notice' );
		}
		return $ok;
	}

	private static function shape( array $row ): array {
		$out = [
			'id'          => (int) $row['id'],
			'incident_id' => (int) $row['incident_id'],
			'state'       => $row['state'],
			'started_at'  => (int) $row['started_at'],
			'next_at'     => (int) $row['next_at'],
			'indicators'  => Db::decode( $row['indicators'] ) ?? [],
			'checks'      => Db::decode( $row['checks'] ) ?? [],
			'next_stage'  => 'week',
			'stages'      => [],
		];
		foreach ( self::STAGES as $name => $after ) {
			if ( $out['started_at'] + $after >= $out['next_at'] ) {
				$out['next_stage'] = $name;
				break;
			}
		}
		foreach ( self::STAGES as $name => $after ) {
			$check = null;
			foreach ( $out['checks'] as $c ) {
				if ( $c['stage'] === $name && $c['checked_at'] >= $out['started_at'] ) {
					$check = array_diff_key( $c, [ 'items' => 1 ] );
				}
			}
			$out['stages'][] = [ 'id' => $name, 'due_at' => $out['started_at'] + $after, 'check' => $check, 'skipped' => ! $check && ( ! $out['next_at'] || $out['started_at'] + $after < $out['next_at'] ) ];
		}
		return $out;
	}
}
