<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Jobs;
use Alastor\Core\Redact;

defined( 'ABSPATH' ) || exit;

/**
 * Incident records: which findings belong together, what was done and how it ended.
 */
final class Incidents {

	public const OUTCOMES = [ 'resolved', 'mitigated', 'accepted', 'false_alarm', 'unverified' ];

	/** @return int|\WP_Error */
	public static function open( string $title, array $finding_ids, string $note = '' ): int|\WP_Error {
		global $wpdb;
		$title = Db::text( sanitize_text_field( $title ), 190 );
		$found = self::usable_findings( $finding_ids );
		if ( ! $found ) {
			return new \WP_Error( 'alastor_no_findings', __( 'Choose at least one finding that is not part of another open incident.', 'alastor' ), [ 'status' => 400 ] );
		}
		if ( '' === $title ) {
			/* translators: %s: title of the first finding. */
			$title = Db::text( sprintf( __( 'Incident: %s', 'alastor' ), $found[0]['title'] ), 190 );
		}
		$now = time();
		$ok  = $wpdb->insert( Db::table( 'incidents' ), [
			'title'      => $title,
			'status'     => 'open',
			'steps'      => Db::encode( [] ),
			'created_by' => get_current_user_id(),
			'created_at' => $now,
			'updated_at' => $now,
		] );
		if ( ! $ok ) {
			return new \WP_Error( 'alastor_incident_store', __( 'The incident could not be saved in the database.', 'alastor' ), [ 'status' => 500 ] );
		}
		$id = (int) $wpdb->insert_id;
		self::log( $id, 'status', __( 'Incident opened', 'alastor' ), $note );
		Audit::log( 'incident.opened', 'incident:' . $id, 'success', [ 'title' => $title, 'findings' => count( $found ) ], 'warning' );
		self::add( $id, wp_list_pluck( $found, 'id' ) );
		return $id;
	}

	/** Adds findings and keeps their evidence. Returns the number added. */
	public static function add( int $id, array $finding_ids, string $why = '' ): int|\WP_Error {
		global $wpdb;
		$incident = self::row( $id );
		if ( ! $incident ) {
			return self::missing();
		}
		if ( 'closed' === $incident['status'] ) {
			return new \WP_Error( 'alastor_closed', __( 'This incident is closed. Open it again first.', 'alastor' ), [ 'status' => 409 ] );
		}
		$added = 0;
		foreach ( self::usable_findings( $finding_ids ) as $f ) {
			$wpdb->insert( Db::table( 'incident_items' ), [
				'incident_id' => $id,
				'finding_id'  => $f['id'],
				'fingerprint' => $f['fingerprint'],
				'why'         => Db::text( $why, 255 ),
				'added_by'    => get_current_user_id(),
				'added_at'    => time(),
			] );
			++$added;
			Evidence::adopt( $id, [ $f['id'] ] );
			$kept = Evidence::capture( $f, $id, $f['open'] ? 'collected' : 'after' );
			if ( is_wp_error( $kept ) ) {
				/* translators: %d: finding number. */
				self::log( $id, 'note', sprintf( __( 'Evidence of finding %d could not be kept', 'alastor' ), $f['id'] ), $kept->get_error_message() );
			}
			if ( 'new' === $f['status'] || 'reopened' === $f['status'] ) {
				Findings::set_status( $f['id'], 'investigating', sprintf( /* translators: %d: incident number. */ __( 'Added to incident %d.', 'alastor' ), $id ) );
			}
		}
		if ( $added ) {
			/* translators: %d: number of findings. */
			self::log( $id, 'action', sprintf( _n( '%d finding added', '%d findings added', $added, 'alastor' ), $added ), $why );
			self::touch( $id );
		}
		return $added;
	}

	public static function remove( int $id, int $finding_id ): bool|\WP_Error {
		global $wpdb;
		$incident = self::row( $id );
		if ( ! $incident || 'closed' === $incident['status'] ) {
			return $incident ? new \WP_Error( 'alastor_closed', __( 'This incident is closed. Open it again first.', 'alastor' ), [ 'status' => 409 ] ) : self::missing();
		}
		if ( $wpdb->delete( Db::table( 'incident_items' ), [ 'incident_id' => $id, 'finding_id' => $finding_id ] ) ) {
			/* translators: %d: finding number. */
			self::log( $id, 'action', sprintf( __( 'Finding %d taken out of the incident', 'alastor' ), $finding_id ) );
			self::touch( $id );
		}
		return true;
	}

	public static function rename( int $id, string $title ): bool|\WP_Error {
		global $wpdb;
		$title = Db::text( sanitize_text_field( $title ), 190 );
		if ( '' === $title ) {
			return new \WP_Error( 'alastor_title', __( 'Enter a title.', 'alastor' ), [ 'status' => 400 ] );
		}
		if ( ! self::row( $id ) ) {
			return self::missing();
		}
		$wpdb->update( Db::table( 'incidents' ), [ 'title' => $title, 'updated_at' => time() ], [ 'id' => $id ] );
		return true;
	}

	/** Marks a step of the guide as done by hand, with a note. */
	public static function step( int $id, string $step, bool $done, string $note = '' ): bool|\WP_Error {
		global $wpdb;
		$incident = self::row( $id );
		if ( ! $incident ) {
			return self::missing();
		}
		$known = array_column( Steps::manual(), 'title', 'id' );
		if ( ! isset( $known[ $step ] ) ) {
			return new \WP_Error( 'alastor_step', __( 'This step is checked by ALASTOR and cannot be ticked by hand.', 'alastor' ), [ 'status' => 400 ] );
		}
		$steps = $incident['steps'];
		$note  = Db::text( Redact::text( sanitize_textarea_field( $note ) ), 1000 );
		if ( $done ) {
			$steps[ $step ] = [ 'at' => time(), 'by' => get_current_user_id(), 'note' => $note ];
		} else {
			unset( $steps[ $step ] );
		}
		$wpdb->update( Db::table( 'incidents' ), [ 'steps' => Db::encode( $steps ), 'updated_at' => time() ], [ 'id' => $id ] );
		self::log( $id, 'step', $done
			/* translators: %s: step title. */
			? sprintf( __( 'Done: %s', 'alastor' ), $known[ $step ] )
			/* translators: %s: step title. */
			: sprintf( __( 'Marked as not done: %s', 'alastor' ), $known[ $step ] ), $note );
		return true;
	}

	/** What closing with an outcome would mean. */
	public static function close_check( int $id, string $outcome ): array|\WP_Error {
		$incident = self::get( $id );
		if ( ! $incident ) {
			return self::missing();
		}
		if ( 'closed' === $incident['status'] ) {
			return new \WP_Error( 'alastor_closed', __( 'This incident is already closed.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( ! in_array( $outcome, self::OUTCOMES, true ) ) {
			return new \WP_Error( 'alastor_outcome', __( 'Choose how the incident ended.', 'alastor' ), [ 'status' => 400 ] );
		}
		$open     = count( array_filter( $incident['findings'], static fn( $f ) => $f['open'] ) );
		$steps    = Steps::for_incident( $incident );
		$left     = array_filter( $steps, static fn( $s ) => ! $s['done'] && ! $s['optional'] );
		$warnings = [];
		if ( 'resolved' === $outcome && $open ) {
			/* translators: %d: number of findings. */
			return new \WP_Error( 'alastor_still_open', sprintf( _n( '%d finding is still open. Handle it first, or choose another outcome.', '%d findings are still open. Handle them first, or choose another outcome.', $open, 'alastor' ), $open ), [ 'status' => 409 ] );
		}
		$checked = Watch::last_check( $id );
		if ( 'resolved' === $outcome && ! $checked ) {
			return new \WP_Error( 'alastor_unverified', __( 'The clean-up was not checked yet. Run "Check again now" first, or choose "Not verified".', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( 'resolved' === $outcome && $checked['returned'] > 0 ) {
			return new \WP_Error( 'alastor_returned', __( 'The last check found something that came back. Handle it first, or choose another outcome.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( $open ) {
			/* translators: %d: number of findings. */
			$warnings[] = sprintf( _n( '%d finding stays open.', '%d findings stay open.', $open, 'alastor' ), $open );
		}
		foreach ( $left as $s ) {
			/* translators: %s: step title. */
			$warnings[] = sprintf( __( 'Not done: %s', 'alastor' ), $s['title'] );
		}
		return [
			'summary'    => __( 'The incident is closed and its report stays available. Evidence is kept.', 'alastor' ),
			'changes'    => [ __( 'A running return watch goes on after the incident is closed.', 'alastor' ) ],
			'reversible' => true,
			'undo'       => __( 'You can open it again.', 'alastor' ),
			'warnings'   => array_values( $warnings ),
		];
	}

	public static function close( int $id, string $outcome, string $summary ): bool|\WP_Error {
		global $wpdb;
		$check = self::close_check( $id, $outcome );
		if ( is_wp_error( $check ) ) {
			return $check;
		}
		$summary = Db::text( Redact::text( sanitize_textarea_field( $summary ) ), 8000 );
		if ( '' === trim( $summary ) ) {
			return new \WP_Error( 'alastor_summary', __( 'Write a short closing summary.', 'alastor' ), [ 'status' => 400 ] );
		}
		$now = time();
		$wpdb->update( Db::table( 'incidents' ), [ 'status' => 'closed', 'outcome' => $outcome, 'summary' => $summary, 'closed_at' => $now, 'closed_by' => get_current_user_id(), 'updated_at' => $now ], [ 'id' => $id ] );
		/* translators: %s: outcome. */
		self::log( $id, 'status', sprintf( __( 'Incident closed: %s', 'alastor' ), self::outcome_label( $outcome ) ), $summary );
		Audit::log( 'incident.closed', 'incident:' . $id, 'success', [ 'outcome' => $outcome ], 'notice' );
		return true;
	}

	public static function reopen( int $id, string $why ): bool|\WP_Error {
		global $wpdb;
		$incident = self::row( $id );
		if ( ! $incident ) {
			return self::missing();
		}
		if ( 'closed' === $incident['status'] ) {
			$wpdb->update( Db::table( 'incidents' ), [ 'status' => 'open', 'outcome' => '', 'closed_at' => 0, 'closed_by' => 0, 'updated_at' => time() ], [ 'id' => $id ] );
			self::log( $id, 'status', __( 'Incident opened again', 'alastor' ), $why );
			Audit::log( 'incident.reopened', 'incident:' . $id, 'success', [ 'reason' => $why ], 'warning' );
		}
		return true;
	}

	public static function outcome_label( string $outcome ): string {
		return [
			'resolved'    => __( 'Resolved and checked', 'alastor' ),
			'mitigated'   => __( 'Mitigated, risk remains', 'alastor' ),
			'accepted'    => __( 'Risk accepted', 'alastor' ),
			'false_alarm' => __( 'False alarm', 'alastor' ),
			'unverified'  => __( 'Not verified', 'alastor' ),
		][ $outcome ] ?? '';
	}

	/** @return array{items:array,total:int} */
	public static function list( array $args = [] ): array {
		global $wpdb;
		$t     = Db::table( 'incidents' );
		$where = '1=1';
		$vals  = [];
		if ( in_array( $args['status'] ?? '', [ 'open', 'closed' ], true ) ) {
			$where .= ' AND status = %s';
			$vals[] = $args['status'];
		}
		if ( ! empty( $args['search'] ) ) {
			$where .= ' AND title LIKE %s';
			$vals[] = '%' . $wpdb->esc_like( (string) $args['search'] ) . '%';
		}
		$per   = max( 1, min( 200, (int) ( $args['per_page'] ?? 25 ) ) );
		$skip  = ( max( 1, (int) ( $args['page'] ?? 1 ) ) - 1 ) * $per;
		$by    = in_array( $args['orderby'] ?? '', [ 'title', 'status', 'created_at', 'updated_at' ], true ) ? $args['orderby'] : 'created_at';
		$dir   = 'asc' === ( $args['order'] ?? '' ) ? 'ASC' : 'DESC';
		$count = "SELECT COUNT(*) FROM $t WHERE $where";
		$total = (int) $wpdb->get_var( $vals ? $wpdb->prepare( $count, $vals ) : $count ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$rows  = (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $t WHERE $where ORDER BY $by $dir, id DESC LIMIT %d OFFSET %d", array_merge( $vals, [ $per, $skip ] ) ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		$items = [];
		foreach ( $rows as $row ) {
			$i        = self::shape( $row );
			$findings = self::findings( $i['id'] );
			$open     = array_filter( $findings, static fn( $f ) => $f['open'] );
			$ranks    = array_map( static fn( $f ) => Findings::SEVERITIES[ $f['severity'] ] ?? 0, $findings );
			$items[]  = $i + [
				'findings_total' => count( $findings ),
				'findings_open'  => count( $open ),
				'severity'       => $ranks ? array_search( max( $ranks ), Findings::SEVERITIES, true ) : null,
			];
		}
		return [ 'items' => $items, 'total' => $total ];
	}

	/** The record with its findings. Findings that were removed by the retention time come from the evidence. */
	public static function get( int $id ): ?array {
		$row = self::row( $id );
		return $row ? $row + [ 'findings' => self::findings( $id ) ] : null;
	}

	public static function findings( int $id ): array {
		global $wpdb;
		$rows = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'incident_items' ) . ' WHERE incident_id = %d ORDER BY id ASC', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( ! $rows ) {
			return [];
		}
		$live = array_column( Findings::query( [ 'id' => array_column( $rows, 'finding_id' ), 'per_page' => 5000 ] )['items'], null, 'id' );
		$out  = [];
		foreach ( $rows as $row ) {
			$f = $live[ (int) $row['finding_id'] ] ?? null;
			if ( ! $f ) {
				$old = Evidence::first( (int) $row['finding_id'] );
				if ( ! $old ) {
					continue;
				}
				$f = [ 'open' => false, 'status' => 'resolved', 'archived' => true ] + $old['finding'];
			}
			$out[] = $f + [ 'added_at' => (int) $row['added_at'], 'added_why' => $row['why'] ];
		}
		return $out;
	}

	/** Open incident a finding belongs to, or 0. */
	public static function of_finding( int $finding_id ): int {
		return self::map( [ $finding_id ] )[ $finding_id ] ?? 0;
	}

	/** @return array<int,int> finding id => open incident id. */
	public static function map( array $finding_ids = [] ): array {
		global $wpdb;
		$sql = 'SELECT i.finding_id, i.incident_id FROM ' . Db::table( 'incident_items' ) . ' i JOIN ' . Db::table( 'incidents' ) . " n ON n.id = i.incident_id WHERE n.status = 'open'";
		$ids = array_filter( array_map( 'intval', $finding_ids ) );
		if ( $ids ) {
			$sql .= ' AND i.finding_id IN (' . implode( ',', $ids ) . ')';
		}
		return array_map( 'intval', array_column( (array) $wpdb->get_results( $sql, ARRAY_A ), 'incident_id', 'finding_id' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Adds a line to the history of an incident. kind: note, action, step, status, watch. */
	public static function log( int $id, string $kind, string $title, string $detail = '', array $data = [] ): int {
		global $wpdb;
		$wpdb->insert( Db::table( 'incident_log' ), [
			'incident_id' => $id,
			'kind'        => $kind,
			'title'       => Db::text( Redact::text( $title ), 255 ),
			'detail'      => Db::text( Redact::text( $detail ), 8000 ),
			'data'        => Db::encode( Redact::data( $data ) ),
			'actor_id'    => get_current_user_id(),
			'created_at'  => time(),
		] );
		return (int) $wpdb->insert_id;
	}

	public static function entries( int $id ): array {
		global $wpdb;
		$rows = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'incident_log' ) . ' WHERE incident_id = %d ORDER BY id DESC LIMIT 1000', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return array_map( static fn( $r ) => [
			'id'         => (int) $r['id'],
			'kind'       => $r['kind'],
			'title'      => $r['title'],
			'detail'     => (string) $r['detail'],
			'data'       => Db::decode( $r['data'] ) ?? [],
			'actor'      => Findings::user_name( (int) $r['actor_id'] ),
			'created_at' => (int) $r['created_at'],
		], $rows );
	}

	/** First version of the closing summary, made only from what ALASTOR recorded. */
	public static function draft( array $incident ): string {
		$findings = $incident['findings'];
		$fixed    = array_filter( $findings, static fn( $f ) => 'resolved' === $f['status'] );
		$first    = $findings ? min( array_column( $findings, 'first_seen' ) ) : $incident['created_at'];
		$lines    = [];
		/* translators: 1: number of findings, 2: date, 3: number resolved. */
		$lines[] = sprintf( __( '%1$d findings, the first reported on %2$s. Resolved: %3$d.', 'alastor' ), count( $findings ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $first ), count( $fixed ) );
		$actions = array_reverse( array_filter( self::entries( $incident['id'] ), static fn( $e ) => 'action' === $e['kind'] && ! empty( $e['data']['action'] ) ) );
		if ( $actions ) {
			$lines[] = __( 'What was done:', 'alastor' );
			foreach ( array_slice( $actions, 0, 20 ) as $e ) {
				$lines[] = '- ' . $e['title'] . ( $e['detail'] ? ': ' . $e['detail'] : '' );
			}
		}
		$check = Watch::last_check( $incident['id'] );
		$lines[] = $check
			/* translators: 1: date, 2: number of indicators, 3: number that came back. */
			? sprintf( __( 'Last check on %1$s: %2$d indicators, %3$d came back.', 'alastor' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $check['checked_at'] ), $check['total'], $check['returned'] )
			: __( 'The clean-up was not checked yet.', 'alastor' );
		$lines[] = __( 'Cause: not established.', 'alastor' );
		return implode( "\n", $lines );
	}

	private static function usable_findings( array $ids ): array {
		$ids  = array_unique( array_filter( array_map( 'intval', $ids ) ) );
		$busy = $ids ? self::map( $ids ) : [];
		$free = array_diff( $ids, array_keys( $busy ) );
		return $free ? Findings::query( [ 'id' => $free, 'per_page' => 500 ] )['items'] : [];
	}

	private static function touch( int $id ): void {
		global $wpdb;
		$wpdb->update( Db::table( 'incidents' ), [ 'updated_at' => time() ], [ 'id' => $id ] );
	}

	private static function row( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'incidents' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::shape( $row ) : null;
	}

	private static function shape( array $row ): array {
		return [
			'id'            => (int) $row['id'],
			'title'         => $row['title'],
			'status'        => $row['status'],
			'outcome'       => $row['outcome'],
			'outcome_label' => self::outcome_label( $row['outcome'] ),
			'summary'       => (string) $row['summary'],
			'steps'         => Db::decode( $row['steps'] ) ?? [],
			'created_by'    => Findings::user_name( (int) $row['created_by'] ),
			'created_at'    => (int) $row['created_at'],
			'updated_at'    => (int) $row['updated_at'],
			'closed_by'     => Findings::user_name( (int) $row['closed_by'] ),
			'closed_at'     => (int) $row['closed_at'] ?: null,
		];
	}

	private static function missing(): \WP_Error {
		return new \WP_Error( 'alastor_not_found', __( 'This incident does not exist.', 'alastor' ), [ 'status' => 404 ] );
	}
}
