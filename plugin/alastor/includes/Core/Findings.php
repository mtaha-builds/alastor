<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

defined( 'ABSPATH' ) || exit;

/**
 * What the checks found, one row per fingerprint.
 */
final class Findings {

	public const SEVERITIES  = [ 'critical' => 5, 'high' => 4, 'medium' => 3, 'low' => 2, 'info' => 1 ];
	public const CONFIDENCES = [ 'confirmed', 'high', 'medium', 'low' ];
	public const METHODS     = [ 'signature', 'heuristic', 'integrity', 'vulnerability', 'persistence', 'configuration', 'behaviour' ];
	public const OBJECTS     = [ 'file', 'user', 'option', 'cron', 'post', 'plugin', 'theme', 'core', 'setting', 'request', 'url' ];
	public const STATUSES    = [ 'new', 'acknowledged', 'investigating', 'resolved', 'dismissed', 'reopened' ];
	public const OPEN        = [ 'new', 'acknowledged', 'investigating', 'reopened' ];
	private const EVIDENCE   = 8192;

	/** @var array<string,array> */
	private static array $actions = [];

	public static function fingerprint( string $module, string $rule_id, string $object ): string {
		return sha1( $module . "\n" . $rule_id . "\n" . $object );
	}

	/**
	 * Creates a finding or updates the one with the same fingerprint.
	 *
	 * @throws \InvalidArgumentException When a required field is missing or a value is unknown.
	 */
	public static function upsert( array $f ): int {
		global $wpdb;
		foreach ( [ 'module', 'type', 'title', 'severity', 'confidence', 'method', 'object_type', 'object' ] as $need ) {
			if ( ! isset( $f[ $need ] ) || '' === (string) $f[ $need ] ) {
				throw new \InvalidArgumentException( "Finding without \"$need\"." );
			}
		}
		foreach ( [ 'severity' => array_keys( self::SEVERITIES ), 'confidence' => self::CONFIDENCES, 'method' => self::METHODS, 'object_type' => self::OBJECTS ] as $key => $allowed ) {
			if ( ! in_array( $f[ $key ], $allowed, true ) ) {
				throw new \InvalidArgumentException( "Unknown $key \"{$f[ $key ]}\"." );
			}
		}
		if ( 'file' === $f['object_type'] && ! mb_check_encoding( (string) $f['object'], 'UTF-8' ) ) {
			$f['object'] = Paths::rel( (string) $f['object'] ); // A form that can be stored and still leads to the file.
			$f['object'] = mb_check_encoding( $f['object'], 'UTF-8' ) ? $f['object'] : Paths::encode( $f['object'] );
		}
		$rule  = (string) ( $f['rule_id'] ?? $f['type'] );
		$print = (string) ( $f['fingerprint'] ?? self::fingerprint( $f['module'], $rule, (string) $f['object'] ) );
		if ( ! preg_match( '/^[a-f0-9]{40}$/', $print ) ) {
			$print = sha1( $print );
		}
		$now   = time();
		$table = Db::table( 'findings' );
		$data  = [
			'module'         => Db::text( $f['module'], 40 ),
			'type'           => Db::text( $f['type'], 60 ),
			'rule_id'        => Db::text( $rule, 100 ),
			'rule_version'   => Db::text( (string) ( $f['rule_version'] ?? '' ), 20 ),
			'title'          => Db::text( Redact::title( $f['title'] ), 255 ),
			'severity'       => $f['severity'],
			'severity_rank'  => self::SEVERITIES[ $f['severity'] ],
			'confidence'     => $f['confidence'],
			'method'         => $f['method'],
			'object_type'    => $f['object_type'],
			'object'         => Db::text( (string) $f['object'], 4000 ),
			'reason'         => Db::text( Redact::text( (string) ( $f['reason'] ?? '' ) ), 4000 ),
			'evidence'       => self::evidence( (array) ( $f['evidence'] ?? [] ) ),
			'recommendation' => Db::text( (string) ( $f['recommendation'] ?? '' ), 4000 ),
			'limitation'     => Db::text( (string) ( $f['limitation'] ?? '' ), 4000 ),
			'actions'        => Db::encode( array_values( array_map( 'strval', (array) ( $f['actions'] ?? [] ) ) ) ),
			'scan_id'        => (int) ( $f['scan_id'] ?? 0 ),
			'last_seen'      => $now,
		];

		$row        = $wpdb->get_row( $wpdb->prepare( "SELECT id, status, severity_rank FROM $table WHERE fingerprint = %s", $print ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$suppressed = self::suppressed( $print );
		$changed    = $suppressed && self::changed_since( $suppressed, $f );
		if ( $changed ) {
			$wpdb->delete( Db::table( 'suppressions' ), [ 'id' => $suppressed['id'] ] );
			$suppressed = null;
		}
		if ( ! $row ) {
			$status = $suppressed ? 'dismissed' : 'new';
			$shown  = $wpdb->suppress_errors( true );
			$ok     = $wpdb->insert( $table, $data + [
				'fingerprint'   => $print,
				'status'        => $status,
				'status_reason' => $suppressed['reason'] ?? '',
				'status_at'     => $now,
				'first_seen'    => $now,
			] );
			$id     = (int) $wpdb->insert_id;
			$error  = $wpdb->last_error;
			$wpdb->suppress_errors( $shown );
			if ( $ok ) {
				if ( 'new' === $status ) {
					do_action( 'alastor_finding_created', self::get( $id ) );
				}
				return $id;
			}
			// Another request stored the same fingerprint first.
			$row = $wpdb->get_row( $wpdb->prepare( "SELECT id, status, severity_rank FROM $table WHERE fingerprint = %s", $print ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			if ( ! $row ) {
				throw new \RuntimeException( 'The finding could not be stored: ' . $error );
			}
		}

		$id     = (int) $row['id'];
		$return = ! $suppressed && in_array( $row['status'], [ 'resolved', 'dismissed' ], true );
		if ( $return ) {
			$data += [
				'status'        => 'reopened',
				'status_reason' => match ( true ) {
					$changed                    => __( 'The object changed since it was dismissed.', 'alastor' ),
					'resolved' === $row['status'] => __( 'Found again after it was resolved.', 'alastor' ),
					default                     => __( 'The dismissal ended and it is still there.', 'alastor' ),
				},
				'status_by'     => 0,
				'status_at'     => $now,
				'resolved_at'   => 0,
				'notified_at'   => 0,
			];
		} elseif ( (int) $row['severity_rank'] < $data['severity_rank'] ) {
			$data['notified_at'] = 0; // Worse than before: tell the owner again.
		}
		$wpdb->update( $table, $data, [ 'id' => $id ] );
		if ( $return ) {
			if ( 'resolved' === $row['status'] ) {
				$wpdb->query( $wpdb->prepare( "UPDATE $table SET times_returned = times_returned + 1 WHERE id = %d", $id ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			}
			if ( $changed ) {
				Audit::log( 'finding.dismissal_ended', 'finding:' . $id, 'success', [ 'from' => $row['status'], 'to' => 'reopened', 'reason' => $data['status_reason'], 'title' => $data['title'] ], 'notice' );
			}
			do_action( 'alastor_finding_reopened', self::get( $id ) );
		}
		return $id;
	}

	public static function get( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'findings' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::shape( $row ) : null;
	}

	/**
	 * Filters (single value or list): severity, confidence, status ("open" means every open status), module, type,
	 * method, object_type, rule_id, id. Also: object, scan_id, search, from, to (last seen),
	 * orderby (severity|last_seen|first_seen|title|object|status), order, page, per_page.
	 *
	 * @return array{items:array,total:int}
	 */
	public static function query( array $args = [] ): array {
		global $wpdb;
		[ $sql, $vals ] = self::where( $args );
		$table = Db::table( 'findings' );
		$order = 'asc' === strtolower( (string) ( $args['order'] ?? 'desc' ) ) ? 'ASC' : 'DESC';
		$by    = match ( $args['orderby'] ?? 'severity' ) {
			'last_seen'  => "last_seen $order",
			'first_seen' => "first_seen $order",
			'title'      => "title $order",
			'object'     => "object $order",
			'status'     => "status $order, severity_rank DESC",
			default      => "severity_rank $order, FIELD(confidence,'low','medium','high','confirmed') $order, last_seen DESC",
		};
		$per   = min( 5000, max( 1, (int) ( $args['per_page'] ?? 50 ) ) );
		$skip  = ( max( 1, (int) ( $args['page'] ?? 1 ) ) - 1 ) * $per;
		$count = "SELECT COUNT(*) FROM $table WHERE $sql";
		$total = (int) $wpdb->get_var( $vals ? $wpdb->prepare( $count, $vals ) : $count ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$rows  = (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $table WHERE $sql ORDER BY $by, id DESC LIMIT %d OFFSET %d", array_merge( $vals, [ $per, $skip ] ) ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		return [
			'items' => array_map( [ self::class, 'shape' ], $rows ),
			'total' => $total,
		];
	}

	/** Number of findings per value of severity, confidence, status, module, type, method or object_type. */
	public static function counts( string $column, array $args = [] ): array {
		global $wpdb;
		if ( ! in_array( $column, [ 'severity', 'confidence', 'status', 'module', 'type', 'method', 'object_type' ], true ) ) {
			return [];
		}
		[ $sql, $vals ] = self::where( $args );
		$query = 'SELECT ' . $column . ' AS k, COUNT(*) AS n FROM ' . Db::table( 'findings' ) . " WHERE $sql GROUP BY $column";
		$rows  = (array) $wpdb->get_results( $vals ? $wpdb->prepare( $query, $vals ) : $query, ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return array_map( 'intval', array_column( $rows, 'n', 'k' ) );
	}

	/**
	 * @param string   $reason  Required for "dismissed".
	 * @param int|null $expires Unix time at which a dismissal ends; null means never.
	 * @return true|\WP_Error
	 */
	public static function set_status( int $id, string $status, string $reason = '', ?int $expires = null ): bool|\WP_Error {
		global $wpdb;
		$finding = self::get( $id );
		if ( ! $finding ) {
			return new \WP_Error( 'alastor_not_found', __( 'This finding no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		if ( ! in_array( $status, self::STATUSES, true ) ) {
			return new \WP_Error( 'alastor_bad_status', __( 'Unknown status.', 'alastor' ), [ 'status' => 400 ] );
		}
		$reason = Db::text( sanitize_textarea_field( $reason ), 1000 );
		if ( 'dismissed' === $status && '' === $reason ) {
			return new \WP_Error( 'alastor_reason_needed', __( 'Enter a reason. It is kept in the activity log.', 'alastor' ), [ 'status' => 400 ] );
		}
		if ( null !== $expires && $expires <= time() ) {
			return new \WP_Error( 'alastor_bad_expiry', __( 'The end date is in the past.', 'alastor' ), [ 'status' => 400 ] );
		}
		$now = time();
		if ( 'dismissed' === $status ) {
			$wpdb->replace( Db::table( 'suppressions' ), [
				'fingerprint'  => $finding['fingerprint'],
				'finding_id'   => $id,
				'rule_id'      => $finding['rule_id'],
				'rule_version' => $finding['rule_version'],
				'title'        => $finding['title'],
				'object'       => $finding['object'],
				'object_hash'  => self::content_mark( $finding ),
				'severity_rank' => self::SEVERITIES[ $finding['severity'] ] ?? 0,
				'reason'       => $reason,
				'created_by'   => get_current_user_id(),
				'created_at'   => $now,
				'expires_at'   => (int) $expires,
			] );
		} elseif ( 'dismissed' === $finding['status'] ) {
			$wpdb->delete( Db::table( 'suppressions' ), [ 'fingerprint' => $finding['fingerprint'] ] );
		}
		$wpdb->update( Db::table( 'findings' ), [
			'status'        => $status,
			'status_reason' => $reason,
			'status_by'     => get_current_user_id(),
			'status_at'     => $now,
			'resolved_at'   => 'resolved' === $status ? $now : 0,
		], [ 'id' => $id ] );
		Audit::log( 'finding.status', 'finding:' . $id, 'success', [ 'from' => $finding['status'], 'to' => $status, 'reason' => $reason, 'title' => $finding['title'], 'until' => $expires ] );
		do_action( 'alastor_finding_status', self::get( $id ), $finding['status'], $status );
		return true;
	}

	/**
	 * Closes open findings of a module that the scan did not report again. Call
	 * it only after a full, completed scan. An empty type list means all types.
	 */
	public static function resolve_missing( string $module, int $scan_id, array $types = [] ): int {
		global $wpdb;
		$table = Db::table( 'findings' );
		$vals  = array_merge( [ $module, $scan_id ], self::OPEN );
		$sql   = 'module = %s AND scan_id < %d AND status IN (%s,%s,%s,%s)';
		if ( $types ) {
			$sql .= ' AND type IN (' . implode( ',', array_fill( 0, count( $types ), '%s' ) ) . ')';
			$vals = array_merge( $vals, array_values( $types ) );
		}
		$ids = array_map( 'intval', (array) $wpdb->get_col( $wpdb->prepare( "SELECT id FROM $table WHERE $sql", $vals ) ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		foreach ( $ids as $id ) {
			$old = self::get( $id );
			$wpdb->update( $table, [
				'status'        => 'resolved',
				'status_reason' => __( 'The newest full scan no longer finds it.', 'alastor' ),
				'status_by'     => 0,
				'status_at'     => time(),
				'resolved_at'   => time(),
			], [ 'id' => $id ] );
			do_action( 'alastor_finding_status', self::get( $id ), $old['status'] ?? '', 'resolved' );
		}
		if ( $ids ) {
			Audit::log( 'finding.auto_resolved', $module, 'success', [ 'count' => count( $ids ), 'scan_id' => $scan_id ] );
		}
		return count( $ids );
	}

	/**
	 * Adds a button to the finding page.
	 *
	 * @param array $action label, description (text or closure), danger, types (finding types or object types; empty = only findings
	 *                      that list the action), preview( array $finding ), run( array $finding ).
	 *                      run() may also return 'status' to move the finding to that status.
	 */
	public static function register_action( string $id, array $action ): void {
		self::$actions[ $id ] = $action + [ 'label' => $id, 'description' => '', 'danger' => true, 'types' => [] ];
	}

	/** Actions this finding offers, without the callbacks. */
	public static function actions_for( array $finding ): array {
		$out = [];
		foreach ( self::$actions as $id => $a ) {
			if ( self::offers( $finding, $id ) ) {
				$out[] = [
					'id'          => $id,
					'label'       => (string) ( $a['label'] instanceof \Closure ? $a['label']() : $a['label'] ),
					'description' => (string) ( $a['description'] instanceof \Closure ? $a['description']() : $a['description'] ),
					'danger'      => (bool) $a['danger'],
				];
			}
		}
		return $out;
	}

	public static function preview_action( int $id, string $action ): array|\WP_Error {
		$finding = self::check_action( $id, $action );
		return is_wp_error( $finding ) ? $finding : self::normal_preview( ( self::$actions[ $action ]['preview'] )( $finding ) );
	}

	/** Runs an action. Screens go through the confirmed REST route instead. */
	public static function run_action( int $id, string $action ): array|\WP_Error {
		$finding = self::check_action( $id, $action );
		if ( is_wp_error( $finding ) ) {
			return $finding;
		}
		/**
		 * Runs before an action changes anything, whatever started it: a screen, a command or code. The incident
		 * module keeps the evidence here. A WP_Error stops the action.
		 *
		 * @param null|\WP_Error $stop
		 * @param array          $finding
		 * @param string         $action  Id of the action.
		 */
		$stop = apply_filters( 'alastor_before_finding_action', null, $finding, $action );
		if ( is_wp_error( $stop ) ) {
			return $stop;
		}
		$result = ( self::$actions[ $action ]['run'] )( $finding );
		if ( ! is_wp_error( $result ) ) {
			$result += [ 'ok' => false, 'message' => '' ];
		}
		$ok      = ! is_wp_error( $result ) && $result['ok'];
		$message = is_wp_error( $result ) ? $result->get_error_message() : $result['message'];
		Audit::log( 'finding.action', 'finding:' . $id, $ok ? 'success' : 'failed', [ 'action' => $action, 'message' => $message, 'title' => $finding['title'] ], 'notice' );
		if ( $ok && ! empty( $result['status'] ) ) {
			self::set_status( $id, $result['status'], $message );
		}
		/**
		 * After an action, with the finding as it was before. Whoever answers may add keys to the result.
		 *
		 * @param array|\WP_Error $result
		 * @param array           $finding
		 * @param string          $action
		 */
		return apply_filters( 'alastor_finding_action_result', $result, $finding, $action );
	}

	/** Fills in missing keys of a preview. */
	public static function normal_preview( mixed $preview ): array|\WP_Error {
		if ( is_wp_error( $preview ) ) {
			return $preview;
		}
		$preview = (array) $preview + [ 'summary' => '', 'changes' => [], 'reversible' => false, 'warnings' => [] ];
		$preview['changes']  = array_values( (array) $preview['changes'] );
		$preview['warnings'] = array_values( (array) $preview['warnings'] );
		return $preview;
	}

	/** Dismissals: id, title, object, reason, who, when, expires_at, needs_review (rule changed since). */
	public static function suppressions( int $page = 1, int $per_page = 50 ): array {
		global $wpdb;
		$s    = Db::table( 'suppressions' );
		$f    = Db::table( 'findings' );
		$per  = min( 500, max( 1, $per_page ) );
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT s.*, f.id AS now_id, f.rule_version AS now_version, f.severity, f.module, f.last_seen FROM $s s LEFT JOIN $f f ON f.fingerprint = s.fingerprint ORDER BY s.id DESC LIMIT %d OFFSET %d", $per, ( max( 1, $page ) - 1 ) * $per ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [
			'items' => array_map( static fn( $r ) => [
				'id'           => (int) $r['id'],
				'finding_id'   => (int) $r['now_id'], // 0 when the finding was removed because of its age.
				'title'        => $r['title'],
				'object'       => $r['object'],
				'rule_id'      => $r['rule_id'],
				'severity'     => $r['severity'],
				'module'       => $r['module'],
				'reason'       => $r['reason'],
				'by'           => self::user_name( (int) $r['created_by'] ),
				'created_at'   => (int) $r['created_at'],
				'expires_at'   => (int) $r['expires_at'] ?: null,
				'last_seen'    => (int) $r['last_seen'] ?: null,
				'needs_review' => null !== $r['now_version'] && $r['now_version'] !== $r['rule_version'],
			], $rows ),
			'total' => (int) $wpdb->get_var( "SELECT COUNT(*) FROM $s" ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		];
	}

	/** Ends a dismissal; the finding opens again. */
	public static function unsuppress( int $suppression_id ): bool|\WP_Error {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'suppressions' ) . ' WHERE id = %d', $suppression_id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( ! $row ) {
			return new \WP_Error( 'alastor_not_found', __( 'This dismissal no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		$wpdb->delete( Db::table( 'suppressions' ), [ 'id' => $suppression_id ] );
		$finding = $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM ' . Db::table( 'findings' ) . " WHERE fingerprint = %s AND status = 'dismissed'", $row['fingerprint'] ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $finding ? self::set_status( (int) $finding, 'reopened', __( 'The dismissal was ended by hand.', 'alastor' ) ) : true;
	}

	/** Opens findings whose dismissal has run out. Runs once a day. */
	public static function expire(): int {
		global $wpdb;
		$s    = Db::table( 'suppressions' );
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $s WHERE expires_at > 0 AND expires_at <= %d LIMIT 500", time() ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		foreach ( $rows as $row ) {
			$wpdb->delete( $s, [ 'id' => $row['id'] ] );
			$id = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM ' . Db::table( 'findings' ) . " WHERE fingerprint = %s AND status = 'dismissed'", $row['fingerprint'] ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			if ( $id ) {
				$wpdb->update( Db::table( 'findings' ), [ 'notified_at' => 0 ], [ 'id' => $id ] );
				self::set_status( $id, 'reopened', __( 'The dismissal reached its end date.', 'alastor' ) );
				do_action( 'alastor_finding_reopened', self::get( $id ) );
			}
		}
		return count( $rows );
	}

	/**
	 * Removes findings that were resolved longer ago than the retention time, and dismissed ones that no check has
	 * seen for that long. The dismissal itself stays, so such a finding comes back as dismissed and not as new.
	 */
	public static function prune(): int {
		global $wpdb;
		$days = (int) Settings::get( 'general.finding_retention_days', 180 );
		if ( $days <= 0 ) {
			return 0;
		}
		$f    = Db::table( 'findings' );
		$s    = Db::table( 'suppressions' );
		$time = time() - $days * DAY_IN_SECONDS;
		return (int) $wpdb->query( $wpdb->prepare( "DELETE FROM $f WHERE status = 'resolved' AND resolved_at > 0 AND resolved_at < %d LIMIT 20000", $time ) ) // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			+ (int) $wpdb->query( $wpdb->prepare( "DELETE f FROM $f f INNER JOIN $s s ON s.fingerprint = f.fingerprint WHERE f.status = 'dismissed' AND f.last_seen < %d AND f.status_at < %d", $time, $time ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function shape( array $row ): array {
		$out = [];
		foreach ( [ 'id', 'scan_id', 'status_by', 'status_at', 'times_returned', 'first_seen', 'last_seen', 'resolved_at' ] as $k ) {
			$out[ $k ] = (int) $row[ $k ];
		}
		foreach ( [ 'fingerprint', 'module', 'type', 'rule_id', 'rule_version', 'title', 'severity', 'confidence', 'method', 'object_type', 'object', 'reason', 'recommendation', 'limitation', 'status', 'status_reason' ] as $k ) {
			$out[ $k ] = (string) $row[ $k ];
		}
		$out['evidence'] = Db::decode( $row['evidence'] ) ?? [];
		$out['actions']  = Db::decode( $row['actions'] ) ?? [];
		$out['open']     = in_array( $out['status'], self::OPEN, true );
		return $out;
	}

	public static function user_name( int $id ): string {
		$user = $id ? get_userdata( $id ) : false;
		return $user ? $user->display_name : '';
	}

	private static function offers( array $finding, string $id ): bool {
		$types = (array) ( self::$actions[ $id ]['types'] ?? [] );
		return isset( self::$actions[ $id ] )
			&& ( in_array( $id, $finding['actions'], true ) || in_array( $finding['type'], $types, true ) || in_array( $finding['object_type'], $types, true ) );
	}

	private static function check_action( int $id, string $action ): array|\WP_Error {
		$finding = self::get( $id );
		if ( ! $finding ) {
			return new \WP_Error( 'alastor_not_found', __( 'This finding no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		if ( ! self::offers( $finding, $action ) ) {
			return new \WP_Error( 'alastor_no_action', __( 'This action is not available for this finding.', 'alastor' ), [ 'status' => 400 ] );
		}
		return $finding;
	}

	private static function suppressed( string $print ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'suppressions' ) . ' WHERE fingerprint = %s', $print ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( ! $row ) {
			return null;
		}
		if ( (int) $row['expires_at'] > 0 && (int) $row['expires_at'] <= time() ) {
			$wpdb->delete( Db::table( 'suppressions' ), [ 'id' => $row['id'] ] );
			return null;
		}
		return $row;
	}

	/** A dismissal covers what the owner looked at: this content, at this severity or a lower one. */
	private static function changed_since( array $suppression, array $f ): bool {
		$rank = (int) ( $suppression['severity_rank'] ?? 0 );
		if ( $rank > 0 && self::SEVERITIES[ $f['severity'] ] > $rank ) {
			return true;
		}
		$old = (string) ( $suppression['object_hash'] ?? '' );
		$new = '' === $old ? '' : self::content_mark( $f );
		return '' !== $new && $new !== $old;
	}

	/** SHA-256 of the object: from the evidence, else read from the file. Empty when there is none. */
	private static function content_mark( array $f ): string {
		$hash = $f['evidence']['sha256'] ?? '';
		if ( is_string( $hash ) && preg_match( '/^[a-f0-9]{64}$/i', $hash ) ) {
			return strtolower( $hash );
		}
		$path = 'file' === $f['object_type'] ? Paths::safe( (string) $f['object'] ) : null;
		return null !== $path && is_file( $path ) && is_readable( $path ) && filesize( $path ) <= 50 * MB_IN_BYTES ? (string) hash_file( 'sha256', $path ) : '';
	}

	private static function evidence( array $evidence ): string {
		if ( isset( $evidence['sha256'] ) ) {
			$evidence = [ 'sha256' => $evidence['sha256'] ] + $evidence; // Long evidence is cut at the end; a dismissal needs this one.
		}
		$clean = Redact::data( $evidence );
		array_walk_recursive( $clean, static function ( &$v ) {
			$v = is_string( $v ) ? Db::text( $v, 2000 ) : $v;
		} );
		$json = Db::encode( $clean );
		while ( strlen( $json ) > self::EVIDENCE && count( $clean ) > 1 ) {
			array_pop( $clean );
			$json = Db::encode( $clean + [ 'shortened' => true ] );
		}
		return strlen( $json ) <= self::EVIDENCE ? $json : Db::encode( [ 'shortened' => true, 'excerpt' => mb_substr( $json, 0, 1500 ) ] );
	}

	/** @return array{0:string,1:array} */
	private static function where( array $args ): array {
		global $wpdb;
		$where = [ '1=1' ];
		$vals  = [];
		if ( isset( $args['status'] ) && in_array( 'open', (array) $args['status'], true ) ) {
			$args['status'] = array_merge( array_diff( (array) $args['status'], [ 'open' ] ), self::OPEN );
		}
		foreach ( [ 'severity', 'confidence', 'status', 'module', 'type', 'method', 'object_type', 'rule_id', 'object' ] as $key ) {
			$list = array_values( array_filter( (array) ( $args[ $key ] ?? [] ), static fn( $v ) => '' !== $v && null !== $v ) );
			if ( $list ) {
				$where[] = "$key IN (" . implode( ',', array_fill( 0, count( $list ), '%s' ) ) . ')';
				$vals    = array_merge( $vals, array_map( 'strval', $list ) );
			}
		}
		$ids = array_filter( array_map( 'intval', (array) ( $args['id'] ?? [] ) ) );
		if ( $ids ) {
			$where[] = 'id IN (' . implode( ',', $ids ) . ')';
		}
		if ( ! empty( $args['scan_id'] ) ) {
			$where[] = 'scan_id = %d';
			$vals[]  = (int) $args['scan_id'];
		}
		if ( ! empty( $args['from'] ) ) {
			$where[] = 'last_seen >= %d';
			$vals[]  = (int) $args['from'];
		}
		if ( ! empty( $args['to'] ) ) {
			$where[] = 'last_seen <= %d';
			$vals[]  = (int) $args['to'];
		}
		if ( ! empty( $args['search'] ) ) {
			$like    = '%' . $wpdb->esc_like( (string) $args['search'] ) . '%';
			$where[] = '(title LIKE %s OR object LIKE %s OR rule_id LIKE %s)';
			array_push( $vals, $like, $like, $like );
		}
		return [ implode( ' AND ', $where ), $vals ];
	}
}
