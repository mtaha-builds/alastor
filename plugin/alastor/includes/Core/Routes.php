<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

defined( 'ABSPATH' ) || exit;

/**
 * REST routes of the core.
 */
final class Routes {

	public function register( Rest $r ): void {
		$page = [ 'page' => [ 'type' => 'integer', 'minimum' => 1, 'default' => 1 ], 'per_page' => [ 'type' => 'integer', 'minimum' => 1, 'maximum' => 200, 'default' => 25 ] ];
		$list = [ 'type' => 'array', 'items' => [ 'type' => 'string' ] ];
		$find = [
			'severity'    => $list,
			'confidence'  => $list,
			'status'      => $list,
			'module'      => $list,
			'type'        => $list,
			'method'      => $list,
			'object_type' => $list,
			'rule_id'     => $list,
			'search'      => 'string',
			'scan_id'     => 'integer',
			'from'        => 'integer',
			'to'          => 'integer',
			'orderby'     => [ 'type' => 'string', 'enum' => [ 'severity', 'last_seen', 'first_seen', 'title', 'object', 'status' ], 'default' => 'severity' ],
			'order'       => [ 'type' => 'string', 'enum' => [ 'asc', 'desc' ], 'default' => 'desc' ],
		];
		$status = [
			'status' => [ 'type' => 'string', 'enum' => Findings::STATUSES, 'required' => true ],
			'reason' => 'string',
			'days'   => [ 'type' => 'integer', 'minimum' => 0, 'maximum' => 3650, 'default' => 0 ],
		];
		$log = [ 'action' => $list, 'level' => $list, 'outcome' => $list, 'source' => $list, 'object' => 'string', 'actor_id' => 'integer', 'ip' => 'string', 'search' => 'string', 'from' => 'integer', 'to' => 'integer' ];

		$r->get( '/bootstrap', [ Admin::class, 'boot_data' ] );
		$r->get( '/overview', [ $this, 'overview' ] );

		$r->get( '/settings', static fn() => array_map( [ Settings::class, 'visible' ], array_combine( $s = Settings::sections(), $s ) ) );
		$r->get( '/settings/{section}', [ $this, 'setting' ] );
		$r->put( '/settings/{section}', [ $this, 'save_setting' ] );
		$r->post( '/settings/{section}', [ $this, 'save_setting' ] );
		$r->post( '/settings/{section}/reset', [ $this, 'reset_setting' ] );

		$r->get( '/jobs', [ $this, 'jobs' ], [ 'type' => 'string', 'active' => 'boolean', 'limit' => [ 'type' => 'integer', 'default' => 20, 'minimum' => 1, 'maximum' => 200 ] ] );
		$r->post( '/jobs', [ $this, 'start_job' ], [ 'type' => [ 'type' => 'string', 'required' => true ], 'scope' => [ 'type' => 'object', 'default' => [] ] ] );
		$r->get( '/jobs/{id}', static fn( $q ) => self::job( (int) $q['id'] ) );
		$r->post( '/jobs/{id}/tick', static function ( $q ) {
			Jobs::run( (int) $q['id'], new Budget( 3 ) );
			return self::job( (int) $q['id'] );
		} );
		foreach ( [ 'pause', 'resume', 'cancel' ] as $verb ) {
			$r->post( "/jobs/{id}/$verb", static function ( $q ) use ( $verb ) {
				$done = Jobs::$verb( (int) $q['id'] );
				return is_wp_error( $done ) ? $done : self::job( (int) $q['id'] );
			} );
		}

		$r->get( '/findings', [ $this, 'findings' ], $find + $page );
		$r->get( '/findings/export', [ $this, 'export_findings' ], $find );
		$r->post( '/findings/bulk', [ $this, 'bulk' ], [ 'ids' => [ 'type' => 'array', 'items' => [ 'type' => 'integer' ], 'required' => true, 'minItems' => 1, 'maxItems' => 500 ] ] + $status );
		$r->get( '/findings/{id}', [ $this, 'finding' ] );
		$r->post( '/findings/{id}/status', [ $this, 'set_status' ], $status );
		$r->confirmed(
			'/findings/{id}/actions/{action}',
			static fn( $q ) => Findings::preview_action( (int) $q['id'], $q['action'] ),
			static function ( $q ) {
				$result = Findings::run_action( (int) $q['id'], $q['action'] );
				if ( is_wp_error( $result ) ) {
					return $result;
				}
				return $result['ok'] ? $result + [ 'finding' => Findings::get( (int) $q['id'] ) ] : new \WP_Error( 'alastor_action', $result['message'], [ 'status' => 409 ] );
			}
		);
		$r->get( '/suppressions', static fn( $q ) => self::paged( Findings::suppressions( $q['page'], $q['per_page'] ), $q ), $page );
		$r->delete( '/suppressions/{id}', static function ( $q ) {
			$done = Findings::unsuppress( (int) $q['id'] );
			return is_wp_error( $done ) ? $done : [ 'ok' => true ];
		} );

		$r->get( '/events', static fn( $q ) => self::paged( Audit::query( $q->get_params() ), $q ), $log + $page );
		$r->get( '/events/export', [ $this, 'export_events' ], $log );

		$r->get( '/privacy/hosts', static fn() => [ 'hosts' => Http::hosts(), 'data' => Privacy::inventory() ] );

		$r->get( '/diagnostics', static fn() => Diagnostics::report() );
		$r->get( '/diagnostics/export', static fn() => Rest::file( 'alastor-diagnostics-' . gmdate( 'Ymd-His' ) . '.json', (string) wp_json_encode( Diagnostics::report(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ), 'application/json' ) );
		$r->post( '/diagnostics/loopback', static fn() => Diagnostics::loopback() );
		$r->post( '/diagnostics/clear', static function () {
			ErrorLog::clear();
			Plugin::clear_faults();
			Audit::log( 'diagnostics.cleared', 'errors', 'success' );
			return [ 'ok' => true ];
		} );

		$r->get( '/notifications/channels', static fn() => [ 'channels' => Notifier::channels(), 'recipients' => Notifier::recipients() ] );
		$r->post( '/notifications/test', static function ( $q ) {
			$sent = Notifier::test( $q['channel'] );
			return is_wp_error( $sent ) ? $sent : [ 'ok' => true ];
		}, [ 'channel' => [ 'type' => 'string', 'default' => 'email' ] ] );

		$r->post( '/recovery/unlock', static function ( $q ) {
			$ip = (string) $q['ip'];
			if ( '' !== $ip && '' === Ip::normalize( $ip ) ) {
				return new \WP_Error( 'alastor_invalid', __( 'This is not an IP address.', 'alastor' ), [ 'status' => 400 ] );
			}
			Recovery::unlock( Ip::normalize( $ip ), 'admin', get_current_user_id() );
			return [ 'ok' => true ];
		}, [ 'ip' => [ 'type' => 'string', 'default' => '' ] ] );
	}

	public function overview(): array {
		global $wpdb;
		$back    = [];
		$ahead   = [];
		$next    = [];
		$modules = [];
		foreach ( Plugin::modules() as $id => $module ) {
			$data = (array) Plugin::guard( $id . ' overview', static fn() => $module->overview(), [ 'state' => [ 'level' => 'unknown', 'text' => __( 'This part could not report its state. See Diagnostics.', 'alastor' ), 'checked_at' => null ] ] );
			foreach ( [ 'back', 'ahead', 'next' ] as $side ) {
				foreach ( (array) ( $data[ $side ] ?? [] ) as $row ) {
					${$side}[] = (array) $row + [ 'module' => $id ]; // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- Only the three local names in the line above.
				}
			}
			if ( isset( $data['state'] ) ) {
				$modules[] = [ 'id' => $id, 'label' => $module->label(), 'state' => (array) $data['state'] + [ 'level' => 'unknown', 'text' => '', 'checked_at' => null ] ];
			}
		}
		foreach ( Plugin::errors() as $e ) {
			$modules[] = [ 'id' => strtolower( $e['module'] ), 'label' => $e['module'], 'state' => [ 'level' => 'problem', 'text' => __( 'Did not start, so it protects nothing. See Diagnostics.', 'alastor' ), 'checked_at' => null ] ];
		}
		foreach ( Jobs::forgotten() as $job ) {
			$next[] = [
				/* translators: %s: name of the job, for example "Malware scan". */
				'title'    => sprintf( __( 'Paused for more than a day: %s', 'alastor' ), Jobs::label( $job->type ) ),
				'why'      => __( 'While it is paused, scheduled runs of the same kind cannot start. Resume or cancel it.', 'alastor' ),
				'link'     => '#/diagnostics',
				'priority' => 2,
				'level'    => 'attention',
				'module'   => 'core',
			];
		}
		usort( $next, static fn( $a, $b ) => ( $a['priority'] ?? 99 ) <=> ( $b['priority'] ?? 99 ) );

		$t     = Db::table( 'findings' );
		$since = strtotime( '-29 days midnight' );
		$days  = [];
		for ( $i = 29; $i >= 0; $i-- ) {
			$days[ wp_date( 'Y-m-d', time() - $i * DAY_IN_SECONDS ) ] = [ 'found' => 0, 'resolved' => 0 ];
		}
		foreach ( [ 'found' => 'first_seen', 'resolved' => 'resolved_at' ] as $name => $column ) {
			foreach ( (array) $wpdb->get_col( $wpdb->prepare( "SELECT $column FROM $t WHERE $column >= %d LIMIT 20000", $since ) ) as $time ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				$day = wp_date( 'Y-m-d', (int) $time );
				if ( isset( $days[ $day ] ) ) {
					++$days[ $day ][ $name ];
				}
			}
		}
		$last = [];
		foreach ( Jobs::history( '', 200 ) as $job ) {
			if ( ! isset( $last[ $job->type ] ) && in_array( $job->state, [ 'completed', 'completed_with_warnings' ], true ) ) {
				$last[ $job->type ] = $job->to_array();
			}
		}
		$open = Findings::counts( 'severity', [ 'status' => 'open' ] );
		return [
			'disabled'     => Plugin::disabled(),
			'findings'     => [
				'open'          => array_sum( $open ),
				'by_severity'   => (object) $open,
				'by_confidence' => (object) Findings::counts( 'confidence', [ 'status' => 'open' ] ),
				'top'           => Findings::query( [ 'status' => 'open', 'per_page' => 5 ] )['items'],
				'later'         => Findings::query( [ 'status' => 'open', 'severity' => [ 'medium', 'low', 'info' ], 'per_page' => 4 ] )['items'], // Those that can wait: the first five may all be urgent.
				'days'          => array_map( static fn( $d, $v ) => [ 'day' => $d ] + $v, array_keys( $days ), $days ),
			],
			'modules'      => $modules,
			'back'         => $back,
			'ahead'        => $ahead,
			'next'         => $next,
			'events'       => Audit::query( [ 'per_page' => 10 ] )['items'],
			'jobs'         => array_map( static fn( $j ) => $j->to_array(), Jobs::active() ),
			'last_jobs'    => array_values( $last ),
			'generated_at' => time(),
		];
	}

	public function setting( \WP_REST_Request $q ): array|\WP_Error {
		$id = $q['section'];
		return in_array( $id, Settings::sections(), true )
			? [ 'section' => $id, 'values' => Settings::visible( $id ), 'defaults' => Settings::defaults( $id ) ]
			: new \WP_Error( 'alastor_not_found', __( 'This settings section does not exist.', 'alastor' ), [ 'status' => 404 ] );
	}

	/** Accepts the values themselves or { values: {...} }. */
	public function save_setting( \WP_REST_Request $q ): array|\WP_Error {
		$now = $this->setting( $q );
		if ( is_wp_error( $now ) ) {
			return $now;
		}
		$body = (array) $q->get_json_params();
		Settings::update( $q['section'], isset( $body['values'] ) && is_array( $body['values'] ) ? $body['values'] : $body );
		return $this->setting( $q );
	}

	public function reset_setting( \WP_REST_Request $q ): array|\WP_Error {
		$now = $this->setting( $q );
		if ( ! is_wp_error( $now ) ) {
			Settings::reset( $q['section'] );
			$now = $this->setting( $q );
		}
		return $now;
	}

	public function jobs( \WP_REST_Request $q ): array {
		$jobs = $q['active'] ? Jobs::active( (string) $q['type'] ) : Jobs::history( (string) $q['type'], $q['limit'] );
		return [ 'items' => array_map( static fn( $j ) => $j->to_array(), $jobs ) ];
	}

	/** Starts only jobs that say so themselves (StartableJob). Jobs that change the site have their own confirmed route. */
	public function start_job( \WP_REST_Request $q ): array|\WP_Error {
		$scope   = [];
		$handler = Jobs::handlers()[ $q['type'] ] ?? null;
		if ( $handler instanceof StartableJob ) {
			$scope = $handler->scope( (array) $q['scope'] );
			if ( is_wp_error( $scope ) ) {
				return $scope;
			}
		} elseif ( $handler ) {
			return new \WP_Error( 'alastor_job_closed', __( 'This job cannot be started directly. Use its own screen, which shows what will change first.', 'alastor' ), [ 'status' => 403 ] );
		}
		$id = Jobs::dispatch( $q['type'], $scope );
		return is_wp_error( $id ) ? $id : self::job( $id );
	}

	public function findings( \WP_REST_Request $q ): array {
		$args = $q->get_params();
		$set  = Findings::query( $args );
		// Counts for the filters: each one ignores its own filter, so the other choices stay visible.
		foreach ( [ 'severity', 'confidence', 'status', 'module', 'type', 'object_type' ] as $column ) {
			$counts[ $column ] = (object) Findings::counts( $column, array_diff_key( $args, [ $column => 1 ] ) );
		}
		return self::paged( $set, $q ) + [ 'counts' => $counts ];
	}

	public function finding( \WP_REST_Request $q ): array|\WP_Error {
		$f = Findings::get( (int) $q['id'] );
		if ( ! $f ) {
			return new \WP_Error( 'alastor_not_found', __( 'This finding no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		$same = array_values( array_filter( Findings::query( [ 'object' => $f['object'], 'per_page' => 20 ] )['items'], static fn( $o ) => $o['id'] !== $f['id'] ) );
		return $f + [
			'module_label'  => Plugin::module( $f['module'] )?->label() ?? $f['module'],
			'status_by_name' => Findings::user_name( $f['status_by'] ),
			'offered'       => Findings::actions_for( $f ),
			'history'       => array_map( class_exists( \Alastor\Activity\Labels::class ) ? [ \Alastor\Activity\Labels::class, 'add' ] : static fn( $e ) => $e, Audit::query( [ 'object' => 'finding:' . $f['id'], 'per_page' => 50 ] )['items'] ),
			'related'       => $same,
			'scan'          => $f['scan_id'] ? Jobs::get( $f['scan_id'] )?->to_array() : null,
		];
	}

	public function set_status( \WP_REST_Request $q ): array|\WP_Error {
		$done = Findings::set_status( (int) $q['id'], $q['status'], (string) $q['reason'], self::until( $q ) );
		return is_wp_error( $done ) ? $done : $this->finding( $q );
	}

	public function bulk( \WP_REST_Request $q ): array|\WP_Error {
		$changed = 0;
		$failed  = [];
		foreach ( array_unique( (array) $q['ids'] ) as $id ) {
			$done = Findings::set_status( (int) $id, $q['status'], (string) $q['reason'], self::until( $q ) );
			if ( true === $done ) {
				++$changed;
			} elseif ( 'alastor_not_found' === $done->get_error_code() ) {
				$failed[] = (int) $id;
			} else {
				return $done;
			}
		}
		return [ 'changed' => $changed, 'missing' => $failed ];
	}

	public function export_findings( \WP_REST_Request $q ): \WP_REST_Response {
		$rows = [ [ 'id', 'severity', 'confidence', 'status', 'title', 'object_type', 'object', 'module', 'rule', 'rule_version', 'method', 'reason', 'recommendation', 'limitation', 'first_seen', 'last_seen', 'times_returned' ] ];
		foreach ( Findings::query( [ 'per_page' => 5000, 'page' => 1 ] + $q->get_params() )['items'] as $f ) {
			$rows[] = [ $f['id'], $f['severity'], $f['confidence'], $f['status'], $f['title'], $f['object_type'], $f['object'], $f['module'], $f['rule_id'], $f['rule_version'], $f['method'], $f['reason'], $f['recommendation'], $f['limitation'], gmdate( 'c', $f['first_seen'] ), gmdate( 'c', $f['last_seen'] ), $f['times_returned'] ];
		}
		Audit::log( 'findings.exported', 'csv', 'success', [ 'rows' => count( $rows ) - 1 ] );
		return Rest::file( 'alastor-findings-' . gmdate( 'Ymd' ) . '.csv', Rest::csv( $rows ), 'text/csv; charset=utf-8' );
	}

	public function export_events( \WP_REST_Request $q ): \WP_REST_Response {
		$rows = [ [ 'time', 'level', 'action', 'object', 'outcome', 'user', 'ip', 'source', 'details' ] ];
		foreach ( Audit::query( [ 'per_page' => 5000, 'page' => 1 ] + $q->get_params() )['items'] as $e ) {
			$rows[] = [ gmdate( 'c', $e['created_at'] ), $e['level'], $e['action'], $e['object'], $e['outcome'], $e['actor'], $e['ip'], $e['source'], $e['context'] ];
		}
		Audit::log( 'events.exported', 'csv', 'success', [ 'rows' => count( $rows ) - 1 ] );
		return Rest::file( 'alastor-activity-' . gmdate( 'Ymd' ) . '.csv', Rest::csv( $rows ), 'text/csv; charset=utf-8' );
	}

	private static function job( int $id ): array|\WP_Error {
		return Jobs::get( $id )?->to_array() ?? new \WP_Error( 'alastor_not_found', __( 'This job no longer exists.', 'alastor' ), [ 'status' => 404 ] );
	}

	private static function until( \WP_REST_Request $q ): ?int {
		return 'dismissed' === $q['status'] && (int) $q['days'] > 0 ? time() + (int) $q['days'] * DAY_IN_SECONDS : null;
	}

	private static function paged( array $set, \WP_REST_Request $q ): array {
		return $set + [ 'page' => $q['page'], 'per_page' => $q['per_page'], 'pages' => (int) ceil( $set['total'] / max( 1, $q['per_page'] ) ) ];
	}
}
