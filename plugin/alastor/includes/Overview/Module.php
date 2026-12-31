<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Overview;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Cron;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Job;
use Alastor\Core\Jobs;
use Alastor\Core\Notifier;
use Alastor\Core\Plugin;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The two-sided timeline of the overview and the first-run setup.
 */
final class Module extends \Alastor\Core\Module {

	private const SETUP = 'alastor_setup';
	private const DAYS  = 14;

	public function id(): string {
		return 'overview';
	}

	public function label(): string {
		return __( 'Overview', 'alastor' );
	}

	public function boot(): void {}

	public function routes( Rest $r ): void {
		$r->get( '/overview/line', [ $this, 'line' ] );
		$r->get( '/overview/setup', [ $this, 'setup' ] );
		$r->post( '/overview/setup', [ $this, 'save_setup' ], [ 'step' => [ 'type' => 'string', 'enum' => [ 'address', 'signin', 'notifications', 'scan', 'backup' ] ], 'finish' => 'boolean', 'again' => 'boolean' ] );
	}

	/** Two weeks back and two weeks ahead of now. Stored facts and planned events only. */
	public function line(): array {
		global $wpdb;
		$from = time() - self::DAYS * DAY_IN_SECONDS;
		$to   = time() + self::DAYS * DAY_IN_SECONDS;
		$back = [];
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( 'SELECT id, title, severity, first_seen FROM ' . Db::table( 'findings' ) . ' WHERE first_seen >= %d ORDER BY severity_rank DESC, first_seen DESC LIMIT 300', $from ), ARRAY_A ) as $f ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$back[] = [ 'time' => (int) $f['first_seen'], 'kind' => 'finding', 'title' => $f['title'], 'severity' => $f['severity'], 'link' => '#/findings/' . $f['id'] ];
		}
		foreach ( Jobs::history( '', 200 ) as $job ) {
			if ( $job->finished_at >= $from ) {
				$back[] = [ 'time' => $job->finished_at, 'kind' => 'job', 'title' => Jobs::label( $job->type ), 'state' => $job->state ];
			}
		}
		foreach ( Audit::query( [ 'from' => $from, 'level' => [ 'warning', 'critical' ], 'per_page' => 200 ] )['items'] as $e ) {
			$back[] = [ 'time' => $e['created_at'], 'kind' => 'event', 'title' => class_exists( \Alastor\Activity\Labels::class ) ? \Alastor\Activity\Labels::title( $e['action'] ) : $e['action'], 'detail' => class_exists( \Alastor\Activity\Labels::class ) ? \Alastor\Activity\Labels::object( $e['action'], (string) $e['object'] )[0] : $e['object'], 'link' => '#/activity/' . $e['id'] ];
		}

		$ahead = [];
		$names = $this->planned();
		foreach ( Cron::events() as $hook => $event ) {
			$next = wp_next_scheduled( $hook );
			$step = wp_get_schedules()[ $event['interval'] ?? '' ]['interval'] ?? 0;
			if ( ! $next || $step < DAY_IN_SECONDS / 2 || ! isset( $names[ $hook ] ) ) {
				continue; // Housekeeping is not news.
			}
			for ( $t = $next, $i = 0; $t <= $to && $i < 30; $t += $step, $i++ ) {
				$ahead[] = [ 'time' => $t, 'kind' => 'planned', 'title' => $names[ $hook ], 'overdue' => $t < time() - HOUR_IN_SECONDS ];
			}
		}
		foreach ( self::report_days( (string) Settings::get( 'reports.schedule', 'off' ), $to ) as $t ) {
			$ahead[] = [ 'time' => $t, 'kind' => 'planned', 'title' => __( 'Report by email', 'alastor' ), 'overdue' => false, 'link' => '#/reports/settings' ];
		}
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( 'SELECT finding_id, title, expires_at FROM ' . Db::table( 'suppressions' ) . ' WHERE expires_at BETWEEN %d AND %d LIMIT 100', time(), $to ), ARRAY_A ) as $s ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			/* translators: %s: title of a finding. */
			$ahead[] = [ 'time' => (int) $s['expires_at'], 'kind' => 'expiry', 'title' => sprintf( __( 'Dismissal ends: %s', 'alastor' ), $s['title'] ), 'link' => '#/findings/' . $s['finding_id'] ];
		}
		return [ 'now' => time(), 'days' => self::DAYS, 'back' => $back, 'ahead' => $ahead ];
	}

	/**
	 * Days on which a report goes out: Mondays, or the first of a month, at 7:00.
	 *
	 * @return int[]
	 */
	public static function report_days( string $mode, int $to ): array {
		$out = [];
		$day = new \DateTimeImmutable( 'today 07:00', wp_timezone() );
		for ( $i = 0; 'off' !== $mode && $i <= 31 && $day->getTimestamp() <= $to; $i++, $day = $day->modify( '+1 day' ) ) {
			if ( $day->getTimestamp() > time() && ( 'weekly' === $mode ? '1' === $day->format( 'N' ) : '1' === $day->format( 'j' ) ) ) {
				$out[] = $day->getTimestamp();
			}
		}
		return $out;
	}

	/** Names of planned work that the owner cares about. Modules can add their own hooks. */
	private function planned(): array {
		$names = [ 'alastor_activity_check' => __( 'Check of the activity log', 'alastor' ) ];
		$checks = [ 'scanner', 'integrity', 'persistence', 'vulnerability', 'exposure', 'reputation', 'backup' ]; // The others only tidy up or download lists.
		foreach ( Cron::events() as $hook => $event ) {
			if ( ! isset( $names[ $hook ] ) && in_array( $event['module'], $checks, true ) && ! preg_match( '/(clean|prune|purge|trim|sync|rotate|flush|queue|housekeep|copies)/', $hook ) ) {
				$names[ $hook ] = Plugin::module( $event['module'] )?->label() ?? $hook;
			}
		}
		return array_filter( (array) apply_filters( 'alastor_planned_labels', $names ) );
	}

	public function setup(): array {
		$s     = (array) get_option( self::SETUP, [] );
		$login = null;
		foreach ( [ 'login', 'login_security', 'loginsecurity' ] as $id ) {
			$login = $login ?? ( Plugin::module( $id ) ? $id : null );
		}
		$types = array_keys( Jobs::handlers() );
		$scan  = null;
		foreach ( [ 'scanner.scan', 'scanner.full', 'scan.full', 'scan' ] as $want ) {
			$scan = $scan ?? ( in_array( $want, $types, true ) ? $want : null );
		}
		$scan ??= array_values( array_filter( $types, static fn( $t ) => str_starts_with( $t, 'scanner.' ) ) )[0] ?? null;
		$last   = $scan ? self::last_scan( $scan ) : null;
		$done   = array_values( array_intersect( [ 'address', 'signin', 'notifications', 'scan', 'backup' ], (array) ( $s['done'] ?? [] ) ) );
		return [
			'done'        => $done,
			'mail'        => Notifier::email_problem(),
			'finished_at' => $s['finished_at'] ?? null,
			'needed'      => empty( $s['finished_at'] ),
			'login'       => $login,
			'scan_type'   => $scan,
			'scan_label'  => $scan ? Jobs::label( $scan ) : '',
			'scanned_at'  => $last?->finished_at,
			'scan_mode'   => $last ? (string) ( $last->scope['mode'] ?? '' ) : '',
			'address'     => class_exists( \Alastor\General\Module::class ) ? \Alastor\General\Module::address() : null,
		];
	}

	/** The newest finished scan of the whole site. A look at a few chosen files does not count. */
	private static function last_scan( string $type ): ?Job {
		foreach ( Jobs::history( $type, 50 ) as $job ) {
			if ( in_array( $job->state, [ 'completed', 'completed_with_warnings' ], true ) && 'custom' !== ( $job->scope['mode'] ?? '' ) ) {
				return $job;
			}
		}
		return null;
	}

	public function save_setup( \WP_REST_Request $q ): array {
		$s = (array) get_option( self::SETUP, [] );
		if ( $q['again'] ) {
			$s = [];
		}
		if ( $q['step'] ) {
			$s['done'] = array_values( array_unique( array_merge( (array) ( $s['done'] ?? [] ), [ $q['step'] ] ) ) );
		}
		if ( $q['finish'] && empty( $s['finished_at'] ) ) {
			$s['finished_at'] = time();
			Audit::log( 'setup.finished', 'ALASTOR', 'success', [ 'steps' => $s['done'] ?? [] ] );
		}
		update_option( self::SETUP, $s, false );
		return $this->setup();
	}

	/** New and resolved findings of the last week. */
	public function overview(): array {
		$week = time() - WEEK_IN_SECONDS;
		$new  = Findings::query( [ 'from' => $week, 'per_page' => 1 ] )['total'];
		global $wpdb;
		$done = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Db::table( 'findings' ) . " WHERE status = 'resolved' AND resolved_at >= %d", $week ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [
			'back' => [
				[ 'label' => __( 'Findings seen', 'alastor' ), 'value' => $new, 'detail' => __( 'In the last 7 days', 'alastor' ), 'link' => '#/findings' ],
				[ 'label' => __( 'Findings resolved', 'alastor' ), 'value' => $done, 'detail' => __( 'In the last 7 days', 'alastor' ), 'link' => '#/findings?status[]=resolved' ],
			],
		];
	}
}
