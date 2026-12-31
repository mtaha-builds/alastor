<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Reports;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Jobs;
use Alastor\Core\Plugin;

defined( 'ABSPATH' ) || exit;

/**
 * Collects the numbers of a report from stored results. It never scans.
 */
final class Builder {

	private const LIMIT = 100;

	public static function build( int $from, int $to ): array {
		global $wpdb;
		$f    = Db::table( 'findings' );
		$e    = Db::table( 'events' );
		$by   = static function ( string $where, array $vals ) use ( $wpdb, $f ): array {
			$rows = (array) $wpdb->get_results( $vals ? $wpdb->prepare( "SELECT severity, COUNT(*) AS n FROM $f WHERE $where GROUP BY severity", $vals ) : "SELECT severity, COUNT(*) AS n FROM $f WHERE $where GROUP BY severity", ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
			$out  = array_fill_keys( array_keys( Findings::SEVERITIES ), 0 );
			foreach ( $rows as $r ) {
				$out[ $r['severity'] ] = (int) $r['n'];
			}
			return $out;
		};
		$open = "status IN ('" . implode( "','", Findings::OPEN ) . "')";
		$list = static fn( string $where, array $vals ) => array_map( [ self::class, 'finding' ], (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $f WHERE $where ORDER BY severity_rank DESC, last_seen DESC LIMIT %d", array_merge( $vals, [ self::LIMIT ] ) ), ARRAY_A ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.

		$count = static fn( string $action, string $outcome = '' ) => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $e WHERE created_at BETWEEN %d AND %d AND action LIKE %s" . ( '' !== $outcome ? ' AND outcome = %s' : '' ), array_merge( [ $from, $to, $wpdb->esc_like( $action ) . '%' ], '' !== $outcome ? [ $outcome ] : [] ) ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- The placeholders are made to fit the number of values. Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.

		$checks = [];
		foreach ( Jobs::history( '', 200 ) as $job ) {
			if ( $job->finished_at < $from || $job->finished_at > $to ) {
				continue;
			}
			$c = &$checks[ $job->type ];
			$c ??= [ 'label' => Jobs::label( $job->type ), 'completed' => 0, 'with_warnings' => 0, 'not_finished' => 0, 'last_at' => 0 ];
			if ( 'completed' === $job->state ) {
				++$c['completed'];
			} elseif ( 'completed_with_warnings' === $job->state ) {
				++$c['with_warnings'];
			} else {
				++$c['not_finished'];
			}
			$c['last_at'] = max( $c['last_at'], str_starts_with( $job->state, 'completed' ) ? $job->finished_at : 0 );
			unset( $c );
		}

		$parts = [];
		foreach ( Plugin::modules() as $id => $module ) {
			$state = Plugin::guard( $id . ' overview', static fn() => $module->overview(), [] )['state'] ?? null;
			if ( $state ) {
				$parts[] = [ 'label' => $module->label(), 'level' => (string) ( $state['level'] ?? 'unknown' ), 'text' => (string) ( $state['text'] ?? '' ), 'checked_at' => $state['checked_at'] ?? null ];
			}
		}

		$events = Audit::query( [ 'from' => $from, 'to' => $to, 'level' => [ 'warning', 'critical' ], 'per_page' => 60 ] );
		$oldest = (int) $wpdb->get_var( "SELECT MIN(created_at) FROM $e" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$labels = class_exists( \Alastor\Activity\Labels::class ) ? [ \Alastor\Activity\Labels::class, 'title' ] : static fn( $a ) => $a;

		return [
			'site'     => home_url( '/' ),
			'name'     => html_entity_decode( get_bloginfo( 'name' ), ENT_QUOTES ),
			'from'     => $from,
			'to'       => $to,
			'versions' => [ 'alastor' => ALASTOR_VERSION, 'wordpress' => get_bloginfo( 'version' ), 'php' => PHP_VERSION ],
			'findings' => [
				'open'          => $by( $open, [] ),
				'new'           => $by( 'first_seen BETWEEN %d AND %d', [ $from, $to ] ),
				'resolved'      => $by( "status = 'resolved' AND resolved_at BETWEEN %d AND %d", [ $from, $to ] ),
				'open_list'     => $list( $open, [] ),
				'resolved_list' => $list( "status = 'resolved' AND resolved_at BETWEEN %d AND %d", [ $from, $to ] ),
			],
			'activity' => [
				'signins'        => $count( 'login.success' ),
				'failed_signins' => $count( 'login.failed' ),
				'blocked'        => $count( '', 'blocked' ),
				'users'          => $count( 'user.' ),
				'software'       => $count( 'plugin.' ) + $count( 'theme.' ) + $count( 'core.' ),
				'settings'       => $count( 'option.' ),
				'content'        => $count( 'content.' ),
				'log_since'      => $oldest ?: null,
			],
			'events'   => array_map( static fn( $x ) => [ 'time' => $x['created_at'], 'title' => $labels( $x['action'] ), 'object' => self::names_person( $x['action'], $x['object'] ) ? '' : $x['object'], 'outcome' => $x['outcome'], 'level' => $x['level'] ], $events['items'] ),
			'events_total' => $events['total'],
			'checks'   => array_values( $checks ),
			'parts'    => $parts,
		];
	}

	/** A report is often passed on, so its event list has no user names and no visitor addresses. */
	private static function names_person( string $action, string $object ): bool {
		return preg_match( '/^(?:user|login|session|twofactor|passkey|recovery|tripwire)\.|^lockdown\.\w+_refused$|^firewall\.(?:ip_|ban_|address_)|^edge\.block_/', $action )
			|| preg_match( '/^user:|@|(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])/', $object )
			|| filter_var( explode( '/', $object )[0], FILTER_VALIDATE_IP ) || ( '' !== $object && username_exists( $object ) );
	}

	private static function finding( array $row ): array {
		$x = Findings::shape( $row );
		return [
			'id'             => $x['id'],
			'title'          => $x['title'],
			'severity'       => $x['severity'],
			'confidence'     => $x['confidence'],
			'object'         => $x['object'],
			'status'         => $x['status'],
			'recommendation' => (string) $x['recommendation'],
			'first_seen'     => $x['first_seen'],
			'last_seen'      => $x['last_seen'],
			'resolved_at'    => $x['resolved_at'] ?? null,
		];
	}
}
