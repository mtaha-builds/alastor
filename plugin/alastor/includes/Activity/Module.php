<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Activity;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Jobs;
use Alastor\Core\Plugin;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Records what happens in WordPress and makes the log tamper-evident.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'activity';
	}

	public function label(): string {
		return __( 'Activity log', 'alastor' );
	}

	public function defaults(): array {
		return [
			'logins'        => true,
			'failed_logins' => true,
			'users'         => true,
			'software'      => true,
			'options'       => true,
			'content'       => true,
			'files'         => true,
			'extra_options' => [],
			'chain'         => true,
			'chain_check'   => 'weekly',
		];
	}

	public function sanitize( array $in, array $old ): array {
		$in                  = Settings::coerce( $in, $this->defaults() );
		$in['chain_check']   = in_array( $in['chain_check'], [ 'off', 'daily', 'weekly' ], true ) ? $in['chain_check'] : 'weekly';
		$in['extra_options'] = array_slice( array_values( array_unique( array_filter( array_map( static fn( $o ) => trim( (string) $o ), $in['extra_options'] ), 'strlen' ) ) ), 0, 50 );
		foreach ( $in['extra_options'] as $name ) {
			if ( ! preg_match( '/^[A-Za-z0-9_.:-]{1,191}$/', $name ) ) {
				/* translators: %s: text the user entered. */
				throw new \InvalidArgumentException( sprintf( __( '"%s" is not a valid option name.', 'alastor' ), $name ) );
			}
		}
		return $in;
	}

	public function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_event_chain (
  seq bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  event_id bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  kid char(12) NOT NULL DEFAULT '',
  digest char(64) NOT NULL DEFAULT '',
  hash char(64) NOT NULL DEFAULT '',
  erased char(64) NOT NULL DEFAULT '',
  erased_sig char(64) NOT NULL DEFAULT '',
  PRIMARY KEY  (seq),
  UNIQUE KEY event_id (event_id),
  KEY created_at (created_at)
) $charset;",
		];
	}

	public function boot(): void {
		Recorder::hooks();
		Chain::hooks();
		add_filter( 'alastor_event_title', static fn( $title, $action ) => Labels::title( (string) $action ), 10, 2 );
	}

	public function jobs(): array {
		return [ new CheckJob() ];
	}

	public function cron(): array {
		$s = Settings::section( 'activity' );
		return [
			'alastor_activity_seal'  => [ 'interval' => $s['chain'] ? 'hourly' : 'off', 'callback' => [ Chain::class, 'seal' ] ],
			'alastor_activity_check' => [ 'interval' => $s['chain'] ? $s['chain_check'] : 'off', 'callback' => static fn() => Jobs::dispatch( CheckJob::TYPE, [], 'schedule' ) ],
		];
	}

	public function routes( Rest $r ): void {
		$list = [ 'type' => 'array', 'items' => [ 'type' => 'string' ] ];
		$args = [ 'area' => $list, 'level' => $list, 'outcome' => $list, 'source' => $list, 'search' => 'string', 'actor_id' => 'integer', 'ip' => 'string', 'from' => 'integer', 'to' => 'integer', 'action' => 'string', 'object' => 'string' ];
		$r->get( '/activity', [ $this, 'list' ], $args + [ 'page' => [ 'type' => 'integer', 'default' => 1, 'minimum' => 1 ], 'per_page' => [ 'type' => 'integer', 'default' => 50, 'minimum' => 1, 'maximum' => 200 ] ] );
		$r->get( '/activity/summary', [ $this, 'summary' ] );
		$r->get( '/activity/export', [ $this, 'export' ], $args + [ 'format' => [ 'type' => 'string', 'enum' => [ 'csv', 'json' ], 'default' => 'csv' ] ] );
		$r->get( '/activity/{id}', [ $this, 'one' ] );
		$r->confirmed( '/activity/seal/restart', static fn() => [
			'summary'    => __( 'The seal starts again with the entries that are in the log now.', 'alastor' ),
			/* translators: %s: number of entries. */
			'changes'    => [ sprintf( __( '%s links are deleted and written again.', 'alastor' ), number_format_i18n( Chain::links() ) ) ],
			'reversible' => false,
			'warnings'   => [ __( 'Do this only after you looked into the broken seal. Afterwards ALASTOR can no longer show which entries were changed or deleted before.', 'alastor' ) ],
		], static function (): array {
			Audit::log( 'activity.seal_restarted', 'alastor_events', 'success', [], 'warning' );
			Chain::restart();
			$job = Jobs::dispatch( CheckJob::TYPE );
			return [ 'ok' => true, 'message' => __( 'A new seal was started.', 'alastor' ), 'job_id' => is_wp_error( $job ) ? null : $job ];
		} );
	}

	public function list( \WP_REST_Request $q ): array {
		$set          = Audit::query( self::filters( $q ) );
		$set['items'] = array_map( [ Labels::class, 'add' ], $set['items'] );
		return $set;
	}

	public function one( \WP_REST_Request $q ): array|\WP_Error {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'events' ) . ' WHERE id = %d', (int) $q['id'] ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( ! $row ) {
			return new \WP_Error( 'alastor_not_found', __( 'This entry is no longer in the log. It may be older than the time you keep entries.', 'alastor' ), [ 'status' => 404 ] );
		}
		return Labels::add( Audit::shape( $row ) ) + [ 'seal' => Chain::state_of( $row ) ];
	}

	/** Entries per day for the last 30 days, the people in the log, and the state of the seal. */
	public function summary(): array {
		global $wpdb;
		$t    = Db::table( 'events' );
		$days = [];
		for ( $i = 29; $i >= 0; $i-- ) {
			$days[ wp_date( 'Y-m-d', time() - $i * DAY_IN_SECONDS ) ] = [ 'normal' => 0, 'warning' => 0 ];
		}
		$offset = (int) wp_date( 'Z' );
		$rows   = (array) $wpdb->get_results( $wpdb->prepare( "SELECT FLOOR((created_at + %d) / 86400) AS d, level IN ('warning','critical') AS w, COUNT(*) AS n FROM $t WHERE created_at >= %d GROUP BY d, w", $offset, time() - 31 * DAY_IN_SECONDS ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		foreach ( $rows as $row ) {
			$day = gmdate( 'Y-m-d', (int) $row['d'] * DAY_IN_SECONDS );
			if ( isset( $days[ $day ] ) ) {
				$days[ $day ][ $row['w'] ? 'warning' : 'normal' ] += (int) $row['n'];
			}
		}
		$people = (array) $wpdb->get_results( "SELECT actor_id, MAX(actor_label) AS label, COUNT(*) AS n FROM $t WHERE actor_id > 0 GROUP BY actor_id ORDER BY n DESC LIMIT 50", ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [
			'days'      => array_map( static fn( $d, $v ) => [ 'day' => $d ] + $v, array_keys( $days ), $days ),
			'people'    => array_map( static fn( $p ) => [ 'id' => (int) $p['actor_id'], 'name' => $p['label'], 'count' => (int) $p['n'] ], $people ),
			'areas'     => Labels::areas(),
			'total'     => (int) $wpdb->get_var( "SELECT COUNT(*) FROM $t" ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			'oldest'    => (int) $wpdb->get_var( "SELECT MIN(created_at) FROM $t" ) ?: null, // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			'retention' => (int) Settings::get( 'general.event_retention_days', 90 ),
			'chain'     => Chain::status(),
		];
	}

	public function export( \WP_REST_Request $q ): \WP_REST_Response {
		$args   = self::filters( $q );
		$format = 'json' === $q['format'] ? 'json' : 'csv';
		$rows   = [];
		for ( $page = 1; $page <= 10; $page++ ) {
			$set  = Audit::query( [ 'page' => $page, 'per_page' => 5000 ] + $args );
			$rows = array_merge( $rows, $set['items'] );
			if ( count( $rows ) >= $set['total'] || ! $set['items'] ) {
				break;
			}
		}
		Audit::log( 'events.exported', $format, 'success', [ 'rows' => count( $rows ) ], 'notice' );
		$name = 'alastor-activity-' . wp_date( 'Y-m-d' ) . '.' . $format;
		if ( 'json' === $format ) {
			return Rest::file( $name, (string) wp_json_encode( [
				'site'        => home_url( '/' ),
				'exported_at' => gmdate( 'c' ),
				'total'       => $set['total'],
				'complete'    => count( $rows ) >= $set['total'],
				'events'      => array_map( static fn( $e ) => [ 'created_at' => gmdate( 'c', $e['created_at'] ) ] + $e, $rows ),
			], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ), 'application/json; charset=utf-8' );
		}
		$out = [ [ 'id', 'time', 'level', 'what', 'action', 'object', 'outcome', 'user', 'ip', 'source', 'details' ] ];
		foreach ( $rows as $e ) {
			$out[] = [ $e['id'], gmdate( 'c', $e['created_at'] ), $e['level'], Labels::title( $e['action'] ), $e['action'], $e['object'], $e['outcome'], $e['actor'], $e['ip'], $e['source'], $e['context'] ];
		}
		return Rest::file( $name, Rest::csv( $out ), 'text/csv; charset=utf-8' );
	}

	private static function filters( \WP_REST_Request $q ): array {
		$args = array_intersect_key( $q->get_params(), array_flip( [ 'level', 'outcome', 'source', 'search', 'ip', 'from', 'to', 'page', 'per_page', 'action', 'object' ] ) );
		if ( $q['actor_id'] ) {
			$args['actor_id'] = (int) $q['actor_id'];
		}
		if ( $q['area'] ) {
			$args['actions'] = Labels::prefixes( (array) $q['area'] );
		}
		return $args;
	}

	public function overview(): array {
		$week  = Audit::query( [ 'from' => time() - WEEK_IN_SECONDS, 'actions' => Labels::prefixes( [ 'users', 'software', 'options', 'files', 'content' ] ), 'per_page' => 1 ] )['total'];
		$fails = Audit::query( [ 'from' => time() - WEEK_IN_SECONDS, 'action' => 'login.failed', 'per_page' => 1 ] )['total'];
		$chain = Chain::status();
		$out   = [
			'back' => [
				[ 'label' => __( 'Changes on the site', 'alastor' ), 'value' => $week, 'detail' => __( 'Users, plugins, themes, settings and content in the last 7 days', 'alastor' ), 'link' => '#/activity?area[]=users&area[]=software&area[]=options&area[]=files&area[]=content' ],
			],
		];
		if ( ! Plugin::module( 'login' ) ) { // Login security counts them itself.
			$out['back'][] = [ 'label' => __( 'Failed sign-ins', 'alastor' ), 'value' => $fails, 'detail' => __( 'In the last 7 days', 'alastor' ), 'link' => '#/activity?action=login.failed' ];
		}
		if ( $chain['enabled'] && $chain['last_check'] ) {
			$bad          = $chain['last_check']['broken'];
			$out['state'] = [
				'level'      => $bad ? 'problem' : 'ok',
				'text'       => $bad ? __( 'The seal of the activity log is broken.', 'alastor' ) : __( 'The seal of the activity log was intact at the last check.', 'alastor' ),
				'checked_at' => $chain['last_check']['at'],
			];
		} else {
			$out['state'] = [ 'level' => 'unknown', 'text' => $chain['enabled'] ? __( 'The seal of the log has not been checked yet.', 'alastor' ) : __( 'The log is not sealed.', 'alastor' ), 'checked_at' => null ];
		}
		return $out;
	}

	public function commands(): array {
		return [
			'activity-check' => static function (): void {
				Chain::seal( 20000 );
				$id = Jobs::dispatch( CheckJob::TYPE, [], 'cli' );
				if ( is_wp_error( $id ) ) {
					\Alastor\Core\Cli::error( $id->get_error_message() );
				}
				$job = Jobs::run_to_end( $id );
				$job && empty( $job->summary['broken'] ) ? \Alastor\Core\Cli::success( $job->summary['text'] ?? '' ) : \Alastor\Core\Cli::error( $job->summary['text'] ?? 'The check did not finish.' );
			},
		];
	}

	public function privacy(): array {
		return [ [
			'data'        => __( 'Seal of the activity log: one hash per entry', 'alastor' ),
			'purpose'     => __( 'Shows whether someone changed or deleted entries. A hash holds no name or address.', 'alastor' ),
			'stored'      => __( 'Database of this site', 'alastor' ),
			/* translators: %d: number of days. */
			'retention'   => sprintf( __( '%d days', 'alastor' ), (int) Settings::get( 'general.event_retention_days', 90 ) ),
			'leaves_site' => false,
		] ];
	}
}
