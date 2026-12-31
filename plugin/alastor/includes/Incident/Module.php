<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

use Alastor\Core\Cli;
use Alastor\Core\Findings;
use Alastor\Core\Plugin;
use Alastor\Core\Rest;
use Alastor\Core\Settings;
use Alastor\Core\Vault;

defined( 'ABSPATH' ) || exit;

/**
 * Findings, quarantine, incidents, lockdown and the return watch.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'incident';
	}

	public function label(): string {
		return __( 'Incident response', 'alastor' );
	}

	public function defaults(): array {
		return [
			'auto_watch'       => true,
			'health_check'     => true,
			'evidence_copy_mb' => 10,
			'lockdown_hours'   => 24,
		];
	}

	public function sanitize( array $in, array $old ): array {
		$in                     = Settings::coerce( $in, $this->defaults() );
		$in['evidence_copy_mb'] = max( 1, min( 100, $in['evidence_copy_mb'] ) );
		$in['lockdown_hours']   = in_array( $in['lockdown_hours'], [ 0, 1, 4, 24, 72 ], true ) ? $in['lockdown_hours'] : 24;
		return $in;
	}

	public function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_incidents (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  title varchar(190) NOT NULL DEFAULT '',
  status varchar(10) NOT NULL DEFAULT 'open',
  outcome varchar(20) NOT NULL DEFAULT '',
  summary longtext NULL,
  steps longtext NULL,
  created_by bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  updated_at bigint(20) unsigned NOT NULL DEFAULT 0,
  closed_by bigint(20) unsigned NOT NULL DEFAULT 0,
  closed_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY status (status)
) $charset;",
			"CREATE TABLE {$prefix}alastor_incident_items (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  incident_id bigint(20) unsigned NOT NULL DEFAULT 0,
  finding_id bigint(20) unsigned NOT NULL DEFAULT 0,
  fingerprint char(40) NOT NULL DEFAULT '',
  why varchar(255) NOT NULL DEFAULT '',
  added_by bigint(20) unsigned NOT NULL DEFAULT 0,
  added_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY pair (incident_id,finding_id),
  KEY finding_id (finding_id)
) $charset;",
			"CREATE TABLE {$prefix}alastor_incident_evidence (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  incident_id bigint(20) unsigned NOT NULL DEFAULT 0,
  finding_id bigint(20) unsigned NOT NULL DEFAULT 0,
  fingerprint char(40) NOT NULL DEFAULT '',
  object_type varchar(20) NOT NULL DEFAULT '',
  object text NULL,
  why varchar(255) NOT NULL DEFAULT '',
  sha256 varchar(64) NOT NULL DEFAULT '',
  vault_id bigint(20) unsigned NOT NULL DEFAULT 0,
  data longtext NULL,
  actor_id bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  mac char(64) NOT NULL DEFAULT '',
  PRIMARY KEY  (id),
  KEY incident_id (incident_id),
  KEY finding_id (finding_id)
) $charset;",
			"CREATE TABLE {$prefix}alastor_incident_log (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  incident_id bigint(20) unsigned NOT NULL DEFAULT 0,
  kind varchar(10) NOT NULL DEFAULT 'note',
  title varchar(255) NOT NULL DEFAULT '',
  detail text NULL,
  data text NULL,
  actor_id bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY incident_id (incident_id)
) $charset;",
			"CREATE TABLE {$prefix}alastor_incident_watches (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  incident_id bigint(20) unsigned NOT NULL DEFAULT 0,
  state varchar(10) NOT NULL DEFAULT 'active',
  started_at bigint(20) unsigned NOT NULL DEFAULT 0,
  next_at bigint(20) unsigned NOT NULL DEFAULT 0,
  indicators longtext NULL,
  checks longtext NULL,
  created_by bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY incident_id (incident_id),
  KEY state_next (state,next_at)
) $charset;",
		];
	}

	public function boot(): void {
		Lockdown::hooks();
		FileActions::register();
		Runner::hooks();
		Official::hosts();
	}

	public function routes( Rest $r ): void {
		Routes::register( $r );
	}

	public function cron(): array {
		return [
			'alastor_incident_watch' => [
				'interval' => 'alastor_15min',
				'callback' => static function (): void {
					Lockdown::expire();
					Watch::run_due();
				},
			],
		];
	}

	public function overview(): array {
		$open   = Incidents::list( [ 'status' => 'open', 'per_page' => 50 ] );
		$lock   = Lockdown::state();
		$worst  = Findings::counts( 'severity', [ 'status' => 'open' ] );
		$urgent = ( $worst['critical'] ?? 0 ) + ( $worst['high'] ?? 0 );
		$back   = [];
		$ahead  = [];
		$next   = [];
		$held   = count( Vault::list( [ 'state' => 'stored', 'kind' => 'quarantine', 'limit' => 1000 ] ) );
		if ( $held ) {
			$back[] = [ 'label' => __( 'Files in quarantine', 'alastor' ), 'value' => $held, 'detail' => __( 'Stored encrypted. They cannot run.', 'alastor' ), 'link' => '#/quarantine' ];
		}
		if ( $open['total'] ) {
			$back[] = [ 'label' => __( 'Open incidents', 'alastor' ), 'value' => $open['total'], 'detail' => $open['items'][0]['title'], 'link' => '#/incidents' ];
			$next[] = [ 'title' => __( 'Continue the open incident', 'alastor' ), 'why' => $open['items'][0]['title'], 'link' => '#/incidents/' . $open['items'][0]['id'], 'priority' => 2 ];
		}
		foreach ( Watch::list( 20 ) as $w ) {
			$last = $w['checks'] ? end( $w['checks'] ) : null;
			if ( $last && $last['returned'] && $last['checked_at'] > time() - WEEK_IN_SECONDS ) {
				$ahead[] = [ 'label' => __( 'Came back after a clean-up', 'alastor' ), 'value' => $last['returned'], 'detail' => Watch::sentence( $last ), 'link' => $w['incident_id'] ? '#/incidents/' . $w['incident_id'] : '#/findings?status[]=reopened', 'level' => 'problem' ];
				break;
			}
			if ( 'active' === $w['state'] ) {
				$ahead[] = [ 'label' => __( 'Places watched after a clean-up', 'alastor' ), 'value' => count( $w['indicators'] ), 'detail' => sprintf( /* translators: %s: date and time. */ __( 'Next check %s', 'alastor' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $w['next_at'] ) ), 'link' => $w['incident_id'] ? '#/incidents/' . $w['incident_id'] : '#/incidents/watch', 'level' => 'ok' ];
				break;
			}
		}
		if ( $lock['on'] ) {
			$next[] = [ 'title' => __( 'End the lockdown when you are done', 'alastor' ), 'why' => __( 'Only you can sign in while it is on.', 'alastor' ), 'link' => '#/incidents/lockdown', 'priority' => 1 ];
		}
		if ( $urgent && ! $open['total'] ) {
			$next[] = [ 'title' => __( 'Handle the serious findings', 'alastor' ), 'why' => sprintf( /* translators: %d: number of findings. */ _n( '%d critical or high finding is open.', '%d critical or high findings are open.', $urgent, 'alastor' ), $urgent ), 'link' => '#/incidents/plan', 'priority' => 1 ];
		}
		return [
			'state' => [
				'level'      => $lock['on'] || $open['total'] ? 'attention' : 'ok',
				'text'       => $lock['on'] ? __( 'Lockdown is on.', 'alastor' ) : ( $open['total'] ? sprintf( /* translators: %d: number of incidents. */ _n( '%d incident is open.', '%d incidents are open.', $open['total'], 'alastor' ), $open['total'] ) : __( 'No open incident.', 'alastor' ) ),
				'checked_at' => time(),
			],
			'back'  => $back,
			'ahead' => $ahead,
			'next'  => $next,
		];
	}

	public function commands(): array {
		return [
			'lockdown'   => [ self::class, 'cli_lockdown' ],
			'incidents'  => [ self::class, 'cli_incidents' ],
			'quarantine' => [ self::class, 'cli_quarantine' ],
		];
	}

	/** wp alastor lockdown status|on|off [--user=<login>] [--hours=<n>] */
	public static function cli_lockdown( array $args, array $assoc ): void {
		$verb = $args[0] ?? 'status';
		if ( 'off' === $verb ) {
			Lockdown::off( 'cli' );
			Cli::success( 'The lockdown is off.' );
		} elseif ( 'on' === $verb ) {
			if ( Plugin::disabled() ) {
				Cli::error( 'ALASTOR_DISABLE is set, so a lockdown would do nothing.' );
			}
			$user = Indicator::find_user( (string) ( $assoc['user'] ?? '' ) );
			$done = $user ? Lockdown::on( max( 0, min( 72, (int) ( $assoc['hours'] ?? 24 ) ) ), 0, $user->ID ) : new \WP_Error( 'user', 'Name the administrator who keeps access: --user=<login>.' );
			is_wp_error( $done ) ? Cli::error( $done->get_error_message() ) : Cli::success( "The lockdown is on. Signed out: {$done['signed_out']}. Only {$user->user_login} can sign in." );
		} else {
			$s = Lockdown::state();
			Cli::line( $s['on'] ? 'On since ' . gmdate( 'c', $s['since'] ) . ( $s['until'] ? ', until ' . gmdate( 'c', $s['until'] ) : '' ) : 'Off' );
		}
	}

	/** wp alastor incidents list|report <id> [--format=json|csv|html] */
	public static function cli_incidents( array $args, array $assoc ): void {
		if ( 'report' === ( $args[0] ?? '' ) ) {
			$data = Report::data( (int) ( $args[1] ?? 0 ) );
			if ( is_wp_error( $data ) ) {
				Cli::error( $data->get_error_message() );
			}
			Cli::line( match ( $assoc['format'] ?? 'json' ) {
				'csv'   => Report::csv( $data ),
				'html'  => Report::html( $data ),
				default => Report::json( $data ),
			} );
			return;
		}
		Cli::table( Incidents::list( [ 'per_page' => 200 ] )['items'], [ 'id', 'status', 'severity', 'findings_open', 'findings_total', 'title' ], $assoc );
	}

	/** wp alastor quarantine list|restore <id> [--overwrite]|delete <id> --yes */
	public static function cli_quarantine( array $args, array $assoc ): void {
		$verb = $args[0] ?? 'list';
		$id   = (int) ( $args[1] ?? 0 );
		if ( 'restore' === $verb ) {
			$done = Vault::restore( $id, [ 'overwrite' => ! empty( $assoc['overwrite'] ) ] );
			is_wp_error( $done ) ? Cli::error( $done->get_error_message() ) : Cli::success( 'Restored.' );
		} elseif ( 'delete' === $verb ) {
			if ( empty( $assoc['yes'] ) ) {
				Cli::error( 'This deletes the stored file for good. Add --yes to go on.' );
			}
			$item = Vault::get( $id );
			$done = $item && FileActions::keeps( $item ) ? FileActions::kept() : Vault::delete( $id );
			is_wp_error( $done ) ? Cli::error( $done->get_error_message() ) : Cli::success( 'Deleted.' );
		} else {
			Cli::table( Vault::list( [ 'limit' => 1000 ] ), [ 'id', 'state', 'kind', 'size', 'path' ], $assoc );
		}
	}

	public function privacy(): array {
		return [
			[ 'data' => __( 'Incident records, notes and timelines, with the names of the administrators who worked on them', 'alastor' ), 'purpose' => __( 'To show what happened and what was done', 'alastor' ), 'stored' => __( 'Database of this site', 'alastor' ), 'retention' => __( 'Until ALASTOR is removed with its data', 'alastor' ), 'leaves_site' => false ],
			[ 'data' => __( 'Evidence: details of a reported object and encrypted copies of reported files', 'alastor' ), 'purpose' => __( 'To keep what was there before a change', 'alastor' ), 'stored' => __( 'Database and vault folder of this site', 'alastor' ), 'retention' => __( 'Until you delete the copy in Quarantine', 'alastor' ), 'leaves_site' => false ],
			[ 'data' => __( 'Your saved views of the findings list', 'alastor' ), 'purpose' => __( 'Convenience', 'alastor' ), 'stored' => __( 'Your user profile', 'alastor' ), 'retention' => __( 'Until you delete them', 'alastor' ), 'leaves_site' => false ],
		];
	}

	public function deactivate(): void {
		Lockdown::off( 'deactivated' );
	}
}
