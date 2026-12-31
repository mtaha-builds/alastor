<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\ExpertHelp;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Job;
use Alastor\Core\Jobs;
use Alastor\Core\Plugin;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Reads what other parts of ALASTOR and WordPress already know. It never scans and never changes anything.
 */
final class Facts {

	private const CHECKS = '/^(scan|scanner|integrity|persistence|database)([._-]|$)/';

	/** A part of ALASTOR by the name of its folder, or null when it is not there or failed to start. */
	public static function part( string $folder ): ?\Alastor\Core\Module {
		foreach ( Plugin::modules() as $module ) {
			if ( get_class( $module ) === 'Alastor\\' . $folder . '\\Module' ) {
				return $module;
			}
		}
		return null;
	}

	/** Finished checks since a moment, newest first. @return Job[] */
	public static function checks( int $since ): array {
		return array_values( array_filter( Jobs::history( '', 200 ), static fn( Job $j ) => preg_match( self::CHECKS, $j->type )
			&& in_array( $j->state, [ 'completed', 'completed_with_warnings' ], true ) && $j->started_at >= $since ) );
	}

	/** Newest finished malware scan of the whole site that began after a moment. With $any, a quick or partial one counts too. */
	public static function scan( int $since, bool $any = false ): ?Job {
		foreach ( self::checks( $since ) as $job ) {
			if ( preg_match( '/^scan/', $job->type ) && ( $any || 'full' === ( $job->scope['mode'] ?? 'quick' ) ) ) {
				return $job;
			}
		}
		return null;
	}

	/** Open findings that are critical or high. */
	public static function urgent(): int {
		$n = Findings::counts( 'severity', [ 'status' => 'open' ] );
		return (int) ( $n['critical'] ?? 0 ) + (int) ( $n['high'] ?? 0 );
	}

	/** When a person last resolved a finding. Findings that a scan closed by itself do not count. */
	public static function last_repair(): int {
		global $wpdb;
		return (int) $wpdb->get_var( 'SELECT MAX(status_at) FROM ' . Db::table( 'findings' ) . " WHERE status = 'resolved' AND status_by > 0" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Complete backups, newest first. Null when the backup part is not there. */
	public static function backups( int $since = 0 ): ?array {
		if ( ! self::part( 'Backup' ) || ! class_exists( \Alastor\Backup\Store::class ) ) {
			return null;
		}
		$rows = array_map( [ \Alastor\Backup\Store::class, 'visible' ], \Alastor\Backup\Store::all( 100 ) );
		return array_values( array_filter( $rows, static fn( $b ) => 'ready' === $b['state'] && $b['created_at'] >= $since ) );
	}

	public static function lockdown(): ?array {
		return self::part( 'Incident' ) && class_exists( \Alastor\Incident\Lockdown::class ) ? \Alastor\Incident\Lockdown::state() : null;
	}

	/** Return watches, newest first. Null when the incident part is not there. */
	public static function watches(): ?array {
		return self::part( 'Incident' ) && class_exists( \Alastor\Incident\Watch::class ) ? \Alastor\Incident\Watch::list( 20 ) : null;
	}

	/** Incidents, newest first. Null when the incident part is not there. */
	public static function incidents(): ?array {
		return self::part( 'Incident' ) && class_exists( \Alastor\Incident\Incidents::class ) ? \Alastor\Incident\Incidents::list( [ 'per_page' => 20 ] )['items'] : null;
	}

	/** Does the activity log record changes to users? Without it nothing about passwords can be seen. */
	public static function records_users(): bool {
		return null !== self::part( 'Activity' ) && ! Plugin::disabled() && (bool) Settings::get( 'activity.users', false );
	}

	/**
	 * Everyone who can manage the site.
	 *
	 * @return array<int,array{id:int,login:string,name:string,registered:int,new:bool,changed_at:?int,two_factor:?bool,app_passwords:int}>
	 */
	public static function admins( int $since ): array {
		$users = get_users( [ 'role' => 'administrator', 'number' => 200, 'orderby' => 'ID' ] );
		if ( is_multisite() ) {
			$have = wp_list_pluck( $users, 'ID' );
			foreach ( get_super_admins() as $login ) {
				$user = get_user_by( 'login', $login );
				if ( $user && ! in_array( $user->ID, $have, true ) ) {
					$users[] = $user;
				}
			}
		}
		$changed = [];
		$log     = Audit::query( [ 'actions' => [ 'user.password_changed', 'user.password_reset' ], 'outcome' => 'success', 'from' => max( 1, $since ), 'per_page' => 2000 ] );
		foreach ( $log['items'] as $e ) {
			$changed[ strtolower( $e['object'] ) ] ??= $e['created_at'];
		}
		$steps = self::part( 'Login' ) && class_exists( \Alastor\Login\TwoFactor::class );
		return array_map( static function ( \WP_User $u ) use ( $changed, $since, $steps ) {
			$registered = (int) strtotime( $u->user_registered . ' UTC' );
			return [
				'id'            => (int) $u->ID,
				'login'         => $u->user_login,
				'name'          => $u->display_name,
				'registered'    => $registered,
				'new'           => $since > 0 && $registered >= $since,
				'changed_at'    => $changed[ strtolower( $u->user_login ) ] ?? null,
				'two_factor'    => $steps ? \Alastor\Login\TwoFactor::active( $u->ID ) : null,
				'app_passwords' => count( \WP_Application_Passwords::get_user_application_passwords( $u->ID ) ),
			];
		}, $users );
	}

	/** Short fingerprints of the four WordPress key pairs. Long random keys cannot be worked out from them. */
	public static function keys(): array {
		$out = [];
		foreach ( [ 'auth', 'secure_auth', 'logged_in', 'nonce' ] as $scheme ) {
			$out[ $scheme ] = substr( hash( 'sha256', 'alastor-expert|' . $scheme . '|' . wp_salt( $scheme ) ), 0, 16 );
		}
		return $out;
	}

	/** Waiting updates, or null when WordPress has no answer from the last two days. */
	public static function updates(): ?int {
		$n = 0;
		foreach ( [ 'update_core', 'update_plugins', 'update_themes' ] as $name ) {
			$data = get_site_transient( $name );
			if ( ! is_object( $data ) || (int) ( $data->last_checked ?? 0 ) < time() - 2 * DAY_IN_SECONDS ) {
				return null;
			}
			$n += 'update_core' === $name
				? ( array_filter( (array) ( $data->updates ?? [] ), static fn( $u ) => 'upgrade' === ( $u->response ?? '' ) ) ? 1 : 0 )
				: count( (array) ( $data->response ?? [] ) );
		}
		return $n;
	}

	/** Numbers only: how many records about people this site keeps in the usual places. */
	public static function people(): array {
		global $wpdb;
		$out    = [
			[ 'label' => __( 'User accounts', 'alastor' ), 'value' => (int) ( count_users( 'memory' )['total_users'] ?? 0 ) ],
			[ 'label' => __( 'Comments', 'alastor' ), 'value' => (int) wp_count_comments()->total_comments ],
		];
		$orders = $wpdb->prefix . 'wc_orders';
		$n      = 0;
		if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $orders ) ) ) === $orders ) {
			$n = (int) $wpdb->get_var( "SELECT COUNT(*) FROM `$orders` WHERE type = 'shop_order'" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
		$n = max( $n, (int) $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->posts WHERE post_type = 'shop_order'" ) ); // phpcs:ignore
		if ( $n ) {
			$out[] = [ 'label' => __( 'Shop orders', 'alastor' ), 'value' => $n ];
		}
		return $out;
	}
}
