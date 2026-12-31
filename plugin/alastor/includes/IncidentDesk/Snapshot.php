<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\IncidentDesk;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Plugin;

defined( 'ABSPATH' ) || exit;

/**
 * Reads the state of the site for a record: everything except the files. It changes nothing.
 *
 * Each part is a list of entries with a name and values, so two records can be compared with one rule.
 * Values under "password" and "key" are keyed fingerprints: they show that something changed and nothing else.
 */
final class Snapshot {

	private const OPTIONS = [ 'siteurl', 'home', 'admin_email', 'users_can_register', 'default_role', 'template', 'stylesheet', 'permalink_structure', 'blog_public', 'blogname', 'show_on_front', 'page_on_front', 'upload_path', 'upload_url_path', 'default_comment_status', 'WPLANG' ];
	private const USERS   = 1000;
	private const EVENTS  = 20000;

	public static function titles(): array {
		return [
			'system'   => __( 'System', 'alastor' ),
			'users'    => __( 'Accounts that can write or manage', 'alastor' ),
			'roles'    => __( 'Roles', 'alastor' ),
			'plugins'  => __( 'Plugins', 'alastor' ),
			'themes'   => __( 'Themes', 'alastor' ),
			'options'  => __( 'Settings that matter', 'alastor' ),
			'keys'     => __( 'WordPress security keys', 'alastor' ),
			'cron'     => __( 'Scheduled tasks', 'alastor' ),
			'tables'   => __( 'Database tables', 'alastor' ),
			'findings' => __( 'Open findings', 'alastor' ),
		];
	}

	/** Names of the values, for people. */
	public static function fields(): array {
		return [
			'version'  => __( 'Version', 'alastor' ),
			'active'   => __( 'Active', 'alastor' ),
			'email'    => __( 'Email', 'alastor' ),
			'roles'    => __( 'Roles', 'alastor' ),
			'created'  => __( 'Created', 'alastor' ),
			'password' => __( 'Password', 'alastor' ),
			'apps'     => __( 'Application passwords', 'alastor' ),
			'rights'   => __( 'Number of rights', 'alastor' ),
			'content'  => __( 'List of rights', 'alastor' ),
			'value'    => __( 'Value', 'alastor' ),
			'key'      => __( 'Key', 'alastor' ),
			'schedule' => __( 'Schedule', 'alastor' ),
			'severity' => __( 'Severity', 'alastor' ),
			'object'   => __( 'Where', 'alastor' ),
		];
	}

	/** @return array<string,array<string,array{name:string,v:array<string,string>}>> */
	public static function take(): array {
		return [
			'system'   => self::system(),
			'users'    => self::users(),
			'roles'    => self::roles(),
			'plugins'  => self::plugins(),
			'themes'   => self::themes(),
			'options'  => self::options(),
			'keys'     => self::keys(),
			'cron'     => self::cron(),
			'tables'   => self::tables(),
			'findings' => self::findings(),
		];
	}

	private static function row( string $name, array $v ): array {
		return [ 'name' => $name, 'v' => array_map( 'strval', $v ) ];
	}

	private static function mark( string $secret, string $purpose ): string {
		return '' === $secret ? '' : substr( History::mac( $purpose . '|' . $secret ), 0, 32 );
	}

	private static function system(): array {
		global $wpdb;
		return [
			'wp'  => self::row( 'WordPress', [ 'version' => get_bloginfo( 'version' ) ] ),
			'php' => self::row( 'PHP', [ 'version' => PHP_VERSION ] ),
			'db'  => self::row( __( 'Database', 'alastor' ), [ 'version' => (string) $wpdb->get_var( 'SELECT VERSION()' ) ] ),
		];
	}

	/** Everyone with more than reading rights. */
	public static function users(): array {
		$roles = array_keys( array_filter( wp_roles()->roles, static fn( $r ) => array_filter( array_diff_key( $r['capabilities'], [ 'read' => 1, 'level_0' => 1, 'customer' => 1 ] ) ) ) );
		$out   = [];
		$users = $roles ? get_users( [ 'role__in' => $roles, 'number' => self::USERS, 'orderby' => 'ID' ] ) : [];
		if ( is_multisite() ) {
			foreach ( get_super_admins() as $login ) {
				$u = get_user_by( 'login', $login );
				if ( $u && ! in_array( $u->ID, array_map( static fn( $x ) => $x->ID, $users ), true ) ) {
					$users[] = $u;
				}
			}
		}
		foreach ( $users as $u ) {
			$list = array_values( $u->roles );
			if ( is_multisite() && is_super_admin( $u->ID ) ) {
				$list[] = 'super admin';
			}
			sort( $list );
			$out[ 'u' . $u->ID ] = self::row( $u->user_login, [
				'email'    => $u->user_email,
				'roles'    => implode( ', ', $list ),
				'created'  => $u->user_registered . ' UTC',
				'password' => self::mark( $u->user_pass, 'user|' . $u->ID ),
				'apps'     => count( \WP_Application_Passwords::get_user_application_passwords( $u->ID ) ),
			] );
		}
		return $out;
	}

	private static function roles(): array {
		$out = [];
		foreach ( wp_roles()->roles as $id => $r ) {
			$caps = array_keys( array_filter( $r['capabilities'] ) );
			sort( $caps );
			$out[ $id ] = self::row( $r['name'], [ 'rights' => count( $caps ), 'content' => substr( hash( 'sha256', implode( ',', $caps ) ), 0, 16 ) ] );
		}
		return $out;
	}

	private static function plugins(): array {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		wp_clean_plugins_cache( false );
		$yes = static fn( bool $b ) => $b ? __( 'yes', 'alastor' ) : __( 'no', 'alastor' );
		$out = [];
		foreach ( get_plugins() as $file => $p ) {
			$out[ 'p:' . $file ] = self::row( wp_strip_all_tags( $p['Name'] ) . ' (' . $file . ')', [ 'version' => $p['Version'], 'active' => $yes( is_plugin_active( $file ) ) ] );
		}
		foreach ( get_mu_plugins() as $file => $p ) {
			$out[ 'm:' . $file ] = self::row( wp_strip_all_tags( $p['Name'] ) . ' (mu-plugins/' . $file . ')', [ 'version' => $p['Version'], 'active' => $yes( true ) ] );
		}
		foreach ( get_dropins() as $file => $p ) {
			$out[ 'd:' . $file ] = self::row( $file, [ 'version' => $p['Version'], 'active' => $yes( true ) ] );
		}
		return $out;
	}

	private static function themes(): array {
		$out = [];
		foreach ( wp_get_themes( [ 'errors' => null ] ) as $slug => $t ) {
			$out[ 't:' . $slug ] = self::row( $t->get( 'Name' ) . ' (' . $slug . ')', [ 'version' => (string) $t->get( 'Version' ), 'active' => in_array( (string) $slug, [ get_stylesheet(), get_template() ], true ) ? __( 'yes', 'alastor' ) : __( 'no', 'alastor' ) ] );
		}
		return $out;
	}

	private static function options(): array {
		global $wpdb;
		$out  = [];
		$rows = array_column( (array) $wpdb->get_results( $wpdb->prepare( "SELECT option_name, option_value FROM $wpdb->options WHERE option_name IN (" . implode( ',', array_fill( 0, count( self::OPTIONS ), '%s' ) ) . ')', self::OPTIONS ), ARRAY_A ), 'option_value', 'option_name' ); // phpcs:ignore -- read past filters and cache on purpose.
		foreach ( self::OPTIONS as $name ) {
			$out[ $name ] = self::row( $name, [ 'value' => mb_substr( mb_scrub( (string) ( $rows[ $name ] ?? '' ) ), 0, 500 ) ] );
		}
		return $out;
	}

	public static function keys(): array {
		$out = [];
		foreach ( [ 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' ] as $name ) {
			$out[ $name ] = self::row( $name, [ 'key' => defined( $name ) ? self::mark( (string) constant( $name ), $name ) : '' ] );
		}
		return $out;
	}

	private static function cron(): array {
		$out = [];
		foreach ( (array) _get_cron_array() as $hooks ) {
			foreach ( is_array( $hooks ) ? $hooks : [] as $hook => $events ) {
				foreach ( (array) $events as $e ) {
					// One-time tasks come and go all the time, so only their name counts.
					$plan = ! empty( $e['schedule'] ) ? (string) $e['schedule'] : __( 'once', 'alastor' );
					$out[ $hook . '|' . $plan ] = self::row( (string) $hook, [ 'schedule' => $plan ] );
				}
			}
		}
		ksort( $out );
		return array_slice( $out, 0, 1000, true );
	}

	private static function tables(): array {
		global $wpdb;
		$out = [];
		foreach ( (array) $wpdb->get_col( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $wpdb->base_prefix ) . '%' ) ) as $name ) {
			$out[ $name ] = self::row( (string) $name, [] );
		}
		return $out;
	}

	private static function findings(): array {
		$out = [];
		foreach ( Findings::query( [ 'status' => 'open', 'per_page' => 1000, 'orderby' => 'severity', 'order' => 'desc' ] )['items'] as $f ) {
			$out[ 'f' . $f['id'] ] = self::row( $f['title'], [ 'severity' => $f['severity'], 'object' => mb_substr( $f['object'], 0, 500 ) ] );
		}
		return $out;
	}

	/** Range of the activity log with a checksum over its newest lines, so that a later deletion shows. */
	public static function log_range(): array {
		global $wpdb;
		$t   = Db::table( 'events' );
		$all = (array) $wpdb->get_row( "SELECT MIN(id) a, MAX(id) b, COUNT(*) n, MIN(created_at) first_at, MAX(created_at) last_at FROM $t", ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$to  = (int) $all['b'];
		$cut = (int) $wpdb->get_var( $wpdb->prepare( "SELECT id FROM $t WHERE id <= %d ORDER BY id DESC LIMIT 1 OFFSET %d", $to, self::EVENTS - 1 ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$at  = $cut ?: (int) $all['a'];
		return [ 'from' => (int) $all['a'], 'to' => $to, 'count' => (int) $all['n'], 'first_at' => (int) $all['first_at'], 'last_at' => (int) $all['last_at'], 'hashed_from' => $at ] + self::log_digest( $at, $to );
	}

	/** @return array{hashed:int,sha256:string} */
	public static function log_digest( int $from, int $to ): array {
		global $wpdb;
		$t    = Db::table( 'events' );
		$hash = hash_init( 'sha256' );
		$n    = 0;
		$last = $from - 1;
		while ( $to > 0 ) {
			$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, created_at, action, object, outcome, actor_id, ip FROM $t WHERE id > %d AND id <= %d ORDER BY id ASC LIMIT 2000", $last, $to ), ARRAY_N ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			foreach ( $rows as $r ) {
				hash_update( $hash, implode( "\x1f", $r ) . "\n" );
				$last = (int) $r[0];
				++$n;
			}
			if ( count( $rows ) < 2000 ) {
				break;
			}
		}
		return [ 'hashed' => $n, 'sha256' => hash_final( $hash ) ];
	}

	/** The backup that exists at this moment, as the incident part describes it. */
	public static function backup(): array {
		if ( ! Plugin::module( 'incident' ) ) {
			return [ 'level' => 'unknown', 'text' => __( 'Nothing is known about backups.', 'alastor' ) ];
		}
		return array_intersect_key( \Alastor\Incident\Backups::status(), array_flip( [ 'level', 'text', 'at' ] ) );
	}
}
