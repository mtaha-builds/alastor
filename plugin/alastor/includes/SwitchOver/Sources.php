<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SwitchOver;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Ip;

defined( 'ABSPATH' ) || exit;

/**
 * Reads what other security plugins stored on this site. Read only: nothing here
 * writes to an option, a table or a file of another plugin. Stored data is
 * unpacked without creating objects.
 */
final class Sources {

	public const IDS = [ 'wordfence', 'kadence', 'aios', 'llar', 'sucuri' ];

	/** More blocked addresses than this are not read in one go. */
	public const MAX = 2000;

	/** Most entries read of the other lists. */
	private const MOST = [ 'allow' => self::MAX, 'login_allow' => self::MAX, 'scan' => 200, 'files' => 100, 'mail' => 50 ];

	/** Name, folder and what each plugin does. The names only say which plugin was found. */
	private const PLUGINS = [
		'wordfence' => [ 'Wordfence Security', 'wordfence/wordfence.php' ],
		'kadence'   => [ 'Kadence Security (Solid Security, iThemes Security)', 'better-wp-security/better-wp-security.php' ],
		'aios'      => [ 'All-In-One Security (AIOS)', 'all-in-one-wp-security-and-firewall/wp-security.php' ],
		'llar'      => [ 'Limit Login Attempts Reloaded', 'limit-login-attempts-reloaded/limit-login-attempts-reloaded.php' ],
		'sucuri'    => [ 'Sucuri Security', 'sucuri-scanner/sucuri.php' ],
	];

	public static function name( string $id ): string {
		return self::PLUGINS[ $id ][0];
	}

	/**
	 * What is known about one plugin without reading its lists.
	 *
	 * @return array{id:string,name:string,installed:bool,active:bool,settings:bool,jobs:array}
	 */
	public static function status( string $id ): array {
		$file   = self::PLUGINS[ $id ][1];
		$on     = in_array( $file, (array) get_option( 'active_plugins', [] ), true ) || ( is_multisite() && isset( ( (array) get_site_option( 'active_sitewide_plugins', [] ) )[ $file ] ) );
		$stored = match ( $id ) {
			'wordfence' => null !== self::shared_table( 'wfConfig' ),
			'kadence'   => null !== self::option( 'itsec-storage' ),
			'aios'      => null !== self::option( 'aio_wp_security_configs' ),
			'llar'      => null !== self::option( 'limit_login_allowed_retries' ) || null !== self::option( 'limit_login_whitelist' ) || null !== self::option( 'limit_login_blacklist' ),
			'sucuri'    => is_file( self::sucuri_dir() . '/sucuri-settings.php' ),
		};
		return [
			'id'        => $id,
			'name'      => self::name( $id ),
			'installed' => is_file( WP_PLUGIN_DIR . '/' . $file ),
			'active'    => $on,
			'settings'  => $stored,
			'jobs'      => $on ? self::jobs( $id ) : [],
		];
	}

	/** Jobs an active plugin does at the moment: firewall, login. */
	private static function jobs( string $id ): array {
		$jobs = [];
		switch ( $id ) {
			case 'wordfence':
				$c = self::wordfence_config();
				$jobs['firewall'] = ! empty( $c['firewallEnabled'] );
				$jobs['login']    = ! empty( $c['loginSecurityEnabled'] );
				break;
			case 'kadence':
				$jobs['login'] = self::kadence_limits_logins();
				break;
			case 'aios':
				$c = (array) self::option( 'aio_wp_security_configs' );
				$jobs['login']    = '1' === (string) ( $c['aiowps_enable_login_lockdown'] ?? '' );
				$jobs['firewall'] = true;
				break;
			case 'llar':
				$jobs['login'] = true;
				break;
		}
		return array_keys( array_filter( $jobs ) );
	}

	/**
	 * Values in one common form, not checked yet.
	 *
	 * @return array{allow:array,login_allow:array,block:array,login:array,scan:array,files:array,mail:array,not:array,more:int}
	 */
	public static function read( string $id ): array {
		$out = [ 'allow' => [], 'login_allow' => [], 'block' => [], 'login' => [], 'scan' => [], 'files' => [], 'mail' => [], 'not' => [], 'more' => 0 ];
		match ( $id ) {
			'wordfence' => self::wordfence( $out ),
			'kadence'   => self::kadence( $out ),
			'aios'      => self::aios( $out ),
			'llar'      => self::llar( $out ),
			'sucuri'    => self::sucuri( $out ),
		};
		foreach ( self::MOST as $list => $most ) {
			$all          = array_values( array_unique( $out[ $list ] ) );
			$out[ $list ] = array_slice( $all, 0, $most );
			$out['more'] += count( $all ) - count( $out[ $list ] );
		}
		return $out;
	}

	private static function two_step( array &$out ): void {
		$out['not'][] = [ 'what' => __( 'Two-step login', 'alastor' ), 'why' => __( 'The secret keys belong to the other plugin and stay there. Every person has to set up two-step login again in ALASTOR.', 'alastor' ), 'link' => '#/login/accounts' ];
	}

	private static function wordfence( array &$out ): void {
		global $wpdb;
		$c = self::wordfence_config();
		foreach ( self::words( $c['whitelisted'] ?? '' ) as $ip ) {
			$out['allow'][]       = $ip;
			$out['login_allow'][] = $ip;
		}
		if ( ! empty( $c['loginSecurityEnabled'] ) ) {
			$out['login'] = self::numbers( [ 'ip_fails' => $c['loginSec_maxFailures'] ?? 0, 'window' => $c['loginSec_countFailMins'] ?? 0, 'lock' => $c['loginSec_lockoutMins'] ?? 0 ] );
		}
		$out['scan'] = self::lines( $c['scan_exclude'] ?? '' );
		$out['mail'] = self::words( $c['alertEmails'] ?? '' );

		$table = self::shared_table( 'wfBlocks7' );
		if ( $table ) {
			$count = $wpdb->get_results( $wpdb->prepare( "SELECT `type`, COUNT(*) AS n FROM `$table` WHERE expiration = 0 OR expiration > %d GROUP BY `type`", time() ), OBJECT_K ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT HEX(IP) AS ip, expiration FROM `$table` WHERE `type` IN (1, 9) AND (expiration = 0 OR expiration > %d) ORDER BY id DESC LIMIT %d", time(), self::MAX ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			foreach ( (array) $rows as $row ) {
				$ip = 32 === strlen( (string) $row['ip'] ) ? (string) inet_ntop( (string) hex2bin( $row['ip'] ) ) : '';
				$out['block'][] = [ 'ip' => Ip::normalize( $ip ) ?: $ip, 'until' => (int) $row['expiration'], 'everything' => true ];
			}
			$n           = static fn( int ...$types ): int => array_sum( array_map( static fn( $t ) => (int) ( $count[ $t ]->n ?? 0 ), $types ) );
			$out['more'] = max( 0, $n( 1, 9 ) - count( $out['block'] ) );
			if ( $n( 3 ) ) {
				$out['not'][] = [ 'what' => __( 'Blocked countries', 'alastor' ), 'why' => __( 'The two plugins use different country data. Choose the countries again in ALASTOR.', 'alastor' ), 'link' => '#/geo' ];
			}
			if ( $n( 4 ) ) {
				/* translators: %s: number. */
				$out['not'][] = [ 'what' => sprintf( __( 'Blocks by pattern (%s)', 'alastor' ), number_format_i18n( $n( 4 ) ) ), 'why' => __( 'They match browser names, host names or referrers in the other plugin\'s own way. If you still need one, write it as a custom rule.', 'alastor' ), 'link' => '#/firewall/rules' ];
			}
			if ( $n( 2, 5, 6, 7, 8 ) ) {
				/* translators: %s: number. */
				$out['not'][] = [ 'what' => sprintf( __( 'Temporary automatic blocks (%s)', 'alastor' ), number_format_i18n( $n( 2, 5, 6, 7, 8 ) ) ), 'why' => __( 'They end by themselves. ALASTOR sets its own when it sees an attack.', 'alastor' ), 'link' => '' ];
			}
		}
		self::two_step( $out );
		$out['not'][] = [ 'what' => __( 'Firewall rules, scan results and activity records', 'alastor' ), 'why' => __( 'ALASTOR has its own rules and makes its own first scan.', 'alastor' ), 'link' => '#/scanner' ];
	}

	/** @return array<string,string> */
	private static function wordfence_config(): array {
		global $wpdb;
		$table = self::shared_table( 'wfConfig' );
		if ( ! $table ) {
			return [];
		}
		$rows = $wpdb->get_results( "SELECT name, LEFT(val, 200000) AS val FROM `$table` WHERE name IN ('whitelisted', 'loginSecurityEnabled', 'loginSec_maxFailures', 'loginSec_countFailMins', 'loginSec_lockoutMins', 'scan_exclude', 'alertEmails', 'firewallEnabled')", ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return array_map( static function ( $v ): string {
			// A text that was cut may end in half an entry, which could be another address.
			return strlen( (string) $v ) < 200000 ? (string) $v : (string) preg_replace( '/[^\s,;]*$/D', '', (string) $v );
		}, array_column( (array) $rows, 'val', 'name' ) );
	}

	private static function kadence_limits_logins(): bool {
		$modules = (array) self::option( 'itsec_active_modules' );
		return ! isset( $modules['brute-force'] ) || (bool) $modules['brute-force'];
	}

	private static function kadence( array &$out ): void {
		global $wpdb;
		$s                  = (array) self::option( 'itsec-storage' );
		$global             = (array) ( $s['global'] ?? [] );
		$brute              = (array) ( $s['brute-force'] ?? [] );
		$out['login_allow'] = self::strings( $global['lockout_white_list'] ?? [] );
		if ( self::kadence_limits_logins() ) {
			$out['login'] = self::numbers( [ 'ip_fails' => $brute['max_attempts_host'] ?? 0, 'user_fails' => $brute['max_attempts_user'] ?? 0, 'window' => $brute['check_period'] ?? 0, 'lock' => $global['lockout_period'] ?? 0 ] );
		}
		$out['files'] = self::strings( ( (array) ( $s['file-change'] ?? [] ) )['file_list'] ?? [] );
		foreach ( (array) ( ( (array) ( $s['notification-center'] ?? [] ) )['notifications'] ?? [] ) as $n ) {
			$out['mail'] = array_merge( $out['mail'], self::strings( is_array( $n ) ? $n['email_list'] ?? [] : [] ) );
		}
		$table = self::shared_table( 'itsec_bans' );
		if ( $table ) {
			$hosts = (array) $wpdb->get_col( $wpdb->prepare( "SELECT host FROM `$table` WHERE type = 'ip' ORDER BY id DESC LIMIT %d", self::MAX ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			foreach ( $hosts as $host ) {
				$out['block'][] = [ 'ip' => (string) $host, 'until' => 0, 'everything' => true ];
			}
			$out['more'] = max( 0, (int) $wpdb->get_var( "SELECT COUNT(*) FROM `$table` WHERE type = 'ip'" ) - count( $hosts ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
		if ( ! empty( ( (array) ( $s['ban-users'] ?? [] ) )['agent_list'] ) ) {
			$out['not'][] = [ 'what' => __( 'Blocked browser names', 'alastor' ), 'why' => __( 'A browser name is easy to forge. If you still need one, write it as a custom rule.', 'alastor' ), 'link' => '#/firewall/rules' ];
		}
		if ( ! empty( ( (array) ( $s['hide-backend'] ?? [] ) )['enabled'] ) ) {
			$out['not'][] = [ 'what' => __( 'Hidden login address', 'alastor' ), 'why' => __( 'The address stops working when you switch the other plugin off, and wp-login.php works again. Choose a new address in ALASTOR if you want one.', 'alastor' ), 'link' => '#/login/settings' ];
		}
		$out['not'][] = [ 'what' => __( 'Alert recipients chosen by role or user', 'alastor' ), 'why' => __( 'ALASTOR sends alerts to email addresses. Add the addresses under Notifications.', 'alastor' ), 'link' => '#/notifications' ];
		self::two_step( $out );
	}

	private static function aios( array &$out ): void {
		global $wpdb;
		$c  = (array) self::option( 'aio_wp_security_configs' );
		$on = static fn( string $k ): bool => '1' === (string) ( is_scalar( $c[ $k ] ?? '' ) ? $c[ $k ] ?? '' : '' );
		if ( $on( 'aiowps_lockdown_enable_whitelisting' ) ) {
			$out['login_allow'] = self::lines( $c['aiowps_lockdown_allowed_ip_addresses'] ?? '' );
		}
		if ( $on( 'aiowps_enable_login_lockdown' ) ) {
			$out['login'] = self::numbers( [ 'ip_fails' => $c['aiowps_max_login_attempts'] ?? 0, 'window' => $c['aiowps_retry_time_period'] ?? 0, 'lock' => $c['aiowps_lockout_time_length'] ?? 0 ] );
		}
		$banned = self::lines( $c['aiowps_banned_ip_addresses'] ?? '' );
		if ( $on( 'aiowps_enable_blacklisting' ) ) {
			foreach ( array_slice( $banned, 0, self::MAX ) as $ip ) {
				$out['block'][] = [ 'ip' => $ip, 'until' => 0, 'everything' => true ];
			}
			$out['more'] = max( 0, count( $banned ) - self::MAX );
		} elseif ( $banned ) {
			$out['not'][] = [ 'what' => __( 'Blocked addresses that are switched off', 'alastor' ), 'why' => __( 'The other plugin has a list, but its blocking is off, so nothing on it is blocked now.', 'alastor' ), 'link' => '' ];
		}
		$table = self::table( $wpdb->prefix . 'aiowps_permanent_block' );
		if ( $table ) {
			$ips = (array) $wpdb->get_col( $wpdb->prepare( "SELECT blocked_ip FROM `$table` WHERE unblock = 0 ORDER BY id DESC LIMIT %d", max( 0, self::MAX - count( $out['block'] ) ) ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			foreach ( $ips as $ip ) {
				$out['block'][] = [ 'ip' => (string) $ip, 'until' => 0, 'everything' => true ];
			}
			$out['more'] += max( 0, (int) $wpdb->get_var( "SELECT COUNT(*) FROM `$table` WHERE unblock = 0" ) - count( $ips ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
		$out['files'] = self::lines( $c['aiowps_fcd_exclude_files'] ?? '' );
		if ( $on( 'aiowps_enable_email_notify' ) ) {
			$out['mail'] = self::words( $c['aiowps_email_address'] ?? '' );
		}
		$out['mail'] = array_merge( $out['mail'], self::words( $c['aiowps_fcd_scan_email_address'] ?? '' ) );
		if ( $on( 'aiowps_enable_whitelisting' ) && self::lines( $c['aiowps_allowed_ip_addresses'] ?? '' ) ) {
			$out['not'][] = [ 'what' => __( 'Login only from certain addresses', 'alastor' ), 'why' => __( 'ALASTOR has no such rule, because it locks owners out when their address changes. Use two-step login instead.', 'alastor' ), 'link' => '#/login/accounts' ];
		}
		self::two_step( $out );
		$out['not'][] = [ 'what' => __( 'Lines in .htaccess and firewall switches', 'alastor' ), 'why' => __( 'They belong to the other plugin. Switch them off there before you deactivate it.', 'alastor' ), 'link' => '' ];
	}

	private static function llar( array &$out ): void {
		$out['login_allow'] = self::strings( self::option( 'limit_login_whitelist' ) ?? [] );
		$blocked            = self::strings( self::option( 'limit_login_blacklist' ) ?? [] );
		foreach ( array_slice( $blocked, 0, self::MAX ) as $ip ) {
			$out['block'][] = [ 'ip' => $ip, 'until' => 0, 'everything' => false ];
		}
		$out['more']  = max( 0, count( $blocked ) - self::MAX );
		$minutes      = static fn( mixed $s ): int => is_numeric( $s ) && $s > 0 ? max( 1, (int) round( $s / 60 ) ) : 0;
		$out['login'] = self::numbers( [ 'ip_fails' => self::option( 'limit_login_allowed_retries' ) ?? 0, 'window' => $minutes( self::option( 'limit_login_valid_duration' ) ), 'lock' => $minutes( self::option( 'limit_login_lockout_duration' ) ) ] );
		$notify       = self::option( 'limit_login_lockout_notify' );
		if ( is_string( $notify ) && str_contains( $notify, 'email' ) ) {
			$out['mail'] = self::words( self::option( 'limit_login_admin_notify_email' ) ?? '' );
		}
		if ( self::strings( self::option( 'limit_login_whitelist_usernames' ) ?? [] ) || self::strings( self::option( 'limit_login_blacklist_usernames' ) ?? [] ) ) {
			$out['not'][] = [ 'what' => __( 'Allowed and blocked user names', 'alastor' ), 'why' => __( 'ALASTOR limits every account in the same way and has no list of names.', 'alastor' ), 'link' => '' ];
		}
		$out['not'][] = [ 'what' => __( 'Longer lockout after several lockouts', 'alastor' ), 'why' => __( 'ALASTOR has one lockout time for addresses. You can raise it in the login settings.', 'alastor' ), 'link' => '#/login/settings' ];
		self::two_step( $out );
	}

	private static function sucuri( array &$out ): void {
		$s = [];
		$t = self::file( 'sucuri-settings.php' );
		if ( str_contains( $t, "\n" ) ) {
			$s = (array) json_decode( explode( "\n", $t, 2 )[1], true );
		}
		$out['mail'] = self::words( $s['sucuriscan_notify_to'] ?? '' );
		foreach ( self::records( 'sucuri-ignorescanning.php' ) as $row ) {
			if ( is_string( $row['directory_path'] ?? null ) ) {
				$out['scan'][] = $row['directory_path'];
			}
		}
		$quiet = count( self::records( 'sucuri-trustip.php' ) );
		if ( $quiet ) {
			/* translators: %s: number. */
			$out['not'][] = [ 'what' => sprintf( __( 'Trusted addresses (%s)', 'alastor' ), number_format_i18n( $quiet ) ), 'why' => __( 'In the other plugin they only silence alerts. In ALASTOR an allowed address passes the firewall, which is much more. Add only the ones you really want to let through.', 'alastor' ), 'link' => '#/firewall/addresses' ];
		}
		if ( ! empty( $s['sucuriscan_cloudproxy_apikey'] ) ) {
			$out['not'][] = [ 'what' => __( 'The website firewall service', 'alastor' ), 'why' => __( 'It is a paid service in front of your site and does not depend on the plugin. Keep it or end it with the provider. While you use it, enter its addresses as trusted proxies in ALASTOR.', 'alastor' ), 'link' => '#/firewall/settings' ];
		}
		$out['not'][] = [ 'what' => __( 'Hardening files', 'alastor' ), 'why' => __( 'Undo them in the other plugin first, then choose the hardening steps in ALASTOR.', 'alastor' ), 'link' => '#/hardening' ];
		self::two_step( $out );
	}

	private static function sucuri_dir(): string {
		return defined( 'SUCURI_DATA_STORAGE' ) && is_string( SUCURI_DATA_STORAGE ) ? rtrim( SUCURI_DATA_STORAGE, '/\\' ) : WP_CONTENT_DIR . '/uploads/sucuri';
	}

	/** Text of a data file. It is read, never run. */
	private static function file( string $name ): string {
		$path = self::sucuri_dir() . '/' . $name;
		return is_file( $path ) && ! is_link( $path ) && filesize( $path ) < 2 * MB_IN_BYTES ? (string) @file_get_contents( $path ) : ''; // phpcs:ignore
	}

	/** Lines of the form "key:json". */
	private static function records( string $name ): array {
		$rows = [];
		foreach ( explode( "\n", self::file( $name ) ) as $line ) {
			if ( preg_match( '/^[0-9a-f]{32}:(\{.*\})\s*$/', $line, $m ) ) {
				$rows[] = (array) json_decode( $m[1], true );
			}
		}
		return array_slice( $rows, 0, self::MAX );
	}

	/** Stored option without creating objects, or null. */
	private static function option( string $name ): mixed {
		global $wpdb;
		$raw = null;
		if ( is_multisite() ) {
			$raw = $wpdb->get_var( $wpdb->prepare( "SELECT meta_value FROM $wpdb->sitemeta WHERE meta_key = %s AND site_id = %d", $name, get_current_network_id() ) ); // phpcs:ignore
		}
		$raw ??= $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM $wpdb->options WHERE option_name = %s", $name ) ); // phpcs:ignore
		if ( null === $raw || ! is_serialized( $raw ) ) {
			return $raw;
		}
		$value = @unserialize( trim( $raw ), [ 'allowed_classes' => false ] ); // phpcs:ignore
		return is_object( $value ) || ( false === $value && 'b:0;' !== trim( $raw ) ) ? null : $value;
	}

	/** Table shared by all sites of a network. */
	private static function shared_table( string $name ): ?string {
		global $wpdb;
		return self::table( $wpdb->base_prefix . $name );
	}

	/** The real name of a table: some servers keep upper case, some do not. */
	private static function table( string $name ): ?string {
		global $wpdb;
		foreach ( array_unique( [ $name, substr( $name, 0, strlen( $wpdb->base_prefix ) ) . strtolower( substr( $name, strlen( $wpdb->base_prefix ) ) ) ] ) as $try ) {
			$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $try ) ) );
			if ( $found && preg_match( '/^[A-Za-z0-9_$-]+$/', $found ) ) {
				return $found;
			}
		}
		return null;
	}

	private static function strings( mixed $list ): array {
		return array_values( array_filter( array_map( static fn( $v ) => is_scalar( $v ) ? trim( (string) $v ) : '', is_array( $list ) ? $list : self::lines( $list ) ), 'strlen' ) );
	}

	/** One entry per line; lines with # are comments. */
	private static function lines( mixed $text ): array {
		$lines = is_array( $text ) ? array_filter( $text, 'is_scalar' ) : (array) preg_split( '/\R/', is_scalar( $text ) ? (string) $text : '' );
		return array_values( array_filter( array_map( static fn( $l ) => trim( (string) $l ), $lines ), static fn( $l ) => '' !== $l && '#' !== $l[0] ) );
	}

	/** Entries separated by commas or white space. */
	private static function words( mixed $text ): array {
		return array_values( array_filter( (array) preg_split( '/[\s,;]+/', is_scalar( $text ) ? (string) $text : '' ), 'strlen' ) );
	}

	/** Whole numbers above zero; the others are left out. */
	private static function numbers( array $in ): array {
		return array_filter( array_map( static fn( $n ) => is_numeric( $n ) ? (int) $n : 0, $in ), static fn( $n ) => $n > 0 );
	}
}
