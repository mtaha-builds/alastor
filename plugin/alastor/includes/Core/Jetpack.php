<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Jetpack and other plugins that connect a site to WordPress.com. Whether a
 * request comes from there is decided only by Jetpack's own check of the
 * signature. The browser name and the words in the address prove nothing.
 */
final class Jetpack {

	private const MANAGER = '\Automattic\Jetpack\Connection\Manager';
	private const SOURCE  = 'https://jetpack.com/ips-v4.json';
	private const RANGES  = 'alastor_jetpack_ranges';

	private static bool $asked    = false;
	private static ?array $signed = null;

	public static function hooks(): void {
		Http::allow( 'jetpack.com', __( 'The published address ranges of Jetpack, so that automatic bans never cut its connection. Only while Jetpack is connected and the firewall or a tripwire bans addresses by itself, about once a week.', 'alastor' ), 'firewall', __( 'Nothing about the site or its visitors. The service sees the address of this server.', 'alastor' ) );
		add_filter( 'alastor_ip_allowlisted', static fn( $yes ) => $yes || null !== self::signed() );
	}

	/** True while this site is connected to WordPress.com. A connection that cannot be read counts as one. */
	public static function connected(): bool {
		try {
			$class = self::MANAGER;
			$yes   = class_exists( $class ) && method_exists( $class, 'is_connected' ) ? (bool) ( new $class() )->is_connected() : class_exists( 'Jetpack', false );
		} catch ( \Throwable $e ) {
			ErrorLog::add( 'jetpack', $e );
			$yes = true;
		}
		return (bool) apply_filters( 'alastor_jetpack_connected', $yes );
	}

	public static function needs_xmlrpc(): string {
		return __( 'Jetpack is connected on this site and needs XML-RPC. Closing it would cut the connection, so it stays open. The choice "Without pingbacks and combined calls" in the firewall works with Jetpack.', 'alastor' );
	}

	/**
	 * Who signed this request: type "blog" for WordPress.com itself, "user" with user_id for a person who works
	 * through it. Null when there is no signature, it is wrong, or it cannot be checked.
	 *
	 * @return array{type:string,user_id:int}|null
	 */
	public static function signed(): ?array {
		if ( self::$asked ) {
			return self::$signed;
		}
		// phpcs:disable WordPress.Security -- only looked at; Jetpack checks the values.
		$for = $_GET['for'] ?? $_GET['_for'] ?? ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		if ( 'jetpack' !== $for || ! is_string( $_GET['token'] ?? null ) || ! is_string( $_GET['signature'] ?? null ) || '' === $_GET['signature'] ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
			return null;
		}
		// phpcs:enable
		if ( ! did_action( 'plugins_loaded' ) ) {
			return null; // Jetpack may not be loaded yet, so this is no answer. It is asked again later.
		}
		self::$asked = true;
		$class       = self::MANAGER;
		$version     = '\Automattic\Jetpack\Connection\Utils::jetpack_api_constant_filter';
		try {
			if ( ! class_exists( $class ) || ! method_exists( $class, 'verify_xml_rpc_signature' ) ) {
				return null;
			}
			// The connection package sets this itself a moment later; without it every token looks malformed.
			if ( is_callable( $version ) && ! has_filter( 'jetpack_constant_default_value', ltrim( $version, '\\' ) ) ) {
				add_filter( 'jetpack_constant_default_value', ltrim( $version, '\\' ), 10, 2 );
			}
			$r = ( new $class() )->verify_xml_rpc_signature();
		} catch ( \Throwable $e ) {
			ErrorLog::add( 'jetpack', $e );
			return null;
		}
		$type = is_array( $r ) ? ( $r['type'] ?? '' ) : '';
		$user = is_array( $r ) ? (int) ( $r['user_id'] ?? 0 ) : 0;
		if ( 'blog' === $type ) {
			self::$signed = [ 'type' => 'blog', 'user_id' => 0 ];
		} elseif ( 'user' === $type && $user > 0 ) {
			self::$signed = [ 'type' => 'user', 'user_id' => $user ];
		}
		return self::$signed;
	}

	/** Does ALASTOR ban addresses by itself here, so that the list is needed? */
	public static function needs_ranges(): bool {
		$bans = 'block' === Settings::get( 'firewall.mode' ) && Settings::get( 'firewall.bans' );
		foreach ( [ 'names', 'file', 'setting' ] as $wire ) {
			$bans = $bans || ( Settings::get( "tripwires.{$wire}_on" ) && Settings::get( "tripwires.{$wire}_ban" ) );
		}
		return $bans && self::connected();
	}

	/** Must an automatic ban leave this address alone? */
	public static function protects_ip( string $ip ): bool {
		if ( null !== self::signed() ) {
			return true;
		}
		if ( ! did_action( 'plugins_loaded' ) ) { // The firewall can run before Jetpack is loaded. Its stored connection must do then.
			$saved = get_option( 'jetpack_options' );
			return is_array( $saved ) && ! empty( $saved['id'] ) && ( ! self::ranges() || Ip::in_any( $ip, self::ranges() ) );
		}
		if ( ! self::connected() ) {
			return false;
		}
		$ranges = self::ranges() ?: self::refresh();
		// Without the list nobody can tell the addresses apart. One request is still refused, only the ban is left out.
		return ! $ranges || Ip::in_any( $ip, $ranges );
	}

	/** @return string[] Stored ranges, however old. */
	public static function ranges(): array {
		$saved = get_option( self::RANGES, [] );
		return is_array( $saved['list'] ?? null ) ? $saved['list'] : [];
	}

	/** Loads the list again when it is older than a week. A list that looks wrong never replaces a good one. */
	public static function refresh(): array {
		$saved = get_option( self::RANGES, [] );
		$saved = is_array( $saved ) ? $saved : [];
		$old   = self::ranges();
		$tried = (int) ( $saved['tried'] ?? 0 );
		if ( $tried > time() - ( $old ? WEEK_IN_SECONDS : HOUR_IN_SECONDS ) ) {
			return $old;
		}
		// Written first, so that many requests at once do not all ask.
		update_option( self::RANGES, [ 'tried' => time() ] + $saved, false );
		$got  = Http::get( self::SOURCE, [ 'timeout' => 5, 'max_bytes' => 65536 ] );
		$list = self::clean( is_wp_error( $got ) ? null : $got['json'] );
		if ( ! $list ) {
			return $old;
		}
		update_option( self::RANGES, [ 'tried' => time(), 'at' => time(), 'list' => $list ], false );
		return $list;
	}

	/** @internal Ranges from the downloaded text, or [] when one of them is not plausible. */
	public static function clean( mixed $json ): array {
		if ( ! is_array( $json ) || ! $json || count( $json ) > 200 ) {
			return [];
		}
		$out = [];
		$sum = 0;
		foreach ( $json as $range ) {
			[ $ip, $bits ] = array_pad( explode( '/', is_string( $range ) ? $range : '', 2 ), 2, '' );
			// Only IPv4, nothing wider than 65,536 addresses and at most 262,144 in all (about 30,000 in 2026): a wrong or
			// planted list must not switch the bans off for large parts of the internet.
			if ( ! is_string( $range ) || ! Ip::valid_range( $range ) || str_contains( $ip, ':' ) || ! Ip::is_public( $ip ) || ( '' !== $bits && (int) $bits < 16 ) ) {
				return [];
			}
			$sum += 2 ** ( 32 - ( '' === $bits ? 32 : (int) $bits ) );
			if ( $sum > 262144 ) {
				return [];
			}
			$out[] = $range;
		}
		return array_values( array_unique( $out ) );
	}

	/**
	 * Does WordPress.com ask this user for a second step, and is that the only way in? While the normal login form or
	 * XML-RPC still takes the password of this site, that password alone is enough, so the answer is no. Jetpack refuses
	 * the password only on wp-login.php; the sign-in form of WooCommerce still takes it. Forms of other plugins are not seen.
	 */
	public static function two_step( int $user_id ): bool {
		$helpers = '\Automattic\Jetpack\Connection\SSO\Helpers';
		$sso     = '\Automattic\Jetpack\Connection\SSO';
		try {
			$on = class_exists( $sso, false ) && class_exists( $helpers ) && method_exists( $helpers, 'is_two_step_required' ) && $helpers::is_two_step_required()
				&& method_exists( $helpers, 'should_hide_login_form' ) && $helpers::should_hide_login_form()
				&& ! class_exists( 'WooCommerce', false )
				&& ( 'app_only' === Settings::get( 'login.xmlrpc' ) || ! apply_filters( 'xmlrpc_enabled', true ) ) // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- A name of WordPress itself, used the way WordPress does.
				&& '' !== (string) get_user_meta( $user_id, 'wpcom_user_id', true );
		} catch ( \Throwable ) {
			$on = false;
		}
		return (bool) apply_filters( 'alastor_host_two_step', $on, $user_id );
	}

	/** @internal For tests. */
	public static function forget(): void {
		self::$asked  = false;
		self::$signed = null;
	}
}
