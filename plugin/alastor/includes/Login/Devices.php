<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Login;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Alerts;
use Alastor\Core\Audit;
use Alastor\Core\Crypto;
use Alastor\Core\Ip;
use Alastor\Core\Plugin;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Browsers an account has signed in with. The browser holds a random value, the
 * database only its hash. "Trusted" ones skip the code for a number of days.
 */
final class Devices {

	private const META = '_alastor_devices';
	private const MAX  = 20;
	/** Set by the second step when the user ticked the box. */
	public static bool $trust = false;

	public static function hooks(): void {
		add_action( 'after_password_reset', static fn( $user ) => self::forget_trust( (int) $user->ID ) );
	}

	/** @return array<int,array{hash:string,name:string,ip:string,first:int,last:int,until:int,pw:string}> */
	public static function all( int $user_id ): array {
		$list = get_user_meta( $user_id, self::META, true );
		return is_array( $list ) ? array_values( array_filter( $list, static fn( $d ) => is_array( $d ) && $d['last'] > time() - YEAR_IN_SECONDS ) ) : [];
	}

	public static function recognise( \WP_User $user ): ?array {
		$value = $_COOKIE[ self::cookie( $user->ID ) ] ?? ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		if ( ! is_string( $value ) || ! preg_match( '/^[0-9a-f]{64}$/', $value ) ) {
			return null;
		}
		$hash = hash( 'sha256', $value );
		foreach ( self::all( $user->ID ) as $device ) {
			if ( hash_equals( $device['hash'], $hash ) ) {
				return $device;
			}
		}
		return null;
	}

	/** Trust ends with its days, and when the password changes. */
	public static function trusted( \WP_User $user ): bool {
		$device = (int) Settings::get( 'login.trust_days' ) > 0 ? self::recognise( $user ) : null;
		return $device && $device['until'] > time() && hash_equals( $device['pw'], self::mark( $user ) );
	}

	public static function signed_in( \WP_User $user, int $failed = 0 ): void {
		$known = self::recognise( $user );
		$list  = self::all( $user->ID );
		$first = ! $list;
		$value = $known ? (string) $_COOKIE[ self::cookie( $user->ID ) ] : bin2hex( random_bytes( 32 ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotValidated, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$hash  = hash( 'sha256', $value );
		$agent = self::name( (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$until = self::$trust ? time() + DAY_IN_SECONDS * (int) Settings::get( 'login.trust_days' ) : ( $known['until'] ?? 0 );
		$entry = [ 'hash' => $hash, 'name' => $agent, 'ip' => Ip::client(), 'first' => $known['first'] ?? time(), 'last' => time(), 'until' => $until, 'pw' => self::$trust ? self::mark( $user ) : ( $known['pw'] ?? '' ) ];
		$list  = array_filter( $list, static fn( $d ) => $d['hash'] !== $hash );
		array_unshift( $list, $entry );
		update_user_meta( $user->ID, self::META, array_slice( array_values( $list ), 0, self::MAX ) );
		if ( ! headers_sent() ) {
			setcookie( self::cookie( $user->ID ), $value, [ 'expires' => time() + YEAR_IN_SECONDS, 'path' => COOKIEPATH ?: '/', 'secure' => is_ssl(), 'httponly' => true, 'samesite' => 'Lax' ] );
		}
		// The very first sign-in is no news, unless somebody tried many passwords before it.
		if ( ! $known && ( ! $first || $failed >= Alerts::GUESSES ) && user_can( $user, Plugin::CAP ) ) {
			Audit::log( 'login.new_device', $user->user_login, 'success', [ 'user_id' => $user->ID, 'device' => $agent, 'ip' => Ip::client() ] + ( $failed ? [ 'failed' => $failed ] : [] ), 'warning', $user );
		}
	}

	/** Deletes devices that were not used for a year, also of users who never come back. */
	public static function purge(): void {
		global $wpdb;
		$last = 0;
		do {
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT umeta_id, user_id FROM {$wpdb->usermeta} WHERE meta_key = %s AND umeta_id > %d ORDER BY umeta_id LIMIT 500", self::META, $last ), ARRAY_A );
			update_meta_cache( 'user', array_map( 'intval', array_column( $rows, 'user_id' ) ) );
			foreach ( $rows as $row ) {
				$last = (int) $row['umeta_id'];
				$user = (int) $row['user_id'];
				$old  = get_user_meta( $user, self::META, true );
				$list = self::all( $user );
				if ( ! $list ) {
					self::forget( $user );
				} elseif ( count( $list ) !== count( (array) $old ) ) {
					update_user_meta( $user, self::META, $list );
				}
			}
		} while ( 500 === count( $rows ) );
	}

	public static function forget( int $user_id ): void {
		delete_user_meta( $user_id, self::META );
	}

	/** The devices stay known, but have to give a code again. */
	public static function forget_trust( int $user_id ): void {
		$list = self::all( $user_id );
		if ( $list ) {
			update_user_meta( $user_id, self::META, array_map( static fn( $d ) => [ 'until' => 0, 'pw' => '' ] + $d, $list ) );
		}
	}

	public static function count_trusted( int $user_id ): int {
		return count( array_filter( self::all( $user_id ), static fn( $d ) => $d['until'] > time() ) );
	}

	/** Short name such as "Firefox on Windows". The browser says it about itself, so it is a hint only. */
	public static function name( string $agent ): string {
		$browser = '';
		foreach ( [ 'Edg' => 'Edge', 'OPR' => 'Opera', 'SamsungBrowser' => 'Samsung Internet', 'Firefox' => 'Firefox', 'FxiOS' => 'Firefox', 'CriOS' => 'Chrome', 'Chrome' => 'Chrome', 'Safari' => 'Safari', 'curl' => 'curl', 'python' => 'Python', 'WordPress' => 'WordPress' ] as $sign => $name ) {
			if ( false !== stripos( $agent, $sign ) ) {
				$browser = $name;
				break;
			}
		}
		$system = '';
		foreach ( [ 'iPhone' => 'iPhone', 'iPad' => 'iPad', 'Android' => 'Android', 'Windows' => 'Windows', 'Mac OS' => 'macOS', 'CrOS' => 'ChromeOS', 'Linux' => 'Linux' ] as $sign => $name ) {
			if ( str_contains( $agent, $sign ) ) {
				$system = $name;
				break;
			}
		}
		if ( '' === $browser && '' === $system ) {
			return __( 'Unknown device', 'alastor' );
		}
		/* translators: 1: browser, 2: operating system. */
		return '' !== $browser && '' !== $system ? sprintf( __( '%1$s on %2$s', 'alastor' ), $browser, $system ) : $browser . $system;
	}

	private static function cookie( int $user_id ): string {
		return 'alastor_device_' . substr( hash( 'sha256', COOKIEHASH . '|' . $user_id ), 0, 12 );
	}

	private static function mark( \WP_User $user ): string {
		return substr( Crypto::hmac( $user->user_pass, 'device' ), 0, 16 );
	}
}
