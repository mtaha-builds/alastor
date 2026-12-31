<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Passkeys;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Ip;
use Alastor\Core\Plugin;
use Alastor\Core\Recovery;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/** Adding a passkey and signing in with one, from the first request to the last check. */
final class Ceremony {

	/** Host name the passkeys belong to. */
	public static function rp_id(): string {
		return strtolower( (string) wp_parse_url( site_url(), PHP_URL_HOST ) );
	}

	/** Scheme, host and port of the login page, written the way browsers write an origin. */
	public static function origin(): string {
		$url    = wp_parse_url( site_url( '', 'login' ) );
		$scheme = strtolower( $url['scheme'] ?? 'https' );
		$port   = $url['port'] ?? null;
		return $scheme . '://' . self::rp_id() . ( $port && ( 'https' === $scheme ? 443 : 80 ) !== $port ? ':' . $port : '' );
	}

	/** Why browsers would refuse passkeys on this site, or an empty text. */
	public static function obstacle(): string {
		if ( ! function_exists( 'openssl_verify' ) ) {
			return __( 'Passkeys need the PHP extension OpenSSL. It is not active on this server.', 'alastor' );
		}
		$host = self::rp_id();
		if ( '' === $host || filter_var( trim( $host, '[]' ), FILTER_VALIDATE_IP ) ) {
			return __( 'Passkeys need a site address with a host name. This site is opened by an IP address.', 'alastor' );
		}
		if ( ! str_starts_with( self::origin(), 'https://' ) && 'localhost' !== $host && ! str_ends_with( $host, '.localhost' ) ) {
			return __( 'Passkeys need HTTPS. The address of this site starts with http.', 'alastor' );
		}
		return '';
	}

	public static function ready(): bool {
		return ! Plugin::disabled() && Settings::get( 'passkeys.enabled', true ) && '' === self::obstacle();
	}

	/** First half of adding a passkey, after the password was confirmed. */
	public static function register_options( \WP_User $user, string $session ): array|\WP_Error {
		$mine = Store::of( $user->ID );
		if ( count( $mine ) >= Store::MAX_PER_USER ) {
			/* translators: %d: number of passkeys. */
			return new \WP_Error( 'alastor_passkey_full', sprintf( __( 'You already have %d passkeys. Remove one first.', 'alastor' ), Store::MAX_PER_USER ), [ 'status' => 409 ] );
		}
		$challenge = Store::challenge( 'create', self::holder( $user, $session ) );
		if ( is_wp_error( $challenge ) ) {
			return $challenge;
		}
		return [
			'rp'                     => [ 'id' => self::rp_id(), 'name' => wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES ) ?: self::rp_id() ],
			'user'                   => [ 'id' => Store::handle( $user->ID, true ), 'name' => $user->user_login, 'displayName' => $user->display_name ?: $user->user_login ],
			'challenge'              => WebAuthn::pack( $challenge ),
			'pubKeyCredParams'       => [ [ 'type' => 'public-key', 'alg' => CoseKey::ES256 ], [ 'type' => 'public-key', 'alg' => CoseKey::RS256 ] ],
			'timeout'                => 1000 * Store::TTL,
			'attestation'            => 'none',
			'excludeCredentials'     => array_map( static fn( $k ) => array_filter( [ 'type' => 'public-key', 'id' => $k['credential_id'], 'transports' => array_values( array_filter( explode( ',', $k['transports'] ) ) ) ] ), $mine ),
			'authenticatorSelection' => [ 'residentKey' => 'required', 'requireResidentKey' => true, 'userVerification' => 'required' ],
		];
	}

	/** Second half: checks the answer of the browser and stores the public key. */
	public static function register( \WP_User $user, string $session, array $in ): int|\WP_Error {
		try {
			$id        = WebAuthn::unpack( $in['id'] ?? null, WebAuthn::MAX_ID, 'credential_id', 16 );
			$client    = WebAuthn::unpack( $in['client'] ?? null, WebAuthn::MAX_CLIENT, 'client_size' );
			$object    = WebAuthn::unpack( $in['attestation'] ?? null, WebAuthn::MAX_ATTESTATION, 'attestation_size' );
			$challenge = WebAuthn::client( $client, 'webauthn.create', self::origin() );
			if ( ! Store::take( $challenge, 'create', self::holder( $user, $session ) ) ) {
				throw new Refused( 'challenge' );
			}
			$key = WebAuthn::registration( $object, self::rp_id(), $id );
		} catch ( Refused $e ) {
			Audit::log( 'passkey.add_refused', $user->user_login, 'failed', [ 'user_id' => $user->ID, 'reason' => $e->reason ], 'notice' );
			return new \WP_Error( 'alastor_passkey', 'challenge' === $e->reason ? __( 'This took too long or was finished already. Start again.', 'alastor' ) : __( 'The passkey could not be checked, so it was not added. Try again, or use another device.', 'alastor' ), [ 'status' => 400 ] );
		}
		if ( count( Store::of( $user->ID ) ) >= Store::MAX_PER_USER ) {
			return new \WP_Error( 'alastor_passkey_full', __( 'You have too many passkeys. Remove one first.', 'alastor' ), [ 'status' => 409 ] );
		}
		$name = trim( mb_substr( sanitize_text_field( is_string( $in['name'] ?? null ) ? $in['name'] : '' ), 0, 60 ) );
		if ( '' === $name ) {
			$agent = (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			$name  = class_exists( \Alastor\Login\Devices::class ) ? \Alastor\Login\Devices::name( $agent ) : __( 'Passkey', 'alastor' );
		}
		$known = [ 'usb', 'nfc', 'ble', 'smart-card', 'hybrid', 'internal' ];
		$new   = Store::add( $user->ID, $name, $key, array_values( array_intersect( $known, array_filter( (array) ( $in['transports'] ?? [] ), 'is_string' ) ) ) );
		if ( ! is_wp_error( $new ) ) {
			Audit::log( 'passkey.added', $user->user_login, 'success', [ 'user_id' => $user->ID, 'name' => $name ], user_can( $user, 'manage_options' ) ? 'warning' : 'notice' );
		}
		return $new;
	}

	/** The same answer for everybody: the site does not ask who wants to sign in. */
	public static function login_options( string $browser ): array|\WP_Error {
		$challenge = Store::challenge( 'get', $browser );
		return is_wp_error( $challenge ) ? $challenge : [
			'challenge'        => WebAuthn::pack( $challenge ),
			'rpId'             => self::rp_id(),
			'timeout'          => 1000 * Store::TTL,
			'userVerification' => 'required',
			'allowCredentials' => [],
		];
	}

	/** Checks a sign-in. Returns the user only when the passkey, the limits and all sign-in rules of the site agree. */
	public static function login( string $browser, array $in ): \WP_User|\WP_Error {
		$ip   = Ip::client();
		$wait = self::address_wait( $ip );
		if ( $wait ) {
			return $wait;
		}
		$user = null;
		$row  = null;
		try {
			$id        = WebAuthn::unpack( $in['id'] ?? null, WebAuthn::MAX_ID, 'credential_id', 16 );
			$client    = WebAuthn::unpack( $in['client'] ?? null, WebAuthn::MAX_CLIENT, 'client_size' );
			$auth      = WebAuthn::unpack( $in['auth'] ?? null, WebAuthn::MAX_AUTH, 'authenticator_size' );
			$signature = WebAuthn::unpack( $in['signature'] ?? null, WebAuthn::MAX_SIGNATURE, 'signature_size' );
			$handle    = WebAuthn::unpack( $in['handle'] ?? null, 64, 'user_handle' );
			$challenge = WebAuthn::client( $client, 'webauthn.get', self::origin() );
			if ( ! Store::take( $challenge, 'get', $browser ) ) {
				// Too old, used, or from another browser. It is no guess, so it does not count towards a lockout.
				return new \WP_Error( 'alastor_passkey_old', __( 'This sign-in took too long or was finished already. Start again.', 'alastor' ) );
			}
			$row = Store::find( $id );
			if ( ! $row ) {
				throw new Refused( 'unknown' );
			}
			$owner = get_userdata( $row['user_id'] );
			$saved = Store::handle( $row['user_id'] );
			if ( ! $owner || '' === $saved || ! hash_equals( $saved, WebAuthn::pack( $handle ) ) ) {
				throw new Refused( 'user_handle' );
			}
			$user   = $owner;
			$result = WebAuthn::assertion( $auth, $client, $signature, self::rp_id(), [ 'alg' => $row['alg'], 'pem' => $row['public_key'], 'count' => $row['sign_count'], 'eligible' => $row['eligible'] ] );
		} catch ( Refused $e ) {
			if ( 'counter' === $e->reason && $user && $row ) {
				self::report_counter( $user, $row );
			}
			return self::fail( $user, $e->reason );
		}

		$lock = self::account_wait( $user, $ip );
		if ( $lock ) {
			// The passkey was right, so this is no failed attempt and must not lock the address of the owner too.
			Audit::log( 'passkey.refused', $user->user_login, 'blocked', [ 'user_id' => $user->ID, 'reason' => 'locked' ], 'notice' );
			return $lock;
		}
		// The rules that WordPress and other plugins have for every sign-in, such as locked or disabled accounts.
		$pass  = static fn() => $user;
		$allow = apply_filters( 'wp_authenticate_user', $user, '' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- A name of WordPress itself, used the way WordPress does.
		if ( is_wp_error( $allow ) ) {
			return self::fail( $user, 'rule', $allow );
		}
		add_filter( 'authenticate', $pass, 1 );
		add_filter( 'alastor_geo_skip_challenge', '__return_true' ); // Device and person are proven, as with two-step login. A blocked country stays blocked.
		try {
			$answer = wp_authenticate( $user->user_login, '' ); // Fires wp_login_failed itself when a rule says no.
		} finally {
			remove_filter( 'authenticate', $pass, 1 );
			remove_filter( 'alastor_geo_skip_challenge', '__return_true' );
		}
		if ( ! $answer instanceof \WP_User || $answer->ID !== $user->ID ) {
			$why = is_wp_error( $answer ) && $answer->has_errors() ? $answer : self::sentence();
			Audit::log( 'passkey.refused', $user->user_login, 'blocked', [ 'user_id' => $user->ID, 'reason' => (string) $why->get_error_code() ], 'notice' );
			return $why;
		}
		if ( ! Store::used( $row['id'], $result['count'], $result['synced'] ) ) {
			// Another sign-in with this counter value, or a higher one, was faster.
			if ( Store::get( $row['id'] ) ) {
				self::report_counter( $user, $row );
			}
			return self::fail( $user, 'counter' );
		}
		return $user;
	}

	/** Records a refused sign-in. WordPress tells the login limits about it. */
	private static function fail( ?\WP_User $user, string $reason, ?\WP_Error $shown = null ): \WP_Error {
		$shown = $shown ?? self::sentence();
		Audit::log( 'passkey.refused', $user->user_login ?? '', 'failed', [ 'user_id' => $user->ID ?? 0, 'reason' => $reason ], 'notice' );
		do_action( 'wp_login_failed', $user->user_login ?? '', new \WP_Error( 'alastor_passkey', $shown->get_error_message() ) ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- A name of WordPress itself, used the way WordPress does.
		return $shown;
	}

	/** One sentence for every failed check, so it does not tell whether a passkey or an account exists. */
	private static function sentence(): \WP_Error {
		return new \WP_Error( 'alastor_passkey', __( 'This passkey was not accepted. Try again, or sign in with your password.', 'alastor' ) );
	}

	private static function address_wait( string $ip ): ?\WP_Error {
		$hit = class_exists( \Alastor\Login\Guard::class ) ? \Alastor\Login\Guard::blocked( $ip ) : null;
		return $hit ? new \WP_Error( $hit['why'], \Alastor\Login\Guard::wait_text( $hit['until'] ) ) : null;
	}

	/** A lockout of the account holds here too, except on devices and at addresses that already belong to its owner. */
	private static function account_wait( \WP_User $user, string $ip ): ?\WP_Error {
		if ( ! class_exists( \Alastor\Login\Guard::class ) || ! Settings::get( 'login.limit' ) || Recovery::bypass() || Recovery::protects_ip( $ip ) ) {
			return null;
		}
		$lock = \Alastor\Login\Store::row( 'user', 'user:' . $user->ID );
		if ( ! $lock || $lock['locked_until'] <= time() || \Alastor\Login\Devices::recognise( $user ) || self::known_address( $user, $ip ) ) {
			return null;
		}
		if ( \Alastor\Login\Store::refused( $lock['id'] ) ) {
			\Alastor\Login\Store::log( $user->user_login, $user->ID, 'blocked', 'alastor_locked_user', 'form' );
		}
		return new \WP_Error( 'alastor_locked', \Alastor\Login\Guard::wait_text( $lock['locked_until'] ) );
	}

	/** The user signed in from this address in the last 30 days. The password form follows the same rule. */
	private static function known_address( \WP_User $user, string $ip ): bool {
		global $wpdb;
		return (bool) $wpdb->get_var( $wpdb->prepare( 'SELECT 1 FROM ' . Db::table( 'login_log' ) . " WHERE user_id = %d AND ip = %s AND result = 'success' AND created_at > %d LIMIT 1", $user->ID, $ip, time() - 30 * DAY_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	private static function report_counter( \WP_User $user, array $row ): void {
		Audit::log( 'passkey.counter', $user->user_login, 'blocked', [ 'user_id' => $user->ID, 'name' => $row['name'] ], 'critical' );
		Findings::upsert( [
			'module'         => 'passkeys',
			'type'           => 'passkey_counter',
			'rule_id'        => 'passkeys.counter',
			'rule_version'   => '1',
			/* translators: 1: name of the passkey, 2: user name. */
			'title'          => sprintf( __( 'Passkey "%1$s" of "%2$s" sent an old counter value', 'alastor' ), $row['name'], $user->user_login ),
			'severity'       => 'high',
			'confidence'     => 'medium',
			'method'         => 'behaviour',
			'object_type'    => 'user',
			'object'         => $user->user_login,
			'fingerprint'    => sha1( 'passkeys.counter|' . $row['id'] ),
			'reason'         => __( 'A device that counts its sign-ins must send a higher number each time. A lower or equal number can mean that the passkey was copied. The sign-in was refused.', 'alastor' ),
			'evidence'       => [ 'user_id' => $user->ID, 'passkey' => $row['name'], 'stored_counter' => $row['sign_count'], 'ip' => Ip::client() ],
			'recommendation' => __( 'Ask the user whether they just tried to sign in. If they are not sure, remove this passkey and add a new one.', 'alastor' ),
			'limitation'     => __( 'A fault in the device can cause this too. Passkeys that are synced between devices often do not count at all, so a copy of those cannot be noticed this way.', 'alastor' ),
			'actions'        => [],
		] );
	}

	/** Ties a challenge to the user and to this one session. */
	private static function holder( \WP_User $user, string $session ): string {
		return $user->ID . '|' . $session;
	}
}
