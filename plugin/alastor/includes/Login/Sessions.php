<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Login;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Crypto;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Lists and ends sessions, and ends idle or old ones. A session is named by a
 * keyed hash, so neither tokens nor their stored form leave the server.
 */
final class Sessions {

	public static function hooks(): void {
		add_filter( 'auth_cookie_expiration', static function ( $length ) {
			$hours = (int) Settings::get( 'login.max_hours' );
			return $hours > 0 ? min( (int) $length, $hours * HOUR_IN_SECONDS ) : $length;
		}, PHP_INT_MAX );
		add_filter( 'determine_current_user', [ self::class, 'check' ], 90 );
	}

	/** False when this WordPress keeps its sessions somewhere else than in user meta. */
	public static function supported(): bool {
		return 'WP_User_Meta_Session_Tokens' === apply_filters( 'session_token_manager', 'WP_User_Meta_Session_Tokens' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- A name of WordPress itself, used the way WordPress does.
	}

	/** Ends the session of this request when it was idle too long or is older than allowed. */
	public static function check( $user_id ) {
		$idle = MINUTE_IN_SECONDS * (int) Settings::get( 'login.idle_minutes' );
		$max  = HOUR_IN_SECONDS * (int) Settings::get( 'login.max_hours' );
		if ( ! $user_id || ( ! $idle && ! $max ) || ! function_exists( 'wp_get_session_token' ) ) {
			return $user_id;
		}
		$token = wp_get_session_token();
		if ( '' === $token ) {
			return $user_id; // An application password, not a browser.
		}
		$store   = \WP_Session_Tokens::get_instance( (int) $user_id );
		$session = $store->get( $token );
		if ( ! is_array( $session ) ) {
			return $user_id;
		}
		$login = (int) ( $session['login'] ?? time() );
		$seen  = max( $login, (int) ( $session['alastor_seen'] ?? 0 ) );
		// A session from before the limit was switched on starts counting now.
		if ( $idle && ! isset( $session['alastor_seen'] ) && $login < time() - $idle && ! self::background() ) {
			$store->update( $token, [ 'alastor_seen' => time() ] + $session );
			$seen = time();
		}
		if ( ( $idle && $seen < time() - $idle ) || ( $max && $login < time() - $max ) ) {
			$store->destroy( $token );
			Audit::log( 'session.expired', get_userdata( (int) $user_id )->user_login ?? '', 'info', [ 'user_id' => (int) $user_id, 'why' => $max && $login < time() - $max ? 'age' : 'idle' ] );
			return false;
		}
		if ( $idle && $seen < time() - MINUTE_IN_SECONDS && ! self::background() ) {
			$store->update( $token, [ 'alastor_seen' => time() ] + $session );
		}
		return $user_id;
	}

	/** Requests an open page makes by itself do not count as activity. */
	private static function background(): bool {
		$uri = (string) ( $_SERVER['REQUEST_URI'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		return ( wp_doing_ajax() && 'heartbeat' === ( $_POST['action'] ?? '' ) ) || wp_doing_cron() // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			|| ( str_contains( $uri, 'alastor/v1/' ) && ( 'GET' === ( $_SERVER['REQUEST_METHOD'] ?? '' ) || str_contains( $uri, '/tick' ) ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
	}

	/** Newest first. */
	public static function all( int $limit = 500 ): array {
		global $wpdb;
		$ids = array_map( 'intval', $wpdb->get_col( $wpdb->prepare( "SELECT m.user_id FROM {$wpdb->usermeta} m JOIN {$wpdb->users} u ON u.ID = m.user_id WHERE m.meta_key = 'session_tokens' AND m.meta_value <> '' AND m.meta_value <> 'a:0:{}' ORDER BY m.umeta_id DESC LIMIT %d", $limit ) ) );
		update_meta_cache( 'user', $ids );
		$out = [];
		foreach ( $ids as $id ) {
			array_push( $out, ...self::of( $id ) );
		}
		usort( $out, static fn( $a, $b ) => $b['login'] <=> $a['login'] );
		return array_slice( $out, 0, $limit );
	}

	public static function of( int $user_id ): array {
		$user = get_userdata( $user_id );
		$mine = get_current_user_id() === $user_id ? hash( 'sha256', wp_get_session_token() ) : '';
		$out  = [];
		foreach ( $user ? self::raw( $user_id ) : [] as $verifier => $s ) {
			$s = is_array( $s ) ? $s : [ 'expiration' => (int) $s ];
			if ( (int) ( $s['expiration'] ?? 0 ) < time() ) {
				continue;
			}
			$out[] = [
				'id'      => self::id( $user_id, (string) $verifier ),
				'user_id' => $user_id,
				'user'    => $user->user_login,
				'role'    => self::role( $user ),
				'ip'      => (string) ( $s['ip'] ?? '' ),
				'device'  => Devices::name( (string) ( $s['ua'] ?? '' ) ),
				'login'   => (int) ( $s['login'] ?? 0 ),
				'seen'    => (int) ( $s['alastor_seen'] ?? 0 ),
				'expires' => (int) $s['expiration'],
				'current' => '' !== $mine && hash_equals( (string) $verifier, $mine ),
			];
		}
		return $out;
	}

	public static function end( int $user_id, string $id ): bool {
		$raw = self::raw( $user_id );
		foreach ( array_keys( $raw ) as $verifier ) {
			if ( hash_equals( self::id( $user_id, (string) $verifier ), $id ) ) {
				unset( $raw[ $verifier ] );
				$raw ? update_user_meta( $user_id, 'session_tokens', $raw ) : delete_user_meta( $user_id, 'session_tokens' );
				Audit::log( 'session.ended', get_userdata( $user_id )->user_login ?? '', 'success', [ 'user_id' => $user_id, 'sessions' => 1 ], 'notice' );
				return true;
			}
		}
		return false;
	}

	/** Ends every session of a user, except the one of this request. */
	public static function end_user( int $user_id, bool $log = true ): int {
		$n     = count( array_filter( self::of( $user_id ), static fn( $s ) => ! $s['current'] ) );
		$store = \WP_Session_Tokens::get_instance( $user_id );
		get_current_user_id() === $user_id && '' !== wp_get_session_token() ? $store->destroy_others( wp_get_session_token() ) : $store->destroy_all();
		if ( $log ) {
			Audit::log( 'session.ended', get_userdata( $user_id )->user_login ?? '', 'success', [ 'user_id' => $user_id, 'sessions' => $n ], 'notice' );
		}
		return $n;
	}

	/** Ends the sessions of everybody else, and the other ones of the current user. */
	public static function end_everyone(): int {
		global $wpdb;
		$n = 0;
		foreach ( $wpdb->get_col( "SELECT DISTINCT user_id FROM {$wpdb->usermeta} WHERE meta_key = 'session_tokens'" ) as $id ) {
			$n += self::end_user( (int) $id, false );
		}
		Audit::log( 'session.ended', 'all', 'success', [ 'sessions' => $n ], 'warning' );
		return $n;
	}

	public static function role( \WP_User $user ): string {
		$names = wp_roles()->role_names;
		return implode( ', ', array_map( static fn( $r ) => translate_user_role( $names[ $r ] ?? $r ), $user->roles ) );
	}

	private static function raw( int $user_id ): array {
		$raw = get_user_meta( $user_id, 'session_tokens', true );
		return is_array( $raw ) ? $raw : [];
	}

	private static function id( int $user_id, string $verifier ): string {
		return substr( Crypto::hmac( $user_id . '|' . $verifier, 'session' ), 0, 24 );
	}
}
