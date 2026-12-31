<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Login;

use Alastor\Core\Audit;
use Alastor\Core\Http;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Rules for new passwords, and the check against known data breaches. That
 * check is off until the owner turns it on.
 */
final class Passwords {

	private const FLAG = '_alastor_password_known';

	public static function hooks(): void {
		if ( Settings::get( 'login.breach' ) ) {
			Http::allow( 'api.pwnedpasswords.com', __( 'Checks whether a password appears in known data breaches', 'alastor' ), 'login', __( 'The first 5 characters of the password\'s SHA-1 hash. Never the password or the whole hash.', 'alastor' ) );
		}
		add_action( 'user_profile_update_errors', [ self::class, 'profile' ], 10, 3 );
		add_action( 'validate_password_reset', [ self::class, 'reset' ], 10, 2 );
		add_filter( 'rest_pre_dispatch', [ self::class, 'rest' ], 10, 3 );
		add_action( 'admin_notices', [ self::class, 'notice' ] );
		add_action( 'after_password_reset', static fn( $user ) => delete_user_meta( $user->ID, self::FLAG ) );
		add_action( 'profile_update', static function ( $id, $old ): void {
			if ( ( get_userdata( $id )->user_pass ?? '' ) !== $old->user_pass ) {
				delete_user_meta( $id, self::FLAG );
				Devices::forget_trust( (int) $id );
			}
		}, 10, 2 );
	}

	/** Why a new password is refused, or ''. */
	public static function problem( string $password, array $roles, array $own ): string {
		if ( array_intersect( $roles, (array) Settings::get( 'login.pw_roles', [] ) ) ) {
			$least = (int) Settings::get( 'login.pw_length' );
			if ( mb_strlen( $password ) < $least ) {
				/* translators: %d: number of characters. */
				return sprintf( __( 'Use at least %d characters.', 'alastor' ), $least );
			}
			if ( count( array_unique( mb_str_split( $password ) ) ) < 5 ) {
				return __( 'Use more different characters.', 'alastor' );
			}
			$own[] = (string) wp_parse_url( home_url(), PHP_URL_HOST );
			foreach ( $own as $word ) {
				$word = mb_strtolower( (string) preg_replace( '/@.*$/', '', $word ) );
				if ( mb_strlen( $word ) >= 4 && str_contains( mb_strtolower( $password ), $word ) ) {
					return __( 'Do not use your name, your email address or the site address in the password.', 'alastor' );
				}
			}
		}
		if ( Settings::get( 'login.breach' ) ) {
			$count = self::breaches( $password );
			if ( is_int( $count ) && $count > 0 ) {
				return __( 'This password appears in known data breaches. Choose another one. (Password check by Have I Been Pwned)', 'alastor' );
			}
		}
		return '';
	}

	/** How often the password appears in known breaches. Only five characters of its hash are sent. */
	public static function breaches( string $password ): int|\WP_Error {
		$hash   = strtoupper( sha1( $password ) );
		$answer = Http::get( 'https://api.pwnedpasswords.com/range/' . substr( $hash, 0, 5 ), [ 'timeout' => 4, 'ttl' => 0, 'headers' => [ 'Add-Padding' => 'true' ] ] );
		if ( is_wp_error( $answer ) ) {
			Audit::log( 'login.breach_check', 'api.pwnedpasswords.com', 'failed', [ 'error' => $answer->get_error_message() ], 'notice' );
			return $answer;
		}
		return preg_match( '/^' . substr( $hash, 5 ) . ':(\d+)/m', (string) $answer['body'], $m ) ? (int) $m[1] : 0;
	}

	public static function profile( $errors, $update, $user ): void {
		if ( empty( $user->user_pass ) ) {
			return;
		}
		$saved = ! empty( $user->ID ) ? get_userdata( $user->ID ) : null;
		$why   = self::problem( (string) $user->user_pass, ! empty( $user->role ) ? [ $user->role ] : ( $saved->roles ?? [] ), [ $user->user_login ?? $saved->user_login ?? '', $user->user_email ?? '' ] );
		if ( '' !== $why ) {
			$errors->add( 'pass', esc_html( $why ), [ 'form-field' => 'pass1' ] );
		}
	}

	public static function reset( $errors, $user ): void {
		$new = isset( $_POST['pass1'] ) && is_string( $_POST['pass1'] ) ? (string) wp_unslash( $_POST['pass1'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The form of WordPress, which checks its own nonce or key. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		if ( '' === $new || ! $user instanceof \WP_User ) {
			return;
		}
		$why = self::problem( $new, $user->roles, [ $user->user_login, $user->user_email ] );
		if ( '' !== $why ) {
			$errors->add( 'alastor_password', esc_html( $why ) );
		}
	}

	/** The same rules for the REST API of WordPress. */
	public static function rest( $result, $server, $request ) {
		$new = $request->get_param( 'password' );
		if ( null !== $result || ! is_string( $new ) || '' === $new || 'GET' === $request->get_method() || ! preg_match( '#^/wp/v2/users(?:/(\d+|me))?/?$#', $request->get_route(), $m ) || ! current_user_can( 'read' ) ) {
			return $result;
		}
		$user  = isset( $m[1] ) ? get_userdata( 'me' === $m[1] ? get_current_user_id() : (int) $m[1] ) : null;
		$roles = (array) ( $request->get_param( 'roles' ) ?? $user->roles ?? [] );
		$why   = self::problem( $new, $roles, [ (string) ( $request->get_param( 'username' ) ?? $user->user_login ?? '' ), (string) ( $request->get_param( 'email' ) ?? $user->user_email ?? '' ) ] );
		return '' === $why ? $result : new \WP_Error( 'alastor_password', $why, [ 'status' => 400 ] );
	}

	/** Marks a password that is known from breaches after a correct sign-in. Never refuses the sign-in. */
	public static function check_on_login( \WP_User $user, string $password ): void {
		if ( ! Settings::get( 'login.breach' ) ) {
			return;
		}
		$count = self::breaches( $password );
		if ( is_int( $count ) ) {
			$count > 0 ? update_user_meta( $user->ID, self::FLAG, time() ) : delete_user_meta( $user->ID, self::FLAG );
		}
	}

	public static function known( int $user_id ): bool {
		return (bool) get_user_meta( $user_id, self::FLAG, true );
	}

	public static function notice(): void {
		if ( Settings::get( 'login.breach' ) && get_current_user_id() && self::known( get_current_user_id() ) ) {
			echo '<div class="notice notice-error"><p>' . esc_html__( 'Your password appears in known data breaches. Attackers try such passwords first. Change it now.', 'alastor' ) . ' <a href="' . esc_url( get_edit_profile_url() . '#password' ) . '">' . esc_html__( 'Change password', 'alastor' ) . '</a> ' . esc_html__( 'Password check by Have I Been Pwned.', 'alastor' ) . '</p></div>';
		}
	}
}
