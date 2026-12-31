<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Geo;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Crypto;

defined( 'ABSPATH' ) || exit;

/**
 * An extra question at sign-in: a six-digit code sent to the account's email
 * address. It is asked only after the password was correct.
 */
final class Challenge {

	private const FIELD = 'alastor_geo_code';
	private const LIFE  = 10 * MINUTE_IN_SECONDS;
	private const TRIES = 5;
	private const KNOWN = 30 * DAY_IN_SECONDS;
	private const META  = '_alastor_geo_known';

	/** The password was right and a code is expected. The login module does not count this as a failed sign-in. */
	private const WAITING = 'alastor_geo_wait';

	private static bool $asked = false;

	/** The user when the code is right or not needed, else an error with the next step. */
	public static function ask( \WP_User $user, string $ip ): \WP_User|\WP_Error {
		if ( self::passed( $user, $ip ) || self::other_step( $user ) || apply_filters( 'alastor_geo_skip_challenge', false, $user ) ) {
			return $user;
		}
		if ( defined( 'XMLRPC_REQUEST' ) || defined( 'REST_REQUEST' ) ) {
			return new \WP_Error( self::WAITING, __( 'Sign in once on the login page from this address first.', 'alastor' ) );
		}
		self::$asked = true;
		$key         = self::key( $user, $ip );
		$wait        = get_transient( $key );
		$given       = preg_replace( '/\D/', '', (string) wp_unslash( $_POST[ self::FIELD ] ?? '' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- This is the login itself: the password and the code from the email are the proof. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		if ( is_array( $wait ) && $wait['until'] > time() ) {
			if ( '' === $given ) {
				return self::message( __( 'Enter the code from the email, and your password again.', 'alastor' ), self::WAITING );
			}
			// The count is stored before the comparison, so guesses cannot be repeated for free.
			++$wait['tries'];
			set_transient( $key, $wait, max( 1, $wait['until'] - time() ) );
			if ( $wait['tries'] > self::TRIES ) {
				Audit::log( 'login.code_refused', 'user:' . $user->ID, 'denied', [], 'warning' );
				return self::message( __( 'Too many wrong codes. Wait ten minutes, then sign in again to get a new one.', 'alastor' ) );
			}
			if ( ! hash_equals( $wait['hash'], Crypto::hmac( $given . '|' . $key, 'geo_code' ) ) ) {
				return self::message( __( 'This code is not right. Check the newest email and enter your password again.', 'alastor' ) );
			}
			delete_transient( $key );
			self::remember( $user, $ip );
			Audit::log( 'login.code_accepted', 'user:' . $user->ID, 'success' );
			return $user;
		}
		return self::send( $user, $ip, $key );
	}

	private static function send( \WP_User $user, string $ip, string $key ): \WP_User|\WP_Error {
		$code = str_pad( (string) random_int( 0, 999999 ), 6, '0', STR_PAD_LEFT );
		/* translators: %s: site host. */
		$subject = sprintf( __( 'Your sign-in code for %s', 'alastor' ), wp_parse_url( home_url(), PHP_URL_HOST ) );
		$text    = sprintf(
			/* translators: 1: code, 2: site address, 3: IP address. */
			__( "Your code: %1\$s\n\nSomebody signed in to %2\$s with your password from the address %3\$s. The site asks for a code from this network or country. It works for 10 minutes.\n\nIf it was not you, change your password now.", 'alastor' ),
			$code, home_url(), $ip
		);
		if ( ! wp_mail( $user->user_email, $subject, $text ) ) {
			// A site that cannot send mail must not lock its users out.
			Audit::log( 'login.code_not_sent', 'user:' . $user->ID, 'failed', [ 'result' => 'signed in without a code' ], 'warning' );
			return $user;
		}
		set_transient( $key, [ 'hash' => Crypto::hmac( $code . '|' . $key, 'geo_code' ), 'until' => time() + self::LIFE, 'tries' => 0 ], self::LIFE );
		return self::message( __( 'We sent a six-digit code to the email address of this account. Enter it below, and your password again.', 'alastor' ), self::WAITING );
	}

	/** Extra field in the login form, shown only while a code is expected. */
	public static function field(): void {
		if ( self::$asked ) {
			echo '<p><label for="alastor-geo-code">' . esc_html__( 'Code from the email', 'alastor' ) . '</label><input type="text" name="' . esc_attr( self::FIELD ) . '" id="alastor-geo-code" class="input" inputmode="numeric" autocomplete="one-time-code" maxlength="6" size="20"></p>';
		}
	}

	/** True when this user answered from this address in the last 30 days. */
	public static function passed( \WP_User $user, string $ip ): bool {
		$known = get_user_meta( $user->ID, self::META, true );
		return is_array( $known ) && ( $known[ self::mark( $ip ) ] ?? 0 ) > time();
	}

	private static function remember( \WP_User $user, string $ip ): void {
		$known = get_user_meta( $user->ID, self::META, true );
		$known = array_filter( is_array( $known ) ? $known : [], static fn( $t ) => $t > time() );
		$known[ self::mark( $ip ) ] = time() + self::KNOWN;
		arsort( $known );
		update_user_meta( $user->ID, self::META, array_slice( $known, 0, 20, true ) );
	}

	/** Deletes what is older than 30 days, also of users who never come back. */
	public static function purge(): void {
		global $wpdb;
		$last = 0;
		do {
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT umeta_id, user_id FROM {$wpdb->usermeta} WHERE meta_key = %s AND umeta_id > %d ORDER BY umeta_id LIMIT 500", self::META, $last ), ARRAY_A );
			update_meta_cache( 'user', array_map( 'intval', array_column( $rows, 'user_id' ) ) );
			foreach ( $rows as $row ) {
				$last  = (int) $row['umeta_id'];
				$user  = (int) $row['user_id'];
				$old   = get_user_meta( $user, self::META, true );
				$known = array_filter( is_array( $old ) ? $old : [], static fn( $t ) => $t > time() );
				if ( ! $known ) {
					delete_user_meta( $user, self::META );
				} elseif ( $known !== $old ) {
					update_user_meta( $user, self::META, $known );
				}
			}
		} while ( 500 === count( $rows ) );
	}

	private static function mark( string $ip ): string {
		return substr( Crypto::hmac( $ip, 'geo_known' ), 0, 32 );
	}

	private static function key( \WP_User $user, string $ip ): string {
		return 'alastor_geo_c_' . substr( Crypto::hmac( $user->ID . '|' . $ip, 'geo_pending' ), 0, 32 );
	}

	private static function message( string $text, string $code = 'alastor_geo_code' ): \WP_Error {
		return new \WP_Error( $code, esc_html( $text ) );
	}

	/** True when the login module asks for a code anyway, from the app or by email. */
	private static function other_step( \WP_User $user ): bool {
		$two = \Alastor\Login\TwoFactor::class;
		return class_exists( $two ) && in_array( $two::next_step( $user ), [ 'verify', 'email' ], true );
	}
}
