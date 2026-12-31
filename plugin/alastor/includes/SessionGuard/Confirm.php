<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SessionGuard;

use Alastor\Core\Ip;

defined( 'ABSPATH' ) || exit;

/**
 * Checks the answer of a signed-in user. With two-step login the code is asked,
 * because malware that steals cookies often steals saved passwords too.
 */
final class Confirm {

	/** "code" or "password". */
	public static function kind( \WP_User $user ): string {
		return class_exists( \Alastor\Login\TwoFactor::class ) && \Alastor\Login\TwoFactor::enabled( $user->ID ) ? 'code' : 'password';
	}

	/** Wrong answers count towards the same limits as failed sign-ins. */
	public static function check( \WP_User $user, string $answer ): true|\WP_Error {
		$login = class_exists( \Alastor\Login\Guard::class );
		if ( 'password' === self::kind( $user ) ) {
			// WordPress stores and checks a password with a backslash before every quote and backslash.
			$slashed = wp_slash( $answer );
			$answer  = $slashed !== $answer && wp_check_password( $slashed, $user->user_pass, $user->ID ) ? $slashed : $answer;
			if ( $login ) {
				return \Alastor\Login\Guard::confirm_password( $user, $answer );
			}
			return '' !== $answer && wp_check_password( $answer, $user->user_pass, $user->ID ) ? true : new \WP_Error( 'alastor_password', __( 'The password is not correct.', 'alastor' ) );
		}
		$hit = $login ? \Alastor\Login\Guard::blocked( Ip::client() ) : null;
		if ( $hit ) {
			return new \WP_Error( $hit['why'], \Alastor\Login\Guard::wait_text( $hit['until'] ) );
		}
		if ( '' === trim( $answer ) ) {
			return new \WP_Error( 'alastor_code', __( 'Enter the code.', 'alastor' ) );
		}
		$result = \Alastor\Login\TwoFactor::verify( $user->ID, sanitize_text_field( $answer ) );
		if ( is_wp_error( $result ) ) {
			$login && \Alastor\Login\Guard::count( $user->user_login, 'alastor_code', 'other' );
			return $result;
		}
		return true;
	}

	/** True when the answer was wrong, not when it was empty or could not be checked at the moment. */
	public static function counts( \WP_Error $error, string $answer ): bool {
		return '' !== trim( $answer ) && in_array( $error->get_error_code(), [ 'alastor_password', 'alastor_code' ], true );
	}
}
