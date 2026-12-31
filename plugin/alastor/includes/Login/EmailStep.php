<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Login;

use Alastor\Core\Audit;
use Alastor\Core\Crypto;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * A one-time code by email as the second step, for people without an authenticator app. It is weaker than an
 * app: whoever reads the mailbox can also reset the password. It is switched on only with a code that arrived,
 * so mail is known to work, and it comes with the same recovery codes as the app.
 */
final class EmailStep {

	public const META     = '_alastor_2fa_email';
	public const LIFE     = 10 * MINUTE_IN_SECONDS;
	public const SENDS    = 3;
	public const PAUSE    = MINUTE_IN_SECONDS;
	private const TRIES   = 6;
	private const ACCOUNT = 6;
	private const WINDOW  = 30 * MINUTE_IN_SECONDS;

	public static function enabled( int $user_id ): bool {
		return '' !== (string) get_user_meta( $user_id, self::META, true );
	}

	/** True when the owner lets this person choose the code by email. People who have it already keep it. */
	public static function offered( \WP_User $user ): bool {
		return match ( Settings::get( 'login.email_step', 'off' ) ) {
			'all'    => true,
			'others' => ! user_can( $user, 'manage_options' ) && ! user_can( $user, \Alastor\Core\Plugin::CAP ),
			default  => false,
		};
	}

	/**
	 * Sends a new code. The result is the state to keep: a keyed hash of the code, never the code.
	 *
	 * @param string $bind Ties the code to one browser: a code from another sign-in does not fit here.
	 * @return array{code:string,code_until:int,sent:int,sent_at:int,problem:string}
	 */
	public static function send( \WP_User $user, array $state, string $bind ): array {
		$state = [ 'problem' => '' ] + $state + [ 'code' => '', 'code_until' => 0, 'sent' => 0, 'sent_at' => 0 ];
		if ( $state['sent'] >= self::SENDS || $state['sent_at'] > time() - self::PAUSE ) {
			$state['problem'] = $state['sent'] >= self::SENDS ? 'sends' : 'pause';
			return $state;
		}
		// Somebody who knows the password could use up the messages. The owner's own devices have a count of their own.
		$subject = 'user:' . $user->ID . ( Guard::known_place( $user ) ? ':known' : '' );
		$count   = Store::fail( 'mail', $subject, [ 'limit' => self::ACCOUNT, 'window' => self::WINDOW, 'lock' => 0, 'never_lock' => true, 'user_id' => $user->ID ] );
		if ( $count['fails'] > self::ACCOUNT ) {
			$state['problem'] = 'limit';
			return $state;
		}
		$code = str_pad( (string) random_int( 0, 99999999 ), 8, '0', STR_PAD_LEFT );
		/* translators: %s: site host. */
		$subject = sprintf( __( 'Your sign-in code for %s', 'alastor' ), wp_parse_url( home_url(), PHP_URL_HOST ) );
		$text    = sprintf(
			/* translators: 1: code, 2: site address, 3: IP address. */
			__( "Your code: %1\$s\n\nSomebody entered the password of your account at %2\$s, from the address %3\$s. The code works once and for 10 minutes. Enter it only on that site, and give it to nobody.\n\nIf it was not you, change your password now.", 'alastor' ),
			implode( ' ', str_split( $code, 4 ) ), home_url(), \Alastor\Core\Ip::client()
		);
		if ( ! wp_mail( $user->user_email, $subject, $text ) ) {
			Audit::log( 'login.code_not_sent', $user->user_login, 'failed', [ 'user_id' => $user->ID, 'result' => 'sign-in needs a recovery code' ], 'warning' );
			$state['problem'] = 'mail';
			return $state;
		}
		return [ 'code' => self::hash( $code, $bind ), 'code_until' => time() + self::LIFE, 'sent' => $state['sent'] + 1, 'sent_at' => time() ] + $state;
	}

	/** Checks a code from the email or a recovery code. Returns 'email_code' or 'recovery_code'. */
	public static function check( \WP_User $user, array $state, string $bind, string $input, bool $recovery = true ): string|\WP_Error {
		$input = strtolower( (string) preg_replace( '/[\s-]+/', '', $input ) );
		if ( $recovery && preg_match( '/^[a-z2-7]{16}$/', $input ) ) {
			return TwoFactor::verify( $user->ID, $input );
		}
		// Counted before the comparison, in one statement, so many guesses at the same moment gain nothing.
		$tries = Store::fail( 'ecode', substr( hash( 'sha256', $bind ), 0, 40 ), [ 'limit' => self::TRIES, 'window' => HOUR_IN_SECONDS, 'lock' => 0, 'never_lock' => true, 'user_id' => $user->ID ] );
		if ( $tries['fails'] > self::TRIES ) {
			return new \WP_Error( 'alastor_code', __( 'Too many wrong codes. Enter your password again.', 'alastor' ) );
		}
		if ( '' === ( $state['code'] ?? '' ) || $state['code_until'] < time() ) {
			return new \WP_Error( 'alastor_code', __( 'This code is too old. Ask for a new one.', 'alastor' ) );
		}
		if ( ! hash_equals( $state['code'], self::hash( $input, $bind ) ) ) {
			return new \WP_Error( 'alastor_code', __( 'The code is not correct. Use the newest email.', 'alastor' ) );
		}
		return 'email_code';
	}

	/** Switches it on after a correct code. Returns the recovery codes, which are shown once. */
	public static function enable( \WP_User $user, array $state, string $bind, string $input ): array|\WP_Error {
		$right = self::check( $user, $state, $bind, $input, false );
		if ( is_wp_error( $right ) ) {
			return $right;
		}
		update_user_meta( $user->ID, self::META, time() );
		TwoFactor::started( $user->ID );
		Audit::log( 'twofactor.enabled', $user->user_login, 'success', [ 'user_id' => $user->ID, 'method' => 'email' ], 'notice' );
		return TwoFactor::new_codes( $user->ID, false );
	}

	/** What went wrong with the last message, in words. */
	public static function problem( string $id ): string {
		return match ( $id ) {
			'mail'  => __( 'This site could not send the email. Use a recovery code, or ask an administrator.', 'alastor' ),
			'limit' => __( 'Too many codes were sent to this account. Use a recovery code, or wait 30 minutes.', 'alastor' ),
			'sends' => __( 'No more codes for this sign-in. Enter your password again to get one.', 'alastor' ),
			'pause' => __( 'A code was sent less than a minute ago. Look in your mailbox, also under spam.', 'alastor' ),
			default => '',
		};
	}

	/** First letter and domain, enough to find the right mailbox. */
	public static function mask( string $email ): string {
		[ $name, $domain ] = array_pad( explode( '@', $email, 2 ), 2, '' );
		return mb_substr( $name, 0, 1 ) . '…@' . $domain;
	}

	private static function hash( string $code, string $bind ): string {
		return Crypto::hmac( $code . '|' . $bind, 'email_code' );
	}
}
