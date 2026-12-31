<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Login;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Alerts;
use Alastor\Core\Audit;
use Alastor\Core\Host;
use Alastor\Core\Ip;
use Alastor\Core\Plugin;
use Alastor\Core\Recovery;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Decides about every sign-in: the login page, other login forms, XML-RPC and
 * application passwords.
 */
final class Guard {

	private const WARNED = '_alastor_guess_told';

	private static bool $signon = false;
	private static int $app     = 0;
	private static string $why  = '';
	private static ?array $hit  = null;
	/** How the second step was passed; written to the log with the sign-in. */
	public static string $method = 'password';

	public static function hooks(): void {
		add_filter( 'secure_signon_cookie', static function ( $secure ) {
			self::$signon = true;
			return $secure;
		} );
		add_action( 'application_password_did_authenticate', static function ( $user ): void {
			self::$app = (int) $user->ID;
		} );
		add_action( 'application_password_failed_authentication', [ self::class, 'app_failed' ] );
		add_action( 'wp_authenticate_application_password_errors', [ self::class, 'app_allowed' ], 10, 2 );
		add_filter( 'authenticate', [ self::class, 'decide' ], PHP_INT_MAX, 3 );
		add_action( 'wp_login_failed', [ self::class, 'failed' ], 1, 2 );
		add_action( 'wp_login', [ self::class, 'signed_in' ], 1, 2 );
		add_action( 'login_init', [ self::class, 'page' ], 1 );
		add_filter( 'lostpassword_errors', [ self::class, 'lost_password' ], PHP_INT_MAX, 2 );
		add_filter( 'shake_error_codes', static fn( $codes ) => [ ...(array) $codes, 'alastor_locked', 'alastor_wait' ] );
		add_filter( 'xmlrpc_enabled', static fn( $on ) => 'off' === Settings::get( 'login.xmlrpc' ) ? false : $on );
		add_action( 'alastor_unlock', [ Store::class, 'unlock' ] );
	}

	/** The lock or delay that applies to an address now. */
	public static function blocked( string $ip ): ?array {
		if ( '' === $ip || ! Settings::get( 'login.limit' ) || Recovery::bypass() || self::is_ours() || Module::shared_address() || Ip::in_any( $ip, (array) Settings::get( 'login.allow_ips', [] ) ) ) {
			return null;
		}
		$row = Store::row( 'ip', Store::ip_subject( $ip ) );
		if ( ! $row ) {
			return null;
		}
		if ( $row['locked_until'] > time() && ! Recovery::protects_ip( $ip ) ) {
			return $row + [ 'why' => 'alastor_locked', 'until' => $row['locked_until'] ];
		}
		return $row['wait_until'] > time() ? $row + [ 'why' => 'alastor_wait', 'until' => $row['wait_until'] ] : null;
	}

	/** Last word on a sign-in, after WordPress and other plugins. */
	public static function decide( $user, $name, $password ) {
		$name      = (string) $name;
		self::$why = '';
		self::$hit = null;
		$form      = self::$signon;
		self::$signon = false;
		if ( '' === $name || '' === (string) $password ) {
			return $user; // An empty form, or the check of an existing session.
		}
		$hit = self::blocked( Ip::client() );
		if ( $hit ) {
			return self::refuse( $hit['why'], self::wait_text( $hit['until'] ), $hit );
		}
		if ( $form && ! Captcha::passed() ) {
			return self::refuse( 'alastor_captcha', __( 'The CAPTCHA was not solved. Try again.', 'alastor' ) );
		}

		[ $subject, $account ] = Store::user_subject( $name );
		$lock = Settings::get( 'login.limit' ) && ! Recovery::bypass() ? Store::row( 'user', $subject ) : null;
		if ( $lock && $lock['locked_until'] > time() && ! ( $account && self::known_place( $account ) ) ) {
			return self::refuse( 'alastor_locked_user', self::wait_text( $lock['locked_until'] ), $lock );
		}

		if ( ! $user instanceof \WP_User ) {
			$code      = is_wp_error( $user ) ? (string) $user->get_error_code() : 'incorrect_password';
			self::$why = $code;
			// One text and one code for all three, so the answer does not tell which accounts exist.
			if ( Settings::get( 'login.generic' ) && in_array( $code, [ 'invalid_username', 'invalid_email', 'incorrect_password' ], true ) ) {
				return new \WP_Error( 'incorrect_password', __( 'The username or the password is not correct.', 'alastor' ) . ' <a href="' . esc_url( wp_lostpassword_url() ) . '">' . __( 'Lost your password?', 'alastor' ) . '</a>' );
			}
			return $user;
		}

		if ( self::$app === $user->ID ) {
			return $user; // An application password: made for programs, without a second step.
		}
		if ( self::xmlrpc() && 'app_only' === Settings::get( 'login.xmlrpc' ) ) {
			return self::refuse( 'alastor_xmlrpc', __( 'Use an application password for this program.', 'alastor' ) );
		}
		$step = TwoFactor::next_step( $user );
		if ( '' === $step ) {
			return $user;
		}
		if ( ! $form || wp_doing_ajax() || self::xmlrpc() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || 'cli' === PHP_SAPI ) {
			return self::refuse( 'alastor_two_step', __( 'This account uses two-step login. Sign in on the login page, or use an application password for a program.', 'alastor' ) );
		}
		Passwords::check_on_login( $user, (string) $password );
		Screens::begin( $user, $step ); // Redirects to the second step.
	}

	/** Records a failed sign-in and counts it. */
	public static function failed( $name, $error = null ): void {
		$code = '' !== self::$why ? self::$why : ( is_wp_error( $error ) ? (string) $error->get_error_code() : 'incorrect_password' );
		self::count( (string) $name, $code, self::xmlrpc() ? 'xmlrpc' : ( 'wp-login.php' === ( $GLOBALS['pagenow'] ?? '' ) ? 'form' : 'other' ) );
	}

	/** Used for passwords, second steps and password confirmations. */
	public static function count( string $name, string $code, string $channel ): void {
		[ $subject, $user ] = Store::user_subject( $name );
		$shown = Store::shown_name( $name, $user );
		if ( self::$hit ) {
			if ( Store::refused( self::$hit['id'] ) ) {
				Store::log( $shown, $user->ID ?? 0, 'blocked', $code, $channel );
			}
			return;
		}
		// None of these says that a password was wrong.
		if ( self::is_ours() || in_array( $code, [ 'alastor_captcha', 'alastor_two_step', 'alastor_xmlrpc', 'alastor_geo_blocked', 'alastor_geo_wait', 'alastor_lockdown', 'alastor_waiting' ], true ) ) {
			Store::log( $shown, $user->ID ?? 0, 'blocked', $code, $channel );
			return;
		}
		Store::log( $shown, $user->ID ?? 0, 'failed', $code, $channel );
		if ( ! Settings::get( 'login.limit' ) ) {
			return;
		}
		$ip   = Ip::client();
		$rule = [ 'window' => MINUTE_IN_SECONDS * (int) Settings::get( 'login.window' ), 'lock' => MINUTE_IN_SECONDS * (int) Settings::get( 'login.lock' ) ];
		// Behind a proxy that is not set up, everybody has the same address. Then only the limit per account counts.
		if ( '' !== $ip && ! Module::shared_address() && ! Ip::in_any( $ip, (array) Settings::get( 'login.allow_ips', [] ) ) ) {
			$row = Store::fail( 'ip', Store::ip_subject( $ip ), $rule + [
				'limit'      => (int) Settings::get( 'login.ip_fails' ),
				'delay'      => (bool) Settings::get( 'login.delay' ),
				'never_lock' => Recovery::protects_ip( $ip ) || Recovery::bypass(),
			] );
			if ( $row['new_lock'] ) {
				Audit::log( 'login.locked', $ip, 'blocked', [ 'kind' => 'address', 'until' => $row['locked_until'], 'channel' => $channel ], 'notice' );
				if ( $user && Store::failures( $user->ID ) >= Alerts::GUESSES ) { // The address may have tried many names, and this one only once.
					self::warn( $user );
				}
			}
		}
		if ( 'app' === $channel || in_array( $code, [ 'alastor_code', 'alastor_geo_code' ], true ) ) {
			return; // Codes have their own limit per account; a program with an old key must not lock its user.
		}
		$row = Store::fail( 'user', $subject, $rule + [ 'limit' => (int) Settings::get( 'login.user_fails' ), 'label' => $shown, 'user_id' => $user->ID ?? 0 ] );
		if ( $row['new_lock'] ) {
			Audit::log( 'login.locked', $shown, 'blocked', [ 'kind' => 'account', 'until' => $row['locked_until'], 'account_exists' => (bool) $user ], $user ? 'warning' : 'notice' );
			self::warn( $user );
		}
	}

	/** Somebody keeps guessing the password of an administrator. Bots do that all the time, so once a week for each account is enough. */
	private static function warn( ?\WP_User $user ): void {
		if ( ! $user || ! user_can( $user, Plugin::CAP ) || (int) get_user_meta( $user->ID, self::WARNED, true ) > time() - WEEK_IN_SECONDS ) {
			return;
		}
		update_user_meta( $user->ID, self::WARNED, time() );
		Audit::log( 'login.admin_guessing', $user->user_login, 'blocked', [ 'user_id' => $user->ID, 'failed' => Store::failures( $user->ID ), 'two_step' => TwoFactor::active( $user->ID ) ], 'warning' );
	}

	public static function signed_in( $login, $user = null ): void {
		$user = $user instanceof \WP_User ? $user : get_user_by( 'login', (string) $login );
		if ( ! $user ) {
			return;
		}
		if ( 'password' === self::$method && TwoFactor::active( $user->ID ) && Devices::trusted( $user ) ) {
			self::$method = 'trusted_device';
		}
		$wrong = Store::failures( $user->ID );
		Store::log( $user->user_login, $user->ID, 'success', self::$method, 'form' );
		Store::clear( 'user', 'user:' . $user->ID );
		Devices::signed_in( $user, $wrong );
		if ( isset( $_POST['pwd'] ) && is_string( $_POST['pwd'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
			Passwords::check_on_login( $user, (string) wp_unslash( $_POST['pwd'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		}
	}

	public static function app_failed( $error ): void {
		// WordPress also tries an application password when an ordinary one was sent by XML-RPC; that is counted once, by failed().
		if ( self::xmlrpc() ) {
			return;
		}
		$name = (string) wp_unslash( $_SERVER['PHP_AUTH_USER'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		if ( '' !== $name ) {
			self::$hit = self::blocked( Ip::client() );
			self::count( $name, is_wp_error( $error ) ? (string) $error->get_error_code() : 'incorrect_password', 'app' );
			self::$hit = null;
		}
	}

	/** An address that is locked cannot use an application password either. */
	public static function app_allowed( $errors, $user ): void {
		$hit = self::blocked( Ip::client() );
		if ( $hit && 'alastor_locked' === $hit['why'] ) {
			$errors->add( 'alastor_locked', self::wait_text( $hit['until'] ), [ 'status' => 429 ] );
		}
	}

	/** A locked address gets a short page with the way back in, before any password is checked. */
	public static function page(): void {
		$action = sanitize_key( (string) ( $_REQUEST['action'] ?? 'login' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
		if ( is_user_logged_in() || in_array( $action, [ 'postpass', 'logout', 'confirmaction', 'jetpack-sso' ], true ) ) {
			return; // The sign-in with WordPress.com asks for no password here. A password from a locked address is still refused.
		}
		$hit = self::blocked( Ip::client() );
		if ( ! $hit || 'alastor_locked' !== $hit['why'] ) {
			return;
		}
		if ( Store::refused( $hit['id'] ) ) {
			Store::log( '', 0, 'blocked', 'alastor_locked', 'form' );
		}
		Host::no_cache();
		status_header( 429 );
		header( 'Retry-After: ' . max( 1, $hit['until'] - time() ) );
		Screens::head( __( 'Sign-in paused', 'alastor' ) );
		echo '<div class="al-card"><h2>' . esc_html__( 'Sign-in is paused for your address', 'alastor' ) . '</h2><p>' . esc_html( self::wait_text( $hit['until'] ) ) . '</p><p><a href="' . esc_url( Recovery::url() ) . '">' . esc_html__( 'I am the administrator and need to get in now', 'alastor' ) . '</a></p></div>';
		login_footer();
		exit;
	}

	/** The "lost password" form gives the same answer for unknown accounts. */
	public static function lost_password( $errors, $user = false ) {
		if ( Settings::get( 'login.generic' ) && 'wp-login.php' === ( $GLOBALS['pagenow'] ?? '' ) && ! $user && is_wp_error( $errors ) && ! array_diff( $errors->get_error_codes(), [ 'invalidcombo', 'invalid_email', 'invalid_username' ] ) ) {
			wp_safe_redirect( add_query_arg( 'checkemail', 'confirm', wp_login_url() ) );
			exit;
		}
		return $errors;
	}

	/** Compares the password of a signed-in user before a change, with the same limits as a sign-in. */
	public static function confirm_password( \WP_User $user, string $password ): true|\WP_Error {
		$hit = self::blocked( Ip::client() );
		if ( $hit ) {
			return new \WP_Error( $hit['why'], self::wait_text( $hit['until'] ) );
		}
		// The forms of WordPress store and compare a password with slashes before quotes; here the text comes without them.
		$right = static fn( string $text ): bool => wp_check_password( $text, $user->user_pass, $user->ID );
		$forms = wp_slash( $password );
		if ( '' === $password || ! ( $right( $password ) || ( $forms !== $password && $right( $forms ) ) ) ) {
			if ( '' !== $password ) {
				self::count( $user->user_login, 'incorrect_password', 'other' );
			}
			return new \WP_Error( 'alastor_password', __( 'The password is not correct.', 'alastor' ) );
		}
		return true;
	}

	public static function wait_text( int $until ): string {
		$left = max( 1, $until - time() );
		if ( $left < 90 ) {
			/* translators: %d: number of seconds. */
			return sprintf( _n( 'Too many failed attempts. Try again in %d second.', 'Too many failed attempts. Try again in %d seconds.', $left, 'alastor' ), $left );
		}
		/* translators: %s: a duration, such as "20 mins". */
		return sprintf( __( 'Too many failed attempts. Try again in %s.', 'alastor' ), human_time_diff( time(), $until ) );
	}

	/** A lock on an account never applies where its owner is known, so an attacker cannot shut the owner out. */
	public static function known_place( \WP_User $user ): bool {
		global $wpdb;
		$ip = Ip::client();
		return Recovery::protects_ip( $ip ) || null !== Devices::recognise( $user )
			|| (bool) $wpdb->get_var( $wpdb->prepare( 'SELECT 1 FROM ' . \Alastor\Core\Db::table( 'login_log' ) . " WHERE user_id = %d AND ip = %s AND result = 'success' AND created_at > %d LIMIT 1", $user->ID, $ip, time() - 30 * DAY_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** ALASTOR opens the login page to see whether it works. The mark fits no POST, so it never covers a sign-in. */
	private static function is_ours(): bool {
		return ! empty( $_SERVER['HTTP_X_ALASTOR_CHECK'] ) && class_exists( \Alastor\Hardening\Probe::class ) && \Alastor\Hardening\Probe::is_own_request();
	}

	private static function refuse( string $why, string $text, ?array $hit = null ): \WP_Error {
		self::$why = $why;
		self::$hit = $hit;
		return new \WP_Error( 'alastor_locked_user' === $why ? 'alastor_locked' : $why, $text );
	}

	private static function xmlrpc(): bool {
		return defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST;
	}
}
