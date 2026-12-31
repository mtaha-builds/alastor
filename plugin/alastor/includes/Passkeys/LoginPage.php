<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Passkeys;

use Alastor\Core\Audit;

defined( 'ABSPATH' ) || exit;

/** The button on wp-login.php and the two requests behind it. */
final class LoginPage {

	private const COOKIE = 'alastor_passkey';

	public static function hooks(): void {
		add_action( 'login_enqueue_scripts', [ self::class, 'style' ] );
		add_action( 'login_form', [ self::class, 'button' ], 90 );
		add_action( 'login_form_alastor_passkey_options', [ self::class, 'options' ] );
		add_action( 'login_form_alastor_passkey', [ self::class, 'finish' ] );
	}

	public static function style(): void {
		if ( Ceremony::ready() && Store::any() ) {
			wp_add_inline_style( 'login', '.alastor-passkey{clear:both;margin:0 0 16px}.alastor-passkey .button{width:100%;margin:0}.alastor-passkey [role=alert]:not(:empty){margin:8px 0 0}' );
		}
	}

	/** Shown when at least one passkey exists. The script reveals it in browsers that know passkeys. */
	public static function button(): void {
		if ( ! Ceremony::ready() || ! Store::any() ) {
			return;
		}
		Module::script( [
			'options' => site_url( 'wp-login.php?action=alastor_passkey_options', 'login_post' ),
			'finish'  => site_url( 'wp-login.php?action=alastor_passkey', 'login_post' ),
		] );
		echo '<div class="alastor-passkey" id="alastor-passkey" hidden><button type="button" class="button button-large">' . esc_html__( 'Sign in with a passkey', 'alastor' ) . '</button><p role="alert"></p></div>';
	}

	public static function options(): void {
		nocache_headers();
		if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) || ! Ceremony::ready() ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Only compared.
			wp_send_json( [ 'message' => __( 'Passkeys are not available here. Use your password.', 'alastor' ) ], 404 );
		}
		$browser = self::browser();
		if ( '' === $browser ) {
			$browser = bin2hex( random_bytes( 32 ) );
		}
		self::cookie( $browser, time() + Store::TTL );
		$answer = Ceremony::login_options( $browser );
		if ( is_wp_error( $answer ) ) {
			wp_send_json( [ 'message' => $answer->get_error_message() ], (int) ( $answer->get_error_data()['status'] ?? 400 ) );
		}
		wp_send_json( $answer );
	}

	public static function finish(): void {
		nocache_headers();
		if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) || ! Ceremony::ready() ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			wp_safe_redirect( wp_login_url() );
			exit;
		}
		$in = [];
		foreach ( [ 'id', 'client', 'auth', 'signature', 'handle' ] as $key ) {
			$in[ $key ] = wp_unslash( $_POST[ 'alastor_pk_' . $key ] ?? '' ); // phpcs:ignore -- the signature is the proof; every value is checked strictly.
		}
		$user = Ceremony::login( self::browser(), $in );
		if ( is_wp_error( $user ) ) {
			self::refused( $user );
		}
		self::cookie( '', time() - DAY_IN_SECONDS );
		if ( class_exists( \Alastor\Login\Guard::class ) ) {
			\Alastor\Login\Guard::$method = 'passkey';
		}
		wp_set_auth_cookie( $user->ID, ! empty( $_POST['rememberme'] ) ); // phpcs:ignore
		wp_set_current_user( $user->ID );
		Audit::log( 'passkey.signed_in', $user->user_login, 'success', [ 'user_id' => $user->ID ], 'info', $user );
		do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- The action of WordPress itself, so that other plugins see this sign-in too.

		if ( isset( $_POST['interim-login'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- This is the login itself: the signature of the passkey is the proof.
			$GLOBALS['interim_login'] = 'success'; // phpcs:ignore -- WordPress closes its sign-in window when it sees this.
			login_header( '', '<p class="message">' . esc_html__( 'You are signed in.', 'alastor' ) . '</p>' );
			echo '</div></body></html>';
			exit;
		}
		$ask = is_string( $_POST['redirect_to'] ?? null ) ? (string) wp_unslash( $_POST['redirect_to'] ) : ''; // phpcs:ignore -- checked by wp_safe_redirect().
		$to  = (string) apply_filters( 'login_redirect', '' !== $ask ? $ask : admin_url(), $ask, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- The filter of WordPress itself.
		if ( ( '' === $to || 'wp-admin/' === $to || admin_url() === $to ) && ! $user->has_cap( 'edit_posts' ) ) {
			$to = $user->has_cap( 'read' ) ? admin_url( 'profile.php' ) : home_url();
		}
		wp_safe_redirect( '' !== $to ? $to : admin_url() );
		exit;
	}

	private static function refused( \WP_Error $error ): never {
		status_header( 403 );
		$back = wp_login_url( is_string( $_POST['redirect_to'] ?? null ) ? esc_url_raw( wp_unslash( $_POST['redirect_to'] ) ) : '' ); // phpcs:ignore
		if ( isset( $_POST['interim-login'] ) ) { // phpcs:ignore
			$back = add_query_arg( 'interim-login', '1', $back );
		}
		login_header( __( 'Sign in with a passkey', 'alastor' ), '', $error );
		echo '<p><a class="button button-primary button-large" style="float:none" href="' . esc_url( $back ) . '">' . esc_html__( 'Back to sign-in', 'alastor' ) . '</a></p>';
		login_footer();
		exit;
	}

	/** Random value of this browser; a challenge works only in the browser that asked for it. */
	private static function browser(): string {
		$value = $_COOKIE[ self::COOKIE ] ?? ''; // phpcs:ignore
		return is_string( $value ) && preg_match( '/\A[0-9a-f]{64}\z/', $value ) ? $value : '';
	}

	private static function cookie( string $value, int $expires ): void {
		if ( ! headers_sent() ) {
			setcookie( self::COOKIE, $value, [ 'expires' => $expires, 'path' => SITECOOKIEPATH ?: '/', 'secure' => is_ssl(), 'httponly' => true, 'samesite' => 'Strict' ] );
		}
	}
}
