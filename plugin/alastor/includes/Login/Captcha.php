<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Login;

use Alastor\Core\Audit;
use Alastor\Core\Http;
use Alastor\Core\Ip;
use Alastor\Core\Recovery;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * CAPTCHA on the login page with the owner's own Turnstile or hCaptcha keys.
 * Off by default, because the visitor's browser then contacts that company.
 */
final class Captcha {

	private const SERVICES = [
		'turnstile' => [ 'Cloudflare Turnstile', 'https://challenges.cloudflare.com/turnstile/v0/api.js', 'cf-turnstile', 'cf-turnstile-response', 'https://challenges.cloudflare.com/turnstile/v0/siteverify', [ 'challenges.cloudflare.com' ] ], // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- The owner turned this CAPTCHA service on; it works only with its own script. See readme.txt.
		'hcaptcha'  => [ 'hCaptcha', 'https://js.hcaptcha.com/1/api.js', 'h-captcha', 'h-captcha-response', 'https://api.hcaptcha.com/siteverify', [ 'js.hcaptcha.com', 'api.hcaptcha.com' ] ],
	];

	public static function hooks(): void {
		$s = self::service();
		if ( ! $s ) {
			return;
		}
		foreach ( $s[5] as $host ) {
			/* translators: %s: name of a service. */
			Http::allow( $host, sprintf( __( '%s on the login page', 'alastor' ), $s[0] ), 'login', __( 'The IP address and browser details of everybody who opens the login page', 'alastor' ) );
		}
		add_action( 'login_enqueue_scripts', static function () use ( $s ): void {
			if ( 'login' === self::action() && ! Recovery::bypass() ) {
				wp_enqueue_script( 'alastor-captcha', $s[1], [], null, [ 'strategy' => 'async' ] ); // phpcs:ignore WordPress.WP.EnqueuedResourceParameters.MissingVersion -- their address has no version.
			}
		} );
		add_action( 'login_form', static function () use ( $s ): void {
			if ( Recovery::bypass() ) {
				return;
			}
			echo '<div class="' . esc_attr( $s[2] ) . '" data-sitekey="' . esc_attr( (string) Settings::get( 'login.captcha_key' ) ) . '" data-size="' . ( 'turnstile' === Settings::get( 'login.captcha' ) ? 'flexible' : 'normal' ) . '" style="margin-bottom:16px"></div>';
			if ( 'hcaptcha' === Settings::get( 'login.captcha' ) ) {
				echo '<p style="margin-bottom:16px;font-size:12px">' . wp_kses( __( 'This site is protected by hCaptcha and its <a href="https://www.hcaptcha.com/privacy">Privacy Policy</a> and <a href="https://www.hcaptcha.com/terms">Terms of Service</a> apply.', 'alastor' ), [ 'a' => [ 'href' => [] ] ] ) . '</p>';
			}
		} );
	}

	/**
	 * True when the CAPTCHA was solved, is off, or cannot be checked. When the service is down or the keys are wrong
	 * the password and the limits still protect the login, and the owner is not shut out.
	 */
	public static function passed(): bool {
		$s = self::service();
		if ( ! $s || 'wp-login.php' !== ( $GLOBALS['pagenow'] ?? '' ) || Recovery::bypass() ) {
			return true;
		}
		$token  = isset( $_POST[ $s[3] ] ) && is_string( $_POST[ $s[3] ] ) ? (string) wp_unslash( $_POST[ $s[3] ] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		if ( '' === $token || strlen( $token ) > 8192 ) {
			return false;
		}
		$answer = Http::post( $s[4], http_build_query( [ 'secret' => (string) Settings::secret( 'login.captcha_secret' ), 'response' => $token, 'remoteip' => Ip::client() ] ), [ 'timeout' => 6, 'headers' => [ 'Content-Type' => 'application/x-www-form-urlencoded' ] ] );
		$codes  = is_wp_error( $answer ) ? [] : (array) ( $answer['json']['error-codes'] ?? [] );
		if ( is_wp_error( $answer ) || ! is_array( $answer['json'] ) || array_intersect( $codes, [ 'invalid-input-secret', 'missing-input-secret', 'sitekey-secret-mismatch', 'internal-error' ] ) ) {
			Audit::log( 'login.captcha_problem', $s[0], 'failed', [ 'error' => is_wp_error( $answer ) ? $answer->get_error_message() : implode( ', ', array_map( 'strval', $codes ) ) ], 'warning' );
			return true;
		}
		return ! empty( $answer['json']['success'] );
	}

	private static function service(): ?array {
		$s = self::SERVICES[ (string) Settings::get( 'login.captcha' ) ] ?? null;
		return $s && '' !== Settings::get( 'login.captcha_key' ) && '' !== (string) Settings::get( 'login.captcha_secret' ) ? $s : null;
	}

	private static function action(): string {
		return sanitize_key( (string) ( $_REQUEST['action'] ?? 'login' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
	}
}
