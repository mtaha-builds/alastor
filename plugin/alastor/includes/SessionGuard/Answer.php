<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SessionGuard;

use Alastor\Core\Audit;
use Alastor\Core\Recovery;

defined( 'ABSPATH' ) || exit;

/**
 * What the user sees: the page that asks for the password or code, and short
 * messages for scripts. The page works without JavaScript.
 */
final class Answer {

	public const ACTION = 'alastor_session';
	public const FIELD  = 'alastor_session_answer';
	private const NONCE = 'alastor_session_nonce';
	private const WHAT  = 'alastor_session_what';

	/** Forms larger than this are not carried through the question. */
	private const MAX_FIELDS = 500;
	private const MAX_BYTES  = 512 * KB_IN_BYTES;

	/** @var callable|null fn( string $type, mixed $content ): never. Takes the place of sending and ending, for tests. */
	public static $stop = null;

	/** Address of the page where a user can confirm without any reason, before starting work. */
	public static function url( string $back = '' ): string {
		$url = site_url( 'wp-login.php?action=' . self::ACTION, 'login' );
		return '' !== $back ? add_query_arg( 'redirect_to', rawurlencode( $back ), $url ) : $url;
	}

	/** The session is paused. Pages of the site stay open as for a visitor; everything else asks. */
	public static function paused( string $kind ): void {
		$text = __( 'This session is paused, because it suddenly looks different. Confirm that it is you.', 'alastor' );
		if ( 'front' === $kind ) {
			// The REST API works out the user again later. The login cookies must not count then either.
			remove_filter( 'determine_current_user', 'wp_validate_auth_cookie' );
			remove_filter( 'determine_current_user', 'wp_validate_logged_in_cookie', 20 );
			wp_set_current_user( 0 );
			defined( 'DONOTCACHEPAGE' ) || define( 'DONOTCACHEPAGE', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- The name that cache plugins look for.
			return;
		}
		if ( 'ajax' === $kind && 'heartbeat' === ( $_REQUEST['action'] ?? '' ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Check() verifies the nonce of this form before an answer counts. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			// WordPress then shows its own sign-in window over the page, and nothing that was typed is lost.
			self::send( 'json', [ 'body' => [ 'wp-auth-check' => false, 'server_time' => time() ], 'status' => 200 ] );
		}
		if ( 'admin' !== $kind ) {
			self::send( 'json', [ 'body' => self::message( $text, 'ajax' === $kind, true ), 'status' => 403 ] );
		}
		$post = 'POST' === ( $_SERVER['REQUEST_METHOD'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$back = $post ? (string) wp_get_raw_referer() : self::here();
		self::send( 'redirect', add_query_arg( $post ? [ 'lost' => '1' ] : [], self::url( $back ) ) );
	}

	/** Sentence for an action that waits for a confirmation. */
	private static function wanted( string $what ): string {
		/* translators: %s: an action, such as "Installing or activating a plugin or theme". */
		return sprintf( __( '%s needs a recent confirmation that it is you.', 'alastor' ), Actions::label( $what ) );
	}

	public static function rest_error( string $what ): \WP_Error {
		$body = self::message( self::wanted( $what ), false );
		return new \WP_Error( $body['code'], $body['message'], $body['data'] );
	}

	/** An action needs a recent confirmation. It was not carried out yet. */
	public static function hold( string $what, array $at ): void {
		$text = self::wanted( $what );
		$rest = defined( 'REST_REQUEST' ) && REST_REQUEST;
		if ( $rest || wp_doing_ajax() ) {
			self::send( 'json', [ 'body' => self::message( $text, ! $rest ), 'status' => 403 ] );
		}
		self::ask( $at, $what, null );
	}

	/** A form came back with an answer in it. When it is right, the original request goes on. */
	public static function take( array $at ): void {
		$answer = (string) ( is_string( $_POST[ self::FIELD ] ) ? wp_unslash( $_POST[ self::FIELD ] ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotValidated, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Check() verifies the nonce of this form before an answer counts. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$what   = sanitize_key( is_string( $_POST[ self::WHAT ] ?? null ) ? $_POST[ self::WHAT ] : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Check() verifies the nonce of this form before an answer counts.
		$error  = self::check( $at, $answer, $what );
		foreach ( [ self::FIELD, self::NONCE, self::WHAT ] as $name ) {
			unset( $_POST[ $name ], $_REQUEST[ $name ] );
		}
		if ( ! $error ) {
			return;
		}
		if ( wp_doing_ajax() || 'rest' === Guard::kind() ) {
			self::send( 'json', [ 'body' => self::message( $error->get_error_message(), wp_doing_ajax() ), 'status' => 403 ] );
		}
		self::ask( $at, $what, $error );
	}

	/** wp-login.php?action=alastor_session. */
	public static function login_page(): void {
		$back = isset( $_REQUEST['redirect_to'] ) && is_string( $_REQUEST['redirect_to'] ) ? (string) wp_unslash( $_REQUEST['redirect_to'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- checked by wp_safe_redirect().
		$at   = Guard::current();
		if ( ! $at ) {
			self::send( 'redirect', wp_login_url( $back ) );
			return;
		}
		$error = null;
		if ( isset( $_POST[ self::FIELD ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Check() verifies the nonce of this form before an answer counts.
			$error = self::check( $at, is_string( $_POST[ self::FIELD ] ) ? (string) wp_unslash( $_POST[ self::FIELD ] ) : '', '' ); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Check() verifies the nonce of this form before an answer counts. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			if ( ! $error ) {
				'' !== $back ? self::send( 'redirect', wp_validate_redirect( $back, admin_url() ) ) : self::send( 'done', self::done() );
				return;
			}
		}
		$row = Store::get( $at['id'] );
		self::send( 'html', self::page( $at, [
			'to'     => self::url(),
			'error'  => $error ? $error->get_error_message() : '',
			'text'   => $row && $row['paused_at']
				? __( 'This session suddenly looks different from the one you started: another browser, device or place. Confirm that it is you to go on. Your other sessions are not affected.', 'alastor' )
				/* translators: %d: number of minutes. */
				: sprintf( _n( 'After this, important changes are not questioned again for %d minute.', 'After this, important changes are not questioned again for %d minutes.', Actions::minutes(), 'alastor' ), Actions::minutes() ),
			'note'   => isset( $_GET['lost'] ) ? __( 'What you just sent was not saved. After confirming, go back and send it again.', 'alastor' ) : '', // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Check() verifies the nonce of this form before an answer counts.
			'hidden' => '' !== $back ? [ 'redirect_to' => $back ] : [],
			'cancel' => $row && $row['paused_at'] ? '' : wp_validate_redirect( $back, admin_url() ),
		] ) );
	}

	/** Null when the answer is right. Ends the session after too many wrong ones. */
	private static function check( array $at, string $answer, string $what ): ?\WP_Error {
		if ( ! wp_verify_nonce( is_string( $_POST[ self::NONCE ] ?? null ) ? sanitize_text_field( wp_unslash( $_POST[ self::NONCE ] ) ) : '', 'alastor_session' ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			return new \WP_Error( 'alastor_nonce', __( 'This page was open too long. Try again.', 'alastor' ) );
		}
		$result = Confirm::check( $at['user'], $answer );
		if ( true === $result ) {
			Guard::confirmed( $at, $what );
			return null;
		}
		if ( Confirm::counts( $result, $answer ) && Guard::wrong( $at, $what ) ) {
			self::send( 'redirect', wp_login_url() );
		}
		return $result;
	}

	/** Asks in place of the page that was requested, and carries its form along. */
	private static function ask( array $at, string $what, ?\WP_Error $error ): void {
		$fields = self::fields();
		$label  = Actions::label( $what );
		if ( null === $fields ) {
			// Files cannot be carried through a question, so the user confirms first and chooses the file again.
			self::send( 'html', self::page( $at, [
				'to'     => self::url(),
				'error'  => $error ? $error->get_error_message() : '',
				/* translators: %s: an action, such as "Installing a plugin or theme". */
				'text'   => sprintf( __( '%s needs a recent confirmation. This was not carried out yet.', 'alastor' ), $label ),
				'note'   => __( 'After confirming you return to the page before. Choose the file and send it again.', 'alastor' ),
				'hidden' => [ 'redirect_to' => (string) wp_get_raw_referer() ],
				'cancel' => wp_validate_redirect( (string) wp_get_raw_referer(), admin_url() ),
			] ) );
			return;
		}
		self::send( 'html', self::page( $at, [
			'to'     => self::here(),
			'error'  => $error ? $error->get_error_message() : '',
			/* translators: %s: an action, such as "Installing a plugin or theme". */
			'text'   => sprintf( __( '%s needs a recent confirmation. This was not carried out yet. After confirming, it goes on by itself.', 'alastor' ), $label ),
			'note'   => '',
			'hidden' => [ self::WHAT => $what ] + $fields,
			'cancel' => wp_validate_redirect( (string) wp_get_raw_referer(), admin_url() ),
		] ) );
	}

	/** The fields of the form that was sent, as names and texts, or null when they cannot be sent again. */
	private static function fields(): ?array {
		foreach ( $_FILES as $file ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Check() verifies the nonce of this form before an answer counts.
			if ( array_filter( (array) ( $file['name'] ?? '' ) ) ) {
				return null;
			}
		}
		$out  = [];
		$size = 0;
		$walk = static function ( array $list, string $prefix ) use ( &$walk, &$out, &$size ): void {
			foreach ( $list as $key => $value ) {
				$name = '' === $prefix ? (string) $key : $prefix . '[' . $key . ']';
				if ( is_array( $value ) ) {
					$walk( $value, $name );
				} else {
					$out[ $name ] = (string) $value;
					$size        += strlen( $name ) + strlen( (string) $value );
				}
			}
		};
		$walk( wp_unslash( $_POST ), '' ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- the original handler checks its own nonce afterwards.
		return count( $out ) > self::MAX_FIELDS || $size > self::MAX_BYTES ? null : $out;
	}

	/** Path and query of this request on this host. */
	private static function here(): string {
		return '/' . ltrim( (string) wp_unslash( $_SERVER['REQUEST_URI'] ?? '/' ), '/\\' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
	}

	/** Body for scripts. The names cover the plugin installer, the file editor and the REST API. */
	private static function message( string $text, bool $ajax, bool $paused = false ): array {
		$url  = self::url();
		$long = $text . ' ' . __( 'Open this address in a new tab, then try again:', 'alastor' ) . ' ' . $url;
		if ( ! $ajax ) {
			return [ 'code' => 'alastor_session_confirm', 'message' => $long, 'data' => [ 'status' => 403, 'url' => $url, 'paused' => $paused ] ];
		}
		return [ 'success' => false, 'data' => [
			'code'         => 'alastor_session_confirm',
			'message'      => $long,
			'errorCode'    => 'alastor_session_confirm',
			'errorMessage' => esc_html( $text ) . ' <a href="' . esc_url( $url ) . '" target="_blank" rel="noopener">' . esc_html__( 'Confirm in a new tab', 'alastor' ) . '</a>',
			'url'          => $url,
		] ];
	}

	/** @param array{to:string,error:string,text:string,note:string,hidden:array,cancel:string} $v */
	public static function page( array $at, array $v ): string {
		$code  = 'code' === Confirm::kind( $at['user'] );
		$e     = static fn( string $t ): string => htmlspecialchars( $t, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' );
		$form  = '';
		foreach ( $v['hidden'] as $name => $value ) {
			$form .= '<input type="hidden" name="' . $e( (string) $name ) . '" value="' . $e( $value ) . '">';
		}
		$form .= '<input type="hidden" name="' . self::NONCE . '" value="' . $e( wp_create_nonce( 'alastor_session' ) ) . '">';
		$form .= '<label for="a">' . $e( $code ? __( 'Code from your authenticator app, or a recovery code', 'alastor' ) : __( 'Your password', 'alastor' ) ) . '</label>';
		$form .= '<input id="a" name="' . self::FIELD . '" required autofocus ' . ( $code ? 'type="text" autocomplete="one-time-code" autocapitalize="off" spellcheck="false" maxlength="25"' : 'type="password" autocomplete="current-password"' ) . ( '' !== $v['error'] ? ' aria-invalid="true" aria-describedby="e"' : '' ) . '>';
		$again = wp_login_url( (string) ( $v['hidden']['redirect_to'] ?? '' ), true );
		return self::frame( __( 'Confirm that it is you', 'alastor' ), '<p>' . $e( $v['text'] ) . '</p>'
			. ( '' !== $v['note'] ? '<p>' . $e( $v['note'] ) . '</p>' : '' )
			/* translators: %s: user name. */
			. '<p>' . $e( sprintf( __( 'Signed in as %s', 'alastor' ), $at['user']->user_login ) ) . '</p>'
			. ( '' !== $v['error'] ? '<p class="e" id="e" role="alert">' . $e( wp_strip_all_tags( $v['error'] ) ) . '</p>' : '' )
			. '<form method="post" action="' . $e( esc_url_raw( $v['to'] ) ) . '">' . $form . '<button>' . $e( __( 'Confirm', 'alastor' ) ) . '</button></form><ul>'
			. ( '' !== $v['cancel'] ? '<li><a href="' . esc_url( $v['cancel'] ) . '">' . $e( __( 'Cancel and go back', 'alastor' ) ) . '</a></li>' : '' )
			. '<li><a href="' . esc_url( $again ) . '">' . $e( __( 'Sign in again instead, for example with a passkey', 'alastor' ) ) . '</a></li>'
			. '<li><a href="' . esc_url( Recovery::url() ) . '">' . $e( __( 'I manage this site and cannot get in', 'alastor' ) ) . '</a></li></ul>' );
	}

	/** Shown when the user confirmed in a tab of its own. */
	private static function done(): string {
		return self::frame( __( 'Confirmed', 'alastor' ), '<p>' . esc_html__( 'Close this tab, go back to the page before and try again. If your session was paused, reload that page first.', 'alastor' ) . '</p><ul><li><a href="' . esc_url( admin_url() ) . '">' . esc_html__( 'Open the dashboard', 'alastor' ) . '</a></li></ul>' );
	}

	/** @param string $body Escaped HTML. */
	private static function frame( string $title, string $body ): string {
		$e = static fn( string $t ): string => htmlspecialchars( $t, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' );
		return '<!doctype html><html lang="' . $e( str_replace( '_', '-', get_locale() ) ) . '"' . ( is_rtl() ? ' dir="rtl"' : '' ) . '><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta name="robots" content="noindex"><title>' . $e( $title ) . '</title><style>'
			. ':root{color-scheme:light dark;--b:#f3f2f0;--s:#fff;--t:#17171a;--d:#63605b;--l:#8a8780;--r:#a3231b}@media(prefers-color-scheme:dark){:root{--b:#0b0b0c;--s:#131315;--t:#ece9e4;--d:#a19d96;--l:#6d6d75;--r:#ff9a90}}'
			. 'body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--b);color:var(--t);font:16px/1.55 system-ui,sans-serif}main{width:min(420px,100% - 40px);padding:32px 0}h1{font-size:24px;line-height:1.25;margin:0 0 12px;font-weight:600}p{color:var(--d);margin:0 0 16px;overflow-wrap:anywhere}p.e{color:var(--r)}label{display:block;margin:20px 0 6px;font-size:14px}'
			. 'input:not([type=hidden]),button{box-sizing:border-box;width:100%;min-height:44px;border-radius:6px;font:inherit;padding:0 14px}input{background:var(--s);border:1px solid var(--l);color:inherit;margin-bottom:14px}button{background:var(--t);color:var(--b);border:0;font-weight:600;cursor:pointer}ul{list-style:none;margin:24px 0 0;padding:0;font-size:14px}li{margin-bottom:8px}a{color:inherit}:focus-visible{outline:2px solid;outline-offset:2px}'
			. '</style><main><h1>' . $e( $title ) . '</h1>' . $body . '</main></html>';
	}

	/** Sends the answer and ends the request. */
	private static function send( string $type, mixed $content ): void {
		if ( self::$stop ) {
			( self::$stop )( $type, $content );
			return;
		}
		nocache_headers();
		if ( 'redirect' === $type ) {
			wp_safe_redirect( $content );
			exit;
		}
		if ( ! headers_sent() ) {
			header( 'X-Robots-Tag: noindex' );
			header( 'Content-Type: ' . ( 'json' === $type ? 'application/json' : 'text/html' ) . '; charset=utf-8' );
			if ( 'json' !== $type ) {
				header( 'Referrer-Policy: same-origin' );
				header( 'X-Frame-Options: SAMEORIGIN' );
				header( "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'self'; base-uri 'none'" );
			}
		}
		status_header( match ( $type ) {
			'json'  => $content['status'],
			'done'  => 200,
			default => 403,
		} );
		echo 'json' === $type ? wp_json_encode( $content['body'] ) : $content; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- the page is escaped where it is built.
		exit;
	}
}
