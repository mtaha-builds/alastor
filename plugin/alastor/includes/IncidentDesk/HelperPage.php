<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\IncidentDesk;

defined( 'ABSPATH' ) || exit;

/**
 * The only page a helper can open. It is made here from a few database rows, has no
 * scripts and no outside files, and does not touch the WordPress login.
 */
final class HelperPage {

	public const QUERY  = 'alastor_helper';
	public const COOKIE = 'alastor_helper';

	public static function hooks(): void {
		if ( isset( $_GET[ self::QUERY ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- The form has its own key, which is checked before anything is saved.
			// Early, so that no theme, cache or "coming soon" page answers first.
			add_action( 'init', [ self::class, 'handle' ], 1 );
		}
	}

	/**
	 * True when this request is an answer from the form of a helper who is signed in and may answer. The firewall
	 * then does not compare the text, because it can hold a code sample. It is stored as text and never run.
	 */
	public static function answers(): bool {
		$text = static fn( mixed $v ): string => is_string( $v ) ? wp_unslash( $v ) : '';
		// phpcs:disable -- the form has its own key, which is checked here.
		if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) || 'ticket' !== $text( $_GET[ self::QUERY ] ?? '' ) || ! is_string( $_POST['text'] ?? null ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret. The form has its own key, which is checked before anything is saved.
			return false;
		}
		$i  = Invites::by_session( $text( $_COOKIE[ self::COOKIE ] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$ok = $i && (bool) $i['may_answer'] && hash_equals( Invites::form_key( $i ), $text( $_POST['key'] ?? '' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- The form has its own key, which is checked before anything is saved. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		// phpcs:enable
		return $ok;
	}

	public static function handle(): never {
		$text = static fn( mixed $v ) => is_string( $v ) ? $v : '';
		$post = [];
		foreach ( [ 'code', 'key', 'text', 'leave' ] as $name ) {
			if ( isset( $_POST[ $name ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- The form has its own key, which is checked before anything is saved.
				$post[ $name ] = $text( wp_unslash( $_POST[ $name ] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The form has its own key. The text can hold a code sample, so it is stored as text and escaped where it is shown.
			}
		}
		$a    = self::respond( (string) ( $_SERVER['REQUEST_METHOD'] ?? 'GET' ), $text( wp_unslash( $_GET[ self::QUERY ] ?? '' ) ), $post, $text( wp_unslash( $_COOKIE[ self::COOKIE ] ?? '' ) ) ); // phpcs:ignore
		if ( ! defined( 'DONOTCACHEPAGE' ) ) {
			define( 'DONOTCACHEPAGE', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- The name that cache plugins look for.
		}
		status_header( $a['status'] );
		nocache_headers();
		header( 'Cache-Control: no-store, private' );
		header( 'Content-Type: text/html; charset=utf-8' );
		header( 'Referrer-Policy: no-referrer' );
		header( 'X-Robots-Tag: noindex, nofollow' );
		header( 'X-Frame-Options: DENY' );
		header( 'X-Content-Type-Options: nosniff' );
		header( "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'" );
		if ( null !== $a['cookie'] ) {
			setcookie( self::COOKIE, $a['cookie'], [ 'expires' => '' === $a['cookie'] ? 1 : 0, 'path' => COOKIEPATH ?: '/', 'domain' => (string) COOKIE_DOMAIN, 'secure' => is_ssl(), 'httponly' => true, 'samesite' => 'Lax' ] );
		}
		if ( '' !== $a['to'] ) {
			header( 'Location: ' . self::url( $a['to'] ), true, 303 );
			exit;
		}
		echo $a['html']; // phpcs:ignore -- built below from escaped text.
		exit;
	}

	/** @return array{status:int,html:string,cookie:?string,to:string} "to" is the next page after a form. */
	public static function respond( string $method, string $page, array $post, string $cookie ): array {
		$post_sent = 'POST' === $method;
		if ( in_array( $page, [ 'ticket', 'sent', 'case' ], true ) ) {
			$i = Invites::by_session( $cookie );
			if ( ! $i ) {
				return self::over();
			}
			if ( ! $post_sent ) {
				if ( 'case' === $page ) {
					Invites::visit( $i, 'case' );
					return self::answer( 200, Invites::case_html( (int) $i['id'] ) );
				}
				if ( 'ticket' === $page ) {
					Invites::visit( $i, 'ticket' );
				}
				return self::answer( 200, self::ticket( $i, 'sent' === $page ) );
			}
			if ( ! hash_equals( Invites::form_key( $i ), $post['key'] ?? '' ) ) {
				return self::answer( 403, self::ticket( $i, false, __( 'The form is too old. Send it again.', 'alastor' ), $post['text'] ?? '' ) );
			}
			if ( isset( $post['leave'] ) ) {
				Invites::visit( $i, 'left' );
				Invites::leave( $i );
				return self::answer( 200, self::page( __( 'You are signed out', 'alastor' ), '<p>' . esc_html__( 'With the link and the code you can come back until the invitation ends.', 'alastor' ) . '</p>' ), '' );
			}
			$done = Invites::answer( $i, $post['text'] ?? '' );
			return is_wp_error( $done ) ? self::answer( 400, self::ticket( $i, false, $done->get_error_message(), $post['text'] ?? '' ) ) : self::answer( 303, '', null, 'sent' );
		}
		$i = Invites::by_token( $page );
		if ( ! $i ) {
			return self::over();
		}
		$error = '';
		if ( $post_sent ) {
			$session = Invites::enter( $i, $post['code'] ?? '' );
			if ( null !== $session ) {
				return self::answer( 303, '', $session, 'ticket' );
			}
			if ( ! Invites::by_token( $page ) ) {
				return self::over();
			}
			$error = __( 'This code is not right. After ten wrong codes the invitation ends.', 'alastor' );
		} else {
			Invites::visit( $i, 'link' );
		}
		return self::answer( $error ? 403 : 200, self::page( __( 'Help with a website', 'alastor' ),
			/* translators: %s: site address. */
			'<p>' . esc_html( sprintf( __( 'The owner of %s asks for your help. Enter the code that you received separately.', 'alastor' ), home_url( '/' ) ) ) . '</p>'
			. self::error( $error )
			. '<form method="post" action="' . esc_url( self::url( $page ) ) . '"><label for="code">' . esc_html__( 'Code', 'alastor' ) . '</label><input id="code" name="code" required autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="12" autofocus><button>' . esc_html__( 'Continue', 'alastor' ) . '</button></form>'
			. '<p class="dim">' . esc_html__( 'Every visit is recorded for the owner with the time, your IP address and your browser. The page sets one cookie, which ends when you close the browser.', 'alastor' ) . '</p>', true ) );
	}

	private static function ticket( array $i, bool $sent, string $error = '', string $text = '' ): string {
		$t    = Tickets::row( (int) $i['ticket_id'] );
		$talk = array_reverse( History::of( (int) $i['ticket_id'], [ 'message', 'answer' ], (int) $i['id'], 200 ) );
		$key  = '<input type="hidden" name="key" value="' . esc_attr( Invites::form_key( $i ) ) . '">';
		$at   = esc_url( self::url( 'ticket' ) );
		/* translators: 1: name of the helper, 2: site address, 3: date and time. */
		$body = '<p>' . esc_html( sprintf( __( 'Signed in as %1$s, for %2$s, until %3$s.', 'alastor' ), $i['name'], home_url( '/' ), wp_date( 'Y-m-d H:i T', (int) $i['expires_at'] ) ) ) . '</p>'
			. ( $sent ? '<p class="note" role="status">' . esc_html__( 'Your answer was saved. The owner is told by email if mail works on this site.', 'alastor' ) . '</p>' : '' )
			. '<p><a class="button" href="' . esc_url( self::url( 'case' ) ) . '">' . esc_html__( 'Read the case file', 'alastor' ) . '</a></p>'
			. '<h2>' . esc_html__( 'Conversation', 'alastor' ) . '</h2>';
		foreach ( $talk as $h ) {
			$body .= '<article><p class="dim">' . esc_html( ( 'answer' === $h['kind'] ? $i['name'] : __( 'Owner', 'alastor' ) ) . ', ' . wp_date( 'Y-m-d H:i T', $h['created_at'] ) ) . '</p><pre>' . esc_html( $h['detail'] ) . '</pre></article>';
		}
		$body .= $talk ? '' : '<p class="dim">' . esc_html__( 'No messages yet.', 'alastor' ) . '</p>';
		if ( $i['may_answer'] ) {
			$body .= '<h2>' . esc_html__( 'Your answer', 'alastor' ) . '</h2>' . self::error( $error )
				. '<form method="post" action="' . $at . '">' . $key . '<label for="text">' . esc_html__( 'Text, up to 8,000 characters', 'alastor' ) . '</label><textarea id="text" name="text" rows="9" maxlength="8000" required>' . esc_textarea( $text ) . '</textarea><button>' . esc_html__( 'Send answer', 'alastor' ) . '</button></form>'
				. '<p class="dim">' . esc_html__( 'Do not send passwords. You cannot change anything on the site from here.', 'alastor' ) . '</p>';
		}
		$body .= '<form method="post" action="' . $at . '">' . $key . '<button class="quiet" name="leave" value="1">' . esc_html__( 'Sign out', 'alastor' ) . '</button></form>';
		return self::page( (string) $t['title'], $body );
	}

	/** The same answer for a wrong, an ended and an unknown link. */
	private static function over(): array {
		return self::answer( 404, self::page( __( 'This link does not work', 'alastor' ), '<p>' . esc_html__( 'It is wrong, it has ended, or you have been signed out. Open the link from the invitation again, or ask the person who sent it.', 'alastor' ) . '</p>', true ), '' );
	}

	private static function answer( int $status, string $html, ?string $cookie = null, string $to = '' ): array {
		return [ 'status' => $status, 'html' => $html, 'cookie' => $cookie, 'to' => $to ];
	}

	private static function error( string $text ): string {
		return '' === $text ? '' : '<p class="note" role="alert">' . esc_html( $text ) . '</p>';
	}

	public static function url( string $page ): string {
		return home_url( '/?' . self::QUERY . '=' . rawurlencode( $page ) );
	}

	/** @param string $body Escaped HTML. */
	private static function page( string $title, string $body, bool $small = false ): string {
		return '<!doctype html><html lang="' . esc_attr( str_replace( '_', '-', get_locale() ) ) . '"' . ( is_rtl() ? ' dir="rtl"' : '' ) . '><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>' . esc_html( $title ) . '</title><style>'
			. ':root{color-scheme:light dark;--bg:#f3f2f0;--on:#fff;--text:#17171a;--dim:#63605b;--line:#dcdad6;--edge:#8b8780}@media(prefers-color-scheme:dark){:root{--bg:#0b0b0c;--on:#131315;--text:#ece9e4;--dim:#a19d96;--line:#2a2a2e;--edge:#6b6b73}}'
			. '*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:16px/1.55 system-ui,sans-serif}main{width:min(' . ( $small ? '440px' : '720px' ) . ',100% - 40px);margin:0 auto;padding:48px 0}h1{font-size:26px;line-height:1.25;margin:0 0 12px;font-weight:600;overflow-wrap:anywhere}h2{font-size:18px;margin:36px 0 12px;font-weight:600}p{margin:0 0 16px;overflow-wrap:anywhere}.dim{color:var(--dim);font-size:14px}.note{padding:12px 14px;border:1px solid var(--edge);border-radius:6px}'
			. 'article{padding:14px 0;border-top:1px solid var(--line)}article p{margin:0 0 6px}pre{margin:0;font:14px/1.6 ui-monospace,Consolas,Menlo,monospace;white-space:pre-wrap;overflow-wrap:anywhere}form{margin:0 0 20px}label{display:block;margin-bottom:6px;font-size:14px}input:not([type=hidden]),textarea{display:block;width:100%;padding:10px 12px;margin-bottom:12px;background:var(--on);color:inherit;border:1px solid var(--edge);border-radius:6px;font:inherit}'
			. 'button,.button{display:inline-flex;align-items:center;min-height:44px;padding:0 18px;background:var(--text);color:var(--bg);border:1px solid var(--text);border-radius:6px;font:inherit;font-weight:600;text-decoration:none;cursor:pointer}.quiet{background:none;color:var(--text);border-color:var(--edge);font-weight:400}:focus-visible{outline:2px solid var(--text);outline-offset:2px}'
			. '</style></head><body><main><h1>' . esc_html( $title ) . '</h1>' . $body . '</main></body></html>';
	}
}
