<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

defined( 'ABSPATH' ) || exit;

/**
 * Ways back in for the owner: a one-time link by email, "wp alastor unlock" and
 * ALASTOR_DISABLE. Blocking modules must ask bypass() and protects_ip() first and
 * listen to the action alastor_unlock.
 */
final class Recovery {

	private const LINKS  = 'alastor_recovery_'; // One option for each link, so using one leaves the others alone.
	private const MAX    = 5;
	private const OWNERS = 'alastor_owner_ips';
	private const COOKIE = 'alastor_recovery';
	private const LINK   = 30 * MINUTE_IN_SECONDS;
	private const PASS   = 30 * MINUTE_IN_SECONDS;
	private const OWNER  = 12 * HOUR_IN_SECONDS;

	public static function hooks(): void {
		add_action( 'admin_init', [ self::class, 'note_owner' ] );
		add_action( 'wp_logout', [ self::class, 'forget_owner' ] );
	}

	/** Page where the owner asks for the link. Put it on every block page. */
	public static function url(): string {
		return add_query_arg( 'alastor_recovery', '1', site_url( 'wp-login.php', 'login' ) );
	}

	/** True when this browser used a recovery link in the last 30 minutes. It lifts blocks, not the password or 2FA. */
	public static function bypass(): bool {
		$parts = explode( '|', (string) wp_unslash( $_COOKIE[ self::COOKIE ] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		return 3 === count( $parts ) && (int) $parts[1] > time() && hash_equals( Crypto::hmac( $parts[0] . '|' . $parts[1], 'recovery' ), $parts[2] );
	}

	/** True for addresses from which an administrator is logged in. They are never blocked automatically. */
	public static function protects_ip( string $ip ): bool {
		$list = get_option( self::OWNERS, [] );
		return is_array( $list ) && isset( $list[ $ip ] ) && $list[ $ip ] > time() - self::OWNER;
	}

	public static function note_owner(): void {
		$ip = Ip::client();
		if ( '' === $ip || wp_doing_cron() || ! current_user_can( Plugin::CAP ) ) {
			return;
		}
		$list = get_option( self::OWNERS, [] );
		$list = array_filter( is_array( $list ) ? $list : [], static fn( $t ) => $t > time() - self::OWNER );
		if ( ( $list[ $ip ] ?? 0 ) < time() - 10 * MINUTE_IN_SECONDS ) {
			$list[ $ip ] = time();
			arsort( $list );
			update_option( self::OWNERS, array_slice( $list, 0, 50, true ), true );
		}
	}

	public static function forget_owner(): void {
		$list = get_option( self::OWNERS, [] );
		$ip   = Ip::client();
		if ( is_array( $list ) && isset( $list[ $ip ] ) ) {
			unset( $list[ $ip ] );
			update_option( self::OWNERS, $list, true );
		}
	}

	/** Lifts lockouts and blocks. An empty IP address means all of them. */
	public static function unlock( string $ip = '', string $source = 'admin', int $user_id = 0 ): void {
		do_action( 'alastor_unlock', [ 'ip' => $ip, 'all' => '' === $ip, 'user_id' => $user_id, 'source' => $source ] );
		Audit::log( 'recovery.unlocked', '' === $ip ? 'all' : $ip, 'success', [ 'source' => $source ], 'notice' );
	}

	/** New one-time link for a user, valid for 30 minutes. The newest five links of a user work side by side. */
	public static function create_link( int $user_id ): string {
		$mine = self::links( $user_id );
		foreach ( array_slice( $mine, self::MAX - 1 ) as $old ) {
			delete_option( self::option( $old['hash'] ) );
		}
		$key  = bin2hex( random_bytes( 32 ) );
		$hash = hash( 'sha256', $key );
		update_option( self::option( $hash ), [ 'hash' => $hash, 'user' => $user_id, 'until' => time() + self::LINK ], false );
		return add_query_arg( 'alastor_key', $key, self::url() );
	}

	/** Makes every open link useless. */
	public static function forget_links(): void {
		foreach ( self::links() as $link ) {
			delete_option( self::option( $link['hash'] ) );
		}
	}

	/** Valid links, newest first, of one user or of all. Expired ones are removed. */
	private static function links( ?int $user_id = null ): array {
		global $wpdb;
		$out = [];
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( "SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name LIKE %s ORDER BY option_id DESC LIMIT 500", $wpdb->esc_like( self::LINKS ) . '%' ), ARRAY_A ) as $row ) {
			$link = maybe_unserialize( $row['option_value'] );
			if ( ! is_array( $link ) || ! isset( $link['hash'], $link['user'], $link['until'] ) || $link['until'] < time() ) {
				delete_option( $row['option_name'] );
			} elseif ( null === $user_id || $user_id === (int) $link['user'] ) {
				$out[] = $link;
			}
		}
		return $out;
	}

	private static function option( string $hash ): string {
		return self::LINKS . substr( $hash, 0, 40 );
	}

	/** Uses a link up. Returns the user, or 0 when the link is not valid. */
	private static function take( string $key ): int {
		$hash = hash( 'sha256', $key );
		$data = get_option( self::option( $hash ), [] );
		// The row is deleted first, so the same link cannot work twice.
		$ok   = is_array( $data ) && isset( $data['hash'] ) && hash_equals( $data['hash'], $hash ) && delete_option( self::option( $hash ) ) && $data['until'] >= time();
		return $ok && user_can( (int) $data['user'], Plugin::CAP ) ? (int) $data['user'] : 0;
	}

	/** Answers the recovery page. Runs before every module. */
	public static function handle(): void {
		if ( ! isset( $_GET['alastor_recovery'] ) || 'cli' === PHP_SAPI ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- A person who is locked out has no nonce; the secret key is the proof.
			return;
		}
		$post = 'POST' === ( $_SERVER['REQUEST_METHOD'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$key  = (string) wp_unslash( $_GET['alastor_key'] ?? '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- A person who is locked out has no nonce; the secret key is the proof. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		if ( '' !== $key && $post ) {
			self::use_link( $key );
			return; // Loading goes on; the redirect follows on alastor_loaded.
		}
		if ( '' !== $key ) {
			self::page( __( 'Unlock access', 'alastor' ), __( 'This lifts ALASTOR blocks for this browser and your current IP address for 30 minutes. You still log in with your password.', 'alastor' ), '<button>' . esc_html__( 'Unlock and go to login', 'alastor' ) . '</button>' );
		}
		if ( $post ) {
			self::send_link( sanitize_email( (string) wp_unslash( $_POST['email'] ?? '' ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- A person who is locked out has no nonce; the secret key is the proof.
			self::page( __( 'Check your email', 'alastor' ), __( 'If the address belongs to an administrator of this site, a link is on its way. It works once and for 30 minutes. If nothing arrives, add define( \'ALASTOR_DISABLE\', true ); to wp-config.php.', 'alastor' ), '' );
		}
		self::page( __( 'Locked out?', 'alastor' ), __( 'Enter the email address of your administrator account. ALASTOR sends a one-time link that lifts the block.', 'alastor' ), '<label for="e">' . esc_html__( 'Email address', 'alastor' ) . '</label><input id="e" type="email" name="email" required autocomplete="email"><button>' . esc_html__( 'Send link', 'alastor' ) . '</button>' );
	}

	private static function use_link( string $key ): void {
		$user = self::take( $key );
		if ( ! $user ) {
			Audit::log( 'recovery.link', 'login', 'denied', [], 'warning' );
			self::page( __( 'This link no longer works', 'alastor' ), __( 'It was used already or is older than 30 minutes. Ask for a new one.', 'alastor' ), '<a href="' . esc_url( self::url() ) . '">' . esc_html__( 'Send a new link', 'alastor' ) . '</a>', 410 );
		}
		$until = time() + self::PASS;
		// Listeners must exist before the unlock, so it waits until all modules have started.
		add_action( 'alastor_loaded', static function () use ( $user, $until ): void {
			self::unlock( Ip::client(), 'recovery_link', $user );
			Audit::log( 'recovery.used', 'user:' . $user, 'success', [ 'login' => get_userdata( $user )->user_login ?? '' ], 'warning' );
			setcookie( self::COOKIE, "$user|$until|" . Crypto::hmac( "$user|$until", 'recovery' ), [ 'expires' => $until, 'path' => COOKIEPATH ?: '/', 'secure' => is_ssl(), 'httponly' => true, 'samesite' => 'Lax' ] );
			wp_safe_redirect( site_url( 'wp-login.php', 'login' ) );
			exit;
		} );
		$_COOKIE[ self::COOKIE ] = "$user|$until|" . Crypto::hmac( "$user|$until", 'recovery' );
	}

	private static function send_link( string $email ): void {
		$ip    = Ip::client();
		$mine  = 'alastor_rl_' . md5( $ip );
		$count = (int) get_transient( $mine );
		if ( $count >= 3 ) {
			return;
		}
		set_transient( $mine, $count + 1, HOUR_IN_SECONDS );
		// The answer goes out first, so its speed does not tell whether the address belongs to an administrator.
		register_shutdown_function( static function () use ( $email, $ip ): void {
			if ( function_exists( 'fastcgi_finish_request' ) ) {
				fastcgi_finish_request();
			} elseif ( function_exists( 'litespeed_finish_request' ) ) {
				litespeed_finish_request();
			}
			Plugin::guard( 'recovery mail', static fn() => self::mail_link( $email, $ip ), null );
		} );
	}

	/**
	 * There is no limit for the whole site: strangers could use it up and keep the owner out. An
	 * account that already has five valid links gets no more mail, and those five keep working.
	 */
	private static function mail_link( string $email, string $ip ): void {
		$user = is_email( $email ) ? get_user_by( 'email', $email ) : false;
		$ok   = $user && user_can( $user, Plugin::CAP );
		if ( $ok && count( self::links( $user->ID ) ) >= self::MAX ) {
			return;
		}
		if ( $ok ) {
			$link = self::create_link( $user->ID );
			/* translators: %s: site address. */
			$text = sprintf( __( 'Somebody asked to lift the ALASTOR block on %s for your account.', 'alastor' ), home_url() ) . "\n\n" . $link . "\n\n"
				/* translators: %s: IP address. */
				. sprintf( __( 'The link works once and for 30 minutes. The request came from %s. If it was not you, ignore this message; nothing changes.', 'alastor' ), $ip );
			/* translators: %s: site host. */
			$ok = wp_mail( $user->user_email, sprintf( __( 'Your recovery link for %s', 'alastor' ), wp_parse_url( home_url(), PHP_URL_HOST ) ), $text );
		}
		Audit::log( 'recovery.requested', 'login', $ok ? 'success' : 'denied', [], 'notice' );
	}

	private static function page( string $title, string $text, string $form, int $status = 200 ): never {
		status_header( $status );
		nocache_headers();
		Host::no_cache();
		header( 'Content-Type: text/html; charset=utf-8' );
		header( 'Referrer-Policy: no-referrer' );
		header( 'X-Robots-Tag: noindex' );
		header( 'X-Frame-Options: DENY' );
		header( "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'" );
		echo '<!doctype html><html lang="' . esc_attr( str_replace( '_', '-', get_locale() ) ) . '"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>' . esc_html( $title ) . '</title><style>'
			. 'body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0b0c;color:#ece9e4;font:16px/1.55 system-ui,sans-serif}main{width:min(400px,100% - 40px);border-top:1px solid #e8a552;padding-top:28px}h1{font-size:24px;line-height:1.25;margin:0 0 10px;font-weight:600}p{color:#a19d96;margin:0 0 24px;overflow-wrap:anywhere}label{display:block;margin-bottom:6px;font-size:14px}input,button{box-sizing:border-box;width:100%;min-height:44px;border-radius:6px;font:inherit;padding:0 14px}input{background:#131315;border:1px solid #57575e;color:inherit;margin-bottom:14px}button{background:#ece9e4;color:#0b0b0c;border:0;font-weight:600;cursor:pointer}a{color:#e8a552}:focus-visible{outline:2px solid #e8a552;outline-offset:2px}'
			. '</style><main><h1>' . esc_html( $title ) . '</h1><p>' . esc_html( $text ) . '</p><form method="post">' . $form . '</form></main></html>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $form is built above from escaped text.
		exit;
	}
}
