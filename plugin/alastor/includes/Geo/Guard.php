<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Geo;

use Alastor\Core\Host;
use Alastor\Core\Ip;
use Alastor\Core\Plugin;
use Alastor\Core\Recovery;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Decides about a request by its address. Country rules are read here; address
 * lists add their matches through the filter alastor_geo_matches. When something
 * goes wrong the request is let through.
 *
 * A match: kind (country|list), source, area (site|paths|login), action
 * (block|challenge), enforce (bool), country, label, credit [text, url].
 */
final class Guard {

	/** wp-login.php pages that visitors need and that are not a sign-in. */
	private const OPEN_LOGIN = [ 'logout', 'postpass', 'confirmaction' ];

	/** User agents of large search engines. The names are claims; nothing is verified by them. */
	private const ENGINES = '/\b(Googlebot|Googlebot-Image|Google-InspectionTool|Storebot-Google|bingbot|DuckDuckBot|Applebot|YandexBot|Baiduspider|Yeti|SeznamBot)\b/i';

	public static function hooks(): void {
		add_action( 'init', [ self::class, 'on_request' ], -999 );
		add_filter( 'authenticate', [ self::class, 'on_sign_in' ], 90, 2 );
		add_action( 'wp_authenticate_application_password_errors', [ self::class, 'on_app_password' ], 10, 2 );
		add_action( 'login_form', [ Challenge::class, 'field' ] );
	}

	/** Every page, before other plugins start to answer. */
	public static function on_request(): void {
		if ( 'cli' === PHP_SAPI || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}
		$block = Plugin::guard( 'geo request', static fn() => self::check_request( Ip::client() ), null );
		if ( $block ) {
			self::refuse( $block, Ip::client() );
		}
		$set = Settings::section( 'geo' );
		if ( 'block' === $set['mode'] && 'none' !== $set['paths']['policy'] && self::path_hits( self::path(), $set['paths']['paths'] ) ) {
			Host::no_cache(); // A copy kept for this visitor would also be sent to countries the rule refuses.
		}
	}

	/** The match that refuses the current request, or null. Matches are recorded. */
	public static function check_request( string $ip ): ?array {
		$areas = [ 'site', 'paths' ];
		$login = self::is_login_page();
		$sent  = 'POST' === ( $_SERVER['REQUEST_METHOD'] ?? '' ) && in_array( $_REQUEST['action'] ?? 'login', [ '', 'login' ], true ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.NonceVerification.Recommended -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret. Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
		if ( $login && ! $sent ) {
			$areas[] = 'login'; // The forms. A sent password is checked in on_sign_in().
		}
		// A challenge belongs to the sign-in, not to the page with the form.
		$found = array_filter( self::matches( $ip, $areas, self::path() ), static fn( $m ) => 'block' === $m['action'] );
		// The slower questions are asked only about the few addresses that match.
		if ( ! $found || self::exempt( $ip ) || ( ! $login && self::claims_engine( $ip ) ) ) {
			return null;
		}
		return self::settle( $found, $ip );
	}

	/** Runs after WordPress checked the password. Also covers XML-RPC and forms of other plugins. */
	public static function on_sign_in( mixed $user, mixed $name ): mixed {
		if ( '' === (string) $name ) {
			return $user;
		}
		return Plugin::guard( 'geo sign-in', static function () use ( $user ) {
			$ip = Ip::client();
			$found = self::matches( $ip, [ 'login' ] );
			$hit   = $found && ! self::exempt( $ip ) ? self::settle( $found, $ip, $user instanceof \WP_User ) : null;
			if ( ! $hit ) {
				return $user;
			}
			if ( 'block' === $hit['action'] ) {
				return new \WP_Error( 'alastor_geo_blocked', esc_html( self::sentence( $hit, true ) ) . ' <a href="' . esc_url( Recovery::url() ) . '">' . esc_html__( 'Administrator and locked out?', 'alastor' ) . '</a>' );
			}
			return $user instanceof \WP_User ? Challenge::ask( $user, $ip ) : $user;
		}, $user );
	}

	/** Application passwords cannot answer a question, so a challenge refuses them too. */
	public static function on_app_password( \WP_Error $error, \WP_User $user ): void {
		Plugin::guard( 'geo app password', static function () use ( $error, $user ): void {
			$ip = Ip::client();
			$found = self::matches( $ip, [ 'login' ] );
			$hit   = $found && ! self::exempt( $ip ) ? self::settle( $found, $ip ) : null;
			if ( $hit && ( 'block' === $hit['action'] || ! Challenge::passed( $user, $ip ) ) ) {
				$error->add( 'alastor_geo_blocked', 'block' === $hit['action'] ? self::sentence( $hit, true ) : __( 'Sign in once on the login page from this address, then use the application password again.', 'alastor' ), [ 'status' => 403 ] );
			}
		}, null );
	}

	/** True when nobody may block this address: owner, recovery link, always-allowed list, this server. */
	public static function exempt( string $ip ): bool {
		return '' === $ip
			|| Plugin::firewall_disabled()
			|| ! Ip::is_public( $ip )
			|| Ip::normalize( (string) ( $_SERVER['SERVER_ADDR'] ?? '' ) ) === $ip // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			|| Recovery::bypass()
			|| Recovery::protects_ip( $ip )
			|| self::allowed( $ip )
			|| current_user_can( Plugin::CAP );
	}

	/** The owner's list, the allowlist of the firewall, and lists of other modules through alastor_ip_allowlisted. */
	public static function allowed( string $ip ): bool {
		return Ip::in_any( $ip, (array) Settings::get( 'geo.allow', [] ) )
			|| ( class_exists( \Alastor\Firewall\Lists::class ) && 'allow' === \Alastor\Firewall\Lists::find( $ip ) )
			|| (bool) apply_filters( 'alastor_ip_allowlisted', false, $ip );
	}

	/** @return array[] All matches for the address, whether they are enforced or not. */
	public static function matches( string $ip, array $areas, string $path = '' ): array {
		$set   = Settings::section( 'geo' );
		$found = [];
		$rules = array_filter( $areas, static fn( $a ) => 'none' !== $set[ $a ]['policy'] );
		if ( 'off' !== $set['mode'] && $rules && Data::ready() ) {
			$country = Data::country( $ip );
			foreach ( '' === $country ? [] : $rules as $area ) {
				if ( self::rule_hits( $set[ $area ], $country ) && ( 'paths' !== $area || self::path_hits( $path, $set['paths']['paths'] ) ) ) {
					$found[] = [
						'kind'    => 'country',
						'source'  => 'country',
						'area'    => $area,
						'action'  => 'login' === $area ? $set['login']['action'] : 'block',
						'enforce' => 'block' === $set['mode'],
						'country' => $country,
						'label'   => Countries::name( $country ),
						'credit'  => [ 'IP Geolocation by DB-IP', 'https://db-ip.com' ],
					];
				}
			}
		}
		return (array) apply_filters( 'alastor_geo_matches', $found, $ip, $areas );
	}

	public static function rule_hits( array $rule, string $country ): bool {
		return match ( $rule['policy'] ?? 'none' ) {
			'block' => in_array( $country, $rule['countries'], true ),
			'only'  => (bool) $rule['countries'] && ! in_array( $country, $rule['countries'], true ),
			default => false,
		};
	}

	/** Patterns: "/shop" covers the page and everything below it; "*" stands for any text. */
	public static function path_hits( string $path, array $patterns ): bool {
		foreach ( $patterns as $pattern ) {
			$regex = str_replace( '\*', '.*', preg_quote( rtrim( strtolower( $pattern ), '/' ), '~' ) );
			if ( preg_match( '~^' . $regex . '(/|$)~u', $path ) ) {
				return true;
			}
		}
		return false;
	}

	/** Records matches and returns the one that counts: a block before a challenge. */
	private static function settle( array $found, string $ip, bool $challenge_counts = true ): ?array {
		$result = null;
		foreach ( $found as $m ) {
			if ( 'challenge' === $m['action'] && ! $challenge_counts ) {
				continue; // The password was wrong; nobody is asked for a code.
			}
			$word = $m['enforce'] ? [ 'block' => 'blocked', 'challenge' => 'challenged' ] : [ 'block' => 'would_block', 'challenge' => 'would_challenge' ];
			Log::add( $m, $word[ $m['action'] ], $ip, 'login' === $m['area'] ? 'wp-login.php' : self::path() );
			if ( $m['enforce'] && ( ! $result || 'block' === $m['action'] ) ) {
				$result = $m;
			}
		}
		return $result;
	}

	/** Path of the request below the site address, decoded, in lower case, without the query. */
	public static function path(): string {
		$path = (string) wp_parse_url( 'http://x' . '/' . ltrim( (string) wp_unslash( $_SERVER['REQUEST_URI'] ?? '/' ), '/' ), PHP_URL_PATH ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$path = mb_strtolower( mb_scrub( rawurldecode( $path ) ) );
		$path = (string) preg_replace( '~/(\./)*/*~', '/', $path );
		$home = mb_strtolower( rtrim( (string) wp_parse_url( home_url(), PHP_URL_PATH ), '/' ) );
		if ( '' !== $home && ( $path === $home || str_starts_with( $path, $home . '/' ) ) ) {
			$path = substr( $path, strlen( $home ) );
		}
		$path = (string) preg_replace( '~^/index\.php(?=/|$)~', '', $path );
		return '' === $path ? '/' : $path;
	}

	private static function is_login_page(): bool {
		$file = basename( (string) ( $_SERVER['SCRIPT_NAME'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		// The login module can move the login page to another address.
		return ( 'wp-login.php' === $file || 'wp-login.php' === ( $GLOBALS['pagenow'] ?? '' ) ) && ! in_array( (string) wp_unslash( $_REQUEST['action'] ?? '' ), self::OPEN_LOGIN, true ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
	}

	/**
	 * A visit that says it is a search engine is let through on pages. Checking the
	 * claim means asking DNS about the address, and this module sends no address
	 * anywhere. If the firewall has checked it, its stored answer counts.
	 */
	private static function claims_engine( string $ip ): bool {
		$agent = substr( (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ), 0, 500 ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$claim = in_array( $_SERVER['REQUEST_METHOD'] ?? '', [ 'GET', 'HEAD' ], true ) && preg_match( self::ENGINES, $agent );
		if ( ! $claim ) {
			return false;
		}
		$known = class_exists( \Alastor\Firewall\Bots::class ) ? \Alastor\Firewall\Bots::claimed( $agent ) : null;
		$real  = ! $known || 'fake' !== \Alastor\Firewall\Bots::known( $ip, (string) $known['name'] );
		return (bool) apply_filters( 'alastor_search_engine', $real, $ip, $agent );
	}

	/** One sentence for the visitor. */
	public static function sentence( array $m, bool $login ): string {
		if ( 'country' === $m['kind'] ) {
			return $login ? __( 'Signing in is not possible from your region.', 'alastor' ) : __( 'This page is not available in your region.', 'alastor' );
		}
		return $login ? __( 'Signing in is not possible from your network address.', 'alastor' ) : __( 'This page is not available from your network address.', 'alastor' );
	}

	/** Answers the request and ends it. */
	private static function refuse( array $m, string $ip ): never {
		do_action( 'alastor_geo_refused', $m, $ip );
		Host::no_cache();
		$text   = self::sentence( $m, 'login' === $m['area'] );
		$credit = $m['credit'] ?? null;
		status_header( 403 );
		nocache_headers();
		header( 'X-Robots-Tag: noindex' );
		$prefix = '/' . trim( rest_get_url_prefix(), '/' ) . '/';
		if ( wp_doing_ajax() || isset( $_GET['rest_route'] ) || str_starts_with( self::path() . '/', $prefix ) || defined( 'XMLRPC_REQUEST' ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
			header( 'Content-Type: application/json; charset=utf-8' );
			echo wp_json_encode( [ 'code' => 'alastor_geo_blocked', 'message' => $text, 'data' => [ 'status' => 403 ] ] + ( $credit ? [ 'credit' => implode( ', ', $credit ) ] : [] ) );
			exit;
		}
		header( 'Content-Type: text/html; charset=utf-8' );
		header( "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'" );
		echo self::page( $m, $text, $ip ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in page().
		exit;
	}

	/** The page a refused visitor sees. */
	public static function page( array $m, string $text, string $ip ): string {
		$credit = $m['credit'] ?? null;
		$why    = 'country' === $m['kind']
			? __( 'The owner of this site limits visits by country. The country was worked out from your network address and can be wrong, for example when you use a VPN.', 'alastor' )
			/* translators: %s: name of the list. */
			: sprintf( __( 'Your network address is on a list this site uses: %s. A listed address can belong to somebody who did nothing wrong.', 'alastor' ), $m['label'] );
		return '<!doctype html><html lang="' . esc_attr( str_replace( '_', '-', get_locale() ) ) . '"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta name="robots" content="noindex"><title>' . esc_html( $text ) . '</title><style>'
			. ':root{color-scheme:light dark;--b:#f3f2f0;--t:#17171a;--d:#63605b;--l:#dcdad6}@media(prefers-color-scheme:dark){:root{--b:#0b0b0c;--t:#ece9e4;--d:#a19d96;--l:#2a2a2e}}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--b);color:var(--t);font:16px/1.55 system-ui,sans-serif}main{width:min(460px,100% - 40px);padding:32px 0}h1{font-size:24px;line-height:1.25;margin:0 0 12px;font-weight:600}p{margin:0 0 16px;color:var(--d);overflow-wrap:anywhere}footer{border-top:1px solid var(--l);margin-top:24px;padding-top:16px;font-size:14px;color:var(--d)}footer p{margin:0 0 6px}a{color:inherit}a:focus-visible{outline:2px solid;outline-offset:2px}'
			. '</style><main><h1>' . esc_html( $text ) . '</h1><p>' . esc_html( $why ) . '</p><p>'
			/* translators: %s: IP address. */
			. esc_html( sprintf( __( 'Your address: %s', 'alastor' ), $ip ) ) . '</p><footer><p><a href="' . esc_url( Recovery::url() ) . '">' . esc_html__( 'Administrator of this site and locked out?', 'alastor' ) . '</a></p>'
			. ( $credit ? '<p><a href="' . esc_url( $credit[1] ) . '">' . esc_html( $credit[0] ) . '</a></p>' : '' ) . '</footer></main></html>';
	}
}
