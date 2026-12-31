<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Hardening;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Crypto;

defined( 'ABSPATH' ) || exit;

/**
 * Opens pages of this site the way a visitor does. It accepts only the host
 * and port of this site, follows no redirects and reads a limited part.
 */
final class Probe {

	private const MARK = 'X-Alastor-Check';
	private const LIFE = 120;

	public const VISITOR = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

	/**
	 * @param array $opts agent, referrer, max (bytes, 65536), timeout (8), headers.
	 * @return array{status:int,headers:array<string,string>,body:string,error:string}
	 */
	public static function get( string $url, array $opts = [] ): array {
		$out = [ 'status' => 0, 'headers' => [], 'body' => '', 'error' => '' ];
		if ( ! self::own( $url ) ) {
			$out['error'] = 'not this site';
			return $out;
		}
		$a = wp_remote_get( $url, [
			'timeout'             => (float) ( $opts['timeout'] ?? 8 ),
			'redirection'         => 0,
			'sslverify'           => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- A name of WordPress itself, used the way WordPress does.
			'user-agent'          => $opts['agent'] ?? self::VISITOR,
			'headers'             => array_filter( [ 'Referer' => $opts['referrer'] ?? '', 'Accept' => 'text/html,*/*;q=0.8' ] ) + ( $opts['headers'] ?? [] ) + [ self::MARK => self::mark( $url ) ],
			'limit_response_size' => (int) ( $opts['max'] ?? 65536 ),
			'cookies'             => [],
		] );
		if ( is_wp_error( $a ) ) {
			$out['error'] = $a->get_error_message();
			return $out;
		}
		$headers = wp_remote_retrieve_headers( $a );
		foreach ( is_object( $headers ) ? $headers->getAll() : (array) $headers as $k => $v ) {
			$out['headers'][ strtolower( (string) $k ) ] = implode( ', ', array_map( 'strval', (array) $v ) );
		}
		$out['status'] = (int) wp_remote_retrieve_response_code( $a );
		$out['body']   = (string) wp_remote_retrieve_body( $a );
		return $out;
	}

	/**
	 * Opens several addresses at the same time, a few per round.
	 *
	 * @param array<int|string,string> $urls
	 * @return array<int|string,array{status:int,headers:array<string,string>,body:string,error:string}>
	 */
	public static function many( array $urls, array $opts = [], int $at_once = 6 ): array {
		$out = [];
		foreach ( array_chunk( $urls, $at_once, true ) as $part ) {
			$ask = [];
			foreach ( $part as $k => $url ) {
				$out[ $k ] = [ 'status' => 0, 'headers' => [], 'body' => '', 'error' => 'not this site' ];
				if ( self::own( $url ) ) {
					$ask[ $k ] = [ 'url' => $url, 'headers' => ( $opts['headers'] ?? [] ) + [ self::MARK => self::mark( $url ) ], 'data' => [], 'type' => 'GET' ];
				}
			}
			try {
				$got = $ask ? \WpOrg\Requests\Requests::request_multiple( $ask, [ 'timeout' => (float) ( $opts['timeout'] ?? 15 ), 'follow_redirects' => false, 'verify' => false, 'verifyname' => false, 'useragent' => self::VISITOR, 'max_bytes' => (int) ( $opts['max'] ?? 65536 ) ] ) : [];
			} catch ( \Throwable $e ) {
				$got = array_fill_keys( array_keys( $ask ), $e );
			}
			foreach ( $got as $k => $r ) {
				if ( ! $r instanceof \WpOrg\Requests\Response ) {
					$out[ $k ]['error'] = $r instanceof \Throwable ? $r->getMessage() : '';
					continue;
				}
				$out[ $k ] = [ 'status' => (int) $r->status_code, 'headers' => array_map( static fn( $v ) => implode( ', ', (array) $v ), $r->headers->getAll() ), 'body' => (string) $r->body, 'error' => '' ];
			}
		}
		return $out;
	}

	/**
	 * True for a request that ALASTOR on this server has just sent. Counters and blocks leave it out.
	 *
	 * The mark is no pass for strangers who see it, for example in the log of a proxy: it fits one address and
	 * GET only, ends after two minutes, and WordPress accepts it once. So it never covers a sign-in or a form.
	 */
	public static function is_own_request(): bool {
		static $seen = [];
		$mark = (string) ( $_SERVER['HTTP_X_ALASTOR_CHECK'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		if ( '' === $mark || 'GET' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) || ! preg_match( '/^(\d{10}):([0-9a-f]{24}):([0-9a-f]{64})$/', $mark, $m ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			return false;
		}
		$url = (string) ( $_SERVER['REQUEST_URI'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		return $seen[ $mark . $url ] ??= abs( time() - (int) $m[1] ) < self::LIFE
			&& hash_equals( Crypto::hmac( "$m[1]|$m[2]|" . self::place( $url ), 'own-request' ), $m[3] )
			&& self::first_use( $m[2] );
	}

	private static function mark( string $url ): string {
		static $tidy = false;
		if ( ! $tidy ) {
			$tidy = true; // WordPress leaves expired transients in the table when the site has an object cache.
			global $wpdb;
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE ( option_name LIKE %s OR option_name LIKE %s ) AND option_value < %d", $wpdb->esc_like( '_transient_timeout_alastor_own_' ) . '%', $wpdb->esc_like( '_transient_alastor_own_' ) . '%', time() ) );
		}
		$now  = (string) time();
		$once = bin2hex( random_bytes( 12 ) );
		try {
			$url = (string) ( new \WpOrg\Requests\Iri( $url ) )->uri; // As WordPress sends it.
		} catch ( \Throwable ) {
			$url = (string) $url;
		}
		return "$now:$once:" . Crypto::hmac( "$now|$once|" . self::place( $url ), 'own-request' );
	}

	/** Path and query of an address, however its letters are encoded. */
	private static function place( string $url ): string {
		$url = (string) preg_replace( '~^[a-z][a-z0-9+.-]*://[^/?#]*~i', '', $url );
		$url = explode( '#', $url, 2 )[0];
		return rawurldecode( str_starts_with( $url, '/' ) ? $url : '/' . $url );
	}

	/** The row stands until it has expired. Two requests cannot both create it. */
	private static function first_use( string $once ): bool {
		global $wpdb;
		$name = 'alastor_own_' . $once;
		$end  = time() + 2 * self::LIFE;
		$wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %d, 'off')", '_transient_timeout_' . $name, $end ) );
		return 1 === $wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %d, 'off')", '_transient_' . $name, $end ) );
	}

	/** Status of the home page; 0 when the site cannot reach itself. */
	public static function home_status(): int {
		return self::get( add_query_arg( 'alastor_check', wp_rand(), home_url( '/' ) ), [ 'max' => 2048 ] )['status'];
	}

	/**
	 * Status of the pages that must keep working. A change is taken back when one of them gets worse.
	 *
	 * @return array<string,int>
	 */
	public static function health(): array {
		$urls = array_map( static fn( $u ) => add_query_arg( 'alastor_check', wp_rand(), $u ), [ 'home' => home_url( '/' ), 'login' => wp_login_url(), 'file' => includes_url( 'css/buttons.min.css' ), 'rest' => rest_url() ] );
		return array_map( static fn( $r ) => $r['status'], self::many( $urls, [ 'max' => 2048 ] ) );
	}

	/** Names of pages that worked before and do not now. */
	public static function worse( array $before, array $after ): array {
		return array_keys( array_filter( $before, static fn( $s, $k ) => $s > 0 && $s < 400 && ( 0 === $after[ $k ] || $after[ $k ] >= 400 ), ARRAY_FILTER_USE_BOTH ) );
	}

	public static function own( string $url ): bool {
		$u = wp_parse_url( $url );
		foreach ( [ home_url(), site_url(), content_url() ] as $mine ) {
			$m = wp_parse_url( $mine );
			if ( strtolower( $u['host'] ?? '' ) === strtolower( $m['host'] ?? '-' ) && ( $u['port'] ?? 0 ) === ( $m['port'] ?? 0 ) && in_array( $u['scheme'] ?? '', [ 'http', 'https' ], true ) && ! isset( $u['user'] ) ) {
				return true;
			}
		}
		return false;
	}
}
