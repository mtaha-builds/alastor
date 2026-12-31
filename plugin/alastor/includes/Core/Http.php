<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

defined( 'ABSPATH' ) || exit;

/**
 * The only way out of the site. HTTPS, known hosts, public addresses, a size
 * limit, and every redirect checked again.
 */
final class Http {

	private const HOSTS = 'alastor_http_hosts';

	/** @var array<string,array<string,array{purpose:string,sends:string}>> Host, then module: several can use the same one. */
	private static array $allowed = [];

	/** Test seam: callable( string $host ): string[]. Null means real DNS. */
	public static $resolver = null;

	/**
	 * Declares a host. "*.example.org" covers its subdomains.
	 *
	 * @param string $sends What the request contains, in plain words, for the privacy screen.
	 */
	public static function allow( string $host, string $purpose, string $module = '', string $sends = '' ): void {
		$host = strtolower( trim( $host ) );
		if ( preg_match( '/^(\*\.)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*$/', $host ) ) {
			self::$allowed[ $host ][ $module ?: Plugin::current() ] = [ 'purpose' => $purpose, 'sends' => $sends ];
		}
	}

	/** Allowed hosts with purpose, module, what is sent and the last contact. The texts of several modules are put together. */
	public static function hosts(): array {
		$log = (array) get_option( self::HOSTS, [] );
		$out = [];
		$join = static fn( array $texts ) => implode( ' ', array_unique( array_map(
			static fn( $t ) => count( $texts ) > 1 && ! preg_match( '/[.!?]$/', $t ) ? $t . '.' : $t,
			array_filter( array_map( 'trim', $texts ), 'strlen' )
		) ) );
		foreach ( self::$allowed as $host => $by ) {
			$last  = $log[ $host ] ?? [];
			$out[] = [ 'host' => $host, 'purpose' => $join( array_column( $by, 'purpose' ) ), 'module' => implode( ', ', array_keys( $by ) ), 'sends' => $join( array_column( $by, 'sends' ) ) ] + [
				'last_at'    => $last['at'] ?? null,
				'last_ok_at' => $last['ok_at'] ?? null,
				'last_error' => $last['error'] ?? '',
				'requests'   => $last['count'] ?? 0,
			];
		}
		return $out;
	}

	/**
	 * Options: ttl (seconds to keep the answer, 0), stale_ok (use an old answer when the request fails, true),
	 * timeout (15), max_bytes (5 MB), headers, stream_to (save the body to this new file), redirects (3),
	 * same_host (stop at a redirect to another host, even to a known one, false).
	 *
	 * @return array{status:int,body:string,json:mixed,headers:array,fetched_at:int,cached:bool,stale:bool}|\WP_Error
	 *         An answer with any status below 400; others are a WP_Error with "http_status" in its data.
	 */
	public static function get( string $url, array $opts = [] ): array|\WP_Error {
		$ttl = empty( $opts['stream_to'] ) ? (int) ( $opts['ttl'] ?? 0 ) : 0;
		$key = 'alastor_http_' . md5( $url . wp_json_encode( $opts['headers'] ?? [] ) );
		$old = $ttl > 0 ? get_transient( $key ) : false;
		if ( is_array( $old ) && time() - $old['fetched_at'] < $ttl ) {
			return self::from_cache( $old, false );
		}
		$new = self::send( 'GET', $url, null, $opts );
		if ( is_wp_error( $new ) ) {
			return is_array( $old ) && ( $opts['stale_ok'] ?? true ) ? self::from_cache( $old, true ) + [ 'error' => $new->get_error_message() ] : $new;
		}
		if ( $ttl > 0 ) {
			$packed = base64_encode( (string) gzcompress( $new['body'], 6 ) );
			if ( strlen( $packed ) <= MB_IN_BYTES ) {
				set_transient( $key, [ 'status' => $new['status'], 'packed' => $packed, 'headers' => $new['headers'], 'fetched_at' => $new['fetched_at'] ], max( $ttl, WEEK_IN_SECONDS ) );
			}
		}
		return $new;
	}

	/** An array body is sent as JSON, a string as it is. Never cached. Same options and result as get(). */
	public static function post( string $url, array|string $body = '', array $opts = [] ): array|\WP_Error {
		if ( is_array( $body ) ) {
			$opts['headers'] = ( $opts['headers'] ?? [] ) + [ 'Content-Type' => 'application/json' ];
			$body            = (string) wp_json_encode( $body );
		}
		return self::send( 'POST', $url, $body, $opts );
	}

	/** PUT, PATCH and DELETE, for services the owner connected. Same options, checks and result as post(); redirects are refused. */
	public static function call( string $method, string $url, array|string $body = '', array $opts = [] ): array|\WP_Error {
		$method = strtoupper( $method );
		if ( ! in_array( $method, [ 'PUT', 'PATCH', 'DELETE' ], true ) ) {
			return new \WP_Error( 'alastor_http_method', __( 'This request method is not allowed.', 'alastor' ) );
		}
		if ( is_array( $body ) ) {
			$opts['headers'] = ( $opts['headers'] ?? [] ) + [ 'Content-Type' => 'application/json' ];
			$body            = (string) wp_json_encode( $body );
		}
		return self::send( $method, $url, '' === $body ? null : $body, [ 'redirects' => 0 ] + $opts );
	}

	private static function send( string $method, string $url, ?string $body, array $opts ): array|\WP_Error {
		$hops = max( 0, min( 5, (int) ( $opts['redirects'] ?? 3 ) ) );
		$rule = '';
		for ( $i = 0; ; $i++ ) {
			$target = self::check( $url );
			if ( is_wp_error( $target ) ) {
				self::note( $rule, $target->get_error_message() );
				return $target;
			}
			$rule   = $target['rule'];
			$answer = self::request( $method, $url, $target, $body, $opts );
			if ( is_wp_error( $answer ) ) {
				self::note( $rule, $answer->get_error_message() );
				return $answer;
			}
			$status = (int) wp_remote_retrieve_response_code( $answer );
			$next   = (string) wp_remote_retrieve_header( $answer, 'location' );
			if ( $status < 300 || $status >= 400 || '' === $next || 304 === $status ) {
				break;
			}
			if ( $i >= $hops ) {
				self::note( $rule, 'redirects' );
				return new \WP_Error( 'alastor_http_redirects', __( 'The service redirected too often.', 'alastor' ) );
			}
			$from = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
			$url  = \WP_Http::make_absolute_url( $next, $url );
			$away = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) ) !== $from;
			if ( in_array( $status, [ 301, 302, 303 ], true ) && 'POST' === $method ) {
				$method = 'GET';
				$body   = null;
			}
			if ( $away && ! empty( $opts['same_host'] ) ) {
				self::note( $rule, '' );
				return new \WP_Error( 'alastor_http_away', __( 'The service sent the request on to another address, so it was stopped.', 'alastor' ) );
			}
			if ( $away ) {
				if ( 'POST' === $method ) {
					self::note( $rule, 'redirects' );
					return new \WP_Error( 'alastor_http_redirects', __( 'The service wanted the data sent to another address, so the request was stopped.', 'alastor' ) );
				}
				// Keys and cookies are meant for the first address only, whatever their header is called.
				$opts['headers'] = array_filter( $opts['headers'] ?? [], static fn( $name ) => in_array( strtolower( (string) $name ), [ 'accept', 'content-type', 'user-agent' ], true ), ARRAY_FILTER_USE_KEY );
			}
		}
		$max  = (int) ( $opts['max_bytes'] ?? 5 * MB_IN_BYTES );
		$text = empty( $opts['stream_to'] ) ? (string) wp_remote_retrieve_body( $answer ) : '';
		$size = empty( $opts['stream_to'] ) ? strlen( $text ) : (int) @filesize( $opts['stream_to'] ); // phpcs:ignore
		$bad  = null;
		if ( $size > $max ) {
			$bad = new \WP_Error( 'alastor_http_size', __( 'The answer was larger than allowed and was dropped.', 'alastor' ) );
		} elseif ( $status >= 400 || $status < 200 ) {
			/* translators: %d: HTTP status code. */
			$bad = new \WP_Error( 'alastor_http_status', sprintf( __( 'The service answered with status %d.', 'alastor' ), $status ), [ 'http_status' => $status, 'retry_after' => (int) wp_remote_retrieve_header( $answer, 'retry-after' ) ] );
		}
		self::note( $rule, $bad ? $bad->get_error_message() : '' );
		if ( $bad ) {
			if ( ! empty( $opts['stream_to'] ) && is_file( $opts['stream_to'] ) ) {
				unlink( $opts['stream_to'] );
			}
			return $bad;
		}
		$headers = wp_remote_retrieve_headers( $answer );
		return self::answer( $status, $text, is_object( $headers ) ? $headers->getAll() : (array) $headers, time(), false, false );
	}

	/** @return array{host:string,ips:string[],rule:string}|\WP_Error */
	private static function check( string $url ): array|\WP_Error {
		$p    = wp_parse_url( $url );
		$host = strtolower( rtrim( (string) ( $p['host'] ?? '' ), '.' ) );
		if ( ! $p || 'https' !== strtolower( $p['scheme'] ?? '' ) || '' === $host || isset( $p['user'] ) || isset( $p['pass'] ) || ( $p['port'] ?? 443 ) !== 443 || preg_match( '/[\s\\\\]/', $url ) ) {
			return new \WP_Error( 'alastor_http_url', __( 'Only plain https addresses on the standard port are allowed.', 'alastor' ) );
		}
		$rule = '';
		Plugin::quiet() && Plugin::modules(); // Each module names its hosts when it starts.
		foreach ( array_keys( self::$allowed ) as $known ) {
			if ( $known === $host || ( str_starts_with( $known, '*.' ) && str_ends_with( $host, substr( $known, 1 ) ) ) ) {
				$rule = $known;
				break;
			}
		}
		if ( '' === $rule ) {
			/* translators: %s: host name. */
			return new \WP_Error( 'alastor_http_host', sprintf( __( 'ALASTOR is not allowed to contact %s.', 'alastor' ), $host ) );
		}
		if ( str_ends_with( '.' . $host, '.wordpress.org' ) && ! General::may_ask_wporg() ) {
			return new \WP_Error( 'alastor_http_consent', __( 'ALASTOR asks WordPress.org only after you allow it under Settings > General.', 'alastor' ), [ 'status' => 409 ] );
		}
		$proxy = new \WP_HTTP_Proxy();
		if ( $proxy->is_enabled() && $proxy->send_through_proxy( $url ) ) {
			return [ 'host' => $host, 'ips' => [], 'rule' => $rule ]; // The owner's proxy resolves the name.
		}
		$ips = self::resolve( $host );
		if ( ! $ips ) {
			/* translators: %s: host name. */
			return new \WP_Error( 'alastor_http_dns', sprintf( __( 'The name %s could not be found. The server may be offline.', 'alastor' ), $host ) );
		}
		foreach ( $ips as $ip ) {
			if ( ! Ip::is_public( $ip ) ) {
				/* translators: %s: host name. */
				return new \WP_Error( 'alastor_http_private', sprintf( __( '%s points to a private address, so the request was refused.', 'alastor' ), $host ) );
			}
		}
		return [ 'host' => $host, 'ips' => $ips, 'rule' => $rule ];
	}

	/** @return string[] */
	private static function resolve( string $host ): array {
		if ( null !== self::$resolver ) {
			return ( self::$resolver )( $host );
		}
		$ips = @gethostbynamel( $host ) ?: []; // phpcs:ignore
		foreach ( function_exists( 'dns_get_record' ) ? ( @dns_get_record( $host, DNS_AAAA ) ?: [] ) : [] as $row ) { // phpcs:ignore
			$ips[] = $row['ipv6'] ?? '';
		}
		return array_values( array_unique( array_filter( $ips ) ) );
	}

	private static function request( string $method, string $url, array $target, ?string $body, array $opts ): array|\WP_Error {
		$max  = (int) ( $opts['max_bytes'] ?? 5 * MB_IN_BYTES );
		$args = [
			'method'              => $method,
			'timeout'             => min( 120, max( 1, (float) ( $opts['timeout'] ?? 15 ) ) ),
			'redirection'         => 0,
			'sslverify'           => true,
			'user-agent'          => 'ALASTOR/' . ALASTOR_VERSION . ' (WordPress plugin)',
			'headers'             => $opts['headers'] ?? [],
			'body'                => $body,
			'limit_response_size' => $max + 1,
		];
		if ( ! empty( $opts['stream_to'] ) ) {
			$args['stream']   = true;
			$args['filename'] = $opts['stream_to'];
		}
		// Connect to the addresses that were checked, so a second DNS answer cannot change them.
		$pin = static function ( $handle, $r, $requested ) use ( $target, $url ) {
			if ( $requested === $url ) {
				curl_setopt( $handle, CURLOPT_SSL_VERIFYPEER, true ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- Settings for the request of the WordPress HTTP functions, in the hook http_api_curl.
				curl_setopt( $handle, CURLOPT_SSL_VERIFYHOST, 2 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- Settings for the request of the WordPress HTTP functions, in the hook http_api_curl.
			}
			if ( $requested === $url && $target['ips'] && defined( 'CURLOPT_RESOLVE' ) ) {
				$list = array_map( static fn( $ip ) => str_contains( $ip, ':' ) ? "[$ip]" : $ip, $target['ips'] );
				curl_setopt( $handle, CURLOPT_RESOLVE, [ $target['host'] . ':443:' . implode( ',', $list ) ] ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- Settings for the request of the WordPress HTTP functions, in the hook http_api_curl.
				curl_setopt( $handle, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- Settings for the request of the WordPress HTTP functions, in the hook http_api_curl.
			}
		};
		// Many sites switch the certificate check off for everything. ALASTOR compares files with what it downloads, so it always checks.
		$tls = static fn( $verify, $requested = '' ) => $requested === $url ? true : $verify;
		add_action( 'http_api_curl', $pin, PHP_INT_MAX, 3 );
		add_filter( 'https_ssl_verify', $tls, PHP_INT_MAX, 2 );
		Jobs::beat();
		try {
			return wp_remote_request( $url, $args );
		} finally {
			remove_action( 'http_api_curl', $pin, PHP_INT_MAX );
			remove_filter( 'https_ssl_verify', $tls, PHP_INT_MAX );
		}
	}

	private static function from_cache( array $old, bool $stale ): array {
		return self::answer( $old['status'], (string) gzuncompress( (string) base64_decode( $old['packed'] ) ), $old['headers'], $old['fetched_at'], true, $stale );
	}

	private static function answer( int $status, string $body, array $headers, int $time, bool $cached, bool $stale ): array {
		$first = ltrim( $body )[0] ?? '';
		return [
			'status'     => $status,
			'body'       => $body,
			'json'       => in_array( $first, [ '{', '[' ], true ) ? json_decode( $body, true, 128 ) : null,
			'headers'    => $headers,
			'fetched_at' => $time,
			'cached'     => $cached,
			'stale'      => $stale,
		];
	}

	/** Deletes the record of contacts with a host, when the owner has ended what it was for. */
	public static function forget( string $host ): void {
		$log = (array) get_option( self::HOSTS, [] );
		if ( isset( $log[ $host ] ) ) {
			unset( $log[ $host ] );
			update_option( self::HOSTS, $log, false );
		}
	}

	private static function note( string $rule, string $error ): void {
		if ( '' === $rule ) {
			return;
		}
		$log          = (array) get_option( self::HOSTS, [] );
		$old          = $log[ $rule ] ?? [];
		$log[ $rule ] = [
			'at'    => time(),
			'ok_at' => '' === $error ? time() : ( $old['ok_at'] ?? null ),
			'error' => Db::text( $error, 300 ),
			'count' => ( $old['count'] ?? 0 ) + 1,
		];
		update_option( self::HOSTS, $log, false );
	}
}
