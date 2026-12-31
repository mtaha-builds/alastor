<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Edge;

use Alastor\Core\Http;
use Alastor\Core\Ip;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * A small client for the owner's own Cloudflare account. It talks only to
 * api.cloudflare.com and only with the token the owner saved.
 */
final class Cloudflare {

	private const HOST = 'api.cloudflare.com';
	private const BASE = 'https://api.cloudflare.com/client/v4';

	public static function allow(): void {
		Http::allow(
			self::HOST,
			__( 'Reads and changes the protection of your own Cloudflare account, after you connect it.', 'alastor' ),
			'edge',
			__( 'Your API token, the changes you choose, and the addresses you block there.', 'alastor' )
		);
	}

	/** An API token. The account-wide Global API Key (starts with cfk_, or 37 to 45 hexadecimal characters) is refused. */
	public static function token_problem( string $token ): string {
		if ( preg_match( '/^(cfk_.*|[a-f0-9]{37,45})$/', $token ) ) {
			return __( 'This looks like the Global API Key, which opens your whole Cloudflare account. Create an API token for this website instead.', 'alastor' );
		}
		if ( ! preg_match( '/^[A-Za-z0-9_-]{30,200}$/', $token ) ) {
			return __( 'This does not look like a Cloudflare API token. Copy it again from the page where you created it.', 'alastor' );
		}
		return '';
	}

	/**
	 * One request. Returns the decoded answer (result, result_info) or an error in plain words,
	 * with "http_status" and "cf_codes" in its data.
	 */
	public static function call( string $method, string $path, ?array $body = null, ?string $token = null ): array|\WP_Error {
		self::allow();
		$token ??= Settings::secret( 'edge.token' );
		if ( null === $token || '' === $token ) {
			return new \WP_Error( 'alastor_edge_token', __( 'No Cloudflare token is saved, or it can no longer be read. Connect the account again.', 'alastor' ), [ 'status' => 409 ] );
		}
		$url  = self::BASE . $path;
		$opts = [ 'headers' => [ 'Authorization' => 'Bearer ' . $token, 'Accept' => 'application/json' ], 'timeout' => 15, 'redirects' => 0, 'max_bytes' => 2 * MB_IN_BYTES ];
		$text = '';
		$see  = static function ( $answer, $args, $requested ) use ( &$text, $url ) {
			if ( $requested === $url && is_array( $answer ) ) {
				$text = (string) wp_remote_retrieve_body( $answer );
			}
			return $answer;
		};
		add_filter( 'http_response', $see, PHP_INT_MAX, 3 );
		add_filter( 'pre_http_request', $see, PHP_INT_MAX, 3 );
		try {
			$answer = match ( $method ) {
				'GET'   => Http::get( $url, $opts ),
				'POST'  => Http::post( $url, $body ?? '', $opts ),
				default => Http::call( $method, $url, $body ?? '', $opts ),
			};
		} finally {
			remove_filter( 'http_response', $see, PHP_INT_MAX );
			remove_filter( 'pre_http_request', $see, PHP_INT_MAX );
		}
		$json = is_wp_error( $answer ) ? json_decode( $text, true, 32 ) : $answer['json'];
		if ( is_wp_error( $answer ) && ! is_array( $json ) ) {
			return $answer;
		}
		if ( ! is_array( $json ) || empty( $json['success'] ) ) {
			return self::error( (array) ( $json['errors'] ?? [] ), is_wp_error( $answer ) ? (int) ( $answer->get_error_data()['http_status'] ?? 0 ) : 0 );
		}
		return $json;
	}

	private static function error( array $errors, int $status ): \WP_Error {
		$codes = array_map( static fn( $e ) => (int) ( is_array( $e ) ? $e['code'] ?? 0 : 0 ), $errors );
		$said  = sanitize_text_field( (string) ( is_array( $errors[0] ?? null ) ? $errors[0]['message'] ?? '' : '' ) );
		if ( 429 === $status ) {
			$text = __( 'Cloudflare received too many requests from this account. Wait five minutes, then try again.', 'alastor' );
		} elseif ( array_intersect( $codes, [ 1000, 6003, 6111, 9109 ] ) || 401 === $status ) {
			$text = __( 'Cloudflare refused the token. It may be deleted, expired, or limited to other server addresses.', 'alastor' );
		} elseif ( 403 === $status || in_array( 10000, $codes, true ) ) {
			$text = __( 'The token does not have the permission for this. Check that it has Zone: Read, Zone Settings: Edit and Firewall Services: Edit for this website.', 'alastor' );
		} elseif ( 404 === $status ) {
			$text = __( 'Cloudflare does not know this entry any more.', 'alastor' );
		} elseif ( $status >= 500 ) {
			$text = __( 'Cloudflare has a problem at the moment. Nothing was changed as far as ALASTOR can tell. Try again later.', 'alastor' );
		} else {
			$text = __( 'Cloudflare did not accept the request.', 'alastor' );
		}
		if ( '' !== $said ) {
			/* translators: %s: message from Cloudflare. */
			$text .= ' ' . sprintf( __( 'Cloudflare says: "%s"', 'alastor' ), mb_substr( $said, 0, 200 ) );
		}
		return new \WP_Error( 'alastor_edge_api', $text, [ 'status' => 502, 'http_status' => $status, 'cf_codes' => $codes ] );
	}

	/** Cloudflare's own address ranges. Blocking one of these would block every visitor. */
	public static function ranges(): array {
		self::allow();
		$answer = Http::get( self::BASE . '/ips', [ 'ttl' => WEEK_IN_SECONDS, 'timeout' => 10, 'redirects' => 0 ] );
		$r      = is_wp_error( $answer ) ? [] : (array) ( $answer['json']['result'] ?? [] );
		$list   = array_merge( (array) ( $r['ipv4_cidrs'] ?? [] ), (array) ( $r['ipv6_cidrs'] ?? [] ) );
		return array_values( array_filter( $list, static fn( $c ) => is_string( $c ) && Ip::valid_range( $c ) ) );
	}

	/** The zone (website) in the account that covers this host: the longest name that fits. */
	public static function pick_zone( array $zones, string $host ): ?array {
		$best = null;
		foreach ( $zones as $z ) {
			$name = strtolower( (string) ( $z['name'] ?? '' ) );
			if ( '' !== $name && preg_match( '/^[a-f0-9]{32}$/', (string) ( $z['id'] ?? '' ) ) && ( $host === $name || str_ends_with( $host, '.' . $name ) ) && ( ! $best || strlen( $name ) > strlen( $best['name'] ) ) ) {
				$best = [ 'name' => $name ] + $z;
			}
		}
		return $best;
	}
}
