<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

use Alastor\Core\Http;

defined( 'ABSPATH' ) || exit;

/**
 * The way from a site to its hub. Always in this direction: a site asks, the hub
 * answers. So the site opens no address of its own and may be behind a firewall.
 */
final class Wire {

	public const NS = '/alastor/v1/fleet/hub/';

	/** Why an address cannot be a hub, or an empty text. https is needed, except between two sites on this computer. */
	public static function problem( string $rest ): string {
		$p    = wp_parse_url( $rest );
		$host = strtolower( (string) ( $p['host'] ?? '' ) );
		if ( ! $p || '' === $host || isset( $p['user'] ) || isset( $p['pass'] ) || isset( $p['fragment'] ) || strlen( $rest ) > 500 || preg_match( '/[\s\\\\]/', $rest ) ) {
			return __( 'The address of the hub in this code is not valid.', 'alastor' );
		}
		if ( self::local( $rest ) ) {
			return self::local( home_url() ) ? '' : __( 'This hub runs on a private computer ("localhost"). A site on the internet cannot reach it.', 'alastor' );
		}
		if ( 'https' !== strtolower( (string) ( $p['scheme'] ?? '' ) ) || isset( $p['port'] ) && 443 !== $p['port'] ) {
			return __( 'The hub needs an https address on the standard port.', 'alastor' );
		}
		return '';
	}

	public static function local( string $url ): bool {
		return in_array( strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) ), [ 'localhost', '127.0.0.1', '[::1]' ], true );
	}

	public static function allow( string $rest ): void {
		if ( ! self::local( $rest ) ) {
			Http::allow(
				(string) wp_parse_url( $rest, PHP_URL_HOST ),
				__( 'The hub that you connected this site to. The site reports there every 15 minutes and asks for tasks.', 'alastor' ),
				'fleet',
				__( 'The state of the site, and checksums of its code files if you allowed that. The page "Many sites" shows the exact content.', 'alastor' )
			);
		}
	}

	/** Sends one signed message. @return array{json:mixed}|\WP_Error */
	public static function send( string $rest, string $route, string $body, array $headers ): array|\WP_Error {
		$wrong = self::problem( $rest );
		if ( '' !== $wrong ) {
			return new \WP_Error( 'alastor_fleet_address', $wrong, [ 'status' => 400 ] );
		}
		// "https://example.org/wp-json/" or "https://example.org/index.php?rest_route=/", with the leading slash of the route once.
		$url = rtrim( $rest, '/' ) . $route;
		if ( self::local( $rest ) ) {
			$got    = wp_remote_post( $url, [ 'body' => $body, 'headers' => $headers, 'timeout' => 30, 'redirection' => 0, 'limit_response_size' => Sign::BODY ] );
			$status = is_wp_error( $got ) ? 0 : (int) wp_remote_retrieve_response_code( $got );
			if ( ! is_wp_error( $got ) && 200 === $status ) {
				return [ 'json' => json_decode( wp_remote_retrieve_body( $got ), true, 32 ) ];
			}
			return is_wp_error( $got ) ? self::explain( 0, $got->get_error_message() ) : self::explain( $status );
		}
		self::allow( $rest );
		$got = Http::post( $url, $body, [ 'headers' => $headers, 'timeout' => 30, 'redirects' => 0, 'max_bytes' => Sign::BODY ] );
		if ( is_wp_error( $got ) ) {
			return self::explain( (int) ( ( (array) $got->get_error_data() )['http_status'] ?? 0 ), $got->get_error_message() );
		}
		return [ 'json' => $got['json'] ];
	}

	private static function explain( int $status, string $why = '' ): \WP_Error {
		$text = match ( $status ) {
			401     => __( 'The hub did not accept the message. It may have removed this site, or something between the two servers changed the message.', 'alastor' ),
			403     => __( 'The server of the hub refused the request. Its firewall or a security service in front of it may block it.', 'alastor' ),
			404     => __( 'There is no hub at this address any more. ALASTOR may be switched off there.', 'alastor' ),
			409     => __( 'The hub has received this message already.', 'alastor' ),
			410     => __( 'This code was used already or has expired. Make a new one on the hub.', 'alastor' ),
			412     => __( 'The clocks of the two servers differ by more than 5 minutes. Ask the host of the wrong one to correct it.', 'alastor' ),
			413     => __( 'The message was too large for the server of the hub.', 'alastor' ),
			429     => __( 'The hub received too many requests from this site or its address. Try again in an hour.', 'alastor' ),
			/* translators: %s: technical reason. */
			0       => sprintf( __( 'The hub could not be reached: %s', 'alastor' ), $why ),
			/* translators: %d: HTTP status code. */
			default => sprintf( __( 'The server of the hub answered with status %d.', 'alastor' ), $status ),
		};
		return new \WP_Error( 'alastor_fleet_hub', $text, [ 'status' => 502, 'hub_status' => $status ] );
	}
}
