<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Reputation;

use Alastor\Core\Http;
use Alastor\Core\Ip;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Asks public services whether they warn about this site. Only the site's own
 * address is sent, and only to services the owner turned on.
 *
 * Terms were read on 2026-12-28; see docs/security/data-sources.md.
 */
final class Sources {

	private const FRESH   = 30 * MINUTE_IN_SECONDS; // Google: a warning may be shown for this long when the answer names no time.
	private const THREATS = [ 'MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE' ];

	/** @return array<string,array{name:string,host:string,google:bool,key:bool}> */
	public static function all(): array {
		return [
			'cloudflare'   => [ 'name' => __( 'Cloudflare 1.1.1.1 for Families', 'alastor' ), 'host' => 'security.cloudflare-dns.com', 'google' => false, 'key' => false ],
			'webrisk'      => [ 'name' => __( 'Google Web Risk', 'alastor' ), 'host' => 'webrisk.googleapis.com', 'google' => true, 'key' => true ],
			'safebrowsing' => [ 'name' => __( 'Google Safe Browsing', 'alastor' ), 'host' => 'safebrowsing.googleapis.com', 'google' => true, 'key' => true ],
		];
	}

	public static function allow(): void {
		foreach ( self::all() as $id => $s ) {
			Http::allow(
				$s['host'],
				/* translators: %s: name of a service. */
				sprintf( __( 'Asks %s whether it warns about this site. Off until you turn it on.', 'alastor' ), $s['name'] ),
				'reputation',
				'cloudflare' === $id ? __( 'The domain name of this site.', 'alastor' ) : __( 'The address of the home page and your API key.', 'alastor' )
			);
		}
	}

	public static function enabled( string $id ): bool {
		return (bool) Settings::get( "reputation.{$id}_on", false );
	}

	/** Why an enabled source cannot be asked, or an empty text. */
	public static function blocked_by( string $id ): string {
		$host = self::host();
		if ( ! self::public_name( $host ) ) {
			/* translators: %s: host name. */
			return sprintf( __( '%s is not a public address, so no service can know it.', 'alastor' ), $host );
		}
		if ( 'safebrowsing' === $id && 'private' !== Settings::get( 'reputation.site_use', '' ) ) {
			return __( 'Google allows this service only for non-commercial sites. Use Web Risk for a business site.', 'alastor' );
		}
		if ( self::all()[ $id ]['key'] && ! Settings::secret( "reputation.{$id}_key" ) ) {
			return __( 'The API key is missing or can no longer be read.', 'alastor' );
		}
		return '';
	}

	public static function address(): string {
		return trailingslashit( home_url() );
	}

	public static function host(): string {
		return strtolower( rtrim( (string) wp_parse_url( home_url(), PHP_URL_HOST ), '.' ) );
	}

	private static function public_name( string $host ): bool {
		if ( '' === $host ) {
			return false;
		}
		if ( filter_var( trim( $host, '[]' ), FILTER_VALIDATE_IP ) ) {
			return Ip::is_public( trim( $host, '[]' ) );
		}
		return str_contains( $host, '.' ) && ! preg_match( '/\.(test|local|localhost|example|invalid|internal|lan|home|arpa)$/', $host );
	}

	/**
	 * State: listed, not_listed, not_checked (the service could not answer).
	 *
	 * @return array{state:string,threats:string[],expires_at:int,message:string}
	 */
	public static function check( string $id ): array {
		self::allow();
		$why = self::blocked_by( $id );
		if ( $why ) {
			return self::result( 'not_checked', [], 0, $why );
		}
		return match ( $id ) {
			'cloudflare'   => self::cloudflare(),
			'webrisk'      => self::webrisk(),
			'safebrowsing' => self::safebrowsing(),
		};
	}

	private static function cloudflare(): array {
		if ( filter_var( trim( self::host(), '[]' ), FILTER_VALIDATE_IP ) ) {
			return self::result( 'not_checked', [], 0, __( 'This service knows domain names only, and this site uses an IP address.', 'alastor' ) );
		}
		$a = Http::get( 'https://security.cloudflare-dns.com/dns-query?type=A&name=' . rawurlencode( self::host() ), [ 'headers' => [ 'Accept' => 'application/dns-json' ], 'timeout' => 10, 'redirects' => 0 ] );
		if ( is_wp_error( $a ) ) {
			return self::result( 'not_checked', [], 0, $a->get_error_message() );
		}
		$ips = array_column( array_filter( (array) ( $a['json']['Answer'] ?? [] ), static fn( $r ) => is_array( $r ) && 1 === ( $r['type'] ?? 0 ) ), 'data' );
		if ( 0 !== ( $a['json']['Status'] ?? -1 ) || ! $ips ) {
			return self::result( 'not_checked', [], 0, __( 'The service found no address for this domain, so it gave no opinion.', 'alastor' ) );
		}
		return [ '0.0.0.0' ] === array_values( array_unique( $ips ) )
			? self::result( 'listed', [ 'BLOCKED' ], time() + DAY_IN_SECONDS )
			: self::result( 'not_listed' );
	}

	private static function webrisk(): array {
		$url = 'https://webrisk.googleapis.com/v1/uris:search?threatTypes=' . implode( '&threatTypes=', self::THREATS ) . '&uri=' . rawurlencode( self::address() );
		$a   = Http::get( $url, self::google_options( 'webrisk' ) );
		if ( is_wp_error( $a ) || ! is_array( $a['json'] ) ) {
			return self::google_error( $a );
		}
		$types = (array) ( $a['json']['threat']['threatTypes'] ?? [] );
		return $types ? self::result( 'listed', $types, (int) strtotime( (string) ( $a['json']['threat']['expireTime'] ?? '' ) ) ) : self::result( 'not_listed' );
	}

	private static function safebrowsing(): array {
		$a = Http::post( 'https://safebrowsing.googleapis.com/v4/threatMatches:find', [
			'client'     => [ 'clientId' => 'alastor', 'clientVersion' => ALASTOR_VERSION ],
			'threatInfo' => [
				'threatTypes'      => self::THREATS,
				'platformTypes'    => [ 'ANY_PLATFORM' ],
				'threatEntryTypes' => [ 'URL' ],
				'threatEntries'    => [ [ 'url' => self::address() ] ],
			],
		], self::google_options( 'safebrowsing' ) );
		if ( is_wp_error( $a ) || ! is_array( $a['json'] ) ) {
			return self::google_error( $a );
		}
		$m = array_filter( (array) ( $a['json']['matches'] ?? [] ), 'is_array' );
		return $m ? self::result( 'listed', array_column( $m, 'threatType' ), time() + (int) ( reset( $m )['cacheDuration'] ?? 0 ) ) : self::result( 'not_listed' );
	}

	/** The key goes into a header, so it does not end up in address logs. */
	private static function google_options( string $id ): array {
		return [ 'headers' => [ 'X-Goog-Api-Key' => (string) Settings::secret( "reputation.{$id}_key" ) ], 'timeout' => 10, 'redirects' => 0 ];
	}

	private static function google_error( array|\WP_Error $a ): array {
		$status = is_wp_error( $a ) ? (int) ( $a->get_error_data()['http_status'] ?? 0 ) : 0;
		$text   = match ( true ) {
			400 === $status || 403 === $status => __( 'Google refused the request. Check that the key is right and that this service is turned on in your Google Cloud project.', 'alastor' ),
			429 === $status                    => __( 'The quota of your Google project is used up. ALASTOR tries again at the next check.', 'alastor' ),
			is_wp_error( $a )                  => $a->get_error_message(),
			default                            => __( 'The answer from Google could not be read.', 'alastor' ),
		};
		return self::result( 'not_checked', [], 0, $text );
	}

	private static function result( string $state, array $threats = [], int $expires = 0, string $message = '' ): array {
		if ( 'listed' === $state && $expires <= time() ) {
			$expires = time() + self::FRESH;
		}
		$threats = array_values( array_unique( array_filter( $threats, static fn( $t ) => is_string( $t ) && preg_match( '/^[A-Z_]{3,60}$/', $t ) ) ) );
		return [ 'state' => $state, 'threats' => $threats, 'expires_at' => 'listed' === $state ? $expires : 0, 'message' => $message ];
	}

	public static function threat_label( string $t ): string {
		return match ( $t ) {
			'MALWARE'            => __( 'possible malware', 'alastor' ),
			'SOCIAL_ENGINEERING' => __( 'suspected deception or phishing', 'alastor' ),
			'UNWANTED_SOFTWARE'  => __( 'possible unwanted software', 'alastor' ),
			'BLOCKED'            => __( 'classed as malicious', 'alastor' ),
			default              => strtolower( str_replace( '_', ' ', $t ) ),
		};
	}
}
