<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

defined( 'ABSPATH' ) || exit;

/**
 * The one-time code that connects a site. It carries the address and the public
 * key of the hub, so the site knows whom it talks to before it sends anything.
 */
final class Code {

	public const MINUTES = 30;
	private const START  = 'ALASTOR-';

	/** @param array{id:string,secret:string,key:string,rest:string,name:string,until:int,asks:string[]} $d */
	public static function write( array $d ): string {
		$text = rtrim( strtr( base64_encode( (string) wp_json_encode( [ 'v' => 1 ] + $d, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) ), '+/', '-_' ), '=' );
		return self::START . $text . '.' . substr( hash( 'sha256', $text ), 0, 8 );
	}

	/** Reads a code without contacting anyone. */
	public static function read( string $code ): array|\WP_Error {
		$code = (string) preg_replace( '/\s+/', '', $code );
		$bad  = new \WP_Error( 'alastor_fleet_code', __( 'This is not a complete connection code. Copy the whole code from the hub again.', 'alastor' ), [ 'status' => 400 ] );
		if ( strlen( $code ) > 2000 || ! preg_match( '/^' . self::START . '([A-Za-z0-9_-]+)\.([a-f0-9]{8})$/', $code, $m ) || ! hash_equals( substr( hash( 'sha256', $m[1] ), 0, 8 ), $m[2] ) ) {
			return $bad;
		}
		$d = json_decode( (string) base64_decode( strtr( $m[1], '-_', '+/' ) ), true, 4 );
		if ( ! is_array( $d ) || 1 !== ( $d['v'] ?? null ) || ! preg_match( '/^[a-f0-9]{32}$/', (string) ( $d['id'] ?? '' ) ) || ! preg_match( '/^[a-f0-9]{64}$/', (string) ( $d['secret'] ?? '' ) )
			|| ! Sign::valid_key( $d['key'] ?? null ) || ! is_string( $d['rest'] ?? null ) || ! is_string( $d['name'] ?? null ) || ! is_int( $d['until'] ?? null ) || ! is_array( $d['asks'] ?? null ) ) {
			return $bad;
		}
		$wrong = Wire::problem( $d['rest'] );
		if ( '' !== $wrong ) {
			return new \WP_Error( 'alastor_fleet_address', $wrong, [ 'status' => 400 ] );
		}
		if ( $d['until'] < time() ) {
			return new \WP_Error( 'alastor_fleet_expired', __( 'This code has expired. Make a new one on the hub. If it is new, the clock of one of the two servers is wrong.', 'alastor' ), [ 'status' => 410 ] );
		}
		return [
			'id'     => $d['id'],
			'secret' => $d['secret'],
			'key'    => $d['key'],
			'rest'   => $d['rest'],
			'name'   => mb_substr( sanitize_text_field( $d['name'] ), 0, 100 ),
			'until'  => $d['until'],
			'asks'   => Rights::clean( $d['asks'] ),
		];
	}
}
