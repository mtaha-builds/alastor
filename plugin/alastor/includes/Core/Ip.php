<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Addresses. Proxy headers are believed only when the request comes from a
 * proxy listed in the settings.
 */
final class Ip {

	public const HEADERS = [ 'X-Forwarded-For', 'CF-Connecting-IP', 'True-Client-IP', 'X-Real-IP' ];

	public static function client(): string {
		$remote  = self::normalize( (string) ( $_SERVER['REMOTE_ADDR'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$proxies = (array) Settings::get( 'general.trusted_proxies', [] );
		if ( '' === $remote || ! $proxies || ! self::in_any( $remote, $proxies ) ) {
			return $remote;
		}
		$header = (string) Settings::get( 'general.proxy_header', 'X-Forwarded-For' );
		if ( ! in_array( $header, self::HEADERS, true ) ) {
			return $remote;
		}
		$raw   = (string) ( $_SERVER[ 'HTTP_' . strtoupper( str_replace( '-', '_', $header ) ) ] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$chain = array_reverse( array_map( 'trim', explode( ',', substr( $raw, -2000 ) ) ) );
		foreach ( $chain as $hop ) {
			$ip = self::normalize( $hop );
			if ( '' === $ip ) {
				break; // Everything left of a broken entry can be forged.
			}
			if ( ! self::in_any( $ip, $proxies ) ) {
				return $ip;
			}
		}
		return $remote;
	}

	/**
	 * True when the server already hands over the address of the visitor, although forwarded headers are there too:
	 * each of them then starts with that same public address. Only worth something for a request of an administrator,
	 * because anybody else could write the headers.
	 */
	public static function remote_is_visitor(): bool {
		$remote = self::normalize( (string) ( $_SERVER['REMOTE_ADDR'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$seen   = false;
		foreach ( self::HEADERS as $name ) {
			$raw = (string) ( $_SERVER[ 'HTTP_' . strtoupper( str_replace( '-', '_', $name ) ) ] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			if ( '' === $raw ) {
				continue;
			}
			if ( self::normalize( explode( ',', $raw )[0] ) !== $remote ) {
				return false;
			}
			$seen = true;
		}
		return $seen && self::is_public( $remote );
	}

	/** Canonical text form, or '' when it is not an address. */
	public static function normalize( string $ip ): string {
		$ip = trim( $ip );
		if ( preg_match( '/^(\d+\.\d+\.\d+\.\d+):\d+$/', $ip, $m ) || preg_match( '/^\[([0-9a-f:.]+)\](?::\d+)?$/i', $ip, $m ) ) {
			$ip = $m[1];
		}
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return '';
		}
		$bin = inet_pton( $ip );
		if ( 16 === strlen( $bin ) && str_starts_with( $bin, "\0\0\0\0\0\0\0\0\0\0\xff\xff" ) ) {
			$bin = substr( $bin, 12 );
		}
		return (string) inet_ntop( $bin );
	}

	/** Address or CIDR range. */
	public static function valid_range( string $range ): bool {
		[ $ip, $bits ] = array_pad( explode( '/', trim( $range ), 2 ), 2, null );
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}
		return null === $bits || ( ctype_digit( $bits ) && (int) $bits <= ( str_contains( $ip, ':' ) ? 128 : 32 ) );
	}

	public static function in_range( string $ip, string $range ): bool {
		if ( ! self::valid_range( $range ) ) {
			return false;
		}
		[ $net, $bits ] = array_pad( explode( '/', trim( $range ), 2 ), 2, null );
		$a = inet_pton( self::normalize( $ip ) ?: '::' );
		$b = inet_pton( self::normalize( $net ) );
		if ( '' === self::normalize( $ip ) || strlen( $a ) !== strlen( $b ) ) {
			return false;
		}
		$bits  = null === $bits ? strlen( $a ) * 8 : min( (int) $bits, strlen( $a ) * 8 );
		$bytes = intdiv( $bits, 8 );
		if ( substr( $a, 0, $bytes ) !== substr( $b, 0, $bytes ) ) {
			return false;
		}
		$rest = $bits % 8;
		return 0 === $rest || ( ( ord( $a[ $bytes ] ) ^ ord( $b[ $bytes ] ) ) >> ( 8 - $rest ) ) === 0;
	}

	public static function in_any( string $ip, array $ranges ): bool {
		foreach ( $ranges as $range ) {
			if ( self::in_range( $ip, (string) $range ) ) {
				return true;
			}
		}
		return false;
	}

	/** False for private, loopback, link-local, shared, multicast and reserved addresses. */
	public static function is_public( string $ip ): bool {
		$ip = self::normalize( $ip );
		if ( '' === $ip || ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return false;
		}
		return ! self::in_any( $ip, [ '100.64.0.0/10', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4', '::/96', '64:ff9b::/96', '64:ff9b:1::/48', '100::/64', '2001::/32', '2001:db8::/32', '2002::/16', 'fc00::/7', 'fe80::/10', 'ff00::/8' ] );
	}
}
