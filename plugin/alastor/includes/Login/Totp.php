<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Login;

defined( 'ABSPATH' ) || exit;

/**
 * Time-based one-time codes (RFC 6238): SHA-1, six digits, 30 seconds, which
 * every authenticator app supports.
 */
final class Totp {

	private const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
	public const STEP      = 30;

	/** New secret of 160 bits as Base32. */
	public static function secret(): string {
		return self::base32( random_bytes( 20 ) );
	}

	public static function base32( string $bytes ): string {
		$out  = '';
		$hold = 0;
		$bits = 0;
		foreach ( str_split( $bytes ) as $char ) {
			$hold  = ( $hold << 8 ) | ord( $char );
			$bits += 8;
			while ( $bits >= 5 ) {
				$bits -= 5;
				$out  .= self::ALPHABET[ ( $hold >> $bits ) & 31 ];
			}
			$hold &= ( 1 << $bits ) - 1;
		}
		return $bits > 0 ? $out . self::ALPHABET[ ( $hold << ( 5 - $bits ) ) & 31 ] : $out;
	}

	public static function unbase32( string $text ): string {
		$out  = '';
		$hold = 0;
		$bits = 0;
		foreach ( str_split( strtoupper( (string) preg_replace( '/[\s=-]/', '', $text ) ) ) as $char ) {
			$value = strpos( self::ALPHABET, $char );
			if ( '' === $char || false === $value ) {
				return '';
			}
			$hold  = ( $hold << 5 ) | $value;
			$bits += 5;
			if ( $bits >= 8 ) {
				$bits -= 8;
				$out  .= chr( ( $hold >> $bits ) & 255 );
				$hold &= ( 1 << $bits ) - 1;
			}
		}
		return $out;
	}

	public static function code( string $secret, int $step ): string {
		$hash   = hash_hmac( 'sha1', pack( 'J', $step ), self::unbase32( $secret ), true );
		$offset = ord( $hash[19] ) & 15;
		$number = unpack( 'N', substr( $hash, $offset, 4 ) )[1] & 0x7fffffff;
		return str_pad( (string) ( $number % 1000000 ), 6, '0', STR_PAD_LEFT );
	}

	/**
	 * The time step a code belongs to, or null. The step before and after are
	 * accepted for clocks that are slightly off. Steps up to $after were used.
	 */
	public static function match( string $secret, string $code, int $after = 0, ?int $now = null ): ?int {
		$code = (string) preg_replace( '/\s+/', '', $code );
		if ( ! preg_match( '/^\d{6}$/', $code ) || '' === self::unbase32( $secret ) ) {
			return null;
		}
		$current = intdiv( $now ?? time(), self::STEP );
		$found   = null;
		foreach ( [ $current - 1, $current, $current + 1 ] as $step ) {
			if ( hash_equals( self::code( $secret, $step ), $code ) && $step > $after ) {
				$found = $found ?? $step;
			}
		}
		return $found;
	}

	/** Address inside the QR code. */
	public static function uri( string $secret, string $issuer, string $account ): string {
		$issuer  = trim( mb_strimwidth( str_replace( ':', ' ', $issuer ), 0, 30, '' ) ) ?: 'WordPress';
		$account = mb_strimwidth( str_replace( ':', ' ', $account ), 0, 40, '' );
		return 'otpauth://totp/' . rawurlencode( $issuer ) . ':' . rawurlencode( $account ) . '?secret=' . $secret . '&issuer=' . rawurlencode( $issuer );
	}
}
