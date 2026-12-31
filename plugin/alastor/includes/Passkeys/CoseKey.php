<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Passkeys;

defined( 'ABSPATH' ) || exit;

/**
 * Turns a COSE public key (RFC 9052, RFC 9053, RFC 8812) into the PEM form that
 * OpenSSL reads. Two kinds are taken: ES256 on the curve P-256, and RS256.
 */
final class CoseKey {

	public const ES256 = -7;
	public const RS256 = -257;

	/** @return array{alg:int,pem:string} */
	public static function read( mixed $key ): array {
		if ( ! is_array( $key ) ) {
			throw new Refused( 'key_form' );
		}
		$alg  = $key[3] ?? null;
		$want = self::ES256 === $alg ? [ -3, -2, -1, 1, 3 ] : ( self::RS256 === $alg ? [ -2, -1, 1, 3 ] : throw new Refused( 'key_algorithm' ) );
		$have = array_keys( $key );
		sort( $have );
		if ( $have !== $want ) {
			throw new Refused( 'key_form' );
		}
		$pem  = self::ES256 === $alg ? self::ec( $key ) : self::rsa( $key );
		$open = openssl_pkey_get_public( $pem ); // Also refuses a point that is not on the curve.
		$info = $open ? openssl_pkey_get_details( $open ) : false;
		while ( openssl_error_string() ) {
			continue; // The list of errors is shared with other code.
		}
		if ( ! $info || ( self::ES256 === $alg ? OPENSSL_KEYTYPE_EC !== $info['type'] || 256 !== $info['bits'] : OPENSSL_KEYTYPE_RSA !== $info['type'] || $info['bits'] < 2048 || $info['bits'] > 4096 ) ) {
			throw new Refused( 'key_value' );
		}
		return [ 'alg' => $alg, 'pem' => $pem ];
	}

	private static function ec( array $key ): string {
		$x = Bytes::of( $key[-2], 'key_form' );
		$y = Bytes::of( $key[-3], 'key_form' );
		if ( 2 !== $key[1] || 1 !== $key[-1] || 32 !== strlen( $x ) || 32 !== strlen( $y ) ) {
			throw new Refused( 'key_form' );
		}
		// SubjectPublicKeyInfo with the object identifiers id-ecPublicKey and prime256v1.
		return self::pem( self::der( 0x30, hex2bin( '06072a8648ce3d020106082a8648ce3d030107' ) ) . self::der( 0x03, "\0\x04" . $x . $y ) );
	}

	private static function rsa( array $key ): string {
		$n = Bytes::of( $key[-1], 'key_form' );
		$e = Bytes::of( $key[-2], 'key_form' );
		if ( 3 !== $key[1] || strlen( $n ) < 256 || strlen( $n ) > 512 || "\0" === $n[0] || '' === $e || strlen( $e ) > 4 || "\0" === $e[0] ) {
			throw new Refused( 'key_form' );
		}
		$exponent = (int) hexdec( bin2hex( $e ) );
		if ( $exponent < 3 || 0 === $exponent % 2 ) {
			throw new Refused( 'key_value' );
		}
		$numbers = self::der( 0x02, self::positive( $n ) ) . self::der( 0x02, self::positive( $e ) );
		// SubjectPublicKeyInfo with the object identifier rsaEncryption.
		return self::pem( self::der( 0x30, hex2bin( '06092a864886f70d0101010500' ) ) . self::der( 0x03, "\0" . self::der( 0x30, $numbers ) ) );
	}

	/** DER numbers have a sign, so a leading zero byte keeps a large one positive. */
	private static function positive( string $n ): string {
		return ord( $n[0] ) > 127 ? "\0" . $n : $n;
	}

	private static function der( int $tag, string $body ): string {
		$size = strlen( $body );
		if ( $size < 128 ) {
			return chr( $tag ) . chr( $size ) . $body;
		}
		$bytes = ltrim( pack( 'N', $size ), "\0" );
		return chr( $tag ) . chr( 128 | strlen( $bytes ) ) . $bytes . $body;
	}

	private static function pem( string $body ): string {
		return "-----BEGIN PUBLIC KEY-----\n" . chunk_split( base64_encode( self::der( 0x30, $body ) ), 64, "\n" ) . "-----END PUBLIC KEY-----\n";
	}
}
