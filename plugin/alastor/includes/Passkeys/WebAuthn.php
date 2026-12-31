<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Passkeys;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

defined( 'ABSPATH' ) || exit;

/**
 * The checks of the W3C Web Authentication specification, sections 7.1 and
 * 7.2, without WordPress and without a database. Every failed check throws
 * Refused; a returned value means that all of them passed.
 */
final class WebAuthn {

	public const MAX_CLIENT      = 4096;
	public const MAX_AUTH        = 8192;
	public const MAX_ATTESTATION = 32768;
	public const MAX_SIGNATURE   = 1024;
	public const MAX_ID          = 1023;

	private const UP = 0x01;
	private const UV = 0x04;
	private const BE = 0x08;
	private const BS = 0x10;
	private const AT = 0x40;
	private const ED = 0x80;

	/** Reads base64url strictly: no padding, no other characters, one spelling only. */
	public static function unpack( mixed $text, int $max, string $reason, int $min = 1 ): string {
		if ( ! is_string( $text ) || strlen( $text ) > (int) ceil( $max * 4 / 3 ) || ! preg_match( '/\A[A-Za-z0-9_-]*\z/', $text ) ) {
			throw new Refused( $reason );
		}
		$raw = base64_decode( strtr( $text, '-_', '+/' ), true );
		if ( false === $raw || strlen( $raw ) < $min || strlen( $raw ) > $max || self::pack( $raw ) !== $text ) {
			throw new Refused( $reason );
		}
		return $raw;
	}

	public static function pack( string $raw ): string {
		return rtrim( strtr( base64_encode( $raw ), '+/', '-_' ), '=' );
	}

	/**
	 * Checks what the browser says about the ceremony and returns the challenge.
	 * The caller has to find out whether that challenge is one of its own.
	 */
	public static function client( string $json, string $type, string $origin ): string {
		if ( strlen( $json ) > self::MAX_CLIENT ) {
			throw new Refused( 'client_size' );
		}
		$c = json_decode( $json, true, 8 );
		if ( ! is_array( $c ) || array_is_list( $c ) ) {
			throw new Refused( 'client_form' );
		}
		if ( ( $c['type'] ?? null ) !== $type ) {
			throw new Refused( 'type' );
		}
		if ( ( $c['origin'] ?? null ) !== $origin ) {
			throw new Refused( 'origin' );
		}
		// ALASTOR never runs inside a page of another site.
		if ( false !== ( $c['crossOrigin'] ?? false ) || isset( $c['topOrigin'] ) ) {
			throw new Refused( 'cross_origin' );
		}
		return self::unpack( $c['challenge'] ?? null, 64, 'challenge', 32 );
	}

	/**
	 * Checks a new passkey. The attestation statement is not evaluated, so
	 * nothing is known about the maker or model of the device.
	 *
	 * @return array{id:string,alg:int,pem:string,count:int,eligible:bool,synced:bool}
	 */
	public static function registration( string $attestation, string $rp_id, string $credential_id ): array {
		if ( strlen( $attestation ) > self::MAX_ATTESTATION ) {
			throw new Refused( 'attestation_size' );
		}
		$a = Cbor::decode( $attestation );
		if ( ! is_array( $a ) || ! is_string( $a['fmt'] ?? null ) || ! is_array( $a['attStmt'] ?? null ) || 3 !== count( $a ) || ( 'none' === $a['fmt'] && $a['attStmt'] ) ) {
			throw new Refused( 'attestation_form' );
		}
		$d = self::authenticator( Bytes::of( $a['authData'] ?? null, 'attestation_form' ), $rp_id );
		if ( null === $d['credential'] ) {
			throw new Refused( 'no_credential' );
		}
		if ( ! hash_equals( $d['credential']['id'], $credential_id ) ) {
			throw new Refused( 'credential_id' );
		}
		return $d['credential'] + [ 'count' => $d['count'], 'eligible' => $d['eligible'], 'synced' => $d['synced'] ];
	}

	/**
	 * Checks a sign-in against the stored key.
	 *
	 * @param array{alg:int,pem:string,count:int,eligible:bool} $stored
	 * @return array{count:int,synced:bool}
	 */
	public static function assertion( string $auth, string $client, string $signature, string $rp_id, array $stored ): array {
		if ( strlen( $signature ) > self::MAX_SIGNATURE ) {
			throw new Refused( 'signature_size' );
		}
		$d = self::authenticator( $auth, $rp_id );
		if ( null !== $d['credential'] ) {
			throw new Refused( 'authenticator_form' );
		}
		if ( $d['eligible'] !== $stored['eligible'] ) {
			throw new Refused( 'backup_flag' );
		}
		if ( ! in_array( $stored['alg'], [ CoseKey::ES256, CoseKey::RS256 ], true ) ) {
			throw new Refused( 'key_algorithm' );
		}
		$ok = openssl_verify( $auth . hash( 'sha256', $client, true ), $signature, $stored['pem'], OPENSSL_ALGO_SHA256 );
		while ( openssl_error_string() ) {
			continue;
		}
		if ( 1 !== $ok ) {
			throw new Refused( 'signature' );
		}
		// Last, so that only the real key can cause a report about the counter.
		if ( ( $d['count'] > 0 || $stored['count'] > 0 ) && $d['count'] <= $stored['count'] ) {
			throw new Refused( 'counter' );
		}
		return [ 'count' => $d['count'], 'synced' => $d['synced'] ];
	}

	/** Reads authenticator data and checks the site, the presence and the verification of the person. */
	private static function authenticator( string $data, string $rp_id ): array {
		$size = strlen( $data );
		if ( $size < 37 || $size > self::MAX_AUTH ) {
			throw new Refused( 'authenticator_size' );
		}
		if ( ! hash_equals( hash( 'sha256', $rp_id, true ), substr( $data, 0, 32 ) ) ) {
			throw new Refused( 'rp_id' );
		}
		$flags = ord( $data[32] );
		if ( ! ( $flags & self::UP ) ) {
			throw new Refused( 'not_present' );
		}
		if ( ! ( $flags & self::UV ) ) {
			throw new Refused( 'not_verified' );
		}
		if ( ( $flags & self::BS ) && ! ( $flags & self::BE ) ) {
			throw new Refused( 'backup_flag' );
		}
		$at         = 37;
		$credential = null;
		if ( $flags & self::AT ) {
			if ( $size < 55 ) {
				throw new Refused( 'authenticator_size' );
			}
			$length = unpack( 'n', $data, 53 )[1];
			if ( $length < 16 || $length > self::MAX_ID || $size < 55 + $length ) {
				throw new Refused( 'credential_id' );
			}
			[ $key, $used ] = Cbor::first( substr( $data, 55 + $length ) );
			$credential     = [ 'id' => substr( $data, 55, $length ) ] + CoseKey::read( $key );
			$at             = 55 + $length + $used;
		}
		if ( $flags & self::ED ) {
			[ $extra, $used ] = Cbor::first( substr( $data, $at ) );
			if ( ! is_array( $extra ) ) {
				throw new Refused( 'authenticator_form' );
			}
			$at += $used;
		}
		if ( $at !== $size ) {
			throw new Refused( 'authenticator_form' );
		}
		return [
			'count'      => unpack( 'N', $data, 33 )[1],
			'eligible'   => (bool) ( $flags & self::BE ),
			'synced'     => (bool) ( $flags & self::BS ),
			'credential' => $credential,
		];
	}
}
