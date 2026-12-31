<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

defined( 'ABSPATH' ) || exit;

/**
 * Signed messages between a site and its hub (Ed25519). The signature covers the
 * method, the route, the body, the time and a number that is used only once. An
 * answer covers the number of its question, so it fits no other question.
 */
final class Sign {

	/** Seconds that the clocks of both servers may differ. */
	public const WINDOW = 300;

	public const BODY = 6291456;

	/** @return array{secret:string,public:string} base64 */
	public static function pair(): array {
		$both = sodium_crypto_sign_keypair();
		return [
			'secret' => base64_encode( sodium_crypto_sign_secretkey( $both ) ),
			'public' => base64_encode( sodium_crypto_sign_publickey( $both ) ),
		];
	}

	public static function valid_key( mixed $public ): bool {
		$raw = is_string( $public ) ? base64_decode( $public, true ) : false;
		return is_string( $raw ) && SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES === strlen( $raw );
	}

	/** Short form of a public key that two people can compare. */
	public static function short( string $public ): string {
		return implode( ' ', str_split( substr( hash( 'sha256', (string) base64_decode( $public, true ) ), 0, 16 ), 4 ) );
	}

	/** Headers for one request. */
	public static function headers( string $secret, string $uid, string $method, string $route, string $body, ?int $time = null, ?string $nonce = null ): array {
		$time  ??= time();
		$nonce ??= bin2hex( random_bytes( 16 ) );
		return [
			'X-Alastor-Site'      => $uid,
			'X-Alastor-Time'      => (string) $time,
			'X-Alastor-Nonce'     => $nonce,
			'X-Alastor-Signature' => self::make( $secret, self::question( $uid, $method, $route, $body, $time, $nonce ) ),
			'Content-Type'      => 'application/json',
		];
	}

	public static function question_ok( string $public, string $signature, string $uid, string $method, string $route, string $body, int $time, string $nonce ): bool {
		return self::check( $public, $signature, self::question( $uid, $method, $route, $body, $time, $nonce ) );
	}

	/** The answer of the hub, signed for one question. */
	public static function answer( string $secret, string $uid, string $nonce, array $data ): array {
		$body = (string) wp_json_encode( $data );
		$time = time();
		return [ 'body' => $body, 'time' => $time, 'signature' => self::make( $secret, self::reply( $uid, $nonce, $time, $body ) ) ];
	}

	/** Content of a signed answer, or null when the signature is not the one of the hub. */
	public static function open_answer( string $public, string $uid, string $nonce, mixed $answer ): ?array {
		if ( ! is_array( $answer ) || ! is_string( $answer['body'] ?? null ) || ! is_int( $answer['time'] ?? null ) || ! is_string( $answer['signature'] ?? null ) ) {
			return null;
		}
		if ( ! self::check( $public, $answer['signature'], self::reply( $uid, $nonce, $answer['time'], $answer['body'] ) ) ) {
			return null;
		}
		$data = json_decode( $answer['body'], true, 32 );
		return is_array( $data ) ? $data : null;
	}

	/** Packed content. It is smaller, and firewalls in between do not mistake a list of file names for an attack. */
	public static function pack( array $data ): string {
		return (string) wp_json_encode( [ 'z' => base64_encode( (string) gzcompress( (string) wp_json_encode( $data, JSON_INVALID_UTF8_SUBSTITUTE ), 6 ) ) ] );
	}

	public static function unpack( string $body, int $max = 4 * self::BODY ): ?array {
		if ( strlen( $body ) > self::BODY ) {
			return null;
		}
		$box  = json_decode( $body, true, 4 );
		$raw  = is_array( $box ) && is_string( $box['z'] ?? null ) ? base64_decode( $box['z'], true ) : false;
		$text = is_string( $raw ) ? @gzuncompress( $raw, $max ) : false; // phpcs:ignore -- false for damaged or too large content.
		$data = is_string( $text ) ? json_decode( $text, true, 16 ) : null;
		return is_array( $data ) ? $data : null;
	}

	private static function question( string $uid, string $method, string $route, string $body, int $time, string $nonce ): string {
		return implode( "\n", [ 'alastor-fleet-question-v1', $uid, strtoupper( $method ), $route, hash( 'sha256', $body ), $time, $nonce ] );
	}

	private static function reply( string $uid, string $nonce, int $time, string $body ): string {
		return implode( "\n", [ 'alastor-fleet-answer-v1', $uid, $nonce, $time, hash( 'sha256', $body ) ] );
	}

	private static function make( string $secret, string $text ): string {
		$raw = base64_decode( $secret, true );
		if ( ! is_string( $raw ) || SODIUM_CRYPTO_SIGN_SECRETKEYBYTES !== strlen( $raw ) ) {
			throw new \RuntimeException( 'The key of this connection cannot be read.' );
		}
		return base64_encode( sodium_crypto_sign_detached( $text, $raw ) );
	}

	private static function check( string $public, string $signature, string $text ): bool {
		$sig = base64_decode( $signature, true );
		return self::valid_key( $public ) && is_string( $sig ) && SODIUM_CRYPTO_SIGN_BYTES === strlen( $sig ) && sodium_crypto_sign_verify_detached( $sig, $text, base64_decode( $public ) );
	}
}
