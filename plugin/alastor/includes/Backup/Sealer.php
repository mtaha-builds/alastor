<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Crypto;

defined( 'ABSPATH' ) || exit;

/**
 * Encryption of backup files (libsodium). Every block is its own stream and
 * is tied to the backup, the file and its place in it, so blocks cannot be
 * swapped. The data key is random; the passphrase only opens that key.
 */
final class Sealer {

	public const MAGIC = "ALBK1\n";
	private const PART = 1048576;

	public function __construct( private string $key, private string $uid ) {
		if ( SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES !== strlen( $key ) ) {
			throw new \RuntimeException( 'The key of this backup is not valid.' );
		}
	}

	public function seal( string $plain, string $file, int $offset ): string {
		[ $state, $out ] = sodium_crypto_secretstream_xchacha20poly1305_init_push( $this->key );
		$about           = "$this->uid|$file|$offset";
		$size            = strlen( $plain );
		for ( $o = 0; ; $o += self::PART ) {
			$last = $o + self::PART >= $size;
			$out .= sodium_crypto_secretstream_xchacha20poly1305_push( $state, substr( $plain, $o, self::PART ), $about, $last ? SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL : SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE );
			if ( $last ) {
				return $out;
			}
		}
	}

	public function open( string $box, string $file, int $offset ): string {
		$head  = SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES;
		$step  = self::PART + SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES;
		$out   = '';
		$about = "$this->uid|$file|$offset";
		if ( strlen( $box ) > $head ) {
			$state = sodium_crypto_secretstream_xchacha20poly1305_init_pull( substr( $box, 0, $head ), $this->key );
			for ( $o = $head, $n = strlen( $box ); $o < $n; $o += $step ) {
				$part = sodium_crypto_secretstream_xchacha20poly1305_pull( $state, substr( $box, $o, $step ), $about );
				if ( ! is_array( $part ) ) {
					break;
				}
				$out .= $part[0];
				if ( SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL === $part[1] ) {
					return $out;
				}
			}
		}
		throw new \RuntimeException( "Part of $file is damaged or was changed." );
	}

	/** Proves that nobody changed the manifest. */
	public function mac( string $text ): string {
		return hash_hmac( 'sha256', $text, hash_hkdf( 'sha256', $this->key, 32, 'alastor-backup-manifest' ) );
	}

	/** Locks a data key with a passphrase, for opening the backup on another site. */
	public static function lock( string $key, string $passphrase ): array {
		$slot = [ 'kdf' => 'argon2id13', 'ops' => SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE, 'mem' => SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE, 'salt' => bin2hex( random_bytes( SODIUM_CRYPTO_PWHASH_SALTBYTES ) ) ];
		$n    = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		return $slot + [ 'box' => base64_encode( $n . sodium_crypto_secretbox( $key, $n, self::derive( $passphrase, $slot ) ) ) ];
	}

	/** Null when the passphrase is wrong. */
	public static function unlock( array $slot, string $passphrase ): ?string {
		$raw = base64_decode( (string) ( $slot['box'] ?? '' ), true );
		if ( ! $raw || strlen( $raw ) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES || 'argon2id13' !== ( $slot['kdf'] ?? '' ) ) {
			return null;
		}
		$key = sodium_crypto_secretbox_open( substr( $raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), substr( $raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), self::derive( $passphrase, $slot ) );
		return false === $key ? null : $key;
	}

	private static function derive( string $passphrase, array $slot ): string {
		$salt = @hex2bin( (string) $slot['salt'] ); // phpcs:ignore
		// Limits, because a manifest from somewhere else could ask for all memory of the server.
		if ( ! $salt || SODIUM_CRYPTO_PWHASH_SALTBYTES !== strlen( $salt ) || $slot['ops'] < 1 || $slot['ops'] > 8 || $slot['mem'] < 8192 || $slot['mem'] > 536870912 ) {
			throw new \RuntimeException( 'The key data of this backup is not valid.' );
		}
		return sodium_crypto_pwhash( SODIUM_CRYPTO_SECRETBOX_KEYBYTES, $passphrase, $salt, (int) $slot['ops'], (int) $slot['mem'], SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13 );
	}

	/** The data key as it is kept in this site's database. */
	public static function keep( string $key ): string {
		return Crypto::encrypt( base64_encode( $key ) );
	}

	public static function kept( string $text ): ?string {
		$plain = '' === $text ? null : Crypto::decrypt( $text );
		return null === $plain ? null : ( base64_decode( $plain, true ) ?: null );
	}
}
