<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

defined( 'ABSPATH' ) || exit;

/**
 * Encryption for stored secrets (libsodium secretbox). The key comes from a
 * random key in the database plus the WordPress salts in wp-config.php, so a
 * database copy alone does not open them.
 */
final class Crypto {

	public const PREFIX = 'alenc1:';
	private const OPTION = 'alastor_crypto_key';
	private const BRIDGE = 'alastor_rekey';
	private const KEPT   = 'alastor_kept_keys';
	/** Purposes whose hashes are stored for long while the value itself is not, so nobody can make them again. Their key outlives a change of the salts. */
	private const LASTING = [ 'spam-allowed', 'spam-text', 'geo_known' ];

	/** @var array<string,string> */
	private static array $keys = [];

	public static function encrypt( string $plain ): string {
		return self::seal( $plain, self::key( 'secretbox' ) );
	}

	/** Null when the text is not ours, was changed, or the WordPress salts changed. */
	public static function decrypt( string $cipher ): ?string {
		$key   = self::key( 'secretbox' );
		$plain = self::open( $cipher, $key );
		if ( null === $plain && self::is_encrypted( $cipher ) ) {
			$other = self::bridged( $key ); // Between rekey() and settle() both keys are valid.
			$plain = null === $other ? null : self::open( $cipher, $other );
		}
		return $plain;
	}

	public static function is_encrypted( mixed $value ): bool {
		return is_string( $value ) && str_starts_with( $value, self::PREFIX );
	}

	/** 64 hex characters. After a change of the salts the same data gives another hash, except for the purposes in LASTING. */
	public static function hmac( string $data, string $purpose ): string {
		return hash_hmac( 'sha256', $data, self::hash_key( $purpose ) );
	}

	/** For a purpose in LASTING the key from before a change of the salts, which is stored encrypted; else the usual one. */
	private static function hash_key( string $purpose ): string {
		if ( in_array( $purpose, self::LASTING, true ) ) {
			$kept = get_option( self::KEPT );
			$key  = is_array( $kept ) && is_string( $kept[ $purpose ] ?? null ) ? base64_decode( (string) self::decrypt( $kept[ $purpose ] ), true ) : false;
			if ( is_string( $key ) && 32 === strlen( $key ) ) {
				return $key;
			}
		}
		return self::key( 'hmac:' . $purpose );
	}

	/**
	 * Call this right before new AUTH_KEY and AUTH_SALT values are written to
	 * wp-config.php. It re-encrypts the settings and fires alastor_rekey so
	 * modules can convert what they store elsewhere (for example 2FA secrets).
	 *
	 * Better: pass the function that writes wp-config.php. It must return true. When it fails, every
	 * value is turned back. If PHP stops half-way, both keys keep working until settle() has cleaned up.
	 *
	 * @param callable|null $write fn(): bool
	 * @return array{converted:int,failed:int,written:?bool} "written" is null without $write.
	 */
	public static function rekey( string $new_auth_key, string $new_auth_salt, ?callable $write = null ): array {
		$counts = [ 'converted' => 0, 'failed' => 0, 'written' => null ];
		$salt   = $new_auth_key . $new_auth_salt;
		self::each_site( static function () use ( $salt, &$counts ): void {
			$old = self::key( 'secretbox' );
			$new = self::derive( 'secretbox', $salt );
			update_option( self::BRIDGE, [ 'new' => self::seal( $new, $old ), 'old' => self::seal( $old, $new ), 'at' => time() ], false );
			$kept = [];
			foreach ( self::LASTING as $purpose ) {
				$kept[ $purpose ] = self::seal( base64_encode( self::hash_key( $purpose ) ), $old );
			}
			update_option( self::KEPT, $kept, false );
			self::convert( $old, $new, $counts );
		} );
		if ( $write ) {
			try {
				$counts['written'] = true === $write();
			} catch ( \Throwable $e ) {
				ErrorLog::add( 'rekey', $e );
				$counts['written'] = false;
			}
			if ( ! $counts['written'] ) {
				self::each_site( static function () use ( $salt ): void {
					$back = [ 'converted' => 0, 'failed' => 0 ];
					self::convert( self::derive( 'secretbox', $salt ), self::key( 'secretbox' ), $back );
					delete_option( self::BRIDGE );
				} );
			}
		}
		self::$keys = [];
		Audit::log( 'crypto.rekeyed', 'secrets', false === $counts['written'] ? 'failed' : ( $counts['failed'] ? 'partial' : 'success' ), $counts, false === $counts['written'] ? 'warning' : 'info' );
		return $counts;
	}

	/** Ends a change of the salts an hour later: converts what is left to the salts that are in use now and forgets the other key. Runs once a day. */
	public static function settle(): void {
		$data = get_option( self::BRIDGE );
		if ( ! is_array( $data ) || (int) ( $data['at'] ?? 0 ) > time() - HOUR_IN_SECONDS ) {
			return;
		}
		$now   = self::key( 'secretbox' );
		$other = self::bridged( $now );
		if ( null !== $other ) {
			$counts = [ 'converted' => 0, 'failed' => 0 ];
			self::convert( $other, $now, $counts );
		}
		delete_option( self::BRIDGE );
	}

	private static function convert( string $from, string $to, array &$counts ): void {
		$convert = static function ( string $cipher ) use ( $from, $to, &$counts ): ?string {
			$plain = self::open( $cipher, $from );
			if ( null === $plain ) {
				if ( null !== self::open( $cipher, $to ) ) {
					return $cipher; // Converted already.
				}
				++$counts['failed'];
				return null;
			}
			++$counts['converted'];
			return self::seal( $plain, $to );
		};
		Settings::convert_secrets( $convert );
		$kept = get_option( self::KEPT );
		if ( is_array( $kept ) ) {
			update_option( self::KEPT, array_map( static fn( $cipher ) => $convert( (string) $cipher ) ?? $cipher, $kept ), false );
		}
		do_action( 'alastor_rekey', $convert );
	}

	/** The other key while a change of the salts is not settled, or null. Each of the two is stored encrypted with the other. */
	private static function bridged( string $key ): ?string {
		$data = get_option( self::BRIDGE );
		return is_array( $data ) ? self::open( (string) ( $data['old'] ?? '' ), $key ) ?? self::open( (string) ( $data['new'] ?? '' ), $key ) : null;
	}

	/** The salts are shared by all sites of a network. */
	private static function each_site( callable $code ): void {
		if ( ! is_multisite() ) {
			$code();
			return;
		}
		foreach ( get_sites( [ 'fields' => 'ids', 'number' => 0 ] ) as $id ) {
			switch_to_blog( $id );
			try {
				$code();
			} finally {
				restore_current_blog();
			}
		}
	}

	private static function seal( string $plain, string $key ): string {
		$nonce = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		return self::PREFIX . base64_encode( $nonce . sodium_crypto_secretbox( $plain, $nonce, $key ) );
	}

	private static function open( string $cipher, string $key ): ?string {
		if ( ! self::is_encrypted( $cipher ) ) {
			return null;
		}
		$raw = base64_decode( substr( $cipher, strlen( self::PREFIX ) ), true );
		if ( false === $raw || strlen( $raw ) < SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + SODIUM_CRYPTO_SECRETBOX_MACBYTES ) {
			return null;
		}
		$plain = sodium_crypto_secretbox_open(
			substr( $raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ),
			substr( $raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ),
			$key
		);
		return false === $plain ? null : $plain;
	}

	private static function key( string $purpose ): string {
		return self::$keys[ get_current_blog_id() . $purpose ] ??= self::derive( $purpose, wp_salt( 'auth' ) );
	}

	private static function derive( string $purpose, string $salt ): string {
		return hash_hkdf( 'sha256', self::stored_key( self::OPTION ), 32, 'alastor|' . $purpose, $salt );
	}

	/**
	 * Reads a random 32-byte key from the options table, creating it once.
	 *
	 * An existing key is never replaced, because everything sealed with it would be lost. add_option()
	 * can replace one (it uses ON DUPLICATE KEY UPDATE and trusts the cache), so this asks the table itself.
	 */
	public static function stored_key( string $option ): string {
		global $wpdb;
		$key = base64_decode( (string) get_option( $option, '' ), true );
		if ( is_string( $key ) && 32 === strlen( $key ) ) {
			return $key;
		}
		$read  = static function () use ( $wpdb, $option ): ?string {
			$value = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $option ) );
			if ( '' !== $wpdb->last_error ) {
				throw new \RuntimeException( 'The ALASTOR encryption key could not be read: ' . $wpdb->last_error );
			}
			return $value;
		};
		$value = $read();
		if ( null === $value ) {
			$done = $wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')", $option, base64_encode( random_bytes( 32 ) ) ) );
			if ( false === $done ) {
				throw new \RuntimeException( 'The ALASTOR encryption key could not be stored: ' . $wpdb->last_error );
			}
			$value = $read(); // The one that is there now, also when another request was first.
		}
		wp_cache_delete( $option, 'options' );
		$missing = wp_cache_get( 'notoptions', 'options' );
		if ( is_array( $missing ) && isset( $missing[ $option ] ) ) {
			unset( $missing[ $option ] );
			wp_cache_set( 'notoptions', $missing, 'options' );
		}
		$key = base64_decode( (string) $value, true );
		if ( ! is_string( $key ) || 32 !== strlen( $key ) ) {
			throw new \RuntimeException( "The ALASTOR encryption key \"$option\" is damaged. It is not replaced, because stored data depends on it." );
		}
		return $key;
	}
}
