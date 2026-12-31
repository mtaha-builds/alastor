<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Removes secrets from anything that is stored, logged or shown.
 */
final class Redact {

	public const MARK = '[redacted]';

	private const WORDS = [ 'pass', 'password', 'passwd', 'pwd', 'passphrase', 'secret', 'secrets', 'token', 'tokens', 'nonce', 'cookie', 'cookies', 'authorization', 'auth', 'apikey', 'salt', 'salts', 'session', 'credential', 'credentials', 'otp', 'totp', 'bearer', 'signature', 'pin', 'cvv' ];

	/** Keys whose value is a sentence written by ALASTOR. */
	private const SENTENCES = [ 'title', 'subject' ];

	/** Redacts values whose key names a secret, and secrets inside other strings. */
	public static function data( array $data, int $depth = 0 ): array {
		$out = [];
		foreach ( $data as $key => $value ) {
			if ( is_string( $key ) && self::is_secret_key( $key ) && ( is_string( $value ) && '' !== $value || is_array( $value ) && $value ) ) {
				$out[ $key ] = self::MARK;
			} elseif ( is_array( $value ) ) {
				$out[ $key ] = $depth < 8 ? self::data( $value, $depth + 1 ) : '[...]';
			} elseif ( is_string( $value ) ) {
				$out[ $key ] = in_array( $key, self::SENTENCES, true ) ? self::title( $value ) : self::text( $value );
			} elseif ( is_scalar( $value ) || null === $value ) {
				$out[ $key ] = $value;
			} else {
				$out[ $key ] = '[' . get_debug_type( $value ) . ']';
			}
		}
		return $out;
	}

	public static function is_secret_key( string $key ): bool {
		$plain = strtolower( (string) preg_replace( '/([a-z])([A-Z])/', '$1_$2', $key ) );
		if ( preg_match( '/(api|private|secret|access|auth|encryption|license|logged_in|secure_auth)_?key|recovery_codes?|backup_codes?|user_pass|pass_?hash/', $plain ) ) {
			return true;
		}
		return (bool) array_intersect( preg_split( '/[^a-z0-9]+/', $plain ) ?: [], self::WORDS );
	}

	/**
	 * For titles and subjects. They are sentences, so in "New application password: Backup tool" the words after
	 * the colon are a name. Every other form of a secret is removed as in text().
	 */
	public static function title( string $text ): string {
		return self::text( $text, true );
	}

	/** Removes secrets that appear inside free text, code lines and addresses. */
	public static function text( string $text, bool $sentence = false ): string {
		// A quoted text as a whole, with escaped quotes; one that is cut off runs to the end.
		$single = '\x27(?:[^\x27\\\\]++|\\\\(?:.|\z))++(?:\x27|\z)';
		$double = '\x22(?:[^\x22\\\\]++|\\\\(?:.|\z))++(?:\x22|\z)';
		// A name that contains a secret word, with anything before and after it: $db_password, STRIPE_SECRET_KEY.
		$name   = '(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]*(?:password|passwd|passphrase|pwd|secret(?!ar)|token(?!iz)|nonce|(?:api|private|access|auth|encryption|license|signing|secure|logged_in)[_-]?key|(?:db|user|ftp|smtp|admin)_?pass|(?<![A-Za-z0-9])pass(?![A-Za-z0-9]))[A-Za-z0-9_-]*';
		$is     = '[\x27"]?\s*\]?\s*(?:=>|={1,3}|:(?!:))\s*';
		// In a sentence, a colon and a space after two or more words only introduce a name.
		$words  = $sentence ? '(?!(?<=[A-Za-z] )[A-Za-z0-9_.-]+:\s)' : '';
		$rules  = [
			// define( 'DB_PASSWORD', '...' ) and the salts.
			'/(define\s*\(\s*[\'"][A-Z0-9_]*(?:PASS|SECRET|SALT|KEY|TOKEN)[A-Z0-9_]*[\'"]\s*,\s*)(?:' . $single . '|' . $double . ')/is' => '$1\'' . self::MARK . '\'',
			// mysqli_connect( host, user, password ), new PDO(...), new wpdb(...): every text in the brackets.
			'/\b(?:mysqli?_(?:real_|p)?connect|new\s+\\\\?(?:mysqli|PDO|wpdb))\s*\((?:[^\x27";]++|' . $single . '|' . $double . ')*+/is' => static fn( $m ) => (string) preg_replace( "/$single|$double/s", "'" . self::MARK . "'", $m[0] ),
			// Authorization: Bearer xyz.
			'/\b(authorization\s*[:=]\s*(?:bearer|basic|digest)?\s*)[^\s"\',;]+/i' => '$1' . self::MARK,
			'/\b(bearer\s+)[A-Za-z0-9._~+\/=-]{12,}/i' => '$1' . self::MARK,
			// user:pass@host.
			'~(://[^/\s:@]+:)[^@\s/]+@~' => '$1' . self::MARK . '@',
			// password=..., "token": "...".
			'/(' . $name . $is . ')' . $single . '/is' => '$1\'' . self::MARK . '\'',
			'/(' . $name . $is . ')' . $double . '/is' => '$1"' . self::MARK . '"',
			// Without quotes, for example in an .env file. After a PHP variable that is code, not a password.
			'/((?<!\$)' . $words . $name . $is . ')[^\s\'"&,;]{3,}/i' => '$1' . self::MARK,
			// WordPress login cookies and password hashes.
			'/(wordpress_(?:logged_in|sec)_[a-f0-9]{32}\s*=\s*)[^;\s]+/i' => '$1' . self::MARK,
			'/\$(?:P|H|2[aby]|wp\$2[aby]|argon2id?)\$[A-Za-z0-9.\/$=,+]{20,}/' => self::MARK,
			'/-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/s' => self::MARK,
		];
		foreach ( $rules as $pattern => $replacement ) {
			$clean = is_string( $replacement ) ? preg_replace( $pattern, $replacement, $text ) : preg_replace_callback( $pattern, $replacement, $text );
			if ( null === $clean ) {
				return '[not shown: too complex to redact safely]';
			}
			$text = $clean;
		}
		return $text;
	}

	/** Also hides where the site lives on the server. For diagnostics. */
	public static function paths( string $text ): string {
		$root = rtrim( Paths::root(), '/' );
		$text = str_ireplace( [ str_replace( '/', '\\', $root ), $root ], '[site]', $text );
		$own  = rtrim( ALASTOR_DIR, '/' );
		return str_ireplace( [ str_replace( '/', '\\', $own ), $own ], '[alastor]', $text );
	}
}
