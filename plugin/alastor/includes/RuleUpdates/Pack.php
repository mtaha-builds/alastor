<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\RuleUpdates;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

defined( 'ABSPATH' ) || exit;

/**
 * The file format of a rule pack, without any WordPress code, so that the
 * plugin and tools/alastor-rules.php check packs in exactly the same way.
 *
 * A signed pack is JSON: { "alastor_rule_pack": 1, "key_id", "signature", "pack" }.
 * "pack" is the base64 text of the exact bytes that were signed (Ed25519).
 * Inside is JSON again: { schema, name, version, created, notes, files }.
 * "files" holds rule files by set name, e.g. "scanner/php". They are data only.
 */
final class Pack {

	public const MAX_BYTES = 3145728;
	private const PREFIX   = "alastor-rule-pack-v1\n"; // Signed with the content, so a signature made for something else is never valid here.
	private const SEVERITY = [ 'critical', 'high', 'medium', 'low', 'info' ];
	private const TRUST    = [ 'confirmed', 'high', 'medium', 'low' ];

	/** Short name of a public key: the first 16 hexadecimal characters of its SHA-256. */
	public static function key_id( string $public ): string {
		return substr( hash( 'sha256', $public ), 0, 16 );
	}

	/** A public key from its base64 text, or null. */
	public static function key( string $text ): ?string {
		$raw = base64_decode( trim( $text ), true );
		return is_string( $raw ) && SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES === strlen( $raw ) ? $raw : null;
	}

	/** @param string $secret 64-byte Ed25519 secret key. */
	public static function sign( string $json, string $secret ): string {
		$public = sodium_crypto_sign_publickey_from_secretkey( $secret );
		return json_encode( [
			'alastor_rule_pack' => 1,
			'key_id'          => self::key_id( $public ),
			'signature'       => base64_encode( sodium_crypto_sign_detached( self::PREFIX . $json, $secret ) ),
			'pack'            => base64_encode( $json ),
		], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . "\n";
	}

	/**
	 * Checks the signature first and reads the content only when it is valid.
	 *
	 * @param string[] $keys Trusted public keys (32 raw bytes each).
	 * @return array{pack:array,key_id:string}
	 * @throws \UnexpectedValueException With the reason. The code is 1 when only the key is unknown.
	 */
	public static function open( string $file, array $keys ): array {
		if ( strlen( $file ) > self::MAX_BYTES ) {
			throw new \UnexpectedValueException( 'The file is larger than 3 MB.' );
		}
		$box = json_decode( $file, true, 4 );
		if ( ! is_array( $box ) || 1 !== ( $box['alastor_rule_pack'] ?? null ) || ! is_string( $box['pack'] ?? null ) || ! is_string( $box['signature'] ?? null ) ) {
			throw new \UnexpectedValueException( 'This is not a signed ALASTOR rule pack.' );
		}
		$json = base64_decode( $box['pack'], true );
		$sig  = base64_decode( $box['signature'], true );
		if ( ! is_string( $json ) || ! is_string( $sig ) || SODIUM_CRYPTO_SIGN_BYTES !== strlen( $sig ) ) {
			throw new \UnexpectedValueException( 'The signature or the content is damaged.' );
		}
		$known = false;
		foreach ( $keys as $key ) {
			if ( sodium_crypto_sign_verify_detached( $sig, self::PREFIX . $json, $key ) ) {
				$pack = json_decode( $json, true, 32 );
				self::check( $pack );
				return [ 'pack' => $pack, 'key_id' => self::key_id( $key ) ];
			}
			$known = $known || self::key_id( $key ) === ( $box['key_id'] ?? '' );
		}
		if ( $known ) {
			throw new \UnexpectedValueException( 'The signature does not fit the content. The file was changed after it was signed.' );
		}
		$id = is_string( $box['key_id'] ?? null ) && preg_match( '/^[a-f0-9]{16}$/', $box['key_id'] ) ? $box['key_id'] : '-';
		throw new \UnexpectedValueException( "The pack is signed with a key that is not trusted here (key id $id).", 1 );
	}

	/** Checks the whole content of a pack. @throws \UnexpectedValueException */
	public static function check( mixed $pack ): void {
		if ( ! is_array( $pack ) || 1 !== ( $pack['schema'] ?? null ) ) {
			throw new \UnexpectedValueException( 'The pack needs "schema": 1.' );
		}
		$extra = array_diff( array_keys( $pack ), [ 'schema', 'name', 'version', 'created', 'notes', 'min_alastor', 'files' ] );
		if ( $extra ) {
			throw new \UnexpectedValueException( 'The pack has unknown parts: ' . self::plain( implode( ', ', $extra ) ) );
		}
		foreach ( [ 'name' => '/^[a-z0-9][a-z0-9-]{1,59}$/', 'version' => '/^\d{1,5}(\.\d{1,5}){1,3}$/', 'created' => '/^\d{4}-\d\d-\d\d$/' ] as $k => $form ) {
			if ( ! is_string( $pack[ $k ] ?? null ) || ! preg_match( $form, $pack[ $k ] ) ) {
				throw new \UnexpectedValueException( "The pack has no valid \"$k\"." );
			}
		}
		if ( ! is_string( $pack['notes'] ?? '' ) || strlen( $pack['notes'] ?? '' ) > 5000 || ! preg_match( '/^\d+(\.\d+){1,3}$/', (string) ( $pack['min_alastor'] ?? '1.0.0' ) ) ) {
			throw new \UnexpectedValueException( 'The notes or "min_alastor" are not valid.' );
		}
		if ( ! is_array( $pack['files'] ?? null ) || ! $pack['files'] || count( $pack['files'] ) > 100 ) {
			throw new \UnexpectedValueException( 'The pack needs 1 to 100 rule files.' );
		}
		foreach ( $pack['files'] as $set => $file ) {
			if ( ! preg_match( '~^[a-z0-9]+/[a-z0-9-]+$~', (string) $set ) ) {
				throw new \UnexpectedValueException( 'A rule file has a name that is not allowed: ' . self::plain( (string) $set ) );
			}
			$problem = self::file_problem( $file );
			if ( '' !== $problem ) {
				throw new \UnexpectedValueException( "$set: $problem" );
			}
		}
	}

	/** What is wrong with one rule file, or an empty text. */
	public static function file_problem( mixed $f ): string {
		if ( ! is_array( $f ) || 1 !== ( $f['schema'] ?? null ) || ! is_string( $f['version'] ?? null ) || ! preg_match( '/^\d{1,5}(\.\d{1,5}){1,3}$/', $f['version'] ) ) {
			return 'needs "schema": 1 and a version such as 1.0.1';
		}
		if ( ! is_array( $f['rules'] ?? [] ) || ! is_array( $f['data'] ?? [] ) || ( empty( $f['rules'] ) && empty( $f['data'] ) ) ) {
			return 'needs rules or data';
		}
		if ( ! array_is_list( $f['rules'] ?? [] ) || count( $f['rules'] ?? [] ) > 10000 ) {
			return 'the rules must be a list of at most 10,000';
		}
		$seen = [];
		foreach ( $f['rules'] ?? [] as $n => $r ) {
			$name    = is_array( $r ) && is_string( $r['id'] ?? null ) ? self::plain( $r['id'] ) : '#' . ( $n + 1 );
			$problem = self::rule_problem( $r );
			if ( '' === $problem && isset( $seen[ $r['id'] ] ) ) {
				$problem = 'the id is used twice';
			}
			if ( '' !== $problem ) {
				return "rule $name: $problem";
			}
			$seen[ $r['id'] ] = true;
		}
		return '';
	}

	/** @return array<array{0:string,1:string}> Every pattern of a rule with its flags, also those outside "pattern" and "patterns". */
	private static function all_patterns( array $r ): array {
		$flags = (string) ( $r['flags'] ?? '' );
		$own   = array_merge( [ $r['pattern'] ?? null ], array_values( (array) ( $r['patterns'] ?? [] ) ), array_values( (array) ( $r['not'] ?? [] ) ), [ $r['follow']['pattern'] ?? null, $r['follow']['until'] ?? null ] );
		$named = isset( $r['when'] ) ? [] : [ $r['name'] ?? null ]; // In a virtual patch it is the name of the plugin.
		return array_merge(
			array_map( static fn( $p ) => [ $p, $flags ], array_values( array_filter( $own, 'is_string' ) ) ),
			array_map( static fn( $p ) => [ $p, 'i' ], array_values( array_filter( $named, 'is_string' ) ) ),
			self::patch_patterns( $r['when'] ?? null )
		);
	}

	/**
	 * The patterns in the conditions of a virtual patch, as Firewall\Patches reads them: one set of conditions, or a list
	 * of sets. Names of headers and of "cookies" are compared as they are and are no patterns.
	 *
	 * @return array<array{0:string,1:string}>
	 */
	private static function patch_patterns( mixed $when ): array {
		$out = [];
		foreach ( is_array( $when ) ? ( array_is_list( $when ) ? $when : [ $when ] ) : [] as $set ) {
			if ( ! is_array( $set ) ) {
				continue;
			}
			$any = [ $set['route'] ?? null, $set['path'] ?? null, $set['uri'] ?? null, $set['field'] ?? null, $set['value'] ?? null, $set['cookie']['name'] ?? null, $set['cookie']['value'] ?? null ];
			foreach ( is_array( $set['fields'] ?? null ) ? $set['fields'] : [] as $f ) {
				array_push( $any, $f['name'] ?? null, $f['value'] ?? null );
			}
			foreach ( array_filter( $any, 'is_string' ) as $p ) {
				$out[] = [ $p, 'i' ];
			}
			foreach ( is_array( $set['headers'] ?? null ) ? $set['headers'] : [] as $h ) { // Compared in exact case.
				foreach ( array_filter( [ $h['value'] ?? null, $h['not'] ?? null ], 'is_string' ) as $p ) {
					$out[] = [ $p, '' ];
				}
			}
		}
		return $out;
	}

	/**
	 * Names the first rule with a pattern that could slow down every page, or returns an empty text. See Slow.
	 *
	 * @param array[] $rules
	 */
	public static function slow_rule( array $rules ): string {
		require_once __DIR__ . '/Slow.php'; // The tools have no autoloader.
		static $known = [];
		foreach ( $rules as $r ) {
			foreach ( self::all_patterns( $r ) as [ $p, $flags ] ) {
				if ( $known[ "$flags~$p" ] ??= Slow::is( $p, $flags ) ) {
					return self::plain( (string) ( $r['id'] ?? '-' ) );
				}
			}
		}
		return '';
	}

	private static function rule_problem( mixed $r ): string {
		if ( ! is_array( $r ) ) {
			return 'is not an object';
		}
		foreach ( [ 'id', 'version', 'title', 'severity', 'confidence' ] as $k ) {
			if ( ! is_string( $r[ $k ] ?? null ) || '' === $r[ $k ] || strlen( $r[ $k ] ) > 300 ) {
				return "\"$k\" is missing or too long";
			}
		}
		if ( ! preg_match( '/^[A-Za-z0-9][A-Za-z0-9._-]{1,79}$/', $r['id'] ) ) {
			return 'the id has characters that are not allowed';
		}
		if ( ! in_array( $r['severity'], self::SEVERITY, true ) || ! in_array( $r['confidence'], self::TRUST, true ) ) {
			return 'unknown severity or confidence';
		}
		$flags = $r['flags'] ?? '';
		if ( ! is_string( $flags ) || ! preg_match( '/^[imsuxADU]*$/', $flags ) ) {
			return 'flags that are not allowed';
		}
		if ( ! is_array( $r['patterns'] ?? [] ) ) {
			return '"patterns" must be a list';
		}
		foreach ( array_merge( array_key_exists( 'pattern', $r ) ? [ $r['pattern'] ] : [], $r['patterns'] ?? [] ) as $p ) {
			if ( ! is_string( $p ) || '' === $p || strlen( $p ) > 4000 || false === @preg_match( '~' . str_replace( '~', '\~', $p ) . '~' . $flags, '' ) ) { // phpcs:ignore
				return 'a pattern does not compile';
			}
			if ( '' === $p || 1 === @preg_match( '~' . str_replace( '~', '\~', $p ) . '~' . $flags, '' ) ) { // phpcs:ignore
				return 'a pattern matches empty text, so it would match everything';
			}
		}
		foreach ( self::all_patterns( $r ) as [ $p, $with ] ) {
			if ( strlen( $p ) > 4000 || false === @preg_match( '~' . str_replace( '~', '\~', $p ) . '~' . $with, '' ) ) { // phpcs:ignore
				return 'a pattern in "name", "not", "follow" or "when" does not compile';
			}
		}
		return '';
	}

	/**
	 * Compares a new rule file with the one in use. Refuses a file that lacks something every rule in use has,
	 * because the feature that reads it may depend on it.
	 *
	 * @return array{problem:string,added:string[],changed:string[],removed:string[]}
	 */
	public static function compare( array $old, array $new ): array {
		$by  = static fn( array $f ) => array_column( $f['rules'] ?? [], null, 'id' );
		$a   = $by( $old );
		$b   = $by( $new );
		$out = [
			'problem' => '',
			'added'   => array_values( array_map( 'strval', array_keys( array_diff_key( $b, $a ) ) ) ),
			'removed' => array_values( array_map( 'strval', array_keys( array_diff_key( $a, $b ) ) ) ),
			'changed' => [],
		];
		foreach ( array_intersect_key( $b, $a ) as $id => $rule ) {
			if ( $rule != $a[ $id ] ) { // phpcs:ignore -- the order of the parts does not matter.
				$out['changed'][] = (string) $id;
			}
		}
		if ( $a ) {
			$need = array_shift( $a );
			foreach ( $a as $rule ) {
				$need = array_filter( $need, static fn( $v, $k ) => array_key_exists( $k, $rule ) && gettype( $rule[ $k ] ) === gettype( $v ), ARRAY_FILTER_USE_BOTH );
			}
			foreach ( $b as $id => $rule ) {
				foreach ( $need as $k => $v ) {
					if ( gettype( $rule[ $k ] ?? null ) !== gettype( $v ) ) {
						$out['problem'] = "rule $id: \"$k\" is missing or has another type than in the rules in use";
						return $out;
					}
				}
			}
		}
		foreach ( $old['data'] ?? [] as $k => $v ) {
			if ( is_string( $k ) && gettype( $new['data'][ $k ] ?? null ) !== gettype( $v ) ) {
				$out['problem'] = "the data \"$k\" is missing or has another type than the data in use";
			}
		}
		return $out;
	}

	private static function plain( string $s ): string {
		return substr( (string) preg_replace( '/[^A-Za-z0-9._ ,\/-]/', '?', $s ), 0, 120 );
	}
}
