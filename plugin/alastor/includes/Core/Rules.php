<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Loads detection rules and lists. They are data only: JSON files inside the
 * plugin, checked before use. Nothing in them is ever run.
 */
final class Rules {

	/** @var array<string,array> */
	private static array $cache = [];
	/** @var string[] */
	private static array $errors = [];

	/**
	 * "scanner" loads every file in includes/Scanner/rules/, "scanner/php" only php.json. The first part is the
	 * folder name in lower case. Each rule gets "regex" (from pattern and flags) and "regexes" (from patterns).
	 *
	 * @return array[] Rules by id.
	 */
	public static function load( string $set ): array {
		if ( isset( self::$cache[ $set ] ) ) {
			return self::$cache[ $set ];
		}
		$rules = [];
		foreach ( self::files( $set ) as $file ) {
			foreach ( self::parse( $file )['rules'] ?? [] as $rule ) {
				$problem = self::problem( $rule );
				if ( '' === $problem && isset( $rules[ $rule['id'] ] ) ) {
					$problem = 'the id is used twice';
				}
				if ( '' !== $problem ) {
					self::error( basename( $file ) . ' ' . ( is_array( $rule ) && is_string( $rule['id'] ?? null ) ? $rule['id'] : '(no id)' ) . ': ' . $problem );
					continue;
				}
				$flags = (string) ( $rule['flags'] ?? '' );
				if ( isset( $rule['pattern'] ) ) {
					$rule['regex'] = self::regex( $rule['pattern'], $flags );
				}
				if ( isset( $rule['patterns'] ) ) {
					$rule['regexes'] = array_map( static fn( $p ) => self::regex( $p, $flags ), $rule['patterns'] );
				}
				$rules[ $rule['id'] ] = $rule;
			}
		}
		return self::$cache[ $set ] = $rules;
	}

	/** The "data" part of one file, for lists and tables. "scanner/known" reads includes/Scanner/rules/known.json. */
	public static function data( string $set ): array {
		$file = self::files( $set )[0] ?? null;
		return $file ? (array) ( self::parse( $file )['data'] ?? [] ) : [];
	}

	/** File name, version and number of rules of each file in a set. */
	public static function versions( string $set ): array {
		$out = [];
		foreach ( self::files( $set ) as $file ) {
			$json  = self::parse( $file );
			$out[] = [ 'file' => basename( $file, '.json' ), 'version' => (string) ( $json['version'] ?? '' ), 'updated' => (string) ( $json['updated'] ?? '' ), 'rules' => count( $json['rules'] ?? [] ) ];
		}
		return $out;
	}

	/** Problems found while loading. They also appear in Diagnostics. */
	public static function errors(): array {
		return self::$errors;
	}

	/** After the rules in use changed: the next load() reads them again. */
	public static function forget(): void {
		self::$cache = [];
	}

	public static function regex( string $pattern, string $flags = '' ): string {
		return '~' . str_replace( '~', '\~', $pattern ) . '~' . $flags;
	}

	/** @return string[] */
	private static function files( string $set ): array {
		if ( ! preg_match( '~^([a-z0-9]+)(?:/([a-z0-9-]+))?$~', $set, $m ) ) {
			return [];
		}
		foreach ( Plugin::folders() as $folder ) {
			if ( strtolower( $folder ) === $m[1] ) {
				$files = glob( ALASTOR_DIR . "includes/$folder/rules/" . ( $m[2] ?? '*' ) . '.json' ) ?: [];
				sort( $files );
				return $files;
			}
		}
		return [];
	}

	private static function parse( string $file ): array {
		$json = json_decode( (string) file_get_contents( $file ), true, 32 );
		// An imported rule pack may stand in for a built-in file. What it returns goes through the same checks below.
		function_exists( 'get_option' ) && get_option( 'alastor_rule_active' ) && Plugin::module( 'rule_updates' ); // It may not be loaded yet. Making it adds the filter. The scan from outside has no options.
		$json = apply_filters( 'alastor_rule_file', $json, str_replace( '\\', '/', $file ) );
		if ( ! is_array( $json ) || 1 !== ( $json['schema'] ?? null ) || ! is_string( $json['version'] ?? null ) || ! is_array( $json['rules'] ?? [] ) || ! is_array( $json['data'] ?? [] ) ) {
			self::error( basename( $file ) . ': not a valid rule file (needs schema 1, version, and rules or data)' );
			return [];
		}
		return $json;
	}

	private static function problem( mixed $rule ): string {
		if ( ! is_array( $rule ) ) {
			return 'not an object';
		}
		foreach ( [ 'id', 'version', 'title', 'severity', 'confidence' ] as $key ) {
			if ( ! is_string( $rule[ $key ] ?? null ) || '' === $rule[ $key ] ) {
				return "$key is missing";
			}
		}
		if ( ! preg_match( '/^[A-Za-z0-9][A-Za-z0-9._-]{1,79}$/', $rule['id'] ) ) {
			return 'the id has characters that are not allowed';
		}
		if ( ! isset( Findings::SEVERITIES[ $rule['severity'] ] ) || ! in_array( $rule['confidence'], Findings::CONFIDENCES, true ) ) {
			return 'unknown severity or confidence';
		}
		if ( ! preg_match( '/^[imsuxADU]*$/', (string) ( $rule['flags'] ?? '' ) ) ) {
			return 'flags that are not allowed';
		}
		$patterns = array_merge( isset( $rule['pattern'] ) ? [ $rule['pattern'] ] : [], (array) ( $rule['patterns'] ?? [] ) );
		foreach ( $patterns as $p ) {
			if ( ! is_string( $p ) || '' === $p || strlen( $p ) > 4000 || false === @preg_match( self::regex( $p, (string) ( $rule['flags'] ?? '' ) ), '' ) ) { // phpcs:ignore
				return 'a pattern does not compile';
			}
		}
		return '';
	}

	private static function error( string $text ): void {
		self::$errors[] = $text;
		ErrorLog::add( 'rules', $text );
	}
}
