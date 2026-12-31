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
 * All settings live in one option, one section per module.
 */
final class Settings {

	public const OPTION = 'alastor_settings';

	/** @var array<string,true> Secrets that stay as they are in the update that runs now. */
	private static array $kept = [];

	/** "scanner.schedule" or "scanner". Encrypted settings come back encrypted; use secret(). */
	public static function get( string $key, mixed $default = null ): mixed {
		$parts = explode( '.', $key );
		$value = self::section( array_shift( $parts ) );
		foreach ( $parts as $part ) {
			if ( ! is_array( $value ) || ! array_key_exists( $part, $value ) ) {
				return $default;
			}
			$value = $value[ $part ];
		}
		return $value;
	}

	/** Saved values of a section on top of its defaults. */
	public static function section( string $id ): array {
		$all = get_option( self::OPTION, [] );
		return array_replace( self::defaults( $id ), is_array( $all[ $id ] ?? null ) ? $all[ $id ] : [] );
	}

	/** Plain text of an encrypted setting, or null when it is empty or unreadable. */
	public static function secret( string $key ): ?string {
		$value = self::get( $key );
		return is_string( $value ) && '' !== $value ? Crypto::decrypt( $value ) : null;
	}

	/**
	 * Saves one section. Settings that are not passed keep their value.
	 *
	 * @throws \InvalidArgumentException When the module refuses the values.
	 */
	public static function update( string $id, array $values ): array {
		$source = self::source( $id );
		if ( ! $source ) {
			throw new \InvalidArgumentException( sprintf( 'Unknown settings section "%s".', $id ) );
		}
		[ $clean, $old ] = self::alone( static fn() => self::merge( $source, $id, $values ) );

		$changed = array_values( array_filter( array_keys( $clean ), static fn( $k ) => ( $old[ $k ] ?? null ) !== $clean[ $k ] ) );
		if ( $changed ) {
			Audit::log( 'settings.saved', $id, 'success', [ 'changed' => $changed ] );
			do_action( 'alastor_settings_saved', $id, self::section( $id ), $old );
		}
		return self::section( $id );
	}

	/**
	 * All sections share one option. Two requests that save at the same moment would each write back the
	 * other's old values, and a protection could go off without a word. So only one process writes at a time,
	 * and it starts from what the database holds now, not from the copy this request read when it began.
	 */
	private static function alone( callable $code ): mixed {
		return Db::locked( 'settings', static function () use ( $code ): mixed {
			self::refresh();
			return $code();
		}, 10 );
	}

	/** Makes the next get_option() read the database, also where an object cache keeps options between requests. */
	private static function refresh(): void {
		global $wpdb;
		$wpdb->get_var( $wpdb->prepare( "SELECT 1 FROM {$wpdb->options} WHERE option_name = %s", self::OPTION ) );
		if ( '' !== $wpdb->last_error ) {
			// get_option() would answer "no settings", and saving that would reset every module.
			throw new \RuntimeException( 'The settings could not be read, so nothing was saved: ' . $wpdb->last_error );
		}
		foreach ( [ 'alloptions', self::OPTION, 'notoptions' ] as $key ) {
			wp_cache_delete( $key, 'options' );
		}
	}

	/** @return array{0:array,1:array} The section as saved, and as it was. */
	private static function merge( Module $source, string $id, array $values ): array {
		$old   = self::section( $id );
		$in    = array_replace( $old, $values );
		$keep  = [];
		$names = $source->secrets();
		foreach ( $old as $key => $value ) {
			if ( Crypto::is_encrypted( $value ) && ! in_array( $key, $names, true ) ) {
				$names[] = $key;
			}
		}
		foreach ( $names as $name ) {
			$new = $values[ $name ] ?? null;
			if ( is_array( $new ) && ! empty( $new['clear'] ) ) {
				$in[ $name ] = '';
			} elseif ( ! is_string( $new ) || Crypto::is_encrypted( $new ) ) {
				// Not sent, null, or the { "set": true } the browser got: keep the stored one.
				$keep[ $name ] = $old[ $name ] ?? '';
				$in[ $name ]   = '';
			}
		}
		$visible = $old;
		foreach ( $names as $name ) {
			$visible[ $name ] = '';
		}
		self::$kept = [];
		foreach ( array_filter( $keep, static fn( $v ) => is_string( $v ) && '' !== $v ) as $name => $unused ) {
			self::$kept[ "$id.$name" ] = true;
		}
		try {
			$clean = $source->sanitize( $in, $visible );
		} finally {
			self::$kept = [];
		}
		foreach ( $names as $name ) {
			if ( array_key_exists( $name, $keep ) ) {
				$clean[ $name ] = $keep[ $name ];
				continue;
			}
			$plain = $clean[ $name ] ?? $in[ $name ];
			if ( Crypto::is_encrypted( $plain ) ) {
				continue;
			}
			$clean[ $name ] = is_string( $plain ) && '' !== $plain ? Crypto::encrypt( $plain ) : '';
		}

		$all = get_option( self::OPTION, [] );
		$all = is_array( $all ) ? $all : [];
		$all[ $id ] = $clean;
		update_option( self::OPTION, $all, true );
		return [ $clean, $old ];
	}

	/** For sanitize(), which sees an empty text for a secret that was not entered again: true when one is stored and stays. */
	public static function keeps( string $key ): bool {
		return isset( self::$kept[ $key ] );
	}

	/** Encrypts values that were stored before their setting became a secret. */
	public static function seal( string $id, array $names ): void {
		$open = static fn( $all ) => array_filter( $names, static fn( $n ) => is_string( $all[ $id ][ $n ] ?? null ) && '' !== $all[ $id ][ $n ] && ! Crypto::is_encrypted( $all[ $id ][ $n ] ) );
		if ( ! $open( get_option( self::OPTION, [] ) ) ) {
			return; // This runs on every request, so there is no lock without a reason.
		}
		self::alone( static function () use ( $id, $open ): void {
			$all = get_option( self::OPTION, [] );
			foreach ( $open( $all ) as $name ) {
				$all[ $id ][ $name ] = Crypto::encrypt( $all[ $id ][ $name ] );
			}
			update_option( self::OPTION, $all, true );
		} );
	}

	/** Back to the defaults. Stored secrets of the section are removed too. */
	public static function reset( string $id ): array {
		$old = self::alone( static function () use ( $id ): array {
			$old = self::section( $id );
			$all = (array) get_option( self::OPTION, [] );
			unset( $all[ $id ] );
			update_option( self::OPTION, $all, true );
			return $old;
		} );
		Audit::log( 'settings.reset', $id, 'success' );
		do_action( 'alastor_settings_saved', $id, self::section( $id ), $old );
		return self::section( $id );
	}

	/** What the browser may see: a secret becomes { "set": true|false }. */
	public static function visible( string $id ): array {
		$source = self::source( $id );
		$out    = self::section( $id );
		foreach ( $out as $key => $value ) {
			if ( Crypto::is_encrypted( $value ) || ( $source && in_array( $key, $source->secrets(), true ) ) ) {
				$out[ $key ] = [ 'set' => '' !== $value && null !== $value ];
			}
		}
		return $out;
	}

	/** Ids of all sections. */
	public static function sections(): array {
		return array_merge( array_keys( Core::sections() ), array_keys( Plugin::modules() ) );
	}

	public static function defaults( string $id ): array {
		static $cache = [];
		if ( ! isset( $cache[ $id ] ) ) {
			$source = self::source( $id );
			if ( ! $source ) {
				return [];
			}
			$cache[ $id ] = (array) Plugin::guard( $id . ' defaults', static fn() => $source->defaults(), [] );
		}
		return $cache[ $id ];
	}

	/** Keeps known keys only and casts each one to the type of its default. */
	public static function coerce( array $in, array $defaults ): array {
		$out = [];
		foreach ( $defaults as $key => $default ) {
			$value       = $in[ $key ] ?? $default;
			$out[ $key ] = match ( true ) {
				is_bool( $default )  => is_string( $value ) ? ! in_array( strtolower( $value ), [ '', '0', 'false', 'off', 'no' ], true ) : (bool) $value,
				is_int( $default )   => is_numeric( $value ) ? (int) $value : $default,
				is_float( $default ) => is_numeric( $value ) ? (float) $value : $default,
				is_array( $default ) => is_array( $value ) ? self::clean_list( $value ) : $default,
				default              => is_scalar( $value ) ? sanitize_textarea_field( (string) $value ) : (string) $default,
			};
		}
		return $out;
	}

	/** @internal Used by Crypto::rekey(). */
	public static function convert_secrets( callable $convert ): void {
		self::alone( static function () use ( $convert ): void {
			$all = get_option( self::OPTION, [] );
			$all = is_array( $all ) ? $all : [];
			foreach ( $all as $section => $values ) {
				foreach ( (array) $values as $key => $value ) {
					if ( Crypto::is_encrypted( $value ) ) {
						$all[ $section ][ $key ] = $convert( $value ) ?? $value;
					}
				}
			}
			update_option( self::OPTION, $all, true );
		} );
	}

	private static function source( string $id ): ?Module {
		return Core::sections()[ $id ] ?? Plugin::module( $id );
	}

	private static function clean_list( array $list ): array {
		return map_deep( $list, static fn( $v ) => is_string( $v ) ? sanitize_textarea_field( $v ) : ( is_scalar( $v ) ? $v : '' ) );
	}
}
