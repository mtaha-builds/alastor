<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Tripwires;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Host;
use Alastor\Core\Paths;
use Alastor\Core\Settings;
use Alastor\Core\Vault;

defined( 'ABSPATH' ) || exit;

/**
 * The decoy file and the decoy setting: makes them, compares them with what was
 * made, and takes them away. The value of the setting is kept only as a hash
 * here, so this record does not give it away.
 */
final class Decoys {

	private const STATE   = 'alastor_tripwires';         // Autoloaded and small: read on every request.
	private const CHECKED = 'alastor_tripwires_checked'; // Not autoloaded: time and problem of the last check.
	private const HOLD    = 'alastor_tripwires_hold';
	public const VALUE    = '/(?<![a-z0-9])[a-z]{2}_[0-9a-f]{40}(?![0-9a-f])/';

	/** True while ALASTOR itself writes the setting. */
	public static bool $own = false;

	public static function state( string $wire = '' ): array {
		$s = get_option( self::STATE, [] );
		$s = is_array( $s ) ? $s : [];
		return '' === $wire ? $s : ( is_array( $s[ $wire ] ?? null ) ? $s[ $wire ] : [] );
	}

	/**
	 * One process at a time, with the record as the database has it now. Otherwise two
	 * requests could each place a decoy, and one of them would never be removed.
	 */
	private static function alone( callable $code ): mixed {
		return Db::locked( 'tripwires', static function () use ( $code ): mixed {
			foreach ( [ 'alloptions', self::STATE, 'notoptions' ] as $key ) {
				wp_cache_delete( $key, 'options' );
			}
			return $code();
		}, 10 );
	}

	private static function save( string $wire, ?array $data ): void {
		self::alone( static function () use ( $wire, $data ): void {
			$s = self::state();
			unset( $s[ $wire ] );
			update_option( self::STATE, $data ? $s + [ $wire => $data ] : $s, true );
		} );
	}

	public static function checked( string $wire ): array {
		$c = get_option( self::CHECKED, [] );
		return ( is_array( $c ) ? $c[ $wire ] ?? [] : [] ) + [ 'at' => null, 'problem' => '' ];
	}

	private static function note( string $wire, string $problem ): void {
		$c          = get_option( self::CHECKED, [] );
		$c          = is_array( $c ) ? $c : [];
		$c[ $wire ] = [ 'at' => '' === $problem ? time() : ( $c[ $wire ]['at'] ?? null ), 'problem' => $problem ];
		update_option( self::CHECKED, $c, false );
	}

	/** Whether the server lets WordPress see that somebody opens the file: result of the last test, null before one. */
	public static function web( ?bool $seen = null ): ?bool {
		$c = get_option( self::CHECKED, [] );
		$c = is_array( $c ) ? $c : [];
		if ( null !== $seen ) {
			$c['web'] = $seen;
			update_option( self::CHECKED, $c, false );
		}
		return isset( $c['web'] ) ? (bool) $c['web'] : null;
	}

	/** Makes what is switched on and missing, removes what is switched off. */
	public static function sync(): void {
		self::alone( static function (): void {
			foreach ( [ 'file', 'setting' ] as $wire ) {
				$on = (bool) Settings::get( "tripwires.{$wire}_on" );
				if ( $on && ! self::state( $wire ) ) {
					self::arm( $wire );
				} elseif ( ! $on && self::state( $wire ) ) {
					self::disarm( $wire );
				}
			}
		} );
	}

	public static function unfit_text(): string {
		return __( 'This server ignores .htaccess files, so opening the file would go unnoticed. ALASTOR places none here.', 'alastor' );
	}

	public static function arm( string $wire ): bool {
		$made = 'file' === $wire ? self::make_file() : self::make_setting();
		if ( is_string( $made ) ) {
			self::note( $wire, $made );
			return false;
		}
		self::save( $wire, $made + [ 'at' => time(), 'tripped' => 0, 'how' => '' ] );
		self::note( $wire, '' );
		return true;
	}

	/** @return array|string State, or the problem. */
	private static function make_file(): array|string {
		if ( ! Host::reads_htaccess() ) {
			return self::unfit_text();
		}
		$pick = static fn( array $l ) => $l[ random_int( 0, count( $l ) - 1 ) ];
		$dir  = $pick( [ 'old-site', 'archive', 'transfer', 'handover' ] ) . '-' . bin2hex( random_bytes( 5 ) );
		$name = $pick( [ 'contacts', 'members', 'orders', 'accounts' ] ) . '-' . bin2hex( random_bytes( 3 ) ) . '.csv';
		$text = "ref,area,state\n";
		for ( $i = 0; $i < 8; $i++ ) {
			$text .= bin2hex( random_bytes( 4 ) ) . ',' . $pick( [ 'north', 'south', 'east', 'west' ] ) . ",moved\n";
		}
		// Sends requests for this folder to WordPress, so that reading it can be noticed.
		$index = (string) wp_parse_url( site_url( '/index.php' ), PHP_URL_PATH );
		$guard = "<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule ^ \"" . str_replace( [ '"', '%', '$' ], [ '', '\%', '\$' ], rawurldecode( $index ) ) . "\" [L]\n</IfModule>\n";
		$path  = WP_CONTENT_DIR . '/' . $dir;
		if ( ! wp_is_writable( WP_CONTENT_DIR ) || ! @mkdir( $path, 0755 ) ) { // phpcs:ignore
			return __( 'The decoy file could not be made, because the folder wp-content is not writable.', 'alastor' );
		}
		$ok = strlen( $text ) === @file_put_contents( "$path/$name", $text ) && strlen( $guard ) === @file_put_contents( "$path/.htaccess", $guard ); // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite -- A decoy folder in wp-content, not in the plugin folder. It is removed when the plugin is deactivated.
		if ( ! $ok ) {
			@unlink( "$path/$name" ); // phpcs:ignore
			@unlink( "$path/.htaccess" ); // phpcs:ignore
			@rmdir( $path ); // phpcs:ignore
			return __( 'The decoy file could not be written completely. The disk may be full.', 'alastor' );
		}
		return [ 'dir' => $dir, 'name' => $name, 'sha256' => hash( 'sha256', $text ), 'guard' => hash( 'sha256', $guard ) ];
	}

	private static function make_setting(): array|string {
		$pick = static fn( array $l ) => $l[ random_int( 0, count( $l ) - 1 ) ];
		do {
			$name = $pick( [ 'newsletter', 'mailer', 'billing', 'crm', 'shipping' ] ) . '_' . bin2hex( random_bytes( 2 ) ) . '_api_key_' . $pick( [ 'old', 'v1', 'legacy' ] );
		} while ( null !== self::raw( $name ) );
		$value     = chr( random_int( 97, 122 ) ) . chr( random_int( 97, 122 ) ) . '_' . bin2hex( random_bytes( 20 ) );
		self::$own = true;
		$ok        = add_option( $name, $value, '', false );
		self::$own = false;
		return $ok ? [ 'name' => $name, 'sha256' => hash( 'sha256', $value ) ] : __( 'The decoy setting could not be stored in the database.', 'alastor' );
	}

	/**
	 * Takes a decoy away. A file that is no longer the one ALASTOR made goes to quarantine first.
	 *
	 * @return string Path of a file that could not be taken away, or ''.
	 */
	public static function disarm( string $wire ): string {
		$s = self::state( $wire );
		self::save( $wire, null );
		if ( ! $s ) {
			return '';
		}
		if ( 'setting' === $wire ) {
			self::$own = true;
			delete_option( $s['name'] );
			self::$own = false;
			return '';
		}
		$dir  = self::dir( $s );
		$left = '';
		foreach ( [ $s['name'] => $s['sha256'], '.htaccess' => $s['guard'] ] as $name => $sha ) {
			$path = "$dir/$name";
			if ( ! is_file( $path ) || is_link( $path ) ) {
				continue;
			}
			if ( hash_equals( $sha, (string) @hash_file( 'sha256', $path ) ) ) { // phpcs:ignore
				@unlink( $path ); // phpcs:ignore
			} else {
				Vault::quarantine( $path, [ 'kind' => 'quarantine', 'reason' => __( 'Changed decoy file', 'alastor' ) ] );
			}
			clearstatcache( true, $path );
			$left = file_exists( $path ) ? Paths::rel( $path ) : $left;
		}
		if ( is_dir( $dir ) && ! is_link( $dir ) && [] === array_diff( (array) @scandir( $dir ), [ '.', '..' ] ) ) { // phpcs:ignore
			@rmdir( $dir ); // phpcs:ignore -- Files somebody else put there stay for the scanner.
		}
		return $left;
	}

	private static function dir( array $s ): string {
		return WP_CONTENT_DIR . '/' . basename( (string) $s['dir'] );
	}

	public static function path( array $s ): string {
		return self::dir( $s ) . '/' . basename( (string) $s['name'] );
	}

	public static function rel( array $s ): string {
		return Paths::rel( self::path( $s ) );
	}

	/** The stored value, past the object cache and every filter. Null when there is no row. */
	public static function raw( string $name ): ?string {
		global $wpdb;
		return $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM $wpdb->options WHERE option_name = %s", $name ) );
	}

	/**
	 * Compares a decoy with what was made. Changes nothing.
	 *
	 * @return array{how:string,problem:string,evidence:array}
	 */
	public static function look( string $wire ): array {
		global $wpdb;
		$s    = self::state( $wire );
		$say  = static fn( string $how, array $evidence = [], string $problem = '' ) => [ 'how' => $how, 'problem' => $problem, 'evidence' => $evidence ];
		if ( 'setting' === $wire ) {
			$value = self::raw( $s['name'] );
			if ( '' !== $wpdb->last_error ) {
				return $say( '', [], __( 'The database did not answer.', 'alastor' ) );
			}
			return null === $value ? $say( 'setting_deleted' ) : ( hash_equals( $s['sha256'], hash( 'sha256', $value ) ) ? $say( '' ) : $say( 'setting_changed', [ 'sha256' => hash( 'sha256', $value ), 'length' => strlen( $value ) ] ) );
		}
		$dir  = self::dir( $s );
		$path = self::path( $s );
		clearstatcache();
		if ( ! is_dir( WP_CONTENT_DIR ) ) {
			return $say( '', [], __( 'The folder wp-content cannot be read.', 'alastor' ) );
		}
		if ( ! file_exists( $path ) ) {
			return $say( 'file_deleted' );
		}
		$list = @scandir( $dir ); // phpcs:ignore
		$sha  = @hash_file( 'sha256', $path ); // phpcs:ignore
		if ( false === $list || false === $sha ) {
			return $say( '', [], __( 'The decoy file is there but cannot be read.', 'alastor' ) );
		}
		if ( ! hash_equals( $s['sha256'], $sha ) ) {
			return $say( 'file_changed', [ 'sha256' => $sha, 'size' => (int) filesize( $path ), 'modified' => gmdate( 'Y-m-d H:i:s', (int) filemtime( $path ) ) . ' UTC' ] );
		}
		$guard = is_file( "$dir/.htaccess" ) ? (string) @hash_file( 'sha256', "$dir/.htaccess" ) : ''; // phpcs:ignore
		if ( ! hash_equals( $s['guard'], $guard ) ) {
			return $say( 'file_changed', [ 'sha256' => $sha, 'changed' => '.htaccess', 'state' => '' === $guard ? 'missing or not readable' : 'different content' ] );
		}
		$new = array_values( array_diff( $list, [ '.', '..', '.htaccess', $s['name'] ] ) );
		return $new ? $say( 'file_added', [ 'sha256' => $sha, 'files' => array_map( [ Paths::class, 'encode' ], array_slice( $new, 0, 20 ) ) ] ) : $say( '' );
	}

	/** Compares both decoys and reports a difference once. */
	public static function check(): void {
		if ( self::held() ) {
			return; // A test changes them right now.
		}
		foreach ( [ 'file', 'setting' ] as $wire ) {
			self::check_one( $wire );
		}
	}

	/** @param bool $live True when this request changed the decoy just now. */
	public static function check_one( string $wire, bool $live = false ): void {
		$s = self::state( $wire );
		if ( ! $s || $s['tripped'] || ! Settings::get( "tripwires.{$wire}_on" ) || self::held() ) {
			return;
		}
		$look = self::look( $wire );
		self::note( $wire, $look['problem'] );
		if ( '' === $look['how'] ) {
			return;
		}
		$first = self::alone( static function () use ( $wire, $s, $look ): bool {
			if ( self::state( $wire ) !== $s ) {
				return false; // Another request reported it or placed a new decoy meanwhile.
			}
			self::save( $wire, [ 'tripped' => time(), 'how' => $look['how'] ] + $s );
			return true;
		} );
		if ( $first ) {
			Hits::record( $look['how'], 'file' === $wire ? self::rel( $s ) : $s['name'], $look['evidence'], $live );
		}
	}

	/** True while a test changes a decoy. */
	public static function held(): bool {
		return (bool) get_transient( self::HOLD );
	}

	public static function hold( bool $on ): void {
		$on ? set_transient( self::HOLD, 1, MINUTE_IN_SECONDS ) : delete_transient( self::HOLD );
	}

	/** A new decoy under a new name. */
	public static function renew( string $wire ): array {
		[ $left, $ok ] = self::alone( static fn() => [ self::disarm( $wire ), self::arm( $wire ) ] );
		Audit::log( 'tripwire.renewed', $wire, ! $ok ? 'failed' : ( $left ? 'partial' : 'success' ), array_filter( [ 'left' => $left ] ), 'notice' );
		$text = $ok ? __( 'A new decoy is in place.', 'alastor' ) : self::checked( $wire )['problem'];
		/* translators: %s: file. */
		return [ 'ok' => $ok, 'message' => $left ? $text . ' ' . sprintf( __( 'The old file could not be removed and is still there: %s', 'alastor' ), $left ) : $text ];
	}
}
