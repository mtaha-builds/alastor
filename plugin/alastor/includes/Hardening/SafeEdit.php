<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Hardening;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Audit;
use Alastor\Core\Paths;
use Alastor\Core\Vault;

defined( 'ABSPATH' ) || exit;

/**
 * Changes wp-config.php or an .htaccess file. A copy goes into the vault, the
 * new text is checked, the file is replaced in one step, and the site is opened
 * before and after. If a page stops answering, the old file comes back.
 */
final class SafeEdit {

	private const LOCK = 'alastor_hardening_lock';

	/** Test seam: callable(): array<string,int> in place of Probe::health(). */
	public static $health = null;

	/**
	 * @param string $new    Full new text. Empty removes the file.
	 * @param string $expect SHA-256 of the text the change was made from, empty when the file did not exist.
	 * @return array{vault_id:int,health:array}|\WP_Error
	 */
	public static function write( string $path, string $new, string $expect, string $reason ): array|\WP_Error {
		$path = Paths::safe_new( $path );
		if ( null === $path || is_link( $path ) || ! in_array( basename( $path ), [ 'wp-config.php', '.htaccess' ], true ) ) {
			return self::fail( 'alastor_edit_path', __( 'This file cannot be changed from here.', 'alastor' ) );
		}
		$exists = is_file( $path );
		if ( $exists ? ! is_writable( $path ) : ! is_writable( dirname( $path ) ) ) {
			/* translators: %s: file path. */
			return self::fail( 'alastor_edit_rights', sprintf( __( 'The server does not let ALASTOR write %s. Nothing was changed.', 'alastor' ), Paths::rel( $path ) ) );
		}
		if ( str_ends_with( $path, '.php' ) ) {
			$bad = self::syntax( $new );
			if ( $bad ) {
				return $bad;
			}
		}
		if ( ! self::lock() ) {
			return self::fail( 'alastor_edit_busy', __( 'Another change is being tested right now. Try again in a minute.', 'alastor' ), 409 );
		}
		try {
			$old = $exists ? (string) file_get_contents( $path ) : '';
			if ( ( $exists ? hash( 'sha256', $old ) : '' ) !== $expect ) {
				return self::fail( 'alastor_changed', __( 'The file changed in the meantime. Open the preview again.', 'alastor' ), 409 );
			}
			$before = self::health();
			if ( empty( $before['home'] ) || $before['home'] >= 500 ) {
				return self::fail( 'alastor_edit_blind', __( 'ALASTOR cannot open the home page from this server, so it could not tell whether the change breaks the site. Nothing was changed.', 'alastor' ) );
			}
			$vault = 0;
			if ( $exists ) {
				$vault = Vault::put( $path, [ 'kind' => 'copy', 'reason' => $reason ] );
				if ( is_wp_error( $vault ) ) {
					return $vault;
				}
			}
			// If PHP stops in the middle, the old file still comes back.
			$sure = false;
			register_shutdown_function( static function () use ( &$sure, $path, $old, $exists ) {
				if ( ! $sure ) {
					self::put( $path, $old, $exists );
				}
			} );
			if ( ! self::put( $path, $new, '' !== $new ) ) {
				$sure = self::put( $path, $old, $exists );
				return self::fail( 'alastor_edit_write', __( 'The file could not be written. The old one is in place.', 'alastor' ), 500 );
			}
			$after = self::health();
			$worse = Probe::worse( $before, $after );
			if ( $worse ) {
				$after = self::health(); // One slow answer is no reason to go back.
				$worse = Probe::worse( $before, $after );
			}
			if ( $worse ) {
				$back = self::put( $path, $old, $exists );
				$sure = $back;
				Audit::log( 'hardening.rolled_back', Paths::rel( $path ), $back ? 'success' : 'failed', [ 'reason' => $reason, 'pages' => $worse ], 'warning' );
				$shown = implode( ', ', array_map( static fn( $w ) => $w . ' ' . ( $after[ $w ] ?: '-' ), $worse ) );
				return $back
					/* translators: %s: list of pages with their HTTP status. */
					? self::fail( 'alastor_rolled_back', sprintf( __( 'After the change some pages did not answer as before (%s). ALASTOR put the old file back, so nothing changed.', 'alastor' ), $shown ), 409 )
					/* translators: %d: vault entry number. */
					: self::fail( 'alastor_rollback_failed', sprintf( __( 'The change broke a page and the old file could not be written back. Restore vault entry %d or fix the file over SFTP.', 'alastor' ), $vault ), 500 );
			}
			$sure = true;
			return [ 'vault_id' => $vault, 'health' => $after ];
		} finally {
			delete_option( self::LOCK );
		}
	}

	/** Reads the PHP without running it. */
	public static function syntax( string $code ): ?\WP_Error {
		try {
			token_get_all( $code, TOKEN_PARSE );
			return null;
		} catch ( \Throwable $e ) {
			/* translators: %d: line number. */
			return self::fail( 'alastor_edit_syntax', sprintf( __( 'The new text would have a PHP error in line %d, so nothing was written.', 'alastor' ), $e->getLine() ) );
		}
	}

	private static function health(): array {
		return self::$health ? ( self::$health )() : Probe::health();
	}

	/** Replaces the file in one step and reads it back. */
	private static function put( string $path, string $text, bool $keep ): bool {
		clearstatcache( true, $path );
		if ( ! $keep ) {
			return ! is_file( $path ) || @unlink( $path ); // phpcs:ignore
		}
		$perms = is_file( $path ) ? fileperms( $path ) & 0777 : 0644;
		// The temporary name ends in .php, so the server never shows its text.
		$temp = dirname( $path ) . '/alastor-' . bin2hex( random_bytes( 8 ) ) . '.tmp.php';
		$done = strlen( $text ) === @file_put_contents( $temp, $text ); // phpcs:ignore
		if ( $done ) {
			@chmod( $temp, $perms ); // phpcs:ignore
			$done = @rename( $temp, $path ); // phpcs:ignore
		}
		if ( is_file( $temp ) ) {
			unlink( $temp );
		}
		if ( ! $done ) {
			$done = strlen( $text ) === @file_put_contents( $path, $text, LOCK_EX ); // phpcs:ignore
		}
		clearstatcache( true, $path );
		if ( function_exists( 'opcache_invalidate' ) && str_ends_with( $path, '.php' ) ) {
			@opcache_invalidate( $path, true ); // phpcs:ignore
		}
		return $done && hash_file( 'sha256', $path ) === hash( 'sha256', $text );
	}

	private static function lock(): bool {
		global $wpdb;
		$until = (int) $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM $wpdb->options WHERE option_name = %s", self::LOCK ) );
		if ( $until && $until < time() ) {
			delete_option( self::LOCK );
		}
		return 1 === (int) $wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO $wpdb->options (option_name, option_value, autoload) VALUES (%s, %s, 'off')", self::LOCK, (string) ( time() + 180 ) ) );
	}

	private static function fail( string $code, string $text, int $status = 400 ): \WP_Error {
		return new \WP_Error( $code, $text, [ 'status' => $status ] );
	}
}
