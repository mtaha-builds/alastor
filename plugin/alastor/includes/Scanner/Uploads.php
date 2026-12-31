<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Scanner;

use Alastor\Core\{Audit, ErrorLog, Findings, Paths, Settings};
use Alastor\Detection\Engine;

defined( 'ABSPATH' ) || exit;

/**
 * Checks files at the moment WordPress receives them. Files that a plugin stores without WordPress are not seen here.
 */
final class Uploads {

	public static function hooks(): void {
		$mode = Settings::get( 'scanner.uploads', 'report' );
		if ( 'block' === $mode ) {
			add_filter( 'wp_handle_upload_prefilter', [ self::class, 'before' ], 99 );
			add_filter( 'wp_handle_sideload_prefilter', [ self::class, 'before' ], 99 );
		}
		if ( 'off' !== $mode ) {
			add_filter( 'wp_handle_upload', [ self::class, 'after' ], 99 );
		}
	}

	/** Hits that are serious enough to act on. */
	public static function serious( array $hits ): array {
		return array_values( array_filter( $hits, static fn( $h ) => Findings::SEVERITIES[ $h['severity'] ] >= 3 ) );
	}

	/** Refuses the upload before WordPress stores it. */
	public static function before( mixed $file ): mixed {
		if ( ! is_array( $file ) || ! empty( $file['error'] ) || empty( $file['tmp_name'] ) || ! is_string( $file['tmp_name'] ) || ! is_file( $file['tmp_name'] ) ) {
			return $file;
		}
		try {
			$name = sanitize_file_name( (string) ( $file['name'] ?? 'file' ) );
			$hits = self::serious( self::scan( $file['tmp_name'], 'wp-content/uploads/' . $name ) );
			if ( $hits ) {
				$file['error'] = sprintf( /* translators: %s: what was found */ __( 'ALASTOR did not accept this file: %s. The site owner can change this in the malware scanner settings.', 'alastor' ), $hits[0]['title'] );
				Audit::log( 'upload.blocked', $name, 'blocked', [ 'rules' => array_column( $hits, 'rule_id' ), 'reason' => $hits[0]['title'], 'size' => (int) filesize( $file['tmp_name'] ), 'sha256' => (string) hash_file( 'sha256', $file['tmp_name'] ) ], 'warning' );
			}
		} catch ( \Throwable $e ) {
			ErrorLog::add( 'upload scan', $e ); // An error here never stops an upload.
		}
		return $file;
	}

	/** Reports what is in a stored upload. */
	public static function after( mixed $upload ): mixed {
		try {
			$path = is_array( $upload ) && ! empty( $upload['file'] ) ? Paths::safe( (string) $upload['file'] ) : null;
			if ( null !== $path && is_file( $path ) ) {
				$rel  = Paths::rel( $path );
				$hits = self::serious( self::scan( $path, $rel ) );
				foreach ( $hits as $hit ) {
					Store::hit( $hit, 'file', $rel, 0, [ 'size' => (int) filesize( $path ), 'sha256' => (string) hash_file( 'sha256', $path ), 'noticed' => __( 'during the upload', 'alastor' ) ] );
				}
				if ( $hits ) {
					Audit::log( 'upload.reported', $rel, 'info', [ 'rules' => array_column( $hits, 'rule_id' ) ], 'warning' );
				}
			}
		} catch ( \Throwable $e ) {
			ErrorLog::add( 'upload scan', $e );
		}
		return $upload;
	}

	private static function scan( string $path, string $rel ): array {
		if ( filesize( $path ) > (int) Settings::get( 'scanner.max_mb', 5 ) * MB_IN_BYTES ) {
			return [];
		}
		$code = (string) file_get_contents( $path );
		return ( new Engine() )->file( $rel, $code );
	}
}
