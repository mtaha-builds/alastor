<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Geo;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Vault;

defined( 'ABSPATH' ) || exit;

/**
 * Where downloaded data is kept. It is the private folder of ALASTOR, because some
 * sources do not allow anyone to pass their lists on.
 */
final class Files {

	public static function dir(): string {
		$dir = Vault::dir();
		if ( null === $dir || ( ! is_dir( "$dir/lists" ) && ! @mkdir( "$dir/lists", 0700 ) && ! is_dir( "$dir/lists" ) ) ) { // phpcs:ignore
			throw new \RuntimeException( __( 'ALASTOR has no folder it can write to. See Diagnostics.', 'alastor' ) );
		}
		return "$dir/lists";
	}

	public static function new_name( string $prefix ): string {
		return self::dir() . '/' . $prefix . '-' . bin2hex( random_bytes( 6 ) ) . '.alr';
	}

	/** Deletes data files with this prefix, except the one to keep. */
	public static function clean( string $prefix, string $keep = '' ): void {
		$dir = Vault::dir( false );
		foreach ( null === $dir ? [] : ( glob( "$dir/lists/$prefix-*" ) ?: [] ) as $file ) {
			if ( basename( $file ) !== basename( $keep ) && is_file( $file ) ) {
				@unlink( $file ); // phpcs:ignore
			}
		}
	}
}
