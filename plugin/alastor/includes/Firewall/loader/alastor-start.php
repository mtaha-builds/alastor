<?php
/**
 * ALASTOR start file. It lets the ALASTOR firewall check a request before WordPress starts.
 *
 * It only looks and then hands over. When ALASTOR, its data or anything else is missing, old or changed,
 * it does nothing at all and the site runs as if this file did not exist.
 *
 * HOW TO SWITCH IT OFF BY HAND (FTP, SFTP or the file manager of your host)
 *   1. Delete this file, alastor-start.php. That is enough: the server asks for it only while it exists.
 *      If your PHP runs as FastCGI, do step 2 first, wait 5 minutes, then delete it.
 *   2. To tidy up, open .htaccess and .user.ini in this folder and delete the lines from
 *      "BEGIN ALASTOR EARLY" to "END ALASTOR EARLY". Leave all other lines.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 *
 * Keep to syntax that old PHP versions can read: the site may move to another server.
 */

// It has to run before WordPress, so a missing ABSPATH cannot stop it. Somebody who opens this file itself gets an empty page.
if ( ! defined( 'ABSPATH' ) ) {
	if ( isset( $_SERVER['SCRIPT_FILENAME'] ) && realpath( $_SERVER['SCRIPT_FILENAME'] ) === realpath( __FILE__ ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Only compared with the path of this file. WordPress has not started, so its functions do not exist here.
		exit;
	}
}

call_user_func( static function () {
	$home = ''; // Folder with the data of this site, below this file.

	if ( '' === $home || PHP_VERSION_ID < 80200 || 'cli' === PHP_SAPI || defined( 'ALASTOR_EARLY' ) || defined( 'ABSPATH' ) || empty( $_SERVER['SCRIPT_FILENAME'] ) ) {
		return;
	}
	// A warning in here must never appear in a page.
	set_error_handler( static function () { // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- Not for debugging: it keeps a warning out of the page and is taken back below.
		return true;
	} );
	try {
		$slash  = static function ( $path ) {
			return is_string( $path ) ? str_replace( '\\', '/', $path ) : '';
		};
		$root   = $slash( realpath( __DIR__ ) );
		$script = $slash( realpath( $_SERVER['SCRIPT_FILENAME'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Only compared with paths of this site. WordPress has not started, so its functions do not exist here.
		$file   = $root . '/' . $home . '/data.php';
		$ready  = '' !== $root && 0 === strpos( $script, $root . '/' ) && $script !== $slash( __FILE__ )
			&& is_file( $file ) && filemtime( $file ) > time() - 86400; // ALASTOR renews it while it is active.
		// Another WordPress or another site in a folder below this one is not ours.
		for ( $dir = dirname( $script ); $ready && strlen( $dir ) > strlen( $root ); $dir = dirname( $dir ) ) {
			$ready = ! is_file( $dir . '/wp-load.php' ) && ! is_file( $dir . '/wp-config.php' );
		}
		$text = $ready ? (string) file_get_contents( $file ) : '';
		$data = $ready ? json_decode( (string) substr( $text, (int) strpos( $text, "\n" ) ), true ) : null;
		$code = is_array( $data ) && isset( $data['format'], $data['root'], $data['code'], $data['sha256'] ) && 1 === $data['format'] && $root === $data['root'] && ( empty( $data['until'] ) || time() < $data['until'] ) ? $root . '/' . $data['code'] : '';
		if ( '' !== $code && $script !== $code && is_file( $code ) && hash_file( 'sha256', $code ) === $data['sha256'] ) {
			define( 'ALASTOR_EARLY', 1 );
			register_shutdown_function( static function () use ( $code, $file, $slash ) {
				// If the check itself has a fault, it is not used again until somebody looks at it.
				$e = error_get_last();
				if ( $e && in_array( $e['type'], array( E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR ), true ) && $slash( $e['file'] ) === $code && ! preg_match( '/^(Allowed memory size|Out of memory|Maximum execution time)/i', $e['message'] ) ) {
					@rename( $file, dirname( $file ) . '/stopped.php' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- WordPress has not started, so WP_Filesystem does not exist here.
				}
			} );
			require_once $code;
			call_user_func( array( 'Alastor\Firewall\EarlyCheck', 'run' ), $data, substr( $script, strlen( $root ) + 1 ), dirname( $file ) );
		}
	} catch ( Exception $e ) {
		unset( $e );
	} catch ( Throwable $e ) {
		unset( $e );
	}
	restore_error_handler();
} );
