<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Paths;

defined( 'ABSPATH' ) || exit;

/**
 * WordPress maintenance mode during a restore. Visitors see the usual
 * maintenance page. The requests that carry out the restore are let through,
 * and only with ALASTOR loaded, because other plugins may be half replaced.
 * WordPress ends the mode by itself ten minutes after the last sign of life.
 */
final class Maintenance {

	private const MARK = 'ALASTOR restore';

	private static function file(): string {
		return Paths::root() . '.maintenance';
	}

	/** Also renews the time. */
	public static function on(): void {
		$file = self::file();
		if ( is_file( $file ) && ! self::ours() && filemtime( $file ) > time() - 600 ) {
			throw new \RuntimeException( 'WordPress is in maintenance mode for an update. Wait until the update has finished.' );
		}
		$plugin = var_export( plugin_basename( ALASTOR_FILE ), true ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Writes a value as PHP code, not for debugging.
		$prefix = var_export( '/' . trim( rest_get_url_prefix(), '/' ) . '/alastor/v1/', true ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Writes a value as PHP code, not for debugging.
		$code   = "<?php\n// " . self::MARK . "\n\$upgrading = " . time() . ";\n"
			// Only the path counts. Anything could stand in the query, and then a visitor would get past the maintenance page.
			. "\$alastor_path = (string) strtok( (string) ( \$_SERVER['REQUEST_URI'] ?? '' ), '?' );\n"
			. "\$alastor_ajax = 'admin-ajax.php' === basename( (string) ( \$_SERVER['SCRIPT_NAME'] ?? '' ) ) && 'alastor_jobs' === ( \$_POST['action'] ?? '' );\n"
			. "\$alastor_rest = is_string( \$_GET['rest_route'] ?? null ) && 0 === strpos( \$_GET['rest_route'], '/alastor/v1/' );\n"
			. "if ( 'cli' === PHP_SAPI || \$alastor_ajax || \$alastor_rest || false !== strpos( \$alastor_path, $prefix ) ) {\n"
			. "\t\$upgrading = 0;\n"
			. "\tif ( 'cli' !== PHP_SAPI && function_exists( 'add_filter' ) ) {\n"
			. "\t\tadd_filter( 'option_active_plugins', static function () { return array( $plugin ); } );\n"
			. "\t\tadd_filter( 'pre_option_template', static function () { return 'alastor-none'; } );\n"
			. "\t\tadd_filter( 'pre_option_stylesheet', static function () { return 'alastor-none'; } );\n"
			. "\t}\n}\n";
		if ( false === @file_put_contents( $file, $code ) ) { // phpcs:ignore
			throw new \RuntimeException( 'Maintenance mode could not be switched on, because the WordPress folder is not writable.' );
		}
		if ( function_exists( 'opcache_invalidate' ) ) {
			@opcache_invalidate( $file, true ); // phpcs:ignore
		}
	}

	/** Was the site open again? WordPress ends the mode after ten minutes without a sign of life, and an update can remove the file. */
	public static function lapsed(): bool {
		clearstatcache( true, self::file() );
		return ! self::ours() || filemtime( self::file() ) <= time() - 600;
	}

	private static function ours(): bool {
		return is_file( self::file() ) && str_contains( (string) file_get_contents( self::file() ), self::MARK );
	}

	public static function off(): void {
		if ( self::ours() ) {
			unlink( self::file() );
		}
	}
}
