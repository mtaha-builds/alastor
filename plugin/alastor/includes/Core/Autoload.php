<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Maps Alastor\Foo\Bar to includes/Foo/Bar.php.
 */
final class Autoload {

	private static string $base = '';

	public static function register( string $base ): void {
		self::$base = str_replace( '\\', '/', $base );
		spl_autoload_register( [ self::class, 'load' ] );
	}

	public static function load( string $class_name ): void {
		if ( ! str_starts_with( $class_name, 'Alastor\\' ) || ! preg_match( '/^[A-Za-z0-9_\\\\]+$/', $class_name ) ) {
			return;
		}
		$file = self::$base . str_replace( '\\', '/', substr( $class_name, strlen( 'Alastor\\' ) ) ) . '.php';
		if ( is_file( $file ) ) {
			require_once $file;
		}
	}
}
