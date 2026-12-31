<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

use Alastor\Core\Paths;

defined( 'ABSPATH' ) || exit;

/**
 * Tells which plugin, theme or part of WordPress a file belongs to.
 */
final class Component {

	/** @return array{type:string,slug:string,rel:string}|null rel is the path inside the component. */
	public static function of( string $object ): ?array {
		static $real_of = []; // Long lists ask for every file, and the folders stay where they are.
		$path = str_replace( '\\', '/', $object );
		$path = preg_match( '~^([A-Za-z]:)?/~', $path ) ? $path : Paths::abs( $path );
		foreach ( [ 'plugin' => WP_PLUGIN_DIR, 'theme' => get_theme_root() ] as $type => $dir ) {
			$base = rtrim( str_replace( '\\', '/', (string) $dir ), '/' ) . '/';
			$real = $real_of[ $base ] ??= rtrim( str_replace( '\\', '/', (string) realpath( $base ) ), '/' ) . '/';
			foreach ( array_unique( [ $base, $real ] ) as $b ) {
				if ( '/' !== $b && 0 === strncasecmp( $path, $b, strlen( $b ) ) ) {
					$parts = explode( '/', substr( $path, strlen( $b ) ), 2 );
					return [ 'type' => $type, 'slug' => 'plugin' === $type && ! isset( $parts[1] ) ? basename( $parts[0], '.php' ) : $parts[0], 'rel' => $parts[1] ?? $parts[0] ];
				}
			}
		}
		$rel = Paths::rel( $path );
		if ( preg_match( '~^(wp-admin|wp-includes)/~', $rel ) || ( ! str_contains( $rel, '/' ) && preg_match( '~^(wp-(?!config\.php).+|index|xmlrpc)\.php$~', $rel ) ) ) {
			return [ 'type' => 'core', 'slug' => 'wordpress', 'rel' => $rel ];
		}
		return null;
	}

	/** Component of any finding, for grouping: "plugin:akismet". Null when it has none. */
	public static function key( array $finding ): ?string {
		if ( in_array( $finding['object_type'], [ 'plugin', 'theme' ], true ) ) {
			$slug = explode( '/', $finding['object'] )[0];
			return $finding['object_type'] . ':' . strtolower( basename( $slug, '.php' ) );
		}
		$part = 'file' === $finding['object_type'] ? self::of( $finding['object'] ) : null;
		return $part && 'core' !== $part['type'] ? $part['type'] . ':' . strtolower( $part['slug'] ) : null;
	}

	/** @return array{name:string,version:string,file?:string,active:bool}|null */
	public static function info( array $part ): ?array {
		if ( 'core' === $part['type'] ) {
			return [ 'name' => 'WordPress', 'version' => self::wp_version(), 'active' => true ];
		}
		$state = Indicator::state( [ 'object_type' => $part['type'], 'object' => $part['slug'] ] );
		if ( empty( $state['exists'] ) ) {
			return null;
		}
		$name = $part['slug'];
		if ( 'plugin' === $part['type'] ) {
			$name = get_plugins()[ $state['file'] ]['Name'] ?? $name;
		} else {
			$name = (string) wp_get_theme( $part['slug'] )->get( 'Name' );
		}
		return [ 'name' => $name, 'version' => (string) $state['version'], 'file' => $state['file'] ?? '', 'active' => (bool) $state['active'] ];
	}

	public static function wp_version(): string {
		return function_exists( 'wp_get_wp_version' ) ? wp_get_wp_version() : (string) $GLOBALS['wp_version'];
	}
}
