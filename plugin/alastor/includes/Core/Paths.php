<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Paths inside the site. All results use forward slashes.
 */
final class Paths {

	/** @var string[]|null */
	private static ?array $roots = null;

	/** WordPress folder, with a slash at the end. */
	public static function root(): string {
		static $root = null; // Asked for every file of a scan, and the real path costs a disk access each time.
		return $root ??= self::canon( ABSPATH ) . '/';
	}

	/**
	 * A new name next to a file, for writing it and then moving it into place. For PHP files it ends in .php:
	 * a server shows the text of a file with an unknown ending, and wp-config.php holds passwords.
	 */
	public static function temp( string $target ): string {
		return dirname( $target ) . '/.alastor-' . bin2hex( random_bytes( 8 ) ) . ( preg_match( '/\.(?:php\d?|phtml|phps|phar|inc)$/i', $target ) ? '.tmp.php' : '.tmp' );
	}

	/** Folders ALASTOR may read and write: WordPress, content, plugins, must-use plugins and uploads. */
	public static function roots(): array {
		if ( null === self::$roots ) {
			$uploads = wp_upload_dir( null, false );
			$list    = [ ABSPATH, WP_CONTENT_DIR, WP_PLUGIN_DIR, defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : '', $uploads['basedir'] ?? '' ];
			$roots   = [];
			foreach ( $list as $dir ) {
				$dir = '' !== $dir ? self::canon( $dir ) : '';
				if ( '' === $dir || substr_count( rtrim( $dir, '/' ), '/' ) < 1 ) {
					continue; // Never the root of a disk.
				}
				foreach ( $roots as $known ) {
					if ( self::inside( $dir, $known ) ) {
						continue 2;
					}
				}
				$roots[] = $dir;
			}
			self::$roots = $roots;
		}
		return array_map( static fn( $r ) => $r . '/', self::$roots );
	}

	/**
	 * Real path of an existing file or folder inside an allowed root. Null for
	 * anything else, links that lead outside included. Relative paths start at
	 * the WordPress folder.
	 */
	public static function safe( string $path ): ?string {
		$path = self::clean( $path );
		$real = null === $path ? '' : self::canon( $path );
		return '' !== $real && self::allowed( $real ) ? $real : null;
	}

	/** Like safe(), for a file that does not exist yet. Its nearest existing folder must be inside a root. */
	public static function safe_new( string $path ): ?string {
		$path = self::clean( $path );
		if ( null === $path ) {
			return null;
		}
		$rest = [];
		$dir  = rtrim( $path, '/' );
		while ( ! file_exists( $dir ) && ! self::is_link( $dir ) ) {
			$name = basename( $dir );
			if ( '' === $name || '.' === $name || '..' === $name || str_contains( $name, "\0" ) || preg_match( '/[<>:"|?*\x00-\x1f]|[ .]$/', $name ) ) {
				return null;
			}
			array_unshift( $rest, $name );
			$up = dirname( $dir );
			if ( $up === $dir ) {
				return null;
			}
			$dir = $up;
		}
		$real = self::canon( $dir );
		if ( '' === $real || ( $rest && ! is_dir( $real ) ) ) {
			return null;
		}
		$full = implode( '/', array_merge( [ $real ], $rest ) );
		return self::allowed( $full ) ? $full : null;
	}

	/**
	 * Path as shown to people and stored: relative to the WordPress folder where possible. Bytes that
	 * are not valid UTF-8 are written as %FF, so a file with such a name can still be found again.
	 */
	public static function rel( string $path ): string {
		$path = self::slashes( $path );
		$root = self::root();
		if ( self::starts( $path, $root ) ) {
			return self::encode( substr( $path, strlen( $root ) ) );
		}
		$content = self::canon( WP_CONTENT_DIR ) . '/';
		return self::starts( $path, $content ) ? 'wp-content/' . self::encode( substr( $path, strlen( $content ) ) ) : $path;
	}

	/** Writes bytes that are not valid UTF-8 as %80 to %FF. Other names stay as they are, except that a "%" which looks like such a code becomes %25. */
	public static function encode( string $name ): string {
		$name = (string) preg_replace( '/%(?=25|[89A-F][0-9A-F])/', '%25', $name );
		if ( mb_check_encoding( $name, 'UTF-8' ) ) {
			return $name;
		}
		return (string) preg_replace_callback(
			'/[\x00-\x7F]++|[\xC2-\xDF][\x80-\xBF]|\xE0[\xA0-\xBF][\x80-\xBF]|[\xE1-\xEC\xEE\xEF][\x80-\xBF]{2}|\xED[\x80-\x9F][\x80-\xBF]|\xF0[\x90-\xBF][\x80-\xBF]{2}|[\xF1-\xF3][\x80-\xBF]{3}|\xF4[\x80-\x8F][\x80-\xBF]{2}|(.)/s',
			static fn( $m ) => isset( $m[1] ) ? sprintf( '%%%02X', ord( $m[1] ) ) : $m[0],
			$name
		);
	}

	/** Opposite of encode(). */
	private static function decode( string $name ): string {
		return (string) preg_replace_callback( '/%(25|[89A-F][0-9A-F])/', static fn( $m ) => chr( (int) hexdec( $m[1] ) ), $name );
	}

	/** Opposite of rel(). The result is not checked; pass it to safe(). */
	public static function abs( string $rel ): string {
		$rel = self::slashes( $rel );
		if ( self::is_absolute( $rel ) ) {
			return $rel;
		}
		$rel = self::decode( $rel );
		$content = self::canon( WP_CONTENT_DIR );
		if ( str_starts_with( $rel, 'wp-content/' ) && ! self::inside( $content, rtrim( self::root(), '/' ) ) ) {
			return $content . substr( $rel, 10 );
		}
		return self::root() . $rel;
	}

	/** wp-config.php, also when it is one folder above WordPress, or when WordPress itself is a link to a shared copy. */
	public static function config(): ?string {
		$here = self::root() . 'wp-config.php';
		if ( is_file( $here ) ) {
			return $here;
		}
		$up = dirname( rtrim( self::root(), '/' ) );
		if ( @is_file( $up . '/wp-config.php' ) && ! @is_file( $up . '/wp-settings.php' ) ) { // phpcs:ignore -- open_basedir.
			return self::canon( $up . '/wp-config.php' );
		}
		return self::config_in_use( [ ABSPATH, WP_CONTENT_DIR ], get_included_files() );
	}

	/**
	 * The wp-config.php that this request has loaded, when it lies in or above a folder of the site. Its name alone
	 * is not enough: a plugin can carry a file called wp-config.php too.
	 *
	 * @internal Public for tests.
	 */
	public static function config_in_use( array $folders, array $loaded ): ?string {
		$allowed = [];
		foreach ( $folders as $dir ) {
			$dir = rtrim( str_replace( '\\', '/', $dir ), '/' );
			foreach ( [ $dir, dirname( $dir ) ] as $d ) {
				$allowed[] = $d;
				$allowed[] = rtrim( self::canon( $d ), '/' );
			}
		}
		foreach ( $loaded as $file ) {
			$file = str_replace( '\\', '/', $file );
			if ( 'wp-config.php' === basename( $file ) && in_array( dirname( $file ), $allowed, true ) && @is_file( $file ) ) { // phpcs:ignore
				return self::canon( $file );
			}
		}
		return null;
	}

	/** True when a folder entry is a symbolic link or a Windows junction. */
	public static function is_link( string $path ): bool {
		if ( is_link( $path ) ) {
			return true;
		}
		if ( '\\' !== DIRECTORY_SEPARATOR || false === @realpath( $path ) ) { // phpcs:ignore -- PHP does not call a junction a link or a folder.
			return false;
		}
		$parent = self::canon( dirname( $path ) );
		return '' === $parent || 0 !== strcasecmp( self::canon( $path ), rtrim( $parent, '/' ) . '/' . basename( $path ) );
	}

	/**
	 * Lists files under a folder and can stop and go on later. Links are never
	 * followed; they are reported in "skipped".
	 *
	 * Options: max (files per call, 500), exclude (relative paths or patterns with *; a path also excludes what is
	 * below it), max_depth (60), dirs (also return folders, false), vault (include the ALASTOR vault, false).
	 *
	 * @param array $state Empty array to start, afterwards the "state" of the last result.
	 * @return array{files:string[],state:array,done:bool,skipped:array<array{path:string,reason:string}>}
	 */
	public static function walk( string $dir, array $state, Budget $b, array $opts = [] ): array {
		$out  = [ 'files' => [], 'state' => $state, 'done' => false, 'skipped' => [] ];
		$base = self::safe( $dir );
		if ( null === $base || ! is_dir( $base ) ) {
			$out['done']      = true;
			$out['skipped'][] = [ 'path' => $dir, 'reason' => 'unreadable' ];
			return $out;
		}
		$max     = max( 1, (int) ( $opts['max'] ?? 500 ) );
		$depth   = (int) ( $opts['max_depth'] ?? 60 );
		$exclude = array_values( array_filter( array_map( static fn( $p ) => trim( str_replace( '\\', '/', (string) $p ), '/' ), (array) ( $opts['exclude'] ?? [] ) ) ) );
		$vault   = empty( $opts['vault'] ) ? Vault::dir( false ) : null;
		$state  += [ 'stack' => [ '' ], 'after' => null, 'seen' => 0, 'visited' => [] ];
		$found   = 0;
		// Real paths seen during this walk, used to skip a symlinked directory
		// whose target has already been visited (cycle protection). Seed with the
		// base directory's real path so a symlink that points back at it cannot
		// restart the walk.
		$base_real = self::canon( $base );
		if ( '' !== $base_real && ! isset( $state['visited'][ $base_real ] ) ) {
			$state['visited'][ $base_real ] = true;
		}

		while ( $state['stack'] ) {
			$rel   = $state['stack'][0];
			$here  = '' === $rel ? $base : $base . '/' . $rel;
			$names = @scandir( $here ); // phpcs:ignore -- unreadable folders are reported below.
			if ( false === $names ) {
				$out['skipped'][] = [ 'path' => $here, 'reason' => file_exists( $here ) ? 'unreadable' : 'gone' ];
				array_shift( $state['stack'] );
				$state['after'] = null;
				continue;
			}
			sort( $names, SORT_STRING ); // scandir() follows the locale; going on after the last name needs the order of strcmp().
			$subs = [];
			foreach ( $names as $name ) {
				$name = (string) $name;
				if ( '.' === $name || '..' === $name || ( null !== $state['after'] && strcmp( $name, $state['after'] ) <= 0 ) ) {
					continue;
				}
				$path = $here . '/' . $name;
				$down = '' === $rel ? $name : $rel . '/' . $name;
				if ( self::excluded( self::rel( $path ), $exclude ) ) {
					$out['skipped'][] = [ 'path' => $path, 'reason' => 'excluded' ];
				} elseif ( is_dir( $path ) ) {
					if ( null === $vault || 0 !== strcasecmp( $path, $vault ) ) {
						$link = self::is_link( $path );
						$real = $link ? self::canon( $path ) : '';
						if ( substr_count( $down, '/' ) >= $depth ) {
							$out['skipped'][] = [ 'path' => $path, 'reason' => 'too_deep' ];
						} elseif ( $link && ( '' === $real || isset( $state['visited'][ $real ] ) ) ) {
							// Symlink target has already been walked in this
							// pass, or cannot be resolved: skip to prevent a
							// cycle.
							$out['skipped'][] = [ 'path' => $path, 'reason' => 'link' ];
						} else {
							if ( $link ) {
								$state['visited'][ $real ] = true;
							}
							$subs[] = $down;
							if ( ! empty( $opts['dirs'] ) ) {
								$out['files'][] = $path;
							}
						}
					}
				} elseif ( ! is_file( $path ) ) {
					$out['skipped'][] = [ 'path' => $path, 'reason' => file_exists( $path ) ? 'special' : 'gone' ];
				} else {
					// Regular files are included. Symlinked FILES (as opposed to
					// symlinked directories above) are included with their
					// symlinked path so the backup entry name stays inside the
					// allowed roots — the file bytes come from the target.
					$out['files'][] = $path;
					++$state['seen'];
					++$found;
				}
				if ( $found >= $max || ( 0 === ( $found & 31 ) && ! $b->ok() ) ) {
					// Stop inside this folder; remember the last name.
					array_splice( $state['stack'], 1, 0, $subs );
					$state['after'] = $name;
					$out['state']   = $state;
					return $out;
				}
			}
			array_splice( $state['stack'], 0, 1, $subs );
			$state['after'] = null;
		}
		$out['state'] = $state;
		$out['done']  = true;
		return $out;
	}

	/** Does one of the owner's exclusions cover this relative path? */
	public static function excluded( string $rel, array $patterns ): bool {
		foreach ( $patterns as $p ) {
			if ( 0 === strcasecmp( $rel, $p ) || self::starts( $rel, $p . '/' ) ) {
				return true;
			}
			if ( str_contains( $p, '*' ) && preg_match( '~^' . str_replace( [ '\*\*', '\*' ], [ '.*', '[^/]*' ], preg_quote( $p, '~' ) ) . '$~i', $rel ) ) {
				return true;
			}
		}
		return false;
	}

	/** Null for stream wrappers, zero bytes and other things that are not plain paths. */
	private static function clean( string $path ): ?string {
		$path = self::slashes( $path );
		if ( '' === $path || str_contains( $path, "\0" ) || preg_match( '~^[a-z][a-z0-9+.-]+://~i', $path ) || str_contains( substr( $path, 2 ), ':' ) && '\\' === DIRECTORY_SEPARATOR ) {
			return null;
		}
		return self::is_absolute( $path ) ? $path : self::abs( $path );
	}

	private static function is_absolute( string $path ): bool {
		return str_starts_with( $path, '/' ) || (bool) preg_match( '~^[A-Za-z]:/~', $path );
	}

	private static function canon( string $path ): string {
		$real = @realpath( $path ); // phpcs:ignore -- open_basedir warnings.
		return false === $real ? '' : rtrim( self::slashes( $real ), '/' );
	}

	/** Only Windows separates folders with a backslash. On Linux it is a normal character of a file name. */
	private static function slashes( string $path ): string {
		return '\\' === DIRECTORY_SEPARATOR ? str_replace( '\\', '/', $path ) : $path;
	}

	private static function allowed( string $real ): bool {
		foreach ( self::roots() as $root ) {
			if ( self::inside( $real, rtrim( $root, '/' ) ) ) {
				return true;
			}
		}
		$config = self::config();
		return null !== $config && 0 === strcasecmp( $config, $real );
	}

	private static function inside( string $path, string $root ): bool {
		return $path === $root || self::starts( $path, $root . '/' );
	}

	private static function starts( string $text, string $prefix ): bool {
		return '\\' === DIRECTORY_SEPARATOR ? 0 === strncasecmp( $text, $prefix, strlen( $prefix ) ) : str_starts_with( $text, $prefix );
	}
}
