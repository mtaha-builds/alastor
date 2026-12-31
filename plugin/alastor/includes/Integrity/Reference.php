<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Integrity;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\General;
use Alastor\Core\Http;

defined( 'ABSPATH' ) || exit;

/**
 * What a part of the site is compared with: published checksums, the official
 * package, or nothing official at all.
 */
final class Reference {

	private const REFRESH  = 30 * DAY_IN_SECONDS;
	private const ZIP      = 100 * MB_IN_BYTES;
	private const UNPACKED = 500 * MB_IN_BYTES;
	private const VERSION  = '/^[0-9A-Za-z][0-9A-Za-z.\-+_]{0,40}$/';
	private const SLUG     = '/^[a-z0-9][a-z0-9_\-.]{0,150}$/i';

	/** Core files that differ between language editions of the same release. */
	private const LOCAL_EDITION = [ 'wp-includes/version.php', 'wp-config-sample.php', 'readme.html', 'license.txt' ];

	/** Stands behind the hashes of a file that only one of two official editions of a theme holds. */
	private const ONE_EDITION = '-';

	public static function hosts(): void {
		$sends = __( 'Names and versions of WordPress, plugins and themes, the language of WordPress and, for a single file, its name. Nothing about visitors.', 'alastor' );
		Http::allow( 'api.wordpress.org', __( 'Published checksums of the installed WordPress release.', 'alastor' ), 'integrity', $sends );
		Http::allow( 'downloads.wordpress.org', __( 'Published plugin checksums and official packages, to compare them with the installed files.', 'alastor' ), 'integrity', $sends );
		foreach ( [ 'core.svn.wordpress.org', 'plugins.svn.wordpress.org', 'themes.svn.wordpress.org' ] as $host ) {
			Http::allow( $host, __( 'Official copy of one file, when you open a comparison or put a file back.', 'alastor' ), 'integrity', $sends );
		}
	}

	/**
	 * Finds the list for a part and stores it.
	 *
	 * origin: official (published checksums), package (hashes of the official package), local (nothing official),
	 * unavailable (WordPress.org could not be asked).
	 * why, for local: foreign, no_version, unknown, other_plugin, no_zip, not_allowed, not_listed.
	 *
	 * @return array{origin:string,owner:string,source:string,why:string,at:int,error:string}
	 */
	public static function resolve( array $def, bool $refresh = false ): array {
		$none = [ 'origin' => 'local', 'owner' => '', 'source' => '', 'why' => '', 'at' => 0, 'error' => '' ];
		if ( 'area' === $def['type'] ) {
			return $none;
		}
		if ( $def['foreign'] ) {
			return [ 'why' => 'foreign' ] + $none;
		}
		if ( ! preg_match( self::VERSION, $def['version'] ) || ! preg_match( self::SLUG, $def['slug'] ) ) {
			return [ 'why' => 'no_version' ] + $none;
		}
		if ( 'theme' === $def['type'] && ! class_exists( 'ZipArchive' ) ) {
			return [ 'why' => 'no_zip' ] + $none;
		}
		$owner = self::owner( $def );
		$no    = 'alastor_integrity_no_' . md5( $owner );
		$at    = Store::list_time( $owner );
		if ( ! $refresh && $at && $at > time() - self::REFRESH ) {
			return self::fits( $def, self::found( $def, $owner, $at ), $none );
		}
		$stop = ! General::may_ask_wporg() ? 'not_allowed' : ( self::listed( $def ) ? '' : 'not_listed' );
		if ( '' !== $stop ) { // A list that was fetched before still counts, because checksums of a version do not change.
			return $at ? self::fits( $def, self::found( $def, $owner, $at ), $none ) : [ 'why' => $stop ] + $none;
		}
		if ( ! $refresh && get_transient( $no ) ) {
			return [ 'why' => 'unknown' ] + $none;
		}
		$files = match ( $def['type'] ) {
			'core'   => self::core( $def['version'] ),
			'plugin' => self::plugin( $def['slug'], $def['version'] ),
			default  => self::theme( $def['slug'], $def['version'] ),
		};
		if ( ! $at && 'theme' === $def['type'] && is_wp_error( $files ) && 'unknown' === $files->get_error_code() ) {
			$files = self::only_bundled( $def, $files );
		}
		if ( is_wp_error( $files ) ) {
			if ( $at ) {
				return self::fits( $def, self::found( $def, $owner, $at ), $none ); // Checksums of a version do not change, so the stored list still counts.
			}
			if ( 'unknown' === $files->get_error_code() ) {
				set_transient( $no, 1, 12 * HOUR_IN_SECONDS );
				return [ 'why' => 'unknown' ] + $none;
			}
			return [ 'origin' => 'unavailable', 'error' => $files->get_error_message() ] + $none;
		}
		Store::put_list( $owner, 'theme' === $def['type'] && $at ? self::keep_bundled( $files, Store::get_list( $owner ) ?? [] ) : $files );
		delete_transient( $no );
		return self::fits( $def, self::found( $def, $owner, time() ), $none );
	}

	/**
	 * False when WordPress itself has asked about this plugin or theme and WordPress.org does not know it. Its name
	 * is then not sent again. True as long as WordPress has not asked yet.
	 */
	private static function listed( array $def ): bool {
		if ( 'core' === $def['type'] ) {
			return true;
		}
		$plugin = 'plugin' === $def['type'];
		$name   = $plugin ? 'update_plugins' : 'update_themes';
		// The stored answer itself. Plugins that hide updates filter get_site_transient(), and that must not end the comparison.
		$known  = wp_using_ext_object_cache() ? wp_cache_get( $name, 'site-transient' ) : get_site_option( '_site_transient_' . $name );
		$id     = $def['file'] ?? ( $plugin ? ( str_starts_with( $def['key'], 'plugin:' ) && $def['dirs'] ? $def['slug'] . '/' . $def['main'] : $def['main'] ) : $def['slug'] );
		if ( ! is_object( $known ) || ! isset( ( (array) ( $known->checked ?? [] ) )[ $id ] ) ) {
			return true;
		}
		foreach ( [ 'response', 'no_update' ] as $list ) {
			$row = (array) ( ( (array) ( $known->$list ?? [] ) )[ $id ] ?? [] );
			if ( $row && ( $plugin ? str_starts_with( (string) ( $row['id'] ?? '' ), 'w.org/' ) : str_starts_with( (string) ( $row['url'] ?? '' ), 'https://wordpress.org/themes/' ) ) ) {
				return true;
			}
		}
		return false;
	}

	/** Language edition named inside the installed WordPress files. */
	public static function locale(): string {
		$l = (string) ( $GLOBALS['wp_local_package'] ?? '' );
		return preg_match( '/^[a-z]{2,3}(_[A-Za-z0-9]+)*$/', $l ) ? $l : 'en_US';
	}

	private static function owner( array $def ): string {
		$owner = 'ref:' . $def['type'] . ':' . $def['slug'] . ':' . $def['version'] . ( 'core' === $def['type'] ? ':' . self::locale() : '' );
		return strlen( $owner ) > 180 ? 'ref:' . sha1( $owner ) : $owner;
	}

	private static function found( array $def, string $owner, int $at ): array {
		return [
			'origin' => 'theme' === $def['type'] ? 'package' : 'official',
			'owner'  => $owner,
			'source' => match ( $def['type'] ) {
				/* translators: 1: WordPress version, 2: language code. */
				'core'   => sprintf( __( 'Published checksums of WordPress %1$s, %2$s', 'alastor' ), $def['version'], self::locale() ),
				/* translators: 1: plugin slug, 2: version. */
				'plugin' => sprintf( __( 'Published checksums of %1$s %2$s', 'alastor' ), $def['slug'], $def['version'] ),
				/* translators: 1: theme slug, 2: version. */
				default  => sprintf( __( 'Official package of %1$s %2$s. WordPress.org publishes no checksums for themes.', 'alastor' ), $def['slug'], $def['version'] ),
			},
			'why'    => '',
			'at'     => $at,
			'error'  => '',
		];
	}

	/** A plugin of somebody else can have the same folder name. Then most official paths do not exist here. */
	private static function fits( array $def, array $found, array $none ): array {
		if ( 'core' === $def['type'] ) {
			return $found;
		}
		$list = Store::get_list( $found['owner'] );
		if ( ! $list ) {
			return [ 'why' => 'unknown' ] + $none;
		}
		$here = 0;
		foreach ( $list as $path => $x ) {
			$here += is_file( $def['base'] . '/' . $path ) ? 1 : 0;
		}
		if ( 'theme' === $def['type'] && 32 === strlen( $list['style.css'][0] ?? '' ) ) {
			$found['source'] = __( 'Published checksums of WordPress, which comes with this theme.', 'alastor' );
		}
		return $here < count( $list ) * 0.4 ? [ 'why' => 'other_plugin' ] + $none : $found;
	}

	/** @return array<string,string[]>|\WP_Error */
	private static function core( string $version ): array|\WP_Error {
		foreach ( array_unique( [ self::locale(), 'en_US' ] ) as $locale ) {
			$got = Http::get( 'https://api.wordpress.org/core/checksums/1.0/?' . http_build_query( [ 'version' => $version, 'locale' => $locale ] ), [ 'timeout' => 25 ] );
			if ( is_wp_error( $got ) ) {
				return $got;
			}
			$sums = $got['json']['checksums'] ?? null;
			if ( ! is_array( $sums ) || count( $sums ) < 100 ) {
				continue;
			}
			$out    = [];
			$themes = [];
			foreach ( $sums as $path => $sum ) {
				if ( ! is_string( $sum ) || ! preg_match( '/^[a-f0-9]{32}$/', $sum ) || ! self::plain( (string) $path ) ) {
					continue;
				}
				if ( str_starts_with( $path, 'wp-content/themes/' ) ) {
					$themes[ substr( $path, 18 ) ] = [ $sum ];
				} elseif ( ! str_starts_with( $path, 'wp-content/' ) ) {
					$out[ $path ] = [ $sum ];
				}
			}
			Store::put_list( self::bundle( $version ), $themes );
			if ( self::locale() !== $locale ) {
				$out = array_diff_key( $out, array_flip( self::LOCAL_EDITION ) ) + array_fill_keys( self::LOCAL_EDITION, [ '' ] ); // An empty hash means: known, not comparable.
			}
			return $out;
		}
		return new \WP_Error( 'unknown', 'No checksums for this release.' );
	}

	private static function plugin( string $slug, string $version ): array|\WP_Error {
		$got = Http::get( 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json', [ 'timeout' => 25, 'max_bytes' => 20 * MB_IN_BYTES ] );
		if ( is_wp_error( $got ) ) {
			return self::missing( $got );
		}
		$json = $got['json'];
		if ( ! is_array( $json ) || ! is_array( $json['files'] ?? null ) || ( $json['plugin'] ?? '' ) !== $slug || (string) ( $json['version'] ?? '' ) !== $version ) {
			return new \WP_Error( 'unknown', 'The answer is about something else.' );
		}
		$out = [];
		foreach ( $json['files'] as $path => $sums ) {
			$list = array_values( array_filter( (array) ( $sums['sha256'] ?? $sums['md5'] ?? [] ), static fn( $s ) => is_string( $s ) && preg_match( '/^([a-f0-9]{32}|[a-f0-9]{64})$/', $s ) ) );
			if ( $list && self::plain( (string) $path ) ) {
				$out[ $path ] = $list;
			}
		}
		return $out ?: new \WP_Error( 'unknown', 'The list is empty.' );
	}

	private static function bundle( string $release ): string {
		return 'ref:core-themes:' . $release . ':' . self::locale();
	}

	/**
	 * Published checksums of the themes inside a WordPress release.
	 *
	 * @return array<string,string[]>|\WP_Error Empty for a release without published checksums.
	 */
	private static function bundled( string $release ): array|\WP_Error {
		$list = Store::get_list( self::bundle( $release ) );
		if ( null === $list ) {
			$got = self::core( $release );
			if ( is_wp_error( $got ) ) {
				$got = self::missing( $got );
				return 'unknown' === $got->get_error_code() ? [] : $got;
			}
			$list = Store::get_list( self::bundle( $release ) ) ?? [];
		}
		return $list;
	}

	/**
	 * The copy of a theme inside WordPress can be built differently from the package of the same version in the theme
	 * directory. Both are official. The copy counts only when its style.css, which holds the version, is the same.
	 *
	 * @param array  $out    Hashes of the package.
	 * @param string $style  MD5 of style.css in the package.
	 * @param string $tested WordPress release the package names in "Tested up to". The theme may have come with that one.
	 */
	private static function with_bundled( string $slug, array $out, string $style, string $tested ): array|\WP_Error {
		$now = function_exists( 'wp_get_wp_version' ) ? wp_get_wp_version() : (string) $GLOBALS['wp_version'];
		foreach ( array_unique( array_filter( [ $now, $tested ], static fn( $v ) => (bool) preg_match( self::VERSION, $v ) ) ) as $release ) {
			$all = self::bundled( $release );
			if ( is_wp_error( $all ) ) {
				return $all;
			}
			$core = [];
			foreach ( $all as $path => $sums ) {
				if ( str_starts_with( $path, $slug . '/' ) ) {
					$core[ substr( $path, strlen( $slug ) + 1 ) ] = $sums;
				}
			}
			if ( ! $core ) {
				return $out; // Not a theme of WordPress.
			}
			if ( '' === $style || ( $core['style.css'][0] ?? '' ) !== $style ) {
				continue; // Another version.
			}
			foreach ( $out as $path => $sums ) {
				$out[ $path ][] = $core[ $path ][0] ?? self::ONE_EDITION;
			}
			foreach ( array_diff_key( $core, $out ) as $path => $sums ) {
				$out[ $path ] = [ $sums[0], self::ONE_EDITION ];
			}
			return $out;
		}
		return $out;
	}

	/**
	 * The theme directory does not have every version that comes with WordPress. The copy inside WordPress is then the
	 * only official one. It counts when style.css, which holds the version, is the same here.
	 *
	 * @param \WP_Error $none The answer when it does not count.
	 */
	private static function only_bundled( array $def, \WP_Error $none ): array|\WP_Error {
		$all = self::bundled( function_exists( 'wp_get_wp_version' ) ? wp_get_wp_version() : (string) $GLOBALS['wp_version'] );
		if ( is_wp_error( $all ) ) {
			return $all;
		}
		$core = [];
		foreach ( $all as $path => $sums ) {
			if ( str_starts_with( $path, $def['slug'] . '/' ) ) {
				$core[ substr( $path, strlen( $def['slug'] ) + 1 ) ] = $sums;
			}
		}
		$style = $def['base'] . '/style.css';
		return isset( $core['style.css'] ) && is_file( $style ) && md5_file( $style ) === $core['style.css'][0] ? $core : $none;
	}

	/** A later WordPress release may bring another version of the theme. What was accepted for this version stays accepted. */
	private static function keep_bundled( array $files, array $old ): array {
		foreach ( $old as $path => $sums ) {
			$more = array_values( array_filter( $sums, static fn( $h ) => 64 !== strlen( $h ) ) );
			if ( isset( $files[ $path ] ) ) {
				$files[ $path ] = array_values( array_unique( array_merge( $files[ $path ], $more ) ) );
			} elseif ( 32 === strlen( $more[0] ?? '' ) ) {
				$files[ $path ] = $more;
			}
		}
		return $files;
	}

	/** True when an official edition of this version comes without the file, so its absence is no difference. */
	public static function may_miss( array $hashes ): bool {
		return in_array( self::ONE_EDITION, $hashes, true );
	}

	private static function theme( string $slug, string $version ): array|\WP_Error {
		$zip = self::package( 'https://downloads.wordpress.org/theme/' . rawurlencode( $slug ) . '.' . rawurlencode( $version ) . '.zip' );
		if ( is_wp_error( $zip ) ) {
			return $zip;
		}
		try {
			$za = new \ZipArchive();
			if ( true !== $za->open( $zip ) || $za->numFiles > 30000 ) {
				return new \WP_Error( 'alastor_zip', __( 'The official package could not be read.', 'alastor' ) );
			}
			$out  = [];
			$size = 0;
			for ( $i = 0; $i < $za->numFiles; $i++ ) {
				$stat = $za->statIndex( $i );
				$name = (string) ( $stat['name'] ?? '' );
				if ( ! str_starts_with( $name, $slug . '/' ) || str_ends_with( $name, '/' ) || ! self::plain( $name ) ) {
					continue;
				}
				$size += (int) $stat['size'];
				$in    = $size <= self::UNPACKED ? $za->getStream( $name ) : false;
				if ( ! $in ) {
					$za->close();
					return new \WP_Error( 'alastor_zip', __( 'The official package could not be read.', 'alastor' ) );
				}
				$hash = hash_init( 'sha256' );
				hash_update_stream( $hash, $in );
				fclose( $in );
				$out[ substr( $name, strlen( $slug ) + 1 ) ] = [ hash_final( $hash ) ];
			}
			$style = isset( $out['style.css'] ) ? (string) $za->getFromName( $slug . '/style.css', MB_IN_BYTES ) : '';
			$za->close();
			if ( ! $out ) {
				return new \WP_Error( 'unknown', 'The package holds other files.' );
			}
			$tested = preg_match( '/^[ \t\/*#@]*Tested up to:[ \t]*([0-9.]+)/mi', $style, $m ) ? $m[1] : '';
			return self::with_bundled( $slug, $out, '' === $style ? '' : md5( $style ), $tested );
		} finally {
			unlink( $zip );
		}
	}

	/** Downloads a package to a temporary file. */
	private static function package( string $url ): string|\WP_Error {
		$file = rtrim( str_replace( '\\', '/', get_temp_dir() ), '/' ) . '/alastor-' . bin2hex( random_bytes( 12 ) ) . '.zip';
		$got  = Http::get( $url, [ 'stream_to' => $file, 'max_bytes' => self::ZIP, 'timeout' => 60 ] );
		if ( is_wp_error( $got ) ) {
			if ( is_file( $file ) ) {
				unlink( $file );
			}
			return self::missing( $got );
		}
		return $file;
	}

	private static function missing( \WP_Error $e ): \WP_Error {
		$status = (int) ( ( (array) $e->get_error_data() )['http_status'] ?? 0 );
		return in_array( $status, [ 404, 410 ], true ) ? new \WP_Error( 'unknown', $e->get_error_message() ) : $e;
	}

	/** Relative path without tricks. */
	private static function plain( string $path ): bool {
		return '' !== $path && ! preg_match( '~(^|/)\.\.(/|$)|^/|\\\\|[\x00-\x1f]|^[a-z]:~i', $path );
	}

	/** True when a file has one of the listed hashes. An empty hash in the list accepts everything. */
	public static function matches( array $hashes, callable $hash ): bool {
		foreach ( $hashes as $h ) {
			if ( '' === $h || hash_equals( $h, $hash( 32 === strlen( $h ) ? 'md5' : 'sha256' ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Official text of one file, checked against the stored list.
	 *
	 * @param string $path Path inside the part.
	 */
	public static function copy( array $def, string $path ): string|\WP_Error {
		$list = Store::get_list( self::owner( $def ) );
		$want = $list[ $path ] ?? null;
		if ( ! $want || '' === $want[0] ) {
			return new \WP_Error( 'alastor_no_official', __( 'WordPress.org has no comparable copy of this file.', 'alastor' ), [ 'status' => 404 ] );
		}
		$good = static fn( string $text ): bool => self::matches( $want, static fn( $algo ) => hash( $algo, $text ) );
		$rel  = implode( '/', array_map( 'rawurlencode', explode( '/', $path ) ) );
		$slug = rawurlencode( $def['slug'] );
		$v    = rawurlencode( $def['version'] );
		$url  = match ( $def['type'] ) {
			'core'   => "https://core.svn.wordpress.org/tags/$v/$rel",
			'plugin' => "https://plugins.svn.wordpress.org/$slug/tags/$v/$rel",
			default  => "https://themes.svn.wordpress.org/$slug/$v/$rel",
		};
		if ( 'theme' === $def['type'] && 32 === strlen( $want[0] ) ) { // Only the copy inside WordPress holds this file.
			$url = 'https://core.svn.wordpress.org/tags/' . rawurlencode( function_exists( 'wp_get_wp_version' ) ? wp_get_wp_version() : (string) $GLOBALS['wp_version'] ) . "/wp-content/themes/$slug/$rel";
		}
		$got = Http::get( $url, [ 'ttl' => HOUR_IN_SECONDS, 'timeout' => 20, 'max_bytes' => 10 * MB_IN_BYTES ] );
		if ( ! is_wp_error( $got ) && $good( $got['body'] ) ) {
			return $got['body'];
		}
		// Another language edition, or a release without its own tag: take the file from the package.
		if ( ! class_exists( 'ZipArchive' ) ) {
			return is_wp_error( $got ) ? self::fetch_error( $got ) : self::sum_error();
		}
		$local = self::locale();
		$zip   = self::package( match ( $def['type'] ) {
			'core'   => 'https://downloads.wordpress.org/release/' . ( 'en_US' === $local ? '' : $local . '/' ) . "wordpress-$v.zip",
			'plugin' => "https://downloads.wordpress.org/plugins/$slug.$v.zip",
			default  => "https://downloads.wordpress.org/theme/$slug.$v.zip",
		} );
		if ( is_wp_error( $zip ) ) {
			return self::fetch_error( is_wp_error( $got ) ? $got : $zip );
		}
		$za   = new \ZipArchive();
		$text = false;
		if ( true === $za->open( $zip ) ) {
			$text = $za->getFromName( ( 'core' === $def['type'] ? 'wordpress' : $def['slug'] ) . '/' . $path, 10 * MB_IN_BYTES );
			$za->close();
		}
		unlink( $zip );
		return is_string( $text ) && $good( $text ) ? $text : self::sum_error();
	}

	private static function sum_error(): \WP_Error {
		return new \WP_Error( 'alastor_official_sum', __( 'The copy from WordPress.org does not match the expected checksum, so ALASTOR does not use it.', 'alastor' ), [ 'status' => 502 ] );
	}

	private static function fetch_error( \WP_Error $e ): \WP_Error {
		/* translators: %s: error message. */
		return new \WP_Error( 'alastor_official_fetch', sprintf( __( 'The official copy could not be fetched: %s', 'alastor' ), $e->get_error_message() ), [ 'status' => 502 ] );
	}
}
