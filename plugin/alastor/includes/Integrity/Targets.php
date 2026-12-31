<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Integrity;

use Alastor\Core\Paths;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Divides the site into parts that are checked one by one: WordPress, every
 * plugin, every theme, and the places where neither of them owns the files.
 *
 * A part has: key, type (core|plugin|theme|area), slug, name, version, main
 * (main plugin file), file (its name in the update lists of WordPress), foreign (its author says it is not from WordPress.org),
 * base (folder its paths start at), dirs (folders to walk), files (single
 * files), exclude, code (only code and configuration files).
 */
final class Targets {

	/** Files a web server may run, or that change how it runs. */
	public const CODE   = '/(\.(php\d?|phtml|phar|pht|phps|inc|cgi|pl|py|rb|sh|asp|aspx|jsp|so|dll|exe|htaccess|htpasswd)|^\.htaccess|^\.user\.ini|^php\.ini)$/i';
	public const SCRIPT = '/\.(m?js|html?|svg|xml|xsl|swf|ini|conf|json)$/i';
	public const PHP    = '/\.(php\d?|phtml|phar|pht|phps)$/i';

	/** PHP files that WordPress has directly in its folder, and its settings file. The same in every release since 6.5. */
	public const MAIN = [ 'index.php', 'wp-activate.php', 'wp-blog-header.php', 'wp-comments-post.php', 'wp-config.php', 'wp-config-sample.php', 'wp-cron.php', 'wp-links-opml.php', 'wp-load.php', 'wp-login.php', 'wp-mail.php', 'wp-settings.php', 'wp-signup.php', 'wp-trackback.php', 'xmlrpc.php' ];

	/**
	 * Files that a security plugin puts into the main folder, and its own main file. Each name was read in the
	 * published code of that plugin, last on 2026-12-30. A name from memory or hearsay does not belong here.
	 */
	public const STARTS = [
		'wordfence-waf.php'  => 'wordfence/wordfence.php',
		'aios-bootstrap.php' => 'all-in-one-wp-security-and-firewall/wp-security.php',
	];

	/** @return array<string,array> */
	public static function all(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$root    = rtrim( Paths::root(), '/' );
		$content = self::real( WP_CONTENT_DIR );
		$plugins = self::real( WP_PLUGIN_DIR );
		$mu      = self::real( WPMU_PLUGIN_DIR );
		$langs   = self::real( WP_LANG_DIR );
		$upload  = self::real( (string) ( wp_upload_dir( null, false )['basedir'] ?? '' ) );
		$themes  = self::real( get_theme_root() );
		$watch   = self::watched();
		$all_too = (bool) Settings::get( 'integrity.all_files', false );
		$out     = [];
		$add     = static function ( array $d ) use ( &$out ): void {
			$out[ $d['key'] ] = $d + [ 'slug' => '', 'version' => '', 'main' => '', 'foreign' => false, 'dirs' => [], 'files' => [], 'exclude' => [], 'code' => false ]; // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
		};

		$add( [
			'key'     => 'core',
			'type'    => 'core',
			'slug'    => 'wordpress',
			'name'    => 'WordPress',
			'version' => function_exists( 'wp_get_wp_version' ) ? wp_get_wp_version() : (string) $GLOBALS['wp_version'],
			'base'    => $root,
			'dirs'    => [ $root . '/wp-admin', $root . '/wp-includes' ],
			'files'   => self::core_files( $root ),
		] );

		$folders = [];
		foreach ( '' !== $plugins ? get_plugins() : [] as $file => $head ) {
			$dir    = dirname( $file );
			$single = '.' === $dir;
			$slug   = $single ? basename( $file, '.php' ) : explode( '/', $file )[0];
			$key    = 'plugin:' . ( $single ? $file : $slug );
			if ( ! $single && isset( $folders[ $slug ] ) ) {
				continue; // A second plugin header in the same folder.
			}
			$folders[ $single ? $file : $slug ] = true;
			$add( [
				'key'     => $key,
				'type'    => 'plugin',
				'slug'    => $slug,
				'name'    => (string) ( $head['Name'] ?: $slug ),
				'version' => (string) $head['Version'],
				'file'    => (string) $file,
				'main'    => $single ? $file : substr( $file, strlen( $slug ) + 1 ),
				'foreign' => self::foreign( (string) ( $head['UpdateURI'] ?? '' ) ),
				'base'    => $single ? $plugins : $plugins . '/' . $slug,
				'dirs'    => $single ? [] : [ $plugins . '/' . $slug ],
				'files'   => $single ? [ $plugins . '/' . $file ] : [],
			] );
		}

		$styles = [];
		foreach ( wp_get_themes( [ 'errors' => null ] ) as $slug => $theme ) {
			$dir = self::real( $theme->get_stylesheet_directory() );
			if ( '' === $dir ) {
				continue;
			}
			$styles[ (string) $slug ] = $dir;
			$add( [
				'key'     => 'theme:' . $slug,
				'type'    => 'theme',
				'slug'    => (string) $slug,
				'name'    => (string) ( $theme->get( 'Name' ) ?: $slug ),
				'version' => (string) $theme->get( 'Version' ),
				'file'    => (string) $slug,
				'foreign' => self::foreign( (string) $theme->get( 'UpdateURI' ) ),
				'base'    => $dir,
				'dirs'    => [ $dir ],
			] );
		}

		$rel   = static fn( string $p ): string => Paths::rel( $p );
		$skip  = array_map( $rel, $watch );
		$given = array_values( array_filter( array_map( $rel, [ $plugins, $themes, $mu, $langs, $upload ] ) ) );
		$add( [ 'key' => 'area:watch', 'type' => 'area', 'slug' => 'watch', 'name' => __( 'Watched files', 'alastor' ), 'base' => $root, 'files' => $watch ] );
		if ( '' !== $mu ) {
			$add( [ 'key' => 'area:mu-plugins', 'type' => 'area', 'slug' => 'mu-plugins', 'name' => __( 'Must-use plugins', 'alastor' ), 'base' => $mu, 'dirs' => [ $mu ], 'exclude' => self::own_loader() ] ); // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
		}
		$add( [ 'key' => 'area:content', 'type' => 'area', 'slug' => 'content', 'name' => __( 'Other files in the content folder', 'alastor' ), 'base' => $content, 'dirs' => [ $content ], 'exclude' => array_merge( $given, $skip ), 'code' => ! $all_too ] ); // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
		if ( '' !== $plugins ) {
			$add( [ 'key' => 'area:plugins', 'type' => 'area', 'slug' => 'plugins', 'name' => __( 'Loose files in the plugin folder', 'alastor' ), 'base' => $plugins, 'dirs' => [ $plugins ], 'exclude' => array_map( static fn( $f ) => $rel( $plugins . '/' . $f ), array_map( 'strval', array_keys( $folders ) ) ) ] ); // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
		}
		if ( '' !== $themes ) {
			$add( [ 'key' => 'area:themes', 'type' => 'area', 'slug' => 'themes', 'name' => __( 'Loose files in the theme folder', 'alastor' ), 'base' => $themes, 'dirs' => [ $themes ], 'exclude' => array_map( $rel, array_values( $styles ) ) ] ); // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
		}
		if ( '' !== $langs ) {
			$add( [ 'key' => 'area:languages', 'type' => 'area', 'slug' => 'languages', 'name' => __( 'Translations', 'alastor' ), 'base' => $langs, 'dirs' => [ $langs ] ] );
		}
		if ( '' !== $upload ) {
			$add( [ 'key' => 'area:uploads', 'type' => 'area', 'slug' => 'uploads', 'name' => __( 'Code in the uploads folder', 'alastor' ), 'base' => $upload, 'dirs' => [ $upload ], 'code' => true ] );
		}
		$add( [
			'key'     => 'area:root',
			'type'    => 'area',
			'slug'    => 'root',
			'name'    => __( 'Other files in the WordPress folder', 'alastor' ),
			'base'    => $root,
			'dirs'    => [ $root ],
			'exclude' => array_merge( [ 'wp-admin', 'wp-includes', $rel( $content ) ], $given, $skip, array_map( $rel, self::core_files( $root ) ), self::other_sites( $root ) ), // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
			'code'    => ! $all_too,
		] );
		return $out;
	}

	public static function get( string $key ): ?array {
		return self::all()[ $key ] ?? null;
	}

	/** Existing watched files with full paths. */
	public static function watched(): array {
		$root    = Paths::root();
		$content = self::real( WP_CONTENT_DIR ) . '/';
		$list    = array_filter( [ Paths::config(), $root . '.htaccess', $root . '.user.ini', $root . 'php.ini', $root . 'wp-admin/.htaccess', $content . '.htaccess' ] );
		foreach ( [ 'advanced-cache.php', 'object-cache.php', 'db.php', 'db-error.php', 'maintenance.php', 'fatal-error-handler.php', 'php-error.php', 'install.php', 'sunrise.php', 'blog-deleted.php', 'blog-inactive.php', 'blog-suspended.php' ] as $drop ) {
			$list[] = $content . $drop;
		}
		foreach ( (array) Settings::get( 'integrity.watch', [] ) as $own ) {
			$path = Paths::safe( (string) $own );
			if ( null !== $path ) {
				$list[] = $path;
			}
		}
		return array_values( array_unique( array_filter( $list, 'is_file' ) ) );
	}

	/** The early start file of the ALASTOR firewall, while it is identical to the one in the plugin. A changed one is reported. */
	private static function own_loader(): array {
		$loader = \Alastor\Firewall\Loader::class;
		return class_exists( $loader ) && $loader::is_ours( $loader::target() ) ? [ Paths::rel( (string) realpath( $loader::target() ) ) ] : [];
	}

	/** Folders the owner left out. */
	public static function excluded(): array {
		return array_values( array_filter( array_map( static fn( $p ) => trim( str_replace( '\\', '/', (string) $p ), " \t/" ), (array) Settings::get( 'integrity.exclude', [] ) ) ) );
	}

	/** Files of the WordPress release that lie directly in its folder. */
	private static function core_files( string $root ): array {
		$out = [];
		foreach ( (array) @scandir( $root ) as $name ) { // phpcs:ignore -- an unreadable folder gives an empty list.
			if ( is_string( $name ) && preg_match( '/^(wp-(?!config\.php).+\.php|index\.php|xmlrpc\.php|license\.txt|licens.*\.txt|readme\.html|liesmich\.html)$/i', $name ) && is_file( "$root/$name" ) ) {
				$out[] = "$root/$name";
			}
		}
		return $out;
	}

	/** Folders below this site that hold another WordPress. They are checked from there. */
	private static function other_sites( string $root ): array {
		$out = [];
		foreach ( (array) @scandir( $root ) as $name ) { // phpcs:ignore
			if ( is_string( $name ) && '.' !== $name && '..' !== $name && 'wp-content' !== $name && is_file( "$root/$name/wp-includes/version.php" ) ) {
				$out[] = $name;
			}
		}
		return $out;
	}

	/** An "Update URI" that points away from WordPress.org means that the name there may belong to someone else. */
	private static function foreign( string $uri ): bool {
		$uri = strtolower( trim( $uri ) );
		return '' !== $uri && ! preg_match( '~^(https?://)?(www\.)?(w\.org|wordpress\.org)(/|$)~', $uri );
	}

	private static function real( string $dir ): string {
		$real = '' !== $dir ? @realpath( $dir ) : false; // phpcs:ignore -- open_basedir.
		return false !== $real && is_dir( $real ) ? rtrim( str_replace( '\\', '/', $real ), '/' ) : '';
	}
}
