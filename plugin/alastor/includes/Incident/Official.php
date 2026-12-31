<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

use Alastor\Core\Http;
use Alastor\Core\Paths;

defined( 'ABSPATH' ) || exit;

/**
 * Gets the published version of one file from WordPress.org and checks it
 * against the published checksums where those exist.
 */
final class Official {

	/** Without one of these files no page opens. */
	private const VITAL = [
		'index.php', 'wp-blog-header.php', 'wp-load.php', 'wp-settings.php', 'wp-login.php', 'wp-cron.php',
		'wp-admin/admin.php', 'wp-admin/index.php', 'wp-admin/admin-ajax.php', 'wp-admin/includes/admin.php',
		'wp-includes/version.php', 'wp-includes/load.php', 'wp-includes/plugin.php', 'wp-includes/functions.php', 'wp-includes/option.php',
		'wp-includes/class-wpdb.php', 'wp-includes/pluggable.php', 'wp-includes/user.php', 'wp-includes/default-constants.php', 'wp-includes/default-filters.php',
	];

	private const MAX = 3145728;

	/**
	 * The checksums of WordPress, kept for a moment. A long list of findings asks for them once per file. Unpacking them
	 * takes longer than the rest of the work, and without an answer from WordPress.org every file would wait for it again.
	 * Only for the lists: before a file is written its checksum is read anew.
	 *
	 * @var array{0:string,1:int,2:?array}|null What was asked, when, and the answer.
	 */
	private static ?array $sums = null;
	private const KEEP          = 20;

	public static function hosts(): void {
		$sends = __( 'The name and version of the plugin, theme or WordPress release and the file name. Nothing about the site or its visitors.', 'alastor' );
		$why   = __( 'Official copy of a file, fetched only when you open the preview of a clean-up.', 'alastor' );
		foreach ( [ 'core.svn.wordpress.org', 'plugins.svn.wordpress.org', 'themes.svn.wordpress.org' ] as $host ) {
			Http::allow( $host, $why, 'incident', $sends );
		}
		Http::allow( 'api.wordpress.org', __( 'Checksums of the installed WordPress release.', 'alastor' ), 'incident', $sends );
		Http::allow( 'downloads.wordpress.org', __( 'Checksums of an installed plugin.', 'alastor' ), 'incident', $sends );
	}

	/** Cheap test without network: could WordPress.org have this file? */
	public static function likely( string $object ): bool {
		$part = Component::of( $object );
		if ( ! $part ) {
			return false;
		}
		if ( 'core' === $part['type'] ) {
			return true;
		}
		$known = get_site_transient( 'plugin' === $part['type'] ? 'update_plugins' : 'update_themes' );
		if ( ! is_object( $known ) ) {
			return false;
		}
		foreach ( [ 'response', 'no_update' ] as $list ) {
			foreach ( (array) ( $known->$list ?? [] ) as $id => $row ) {
				$row = (array) $row;
				if ( 'plugin' === $part['type'] ? ( ( $row['slug'] ?? '' ) === $part['slug'] && str_starts_with( (string) ( $row['id'] ?? '' ), 'w.org/' ) ) : $id === $part['slug'] ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * True when the file belongs to the installed WordPress release. Null when the list could not be read.
	 */
	public static function is_core_file( string $path ): ?bool {
		$rel = Paths::rel( $path );
		if ( str_starts_with( $rel, 'wp-content/' ) || ! preg_match( '~^(wp-admin/|wp-includes/|[^/]+$)~', $rel ) ) {
			return false;
		}
		if ( in_array( strtolower( $rel ), self::VITAL, true ) ) {
			return true; // Part of every release, whatever a damaged or cut list says.
		}
		$list = self::core_sums();
		return null === $list ? null : isset( $list[ $rel ] );
	}

	/**
	 * @return array{text:string,source:string,checked:bool}|\WP_Error checked is false when no published checksum exists.
	 */
	public static function copy( string $path ): array|\WP_Error {
		/**
		 * Lets another module hand over a verified official copy.
		 *
		 * @param array|null $copy text, source, checked.
		 * @param string     $path Full path of the file.
		 */
		$given = apply_filters( 'alastor_official_copy', null, $path );
		if ( is_array( $given ) && isset( $given['text'] ) ) {
			return $given + [ 'source' => '', 'checked' => false ];
		}
		$part = Component::of( $path );
		$info = $part ? Component::info( $part ) : null;
		if ( ! $part || ! $info || ! preg_match( '/^[0-9A-Za-z][0-9A-Za-z.\-]{0,40}$/', $info['version'] ) || ! preg_match( '/^[a-z0-9_\-]+$/i', $part['slug'] ) ) {
			return new \WP_Error( 'alastor_no_official', __( 'There is no official copy for this file: it does not belong to a WordPress.org plugin, theme or release.', 'alastor' ), [ 'status' => 404 ] );
		}
		$rel  = implode( '/', array_map( 'rawurlencode', explode( '/', $part['rel'] ) ) );
		$urls = match ( $part['type'] ) {
			'core'   => [ "https://core.svn.wordpress.org/tags/{$info['version']}/$rel" ],
			'plugin' => [ "https://plugins.svn.wordpress.org/{$part['slug']}/tags/{$info['version']}/$rel" ],
			default  => [ "https://themes.svn.wordpress.org/{$part['slug']}/{$info['version']}/$rel" ],
		};
		$got = Http::get( $urls[0], [ 'ttl' => DAY_IN_SECONDS, 'max_bytes' => self::MAX, 'timeout' => 15 ] );
		if ( is_wp_error( $got ) ) {
			$status = (int) ( ( (array) $got->get_error_data() )['http_status'] ?? 0 );
			return 404 === $status
				/* translators: 1: component name, 2: version. */
				? new \WP_Error( 'alastor_no_official', sprintf( __( 'WordPress.org has no such file in %1$s %2$s. The file may have been added later, which makes quarantine the better choice.', 'alastor' ), $info['name'], $info['version'] ), [ 'status' => 404 ] )
				/* translators: %s: error message. */
				: new \WP_Error( 'alastor_official_fetch', sprintf( __( 'The official copy could not be fetched: %s', 'alastor' ), $got->get_error_message() ), [ 'status' => 502 ] );
		}
		$sums = 'core' === $part['type'] ? self::read_core_sums() : ( 'plugin' === $part['type'] ? self::plugin_sums( $part['slug'], $info['version'] ) : null );
		$want = $sums[ $part['rel'] ] ?? null;
		if ( null !== $want ) {
			$ok = false;
			foreach ( (array) $want as $sum ) {
				$ok = $ok || hash_equals( strtolower( (string) $sum ), 64 === strlen( (string) $sum ) ? hash( 'sha256', $got['body'] ) : md5( $got['body'] ) );
			}
			if ( ! $ok ) {
				return new \WP_Error( 'alastor_official_sum', __( 'The copy from WordPress.org does not match its published checksum, so it is not used.', 'alastor' ), [ 'status' => 502 ] );
			}
		}
		/* translators: 1: component name, 2: version. */
		return [ 'text' => $got['body'], 'source' => sprintf( __( '%1$s %2$s on WordPress.org', 'alastor' ), $info['name'], $info['version'] ), 'checked' => null !== $want ];
	}

	private static function core_sums(): ?array {
		$ask = Component::wp_version() . '|' . get_locale();
		if ( ! self::$sums || $ask !== self::$sums[0] || time() - self::$sums[1] > self::KEEP ) {
			$list       = self::read_core_sums();
			self::$sums = [ $ask, time(), $list ];
		}
		return self::$sums[2];
	}

	private static function read_core_sums(): ?array {
		$version = Component::wp_version();
		foreach ( array_unique( [ get_locale(), 'en_US' ] ) as $locale ) {
			$got  = Http::get( 'https://api.wordpress.org/core/checksums/1.0/?' . http_build_query( [ 'version' => $version, 'locale' => $locale ] ), [ 'ttl' => DAY_IN_SECONDS, 'timeout' => 10 ] );
			$sums = is_wp_error( $got ) ? null : ( $got['json']['checksums'] ?? null );
			if ( is_array( $sums ) && $sums ) {
				return $sums;
			}
		}
		return null;
	}

	/** @return array<string,array>|null Checksums by file; md5 and sha256 may hold several values. */
	private static function plugin_sums( string $slug, string $version ): ?array {
		$got   = Http::get( "https://downloads.wordpress.org/plugin-checksums/$slug/$version.json", [ 'ttl' => DAY_IN_SECONDS, 'timeout' => 10 ] );
		$files = is_wp_error( $got ) ? null : ( $got['json']['files'] ?? null );
		if ( ! is_array( $files ) ) {
			return null;
		}
		$out = [];
		foreach ( $files as $name => $sums ) {
			$out[ $name ] = (array) ( $sums['sha256'] ?? $sums['md5'] ?? [] );
		}
		return $out;
	}
}
