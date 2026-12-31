<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

use Alastor\Core\Paths;

defined( 'ABSPATH' ) || exit;

/**
 * Looks at the object a finding is about, without changing it.
 */
final class Indicator {

	private const HASH_MAX = 256 * MB_IN_BYTES;

	/**
	 * Present state of an object.
	 *
	 * @return array{known:bool,exists?:bool,sha256?:string,detail?:string} plus facts such as size, mtime, roles.
	 */
	public static function state( array $finding ): array {
		$object = (string) $finding['object'];
		return match ( $finding['object_type'] ) {
			'file', 'core' => self::file( $object ),
			'user'         => self::user( $object ),
			'option'       => self::option( $object ),
			'cron'         => self::cron( $object ),
			'post'         => self::post( $object ),
			'plugin'       => self::plugin( $object ),
			'theme'        => self::theme( $object ),
			default        => [ 'known' => false ],
		};
	}

	/** Loads an account from an id, a login name, an email address or "user:12". */
	public static function find_user( string $object ): ?\WP_User {
		$object = trim( (string) preg_replace( '/^user[:#]\s*/i', '', $object ) );
		$user   = ctype_digit( $object ) ? get_user_by( 'id', (int) $object ) : false;
		$user   = $user ?: get_user_by( 'login', $object );
		$user   = $user ?: ( is_email( $object ) ? get_user_by( 'email', $object ) : false );
		return $user ?: null;
	}

	private static function file( string $object ): array {
		$path = Paths::safe( $object );
		if ( null === $path || ! is_file( $path ) ) {
			// "Outside the site" and "gone" are different answers.
			return null === $path && null === Paths::safe_new( $object ) ? [ 'known' => false ] : [ 'known' => true, 'exists' => false ];
		}
		clearstatcache( true, $path );
		$size = (int) filesize( $path );
		$out  = [
			'known'  => true,
			'exists' => true,
			'path'   => Paths::rel( $path ),
			'size'   => $size,
			'mtime'  => (int) filemtime( $path ),
			'ctime'  => (int) filectime( $path ),
			'perms'  => sprintf( '%04o', fileperms( $path ) & 0777 ),
		];
		$owner = function_exists( 'posix_getpwuid' ) ? posix_getpwuid( (int) fileowner( $path ) ) : false;
		if ( $owner ) {
			$out['owner'] = $owner['name'];
		}
		if ( ! is_readable( $path ) ) {
			return $out + [ 'unreadable' => true ];
		}
		if ( $size <= self::HASH_MAX ) {
			$out['sha256'] = (string) hash_file( 'sha256', $path );
		}
		return $out;
	}

	private static function user( string $object ): array {
		$user = self::find_user( $object );
		return $user ? [
			'known'      => true,
			'exists'     => true,
			'user_id'    => $user->ID,
			'login'      => $user->user_login,
			'roles'      => array_values( $user->roles ),
			'registered' => (int) strtotime( $user->user_registered . ' UTC' ),
			'sha256'     => hash( 'sha256', $user->user_login . '|' . implode( ',', $user->roles ) ),
		] : [ 'known' => true, 'exists' => false ];
	}

	private static function option( string $object ): array {
		$none  = new \stdClass();
		$value = get_option( $object, $none );
		if ( $none === $value ) {
			return [ 'known' => true, 'exists' => false ];
		}
		$text = maybe_serialize( $value );
		return [ 'known' => true, 'exists' => true, 'size' => strlen( (string) $text ), 'sha256' => hash( 'sha256', (string) $text ) ];
	}

	private static function cron( string $object ): array {
		$hook  = trim( $object );
		$times = [];
		foreach ( (array) _get_cron_array() as $time => $hooks ) {
			if ( isset( $hooks[ $hook ] ) ) {
				$times[] = (int) $time;
			}
		}
		return $times
			? [ 'known' => true, 'exists' => true, 'next_run' => min( $times ), 'events' => count( $times ), 'sha256' => hash( 'sha256', $hook ) ]
			: [ 'known' => true, 'exists' => false ];
	}

	private static function post( string $object ): array {
		$id   = (int) preg_replace( '/\D+/', '', $object );
		$post = $id ? get_post( $id ) : null;
		return $post ? [
			'known'    => true,
			'exists'   => true,
			'post_id'  => $post->ID,
			'status'   => $post->post_status,
			'modified' => (int) strtotime( $post->post_modified_gmt . ' UTC' ),
			'sha256'   => hash( 'sha256', $post->post_content ),
		] : [ 'known' => $id > 0, 'exists' => false ];
	}

	private static function plugin( string $object ): array {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		foreach ( get_plugins() as $file => $data ) {
			if ( $file === $object || dirname( $file ) === $object || basename( $file, '.php' ) === $object ) {
				return [ 'known' => true, 'exists' => true, 'file' => $file, 'version' => $data['Version'], 'active' => is_plugin_active( $file ), 'sha256' => hash( 'sha256', $file . '|' . $data['Version'] ) ];
			}
		}
		return [ 'known' => true, 'exists' => false ];
	}

	private static function theme( string $object ): array {
		$theme = wp_get_theme( $object );
		return $theme->exists()
			? [ 'known' => true, 'exists' => true, 'version' => (string) $theme->get( 'Version' ), 'active' => get_stylesheet() === $object || get_template() === $object, 'sha256' => hash( 'sha256', $object . '|' . $theme->get( 'Version' ) ) ]
			: [ 'known' => true, 'exists' => false ];
	}
}
