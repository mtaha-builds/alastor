<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SafeUpdate;

use Alastor\Backup\UpdateGuard;
use Alastor\Core\Db;
use Alastor\Core\Redact;
use Alastor\Vulnerability\Inventory;
use Alastor\Vulnerability\Versions;

defined( 'ABSPATH' ) || exit;

/** Runs the updater of WordPress for one plugin, one theme or WordPress itself. */
final class Updater {

	/** True while an update of this module is at work, so that nothing of it is done twice. */
	public static bool $busy = false;

	private static function load(): void {
		require_once ABSPATH . 'wp-admin/includes/admin.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
	}

	/** Names of the files and folders an update replaces, as a backup names them. wp-config.php is not one of them. */
	public static function paths( string $kind, string $file ): array {
		self::load();
		$item = 'core' === $kind ? UpdateGuard::item( new \Core_Upgrader( new \WP_Ajax_Upgrader_Skin() ), [] ) : UpdateGuard::item( null, [ $kind => $file ] );
		return self::own( $kind, $item['paths'] ?? [] );
	}

	/** Without wp-config.php and, in the main folder, without files that WordPress does not bring: one of the host or of a firewall there must not get its old content back. */
	public static function own( string $kind, array $paths ): array {
		return array_values( array_filter( $paths, static fn( $p ) => 'wp-config.php' !== $p && ( 'core' !== $kind || ! str_ends_with( strtolower( $p ), '.php' ) || preg_match( '/^(?:index|xmlrpc|wp-[a-z-]+)\.php$/', $p ) ) ) );
	}

	/** The version on disk now. Empty when the part is gone or cannot be read. */
	public static function installed( string $kind, string $file ): string {
		if ( 'core' === $kind ) {
			return Inventory::core_version();
		}
		if ( 0 !== validate_file( $file ) ) {
			return '';
		}
		$path = 'plugin' === $kind ? WP_PLUGIN_DIR . '/' . $file : get_theme_root( $file ) . '/' . $file . '/style.css';
		clearstatcache( true, $path );
		return is_file( $path ) ? trim( (string) get_file_data( $path, [ 'v' => 'Version' ] )['v'] ) : '';
	}

	public static function is_active( string $kind, string $file ): bool {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		return match ( $kind ) {
			'core'  => true,
			'theme' => in_array( $file, [ get_stylesheet(), get_template() ], true ),
			default => is_plugin_active( $file ),
		};
	}

	/** Only people who may update this part in WordPress may do it here. Whoever uses WP-CLI can change all files anyway. */
	public static function may( string $kind ): bool {
		return ( defined( 'WP_CLI' ) && WP_CLI ) || current_user_can( 'core' === $kind ? 'update_core' : "update_{$kind}s" );
	}

	/** Why ALASTOR cannot run this update, or null. */
	public static function refused( string $kind ): ?\WP_Error {
		self::load();
		if ( ! self::may( $kind ) || ! wp_is_file_mod_allowed( 'capability_update_core' ) || 'direct' !== get_filesystem_method( [], 'core' === $kind ? ABSPATH : WP_PLUGIN_DIR ) ) {
			return new \WP_Error( 'alastor_update_not_allowed', __( 'WordPress may not change files on this server without a password. Update on the Updates page of WordPress or with your hosting tools.', 'alastor' ), [ 'status' => 409 ] );
		}
		return null;
	}

	public static function run( string $kind, string $file, string $from, string $to ): bool|\WP_Error {
		self::load();
		$skin = new \WP_Ajax_Upgrader_Skin();
		$guard = [ UpdateGuard::class, 'before' ];
		$had  = has_filter( 'upgrader_pre_download', $guard ); // The copy exists already.
		false !== $had && remove_filter( 'upgrader_pre_download', $guard, $had );
		self::$busy = true;
		$answer     = null;
		$since      = time();
		$level      = ob_get_level();
		try {
			if ( 'core' === $kind ) {
				$offer  = self::core_offer( $to );
				$answer = $offer ? ( new \Core_Upgrader( $skin ) )->upgrade( $offer ) : new \WP_Error( 'alastor_no_update', __( 'WordPress no longer offers this version.', 'alastor' ) );
			} else {
				$upgrader = 'plugin' === $kind ? new \Plugin_Upgrader( $skin ) : new \Theme_Upgrader( $skin );
				$answer   = ( (array) $upgrader->bulk_upgrade( [ $file ] ) )[ $file ] ?? null;
			}
		} catch ( \Throwable $e ) {
			$answer = new \WP_Error( 'alastor_update_failed', $e->getMessage() );
			self::end_maintenance( $since ); // WordPress removes it only when it reaches its own end.
		} finally {
			while ( ob_get_level() > $level ) {
				ob_end_clean(); // The updater leaves one open when it stops early.
			}
			self::$busy = false;
			false !== $had && add_filter( 'upgrader_pre_download', $guard, $had, 4 );
		}
		wp_clean_plugins_cache( false );
		wp_clean_themes_cache( false );
		$now = self::installed( $kind, $file );
		if ( '' !== $now && Versions::compare( $now, $from, '>' ) && ! is_wp_error( $answer ) ) {
			return true;
		}
		$errors = $skin->get_errors();
		$text   = is_wp_error( $answer ) ? $answer->get_error_message() : ( $errors instanceof \WP_Error && $errors->has_errors() ? $errors->get_error_message() : (string) ( array_slice( $skin->get_upgrade_messages(), -1 )[0] ?? '' ) );
		return new \WP_Error( 'alastor_update_failed', self::clean( $text ) );
	}

	/** Removes the maintenance page that an update of this module left behind when the server stopped it. */
	public static function end_maintenance( int $since ): void {
		$file = ABSPATH . '.maintenance';
		if ( is_file( $file ) && preg_match( '/^<\?php \$upgrading = (\d+); \?>\s*$/D', (string) file_get_contents( $file ), $m ) && (int) $m[1] >= $since ) {
			wp_delete_file( $file );
		}
	}

	/** The address of a paid plugin can hold the licence key. */
	public static function clean( string $text ): string {
		return Db::text( Redact::text( (string) preg_replace( '~(https?://[^\s?"\'<>]+)\?[^\s"\'<>]*~i', '$1', wp_strip_all_tags( $text ) ) ), 300 );
	}

	private static function core_offer( string $to ): ?object {
		foreach ( (array) get_core_updates( [ 'dismissed' => true ] ) as $u ) {
			if ( is_object( $u ) && 'upgrade' === ( $u->response ?? '' ) && (string) $u->current === $to ) {
				return $u;
			}
		}
		return null;
	}
}
