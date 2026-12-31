<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Audit;

defined( 'ABSPATH' ) || exit;

/**
 * The optional must-use plugin that starts the firewall before other plugins.
 * It is an exact copy of a file in this plugin.
 */
final class Loader {

	public static function source(): string {
		return __DIR__ . '/loader/alastor-firewall.php';
	}

	public static function target(): string {
		return WPMU_PLUGIN_DIR . '/alastor-firewall.php';
	}

	/** True for the file that this plugin put there, byte for byte. Other checks use it, so they do not report ALASTOR to its owner. */
	public static function is_ours( string $path ): bool {
		$here = realpath( $path );
		return false !== $here && realpath( self::target() ) === $here && 'on' === self::state();
	}

	/** off, on, outdated, or foreign when a file with this name is not ours. */
	public static function state(): string {
		$file = self::target();
		if ( ! is_file( $file ) ) {
			return 'off';
		}
		$text = (string) file_get_contents( $file, false, null, 0, 20000 );
		if ( file_get_contents( self::source() ) === $text ) {
			return 'on';
		}
		$known = get_option( 'alastor_fw_loader', '' );
		return is_string( $known ) && '' !== $known && hash_equals( $known, hash( 'sha256', $text ) ) ? 'outdated' : 'foreign';
	}

	public static function install(): true|\WP_Error {
		if ( 'foreign' === self::state() ) {
			return new \WP_Error( 'alastor_loader', __( 'wp-content/mu-plugins/alastor-firewall.php exists already and is not from this version of ALASTOR, or was changed. Look at the file and remove it yourself first.', 'alastor' ), [ 'status' => 409 ] );
		}
		$text = (string) file_get_contents( self::source() );
		if ( ! wp_mkdir_p( WPMU_PLUGIN_DIR ) || strlen( $text ) !== @file_put_contents( self::target(), $text, LOCK_EX ) ) { // phpcs:ignore
			return new \WP_Error( 'alastor_loader', __( 'The server does not let WordPress write to wp-content/mu-plugins. The firewall still works, but starts together with the other plugins.', 'alastor' ), [ 'status' => 500 ] );
		}
		update_option( 'alastor_fw_loader', hash( 'sha256', $text ), false );
		Audit::log( 'firewall.early_start_on', 'mu-plugins/alastor-firewall.php', 'success' );
		return true;
	}

	public static function remove(): true|\WP_Error {
		$state = self::state();
		if ( 'off' === $state ) {
			return true;
		}
		if ( 'foreign' === $state ) {
			return new \WP_Error( 'alastor_loader', __( 'The file wp-content/mu-plugins/alastor-firewall.php was changed, so ALASTOR does not delete it. Look at it and remove it yourself.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( ! @unlink( self::target() ) ) { // phpcs:ignore
			return new \WP_Error( 'alastor_loader', __( 'The server does not let WordPress delete wp-content/mu-plugins/alastor-firewall.php.', 'alastor' ), [ 'status' => 500 ] );
		}
		delete_option( 'alastor_fw_loader' );
		Audit::log( 'firewall.early_start_off', 'mu-plugins/alastor-firewall.php', 'success' );
		return true;
	}

	/** After an update of ALASTOR the copy is renewed. */
	public static function refresh(): void {
		if ( 'outdated' === self::state() ) {
			self::install();
		}
	}
}
