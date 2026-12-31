<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.SchemaChange -- Only the tables of this plugin.

defined( 'ABSPATH' ) || exit;

/**
 * Activation, upgrades, deactivation and uninstall.
 */
final class Lifecycle {

	private const STAMP   = 'alastor_schema';
	private const MODULES = 'alastor_modules';
	private const PAUSED  = 'alastor_paused_jobs';
	public const WELCOME  = 'alastor_welcome';

	public static function activate( bool $network = false ): void {
		if ( is_multisite() && $network ) {
			foreach ( get_sites( [ 'fields' => 'ids', 'number' => 200 ] ) as $id ) {
				switch_to_blog( $id );
				self::install();
				restore_current_blog();
			}
		} else {
			self::install();
			if ( ! self::checked() ) {
				update_option( self::WELCOME, time(), true ); // Shown once, see Admin::welcome().
			}
		}
		Audit::log( 'plugin.activated', 'ALASTOR ' . ALASTOR_VERSION, 'success', [], 'notice' );
	}

	/** Was the site checked before, for example before a pause of the plugin? A look at a few chosen files does not count. */
	private static function checked(): bool {
		foreach ( Jobs::history( 'scanner.scan', 50 ) as $job ) {
			if ( in_array( $job->state, [ 'completed', 'completed_with_warnings' ], true ) && 'custom' !== ( $job->scope['mode'] ?? '' ) ) {
				return true;
			}
		}
		return false;
	}

	/** Also covers new sites in a network, new modules and updates without a new activation. */
	public static function maybe_upgrade(): void {
		if ( get_option( self::STAMP ) !== self::stamp() ) {
			self::install();
		}
	}

	private static function install(): void {
		if ( ! is_multisite() && ( $role = get_role( 'administrator' ) ) && ! $role->has_cap( Plugin::CAP ) ) { // phpcs:ignore
			$role->add_cap( Plugin::CAP );
		}
		$missing = Db::install();
		Crypto::stored_key( 'alastor_crypto_key' );
		Crypto::stored_key( Vault::KEY ); // Now, not at the first quarantine, where two requests could meet.
		Vault::dir();
		if ( ! get_option( self::STAMP ) ) {
			Plugin::guard( 'host profile', [ Host::class, 'first_profile' ], null ); // Before the modules start, so none of them begins with a setting that does not fit here.
		}
		$known = (array) get_option( self::MODULES, [] );
		foreach ( Plugin::modules() as $id => $module ) {
			if ( ! in_array( $id, $known, true ) ) {
				Plugin::guard( $id . ' activate', static fn() => $module->activate(), null );
			}
		}
		update_option( self::MODULES, array_keys( Plugin::modules() ), false );
		if ( $missing ) {
			ErrorLog::add( 'database', 'Tables that could not be created: ' . implode( ', ', $missing ) );
			return; // Tried again on the next admin request.
		}
		update_option( self::STAMP, self::stamp(), true );
		$paused = (array) get_option( self::PAUSED, [] );
		delete_option( self::PAUSED );
		foreach ( $paused as $id ) {
			if ( 'paused' === Jobs::get( (int) $id )?->state ) {
				Jobs::resume( (int) $id );
			}
		}
	}

	/** Keeps all data. Running jobs are paused and can go on after the next activation. */
	public static function deactivate(): void {
		Audit::log( 'plugin.deactivated', 'ALASTOR ' . ALASTOR_VERSION, 'success', [ 'self' => true ], 'warning' );
		Plugin::guard( 'last message', static fn() => Notifier::flush( true ), null ); // At once: later nothing of ALASTOR runs any more.
		update_option( self::PAUSED, array_values( array_unique( array_merge( (array) get_option( self::PAUSED, [] ), Jobs::pause_all() ) ) ), false );
		foreach ( Plugin::modules() as $id => $module ) {
			Plugin::guard( $id . ' deactivate', static fn() => $module->deactivate(), null );
		}
		Cron::clear();
		delete_option( self::MODULES ); // So activate() of each module runs again next time.
	}

	/** Called by uninstall.php. */
	public static function uninstall(): void {
		$sites = is_multisite() ? get_sites( [ 'fields' => 'ids', 'number' => 0 ] ) : [ get_current_blog_id() ];
		foreach ( $sites as $id ) {
			if ( is_multisite() ) {
				switch_to_blog( $id );
			}
			Cron::clear();
			Plugin::guard( 'early start', static fn() => class_exists( \Alastor\Firewall\Early::class ) && \Alastor\Firewall\Early::stop( 'uninstall' ), null ); // Always, whether the data stays or not.
			if ( Settings::get( 'general.delete_data_on_uninstall', false ) ) {
				self::erase();
			}
			if ( is_multisite() ) {
				restore_current_blog();
			}
		}
	}

	private static function erase(): void {
		global $wpdb;
		$tables = Db::own_tables();
		foreach ( Plugin::modules() as $id => $module ) {
			Plugin::guard( $id . ' uninstall', static fn() => $module->uninstall(), null );
		}
		Vault::destroy();
		foreach ( $tables as $table ) {
			$wpdb->query( 'DROP TABLE IF EXISTS `' . esc_sql( $table ) . '`' ); // phpcs:ignore
		}
		$like = $wpdb->esc_like( 'alastor_' ) . '%';
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s", $like, '\_transient\_' . $like, '\_transient\_timeout\_' . $like ) );
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->usermeta} WHERE meta_key LIKE %s OR meta_key LIKE %s", $like, '\_' . $like ) );
		foreach ( wp_roles()->role_objects as $role ) {
			$role->remove_cap( Plugin::CAP );
		}
		wp_cache_flush();
	}

	private static function stamp(): string {
		return md5( ALASTOR_VERSION . '|' . implode( '|', Db::statements( '' ) ) . '|' . implode( ',', array_keys( Plugin::modules() ) ) );
	}
}
