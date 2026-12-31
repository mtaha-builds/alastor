<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

use Alastor\Core\Audit;
use Alastor\Core\Host;
use Alastor\Core\Jobs;
use Alastor\Core\Paths;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/** Saves what an update is about to replace, before the update downloads its package. */
final class UpdateGuard {

	private const LIMIT = 90;

	public static function hooks(): void {
		add_filter( 'upgrader_pre_download', [ self::class, 'before' ], 5, 4 );
	}

	/** @param mixed $reply Passed on unless the owner chose to stop updates without a copy. */
	public static function before( $reply, $package, $upgrader, $extra = [] ) {
		$mode = Settings::get( 'backup.before_update', 'off' );
		if ( false !== $reply || 'off' === $mode || Host::core_is_read_only() ) { // Backups are off there, and an old setting must not stop updates.
			return $reply;
		}
		$item = self::item( $upgrader, (array) $extra );
		if ( ! $item ) {
			return $reply; // A new installation or a translation: nothing is replaced.
		}
		$db   = 'with_database' === $mode && ! self::has_recent_database();
		$note = sprintf( /* translators: %s: name of the plugin, theme or "WordPress". */ __( 'Before the update of %s', 'alastor' ), $item['name'] );
		$job  = Module::launch( 'backup.create', [ 'what' => $db ? 'both' : 'files', 'paths' => $item['paths'], 'kind' => 'update', 'note' => $note ], 'update' );
		$done = null;
		if ( ! is_wp_error( $job ) ) {
			if ( function_exists( 'set_time_limit' ) ) {
				@set_time_limit( 300 ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- A long job that the owner started.
			}
			$done = Jobs::run_to_end( $job, self::LIMIT );
		}
		if ( $done && in_array( $done->state, [ 'completed', 'completed_with_warnings' ], true ) ) {
			return $reply;
		}
		$stop  = (bool) Settings::get( 'backup.update_needs_backup', false );
		$late  = $done && $done->active();
		if ( $late && ! $stop ) {
			Jobs::cancel( $done->id ); // The update replaces the files now, so this copy would mix old and new ones.
		}
		$late_text = $stop ? __( 'It was not finished in time and continues in the background. Try the update again when it is complete.', 'alastor' ) : __( 'It was not finished in time and was stopped.', 'alastor' );
		$cause     = is_wp_error( $job ) ? $job->get_error_message() : ( $late || '' === $done->error ? $late_text : $done->error );
		Audit::log( 'backup.before_update_missing', $item['name'], 'failed', [ 'cause' => $cause, 'update_stopped' => $stop ], 'warning' );
		if ( $stop ) {
			/* translators: %s: reason. */
			return new \WP_Error( 'alastor_backup_first', sprintf( __( 'ALASTOR stopped this update, because the backup before it was not complete. %s', 'alastor' ), $cause ) );
		}
		return $reply;
	}

	/** @return array{name:string,paths:string[]}|null */
	public static function item( $upgrader, array $extra ): ?array {
		$rel = static fn( string $path ): ?string => ( $p = Paths::safe( $path ) ) ? Store::name( $p ) : null; // phpcs:ignore
		if ( ! empty( $extra['plugin'] ) ) {
			$dir  = dirname( (string) $extra['plugin'] );
			$path = $rel( WP_PLUGIN_DIR . '/' . ( '.' === $dir ? $extra['plugin'] : $dir ) );
			return $path ? [ 'name' => (string) $extra['plugin'], 'paths' => [ $path ] ] : null;
		}
		if ( ! empty( $extra['theme'] ) ) {
			$path = $rel( get_theme_root( $extra['theme'] ) . '/' . $extra['theme'] );
			return $path ? [ 'name' => (string) $extra['theme'], 'paths' => [ $path ] ] : null;
		}
		if ( $upgrader instanceof \Core_Upgrader ) {
			$paths = [ 'wp-admin', 'wp-includes' ];
			foreach ( glob( Paths::root() . '*.php' ) ?: [] as $f ) {
				$paths[] = basename( $f );
			}
			return [ 'name' => 'WordPress', 'paths' => $paths ];
		}
		return null;
	}

	/** Several updates in a row need the database only once. */
	private static function has_recent_database(): bool {
		foreach ( Store::all( 20 ) as $r ) {
			if ( 'ready' === $r['state'] && 'files' !== $r['what'] && $r['tables_n'] > 0 && $r['verified_at'] && $r['created_at'] > time() - 15 * MINUTE_IN_SECONDS && 'update' === $r['kind'] ) {
				return true;
			}
		}
		return false;
	}
}
