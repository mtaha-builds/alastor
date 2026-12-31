<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SafeUpdate;

use Alastor\Backup\Store as Copies;
use Alastor\Backup\UpdateGuard;
use Alastor\Core\Jobs;
use Alastor\Core\Plugin;
use Alastor\Core\Settings;
use Alastor\Vulnerability\Versions;

defined( 'ABSPATH' ) || exit;

/**
 * The same check for updates that are made in the usual way of WordPress, also for automatic ones. Only when
 * the owner switched it on. The look after the update happens at the end of the same request.
 */
final class Watcher {

	private const LAST = 'alastor_safe_update_look';
	/** Name of the server under which an administrator last opened the admin area. */
	private const HOME = 'alastor_safe_update_home';

	/** @var array<string,array> Parts that are being updated in this request, by "kind:file". */
	private static array $items = [];
	private static ?array $plan   = null;
	private static ?array $before = null;
	private static int $began = 0;

	public static function hooks(): void {
		foreach ( [ 'plugin' => 'plugin', 'theme' => 'theme', 'core' => 'core' ] as $kind ) {
			add_filter( "auto_update_$kind", static fn( $update, $item = null ) => $update && is_object( $item ) && Plugin::guard( 'auto update', static fn() => Records::refused( $kind, (string) ( $item->$kind ?? '' ), (string) ( $item->new_version ?? $item->current ?? '' ) ), false ) ? false : $update, 50, 2 );
		}
		if ( Settings::get( 'safe_update.check_after' ) ) {
			add_filter( 'upgrader_pre_download', [ self::class, 'before' ], 4, 4 ); // Before the copy of UpdateGuard.
			add_action( 'upgrader_process_complete', [ self::class, 'complete' ], 999, 2 );
		}
	}

	private static function host(): string {
		return strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
	}

	public static function remember(): void {
		if ( ! wp_doing_ajax() && get_option( self::HOME ) !== self::host() && current_user_can( Plugin::CAP ) ) {
			update_option( self::HOME, self::host(), true );
		}
	}

	/**
	 * Some sites take their address from the request, and anybody can start the planned tasks with a false one. The
	 * pages of a stranger would then decide whether an update is undone, so nothing is opened.
	 */
	public static function foreign(): bool {
		$known = (string) get_option( self::HOME, '' );
		return wp_doing_cron() && '' !== $known && $known !== self::host();
	}

	/** True while an update with a copy, a backup or a restore is at work. A paused backup changes no files and may stay so for weeks, so nothing waits for it. */
	public static function busy(): bool {
		return (bool) array_filter( Jobs::active(), static fn( $j ) => str_starts_with( $j->type, 'backup.' ) && ( 'paused' !== $j->state || in_array( $j->type, [ 'backup.restore', UpdateJob::TYPE, BackJob::TYPE ], true ) ) );
	}

	/** From when on copies belong to updates that this request is installing. */
	public static function since(): int {
		return self::$items ? self::$began - 1 : PHP_INT_MAX;
	}

	/** @param mixed $reply Passed on as it is. This never stops an update. */
	public static function before( $reply, $package = '', $upgrader = null, $extra = [] ) {
		if ( false === $reply && ! Updater::$busy ) {
			Plugin::guard( 'check before update', static fn() => self::note( $upgrader, (array) $extra ), null );
		}
		return $reply;
	}

	private static function note( $upgrader, array $extra ): void {
		$item = UpdateGuard::item( $upgrader, $extra );
		if ( ! $item || self::foreign() ) {
			return; // A new installation or a translation.
		}
		$kind = ! empty( $extra['plugin'] ) ? 'plugin' : ( ! empty( $extra['theme'] ) ? 'theme' : 'core' );
		$file = 'core' === $kind ? '' : (string) $extra[ $kind ];
		$c    = Signs::one( $kind . ':' . ( '' === $file ? 'wordpress' : $file ) );
		self::$began = self::$began ?: time();
		self::$items[ "$kind:$file" ] = [
			'key' => Records::key(), 'at' => time(), 'user' => get_current_user_id(), 'how' => wp_doing_cron() ? 'auto' : 'wordpress', 'kind' => $kind, 'file' => $file, 'name' => $c['name'] ?? $item['name'],
			'from' => Updater::installed( $kind, $file ), 'to' => $c['update'] ?? '', 'active' => Updater::is_active( $kind, $file ), 'holes' => $c['holes'] ?? [], 'paths' => array_values( array_diff( $item['paths'], [ 'wp-config.php' ] ) ), 'done' => false,
		];
		if ( self::$before ) {
			return;
		}
		self::time();
		$last = get_transient( self::LAST ); // WordPress updates several plugins in several requests, one right after the other.
		Errors::watch();
		if ( is_array( $last ) ) {
			[ self::$plan, self::$before ] = [ $last['plan'], $last['look'] ];
			return;
		}
		self::$plan   = Pages::plan();
		self::$before = self::open_door( static fn() => Pages::look( self::$plan ) );
		Shop::tidy( self::$before['session'] );
	}

	/**
	 * WordPress shows its maintenance page from the start of an update, also while it still loads the package.
	 * No file has been replaced yet, so the page can go away for the few seconds of the look. A maintenance
	 * page that another request has made stays.
	 */
	private static function open_door( callable $look ): array {
		$file = ABSPATH . '.maintenance';
		$text = is_file( $file ) ? (string) file_get_contents( $file ) : '';
		$ours = preg_match( '/^<\?php \$upgrading = (\d+); \?>\s*$/D', $text, $m ) && (int) $m[1] >= absint( wp_unslash( $_SERVER['REQUEST_TIME'] ?? PHP_INT_MAX ) );
		$ours && wp_delete_file( $file );
		try {
			return $look();
		} finally {
			$ours && file_put_contents( $file, '<?php $upgrading = ' . time() . '; ?>' ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- The same file and text as in WordPress.
		}
	}

	public static function complete( $upgrader, $info = [] ): void {
		if ( Updater::$busy || ! self::$items ) {
			return;
		}
		$info = (array) $info;
		$type = (string) ( $info['type'] ?? '' );
		$keys = 'core' === $type ? [ 'core:' ] : array_map( static fn( $f ) => "$type:$f", array_filter( (array) ( $info[ $type . 's' ] ?? $info[ $type ] ?? [] ), 'is_string' ) );
		foreach ( $keys as $k ) {
			if ( isset( self::$items[ $k ] ) ) {
				self::$items[ $k ]['done'] = true;
			}
		}
		if ( ! has_action( 'shutdown', [ self::class, 'finish' ] ) ) {
			add_action( 'shutdown', [ self::class, 'finish' ], 20 ); // After WordPress has put a failed update back.
		}
	}

	private static function time(): void {
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 600 ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- The owner switched this check on.
		}
	}

	/** Runs at the end of the request. */
	public static function finish(): void {
		$items       = array_filter( self::$items, static fn( $i ) => $i['done'] );
		self::$items = [];
		ignore_user_abort( true );
		self::time();
		if ( function_exists( 'fastcgi_finish_request' ) ) {
			fastcgi_finish_request();
		} elseif ( function_exists( 'litespeed_finish_request' ) ) {
			litespeed_finish_request();
		}
		Plugin::guard( 'check after update', static fn() => self::check( $items ), null );
	}

	private static function check( array $items ): void {
		$ready = [];
		foreach ( $items as $i ) {
			$now = Updater::installed( $i['kind'], $i['file'] );
			if ( '' === $now || ! Versions::compare( $now, $i['from'], '>' ) ) {
				continue; // Not installed, or WordPress went back by itself. It tells the owner.
			}
			$entry = array_diff_key( $i, [ 'paths' => 1, 'done' => 1 ] );
			$entry = [ 'to' => $now, 'before' => self::$before, 'together' => count( $items ), 'installed' => true ] + self::copy_of( $i['paths'] ) + $entry;
			if ( $i['active'] && ! Updater::is_active( $i['kind'], $i['file'] ) ) {
				// WordPress switches a single plugin off for its update, and on again in the next request.
				Records::save( [ 'state' => 'waiting', 'plan' => self::$plan ] + $entry );
				wp_schedule_single_event( time() + MINUTE_IN_SECONDS, 'alastor_safe_update_later', [ $entry['key'] ] );
				continue;
			}
			$ready[] = $entry;
		}
		if ( ! $ready || ! self::$before ) {
			return;
		}
		$first = array_shift( $ready );
		$first = UpdateJob::look_again( $first, self::$plan );
		$all   = [ $first ];
		foreach ( $ready as $e ) {
			$all[] = Records::settle( $e, $first['after'] );
		}
		if ( 'ok' === $first['state'] ) {
			set_transient( self::LAST, [ 'plan' => self::$plan, 'look' => $first['after'] ], 5 * MINUTE_IN_SECONDS );
		} else {
			delete_transient( self::LAST );
		}
		if ( 'broken' === $first['state'] && Pages::locks_out( $first['compared'] ) ) {
			foreach ( array_reverse( $all ) as $e ) { // Which one it was is not known, so all with a copy go back.
				'' === Records::no_way_back( $e ) && BackJob::now( $e, 'auto', self::$plan );
			}
		}
	}

	/** The copy that UpdateGuard made for these files in this request. */
	private static function copy_of( array $paths ): array {
		foreach ( Copies::all( 20 ) as $r ) {
			$have = array_values( array_diff( (array) ( $r['meta']['paths'] ?? [] ), [ 'wp-config.php' ] ) );
			if ( 'update' === $r['kind'] && 'ready' === $r['state'] && $r['created_at'] >= self::$began - 1 && $have === $paths ) {
				return [ 'backup_id' => $r['id'], 'database' => 'files' !== $r['what'] ];
			}
		}
		return [ 'backup_id' => 0 ];
	}

	/** The check that had to wait, or one that the owner asks for again. */
	public static function later( string $key ): ?array {
		$e = Records::get( $key );
		if ( ! $e || ! $e['before'] || ! in_array( $e['state'], [ 'waiting', 'broken', 'ok', 'unknown', 'updating' ], true ) || ( 'updating' === $e['state'] && empty( $e['installed'] ) ) ) {
			return $e;
		}
		self::time();
		if ( self::busy() || self::foreign() ) { // The files may be changing right now.
			wp_doing_cron() && wp_schedule_single_event( time() + 5 * MINUTE_IN_SECONDS, 'alastor_safe_update_later', [ $key ] );
			return $e;
		}
		$plan = $e['plan'] ?? Pages::plan();
		unset( $e['plan'] );
		return UpdateJob::look_again( $e, $plan );
	}

	/** @internal For tests. */
	public static function forget(): void {
		[ self::$items, self::$plan, self::$before, self::$began ] = [ [], null, null, 0 ];
		delete_transient( self::LAST );
	}
}
