<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Scheduled work of the core and the modules.
 */
final class Cron {

	public static function hooks(): void {
		if ( ! Plugin::disabled() && ! Plugin::quiet() ) { // WordPress starts planned tasks in a request of their own.
			foreach ( self::events() as $hook => $event ) {
				add_action( $hook, static function () use ( $hook, $event ): void {
					Plugin::guard( 'cron ' . $hook, $event['callback'], null );
				} );
			}
		}
		if ( is_admin() || wp_doing_cron() || 'cli' === PHP_SAPI ) {
			add_action( 'init', [ self::class, 'schedule' ], 20 );
		}
		add_action( 'alastor_settings_saved', [ self::class, 'schedule' ], 20 );
	}

	public static function schedules( array $list ): array {
		return $list + [
			'alastor_5min'    => [ 'interval' => 300, 'display' => 'ALASTOR: every 5 minutes' ],
			'alastor_15min'   => [ 'interval' => 900, 'display' => 'ALASTOR: every 15 minutes' ],
			'alastor_30min'   => [ 'interval' => 1800, 'display' => 'ALASTOR: every 30 minutes' ],
			'alastor_monthly' => [ 'interval' => 30 * DAY_IN_SECONDS, 'display' => 'ALASTOR: every 30 days' ],
		];
	}

	/** @return array<string,array{interval:string,callback:callable,at?:string,module:string}> */
	public static function events(): array {
		$out = [ 'alastor_core_daily' => [ 'interval' => 'daily', 'callback' => [ self::class, 'daily' ], 'module' => 'core' ] ];
		foreach ( Plugin::modules() as $id => $module ) {
			foreach ( (array) Plugin::guard( $id . ' cron', static fn() => $module->cron(), [] ) as $hook => $event ) {
				$out[ $hook ] = $event + [ 'module' => $id ];
			}
		}
		return $out;
	}

	/** Adds missing events and moves those whose interval changed. "off" or an empty interval removes one. */
	public static function schedule(): void {
		$known = wp_get_schedules();
		foreach ( self::events() as $hook => $event ) {
			$want = Plugin::disabled() ? '' : (string) ( $event['interval'] ?? '' );
			$have = wp_get_schedule( $hook );
			$at   = (string) ( $event['at'] ?? '' );
			if ( ! isset( $known[ $want ] ) ) {
				if ( $have ) {
					wp_clear_scheduled_hook( $hook );
				}
				continue;
			}
			$moved = $have && '' !== $at && wp_date( 'H:i', (int) wp_next_scheduled( $hook ) ) !== $at;
			if ( $have === $want && ! $moved ) {
				continue;
			}
			wp_clear_scheduled_hook( $hook );
			wp_schedule_event( self::first( $at ), $want, $hook );
		}
	}

	/** Removes every ALASTOR event. */
	public static function clear(): void {
		foreach ( (array) _get_cron_array() as $hooks ) {
			foreach ( array_keys( (array) $hooks ) as $hook ) {
				if ( str_starts_with( (string) $hook, 'alastor_' ) ) {
					wp_unschedule_hook( $hook );
				}
			}
		}
	}

	public static function daily(): void {
		Findings::expire();
		Findings::prune();
		Audit::prune();
		Jobs::prune();
		Crypto::settle();
		Leftovers::sweep();
	}

	private static function first( string $at ): int {
		if ( ! preg_match( '/^([01]\d|2[0-3]):[0-5]\d$/', $at ) ) {
			return time() + wp_rand( 60, 600 );
		}
		$date = new \DateTimeImmutable( 'today ' . $at, wp_timezone() );
		return ( $date->getTimestamp() <= time() ? $date->modify( '+1 day' ) : $date )->getTimestamp();
	}
}
