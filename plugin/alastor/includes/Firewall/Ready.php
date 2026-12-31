<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own table.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Db;

defined( 'ABSPATH' ) || exit;

/**
 * From watching to blocking. After some quiet days ALASTOR suggests the step. It
 * never takes it: only a person with the right does, over the same confirmation
 * as always.
 */
final class Ready {

	private const OPTION = 'alastor_fw_watch';
	public const DAYS    = 7;

	public static function hooks(): void {
		add_action( 'alastor_settings_saved', static function ( $section, $new, $old ): void {
			if ( 'firewall' === $section && ( $new['mode'] ?? '' ) !== ( $old['mode'] ?? '' ) ) {
				self::restart();
			}
		}, 10, 3 );
	}

	/** The quiet days begin again: another mode, or a request that was stopped by mistake. */
	public static function restart(): void {
		self::save( [ 'since' => time() ] );
	}

	public static function hide(): void {
		self::save( [ 'hidden' => true ] );
	}

	public static function hidden(): bool {
		return ! empty( self::saved()['hidden'] );
	}

	/**
	 * Null as long as there is no reason to suggest blocking.
	 *
	 * @return array{days:int,open:int}|null Quiet days, and entries nobody has answered yet.
	 */
	public static function state(): ?array {
		if ( 'monitor' !== Config::get( 'mode' ) || 'monitor' !== Config::mode() || self::hidden() || Proxy::unclear() ) {
			return null;
		}
		$since = (int) ( self::saved()['since'] ?? 0 );
		if ( $since <= 0 || $since > time() ) {
			self::restart();
			return null;
		}
		$days = intdiv( time() - $since, DAY_IN_SECONDS );
		if ( $days < self::DAYS || self::members( max( $since, time() - self::DAYS * DAY_IN_SECONDS ) ) ) {
			return null;
		}
		return [ 'days' => $days, 'open' => Log::query( [ 'action' => 'monitored', 'review' => 'new', 'per_page' => 1 ] )['total'] ];
	}

	/** Would people who were signed in have been stopped? That is often normal work, so somebody has to look first. */
	private static function members( int $from ): bool {
		global $wpdb;
		return (bool) $wpdb->get_var( $wpdb->prepare( 'SELECT 1 FROM ' . Db::table( 'fw_events' ) . " WHERE last_at >= %d AND user_id > 0 AND action = 'monitored' AND review <> 'attack' LIMIT 1", $from ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- The table name comes from a fixed list in the code; the value is prepared.
	}

	private static function saved(): array {
		return (array) get_option( self::OPTION, [] );
	}

	private static function save( array $new ): void {
		update_option( self::OPTION, $new + self::saved(), true );
	}
}
