<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

use Alastor\Core\Crypto;
use Alastor\Core\Plugin;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Settings the firewall needs on every request, and small autoloaded lists.
 */
final class Config {

	private const LOCKDOWN = 'alastor_fw_lockdown';

	public static function get( string $key ): mixed {
		return Settings::get( 'firewall.' . $key );
	}

	/** Mode in force: off, monitor or block. A lockdown sets block without changing the saved mode. */
	public static function mode(): string {
		if ( Plugin::firewall_disabled() ) {
			return 'off';
		}
		return get_option( self::LOCKDOWN ) ? 'block' : (string) self::get( 'mode' );
	}

	public static function lockdown( bool $on ): bool {
		$on ? update_option( self::LOCKDOWN, 1, true ) : delete_option( self::LOCKDOWN );
		return true;
	}

	public static function in_lockdown(): bool {
		return (bool) get_option( self::LOCKDOWN );
	}

	/** Mode of virtual patches without a mode of their own. They can block while the firewall only records. */
	public static function patch_mode( string $mode ): string {
		return 'monitor' === $mode && self::get( 'patches_block' ) ? 'block' : $mode;
	}

	public static function rule_modes(): array {
		return (array) self::get( 'rule_modes' );
	}

	/** An address in robots.txt that no page links to. */
	public static function robots_decoy(): string {
		return '/' . substr( Crypto::hmac( (string) get_option( 'home' ), 'firewall-decoy' ), 0, 14 ) . '/';
	}

	/** A small list kept in one autoloaded option. */
	public static function rows( string $name ): array {
		$rows = get_option( 'alastor_fw_' . $name, [] );
		return is_array( $rows ) ? $rows : [];
	}

	public static function save_rows( string $name, array $rows ): void {
		update_option( 'alastor_fw_' . $name, $rows, true );
	}

	public static function new_id( array $rows ): int {
		return $rows ? max( array_map( 'intval', array_column( $rows, 'id' ) ) ) + 1 : 1;
	}

	/** End time from a number of days; 0 means no end. */
	public static function until( int $days ): int {
		return $days > 0 ? time() + min( $days, 3650 ) * DAY_IN_SECONDS : 0;
	}

	public static function alive( array $row ): bool {
		return empty( $row['expires_at'] ) || $row['expires_at'] > time();
	}
}
