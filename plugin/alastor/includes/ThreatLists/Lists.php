<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\ThreatLists;

use Alastor\Core\Settings;
use Alastor\Geo\Files;
use Alastor\Geo\RangeFile;

defined( 'ABSPATH' ) || exit;

/**
 * The downloaded lists and the search in them.
 */
final class Lists {

	public const OPTION = 'alastor_threatlists_data';
	/** Addresses change hands. An older list is no longer used. */
	public const EXPIRES = 7 * DAY_IN_SECONDS;

	public static function state( string $id ): array {
		$all = get_option( self::OPTION, [] );
		return ( is_array( $all[ $id ] ?? null ) ? $all[ $id ] : [] ) + [ 'file' => '', 'fetched_at' => 0, 'tried_at' => 0, 'v4' => 0, 'v6' => 0, 'date' => 0, 'copyright' => '', 'dropped' => 0, 'error' => '' ];
	}

	public static function save( string $id, array $new ): void {
		$all        = get_option( self::OPTION, [] );
		$all        = is_array( $all ) ? $all : [];
		$all[ $id ] = $new + self::state( $id );
		update_option( self::OPTION, $all, true );
	}

	/** Deletes the copy of a list. Happens when it is switched off. */
	public static function drop( string $id ): void {
		$all = get_option( self::OPTION, [] );
		if ( is_array( $all ) && isset( $all[ $id ] ) ) {
			unset( $all[ $id ] );
			update_option( self::OPTION, $all, true );
		}
		Files::clean( 'list-' . $id );
	}

	public static function config( string $id ): array {
		$set = Settings::get( 'threatlists.lists', [] )[ $id ] ?? [];
		return ( is_array( $set ) ? $set : [] ) + [ 'state' => 'off', 'action' => Sources::get( $id )['action'] ?? 'site_block' ];
	}

	/** missing, ready, stale (late but in use) or expired (no longer used). */
	public static function condition( string $id ): string {
		$s   = self::state( $id );
		$age = time() - $s['fetched_at'];
		return match ( true ) {
			'' === $s['file'] || ! is_file( $s['file'] )   => 'missing',
			$age > self::EXPIRES                           => 'expired',
			$age > 2 * ( Sources::get( $id )['every'] ?? DAY_IN_SECONDS ) + 6 * HOUR_IN_SECONDS => 'stale',
			default                                        => 'ready',
		};
	}

	/** Ids of the switched-on lists that contain the address. */
	public static function containing( string $ip ): array {
		static $seen = [];
		$all = (array) Settings::get( 'threatlists.lists', [] );
		$out = [];
		foreach ( $all as $id => $config ) {
			if ( 'off' === ( $config['state'] ?? 'off' ) ) {
				continue;
			}
			$s = self::state( $id );
			if ( '' === $s['file'] || time() - $s['fetched_at'] > self::EXPIRES ) {
				continue;
			}
			$key          = $s['file'] . '|' . $ip;
			$seen[ $key ] ??= null !== RangeFile::find( $s['file'], $ip );
			if ( $seen[ $key ] ) {
				$out[] = $id;
			}
		}
		return $out;
	}

	/** Lists that should be downloaded now. After a failure the next try is three hours later. */
	public static function due(): array {
		$out = [];
		foreach ( Sources::all() as $id => $source ) {
			$s = self::state( $id );
			if ( 'off' !== self::config( $id )['state'] && time() - $s['fetched_at'] >= $source['every'] - 10 * MINUTE_IN_SECONDS && time() - $s['tried_at'] >= 3 * HOUR_IN_SECONDS ) {
				$out[] = $id;
			}
		}
		return $out;
	}
}
