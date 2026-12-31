<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Geo;

defined( 'ABSPATH' ) || exit;

/**
 * The downloaded country data. Source: DB-IP IP to Country Lite, Creative
 * Commons Attribution 4.0. Every site downloads its own copy.
 */
final class Data {

	public const OPTION  = 'alastor_geo_data';
	public const HOST    = 'download.db-ip.com';
	public const PAGE    = 'https://db-ip.com/db/download/ip-to-country-lite';
	public const LICENCE = 'https://creativecommons.org/licenses/by/4.0/';
	/** Data older than this is marked as out of date. */
	public const STALE = 62 * DAY_IN_SECONDS;

	/** @var array<string,string> */
	private static array $seen = [];

	public static function state(): array {
		$state = get_option( self::OPTION, [] );
		return ( is_array( $state ) ? $state : [] ) + [ 'file' => '', 'month' => '', 'built_at' => 0, 'v4' => 0, 'v6' => 0, 'tried_at' => 0, 'error' => '' ];
	}

	public static function save( array $new ): void {
		update_option( self::OPTION, $new + self::state(), true );
		self::$seen = [];
	}

	public static function ready(): bool {
		$file = self::state()['file'];
		return '' !== $file && is_file( $file );
	}

	/** Two letters, or '' when it is not known. Reads the local file only. */
	public static function country( string $ip ): string {
		if ( '' === $ip ) {
			return '';
		}
		if ( ! isset( self::$seen[ $ip ] ) ) {
			$file              = self::state()['file'];
			self::$seen[ $ip ] = '' === $file ? '' : (string) RangeFile::find( $file, $ip );
		}
		return self::$seen[ $ip ];
	}

	public static function stale(): bool {
		$state = self::state();
		return '' !== $state['month'] && strtotime( $state['month'] . '-01 UTC' ) < time() - self::STALE;
	}

	/** What the browser may see. The path of the file is not part of it. */
	public static function summary(): array {
		$s = self::state();
		return [
			'ready'    => self::ready(),
			'month'    => $s['month'],
			'built_at' => $s['built_at'] ?: null,
			'ranges4'  => $s['v4'],
			'ranges6'  => $s['v6'],
			'stale'    => self::stale(),
			'tried_at' => $s['tried_at'] ?: null,
			'error'    => $s['error'],
			'source'   => 'DB-IP IP to Country Lite',
			'page'     => self::PAGE,
			'licence'  => 'CC BY 4.0',
			'licence_url' => self::LICENCE,
		];
	}
}
