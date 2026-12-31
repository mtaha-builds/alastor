<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Networks;

defined( 'ABSPATH' ) || exit;

/**
 * The downloaded list of networks. Source: IPtoASN, Public Domain Dedication and
 * License 1.0. Every site downloads its own copy.
 */
final class Data {

	public const OPTION  = 'alastor_networks_data';
	public const HOST    = 'iptoasn.com';
	public const URL     = 'https://iptoasn.com/data/ip2asn-combined.tsv.gz';
	public const PAGE    = 'https://iptoasn.com/';
	public const LICENCE = 'https://opendatacommons.org/licenses/pddl/1-0/';
	/** Older data is marked as out of date, and after EXPIRED no rule is enforced with it. */
	public const STALE   = 45 * DAY_IN_SECONDS;
	public const EXPIRED = 180 * DAY_IN_SECONDS;

	/** @var array<string,int> */
	private static array $seen = [];

	public static function state(): array {
		$state = get_option( self::OPTION, [] );
		return ( is_array( $state ) ? $state : [] ) + [ 'file' => '', 'names' => '', 'edition' => 0, 'built_at' => 0, 'v4' => 0, 'v6' => 0, 'networks' => 0, 'tried_at' => 0, 'error' => '' ];
	}

	public static function save( array $new ): void {
		update_option( self::OPTION, $new + self::state(), true );
		self::$seen = [];
	}

	public static function ready(): bool {
		$file = self::state()['file'];
		return '' !== $file && is_file( $file );
	}

	/** Number of the network an address belongs to, or 0. Reads the local file only. */
	public static function asn( string $ip ): int {
		if ( '' === $ip ) {
			return 0;
		}
		if ( ! isset( self::$seen[ $ip ] ) ) {
			$file              = self::state()['file'];
			self::$seen[ $ip ] = '' === $file ? 0 : AsnFile::find( $file, $ip );
		}
		return self::$seen[ $ip ];
	}

	public static function name( int $asn ): string {
		return self::get( $asn )['name'] ?? '';
	}

	/** @return array{asn:int,country:string,name:string}|null */
	public static function get( int $asn ): ?array {
		static $known = [];
		$file = self::state()['names'];
		$key  = $file . '|' . $asn;
		if ( ! array_key_exists( $key, $known ) ) {
			$known[ $key ] = '' === $file ? null : NameFile::get( $file, $asn );
		}
		return $known[ $key ];
	}

	/** "AS13335 Cloudflare, Inc." */
	public static function label( int $asn, string $name = '' ): string {
		$name = self::name( $asn ) ?: $name;
		return trim( 'AS' . $asn . ' ' . $name );
	}

	public static function age(): int {
		$s = self::state();
		return $s['built_at'] ? time() - (int) $s['built_at'] : 0;
	}

	public static function stale(): bool {
		return self::age() > self::STALE;
	}

	public static function expired(): bool {
		return self::age() > self::EXPIRED;
	}

	/** What the browser may see. The paths of the files are not part of it. */
	public static function summary(): array {
		$s = self::state();
		return [
			'ready'       => self::ready(),
			'edition'     => $s['edition'] ?: null,
			'built_at'    => $s['built_at'] ?: null,
			'ranges4'     => $s['v4'],
			'ranges6'     => $s['v6'],
			'networks'    => $s['networks'],
			'stale'       => self::stale(),
			'expired'     => self::expired(),
			'tried_at'    => $s['tried_at'] ?: null,
			'error'       => $s['error'],
			'source'      => 'IPtoASN',
			'page'        => self::PAGE,
			'licence'     => 'PDDL 1.0',
			'licence_url' => self::LICENCE,
		];
	}
}
