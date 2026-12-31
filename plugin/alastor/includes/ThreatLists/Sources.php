<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\ThreatLists;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Http;
use Alastor\Core\Ip;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Address lists ALASTOR may use, with the terms of each. ALASTOR contains none of
 * them; every site downloads its own copy after the owner switched the list on.
 * Terms were read on 2026-12-28, see docs/security/data-sources.md.
 */
final class Sources {

	private const MAX_BYTES  = 2 * MB_IN_BYTES;
	private const MAX_RANGES = 20000;

	/** @return array<string,array> */
	public static function all(): array {
		return [
			'spamhaus'  => [
				'label'    => 'Spamhaus DROP',
				'about'    => __( 'Networks that were taken over or are run by criminals. Very few visitors are affected by mistake.', 'alastor' ),
				'host'     => 'www.spamhaus.org',
				'urls'     => [ 'https://www.spamhaus.org/drop/drop_v4.json', 'https://www.spamhaus.org/drop/drop_v6.json' ],
				'page'     => 'https://www.spamhaus.org/blocklists/do-not-route-or-peer/',
				'terms'    => __( 'Free for every site and business. The list may not be passed on, and the permission can be withdrawn.', 'alastor' ),
				'terms_url' => 'https://www.spamhaus.org/blocklists/drop-fair-use-policy/',
				'every'    => DAY_IN_SECONDS,
				'least'    => 100,
				'action'   => 'site_block',
				'key'      => false,
			],
			'cins'      => [
				'label'    => 'CINS Army',
				'about'    => __( 'Single addresses that attacked sensors of Sentinel IPS recently. Addresses change owners, so mistakes are possible.', 'alastor' ),
				'host'     => 'cinsscore.com',
				'urls'     => [ 'https://cinsscore.com/list/ci-badguys.txt' ],
				'page'     => 'https://cinsscore.com/',
				'terms'    => __( 'The publisher says you may "parse and use" the list "in any way you see fit". There is no formal licence.', 'alastor' ),
				'terms_url' => 'https://cinsscore.com/',
				'every'    => DAY_IN_SECONDS,
				'least'    => 500,
				'action'   => 'site_block',
				'key'      => false,
			],
			'tor'       => [
				'label'    => __( 'Tor exit addresses', 'alastor' ),
				'about'    => __( 'Not a list of attackers. Many people use Tor for privacy. A code at sign-in is usually enough.', 'alastor' ),
				'host'     => 'check.torproject.org',
				'urls'     => [ 'https://check.torproject.org/torbulkexitlist' ],
				'page'     => 'https://check.torproject.org/api/bulk',
				'terms'    => __( 'Public domain (CC0).', 'alastor' ),
				'terms_url' => 'https://metrics.torproject.org/collector.html',
				'every'    => 6 * HOUR_IN_SECONDS,
				'least'    => 50,
				'action'   => 'login_challenge',
				'key'      => false,
			],
			'abuseipdb' => [
				'label'    => 'AbuseIPDB',
				'about'    => __( 'Up to 10,000 addresses that many people reported. Needs your own key. ALASTOR downloads the list and does not send visitor addresses.', 'alastor' ),
				'host'     => 'api.abuseipdb.com',
				'urls'     => [ 'https://api.abuseipdb.com/api/v2/blacklist?limit=10000' ],
				'page'     => 'https://www.abuseipdb.com/',
				'terms'    => __( 'The free plan is for non-commercial sites only. A business needs a Basic or higher paid plan. The list may not be passed on.', 'alastor' ),
				'terms_url' => 'https://www.abuseipdb.com/legal',
				'every'    => DAY_IN_SECONDS,
				'least'    => 1,
				'action'   => 'site_block',
				'key'      => true,
			],
		];
	}

	public static function get( string $id ): ?array {
		return self::all()[ $id ] ?? null;
	}

	/** Credit line for a downloaded list. */
	public static function credit( string $id, array $state ): string {
		return match ( $id ) {
			'spamhaus'  => 'Data: Spamhaus DROP, ' . ( $state['copyright'] ?: '© The Spamhaus Project SLU' ) . ( $state['date'] ? ', list date ' . gmdate( 'Y-m-d', $state['date'] ) : '' ),
			'cins'      => 'Data: CINS Army list, Sentinel IPS',
			'tor'       => 'Data: The Tor Project',
			'abuseipdb' => 'Data: AbuseIPDB',
			default     => '',
		};
	}

	/**
	 * Downloads and checks one list.
	 *
	 * @return array{ranges:string[],date:int,copyright:string,dropped:int}
	 */
	public static function fetch( string $id ): array {
		$source  = self::get( $id );
		$headers = [];
		if ( $source['key'] ) {
			$key = Settings::secret( 'threatlists.abuseipdb_key' );
			if ( null === $key ) {
				throw new \RuntimeException( __( 'The key is missing or can no longer be read. Enter it again.', 'alastor' ) );
			}
			$headers = [ 'Key' => $key, 'Accept' => 'text/plain' ];
		}
		$out = [ 'ranges' => [], 'date' => 0, 'copyright' => '', 'dropped' => 0 ];
		foreach ( $source['urls'] as $url ) {
			$got = Http::get( $url, [ 'headers' => $headers, 'max_bytes' => self::MAX_BYTES, 'timeout' => 30, 'redirects' => $source['key'] ? 0 : 3 ] );
			if ( is_wp_error( $got ) ) {
				$status = (int) ( $got->get_error_data()['http_status'] ?? 0 );
				throw new \RuntimeException( match ( true ) {
					$source['key'] && in_array( $status, [ 401, 403 ], true ) => __( 'The service refused the key. Check it in your account.', 'alastor' ),
					429 === $status => __( 'The service says the limit for today is used up.', 'alastor' ),
					default => $got->get_error_message(),
				} );
			}
			$part = 'spamhaus' === $id ? self::read_json_lines( $got['body'] ) : self::read_text( $got['body'] );
			if ( 'abuseipdb' === $id ) {
				$part['date'] = (int) strtotime( (string) ( $got['headers']['x-generated-at'] ?? '' ) );
			}
			$out['ranges']    = array_merge( $out['ranges'], $part['ranges'] );
			$out['dropped']  += $part['dropped'];
			$out['date']      = max( $out['date'], $part['date'] );
			$out['copyright'] = $part['copyright'] ?: $out['copyright'];
		}
		$out['ranges'] = array_values( array_unique( $out['ranges'] ) );
		$n             = count( $out['ranges'] );
		if ( $n < $source['least'] || $out['dropped'] > max( 20, $n / 10 ) ) {
			throw new \RuntimeException( __( 'The downloaded list is incomplete or has an unexpected format. The list in use was not changed.', 'alastor' ) );
		}
		if ( $n > self::MAX_RANGES ) {
			throw new \RuntimeException( __( 'The downloaded list is much larger than expected. The list in use was not changed.', 'alastor' ) );
		}
		return $out;
	}

	/** One JSON object per line; the last one describes the file. */
	public static function read_json_lines( string $body ): array {
		$out  = [ 'ranges' => [], 'date' => 0, 'copyright' => '', 'dropped' => 0 ];
		$meta = null;
		$rows = 0;
		foreach ( preg_split( '/\r?\n/', $body ) as $line ) {
			if ( '' === trim( $line ) ) {
				continue;
			}
			$row = json_decode( $line, true, 4 );
			if ( is_array( $row ) && 'metadata' === ( $row['type'] ?? '' ) ) {
				$meta = $row;
				continue;
			}
			++$rows;
			self::take( $out, is_array( $row ) && is_string( $row['cidr'] ?? null ) ? $row['cidr'] : '' );
		}
		if ( ! $meta || (int) ( $meta['records'] ?? -1 ) !== $rows ) {
			throw new \RuntimeException( __( 'The downloaded list is incomplete or has an unexpected format. The list in use was not changed.', 'alastor' ) );
		}
		$out['date']      = (int) ( $meta['timestamp'] ?? 0 );
		$out['copyright'] = mb_substr( str_replace( '(c)', '©', sanitize_text_field( (string) ( $meta['copyright'] ?? '' ) ) ), 0, 120 );
		return $out;
	}

	/** One address or range per line. */
	public static function read_text( string $body ): array {
		$out = [ 'ranges' => [], 'date' => 0, 'copyright' => '', 'dropped' => 0 ];
		foreach ( preg_split( '/\r?\n/', $body ) as $line ) {
			$line = trim( (string) preg_replace( '/[#;].*$/', '', $line ) );
			if ( '' !== $line ) {
				self::take( $out, $line );
			}
		}
		return $out;
	}

	/** Keeps public ranges of a plausible size. A list can never block a local network or a large part of the internet. */
	private static function take( array &$out, string $range ): void {
		$bits = (int) ( explode( '/', $range )[1] ?? 128 );
		if ( ! Ip::valid_range( $range ) || $bits < ( str_contains( $range, ':' ) ? 16 : 8 ) ) {
			++$out['dropped'];
			return;
		}
		[ $first, $last ] = \Alastor\Geo\RangeFile::bounds( $range );
		if ( ! Ip::is_public( (string) inet_ntop( $first ) ) || ! Ip::is_public( (string) inet_ntop( $last ) ) ) {
			++$out['dropped'];
			return;
		}
		$out['ranges'][] = $range;
	}
}
