<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

use Alastor\Core\Ip;
use Alastor\Core\Rules;

defined( 'ABSPATH' ) || exit;

/**
 * Checks whether a request that says "Googlebot" comes from Google: the address
 * must have a name of that company, and the name must lead back to the address.
 */
final class Bots {

	/** @var callable|null fn( string $ip ): array{name:string,ips:string[]|null}. For tests. */
	public static $resolver = null;

	/** The crawler a browser name claims to be, or null. */
	public static function claimed( string $agent ): ?array {
		if ( '' === $agent || ! preg_match( '/bot|spider|slurp|crawl|google|yandex|bing/i', $agent ) ) {
			return null;
		}
		foreach ( Rules::data( 'firewall/lists' )['crawlers'] ?? [] as $c ) {
			if ( preg_match( Rules::regex( $c['agent'], 'i' ), $agent ) ) {
				return $c;
			}
		}
		return null;
	}

	/** Stored result: verified, fake, unknown, or '' when it was not checked yet. */
	public static function known( string $ip, string $crawler ): string {
		return (string) ( get_transient( self::key( $ip, $crawler ) ) ?: '' );
	}

	/** Asks DNS. Slow, so it runs after the answer was sent. */
	public static function verify( string $ip, array $crawler ): string {
		$state = self::ask( $ip, $crawler['domains'] );
		set_transient( self::key( $ip, $crawler['name'] ), $state, 'unknown' === $state ? HOUR_IN_SECONDS : WEEK_IN_SECONDS );
		return $state;
	}

	private static function ask( string $ip, array $domains ): string {
		if ( ! Ip::is_public( $ip ) ) {
			return 'fake';
		}
		$dns  = ( self::$resolver ?? [ self::class, 'resolve' ] )( $ip );
		$name = strtolower( rtrim( $dns['name'], '.' ) );
		if ( '' === $name ) {
			return 'unknown'; // No name, or DNS did not answer. The two look the same.
		}
		$ours = array_filter( $domains, static fn( $d ) => $name === $d || str_ends_with( $name, '.' . $d ) );
		if ( ! $ours ) {
			return 'fake';
		}
		if ( ! $dns['ips'] ) {
			return 'unknown';
		}
		return in_array( Ip::normalize( $ip ), array_map( [ Ip::class, 'normalize' ], $dns['ips'] ), true ) ? 'verified' : 'fake';
	}

	private static function resolve( string $ip ): array {
		$name = @gethostbyaddr( $ip ); // phpcs:ignore
		if ( ! $name || $name === $ip ) {
			return [ 'name' => '', 'ips' => null ];
		}
		$v6   = str_contains( $ip, ':' );
		$rows = @dns_get_record( $name, $v6 ? DNS_AAAA : DNS_A ); // phpcs:ignore
		return [ 'name' => $name, 'ips' => is_array( $rows ) ? array_column( $rows, $v6 ? 'ipv6' : 'ip' ) : null ];
	}

	private static function key( string $ip, string $crawler ): string {
		return 'alastor_fwb_' . md5( $ip . '|' . $crawler );
	}
}
