<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SwitchOver;

use Alastor\Core\Ip;
use Alastor\Core\Recovery;

defined( 'ABSPATH' ) || exit;

/**
 * Turns the ways other plugins write addresses into plain addresses and CIDR
 * ranges, and refuses the ones that would be dangerous here.
 */
final class Ranges {

	/** Addresses inside networks, of the machine itself, and other special ones. */
	private const SPECIAL = [ '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3', '::/96', 'fc00::/7', 'fe80::/10', 'ff00::/8' ];

	/**
	 * One entry can become several ranges: 198.18.4.1-198.18.4.6, 198.18.4.*, 198.18.4.[1-6].
	 *
	 * @return string[] Empty when it is not an address or range.
	 */
	public static function parse( string $raw ): array {
		$raw = str_replace( [ ' ', '–' ], [ '', '-' ], trim( $raw ) );
		if ( strlen( $raw ) > 100 ) {
			return [];
		}
		if ( preg_match( '/^(\d{1,3}(?:\.\d{1,3}){0,2})((?:\.\*){1,3})$/', $raw, $m ) && 4 === substr_count( $m[1], '.' ) + 1 + substr_count( $m[2], '*' ) ) {
			$stars = substr_count( $m[2], '*' );
			$raw   = $m[1] . str_repeat( '.0', $stars ) . '/' . ( 32 - 8 * $stars );
		}
		if ( preg_match( '/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)\[(\d{1,3})-(\d{1,3})\]$/', $raw, $m ) ) {
			$raw = $m[1] . $m[2] . '-' . $m[1] . $m[3];
		}
		if ( preg_match( '/^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})$/', $raw, $m ) ) {
			return self::between( $m[1], $m[2] );
		}
		if ( ! Ip::valid_range( $raw ) ) {
			return [];
		}
		[ $ip, $bits ] = array_pad( explode( '/', $raw, 2 ), 2, null );
		$net           = Ip::normalize( $ip );
		$full          = str_contains( $net, ':' ) ? 128 : 32;
		if ( null !== $bits && str_contains( $ip, ':' ) && 32 === $full ) {
			$bits = max( 0, (int) $bits - 96 ); // An IPv4 address written as IPv6.
		}
		$bits = null === $bits ? $full : (int) $bits;
		$net  = self::network( $net, $bits );
		return [ $bits === $full ? $net : "$net/$bits" ];
	}

	/** Smallest list of CIDR ranges from one IPv4 address to another. */
	private static function between( string $from, string $to ): array {
		$a = ip2long( $from );
		$b = ip2long( $to );
		if ( false === $a || false === $b || $a > $b ) {
			return [];
		}
		$out = [];
		while ( $a <= $b ) {
			$size = 1;
			while ( $size < 2 ** 32 && 0 === $a % ( $size * 2 ) && $a + $size * 2 - 1 <= $b ) {
				$size *= 2;
			}
			$bits  = 32 - (int) round( log( $size, 2 ) );
			$out[] = 32 === $bits ? long2ip( $a ) : long2ip( $a ) . '/' . $bits;
			$a    += $size;
		}
		return $out;
	}

	private static function network( string $ip, int $bits ): string {
		$bin = (string) inet_pton( $ip );
		for ( $i = 0, $n = strlen( $bin ); $i < $n; $i++ ) {
			$keep      = max( 0, min( 8, $bits - 8 * $i ) );
			$bin[ $i ] = chr( ord( $bin[ $i ] ) & ( 0xff << ( 8 - $keep ) & 0xff ) );
		}
		return (string) inet_ntop( $bin );
	}

	/** @return string Why ALASTOR does not take this range over, or ''. */
	public static function problem( string $range, bool $block ): string {
		[ $net, $bits ] = array_pad( explode( '/', $range, 2 ), 2, null );
		$v6             = str_contains( $net, ':' );
		$bits           = null === $bits ? ( $v6 ? 128 : 32 ) : (int) $bits;
		if ( 0 === $bits ) {
			return $block ? __( 'This is the whole internet. Nobody could open the site.', 'alastor' ) : __( 'This is the whole internet. The protection would be off for everybody.', 'alastor' );
		}
		$least = $block ? ( $v6 ? 16 : 8 ) : ( $v6 ? 32 : 16 );
		if ( $bits < $least ) {
			/* translators: %s: smallest number after the slash, such as /16. */
			return sprintf( __( 'The range is too large. The largest ALASTOR takes over here is %s.', 'alastor' ), "/$least" );
		}
		foreach ( self::SPECIAL as $special ) {
			if ( Ip::in_range( $net, $special ) || Ip::in_range( explode( '/', $special )[0], $range ) ) {
				return $block
					? __( 'A private or special address. Blocking it can stop your own server or a proxy in front of it.', 'alastor' )
					: __( 'A private or special address. Behind a proxy all visitors can seem to have one, and the protection would be off for everybody.', 'alastor' );
			}
		}
		if ( ! $block ) {
			return '';
		}
		if ( Ip::in_range( Ip::client(), $range ) ) {
			return __( 'This contains the address you are using now, so you would block yourself.', 'alastor' );
		}
		$owners = get_option( 'alastor_owner_ips', [] );
		foreach ( array_keys( is_array( $owners ) ? $owners : [] ) as $ip ) {
			if ( Recovery::protects_ip( (string) $ip ) && Ip::in_range( (string) $ip, $range ) ) {
				return __( 'This contains an address an administrator used in the last hours.', 'alastor' );
			}
		}
		$server = Ip::normalize( (string) ( $_SERVER['SERVER_ADDR'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		if ( '' !== $server && Ip::in_range( $server, $range ) ) {
			return __( 'This contains the address of your own server.', 'alastor' );
		}
		return '';
	}
}
