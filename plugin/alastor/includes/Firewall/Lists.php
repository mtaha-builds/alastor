<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Ip;

defined( 'ABSPATH' ) || exit;

/**
 * Addresses and ranges the owner allows or blocks. They are stored by length of
 * the network part, so a long list costs no more than a short one.
 */
final class Lists {

	public const MAX = 2000;

	/** 'allow', 'block' or '' for an address. Allowed wins. */
	public static function find( string $ip ): string {
		$index = get_option( 'alastor_fw_index', [] );
		if ( ! is_array( $index ) || ! $index || '' === $ip ) {
			return '';
		}
		foreach ( [ 'allow', 'block' ] as $kind ) {
			foreach ( $index[ $kind ] ?? [] as $bits => $nets ) {
				$until = $nets[ self::net( $ip, (string) $bits ) ] ?? null;
				if ( null !== $until && ( 0 === $until || $until > time() ) ) {
					return $kind;
				}
			}
		}
		return '';
	}

	/** @return array[] */
	public static function all( string $kind = '' ): array {
		return array_values( array_filter( Config::rows( 'lists' ), static fn( $r ) => '' === $kind || $r['kind'] === $kind ) );
	}

	/** @throws \InvalidArgumentException */
	public static function add( string $kind, string $range, string $note, int $days ): array {
		$range = trim( $range );
		if ( ! in_array( $kind, [ 'allow', 'block' ], true ) || ! Ip::valid_range( $range ) ) {
			throw new \InvalidArgumentException( __( 'Enter an IP address such as 203.0.113.7, or a range such as 203.0.113.0/24 or 2001:db8::/48.', 'alastor' ) );
		}
		[ $ip, $bits ] = array_pad( explode( '/', $range, 2 ), 2, null );
		$v6            = str_contains( Ip::normalize( $ip ), ':' );
		$bits          = null === $bits ? ( $v6 ? 128 : 32 ) : (int) $bits;
		if ( $bits < ( $v6 ? 16 : 8 ) || $bits > ( $v6 ? 128 : 32 ) ) {
			throw new \InvalidArgumentException( __( 'This range is too large. The largest is /8 for IPv4 and /16 for IPv6.', 'alastor' ) );
		}
		$net   = self::text( self::net( $ip, ( $v6 ? '6-' : '4-' ) . $bits ) );
		$range = $bits === ( $v6 ? 128 : 32 ) ? $net : "$net/$bits";
		if ( 'block' === $kind && 'cli' !== PHP_SAPI && Ip::in_range( Ip::client(), $range ) ) {
			throw new \InvalidArgumentException( __( 'This contains the address you are using now, so you would block yourself.', 'alastor' ) );
		}
		$rows = array_values( array_filter( Config::rows( 'lists' ), static fn( $r ) => Config::alive( $r ) && ! ( $r['kind'] === $kind && $r['range'] === $range ) ) );
		if ( count( $rows ) >= self::MAX ) {
			throw new \InvalidArgumentException( __( 'The list is full. Remove old entries or use ranges.', 'alastor' ) );
		}
		$row    = [ 'id' => Config::new_id( Config::rows( 'lists' ) ), 'kind' => $kind, 'range' => $range, 'note' => $note, 'expires_at' => Config::until( $days ), 'created_at' => time(), 'by' => get_current_user_id() ];
		$rows[] = $row;
		self::save( $rows );
		return $row;
	}

	public static function remove( int $id ): ?array {
		$rows = Config::rows( 'lists' );
		foreach ( $rows as $i => $row ) {
			if ( $row['id'] === $id ) {
				unset( $rows[ $i ] );
				self::save( array_values( $rows ) );
				return $row;
			}
		}
		return null;
	}

	private static function save( array $rows ): void {
		$index = [];
		foreach ( $rows as $row ) {
			[ $ip, $bits ]                                      = array_pad( explode( '/', $row['range'], 2 ), 2, null );
			$v6                                                 = str_contains( $ip, ':' );
			$key                                                = ( $v6 ? '6-' : '4-' ) . ( $bits ?? ( $v6 ? 128 : 32 ) );
			$index[ $row['kind'] ][ $key ][ self::net( $ip, $key ) ] = (int) $row['expires_at'];
		}
		update_option( 'alastor_fw_lists', $rows, false );
		update_option( 'alastor_fw_index', $index, true );
	}

	/** Network part of an address as hexadecimal text. */
	private static function net( string $ip, string $key ): string {
		[ $family, $bits ] = explode( '-', $key );
		$bin               = (string) @inet_pton( Ip::normalize( $ip ) ); // phpcs:ignore
		if ( strlen( $bin ) !== ( '6' === $family ? 16 : 4 ) ) {
			return '-';
		}
		$bytes = intdiv( (int) $bits, 8 );
		$rest  = (int) $bits % 8;
		$out   = substr( $bin, 0, $bytes );
		if ( $rest ) {
			$out .= chr( ord( $bin[ $bytes ] ) & ( 0xff << ( 8 - $rest ) & 0xff ) );
		}
		return bin2hex( str_pad( $out, strlen( $bin ), "\0" ) );
	}

	private static function text( string $hex ): string {
		return (string) inet_ntop( (string) hex2bin( $hex ) );
	}
}
