<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Live;

defined( 'ABSPATH' ) || exit;

/**
 * Turns a request into the little that is kept: no values, no complete address, no complete browser name.
 */
final class Shape {

	private const HIDDEN = '[hidden]';

	/** 203.0.113.7 becomes 203.0.113.x. Of an IPv6 address the first 48 bits stay. */
	public static function address( string $ip ): string {
		$bin = '' === $ip ? false : @inet_pton( $ip ); // phpcs:ignore
		if ( false === $bin ) {
			return '';
		}
		return 4 === strlen( $bin )
			? implode( '.', array_slice( explode( '.', (string) inet_ntop( $bin ) ), 0, 3 ) ) . '.x'
			: inet_ntop( substr( $bin, 0, 6 ) . str_repeat( "\0", 10 ) ) . 'x';
	}

	/** Path without the query. Email addresses, search words, names of authors and parts that look like a key are hidden. */
	public static function path( string $uri ): string {
		$path = rawurldecode( rawurldecode( substr( explode( '?', $uri, 2 )[0], 0, 600 ) ) ); // Twice, because an address inside an address is encoded twice.
		$path = (string) preg_replace( '/[\x00-\x1f\x7f]+/', ' ', mb_scrub( $path, 'UTF-8' ) );
		$path = (string) preg_replace( '~[^/\s@]+@[^/\s@]+~', self::HIDDEN, $path );
		$path = (string) preg_replace( '~/(search|author)/(?!page/)[^/]+~i', '/$1/' . self::HIDDEN, $path );
		return implode( '/', array_map( static fn( $part ) => self::holds_secret( $part ) ? self::HIDDEN : $part, explode( '/', $path ) ) );
	}

	/** Keys often have dashes or dots in them, so one part that looks like a key hides everything up to the next slash. */
	private static function holds_secret( string $part ): bool {
		foreach ( preg_split( '/[^A-Za-z0-9+=]+/', $part ) as $word ) {
			if ( self::looks_secret( $word ) ) {
				return true;
			}
		}
		$all = (string) preg_replace( '/[^A-Za-z0-9]+/', '', $part );
		return strlen( $all ) >= 24 && preg_match( '/\d/', $all ) && preg_match( '/[a-z]/', $all ) && preg_match( '/[A-Z]/', $all );
	}

	/** Names of the fields in the query, never their values. @return string[] */
	public static function names( string $uri ): array {
		$at  = strpos( $uri, '?' );
		$out = [];
		foreach ( false === $at ? [] : array_slice( explode( '&', substr( $uri, $at + 1, 600 ) ), 0, 5 ) as $pair ) {
			$name  = rawurldecode( explode( '=', $pair, 2 )[0] );
			$out[] = str_contains( $pair, '=' ) && preg_match( '/^[A-Za-z][A-Za-z0-9_-]{0,23}(\[\w{0,10}\])?$/', $name ) && ! self::looks_secret( $name ) ? $name : self::HIDDEN;
		}
		return array_values( array_unique( $out ) );
	}

	/** Kind and name of the program that asks. What it says about itself is not checked. @return array{0:string,1:string} */
	public static function client( string $agent, bool $signed_in ): array {
		$agent = substr( $agent, 0, 400 );
		if ( $signed_in ) {
			return [ 'user', self::browser( $agent ) ];
		}
		if ( preg_match( '/([a-z][a-z0-9_-]{0,20}(?:bot|spider|crawler)|bot|spider|crawler)\b/i', $agent, $m ) || preg_match( '/\b(curl|wget|python-requests|go-http-client|okhttp|java|libwww-perl|WordPress|HeadlessChrome|facebookexternalhit)\b/i', $agent, $m ) ) {
			return [ 'bot', $m[1] ];
		}
		return '' === trim( $agent ) ? [ 'bot', '' ] : [ 'visitor', self::browser( $agent ) ];
	}

	private static function browser( string $agent ): string {
		foreach ( [ 'Edg' => 'Edge', 'OPR' => 'Opera', 'SamsungBrowser' => 'Samsung Internet', 'Firefox' => 'Firefox', 'FxiOS' => 'Firefox', 'CriOS' => 'Chrome', 'Chrome' => 'Chrome', 'Safari' => 'Safari' ] as $sign => $name ) {
			if ( str_contains( $agent, $sign ) ) {
				return $name;
			}
		}
		return '';
	}

	/** Long and made of letters and digits, or of small and large letters: more likely a key than a word. */
	private static function looks_secret( string $word ): bool {
		$n = strlen( $word );
		return ( $n >= 12 && preg_match( '/\d/', $word ) && preg_match( '/[A-Za-z]/', $word ) )
			|| ( $n >= 20 && preg_match( '/[a-z]/', $word ) && preg_match( '/[A-Z]/', $word ) )
			|| ( $n >= 9 && ctype_digit( $word ) )
			|| $n >= 40;
	}
}
