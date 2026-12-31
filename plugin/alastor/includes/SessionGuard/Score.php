<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SessionGuard;

defined( 'ABSPATH' ) || exit;

/**
 * Compares a request with what is known about its session. Every point has a
 * reason. Network and country together stay below the usual limit, so a VPN, a
 * journey or a mobile network alone does not lead to a question.
 */
final class Score {

	/** Points needed before the user is asked. */
	public const LIMITS = [ 'careful' => 40, 'balanced' => 60, 'relaxed' => 80 ];

	/** This many changes of country within this time look like two people. Switching a VPN on and off makes two. */
	public const PARALLEL = 10 * MINUTE_IN_SECONDS;
	private const MOVES   = 3;

	private const POINTS = [
		'browser'  => 40,  // Another browser.
		'system'   => 30,  // Another operating system.
		'mark'     => 50,  // The cookie that marks the browser is gone or another one. With another place it is enough for a question.
		'country'  => 25,
		'hint'     => 25,  // The browser names two different systems.
		'parallel' => 25,
		'brand'    => 20,  // Same family, another make, such as Chrome and Brave.
		'network'  => 15,
		'hints'    => 15,  // Details that this browser always sent are missing.
		'older'    => 10,
		'region'   => 10,  // Same network, another country.
		'far'      => 10,  // Another address range; the network is not known.
		'known'    => -20, // Marked browser in its usual network.
	];

	/** Systems a browser reports when the user chooses "desktop site" on a phone or tablet. */
	private const DESKTOP_VIEW = [ 'Android' => 'Linux', 'iPad' => 'macOS', 'iPhone' => 'macOS' ];

	/**
	 * @param array $state browsers[], places[] (with at, ok), mark, mark_seen, last (key of the last place).
	 * @param array $now   See Signals::now().
	 * @return array{score:int,reasons:array<int,array{code:string,points:int,from:string,to:string}>}
	 */
	public static function of( array $state, array $now, int $time ): array {
		$reasons = self::least( $state['browsers'], static fn( $b ) => self::browser( $b, $now['browser'] ) );
		$other   = (bool) $reasons;
		$place   = self::least( array_filter( $state['places'], static fn( $p ) => $p['ok'] ), static fn( $p ) => self::place( $p, $now['place'] ) );
		$twin    = self::parallel( $state, $now['place'], $time );
		$place   = $twin ?: $place;
		$marked  = '' !== $state['mark'] && hash_equals( $state['mark'], $now['mark'] );
		if ( self::unmarked( $state, $now ) ) {
			$reasons[] = self::reason( 'mark', '', '' === $now['mark'] ? 'none' : 'other' );
		}
		$reasons = array_merge( $reasons, $place );
		if ( $marked && $other && ! $place ) {
			$reasons[] = self::reason( 'known' );
		}
		return [ 'score' => max( 0, min( 100, array_sum( array_column( $reasons, 'points' ) ) ) ), 'reasons' => $reasons ];
	}

	/** True when the session has a marked browser and this request does not come with its mark. */
	public static function unmarked( array $state, array $now ): bool {
		if ( '' === $state['mark'] || ! $state['mark_seen'] || hash_equals( $state['mark'], $now['mark'] ) || ( isset( $state['mark_trial'] ) && $state['mark_trial'] === $now['mark'] ) ) {
			return false;
		}
		return $now['browser']['ssl'] || ! array_filter( $state['browsers'], static fn( $b ) => $b['ssl'] ); // Over HTTP the browser holds a secure cookie back.
	}

	public static function browser( array $was, array $is ): array {
		$out  = [];
		$same = $was['family'] === $is['family'];
		if ( ! $same ) {
			$out[] = self::reason( 'browser', $was['family'], $is['family'] );
		}
		if ( $was['system'] !== $is['system'] && ! ( $same && self::desktop_view( $was['system'], $is['system'] ) ) ) {
			$out[] = self::reason( 'system', $was['system'], $is['system'] );
		}
		if ( $same && $is['major'] < $was['major'] - 1 ) {
			$out[] = self::reason( 'older', (string) $was['major'], (string) $is['major'] );
		}
		// Browsers send these details only over HTTPS.
		if ( $same && $was['hints'] && ! $is['hints'] && $was['ssl'] === $is['ssl'] ) {
			$out[] = self::reason( 'hints' );
		} elseif ( $same && '' !== $was['brand'] && '' !== $is['brand'] && $was['brand'] !== $is['brand'] ) {
			$out[] = self::reason( 'brand', $was['brand'], $is['brand'] );
		}
		if ( self::contradicts( $is ) && ! self::contradicts( $was ) ) {
			$out[] = self::reason( 'hint', $is['system'], $is['hint'] );
		}
		return $out;
	}

	public static function place( array $was, array $is ): array {
		// Behind a proxy that is not set up, the address belongs to the proxy and says nothing.
		if ( $was['key'] === $is['key'] || ( $was['proxy'] && $is['proxy'] ) ) {
			return [];
		}
		$away = self::abroad( $was, $is );
		if ( $was['asn'] && $was['asn'] === $is['asn'] ) {
			return $away ? [ self::reason( 'region', $was['country'], $is['country'] ) ] : [];
		}
		$out = [];
		if ( $was['asn'] && $is['asn'] ) {
			$out[] = self::reason( 'network', 'AS' . $was['asn'], 'AS' . $is['asn'] );
		} elseif ( $was['net'] !== $is['net'] && ( $away || strlen( $was['net'] ) === strlen( $is['net'] ) || in_array( 'local', [ $was['net'], $is['net'] ], true ) ) ) {
			$out[] = self::reason( 'far' ); // A change between IPv4 and IPv6 alone says nothing.
		}
		if ( $away ) {
			$out[] = self::reason( 'country', $was['country'], $is['country'] );
		}
		return $out;
	}

	/** True when both countries are known and differ. */
	public static function abroad( array $was, array $is ): bool {
		return '' !== $was['country'] && '' !== $is['country'] && $was['country'] !== $is['country'];
	}

	/** The session goes back and forth between two countries. */
	private static function parallel( array $state, array $is, int $time ): array {
		$places = array_column( $state['places'], null, 'key' );
		$last   = $places[ $state['last'] ] ?? null;
		$here   = $places[ $is['key'] ] ?? null;
		$moves  = count( array_filter( $state['moves'] ?? [], static fn( $t ) => $t >= $time - self::PARALLEL ) );
		if ( ! $last || ! $here || ( $last['ok'] && $here['ok'] ) || ! self::abroad( $last, $is ) || $moves + 1 < self::MOVES ) {
			return [];
		}
		$out = self::place( $last, $is );
		return $out ? [ ...$out, self::reason( 'parallel' ) ] : [];
	}

	/** The reasons of the known entry that fits best. */
	private static function least( array $known, callable $compare ): array {
		$best = null;
		foreach ( $known as $entry ) {
			$found = $compare( $entry );
			if ( null === $best || array_sum( array_column( $found, 'points' ) ) < array_sum( array_column( $best, 'points' ) ) ) {
				$best = $found;
			}
		}
		return $best ?? [];
	}

	private static function desktop_view( string $a, string $b ): bool {
		return ( self::DESKTOP_VIEW[ $a ] ?? '' ) === $b || ( self::DESKTOP_VIEW[ $b ] ?? '' ) === $a;
	}

	private static function contradicts( array $b ): bool {
		return '' !== $b['hint'] && '' !== $b['system'] && $b['hint'] !== $b['system'] && ! self::desktop_view( $b['hint'], $b['system'] );
	}

	private static function reason( string $code, string $from = '', string $to = '' ): array {
		return [ 'code' => $code, 'points' => self::POINTS[ $code ], 'from' => $from, 'to' => $to ];
	}

	/** A sentence for the owner. */
	public static function text( array $r ): string {
		$from = '' !== $r['from'] ? $r['from'] : __( 'unknown', 'alastor' );
		$to   = '' !== $r['to'] ? $r['to'] : __( 'unknown', 'alastor' );
		if ( 'network' === $r['code'] && class_exists( \Alastor\Networks\Data::class ) ) {
			$from = \Alastor\Networks\Data::label( (int) substr( $r['from'], 2 ) );
			$to   = \Alastor\Networks\Data::label( (int) substr( $r['to'], 2 ) );
		} elseif ( in_array( $r['code'], [ 'country', 'region' ], true ) && class_exists( \Alastor\Geo\Countries::class ) ) {
			$from = \Alastor\Geo\Countries::name( $r['from'] );
			$to   = \Alastor\Geo\Countries::name( $r['to'] );
		}
		return match ( $r['code'] ) {
			/* translators: 1: earlier browser, 2: browser now. */
			'browser'  => sprintf( __( 'Another browser: %1$s before, %2$s now', 'alastor' ), $from, $to ),
			/* translators: 1: earlier system, 2: system now. */
			'system'   => sprintf( __( 'Another operating system: %1$s before, %2$s now', 'alastor' ), $from, $to ),
			'mark'     => 'none' === $r['to'] ? __( 'The cookie that marks the browser is missing', 'alastor' ) : __( 'The cookie that marks the browser is a different one', 'alastor' ),
			/* translators: 1: earlier country, 2: country now. */
			'country'  => sprintf( __( 'Another country: %1$s before, %2$s now', 'alastor' ), $from, $to ),
			/* translators: 1: operating system, 2: another operating system. */
			'hint'     => sprintf( __( 'The browser contradicts itself: %1$s in one place, %2$s in another', 'alastor' ), $from, $to ),
			'parallel' => __( 'Used in two countries in turn, several times within ten minutes', 'alastor' ),
			/* translators: 1: earlier browser make, 2: browser make now. */
			'brand'    => sprintf( __( 'Another make of the same browser: %1$s before, %2$s now', 'alastor' ), $from, $to ),
			/* translators: 1: earlier network, 2: network now. */
			'network'  => sprintf( __( 'Another network: %1$s before, %2$s now', 'alastor' ), $from, $to ),
			'hints'    => __( 'Details that this browser sent before are missing', 'alastor' ),
			/* translators: 1: earlier version, 2: version now. */
			'older'    => sprintf( __( 'An older version of the browser: %1$s before, %2$s now', 'alastor' ), $from, $to ),
			/* translators: 1: earlier country, 2: country now. */
			'region'   => sprintf( __( 'Same network in another country: %1$s before, %2$s now', 'alastor' ), $from, $to ),
			'far'      => __( 'Another range of addresses', 'alastor' ),
			'known'    => __( 'The marked browser, in its usual network', 'alastor' ),
			default    => $r['code'],
		};
	}
}
