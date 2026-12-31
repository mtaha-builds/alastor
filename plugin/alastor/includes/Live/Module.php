<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Live;

use Alastor\Core\Rest;

defined( 'ABSPATH' ) || exit;

/**
 * Live view: the requests that reach WordPress right now. Off until the owner starts it for some hours.
 */
final class Module extends \Alastor\Core\Module {

	private const SHOWN = 200;

	public function id(): string {
		return 'live';
	}

	public function label(): string {
		return __( 'Live view', 'alastor' );
	}

	public function boot(): void {
		Recorder::start();
	}

	public function cron(): array {
		return [ 'alastor_live_tidy' => [ 'interval' => State::get() ? 'alastor_15min' : 'off', 'callback' => [ State::class, 'tidy' ] ] ];
	}

	public function deactivate(): void {
		State::stop( 'ALASTOR switched off' );
	}

	public function uninstall(): void {
		State::stop( 'ALASTOR removed' );
	}

	public function routes( Rest $r ): void {
		$r->get( '/live', static function ( $q ): array {
			Recorder::skip();
			return self::view( (string) $q['kind'], (string) $q['status'], (string) $q['search'] );
		}, [
			'kind'   => [ 'type' => 'string', 'default' => '' ],
			'status' => [ 'type' => 'string', 'default' => '', 'enum' => [ '', 'ok', 'moved', 'refused', 'missing', 'error' ] ],
			'search' => [ 'type' => 'string', 'default' => '' ],
		] );
		$r->confirmed( '/live/start', [ self::class, 'preview' ], static function ( $q ) {
			$done = State::start( (int) $q['hours'], (int) $q['keep'] );
			return is_wp_error( $done ) ? $done : [ 'ok' => true, 'message' => __( 'The live view is on.', 'alastor' ) ];
		}, [
			'hours' => [ 'type' => 'integer', 'required' => true, 'enum' => State::HOURS ],
			'keep'  => [ 'type' => 'integer', 'required' => true, 'enum' => State::KEEP ],
		] );
		$r->post( '/live/stop', static function (): array {
			State::stop();
			return [ 'ok' => true, 'message' => __( 'The live view is off, and its records are deleted.', 'alastor' ) ];
		} );
	}

	public static function preview( \WP_REST_Request $q ): array {
		return [
			/* translators: %s: a duration, such as "8 hours". */
			'summary'    => sprintf( __( 'Record requests for %s.', 'alastor' ), human_time_diff( 0, (int) $q['hours'] * HOUR_IN_SECONDS ) ),
			'changes'    => [
				__( 'Kept for each request: time, page, names of the fields in the address, answer, duration, shortened IP address, name of the browser or bot, and whether somebody was signed in.', 'alastor' ),
				__( 'Never kept: contents of forms, values in the address, cookies, user names, complete IP addresses.', 'alastor' ),
				/* translators: 1: a duration, 2: number of requests, 3: size of the file. */
				sprintf( __( 'A line is hidden after %1$s and deleted soon after. At most %2$s requests are kept, in a file of at most %3$s.', 'alastor' ), human_time_diff( 0, (int) $q['keep'] * MINUTE_IN_SECONDS ), number_format_i18n( Ring::PLACES ), size_format( Ring::LIMIT ) ),
				__( 'It ends by itself, and then all records are deleted.', 'alastor' ),
			],
			'reversible' => true,
			'warnings'   => [ __( 'A shortened address with time and page can still say something about a person. If your privacy policy lists what you record, add this.', 'alastor' ) ],
		];
	}

	public static function view( string $kind = '', string $status = '', string $search = '' ): array {
		$s = State::get();
		if ( ! $s || $s['until'] <= time() ) {
			$s && State::stop( 'time over' );
			return [ 'on' => false, 'hours' => State::HOURS, 'keeps' => State::KEEP, 'items' => [], 'total' => 0 ];
		}
		$from    = ( time() - $s['keep'] * MINUTE_IN_SECONDS ) * 1000;
		$minute  = intdiv( time(), 60 );
		$minutes = array_fill( $minute - 29, 30, [ 0, 0 ] );
		$items   = [];
		$total   = 0;
		$times   = [];
		$now     = [ 'requests' => 0, 'errors' => 0, 'refused' => 0 ];
		foreach ( ( new Ring( $s['file'] ) )->lines() as $id => $line ) {
			$r = json_decode( $line, true );
			if ( ! is_array( $r ) || ! isset( $r['t'], $r['s'], $r['p'] ) || $r['t'] < $from ) {
				continue;
			}
			$at    = intdiv( (int) $r['t'], 60000 );
			$group = $r['x'] ? 'refused' : self::group( (int) $r['s'] );
			if ( isset( $minutes[ $at ] ) ) {
				++$minutes[ $at ][ 'error' === $group ? 1 : 0 ];
			}
			if ( $r['t'] > ( time() - 300 ) * 1000 ) {
				++$now['requests'];
				$now['errors']  += 'error' === $group ? 1 : 0;
				$now['refused'] += 'refused' === $group ? 1 : 0;
				if ( 'page' === $r['k'] ) {
					$times[] = (int) $r['d'];
				}
			}
			if ( ( '' !== $kind && $kind !== $r['k'] ) || ( '' !== $status && $status !== $group ) || ( '' !== $search && false === stripos( $r['p'] . ' ' . $r['a'] . ' ' . $r['b'], $search ) ) ) {
				continue;
			}
			++$total;
			if ( count( $items ) < self::SHOWN ) {
				$items[] = [ 'id' => $id, 'at' => intdiv( (int) $r['t'], 1000 ), 'method' => $r['m'], 'path' => $r['p'], 'names' => $r['q'], 'status' => (int) $r['s'], 'group' => $group, 'ms' => (int) $r['d'], 'queries' => (int) $r['n'], 'kind' => $r['k'], 'who' => $r['w'], 'client' => $r['b'], 'ip' => $r['a'] ];
			}
		}
		sort( $times );
		return [
			'on'      => true,
			'until'   => $s['until'],
			'since'   => $s['since'],
			'keep'    => $s['keep'],
			'places'  => Ring::PLACES,
			'last5'   => $now + [ 'ms' => $times ? $times[ intdiv( count( $times ), 2 ) ] : null ],
			'minutes' => array_map( static fn( $m, $n ) => [ 'time' => $m * 60, 'fine' => $n[0], 'errors' => $n[1] ], array_keys( $minutes ), $minutes ),
			'items'   => $items,
			'total'   => $total,
		];
	}

	private static function group( int $status ): string {
		return match ( true ) {
			$status >= 500                           => 'error',
			in_array( $status, [ 404, 410 ], true )  => 'missing',
			$status >= 400                           => 'refused',
			$status >= 300                           => 'moved',
			default                                  => 'ok',
		};
	}

	public function overview(): array {
		$s = State::get();
		return ! $s || $s['until'] <= time() ? [ 'state' => [ 'level' => 'off', 'text' => __( 'Records requests only while you have started it.', 'alastor' ), 'checked_at' => null ] ] : [
			'state' => [
				'level'      => 'ok',
				/* translators: %s: date and time. */
				'text'       => sprintf( __( 'Records requests until %s.', 'alastor' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $s['until'] ) ),
				'checked_at' => time(),
			],
		];
	}

	public function privacy(): array {
		return [ [
			'data'        => __( 'Live view, only while you have it on: time, page, names of the fields in the address, answer, duration, shortened IP address, name of the browser or bot, signed in or not. No values, no form contents, no user names.', 'alastor' ),
			'purpose'     => __( 'Shows what happens on the site right now', 'alastor' ),
			'stored'      => __( 'One file of at most 625 KB in the closed folder of ALASTOR', 'alastor' ),
			'retention'   => __( '15 minutes to 24 hours, as you choose. All of it is deleted when the view ends.', 'alastor' ),
			'leaves_site' => false,
		] ];
	}
}
