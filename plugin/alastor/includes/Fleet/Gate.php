<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Crypto;
use Alastor\Core\Ip;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The public addresses of a hub. They exist only while this site is one. Nobody
 * is signed in here; only the signature of a connected site counts, and all a
 * site can do is report about itself and read the tasks that wait for it.
 */
final class Gate {

	private const ROUTES = [ 'pair', 'contact', 'files', 'leave' ];
	private const WRONG  = 30;

	/** Largest message from a site, and its largest content when unpacked. A real one stays far below. */
	private const SIZE = 2097152;
	private const OPEN = 8388608;

	/** Messages per hour from one site. A report every 15 minutes needs about 16; the largest file record needs 200 parts. */
	private const PER_HOUR = [ 'contact' => 120, 'files' => 3000 ];

	public static function on(): bool {
		return (bool) Settings::get( 'fleet.hub', false );
	}

	public static function register(): void {
		foreach ( self::ROUTES as $r ) {
			register_rest_route( \Alastor\Core\Rest::NS, '/fleet/hub/' . $r, [
				'methods'             => 'POST',
				'permission_callback' => '__return_true', // Checked by signature in handle().
				'show_in_index'       => false,
				'callback'            => static fn( \WP_REST_Request $q ) => self::handle( $r, $q ),
			] );
		}
	}

	/** The firewall can close the REST API for visitors. The sites have to reach these addresses anyway. */
	public static function let_in( mixed $result ): mixed {
		$route = (string) ( $GLOBALS['wp']->query_vars['rest_route'] ?? '' );
		return is_wp_error( $result ) && 'alastor_rest_members' === $result->get_error_code() && in_array( $route, array_map( static fn( $r ) => Wire::NS . $r, self::ROUTES ), true ) ? null : $result;
	}

	/** Counter of wrong requests. The address itself is not stored. */
	public static function counter(): string {
		return 'alastor_fleet_ip_' . substr( Crypto::hmac( Ip::client(), 'fleet-ip' ), 0, 32 );
	}

	private static function handle( string $what, \WP_REST_Request $q ): \WP_REST_Response {
		$ip  = self::counter();
		$bad = (int) get_transient( $ip );
		// Sites behind the same proxy share an address, so a site that is known here still gets its signature checked.
		if ( $bad >= self::WRONG && ( 'pair' === $what || ! Sites::by_uid( (string) $q->get_header( 'X-Alastor-Site' ) ) ) ) {
			return self::no( 429 );
		}
		try {
			$out = 'pair' === $what ? self::pair( $q ) : self::known( $what, $q );
		} catch ( \Throwable $e ) {
			\Alastor\Core\ErrorLog::add( 'fleet hub ' . $what, $e );
			return self::no( 500 );
		}
		if ( is_int( $out ) ) {
			if ( in_array( $out, [ 401, 410 ], true ) ) {
				set_transient( $ip, $bad + 1, 10 * MINUTE_IN_SECONDS );
			}
			return self::no( $out );
		}
		$r = new \WP_REST_Response( $out, 200 );
		$r->header( 'Cache-Control', 'no-store' );
		return $r;
	}

	/** Refusals say little; the site knows what each number means. */
	private static function no( int $status ): \WP_REST_Response {
		$r = new \WP_REST_Response( [ 'code' => 'alastor_fleet_refused' ], $status );
		$r->header( 'Cache-Control', 'no-store' );
		return $r;
	}

	/** @return array{uid:string,time:int,nonce:string,signature:string}|int */
	private static function head( \WP_REST_Request $q ): array|int {
		$h = [
			'uid'       => (string) $q->get_header( 'X-Alastor-Site' ),
			'time'      => (string) $q->get_header( 'X-Alastor-Time' ),
			'nonce'     => (string) $q->get_header( 'X-Alastor-Nonce' ),
			'signature' => (string) $q->get_header( 'X-Alastor-Signature' ),
		];
		if ( ! preg_match( '/^[a-f0-9]{32}$/', $h['uid'] ) || ! preg_match( '/^\d{10}$/', $h['time'] ) || ! preg_match( '/^[a-f0-9]{32}$/', $h['nonce'] ) || strlen( $h['signature'] ) > 100 ) {
			return 401;
		}
		if ( strlen( $q->get_body() ) > self::SIZE ) {
			return 413;
		}
		$h['time'] = (int) $h['time'];
		return abs( time() - $h['time'] ) > Sign::WINDOW ? 412 : $h;
	}

	/** True for a number that was not used before. The unique key of the table decides, also for two requests at once. */
	private static function fresh( string $uid, string $nonce ): bool {
		global $wpdb;
		return 1 === $wpdb->query( $wpdb->prepare( 'INSERT IGNORE INTO ' . Sites::t( 'nonces' ) . ' (nonce, at) VALUES (%s, %d)', hash( 'sha256', $uid . $nonce ), time() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** A new site with a one-time code. It proves that it knows the secret in the code and owns its new key. */
	private static function pair( \WP_REST_Request $q ): array|int {
		$h = self::head( $q );
		if ( is_int( $h ) ) {
			return $h;
		}
		$code = Sites::open_code( $h['uid'] );
		if ( ! $code ) {
			return 410;
		}
		$secret = Crypto::decrypt( $code['secret'] );
		$proof  = (string) $q->get_header( 'X-Alastor-Proof' );
		if ( null === $secret || ! hash_equals( hash_hmac( 'sha256', $h['signature'], $secret ), $proof ) ) {
			return 401;
		}
		$data = Sign::unpack( $q->get_body(), self::OPEN );
		$key  = is_string( $data['key'] ?? null ) ? $data['key'] : '';
		if ( ! $data || ! Sign::question_ok( $key, $h['signature'], $h['uid'], 'POST', $q->get_route(), $q->get_body(), $h['time'], $h['nonce'] ) ) {
			return 401;
		}
		// The site signed which hub it wants. A hub that holds a code of another one cannot pass the site on to it.
		if ( ! is_string( $data['hub'] ?? null ) || ! hash_equals( $code['hub_public'], $data['hub'] ) ) {
			return 401;
		}
		$url = is_string( $data['url'] ?? null ) ? esc_url_raw( mb_substr( $data['url'], 0, 500 ), [ 'http', 'https' ] ) : '';
		if ( ! wp_parse_url( $url, PHP_URL_HOST ) ) {
			return 400;
		}
		$mine = Crypto::decrypt( $code['hub_secret'] );
		if ( null === $mine ) {
			return 500;
		}
		if ( ! self::fresh( $h['uid'], $h['nonce'] ) || ! Sites::join( $code, $key, $url, Rights::clean( $data['rights'] ?? [] ), (array) ( $data['status'] ?? [] ) ) ) {
			return 410;
		}
		return Sign::answer( $mine, $h['uid'], $h['nonce'], [ 'state' => 'active' ] );
	}

	private static function known( string $what, \WP_REST_Request $q ): array|int {
		$h = self::head( $q );
		if ( is_int( $h ) ) {
			return $h;
		}
		$site = Sites::by_uid( $h['uid'] );
		if ( ! $site || '' === $site['site_public'] || ! Sign::question_ok( $site['site_public'], $h['signature'], $h['uid'], 'POST', $q->get_route(), $q->get_body(), $h['time'], $h['nonce'] ) ) {
			return 401;
		}
		if ( ! self::fresh( $h['uid'], $h['nonce'] ) ) {
			return 409;
		}
		$secret = Crypto::decrypt( $site['hub_secret'] );
		if ( null === $secret ) {
			return 500;
		}
		$answer = static fn( array $data ) => Sign::answer( $secret, $h['uid'], $h['nonce'], $data );
		if ( 'ended' === $site['state'] ) {
			Sites::drop( (int) $site['id'] ); // Now it has been told, nothing of it is needed any more.
			return $answer( [ 'state' => 'ended' ] );
		}
		if ( 'leave' === $what ) {
			Sites::left( $site );
			return $answer( [ 'state' => 'left' ] );
		}
		if ( Sites::often( (int) $site['id'], $what, self::PER_HOUR[ $what ] ) ) {
			return 429;
		}
		$data = Sign::unpack( $q->get_body(), self::OPEN );
		if ( ! $data ) {
			return 400;
		}
		if ( 'files' === $what ) {
			return $answer( [ 'state' => 'active' ] + Record::take( $site, $data ) );
		}
		Queue::results( (int) $site['id'], $data['results'] ?? [] );
		Sites::report( $site, Status::clean( (array) ( $data['status'] ?? [] ), $site['url'] ), Rights::clean( $data['rights'] ?? [] ) );
		return $answer( [ 'state' => 'active', 'tasks' => Queue::take( (int) $site['id'] ) ] );
	}
}
