<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\LogExport;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Crypto;
use Alastor\Core\Db;
use Alastor\Core\Plugin;
use Alastor\Core\Rest;
use Alastor\Fleet\Client;
use Alastor\Fleet\Gate;
use Alastor\Fleet\Sign;
use Alastor\Fleet\Sites;
use Alastor\Fleet\Wire;

defined( 'ABSPATH' ) || exit;

/**
 * The hub of the owner as a place for the copy, over the connection that the
 * Fleet module already has. Both ends are here: the member sends and reads
 * back, the hub stores. Without the Fleet module nothing of this exists.
 */
final class Hub {

	private const ROUTES = [ 'log', 'log-read' ];

	private static function here(): bool {
		return class_exists( Client::class ) && class_exists( Gate::class ) && class_exists( Sign::class ) && class_exists( Sites::class ) && class_exists( Wire::class );
	}

	public static function hooks(): void {
		add_filter( 'alastor_log_sink', [ self::class, 'sink' ] );
	}

	/**
	 * Answers the filter "alastor_log_sink" unless something else did:
	 * [ 'id' => string, 'label' => string, 'send' => fn( array $docs ): true|WP_Error, 'fetch' => fn( int $after ): array{docs,next,days}|WP_Error ].
	 */
	public static function sink( mixed $given ): mixed {
		$link = is_array( $given ) || ! self::here() ? null : Client::link();
		return ! $link ? $given : [
			'id'    => (string) $link['uid'],
			'label' => $link['name'] . ' (' . wp_parse_url( $link['rest'], PHP_URL_HOST ) . ')',
			'send'  => static function ( array $docs ): bool|\WP_Error {
				$r = Client::ask( 'log', [ 'count' => count( $docs ), 'data' => Inbox::pack( $docs ) ] );
				if ( is_wp_error( $r ) ) {
					return self::explain( $r );
				}
				if ( ! empty( $r['refused'] ) ) {
					return new \WP_Error( 'alastor_hub', 507 === (int) $r['refused'] ? __( 'The hub has no room left for this log. Raise its limit there.', 'alastor' ) : __( 'The hub did not take the entries.', 'alastor' ), [ 'status' => 502, 'http_status' => (int) $r['refused'] ] );
				}
				return ( $r['stored'] ?? null ) === count( $docs ) ? true : new \WP_Error( 'alastor_hub', __( 'The hub did not confirm every entry.', 'alastor' ), [ 'status' => 502 ] );
			},
			'fetch' => static function ( int $after ): array|\WP_Error {
				$r    = Client::ask( 'log-read', [ 'after' => $after ] );
				$docs = is_wp_error( $r ) ? null : ( is_string( $r['data'] ?? null ) ? Inbox::unpack( $r['data'] ) : null );
				if ( is_wp_error( $r ) ) {
					return self::explain( $r );
				}
				return null === $docs || count( $docs ) !== ( $r['count'] ?? null ) ? new \WP_Error( 'alastor_hub', __( 'The answer of the hub could not be read.', 'alastor' ), [ 'status' => 502 ] ) : [ 'docs' => $docs, 'next' => (int) $r['next'], 'days' => (int) $r['days'] ];
			},
		];
	}

	private static function explain( \WP_Error $e ): \WP_Error {
		$status = (int) ( ( (array) $e->get_error_data() )['hub_status'] ?? 0 );
		return 404 === $status ? new \WP_Error( 'alastor_hub', __( 'The hub does not know how to keep a log. Update ALASTOR there, and check that it is still a hub.', 'alastor' ), [ 'status' => 502 ] ) : $e;
	}

	/** Reads back from the hub this place was turned on for. @return array{docs:array,next:int,days:int}|\WP_Error */
	public static function fetch( array $t, int $after ): array|\WP_Error {
		$hub = Targets::hub();
		if ( ! $hub || ( $t['config']['id'] ?? '' ) !== $hub['id'] || ! is_callable( $hub['fetch'] ?? null ) ) {
			return new \WP_Error( 'alastor_hub', __( 'This site is not connected to that hub at the moment.', 'alastor' ), [ 'status' => 502 ] );
		}
		return ( $hub['fetch'] )( $after );
	}

	/** The end at the hub. The routes exist only while this site is one. */
	public static function routes(): void {
		if ( ! self::here() || ! Gate::on() || Plugin::disabled() ) {
			return;
		}
		foreach ( self::ROUTES as $r ) {
			register_rest_route( Rest::NS, '/fleet/hub/' . $r, [
				'methods'             => 'POST',
				'permission_callback' => '__return_true', // Checked by signature in handle().
				'show_in_index'       => false,
				'callback'            => static fn( \WP_REST_Request $q ) => self::handle( $r, $q ),
			] );
		}
	}

	public static function is_route( string $route ): bool {
		return self::here() && in_array( $route, array_map( static fn( $r ) => Wire::NS . $r, self::ROUTES ), true );
	}

	private static function handle( string $what, \WP_REST_Request $q ): \WP_REST_Response {
		try {
			$out = self::answer( $what, $q );
		} catch ( \Throwable $e ) {
			\Alastor\Core\ErrorLog::add( 'log hub', $e );
			$out = 500;
		}
		$r = is_int( $out ) ? new \WP_REST_Response( [ 'code' => 'alastor_fleet_refused' ], $out ) : new \WP_REST_Response( $out, 200 );
		$r->header( 'Cache-Control', 'no-store' );
		return $r;
	}

	private static function answer( string $what, \WP_REST_Request $q ): array|int {
		global $wpdb;
		$uid   = (string) $q->get_header( 'X-Alastor-Site' );
		$time  = (string) $q->get_header( 'X-Alastor-Time' );
		$nonce = (string) $q->get_header( 'X-Alastor-Nonce' );
		if ( ! preg_match( '/^[a-f0-9]{32}$/', $uid ) || ! preg_match( '/^\d{10}$/', $time ) || ! preg_match( '/^[a-f0-9]{32}$/', $nonce ) || strlen( $q->get_body() ) > Sign::BODY ) {
			return 401;
		}
		if ( abs( time() - (int) $time ) > Sign::WINDOW ) {
			return 412;
		}
		$site = Sites::by_uid( $uid );
		if ( ! $site || 'active' !== $site['state'] || ! Sign::question_ok( (string) $site['site_public'], (string) $q->get_header( 'X-Alastor-Signature' ), $uid, 'POST', $q->get_route(), $q->get_body(), (int) $time, $nonce ) ) {
			return 401;
		}
		if ( 1 !== $wpdb->query( $wpdb->prepare( 'INSERT IGNORE INTO ' . Sites::t( 'nonces' ) . ' (nonce, at) VALUES (%s, %d)', hash( 'sha256', $uid . $nonce ), time() ) ) ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			return 409;
		}
		$secret = Crypto::decrypt( $site['hub_secret'] );
		$in     = Sign::unpack( $q->get_body() );
		if ( null === $secret || ! $in ) {
			return null === $secret ? 500 : 400;
		}
		$source = Inbox::member( $uid, $site['name'] );
		if ( ! $source ) {
			return 503;
		}
		if ( 'log-read' === $what ) {
			$out = Inbox::part( $source, max( 0, (int) ( $in['after'] ?? 0 ) ), 500 );
		} else {
			$docs = is_string( $in['data'] ?? null ) ? Inbox::unpack( $in['data'] ) : null;
			$n    = null === $docs || count( $docs ) !== ( $in['count'] ?? null ) || count( $docs ) > 1000 ? new \WP_Error( 'alastor_unreadable', '', [ 'status' => 400 ] ) : Inbox::store( $source, $docs );
			$out  = is_wp_error( $n ) ? [ 'refused' => (int) ( $n->get_error_data()['status'] ?? 500 ) ] : [ 'stored' => $n ];
		}
		return Sign::answer( $secret, $uid, $nonce, [ 'state' => 'active' ] + $out );
	}
}
