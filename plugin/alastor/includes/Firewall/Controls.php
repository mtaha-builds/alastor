<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

use Alastor\Core\Jetpack;

defined( 'ABSPATH' ) || exit;

/**
 * Doors that WordPress leaves open: XML-RPC, the REST API and the names of
 * users. All start open; the owner closes them. A request that Jetpack finds
 * correctly signed still comes in.
 */
final class Controls {

	public static function hooks(): void {
		$xmlrpc = Config::get( 'xmlrpc' );
		if ( 'allow' !== $xmlrpc ) {
			add_filter( 'xmlrpc_methods', static fn( $m ) => array_diff_key( (array) $m, [ 'pingback.ping' => 1, 'pingback.extensions.getPingbacks' => 1 ] ), 99 );
			add_filter( 'wp_headers', static function ( $h ) {
				unset( $h['X-Pingback'] );
				return $h;
			} );
			add_filter( 'bloginfo_url', static fn( $v, $show ) => 'pingback_url' === $show ? '' : $v, 10, 2 );
		}
		if ( 'off' === $xmlrpc ) {
			remove_action( 'wp_head', 'rsd_link' );
			add_filter( 'xmlrpc_enabled', '__return_false' );
		}
		if ( Config::get( 'hide_users' ) ) {
			add_action( 'parse_request', [ self::class, 'author' ], 1 );
			add_filter( 'rest_pre_dispatch', [ self::class, 'rest_users' ], 5, 3 );
			add_filter( 'wp_sitemaps_add_provider', static fn( $p, $name ) => 'users' === $name ? false : $p, 10, 2 );
			add_filter( 'oembed_response_data', static fn( $d ) => array_diff_key( (array) $d, [ 'author_name' => 1, 'author_url' => 1 ] ) );
		}
		if ( 'members' === Config::get( 'rest' ) ) {
			add_filter( 'rest_authentication_errors', [ self::class, 'rest' ], 200 );
		}
		if ( Config::get( 'decoy_robots' ) ) {
			add_filter( 'robots_txt', static fn( $t, $public ) => $public ? rtrim( (string) $t ) . "\nDisallow: " . rtrim( (string) wp_parse_url( home_url(), PHP_URL_PATH ), '/' ) . Config::robots_decoy() . "\n" : $t, 99, 2 );
		}
	}

	/** From the guard, for xmlrpc.php only. */
	public static function xmlrpc( Request $r ): void {
		$mode = Config::get( 'xmlrpc' );
		if ( 'off' === $mode ) {
			Guard::refuse( $r, Guard::own( 'XMLRPC', __( 'XML-RPC is switched off', 'alastor' ), 'access', '' ) );
		}
		if ( 'limited' === $mode && preg_match( '~<methodName>\s*system\.multicall\s*</methodName>~i', html_entity_decode( substr( $r->raw, 0, 4096 ), ENT_QUOTES | ENT_XML1 ) ) ) {
			Guard::refuse( $r, Guard::own( 'MULTICALL', __( 'Many XML-RPC calls in one request', 'alastor' ), 'access', 'system.multicall' ) );
		}
	}

	/** "?author=1" would redirect to an address with the login name. */
	public static function author( \WP $wp ): void {
		$author = $_GET['author'] ?? $_POST['author'] ?? null; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.NonceVerification.Missing -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		if ( is_scalar( $author ) && preg_match( '/^\s*-?\d/', (string) $author ) && ! is_admin() && ! is_user_logged_in() ) {
			unset( $wp->query_vars['author'] );
			$wp->query_vars['error'] = '404';
			remove_action( 'template_redirect', 'redirect_canonical' );
		}
	}

	public static function rest_users( mixed $result, \WP_REST_Server $server, \WP_REST_Request $q ): mixed {
		if ( null === $result && preg_match( '~^/wp/v2/users(?:/|$)~i', $q->get_route() ) && ! is_user_logged_in() && ! Jetpack::signed() ) {
			return new \WP_Error( 'rest_user_cannot_view', __( 'Sign in to see users.', 'alastor' ), [ 'status' => 401 ] );
		}
		return $result;
	}

	public static function rest( mixed $result ): mixed {
		if ( null !== $result && true !== $result || is_user_logged_in() || Jetpack::signed() ) {
			return $result;
		}
		$route = trim( (string) ( $GLOBALS['wp']->query_vars['rest_route'] ?? '' ), '/' );
		foreach ( (array) Config::get( 'rest_allow' ) as $open ) {
			$open = trim( (string) $open, '/' );
			if ( '' !== $open && ( $route === $open || str_starts_with( $route, $open . '/' ) ) ) {
				return $result;
			}
		}
		return new \WP_Error( 'alastor_rest_members', __( 'The REST API of this site is only for signed-in users.', 'alastor' ), [ 'status' => 401 ] );
	}
}
