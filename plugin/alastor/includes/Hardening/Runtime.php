<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Hardening;

use Alastor\Core\Crypto;
use Alastor\Core\Host;
use Alastor\Core\Jetpack;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Protections that work through hooks while ALASTOR is active. Each one is a
 * switch in the settings, off by default, and ends at once when switched off.
 */
final class Runtime {

	/** Header name and value by switch. */
	public static function headers(): array {
		return [
			'header_nosniff'     => [ 'X-Content-Type-Options', 'nosniff' ],
			'header_frame'       => [ 'X-Frame-Options', 'SAMEORIGIN' ],
			'header_referrer'    => [ 'Referrer-Policy', 'strict-origin-when-cross-origin' ],
			'header_permissions' => [ 'Permissions-Policy', 'camera=(), microphone=(), geolocation=()' ],
			'header_hsts'        => [ 'Strict-Transport-Security', 'max-age=2592000' ],
		];
	}

	public static function boot(): void {
		$on = Settings::section( 'hardening' );

		if ( $on['xmlrpc'] ) {
			// Jetpack may have been connected after the switch was set. What it signed still comes in.
			if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST && ! Jetpack::signed() ) {
				status_header( 403 );
				header( 'Content-Type: text/plain; charset=utf-8' );
				exit( 'XML-RPC is switched off on this site.' );
			}
			add_filter( 'xmlrpc_enabled', '__return_false' );
			remove_action( 'wp_head', 'rsd_link' );
		}
		if ( $on['xmlrpc'] || $on['pingback'] ) {
			add_filter( 'wp_headers', static function ( $h ) {
				unset( $h['X-Pingback'] );
				return $h;
			} );
			add_filter( 'xmlrpc_methods', static function ( $m ) {
				unset( $m['pingback.ping'], $m['pingback.extensions.getPingbacks'] );
				return $m;
			} );
			add_filter( 'bloginfo_url', static fn( $v, $what ) => 'pingback_url' === $what ? '' : $v, 10, 2 );
		}
		if ( $on['version'] ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
			$hide = static function ( $src ) {
				$v = get_bloginfo( 'version' );
				return is_string( $src ) && ! is_admin() && str_contains( $src, 'ver=' . $v ) ? str_replace( 'ver=' . $v, 'ver=' . substr( Crypto::hmac( $v, 'asset-version' ), 0, 8 ), $src ) : $src;
			};
			add_filter( 'style_loader_src', $hide, 999 );
			add_filter( 'script_loader_src', $hide, 999 );
			add_filter( 'script_module_loader_src', $hide, 999 );
		}
		if ( $on['user_names'] ) {
			self::user_names();
		}
		if ( $on['app_passwords'] ) {
			add_filter( 'wp_is_application_passwords_available', '__return_false' );
		}
		$send = [ self::class, 'send' ];
		add_action( 'send_headers', $send );
		add_action( 'login_init', $send );
		add_action( 'admin_init', $send );
	}

	public static function send(): void {
		if ( headers_sent() ) {
			return;
		}
		$on   = Settings::section( 'hardening' );
		$have = array_map( static fn( $h ) => strtolower( trim( strtok( $h, ':' ) ) ), headers_list() );
		foreach ( self::headers() as $key => [ $name, $value ] ) {
			if ( ! empty( $on[ $key ] ) && ! in_array( strtolower( $name ), $have, true ) && ( 'header_hsts' !== $key || is_ssl() ) ) {
				header( "$name: $value" );
			}
		}
		if ( $on['powered_by'] ) {
			header_remove( 'X-Powered-By' );
		}
	}

	/** Visitors who are not signed in cannot list login names. */
	private static function user_names(): void {
		add_filter( 'rest_pre_dispatch', static function ( $result, $server, $request ) {
			if ( null === $result && ! is_user_logged_in() && ! Jetpack::signed() && preg_match( '~^/wp/v2/users(/|$)~i', $request->get_route() ) ) {
				return new \WP_Error( 'rest_user_cannot_view', __( 'Sign in to see users.', 'alastor' ), [ 'status' => 401 ] );
			}
			return $result;
		}, 10, 3 );
		add_action( 'template_redirect', static function () {
			if ( ! is_user_logged_in() && isset( $_GET['author'] ) && is_author() ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
				global $wp_query;
				remove_action( 'template_redirect', 'redirect_canonical' );
				$wp_query->set_404();
				status_header( 404 );
				nocache_headers();
				Host::no_cache();
			}
		}, 0 );
		add_filter( 'oembed_response_data', static function ( $data ) {
			unset( $data['author_url'] );
			return $data;
		} );
		add_filter( 'wp_sitemaps_add_provider', static fn( $provider, $name ) => 'users' === $name ? false : $provider, 10, 2 );
	}
}
