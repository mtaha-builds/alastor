<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Login;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Host;
use Alastor\Core\Recovery;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Moves the login page to an address of the owner's choice. This keeps simple
 * bots away; it is not a replacement for limits and two-step login.
 */
final class Address {

	private const RESERVED = [ 'login', 'admin', 'dashboard', 'wp-admin', 'wp-login', 'wp-login.php', 'wp-json', 'wp-content', 'wp-includes', 'feed', 'embed', 'page', 'comments', 'search', 'author', 'category', 'tag', 'sitemap', 'robots', 'index' ];
	private static bool $here = false;

	public static function hooks(): void {
		$slug = self::slug();
		if ( '' === $slug ) {
			return;
		}
		$path       = trim( (string) wp_parse_url( (string) ( $_SERVER['REQUEST_URI'] ?? '' ), PHP_URL_PATH ), '/' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$home       = trim( (string) wp_parse_url( home_url(), PHP_URL_PATH ), '/' );
		self::$here = trim( '' === $home ? $slug : $home . '/' . $slug, '/' ) === rawurldecode( $path );
		if ( self::$here ) {
			Host::no_cache(); // Page caches know only wp-login.php as a page they must not keep.
			$GLOBALS['pagenow'] = 'wp-login.php'; // phpcs:ignore -- this request is the login page.
		}
		add_filter( 'site_url', [ self::class, 'rewrite' ], 100 );
		add_filter( 'network_site_url', [ self::class, 'rewrite' ], 100 );
		add_filter( 'wp_redirect', [ self::class, 'rewrite' ], 100 );
		remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 ); // It would reveal the address at /login.
		add_action( 'init', static fn() => remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 ) );
		add_action( 'wp_loaded', [ self::class, 'serve' ], 1 );
	}

	/** Empty when the address cannot work, for example without readable links. */
	public static function slug(): string {
		$slug = '' !== (string) get_option( 'permalink_structure' ) ? (string) Settings::get( 'login.slug', '' ) : '';
		return '' !== $slug && Host::keeps_login_address() ? '' : $slug; // Set before the site moved to such a host: its sign-in would end at "not found".
	}

	public static function url(): string {
		return '' === self::slug() ? '' : home_url( user_trailingslashit( self::slug() ) );
	}

	/** @throws \InvalidArgumentException When the address cannot be used. */
	public static function clean( string $slug, string $old ): string {
		$slug = strtolower( trim( $slug, " /\t\n" ) );
		if ( '' === $slug || $slug === $old ) {
			return $slug;
		}
		if ( Host::keeps_login_address() ) {
			throw new \InvalidArgumentException( Host::no_slug() );
		}
		if ( ! preg_match( '/^[a-z0-9][a-z0-9-]{3,39}$/', $slug ) || in_array( $slug, self::RESERVED, true ) ) {
			throw new \InvalidArgumentException( __( 'The login address needs 4 to 40 letters, digits or dashes, and cannot be a common one such as "login".', 'alastor' ) );
		}
		if ( '' === (string) get_option( 'permalink_structure' ) ) {
			throw new \InvalidArgumentException( __( 'A login address needs readable links. Choose any option other than "Plain" under Settings, Permalinks first.', 'alastor' ) );
		}
		if ( is_multisite() ) {
			throw new \InvalidArgumentException( __( 'The login address cannot be changed in a network of sites.', 'alastor' ) );
		}
		if ( get_page_by_path( $slug, OBJECT, array_values( get_post_types( [ 'public' => true ] ) ) ) || file_exists( ABSPATH . $slug ) ) {
			throw new \InvalidArgumentException( __( 'A page or folder already uses this address.', 'alastor' ) );
		}
		return $slug;
	}

	public static function rewrite( $url ) {
		if ( ! is_string( $url ) || ! preg_match( '#^([^?\#]*)/wp-login\.php(\?[^\#]*)?(\#.*)?$#', $url, $m ) || str_contains( $m[2] ?? '', 'action=postpass' ) ) {
			return $url; // The form of password-protected posts is public and must not reveal the address.
		}
		if ( '' !== $m[1] && ! str_contains( $m[1], (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) && ! str_starts_with( $m[1], '/' ) ) {
			return $url;
		}
		return set_url_scheme( self::url(), is_ssl() || str_starts_with( $url, 'https:' ) ? 'https' : 'http' ) . ( $m[2] ?? '' ) . ( $m[3] ?? '' );
	}

	public static function serve(): void {
		if ( self::$here ) {
			Host::no_cache(); // Page caches know only wp-login.php as a page they must not keep.
			global $error, $interim_login, $action, $user_login, $user, $errors, $wp_error, $redirect_to; // phpcs:ignore -- wp-login.php expects to run in the global scope.
			require_once ABSPATH . 'wp-login.php';
			exit;
		}
		if ( is_user_logged_in() || Recovery::bypass() || wp_doing_ajax() || wp_doing_cron() || 'cli' === PHP_SAPI ) {
			return;
		}
		$page   = (string) ( $GLOBALS['pagenow'] ?? '' );
		$action = sanitize_key( (string) ( $_REQUEST['action'] ?? '' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
		if ( ( 'wp-login.php' === $page && 'postpass' !== $action ) || ( is_admin() && ! in_array( $page, [ 'admin-post.php', 'admin-ajax.php' ], true ) ) ) {
			nocache_headers();
			Host::no_cache();
			wp_die( esc_html__( 'Page not found.', 'alastor' ), esc_html__( 'Page not found', 'alastor' ), [ 'response' => 404 ] );
		}
	}
}
