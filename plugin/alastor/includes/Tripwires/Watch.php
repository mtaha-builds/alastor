<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Tripwires;

use Alastor\Core\Redact;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The hooks that notice somebody touching a decoy. A normal page view costs one
 * look into settings that are loaded anyway and one short text comparison.
 */
final class Watch {

	/** During a test in this request: collects what would have been reported. */
	public static ?array $trial = null;

	public static function hooks(): void {
		$on = Settings::section( 'tripwires' );
		if ( $on['names_on'] ) {
			add_action( 'wp_login_failed', [ self::class, 'login' ], 20 );
			add_action( 'application_password_failed_authentication', static function (): void {
				static $once = false; // WordPress can ask twice in one request.
				if ( ! $once && ! defined( 'XMLRPC_REQUEST' ) ) { // There, wp_login_failed follows.
					$once = true;
					self::login( (string) wp_unslash( $_SERVER['PHP_AUTH_USER'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
				}
			} );
		}
		$file = Decoys::state( 'file' );
		if ( $file && $on['file_on'] && self::asks_for( $file['dir'] ) ) {
			add_action( 'init', [ self::class, 'file_read' ], 1 );
		}
		$setting = Decoys::state( 'setting' );
		if ( $setting && $on['setting_on'] ) {
			foreach ( [ 'update_option_', 'delete_option_' ] as $hook ) {
				add_action( $hook . $setting['name'], static function (): void {
					if ( ! Decoys::$own ) {
						Decoys::check_one( 'setting', true );
					}
				} );
			}
			if ( 'cli' !== PHP_SAPI && ( 'GET' !== ( $_SERVER['REQUEST_METHOD'] ?? 'GET' ) || self::shaped( self::outer() ) ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
				add_action( 'init', [ self::class, 'submitted' ], 1 );
			}
		}
	}

	/** A failed sign-in. A name that has an account now is no decoy. */
	public static function login( $name ): void {
		$name = self::name( (string) $name );
		if ( '' === $name || ! in_array( $name, (array) Settings::get( 'tripwires.names', [] ), true ) || get_user_by( 'login', $name ) || get_user_by( 'email', $name ) ) {
			return;
		}
		if ( null !== self::$trial ) {
			self::$trial[] = $name;
			return;
		}
		Hits::record( 'username', $name );
	}

	public static function name( string $name ): string {
		return mb_strtolower( trim( mb_substr( mb_scrub( $name, 'UTF-8' ), 0, 200 ) ) );
	}

	private static function asks_for( string $dir ): bool {
		return str_contains( rawurldecode( (string) ( $_SERVER['REQUEST_URI'] ?? '' ) ), '/' . $dir ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
	}

	/** The decoy file or its folder was asked for over the web. */
	public static function file_read(): void {
		$s = Decoys::state( 'file' );
		if ( ! $s ) {
			return;
		}
		$path = (string) wp_parse_url( rawurldecode( strtok( (string) ( $_SERVER['REQUEST_URI'] ?? '' ), '?' ) ), PHP_URL_PATH ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$base = rawurldecode( (string) wp_parse_url( content_url( $s['dir'] ), PHP_URL_PATH ) );
		if ( $path !== $base && ! str_starts_with( $path, $base . '/' ) ) {
			return;
		}
		if ( ! Trial::noticed( 'file' ) && ! Hits::is_admin() ) {
			Hits::record( 'file_read', Decoys::rel( $s ), [ 'address' => Redact::text( substr( $path, 0, 200 ) ) ] );
		}
		\Alastor\Core\Host::no_cache(); // A kept copy would answer the next visit unnoticed.
		nocache_headers();
		wp_die( esc_html__( 'Page not found.', 'alastor' ), esc_html__( 'Page not found', 'alastor' ), [ 'response' => 404 ] );
	}

	/** The parts of a request that are there without a form: address and sign-in headers. */
	private static function outer(): string {
		$text = '';
		foreach ( [ 'REQUEST_URI', 'HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION', 'PHP_AUTH_USER', 'PHP_AUTH_PW', 'HTTP_X_API_KEY' ] as $key ) {
			$text .= isset( $_SERVER[ $key ] ) && is_string( $_SERVER[ $key ] ) ? substr( $_SERVER[ $key ], 0, 8000 ) . "\n" : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		}
		return $text;
	}

	private static function shaped( string $text ): bool {
		return str_contains( $text, '_' ) && 1 === preg_match( Decoys::VALUE, $text );
	}

	/** Looks for the value of the decoy setting in what a visitor sent. Administrators are left out: the page "All settings" of WordPress sends every value. */
	public static function submitted(): void {
		$s = Decoys::state( 'setting' );
		if ( ! $s ) {
			return;
		}
		$text = self::outer() . rawurldecode( substr( (string) ( $_SERVER['REQUEST_URI'] ?? '' ), 0, 8000 ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$left = 300;
		$walk = static function ( $value ) use ( &$walk, &$text, &$left ): void {
			if ( $left-- <= 0 ) {
				return;
			}
			if ( is_array( $value ) ) {
				array_map( $walk, $value );
			} elseif ( is_string( $value ) && strlen( $value ) >= 43 ) {
				$text .= "\n" . substr( $value, 0, 8000 );
			}
		};
		$walk( $_POST ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Only compared, never stored.
		if ( ! $_POST && (int) ( $_SERVER['CONTENT_LENGTH'] ?? 0 ) < 262144 ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			$text .= "\n" . file_get_contents( 'php://input', false, null, 0, 65536 );
		}
		if ( ! str_contains( $text, '_' ) || ! preg_match_all( Decoys::VALUE, $text, $m ) ) {
			return;
		}
		foreach ( array_slice( array_unique( $m[0] ), 0, 50 ) as $value ) {
			if ( hash_equals( $s['sha256'], hash( 'sha256', $value ) ) ) {
				if ( ! Trial::noticed( 'setting' ) && ! Hits::is_admin() ) {
					Hits::record( 'setting_used', $s['name'], [ 'address' => Redact::text( str_replace( $value, Redact::MARK, substr( rawurldecode( (string) ( $_SERVER['REQUEST_URI'] ?? '' ) ), 0, 200 ) ) ), 'method' => sanitize_key( (string) ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
				}
				return;
			}
		}
	}
}
