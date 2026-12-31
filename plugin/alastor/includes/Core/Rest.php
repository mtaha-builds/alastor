<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

defined( 'ABSPATH' ) || exit;

/**
 * Registers routes under alastor/v1. Every route needs the alastor_manage
 * capability and a valid REST nonce.
 */
final class Rest {

	public const NS = 'alastor/v1';
	private const TTL = 10 * MINUTE_IN_SECONDS;

	public function get( string $path, callable $callback, array $args = [] ): void {
		$this->add( 'GET', $path, $callback, $args );
	}

	public function post( string $path, callable $callback, array $args = [] ): void {
		$this->add( 'POST', $path, $callback, $args );
	}

	public function put( string $path, callable $callback, array $args = [] ): void {
		$this->add( 'PUT', $path, $callback, $args );
	}

	public function delete( string $path, callable $callback, array $args = [] ): void {
		$this->add( 'DELETE', $path, $callback, $args );
	}

	/**
	 * A disruptive action. POST {path}/preview returns { preview, token, expires_at }; POST {path} with that token runs it.
	 *
	 * @param callable $preview fn( \WP_REST_Request ): array|\WP_Error with summary, changes, reversible, warnings. An optional
	 *                          "state" string is compared again before the run, so a changed target is refused.
	 * @param callable $run     fn( \WP_REST_Request ): array|\WP_Error
	 */
	public function confirmed( string $path, callable $preview, callable $run, array $args = [] ): void {
		$this->add( 'POST', $path . '/preview', static function ( \WP_REST_Request $q ) use ( $path, $preview ) {
			$shown = Findings::normal_preview( $preview( $q ) );
			if ( is_wp_error( $shown ) ) {
				return $shown;
			}
			$token = bin2hex( random_bytes( 24 ) );
			set_transient( 'alastor_ct_' . hash( 'sha256', $token ), [
				'user'  => get_current_user_id(),
				'for'   => self::binding( $path, $q ),
				'state' => isset( $shown['state'] ) ? (string) $shown['state'] : null,
				'until' => time() + self::TTL,
			], self::TTL );
			unset( $shown['state'] );
			return [ 'preview' => $shown, 'token' => $token, 'expires_at' => time() + self::TTL ];
		}, $args );

		$this->add( 'POST', $path, static function ( \WP_REST_Request $q ) use ( $path, $preview, $run ) {
			$key  = 'alastor_ct_' . hash( 'sha256', (string) $q->get_param( 'token' ) );
			$data = get_transient( $key );
			$fits = is_array( $data ) && get_current_user_id() === $data['user'] && $data['until'] >= time() && hash_equals( $data['for'], self::binding( $path, $q ) );
			// Deleting tells which of two equal requests was first.
			if ( ! $fits || ! delete_transient( $key ) ) {
				return new \WP_Error( 'alastor_confirm', __( 'The confirmation is missing, was used already or has expired. Open the preview again.', 'alastor' ), [ 'status' => 409 ] );
			}
			if ( null !== $data['state'] ) {
				$again = $preview( $q );
				if ( is_wp_error( $again ) ) {
					return $again;
				}
				if ( (string) ( $again['state'] ?? '' ) !== $data['state'] ) {
					return new \WP_Error( 'alastor_changed', __( 'Something changed since the preview. Open the preview again.', 'alastor' ), [ 'status' => 409 ] );
				}
			}
			return $run( $q );
		}, $args + [ 'token' => [ 'type' => 'string', 'required' => true ] ] );
	}

	/** Sends a file to the browser instead of JSON. Return the result from the callback. */
	public static function file( string $name, string $content, string $mime = "text/plain; charset=utf-8" ): \WP_REST_Response {
		$name     = sanitize_file_name( $name );
		$response = new \WP_REST_Response( null, 200, [
			"Content-Type"           => $mime,
			"Content-Disposition"    => "attachment; filename=\"$name\"",
			"X-Content-Type-Options" => "nosniff",
			"Cache-Control"          => "no-store",
		] );
		add_filter( "rest_pre_serve_request", static function ( $served, $result ) use ( $response, $content ) {
			if ( $served || $result->get_headers()["Content-Disposition"] !== $response->get_headers()["Content-Disposition"] ) {
				return $served;
			}
			echo $content; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- a download, not a page.
			return true;
		}, 10, 2 );
		return $response;
	}

	/** Rows as CSV text. Cells that a spreadsheet would run as a formula are made plain. */
	public static function csv( array $rows ): string {
		$out = fopen( "php://temp", "r+" );
		foreach ( $rows as $row ) {
			fputcsv( $out, array_map( static function ( $v ) {
				$v = is_scalar( $v ) || null === $v ? (string) $v : (string) wp_json_encode( $v, JSON_UNESCAPED_SLASHES );
				return preg_match( "/^[=+\-@\t\r]/", $v ) && ! is_numeric( $v ) ? "\x27" . $v : $v;
			}, $row ), ",", "\"", "" );
		}
		rewind( $out );
		$text = (string) stream_get_contents( $out );
		fclose( $out );
		return "\xEF\xBB\xBF" . $text;
	}

	/** Permission check of every route. */
	public static function allowed( \WP_REST_Request $q ): bool|\WP_Error {
		if ( ! current_user_can( Plugin::CAP ) ) {
			return new \WP_Error( 'alastor_forbidden', __( 'You do not have permission to manage ALASTOR.', 'alastor' ), [ 'status' => is_user_logged_in() ? 403 : 401 ] );
		}
		if ( ! wp_verify_nonce( (string) ( $q->get_header( 'X-WP-Nonce' ) ?? $q->get_param( '_wpnonce' ) ), 'wp_rest' ) ) {
			return new \WP_Error( 'alastor_nonce', __( 'Your session has expired. Reload the page.', 'alastor' ), [ 'status' => 403 ] );
		}
		return true;
	}

	/** "{id}" stands for a number and any other "{name}" for letters, digits, dot, dash and underscore. */
	private function add( string $method, string $path, callable $callback, array $args ): void {
		$route = (string) preg_replace_callback( '/\{([a-z_]+)\}/', static fn( $m ) => '(?P<' . $m[1] . '>' . ( 'id' === $m[1] || str_ends_with( $m[1], '_id' ) ? '\d+' : '[A-Za-z0-9._-]+' ) . ')', $path );
		$args  = array_map( static fn( $a ) => is_string( $a ) ? [ 'type' => $a ] : $a, $args );
		register_rest_route( self::NS, $route, [
			'methods'             => $method,
			'permission_callback' => [ self::class, 'allowed' ],
			'args'                => $args,
			'callback'            => static function ( \WP_REST_Request $q ) use ( $callback, $path ) {
				try {
					$result = $callback( $q );
				} catch ( \InvalidArgumentException $e ) {
					$result = new \WP_Error( 'alastor_invalid', $e->getMessage(), [ 'status' => 400 ] );
				} catch ( \Throwable $e ) {
					ErrorLog::add( 'rest ' . $path, $e );
					$result = new \WP_Error( 'alastor_internal', __( 'ALASTOR could not finish this request. The cause is listed in Diagnostics.', 'alastor' ), [ 'status' => 500 ] );
				}
				if ( is_wp_error( $result ) ) {
					$data = $result->get_error_data();
					if ( ! is_array( $data ) || ! isset( $data['status'] ) ) {
						$result->add_data( ( is_array( $data ) ? $data : [] ) + [ 'status' => 400 ] );
					}
				}
				return $result;
			},
		] );
	}

	private static function binding( string $path, \WP_REST_Request $q ): string {
		$args = array_diff_key( $q->get_params(), array_flip( [ 'token', 'reason', '_locale', '_wpnonce', 'rest_route', '_method' ] ) );
		self::sort( $args );
		return Crypto::hmac( $path . "\n" . wp_json_encode( [ $args, $q->get_url_params() ] ), 'confirm' );
	}

	private static function sort( array &$a ): void {
		foreach ( $a as &$v ) {
			if ( is_array( $v ) ) {
				self::sort( $v );
			}
		}
		if ( ! array_is_list( $a ) ) {
			ksort( $a );
		}
	}
}
