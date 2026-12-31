<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Exposure;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Db;
use Alastor\Core\Settings;
use Alastor\Hardening\Probe;

defined( 'ABSPATH' ) || exit;

/**
 * Content-Security-Policy in report-only mode. Browsers block nothing; they
 * report what a policy would have blocked.
 */
final class Csp {

	private const NAMES = [ 'default-src', 'script-src', 'style-src', 'img-src', 'font-src', 'connect-src', 'media-src', 'frame-src', 'worker-src', 'manifest-src', 'object-src', 'base-uri', 'form-action', 'frame-ancestors' ];
	private const ROWS  = 300;
	private const RATE  = 60;

	public static function boot(): void {
		if ( ! Settings::get( 'exposure.csp_on' ) ) {
			return;
		}
		add_action( 'send_headers', static function () {
			$policy = self::line( (string) Settings::get( 'exposure.csp_policy', '' ) );
			if ( '' !== $policy && ! headers_sent() ) {
				header( 'Content-Security-Policy-Report-Only: ' . $policy . '; report-uri ' . rest_url( 'alastor/v1/csp-report' ) );
			}
		} );
	}

	/** One directive per line, unknown ones refused. Throws with a message for the user. */
	public static function clean( string $text ): string {
		$out = [];
		foreach ( preg_split( '/[;\r\n]+/', $text ) as $line ) {
			$parts = preg_split( '/\s+/', trim( $line ), -1, PREG_SPLIT_NO_EMPTY );
			if ( ! $parts ) {
				continue;
			}
			$name = strtolower( array_shift( $parts ) );
			if ( ! in_array( $name, self::NAMES, true ) ) {
				/* translators: %s: name of a directive. */
				throw new \InvalidArgumentException( sprintf( __( '"%s" is not a directive ALASTOR knows.', 'alastor' ), mb_substr( $name, 0, 60 ) ) );
			}
			foreach ( $parts as $p ) {
				if ( ! preg_match( "~^(?:'(?:self|none|unsafe-inline|unsafe-eval|strict-dynamic|wasm-unsafe-eval|unsafe-hashes|sha(?:256|384|512)-[A-Za-z0-9+/=]+)'|\*|(?:https?|data|blob|wss?|mediastream|filesystem):|(?:(?:https?|wss?)://)?(?:\*\.)?[A-Za-z0-9.-]+(?::(?:\d+|\*))?(?:/[^\s;,']*)?)$~", $p ) ) {
					/* translators: %s: part of a policy. */
					throw new \InvalidArgumentException( sprintf( __( '"%s" is not a valid source.', 'alastor' ), mb_substr( $p, 0, 80 ) ) );
				}
			}
			$out[ $name ] = array_values( array_unique( array_merge( $out[ $name ] ?? [], $parts ) ) );
		}
		return implode( "\n", array_map( static fn( $n, $p ) => trim( $n . ' ' . implode( ' ', $p ) ), array_keys( $out ), $out ) );
	}

	public static function line( string $policy ): string {
		return implode( '; ', array_filter( array_map( 'trim', preg_split( '/\R/', $policy ) ) ) );
	}

	/** Builds a policy from what the home page and the newest entries load now. */
	public static function suggest(): array|\WP_Error {
		$urls = [ home_url( '/' ) ];
		foreach ( get_posts( [ 'post_type' => [ 'page', 'post' ], 'numberposts' => 3, 'post_status' => 'publish', 'has_password' => false ] ) as $p ) {
			$urls[] = (string) get_permalink( $p );
		}
		$seen = [];
		$read = [];
		foreach ( array_unique( $urls ) as $url ) {
			$r = Probe::get( $url, [ 'max' => 900000 ] );
			if ( 200 === $r['status'] ) {
				$read[] = $url;
				$seen   = array_merge_recursive( $seen, self::sources( $r['body'] ) );
			}
		}
		if ( ! $read ) {
			return new \WP_Error( 'alastor_csp_blind', __( 'The site could not open its own pages, so there is nothing to build from.', 'alastor' ), [ 'status' => 502 ] );
		}
		return [ 'policy' => self::build( $seen ), 'pages' => $read ];
	}

	/** Directive => outside hosts and keywords in the markup. */
	public static function sources( string $html ): array {
		$out = [];
		$add = static function ( string $name, string $url ) use ( &$out ) {
			$url = html_entity_decode( trim( $url ) );
			if ( preg_match( '~^(data|blob):~i', $url, $m ) ) {
				$out[ $name ][] = strtolower( $m[1] ) . ':';
			} elseif ( preg_match( '~^(?:https?:)?//([a-z0-9.-]+(?::\d+)?)~i', $url, $m ) ) {
				$own = wp_parse_url( home_url() );
				if ( strtolower( $m[1] ) !== strtolower( $own['host'] . ( isset( $own['port'] ) ? ':' . $own['port'] : '' ) ) ) {
					$out[ $name ][] = strtolower( $m[1] );
				}
			}
		};
		$tags = new \WP_HTML_Tag_Processor( $html );
		while ( $tags->next_tag() ) {
			$tag = $tags->get_tag();
			$src = $tags->get_attribute( 'src' );
			if ( null !== $tags->get_attribute( 'style' ) || 'STYLE' === $tag ) {
				$out['style-src'][] = "'unsafe-inline'";
			}
			switch ( $tag ) {
				case 'SCRIPT':
					is_string( $src ) ? $add( 'script-src', $src ) : $out['script-src'][] = "'unsafe-inline'";
					break;
				case 'LINK':
					$rel = strtolower( (string) $tags->get_attribute( 'rel' ) );
					if ( str_contains( $rel, 'stylesheet' ) ) {
						$add( 'style-src', (string) $tags->get_attribute( 'href' ) );
						if ( str_contains( (string) $tags->get_attribute( 'href' ), 'fonts.googleapis.com' ) ) {
							$out['font-src'][] = 'fonts.gstatic.com';
						}
					} elseif ( str_contains( $rel, 'icon' ) ) {
						$add( 'img-src', (string) $tags->get_attribute( 'href' ) );
					}
					break;
				case 'IMG':
				case 'SOURCE':
					foreach ( array_merge( [ (string) $src ], preg_split( '/\s*,\s+/', (string) $tags->get_attribute( 'srcset' ) ) ) as $u ) {
						$add( 'img-src', (string) strtok( $u . ' ', ' ' ) );
					}
					break;
				case 'IFRAME':
					$add( 'frame-src', (string) ( is_string( $src ) ? $src : $tags->get_attribute( 'data-src' ) ) );
					break;
				case 'VIDEO':
				case 'AUDIO':
					$add( 'media-src', (string) $src );
					break;
				case 'FORM':
					$add( 'form-action', (string) $tags->get_attribute( 'action' ) );
					break;
			}
		}
		if ( preg_match_all( '~url\(\s*["\']?((?:https?:)?//[^"\')\s]+|data:)[^)]*\)~i', $html, $m ) ) {
			foreach ( $m[1] as $u ) {
				$add( preg_match( '/\.(woff2?|ttf|otf|eot)(\?|$)/i', $u ) ? 'font-src' : 'img-src', $u );
			}
		}
		return array_map( static fn( $l ) => array_values( array_unique( $l ) ), $out );
	}

	public static function build( array $seen ): string {
		$lines = [ "default-src 'self'" ];
		foreach ( [ 'script-src', 'style-src', 'img-src', 'font-src', 'connect-src', 'media-src', 'frame-src', 'form-action' ] as $name ) {
			$list = array_unique( $seen[ $name ] ?? [] );
			sort( $list );
			$lines[] = $name . " 'self'" . ( $list ? ' ' . implode( ' ', $list ) : '' );
		}
		return self::clean( implode( "\n", array_merge( $lines, [ "object-src 'none'", "base-uri 'self'", "frame-ancestors 'self'" ] ) ) );
	}

	/** Open to everyone, because browsers of visitors send it. Small, limited, and stored without any address of a person. */
	public static function receive( \WP_REST_Request $q ): \WP_REST_Response {
		global $wpdb;
		$done = new \WP_REST_Response( null, 204 );
		$body = (string) $q->get_body();
		if ( ! Settings::get( 'exposure.csp_on' ) || '' === $body || strlen( $body ) > 16384 ) {
			return $done;
		}
		$rate = 'alastor_csp_' . (int) ( time() / MINUTE_IN_SECONDS );
		$n    = (int) get_transient( $rate );
		if ( $n >= self::RATE ) {
			return $done;
		}
		set_transient( $rate, $n + 1, 2 * MINUTE_IN_SECONDS );
		$d = json_decode( $body, true, 8 );
		$r = is_array( $d ) ? ( $d['csp-report'] ?? $d[0]['body'] ?? null ) : null;
		if ( ! is_array( $r ) ) {
			return $done;
		}
		$text = static fn( $v ) => is_string( $v ) ? $v : '';
		$name = strtolower( (string) strtok( $text( $r['effective-directive'] ?? $r['violated-directive'] ?? $r['effectiveDirective'] ?? '' ) . ' ', ' ' ) );
		$name = (string) preg_replace( '/-(elem|attr)$/', '', $name );
		$page = $text( $r['document-uri'] ?? $r['documentURL'] ?? '' );
		if ( ! in_array( $name, self::NAMES, true ) || ! Probe::own( $page ) ) {
			return $done;
		}
		$blocked = $text( $r['blocked-uri'] ?? $r['blockedURL'] ?? '' );
		$host    = (string) wp_parse_url( $blocked, PHP_URL_HOST );
		$source  = match ( true ) {
			'' !== $host                                                   => strtolower( $host ),
			in_array( $blocked, [ 'inline', 'eval', 'wasm-eval' ], true )  => "'unsafe-" . ( 'inline' === $blocked ? 'inline' : 'eval' ) . "'",
			(bool) preg_match( '/^(data|blob)\b/', $blocked, $m )          => $m[1] . ':',
			default                                                        => '',
		};
		if ( '' === $source || strlen( $source ) > 190 || ! preg_match( "/^[a-z0-9.:'-]+$/", $source ) ) {
			return $done;
		}
		$table = Db::table( 'csp' );
		$hash  = md5( $name . '|' . $source );
		$path  = Db::text( (string) wp_parse_url( $page, PHP_URL_PATH ), 190 );
		if ( ! $wpdb->query( $wpdb->prepare( "UPDATE $table SET hits = hits + 1, last_at = %d, page = %s WHERE hash = %s", time(), $path, $hash ) ) // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			&& (int) $wpdb->get_var( "SELECT COUNT(*) FROM $table" ) < self::ROWS ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO $table (hash, directive, source, page, hits, first_at, last_at) VALUES (%s,%s,%s,%s,1,%d,%d)", $hash, $name, $source, $path, time(), time() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
		return $done;
	}

	public static function reports(): array {
		global $wpdb;
		$rows = (array) $wpdb->get_results( 'SELECT id, directive, source, page, hits, first_at, last_at FROM ' . Db::table( 'csp' ) . ' ORDER BY hits DESC, id DESC LIMIT ' . self::ROWS, ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$have = [];
		foreach ( preg_split( '/\R/', (string) Settings::get( 'exposure.csp_policy', '' ) ) as $line ) {
			$p                 = explode( ' ', $line );
			$have[ $p[0] ]     = array_slice( $p, 1 );
		}
		return array_map( static fn( $r ) => [ 'id' => (int) $r['id'], 'hits' => (int) $r['hits'], 'first_at' => (int) $r['first_at'], 'last_at' => (int) $r['last_at'], 'allowed' => in_array( $r['source'], $have[ $r['directive'] ] ?? $have['default-src'] ?? [], true ) ] + $r, $rows );
	}

	/** Adds one reported source to the policy. */
	public static function allow( int $id ): array|\WP_Error {
		global $wpdb;
		$r = $wpdb->get_row( $wpdb->prepare( 'SELECT directive, source FROM ' . Db::table( 'csp' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( ! $r ) {
			return new \WP_Error( 'alastor_not_found', __( 'This report no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		$policy = (string) Settings::get( 'exposure.csp_policy', '' );
		if ( preg_match( '/^' . preg_quote( $r['directive'], '/' ) . '\b.*$/m', $policy, $m ) ) {
			$new    = trim( str_replace( "'none'", '', $m[0] ) ) . ' ' . $r['source'];
			$policy = str_replace( $m[0], $new, $policy );
		} else {
			$base   = preg_match( '/^default-src\s+(.*)$/m', $policy, $m ) ? $m[1] : "'self'";
			$policy = trim( $policy . "\n" . $r['directive'] . ' ' . $base . ' ' . $r['source'] );
		}
		Settings::update( 'exposure', [ 'csp_policy' => $policy ] );
		return [ 'policy' => Settings::get( 'exposure.csp_policy' ), 'reports' => self::reports() ];
	}

	public static function clear(): array {
		global $wpdb;
		$wpdb->query( 'DELETE FROM ' . Db::table( 'csp' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [ 'reports' => [] ];
	}
}
