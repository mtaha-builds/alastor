<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Live;

use Alastor\Core\ErrorLog;
use Alastor\Core\Ip;

defined( 'ABSPATH' ) || exit;

/**
 * Notes the current request when it is over, while the live view is on. No database query, no wait.
 */
final class Recorder {

	private static bool $ready   = false;
	private static bool $refused = false;
	private static bool $skip    = false;

	/** The firewall calls this too, before it refuses a request, because other modules have not started then. */
	public static function start( bool $refused = false ): void {
		self::$refused = self::$refused || $refused;
		if ( self::$ready || 'cli' === PHP_SAPI || null === State::get() ) {
			return;
		}
		self::$ready = true;
		// When the time is over, the first request deletes the records, also on a site without scheduled tasks.
		add_action( 'shutdown', State::on() ? [ self::class, 'note' ] : [ self::class, 'over' ], PHP_INT_MAX );
	}

	/** The view does not list its own answers. Called after the permission was checked, so nobody else can use it to hide. */
	public static function skip(): void {
		self::$skip = true;
	}

	/** @internal */
	public static function over(): void {
		try {
			did_action( 'plugins_loaded' ) && State::tidy();
		} catch ( \Throwable $e ) {
			ErrorLog::add( 'live view', $e );
		}
	}

	/** @internal */
	public static function note(): void {
		try {
			$file = State::file(); // Empty when the view was stopped during this request.
			if ( ! self::$skip && '' !== $file ) {
				( new Ring( $file ) )->add( self::line( (string) ( $_SERVER['REQUEST_URI'] ?? '' ) ) ); // phpcs:ignore
			}
		} catch ( \Throwable $e ) {
			ErrorLog::add( 'live view', $e );
		}
	}

	/** One line of the file. Only shortened values from Shape go in here. */
	public static function line( string $uri ): string {
		global $wpdb;
		$now            = microtime( true );
		[ $who, $name ] = Shape::client( (string) ( $_SERVER['HTTP_USER_AGENT'] ?? '' ), ! empty( $GLOBALS['current_user']->ID ) ); // phpcs:ignore
		$row = [
			't' => (int) ( $now * 1000 ),
			'm' => substr( (string) preg_replace( '/[^A-Z]/', '', strtoupper( (string) ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ), 0, 8 ), // phpcs:ignore
			's' => (int) http_response_code(),
			'd' => max( 0, (int) round( 1000 * ( $now - (float) ( $_SERVER['REQUEST_TIME_FLOAT'] ?? $now ) ) ) ), // phpcs:ignore
			'n' => (int) ( $wpdb->num_queries ?? 0 ),
			'k' => self::kind(),
			'w' => $who,
			'b' => $name,
			'a' => Shape::address( Ip::client() ),
			'x' => self::$refused ? 1 : 0,
			'q' => Shape::names( $uri ),
			'p' => '',
		];
		$left     = Ring::SIZE - 1 - strlen( (string) wp_json_encode( $row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) );
		if ( $left < 40 ) {
			$row['q'] = [];
			$left     = Ring::SIZE - 1 - strlen( (string) wp_json_encode( $row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) );
		}
		$path     = Shape::path( $uri );
		$row['p'] = strlen( $path ) > intdiv( $left, 2 ) ? mb_strcut( $path, 0, intdiv( $left, 2 ) - 3, 'UTF-8' ) . '…' : $path; // Half, because a quote or a backslash takes two places.
		return (string) wp_json_encode( $row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
	}

	private static function kind(): string {
		return match ( true ) {
			wp_doing_cron()                                        => 'cron',
			defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST          => 'xmlrpc',
			defined( 'REST_REQUEST' ) && REST_REQUEST              => 'rest',
			wp_doing_ajax()                                        => 'ajax',
			'wp-login.php' === ( $GLOBALS['pagenow'] ?? '' )       => 'login',
			is_admin()                                             => 'admin',
			default                                                => 'page',
		};
	}
}
