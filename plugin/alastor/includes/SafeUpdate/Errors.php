<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SafeUpdate;

use Alastor\Core\Db;
use Alastor\Core\Paths;
use Alastor\Core\Redact;

defined( 'ABSPATH' ) || exit;

/**
 * Notes errors that stop PHP, for a few days after an update. Outside that time nothing of this runs.
 */
final class Errors {

	/** Until when, as Unix time. OnDemand reads it together with other small settings. */
	public const WATCH = 'alastor_safe_update_watch';

	private const LIST = 'alastor_safe_update_errors';
	private const DAYS = 3;
	private const MAX  = 20;

	private static bool $started = false;

	/** From now on, for three days. */
	public static function watch(): void {
		update_option( self::WATCH, time() + self::DAYS * DAY_IN_SECONDS, true );
		self::start();
	}

	/** Called when ALASTOR is loaded, so that an error in the next plugin is seen as well. */
	public static function start(): void {
		if ( ! self::$started && (int) get_option( self::WATCH ) > time() ) {
			self::$started = true;
			register_shutdown_function( [ self::class, 'seen' ] );
		}
	}

	public static function stop(): void {
		if ( (int) get_option( self::WATCH ) <= time() ) {
			delete_option( self::WATCH );
			delete_option( self::LIST );
		}
	}

	/** @internal Runs at the very end of a request. */
	public static function seen( ?array $error = null ): void {
		$e = $error ?? error_get_last();
		if ( ! $e || ! in_array( $e['type'], [ E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR ], true ) || ( function_exists( 'wp_is_maintenance_mode' ) && wp_is_maintenance_mode() ) ) {
			return;
		}
		try {
			$file = Paths::rel( (string) $e['file'] );
			$text = Db::text( Redact::text( Redact::paths( (string) strtok( (string) $e['message'], "\n" ) ) ), 300 );
			$key  = md5( $file . $e['line'] . $text );
			$list = self::all();
			$old  = $list[ $key ] ?? null;
			if ( $old && time() - $old['last'] < MINUTE_IN_SECONDS ) {
				return; // A busy page must not write on every view.
			}
			unset( $list[ $key ] );
			$path         = 'cli' === PHP_SAPI ? '' : (string) strtok( (string) ( $_SERVER['REQUEST_URI'] ?? '' ), '?' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Kept as text, cleaned in the next line. The query is left out: it can hold secrets.
			$list[ $key ] = [ 'text' => $text, 'file' => $file, 'line' => (int) $e['line'], 'n' => ( $old['n'] ?? 0 ) + 1, 'first' => $old['first'] ?? time(), 'last' => time(), 'page' => Db::text( Redact::text( sanitize_text_field( $path ) ), 190 ) ];
			update_option( self::LIST, array_slice( $list, -self::MAX, null, true ), false );
		} catch ( \Throwable ) {
			return; // The page is lost already. Nothing here may make it worse.
		}
	}

	private static function all(): array {
		wp_cache_delete( self::LIST, 'options' ); // Another request may have written it: the page that a check has just opened.
		return array_filter( (array) get_option( self::LIST, [] ), 'is_array' );
	}

	/** Errors seen at or after a time, newest first. */
	public static function since( int $at ): array {
		return array_values( array_reverse( array_filter( self::all(), static fn( $e ) => $e['last'] >= $at ) ) );
	}
}
