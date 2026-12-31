<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * The last 50 internal errors, for Diagnostics.
 */
final class ErrorLog {

	private const OPTION = 'alastor_errors';

	public static function add( string $where, \Throwable|string $error ): void {
		$text = $error instanceof \Throwable
			? get_class( $error ) . ': ' . $error->getMessage() . ' (' . basename( $error->getFile() ) . ':' . $error->getLine() . ')'
			: $error;
		$text = Db::text( Redact::text( Redact::paths( $text ) ), 600 );
		$list = self::all();
		$key  = md5( $where . $text );
		$old  = $list[ $key ] ?? null;
		if ( $old && time() - $old['last_at'] < 60 ) {
			return; // Do not write to the database for the same error on every request.
		}
		unset( $list[ $key ] );
		$list[ $key ] = [
			'where'    => $where,
			'text'     => $text,
			'count'    => ( $old['count'] ?? 0 ) + 1,
			'first_at' => $old['first_at'] ?? time(),
			'last_at'  => time(),
		];
		update_option( self::OPTION, array_slice( $list, -50, null, true ), false );
	}

	public static function all(): array {
		$list = get_option( self::OPTION, [] );
		return is_array( $list ) ? $list : [];
	}

	public static function clear(): void {
		delete_option( self::OPTION );
	}
}
