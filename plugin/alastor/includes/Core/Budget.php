<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Time and memory a piece of work may use before it has to stop and save.
 */
final class Budget {

	private float $end;
	private int $bytes;

	public function __construct( float $seconds = 8.0, ?int $bytes = null ) {
		$max = (int) ini_get( 'max_execution_time' );
		if ( $max > 0 ) {
			$seconds = min( $seconds, max( 1.0, $max * 0.6 ) );
		}
		$this->end   = microtime( true ) + $seconds;
		$this->bytes = $bytes ?? (int) ( self::limit() * 0.6 );
	}

	public function ok(): bool {
		return microtime( true ) < $this->end && memory_get_usage() < $this->bytes;
	}

	/** Seconds left, never negative. */
	public function remaining(): float {
		return max( 0.0, $this->end - microtime( true ) );
	}

	/** PHP memory limit in bytes. "No limit" counts as 512 MB. */
	public static function limit(): int {
		$limit = wp_convert_hr_to_bytes( (string) ini_get( 'memory_limit' ) );
		return $limit > 0 ? (int) $limit : 512 * MB_IN_BYTES;
	}
}
