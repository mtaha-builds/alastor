<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Integrity;

use Alastor\Core\Redact;

defined( 'ABSPATH' ) || exit;

/**
 * Unified comparison of two texts, for reading only. Passwords and keys are masked.
 */
final class Differ {

	private const MAX_BYTES = 2097152;
	private const MAX_WORK  = 20000;

	/** @return array{text:string,truncated:bool}|null Null when one side is not text or too large. */
	public static function compare( string $old, string $new, int $max_rows = 1200, int $context = 3 ): ?array {
		foreach ( [ $old, $new ] as $side ) {
			if ( strlen( $side ) > self::MAX_BYTES || str_contains( substr( $side, 0, 8000 ), "\0" ) ) {
				return null;
			}
		}
		$a    = self::lines( $old );
		$b    = self::lines( $new );
		$n    = count( $a );
		$m    = count( $b );
		$head = 0;
		while ( $head < $n && $head < $m && $a[ $head ] === $b[ $head ] ) {
			++$head;
		}
		$tail = 0;
		while ( $tail < $n - $head && $tail < $m - $head && $a[ $n - 1 - $tail ] === $b[ $m - 1 - $tail ] ) {
			++$tail;
		}
		$x = array_slice( $a, $head, $n - $head - $tail );
		$y = array_slice( $b, $head, $m - $head - $tail );
		// Rows as [ sign, line ], with some equal lines around.
		$rows = [];
		$from = max( 0, $head - $context );
		for ( $i = $from; $i < $head; $i++ ) {
			$rows[] = [ ' ', $a[ $i ] ];
		}
		foreach ( self::middle( $x, $y ) as $row ) {
			$rows[] = $row;
		}
		for ( $i = 0; $i < min( $tail, $context ); $i++ ) {
			$rows[] = [ ' ', $a[ $n - $tail + $i ] ];
		}
		return self::write( $rows, $from, $max_rows, $context );
	}

	private static function lines( string $text ): array {
		$out = explode( "\n", $text );
		if ( '' === end( $out ) ) {
			array_pop( $out );
		}
		return $out;
	}

	/** Myers' shortest edit script. Very different texts are shown as removed and added as a whole. */
	private static function middle( array $x, array $y ): array {
		$n = count( $x );
		$m = count( $y );
		if ( ! $n || ! $m || $n + $m > self::MAX_WORK ) {
			return self::whole( $x, $y );
		}
		$v     = [ 1 => 0 ];
		$trace = [];
		$limit = min( $n + $m, 1500 );
		$end   = -1;
		for ( $d = 0; $d <= $limit && $end < 0; $d++ ) {
			$trace[] = $v;
			for ( $k = -$d; $k <= $d; $k += 2 ) {
				$i = $k === -$d || ( $k !== $d && ( $v[ $k - 1 ] ?? -1 ) < ( $v[ $k + 1 ] ?? -1 ) ) ? $v[ $k + 1 ] : $v[ $k - 1 ] + 1;
				$j = $i - $k;
				while ( $i < $n && $j < $m && $x[ $i ] === $y[ $j ] ) {
					++$i;
					++$j;
				}
				$v[ $k ] = $i;
				if ( $i >= $n && $j >= $m ) {
					$end = $d;
					break;
				}
			}
			if ( memory_get_usage() > \Alastor\Core\Budget::limit() * 0.6 ) {
				return self::whole( $x, $y );
			}
		}
		if ( $end < 0 ) {
			return self::whole( $x, $y );
		}
		$out = [];
		$i   = $n;
		$j   = $m;
		for ( $d = $end; $d >= 0; $d-- ) {
			$v    = $trace[ $d ];
			$k    = $i - $j;
			$prev = $k === -$d || ( $k !== $d && ( $v[ $k - 1 ] ?? -1 ) < ( $v[ $k + 1 ] ?? -1 ) ) ? $k + 1 : $k - 1;
			$pi   = 0 === $d ? 0 : $v[ $prev ];
			$pj   = 0 === $d ? 0 : $pi - $prev;
			while ( $i > $pi && $j > $pj ) {
				$out[] = [ ' ', $x[ --$i ] ];
				--$j;
			}
			if ( $d > 0 ) {
				$out[] = $j > $pj ? [ '+', $y[ --$j ] ] : [ '-', $x[ --$i ] ];
			}
		}
		return array_reverse( $out );
	}

	private static function whole( array $x, array $y ): array {
		return array_merge( array_map( static fn( $l ) => [ '-', $l ], $x ), array_map( static fn( $l ) => [ '+', $l ], $y ) );
	}

	private static function write( array $rows, int $from, int $max, int $context ): array {
		$keep = [];
		foreach ( $rows as $i => $r ) {
			if ( ' ' !== $r[0] ) {
				for ( $z = max( 0, $i - $context ); $z <= $i + $context; $z++ ) {
					$keep[ $z ] = true;
				}
			}
		}
		$out  = [];
		$hunk = [];
		$cut  = false;
		$ai   = $from;
		$bi   = $from;
		$at   = [ 0, 0 ];
		$used = 0;
		$done = static function () use ( &$hunk, &$out, &$at ): void {
			if ( $hunk ) {
				$minus = count( array_filter( $hunk, static fn( $l ) => '+' !== $l[0] ) );
				$plus  = count( array_filter( $hunk, static fn( $l ) => '-' !== $l[0] ) );
				$out[] = sprintf( '@@ -%d,%d +%d,%d @@', $minus ? $at[0] + 1 : $at[0], $minus, $plus ? $at[1] + 1 : $at[1], $plus );
				array_push( $out, ...$hunk );
			}
			$hunk = [];
		};
		foreach ( $rows as $i => [ $sign, $line ] ) {
			if ( isset( $keep[ $i ] ) ) {
				if ( ++$used > $max ) {
					$cut = true;
					break;
				}
				if ( ! $hunk ) {
					$at = [ $ai, $bi ];
				}
				$hunk[] = $sign . self::show( $line );
			} else {
				$done();
			}
			$ai += '+' !== $sign ? 1 : 0;
			$bi += '-' !== $sign ? 1 : 0;
		}
		$done();
		return [ 'text' => implode( "\n", $out ), 'truncated' => $cut ];
	}

	/** One line, safe to show: valid text, secrets masked, long lines cut. */
	private static function show( string $line ): string {
		$line = rtrim( mb_scrub( substr( $line, 0, 6000 ), 'UTF-8' ), "\r" );
		$line = (string) preg_replace( '/(define\s*\(\s*[\'"](?:DB_USER|DB_NAME)[\'"]\s*,\s*)([\'"]).*?\2/', '$1$2[redacted]$2', Redact::text( $line ) );
		return mb_strlen( $line ) > 1000 ? mb_substr( $line, 0, 1000 ) . ' [...]' : $line;
	}
}
