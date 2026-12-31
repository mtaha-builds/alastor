<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

use Alastor\Core\Paths;
use Alastor\Core\Redact;

defined( 'ABSPATH' ) || exit;

/**
 * Works out how a changed file looks without the injected code. It only
 * calculates; FileActions writes the result.
 */
final class Cleaner {

	private const MAX = 2097152;

	/**
	 * A plan for a file, best source first: the exact block a check recorded, the official copy, then a block that stands on its own.
	 *
	 * @return array{path:string,before:string,after:string,how:string,source:string,checked:bool,exact:bool}|\WP_Error
	 */
	public static function plan( array $finding, bool $network = true ): array|\WP_Error {
		$path = Paths::safe( $finding['object'] );
		if ( null === $path || ! is_file( $path ) ) {
			return new \WP_Error( 'alastor_gone', __( 'The file is no longer there.', 'alastor' ), [ 'status' => 404 ] );
		}
		if ( filesize( $path ) > self::MAX ) {
			return new \WP_Error( 'alastor_big', __( 'The file is larger than 2 MB. Compare and clean it by hand, or put it in quarantine.', 'alastor' ), [ 'status' => 413 ] );
		}
		$text = @file_get_contents( $path ); // phpcs:ignore -- reported below.
		if ( false === $text ) {
			return new \WP_Error( 'alastor_unreadable', __( 'The server does not let ALASTOR read this file.', 'alastor' ), [ 'status' => 403 ] );
		}
		$base  = [ 'path' => $path, 'before' => $text ];
		$known = self::known_block( $finding, $text, true );
		if ( null !== $known && self::valid( $path, $known ) ) {
			return $base + [ 'after' => $known, 'how' => 'block', 'source' => __( 'the exact block this check recorded', 'alastor' ), 'checked' => true, 'exact' => true ];
		}
		$problem = null;
		if ( $network && Component::of( $path ) ) {
			$copy = Official::copy( $path );
			if ( ! is_wp_error( $copy ) ) {
				if ( $copy['text'] === $text ) {
					return new \WP_Error( 'alastor_same', __( 'The file is identical to the official copy, so there is nothing to remove. This finding may be a false alarm.', 'alastor' ), [ 'status' => 409 ] );
				}
				return $base + [ 'after' => $copy['text'], 'how' => 'official', 'source' => $copy['source'], 'checked' => $copy['checked'], 'exact' => true ];
			}
			$problem = $copy;
		}
		$guess = self::known_block( $finding, $text, false );
		$guess = null !== $guess && self::valid( $path, $guess ) ? $guess : self::own_block( $path, $text, self::lines( $finding ) );
		if ( null !== $guess ) {
			return $base + [ 'after' => $guess, 'how' => 'found', 'source' => __( 'a separate block around the reported line', 'alastor' ), 'checked' => false, 'exact' => false ];
		}
		return new \WP_Error( 'alastor_no_clean', __( 'ALASTOR cannot tell exactly which part of this file was added, so it will not edit it.', 'alastor' ) . ( $problem ? ' ' . $problem->get_error_message() : '' ), [ 'status' => 409 ] );
	}

	/** Without network and without reading official copies. For lists. */
	public static function possible( array $finding ): bool {
		if ( 'file' !== $finding['object_type'] ) {
			return false;
		}
		return ( 'integrity.unexpected' !== $finding['type'] && Official::likely( $finding['object'] ) ) || ! is_wp_error( self::plan( $finding, false ) );
	}

	/**
	 * A check may put "block" in its evidence: offset, length and sha256 of the bytes to remove. "exact" is
	 * false when the check worked the block out from its position in the file; the official copy goes first then.
	 */
	private static function known_block( array $finding, string $text, bool $exact ): ?string {
		$block = $finding['evidence']['block'] ?? null;
		/**
		 * Lets the module that made a finding name the exact block to remove.
		 *
		 * @param array|null $block   offset, length, sha256.
		 * @param array      $finding
		 * @param string     $text    Present content of the file.
		 */
		$block = apply_filters( 'alastor_clean_block', $block, $finding, $text );
		if ( ! is_array( $block ) || ! isset( $block['offset'], $block['length'], $block['sha256'] ) || $exact !== (bool) ( $block['exact'] ?? true ) ) {
			return null;
		}
		$at  = (int) $block['offset'];
		$len = (int) $block['length'];
		if ( $at < 0 || $len < 1 || $at + $len > strlen( $text ) || ! hash_equals( strtolower( (string) $block['sha256'] ), hash( 'sha256', substr( $text, $at, $len ) ) ) ) {
			return null;
		}
		return substr( $text, 0, $at ) . substr( $text, $at + $len );
	}

	/** Line numbers named in the evidence. */
	public static function lines( array $finding ): array {
		$out = [];
		$see = static function ( $data, int $depth ) use ( &$see, &$out ): void {
			foreach ( (array) $data as $key => $value ) {
				if ( in_array( $key, [ 'line', 'lines', 'line_number' ], true ) ) {
					foreach ( (array) $value as $n ) {
						if ( is_numeric( $n ) && $n > 0 ) {
							$out[ (int) $n ] = true;
						}
					}
				} elseif ( is_array( $value ) && $depth < 4 ) {
					$see( $value, $depth + 1 );
				}
			}
		};
		$see( $finding['evidence'], 0 );
		ksort( $out );
		return array_slice( array_keys( $out ), 0, 50 );
	}

	/**
	 * Finds injected code that stands apart from the file's own code: a whole PHP segment before the real
	 * opening tag, or an include of a file that is not PHP. All reported lines must be inside.
	 */
	private static function own_block( string $path, string $text, array $lines ): ?string {
		$b = self::find_block( $path, $text, $lines );
		return $b ? substr( $text, 0, $b['offset'] ) . substr( $text, $b['offset'] + $b['length'] ) : null;
	}

	/** Place of the block that own_block() takes out. The scanner stores it with its finding. @return array{offset:int,length:int,sha256:string,exact:bool}|null */
	public static function find_block( string $path, string $text, array $lines ): ?array {
		$block = static fn( int $at, int $len ): array => [ 'offset' => $at, 'length' => $len, 'sha256' => hash( 'sha256', substr( $text, $at, $len ) ), 'exact' => false ];
		if ( ! $lines || ! preg_match( '/\.(php\d?|phtml|inc)$/i', $path ) || ! function_exists( 'token_get_all' ) ) {
			return null;
		}
		$tokens = @token_get_all( $text ); // phpcs:ignore -- broken files only give odd tokens.
		$at     = 0;
		$line   = 1;
		$segs   = [];
		$open   = null;
		$spans  = []; // Statements that include something.
		$inc    = null;
		foreach ( $tokens as $t ) {
			$id   = is_array( $t ) ? $t[0] : 0;
			$code = is_array( $t ) ? $t[1] : $t;
			$from = $at;
			$at  += strlen( $code );
			$here = $line;
			$line += substr_count( $code, "\n" );
			if ( in_array( $id, [ T_OPEN_TAG, T_OPEN_TAG_WITH_ECHO ], true ) ) {
				$open = [ 'from' => $from, 'line' => $here ];
			} elseif ( T_CLOSE_TAG === $id && $open ) {
				$segs[] = $open + [ 'to' => $at, 'last' => $here ];
				$open   = null;
				$inc    = null;
			} elseif ( in_array( $id, [ T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE ], true ) && null === $inc ) {
				$mute = $from > 0 && '@' === $text[ $from - 1 ] ? 1 : 0;
				$inc  = [ 'from' => $from - $mute, 'line' => $here, 'text' => '' ];
			}
			if ( $inc ) {
				$inc['text'] .= T_CONSTANT_ENCAPSED_STRING === $id ? stripcslashes( trim( $code, '\'"' ) ) : '';
				if ( ';' === $code ) {
					$spans[] = $inc + [ 'to' => $at, 'last' => $here ];
					$inc     = null;
				}
			}
		}
		$inside = static fn( array $s ) => min( $lines ) >= $s['line'] && max( $lines ) <= $s['last'];
		// First segment only, and only when the rest opens PHP again and is a complete file by itself.
		if ( count( $segs ) > 0 && 0 === $segs[0]['from'] && $inside( $segs[0] ) ) {
			$rest = ltrim( substr( $text, $segs[0]['to'] ) );
			$old  = substr( $text, 0, $segs[0]['to'] );
			if ( preg_match( '/^<\?php\b/i', $rest ) && ! preg_match( '/Plugin Name\s*:|Theme Name\s*:|@package/i', $old ) && self::valid( $path, $rest ) ) {
				return $block( 0, strlen( $text ) - strlen( $rest ) );
			}
		}
		foreach ( $spans as $s ) {
			$target = strtolower( $s['text'] );
			if ( $inside( $s ) && '' !== $target && preg_match( '/\.(ico|png|jpe?g|gif|svg|webp|txt|log|css|bak|tmp)$/', $target ) ) {
				$end  = $s['to'] + strspn( $text, " \t\r\n", $s['to'] );
				$rest = substr( $text, 0, $s['from'] ) . substr( $text, $end );
				if ( self::valid( $path, $rest ) ) {
					return $block( $s['from'], $end - $s['from'] );
				}
			}
		}
		return null;
	}

	/** A PHP file must still parse. The code is only read, never run. */
	public static function valid( string $path, string $text ): bool {
		if ( ! preg_match( '/\.(php\d?|phtml|inc)$/i', $path ) ) {
			return true;
		}
		try {
			token_get_all( $text, TOKEN_PARSE );
			return true;
		} catch ( \ParseError ) {
			return false;
		}
	}

	/**
	 * Unified diff with secrets removed.
	 *
	 * @return array{text:string,truncated:bool}
	 */
	public static function diff( string $before, string $after, int $max_lines = 1500 ): array {
		$out  = self::diff_lines( self::split( $before ), self::split( $after ) );
		$cut  = count( $out ) > $max_lines;
		$out  = $cut ? self::cut( $out, $max_lines ) : $out;
		$out  = array_map( static fn( $l ) => $l[0] . ( '@' === $l[0] ? substr( $l, 1 ) : mb_substr( Redact::text( mb_scrub( substr( $l, 1 ), 'UTF-8' ) ), 0, 2000 ) ), $out );
		return [ 'text' => implode( "\n", $out ), 'truncated' => $cut ];
	}

	private static function split( string $text ): array {
		$lines = preg_split( '/\r\n|\n|\r/', $text );
		if ( '' === end( $lines ) ) {
			array_pop( $lines );
		}
		return $lines;
	}

	/** Keeps the head and corrects the size of the last hunk. */
	private static function cut( array $out, int $max ): array {
		$out  = array_slice( $out, 0, $max );
		$head = null;
		foreach ( $out as $i => $l ) {
			$head = str_starts_with( $l, '@@' ) ? $i : $head;
		}
		if ( null !== $head && preg_match( '/^@@ -(\d+),\d+ \+(\d+),\d+ @@$/', $out[ $head ], $m ) ) {
			$a = 0;
			$b = 0;
			foreach ( array_slice( $out, $head + 1 ) as $l ) {
				$a += '+' !== $l[0] ? 1 : 0;
				$b += '-' !== $l[0] ? 1 : 0;
			}
			$out[ $head ] = "@@ -{$m[1]},$a +{$m[2]},$b @@";
		}
		return $out;
	}

	/** Common head and tail are cut off first; what is left is compared line by line. */
	private static function diff_lines( array $a, array $b, int $context = 3 ): array {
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
		$x   = array_slice( $a, $head, $n - $head - $tail );
		$y   = array_slice( $b, $head, $m - $head - $tail );
		$ops = [];
		for ( $i = max( 0, $head - $context ); $i < $head; $i++ ) {
			$ops[] = [ ' ', $a[ $i ], $i, $i ];
		}
		foreach ( self::middle( $x, $y ) as [ $sign, $line, $i, $j ] ) {
			$ops[] = [ $sign, $line, $head + $i, $head + $j ];
		}
		for ( $i = 0; $i < min( $tail, $context ); $i++ ) {
			$ops[] = [ ' ', $a[ $n - $tail + $i ], $n - $tail + $i, $m - $tail + $i ];
		}
		// Cut long unchanged stretches and write hunks.
		$keep = [];
		foreach ( $ops as $k => $op ) {
			if ( ' ' !== $op[0] ) {
				for ( $z = max( 0, $k - $context ); $z <= min( count( $ops ) - 1, $k + $context ); $z++ ) {
					$keep[ $z ] = true;
				}
			}
		}
		$out  = [];
		$hunk = [];
		$last = -2;
		$done = static function () use ( &$hunk, &$out ): void {
			if ( ! $hunk ) {
				return;
			}
			$minus = count( array_filter( $hunk, static fn( $o ) => '+' !== $o[0] ) );
			$plus  = count( array_filter( $hunk, static fn( $o ) => '-' !== $o[0] ) );
			$out[] = '@@ -' . ( $minus ? $hunk[0][2] + 1 : $hunk[0][2] ) . ",$minus +" . ( $plus ? $hunk[0][3] + 1 : $hunk[0][3] ) . ",$plus @@";
			foreach ( $hunk as $o ) {
				$out[] = $o[0] . $o[1];
			}
			$hunk = [];
		};
		foreach ( $ops as $k => $op ) {
			if ( ! isset( $keep[ $k ] ) ) {
				continue;
			}
			if ( $k !== $last + 1 ) {
				$done();
			}
			$hunk[] = $op;
			$last   = $k;
		}
		$done();
		return $out;
	}

	private static function middle( array $x, array $y ): array {
		$n   = count( $x );
		$m   = count( $y );
		$out = [];
		if ( $n * $m > 1500000 ) { // Too large for a line-by-line table: show as removed and added.
			foreach ( $x as $i => $l ) {
				$out[] = [ '-', $l, $i, 0 ];
			}
			foreach ( $y as $j => $l ) {
				$out[] = [ '+', $l, $n, $j ];
			}
			return $out;
		}
		// Longest common subsequence, one packed row per line of $x.
		$rows = [];
		$next = array_fill( 0, $m + 1, 0 );
		for ( $i = $n - 1; $i >= 0; $i-- ) {
			$row       = $next;
			$row[ $m ] = 0;
			for ( $j = $m - 1; $j >= 0; $j-- ) {
				$row[ $j ] = $x[ $i ] === $y[ $j ] ? $next[ $j + 1 ] + 1 : max( $next[ $j ], $row[ $j + 1 ] );
			}
			$rows[ $i ] = pack( 'V*', ...$row );
			$next       = $row;
		}
		$at = static fn( int $i, int $j ): int => $i >= $n ? 0 : unpack( 'V', $rows[ $i ], $j * 4 )[1];
		$i  = 0;
		$j  = 0;
		while ( $i < $n && $j < $m ) {
			if ( $x[ $i ] === $y[ $j ] ) {
				$out[] = [ ' ', $x[ $i ], $i++, $j++ ];
			} elseif ( $at( $i + 1, $j ) >= $at( $i, $j + 1 ) ) {
				$out[] = [ '-', $x[ $i ], $i++, $j ];
			} else {
				$out[] = [ '+', $y[ $j ], $i, $j++ ];
			}
		}
		while ( $i < $n ) {
			$out[] = [ '-', $x[ $i ], $i++, $j ];
		}
		while ( $j < $m ) {
			$out[] = [ '+', $y[ $j ], $i, $j++ ];
		}
		return $out;
	}
}
