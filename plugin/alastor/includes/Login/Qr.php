<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Login;

defined( 'ABSPATH' ) || exit;

/**
 * Draws a QR code (ISO/IEC 18004) as SVG on this server, so the secret of the
 * two-step login is not sent to anybody. Bytes, error correction level M,
 * versions 1 to 12 (up to 287 bytes).
 */
final class Qr {

	/** version => [ error correction codewords per block, [ data codewords of each block ] ] in groups [ count, size ]. */
	private const BLOCKS = [
		1  => [ 10, [ [ 1, 16 ] ] ],
		2  => [ 16, [ [ 1, 28 ] ] ],
		3  => [ 26, [ [ 1, 44 ] ] ],
		4  => [ 18, [ [ 2, 32 ] ] ],
		5  => [ 24, [ [ 2, 43 ] ] ],
		6  => [ 16, [ [ 4, 27 ] ] ],
		7  => [ 18, [ [ 4, 31 ] ] ],
		8  => [ 22, [ [ 2, 38 ], [ 2, 39 ] ] ],
		9  => [ 22, [ [ 3, 36 ], [ 2, 37 ] ] ],
		10 => [ 26, [ [ 4, 43 ], [ 1, 44 ] ] ],
		11 => [ 30, [ [ 1, 50 ], [ 4, 51 ] ] ],
		12 => [ 22, [ [ 6, 36 ], [ 2, 37 ] ] ],
	];

	private const ALIGN = [ 1 => [], 2 => [ 6, 18 ], 3 => [ 6, 22 ], 4 => [ 6, 26 ], 5 => [ 6, 30 ], 6 => [ 6, 34 ], 7 => [ 6, 22, 38 ], 8 => [ 6, 24, 42 ], 9 => [ 6, 26, 46 ], 10 => [ 6, 28, 50 ], 11 => [ 6, 30, 54 ], 12 => [ 6, 32, 58 ] ];

	/** SVG text, or '' when the text is too long. */
	public static function svg( string $text, string $label = '' ): string {
		$grid = self::matrix( $text );
		if ( ! $grid ) {
			return '';
		}
		$n    = count( $grid );
		$path = '';
		foreach ( $grid as $y => $row ) {
			for ( $x = 0; $x < $n; $x++ ) {
				if ( ! $row[ $x ] ) {
					continue;
				}
				$from = $x;
				while ( $x + 1 < $n && $row[ $x + 1 ] ) {
					$x++;
				}
				$w     = $x - $from + 1;
				$path .= 'M' . ( $from + 4 ) . ' ' . ( $y + 4 ) . 'h' . $w . 'v1h-' . $w . 'z';
			}
		}
		$size = $n + 8;
		return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' . $size . ' ' . $size . '" role="img" aria-label="' . esc_attr( $label ) . '" shape-rendering="crispEdges"><rect width="' . $size . '" height="' . $size . '" fill="#fff"/><path d="' . $path . '" fill="#000"/></svg>';
	}

	/** @return array<int,array<int,int>> Rows of 0 and 1, without the margin. */
	public static function matrix( string $text ): array {
		$length  = strlen( $text );
		$version = 0;
		foreach ( self::BLOCKS as $v => $spec ) {
			if ( 4 + ( $v < 10 ? 8 : 16 ) + 8 * $length <= 8 * self::capacity( $spec ) ) {
				$version = $v;
				break;
			}
		}
		if ( ! $version ) {
			return [];
		}
		$words = self::codewords( $text, $version );
		$n     = 17 + 4 * $version;
		$grid  = array_fill( 0, $n, array_fill( 0, $n, 0 ) );
		$fixed = $grid;
		self::frame( $grid, $fixed, $version );
		self::place( $grid, $fixed, $words );

		$best = [];
		$low  = PHP_INT_MAX;
		for ( $mask = 0; $mask < 8; $mask++ ) {
			$try = $grid;
			for ( $y = 0; $y < $n; $y++ ) {
				for ( $x = 0; $x < $n; $x++ ) {
					if ( ! $fixed[ $y ][ $x ] && self::masked( $mask, $x, $y ) ) {
						$try[ $y ][ $x ] ^= 1;
					}
				}
			}
			self::format( $try, $mask );
			$score = self::penalty( $try );
			if ( $score < $low ) {
				$low  = $score;
				$best = $try;
			}
		}
		return $best;
	}

	private static function capacity( array $spec ): int {
		return (int) array_sum( array_map( static fn( $g ) => $g[0] * $g[1], $spec[1] ) );
	}

	/** Data and error correction codewords in the order they are drawn. */
	private static function codewords( string $text, int $version ): array {
		$spec = self::BLOCKS[ $version ];
		$max  = self::capacity( $spec );
		$bits = '0100' . str_pad( decbin( strlen( $text ) ), $version < 10 ? 8 : 16, '0', STR_PAD_LEFT );
		foreach ( str_split( $text ) as $char ) {
			$bits .= str_pad( decbin( ord( $char ) ), 8, '0', STR_PAD_LEFT );
		}
		$bits .= str_repeat( '0', min( 4, 8 * $max - strlen( $bits ) ) );
		$bits .= str_repeat( '0', ( 8 - strlen( $bits ) % 8 ) % 8 );
		$data  = array_map( 'bindec', str_split( $bits, 8 ) );
		for ( $i = 0; count( $data ) < $max; $i++ ) {
			$data[] = $i % 2 ? 0x11 : 0xEC;
		}

		$blocks = [];
		$checks = [];
		$at     = 0;
		foreach ( $spec[1] as [ $count, $size ] ) {
			for ( $i = 0; $i < $count; $i++ ) {
				$block    = array_slice( $data, $at, $size );
				$at      += $size;
				$blocks[] = $block;
				$checks[] = self::correction( $block, $spec[0] );
			}
		}
		$out = [];
		foreach ( [ $blocks, $checks ] as $set ) {
			for ( $i = 0, $most = max( array_map( 'count', $set ) ); $i < $most; $i++ ) {
				foreach ( $set as $block ) {
					if ( isset( $block[ $i ] ) ) {
						$out[] = $block[ $i ];
					}
				}
			}
		}
		return $out;
	}

	/** Reed-Solomon remainder over GF(256) with the polynomial 0x11d. */
	private static function correction( array $data, int $count ): array {
		static $exp = [], $log = [];
		if ( ! $exp ) {
			for ( $i = 0, $x = 1; $i < 255; $i++ ) {
				$exp[ $i ] = $x;
				$log[ $x ] = $i;
				$x       <<= 1;
				$x         = $x > 255 ? $x ^ 0x11d : $x;
			}
		}
		$mul = static fn( int $a, int $b ): int => 0 === $a || 0 === $b ? 0 : $exp[ ( $log[ $a ] + $log[ $b ] ) % 255 ];
		$gen = [ 1 ];
		for ( $i = 0; $i < $count; $i++ ) {
			$next = array_fill( 0, count( $gen ) + 1, 0 );
			foreach ( $gen as $k => $value ) {
				$next[ $k ]     ^= $value;
				$next[ $k + 1 ] ^= $mul( $value, $exp[ $i ] );
			}
			$gen = $next;
		}
		$rest = array_merge( $data, array_fill( 0, $count, 0 ) );
		for ( $i = 0, $n = count( $data ); $i < $n; $i++ ) {
			$lead = $rest[ $i ];
			foreach ( $gen as $k => $value ) {
				$rest[ $i + $k ] ^= $mul( $value, $lead );
			}
		}
		return array_slice( $rest, count( $data ) );
	}

	/** Finder, timing and alignment patterns, the dark module, version information; reserves the format area. */
	private static function frame( array &$g, array &$f, int $version ): void {
		$n   = count( $g );
		$set = static function ( int $x, int $y, int $v ) use ( &$g, &$f, $n ): void {
			if ( $x >= 0 && $y >= 0 && $x < $n && $y < $n ) {
				$g[ $y ][ $x ] = $v;
				$f[ $y ][ $x ] = 1;
			}
		};
		for ( $i = 0; $i < $n; $i++ ) {
			$set( 6, $i, 1 - $i % 2 );
			$set( $i, 6, 1 - $i % 2 );
		}
		foreach ( [ [ 3, 3 ], [ $n - 4, 3 ], [ 3, $n - 4 ] ] as [ $cx, $cy ] ) {
			for ( $dy = -4; $dy <= 4; $dy++ ) {
				for ( $dx = -4; $dx <= 4; $dx++ ) {
					$far = max( abs( $dx ), abs( $dy ) );
					$set( $cx + $dx, $cy + $dy, (int) ( 2 !== $far && 4 !== $far ) );
				}
			}
		}
		$spots = self::ALIGN[ $version ];
		$last  = count( $spots ) - 1;
		foreach ( $spots as $i => $cy ) {
			foreach ( $spots as $j => $cx ) {
				if ( ( 0 === $i && 0 === $j ) || ( 0 === $i && $last === $j ) || ( $last === $i && 0 === $j ) ) {
					continue;
				}
				for ( $dy = -2; $dy <= 2; $dy++ ) {
					for ( $dx = -2; $dx <= 2; $dx++ ) {
						$set( $cx + $dx, $cy + $dy, (int) ( 1 !== max( abs( $dx ), abs( $dy ) ) ) );
					}
				}
			}
		}
		for ( $i = 0; $i < 9; $i++ ) {
			foreach ( [ [ 8, $i ], [ $i, 8 ] ] as [ $x, $y ] ) {
				$f[ $y ][ $x ] = 1;
			}
			if ( $i < 8 ) {
				$f[ 8 ][ $n - 1 - $i ] = 1;
				$f[ $n - 1 - $i ][ 8 ] = 1;
			}
		}
		$set( 8, $n - 8, 1 );
		if ( $version >= 7 ) {
			$bits = $version << 12 | self::remainder( $version << 12, 0x1f25 );
			for ( $i = 0; $i < 18; $i++ ) {
				$v = $bits >> $i & 1;
				$a = $n - 11 + $i % 3;
				$b = intdiv( $i, 3 );
				$set( $a, $b, $v );
				$set( $b, $a, $v );
			}
		}
	}

	private static function place( array &$g, array $f, array $words ): void {
		$n     = count( $g );
		$i     = 0;
		$total = 8 * count( $words );
		$up    = true;
		for ( $right = $n - 1; $right > 0; $right -= 2 ) {
			if ( 6 === $right ) {
				$right = 5;
			}
			for ( $k = 0; $k < $n; $k++ ) {
				$y = $up ? $n - 1 - $k : $k;
				foreach ( [ $right, $right - 1 ] as $x ) {
					if ( ! $f[ $y ][ $x ] && $i < $total ) {
						$g[ $y ][ $x ] = $words[ $i >> 3 ] >> ( 7 - ( $i & 7 ) ) & 1;
						$i++;
					}
				}
			}
			$up = ! $up;
		}
	}

	private static function masked( int $mask, int $x, int $y ): bool {
		return 0 === match ( $mask ) {
			0 => ( $x + $y ) % 2,
			1 => $y % 2,
			2 => $x % 3,
			3 => ( $x + $y ) % 3,
			4 => ( intdiv( $y, 2 ) + intdiv( $x, 3 ) ) % 2,
			5 => $x * $y % 2 + $x * $y % 3,
			6 => ( $x * $y % 2 + $x * $y % 3 ) % 2,
			7 => ( ( $x + $y ) % 2 + $x * $y % 3 ) % 2,
		};
	}

	/** Level M has the bits 00, so only the mask number is written. */
	private static function format( array &$g, int $mask ): void {
		$n    = count( $g );
		$bits = ( $mask << 10 | self::remainder( $mask << 10, 0x537 ) ) ^ 0x5412;
		for ( $i = 0; $i < 15; $i++ ) {
			$v = $bits >> $i & 1;
			// Around the upper left finder.
			[ $x, $y ]     = $i < 6 ? [ 8, $i ] : ( $i < 8 ? [ 8, $i + 1 ] : ( 8 === $i ? [ 7, 8 ] : [ 14 - $i, 8 ] ) );
			$g[ $y ][ $x ] = $v;
			// Split between the other two.
			[ $x, $y ]     = $i < 8 ? [ $n - 1 - $i, 8 ] : [ 8, $n - 15 + $i ];
			$g[ $y ][ $x ] = $v;
		}
	}

	private static function remainder( int $value, int $poly ): int {
		$size = strlen( decbin( $poly ) );
		while ( strlen( decbin( $value ) ) >= $size ) {
			$value ^= $poly << ( strlen( decbin( $value ) ) - $size );
		}
		return $value;
	}

	private static function penalty( array $g ): int {
		$n     = count( $g );
		$score = 0;
		$dark  = 0;
		$lines = array_map( static fn( $row ) => implode( '', $row ), $g );
		for ( $x = 0; $x < $n; $x++ ) {
			$lines[] = implode( '', array_column( $g, $x ) );
		}
		foreach ( $lines as $line ) {
			preg_match_all( '/0{5,}|1{5,}/', $line, $m );
			foreach ( $m[0] as $run ) {
				$score += strlen( $run ) - 2;
			}
			$score += 40 * preg_match_all( '/(?=00001011101|10111010000)/', $line );
		}
		for ( $y = 0; $y < $n; $y++ ) {
			$dark += array_sum( $g[ $y ] );
			for ( $x = 0; $y < $n - 1 && $x < $n - 1; $x++ ) {
				$sum    = $g[ $y ][ $x ] + $g[ $y ][ $x + 1 ] + $g[ $y + 1 ][ $x ] + $g[ $y + 1 ][ $x + 1 ];
				$score += 0 === $sum || 4 === $sum ? 3 : 0;
			}
		}
		return $score + 10 * (int) floor( abs( $dark * 100 / ( $n * $n ) - 50 ) / 5 );
	}
}
