<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Geo;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

defined( 'ABSPATH' ) || exit;

/**
 * Address ranges in one sorted file. A lookup reads the small index and one
 * block of records, so its time hardly depends on the number of ranges.
 *
 * Layout: "ALRANGE1", count of IPv4 records, count of IPv6 records (32 bit each),
 * first address of every block of 256 records (IPv4, then IPv6), then the records:
 * first address, last address, two characters (country code, or two spaces).
 */
final class RangeFile {

	private const MAGIC = 'ALRANGE1';
	private const BLOCK = 256;

	/** The two characters stored for the range that contains the address, or null. */
	public static function find( string $file, string $ip ): ?string {
		$key = @inet_pton( $ip ); // phpcs:ignore
		if ( false === $key ) {
			return null;
		}
		$h = @fopen( $file, 'rb' ); // phpcs:ignore
		if ( ! $h ) {
			return null;
		}
		stream_set_read_buffer( $h, 0 );
		try {
			$head = self::head( $h );
			if ( null === $head ) {
				return null;
			}
			[ $n4, $n6 ] = $head;
			$b4   = intdiv( $n4 + self::BLOCK - 1, self::BLOCK );
			$b6   = intdiv( $n6 + self::BLOCK - 1, self::BLOCK );
			$v4   = 4 === strlen( $key );
			$len  = $v4 ? 4 : 16;
			$n    = $v4 ? $n4 : $n6;
			$at   = 16 + ( $v4 ? 0 : $b4 * 4 );
			$size = $len * 2 + 2;
			if ( 0 === $n ) {
				return null;
			}
			fseek( $h, $at );
			$index = self::read( $h, ( $v4 ? $b4 : $b6 ) * $len );
			$block = self::last_not_after( $index, $len, $len, $key );
			if ( $block < 0 ) {
				return null;
			}
			$first = 16 + $b4 * 4 + $b6 * 16 + ( $v4 ? 0 : $n4 * 10 );
			fseek( $h, $first + $block * self::BLOCK * $size );
			$rows = self::read( $h, min( self::BLOCK, $n - $block * self::BLOCK ) * $size );
			$row  = self::last_not_after( $rows, $size, $len, $key );
			if ( $row < 0 || strcmp( substr( $rows, $row * $size + $len, $len ), $key ) < 0 ) {
				return null;
			}
			return substr( $rows, $row * $size + 2 * $len, 2 );
		} finally {
			fclose( $h );
		}
	}

	/** @return array{0:int,1:int}|null Number of IPv4 and IPv6 ranges; null when the file is damaged. */
	public static function counts( string $file ): ?array {
		$h = @fopen( $file, 'rb' ); // phpcs:ignore
		if ( ! $h ) {
			return null;
		}
		$head = self::head( $h );
		fclose( $h );
		return $head;
	}

	/** Joins two files with sorted records into a finished file. */
	public static function assemble( string $v4, string $v6, string $to ): void {
		$n4  = intdiv( (int) filesize( $v4 ), 10 );
		$n6  = intdiv( (int) filesize( $v6 ), 34 );
		$out = fopen( $to, 'wb' );
		if ( ! $out ) {
			throw new \RuntimeException( __( 'The data file could not be written.', 'alastor' ) );
		}
		$ok = fwrite( $out, self::MAGIC . pack( 'NN', $n4, $n6 ) );
		foreach ( [ [ $v4, $n4, 4, 10 ], [ $v6, $n6, 16, 34 ] ] as [ $file, $n, $len, $size ] ) {
			$in = fopen( $file, 'rb' );
			for ( $i = 0; $i < $n; $i += self::BLOCK ) {
				fseek( $in, $i * $size );
				$ok = $ok && fwrite( $out, self::read( $in, $len ) );
			}
			fclose( $in );
		}
		foreach ( [ $v4, $v6 ] as $file ) {
			$in = fopen( $file, 'rb' );
			$ok = $ok && stream_copy_to_stream( $in, $out ) === filesize( $file );
			fclose( $in );
		}
		$ok = fclose( $out ) && $ok;
		clearstatcache( true, $to );
		if ( ! $ok || self::counts( $to ) !== [ $n4, $n6 ] ) {
			@unlink( $to ); // phpcs:ignore
			throw new \RuntimeException( __( 'The data file could not be written completely. The disk may be full.', 'alastor' ) );
		}
	}

	/**
	 * Writes a small list. Overlapping and neighbouring ranges are joined.
	 *
	 * @param string[] $ranges Addresses or CIDR ranges, already validated.
	 */
	public static function from_list( array $ranges, string $to ): void {
		$rows = [ 4 => [], 16 => [] ];
		foreach ( $ranges as $range ) {
			[ $a, $b ]              = self::bounds( $range );
			$rows[ strlen( $a ) ][] = $a . $b;
		}
		foreach ( $rows as $len => $list ) {
			sort( $list, SORT_STRING );
			$text = '';
			$a    = null;
			$b    = '';
			foreach ( $list as $row ) {
				$from = substr( $row, 0, $len );
				$till = substr( $row, $len );
				if ( null !== $a && ( strcmp( $from, $b ) <= 0 || self::next( $b ) === $from ) ) {
					$b = strcmp( $till, $b ) > 0 ? $till : $b;
					continue;
				}
				$text .= null === $a ? '' : $a . $b . '  ';
				[ $a, $b ] = [ $from, $till ];
			}
			$text .= null === $a ? '' : $a . $b . '  ';
			if ( strlen( $text ) !== file_put_contents( "$to.$len", $text ) ) {
				throw new \RuntimeException( __( 'The data file could not be written. The disk may be full.', 'alastor' ) );
			}
		}
		try {
			self::assemble( "$to.4", "$to.16", $to );
		} finally {
			@unlink( "$to.4" ); // phpcs:ignore
			@unlink( "$to.16" ); // phpcs:ignore
		}
	}

	/** First and last address of a range, packed. */
	public static function bounds( string $range ): array {
		[ $ip, $bits ] = array_pad( explode( '/', $range, 2 ), 2, null );
		$net  = (string) inet_pton( $ip );
		$bits = null === $bits ? strlen( $net ) * 8 : (int) $bits;
		$mask = '';
		for ( $i = 0, $n = strlen( $net ); $i < $n; $i++ ) {
			$mask .= chr( 0xFF & ( 0xFF << ( 8 - max( 0, min( 8, $bits - $i * 8 ) ) ) ) );
		}
		return [ $net & $mask, $net | ~$mask ];
	}

	/** The address after this one, packed. */
	public static function next( string $ip ): string {
		for ( $i = strlen( $ip ) - 1; $i >= 0; $i-- ) {
			if ( "\xff" !== $ip[ $i ] ) {
				$ip[ $i ] = chr( ord( $ip[ $i ] ) + 1 );
				return $ip;
			}
			$ip[ $i ] = "\0";
		}
		return ''; // After the last address comes nothing.
	}

	/** Number of the last row whose key is not after $key, or -1. */
	private static function last_not_after( string $rows, int $size, int $len, string $key ): int {
		$lo = 0;
		$hi = intdiv( strlen( $rows ), $size ) - 1;
		while ( $lo <= $hi ) {
			$mid = ( $lo + $hi ) >> 1;
			if ( strcmp( substr( $rows, $mid * $size, $len ), $key ) <= 0 ) {
				$lo = $mid + 1;
			} else {
				$hi = $mid - 1;
			}
		}
		return $hi;
	}

	/** @param resource $h */
	private static function head( $h ): ?array {
		$head = self::read( $h, 16 );
		if ( 16 !== strlen( $head ) || ! str_starts_with( $head, self::MAGIC ) ) {
			return null;
		}
		[ , $n4, $n6 ] = unpack( 'N2', $head, 8 );
		$b4 = intdiv( $n4 + self::BLOCK - 1, self::BLOCK );
		$b6 = intdiv( $n6 + self::BLOCK - 1, self::BLOCK );
		return ( fstat( $h )['size'] ?? 0 ) === 16 + $b4 * 4 + $b6 * 16 + $n4 * 10 + $n6 * 34 ? [ $n4, $n6 ] : null;
	}

	/** @param resource $h */
	private static function read( $h, int $bytes ): string {
		$text = '';
		while ( strlen( $text ) < $bytes ) {
			$part = fread( $h, $bytes - strlen( $text ) );
			if ( false === $part || '' === $part ) {
				break;
			}
			$text .= $part;
		}
		return $text;
	}
}
