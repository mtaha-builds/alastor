<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Networks;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

defined( 'ABSPATH' ) || exit;

/**
 * Address ranges with a 32-bit network number in one sorted file. A lookup reads
 * the index and one block of records.
 *
 * Layout: "ALASNUM1", count of IPv4 records, count of IPv6 records (32 bit each),
 * first address of every block of 256 records (IPv4, then IPv6), then the records:
 * first address, last address, network number.
 */
final class AsnFile {

	private const MAGIC = 'ALASNUM1';
	private const BLOCK = 256;
	/** Bytes of one record: IPv4, IPv6. */
	public const SIZE4 = 12;
	public const SIZE6 = 36;

	/** Number of the network that contains the address; 0 when it is not known. */
	public static function find( string $file, string $ip ): int {
		$key = @inet_pton( $ip ); // phpcs:ignore
		$h   = false === $key ? false : @fopen( $file, 'rb' ); // phpcs:ignore
		if ( ! $h ) {
			return 0;
		}
		stream_set_read_buffer( $h, 0 );
		try {
			$head = self::head( $h );
			if ( null === $head ) {
				return 0;
			}
			[ $n4, $n6 ] = $head;
			$b4   = self::blocks( $n4 );
			$b6   = self::blocks( $n6 );
			$v4   = 4 === strlen( $key );
			$len  = $v4 ? 4 : 16;
			$size = $v4 ? self::SIZE4 : self::SIZE6;
			$n    = $v4 ? $n4 : $n6;
			if ( 0 === $n ) {
				return 0;
			}
			fseek( $h, 16 + ( $v4 ? 0 : $b4 * 4 ) );
			$block = self::last_not_after( self::read( $h, ( $v4 ? $b4 : $b6 ) * $len ), $len, $len, $key );
			if ( $block < 0 ) {
				return 0;
			}
			fseek( $h, 16 + $b4 * 4 + $b6 * 16 + ( $v4 ? 0 : $n4 * self::SIZE4 ) + $block * self::BLOCK * $size );
			$rows = self::read( $h, min( self::BLOCK, $n - $block * self::BLOCK ) * $size );
			$row  = self::last_not_after( $rows, $size, $len, $key );
			if ( $row < 0 || strcmp( substr( $rows, $row * $size + $len, $len ), $key ) < 0 ) {
				return 0;
			}
			return (int) ( unpack( 'N', $rows, $row * $size + 2 * $len )[1] ?? 0 );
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
		$n4  = intdiv( (int) filesize( $v4 ), self::SIZE4 );
		$n6  = intdiv( (int) filesize( $v6 ), self::SIZE6 );
		$out = fopen( $to, 'wb' );
		$ok  = $out && fwrite( $out, self::MAGIC . pack( 'NN', $n4, $n6 ) );
		foreach ( $ok ? [ [ $v4, $n4, 4, self::SIZE4 ], [ $v6, $n6, 16, self::SIZE6 ] ] : [] as [ $file, $n, $len, $size ] ) {
			$in = fopen( $file, 'rb' );
			for ( $i = 0; $i < $n; $i += self::BLOCK ) {
				fseek( $in, $i * $size );
				$ok = $ok && fwrite( $out, self::read( $in, $len ) );
			}
			fclose( $in );
		}
		foreach ( $ok ? [ $v4, $v6 ] : [] as $file ) {
			$in = fopen( $file, 'rb' );
			$ok = $ok && stream_copy_to_stream( $in, $out ) === filesize( $file );
			fclose( $in );
		}
		$ok = $out && fclose( $out ) && $ok;
		clearstatcache( true, $to );
		if ( ! $ok || self::counts( $to ) !== [ $n4, $n6 ] ) {
			@unlink( $to ); // phpcs:ignore
			throw new \RuntimeException( __( 'The data file could not be written completely. The disk may be full.', 'alastor' ) );
		}
	}

	private static function blocks( int $n ): int {
		return intdiv( $n + self::BLOCK - 1, self::BLOCK );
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
		[ 1 => $n4, 2 => $n6 ] = unpack( 'N2', $head, 8 );
		return ( fstat( $h )['size'] ?? 0 ) === 16 + self::blocks( $n4 ) * 4 + self::blocks( $n6 ) * 16 + $n4 * self::SIZE4 + $n6 * self::SIZE6 ? [ $n4, $n6 ] : null;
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
