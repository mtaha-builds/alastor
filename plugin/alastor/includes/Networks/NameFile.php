<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Networks;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

defined( 'ABSPATH' ) || exit;

/**
 * Names of the networks, sorted by number.
 *
 * Layout: "ALNAMES1", count (32 bit), then one record for each network: number,
 * position of its name in the text (32 bit each), length (8 bit), country (2
 * characters); then the text of all names.
 */
final class NameFile {

	private const MAGIC = 'ALNAMES1';
	private const SIZE  = 11;

	/** @param array<int,array{0:string,1:string}> $names Number => country, name. */
	public static function write( array $names, string $to ): void {
		ksort( $names );
		$index = '';
		$text  = '';
		foreach ( $names as $asn => [ $country, $name ] ) {
			$name   = mb_strcut( $name, 0, 250, 'UTF-8' );
			$index .= pack( 'NNC', $asn, strlen( $text ), strlen( $name ) ) . str_pad( substr( $country, 0, 2 ), 2 );
			$text  .= $name;
		}
		$all = self::MAGIC . pack( 'N', count( $names ) ) . $index . $text;
		if ( strlen( $all ) !== file_put_contents( $to, $all ) ) {
			@unlink( $to ); // phpcs:ignore
			throw new \RuntimeException( __( 'The data file could not be written. The disk may be full.', 'alastor' ) );
		}
	}

	/** @return array{asn:int,country:string,name:string}|null */
	public static function get( string $file, int $asn ): ?array {
		$h = $asn > 0 ? @fopen( $file, 'rb' ) : false; // phpcs:ignore
		if ( ! $h ) {
			return null;
		}
		try {
			$n = self::count( $h );
			for ( $lo = 0, $hi = $n - 1; $lo <= $hi; ) {
				$mid = ( $lo + $hi ) >> 1;
				fseek( $h, 12 + $mid * self::SIZE );
				$row = self::row( (string) fread( $h, self::SIZE ) );
				if ( ! $row ) {
					return null;
				}
				if ( $row['asn'] === $asn ) {
					fseek( $h, 12 + $n * self::SIZE + $row['at'] );
					return [ 'asn' => $asn, 'country' => $row['country'], 'name' => $row['len'] ? (string) fread( $h, $row['len'] ) : '' ];
				}
				if ( $row['asn'] < $asn ) {
					$lo = $mid + 1;
				} else {
					$hi = $mid - 1;
				}
			}
			return null;
		} finally {
			fclose( $h );
		}
	}

	/**
	 * Networks whose name contains every word. Names that begin with the text come first.
	 *
	 * @return array{items:array[],total:int}
	 */
	public static function search( string $file, string $query, int $limit = 50 ): array {
		$words = array_values( array_filter( preg_split( '/\s+/u', mb_strtolower( trim( $query ) ) ) ?: [], 'strlen' ) );
		$h     = $words ? @fopen( $file, 'rb' ) : false; // phpcs:ignore
		if ( ! $h ) {
			return [ 'items' => [], 'total' => 0 ];
		}
		$n     = self::count( $h );
		$index = $n ? (string) stream_get_contents( $h, $n * self::SIZE ) : '';
		$text  = (string) stream_get_contents( $h );
		fclose( $h );
		$first = [];
		$other = [];
		$total = 0;
		foreach ( self::candidates( $words, $index, $text, $n ) as $i ) {
			$row = self::row( substr( $index, $i * self::SIZE, self::SIZE ) );
			if ( ! $row ) {
				break;
			}
			$name = substr( $text, $row['at'], $row['len'] );
			$low  = mb_strtolower( $name );
			foreach ( $words as $word ) {
				if ( ! str_contains( $low, $word ) ) {
					continue 2;
				}
			}
			++$total;
			$item = [ 'asn' => $row['asn'], 'country' => $row['country'], 'name' => $name ];
			if ( str_starts_with( $low, $words[0] ) ) {
				$first[] = $item;
			} elseif ( count( $other ) < $limit ) {
				$other[] = $item;
			}
		}
		return [ 'items' => array_slice( array_merge( $first, $other ), 0, $limit ), 'total' => $total ];
	}

	/** Rows that contain the longest plain word somewhere; all rows when no word is plain. Looking at 90,000 names one by one takes a second. */
	private static function candidates( array $words, string $index, string $text, int $n ): iterable {
		$plain = array_filter( $words, static fn( $w ) => ! preg_match( '/[^\x20-\x7e]/', $w ) );
		if ( ! $plain ) {
			yield from $n ? range( 0, $n - 1 ) : [];
			return;
		}
		usort( $plain, static fn( $a, $b ) => strlen( $b ) <=> strlen( $a ) );
		$low  = strtolower( $text );
		$from = 0;
		while ( $from < strlen( $low ) && false !== ( $at = strpos( $low, $plain[0], $from ) ) ) { // phpcs:ignore
			for ( $lo = 0, $hi = $n - 1; $lo <= $hi; ) {
				$mid = ( $lo + $hi ) >> 1;
				if ( unpack( 'N', $index, $mid * self::SIZE + 4 )[1] <= $at ) {
					$lo = $mid + 1;
				} else {
					$hi = $mid - 1;
				}
			}
			if ( $hi < 0 ) {
				return;
			}
			yield $hi;
			$from = $hi + 1 < $n ? max( $at + 1, unpack( 'N', $index, ( $hi + 1 ) * self::SIZE + 4 )[1] ) : strlen( $low );
		}
	}

	/** Number of names; 0 when the file is missing or damaged. */
	public static function size( string $file ): int {
		$h = @fopen( $file, 'rb' ); // phpcs:ignore
		if ( ! $h ) {
			return 0;
		}
		$n = self::count( $h );
		fclose( $h );
		return $n;
	}

	/** @param resource $h */
	private static function count( $h ): int {
		$head = (string) fread( $h, 12 );
		$n    = 12 === strlen( $head ) && str_starts_with( $head, self::MAGIC ) ? (int) unpack( 'N', $head, 8 )[1] : 0;
		return ( fstat( $h )['size'] ?? 0 ) >= 12 + $n * self::SIZE ? $n : 0;
	}

	private static function row( string $raw ): ?array {
		if ( self::SIZE !== strlen( $raw ) ) {
			return null;
		}
		$r = unpack( 'Nasn/Nat/Clen', $raw );
		return $r + [ 'country' => trim( substr( $raw, 9, 2 ) ) ];
	}
}
