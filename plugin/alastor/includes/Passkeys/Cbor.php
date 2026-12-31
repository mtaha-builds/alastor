<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Passkeys;

defined( 'ABSPATH' ) || exit;

/**
 * Reads the small part of CBOR (RFC 8949) that authenticators send: whole
 * numbers, bytes, text, lists, maps, true, false and null. Everything else,
 * and every unusual way of writing these, is refused.
 */
final class Cbor {

	private const DEPTH = 6;
	private const ITEMS = 256;

	private int $at    = 0;
	private int $items = 0;

	private function __construct( private readonly string $data ) {}

	/** The one value that fills the whole text. Byte strings come back as Bytes objects, so they are never taken for text. */
	public static function decode( string $data ): mixed {
		[ $value, $end ] = self::first( $data );
		if ( strlen( $data ) !== $end ) {
			throw new Refused( 'cbor_rest' );
		}
		return $value;
	}

	/** @return array{0:mixed,1:int} The first value and the number of bytes it took. */
	public static function first( string $data ): array {
		$r = new self( $data );
		$v = $r->value( 0 );
		return [ $v, $r->at ];
	}

	private function value( int $depth ): mixed {
		if ( $depth > self::DEPTH || ++$this->items > self::ITEMS ) {
			throw new Refused( 'cbor_size' );
		}
		$head  = ord( $this->take( 1 ) );
		$major = $head >> 5;
		$info  = $head & 31;
		if ( 7 === $major ) {
			return match ( $info ) {
				20      => false,
				21      => true,
				22      => null,
				default => throw new Refused( 'cbor_type' ),
			};
		}
		$n = $this->number( $info );
		switch ( $major ) {
			case 0:
				return $n;
			case 1:
				return -1 - $n;
			case 2:
				return new Bytes( $this->take( $n ) );
			case 3:
				$text = $this->take( $n );
				if ( 1 !== preg_match( '//u', $text ) ) {
					throw new Refused( 'cbor_text' );
				}
				return $text;
			case 4:
				$list = [];
				for ( $i = 0; $i < $n; $i++ ) {
					$list[] = $this->value( $depth + 1 );
				}
				return $list;
			case 5:
				$map = [];
				for ( $i = 0; $i < $n; $i++ ) {
					$key = $this->value( $depth + 1 );
					// PHP turns the text "1" into the number 1 as a key, so such a text is not taken.
					if ( ! is_int( $key ) && ( ! is_string( $key ) || (string) (int) $key === $key ) ) {
						throw new Refused( 'cbor_key' );
					}
					if ( array_key_exists( $key, $map ) ) {
						throw new Refused( 'cbor_twice' );
					}
					$map[ $key ] = $this->value( $depth + 1 );
				}
				return $map;
		}
		throw new Refused( 'cbor_type' ); // Tags.
	}

	/** The number in the first byte or behind it. It must be written in the shortest form. */
	private function number( int $info ): int {
		if ( $info < 24 ) {
			return $info;
		}
		$size = [ 24 => 1, 25 => 2, 26 => 4, 27 => 8 ][ $info ] ?? throw new Refused( 'cbor_length' );
		$n    = 0;
		foreach ( str_split( $this->take( $size ) ) as $i => $byte ) {
			if ( 8 === $size && 0 === $i && ord( $byte ) > 127 ) {
				throw new Refused( 'cbor_number' );
			}
			$n = ( $n << 8 ) | ord( $byte );
		}
		if ( $n < [ 1 => 24, 2 => 256, 4 => 65536, 8 => 4294967296 ][ $size ] ) {
			throw new Refused( 'cbor_number' );
		}
		return $n;
	}

	private function take( int $n ): string {
		if ( $n < 0 || $n > strlen( $this->data ) - $this->at ) {
			throw new Refused( 'cbor_end' );
		}
		$part      = substr( $this->data, $this->at, $n );
		$this->at += $n;
		return $part;
	}
}
