<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Detection;

use Alastor\Core\Redact;

defined( 'ABSPATH' ) || exit;

/**
 * Small helpers for looking at text that is never run.
 */
final class Text {

	public static function line( string $text, int $offset ): int {
		return 1 + substr_count( $text, "\n", 0, min( max( 0, $offset ), strlen( $text ) ) );
	}

	/** Shannon entropy in bits per byte. Packed or encrypted data is close to 6 for base64 and 8 for binary. */
	public static function entropy( string $s ): float {
		$n = strlen( $s );
		if ( 0 === $n ) {
			return 0.0;
		}
		$e = 0.0;
		foreach ( count_chars( $s, 1 ) as $c ) {
			$p  = $c / $n;
			$e -= $p * log( $p, 2 );
		}
		return $e;
	}

	/** Short part of the text around an offset: printable, long strings shortened, secrets removed. */
	public static function snippet( string $text, int $offset, int $length = 0 ): string {
		$from  = strrpos( substr( $text, 0, $offset ), "\n" );
		$from  = false === $from ? 0 : $from + 1;
		$to    = strpos( $text, "\n", min( strlen( $text ), $offset + $length ) );
		$to    = false === $to ? strlen( $text ) : $to;
		$start = max( $from, $offset - 120 );
		// Redact on a wide part first, so a secret cut in half is not missed.
		$part  = substr( $text, $start, min( 4000, max( 1, $to - $start ) ) );
		return ( $start > $from ? '... ' : '' ) . self::clean( $part, 420 );
	}

	public static function clean( string $part, int $max = 420 ): string {
		$part = (string) preg_replace( '/[^\x09\x0A\x20-\x7E\xA0-\xFF]/', '.', $part );
		$part = Redact::text( $part );
		$part = (string) preg_replace_callback( '~[A-Za-z0-9+/=%\\\\]{90,}~', static fn( $m ) => substr( $m[0], 0, 40 ) . '[... ' . strlen( $m[0] ) . ' characters ...]' . substr( $m[0], -10 ), $part );
		$part = mb_scrub( $part, 'UTF-8' );
		return mb_strlen( $part ) > $max ? mb_substr( $part, 0, $max ) . ' ...' : trim( $part, "\r\n" );
	}
}
