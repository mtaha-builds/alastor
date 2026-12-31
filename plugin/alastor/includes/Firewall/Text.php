<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

use Alastor\Core\Db;
use Alastor\Core\Redact;

defined( 'ABSPATH' ) || exit;

/**
 * Undoes the usual disguises, so one rule covers many spellings.
 */
final class Text {

	/** Lower case, decoded up to three times, without SQL comments and control characters. */
	public static function normal( string $raw ): string {
		$t = $raw;
		for ( $i = 0; $i < 3 && str_contains( $t, '%' ); $i++ ) {
			$next = rawurldecode( (string) preg_replace( '/%u00([0-9a-f]{2})/i', '%$1', $t ) );
			if ( $next === $t ) {
				break;
			}
			$t = $next;
		}
		if ( str_contains( $t, '&' ) ) {
			$t = html_entity_decode( (string) preg_replace( '/&(tab|newline);/i', '', $t ), ENT_QUOTES | ENT_HTML5, 'UTF-8' );
		}
		// Overlong forms of dot, slash and backslash.
		$t = str_replace( [ "\xc0\xae", "\xc0\xaf", "\xc1\x9c" ], [ '.', '/', '\\' ], $t );
		$t = (string) preg_replace( '/[\x00-\x08\x0e-\x1f\x7f]+/', '', $t );
		if ( str_contains( $t, '/*' ) ) {
			// MySQL runs what is inside /*! ... */, and MariaDB also /*M! ... */.
			$whole = (string) preg_replace( '~/\*M?!\d*(.{0,500}?)\*/~s', ' $1 ', $t );
			$t     = (string) preg_replace( '~/\*.{0,500}?\*/~s', ' ', $whole );
			// Inside a text in quotes this is no comment. A quote in it can then end the text, so both readings count.
			if ( preg_replace( '~/\*[^\'"`]{0,500}?\*/~', ' ', $whole ) !== $t ) {
				$t .= ' ' . $whole;
			}
		}
		return strtolower( (string) preg_replace( '/\s+/', ' ', $t ) );
	}

	/** True for values that no rule can match: letters, digits and harmless signs. */
	public static function is_plain( string $raw ): bool {
		return ! preg_match( '/[^\w .,@:+-]|\.\.|select|script:|^\s*Tzo|administrator/i', $raw );
	}

	/** A short part around the match, without secrets. */
	public static function snippet( string $text, string $match, string $field ): string {
		if ( preg_match( '/([\w-]+)\]?$/', $field, $m ) && Redact::is_secret_key( $m[1] ) ) {
			return Redact::MARK;
		}
		$at    = max( 0, (int) strpos( $text, $match ) - 30 );
		$short = Db::text( substr( $text, $at, min( 160, strlen( $match ) + 60 ) ) );
		$short = (string) preg_replace( '/[\w.+-]+@[\w-]+\.[\w.-]+/', '[email]', $short );
		return ( $at > 0 ? '... ' : '' ) . Redact::text( $short );
	}
}
