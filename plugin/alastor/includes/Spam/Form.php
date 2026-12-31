<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Spam;

use Alastor\Core\Crypto;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The two fields ALASTOR adds to a form: one that people cannot see, and a signed
 * time stamp. Neither says anything about the visitor, so a page cache may keep them.
 */
final class Form {

	public const TRAP = 'al_note';
	public const TIME = 'al_made';

	public static function stamp( string $form, ?int $time = null ): string {
		$time ??= time();
		return $time . '.' . self::sign( $form, $time );
	}

	private static function sign( string $form, int $time ): string {
		return substr( Crypto::hmac( $form . '|' . $time, 'spam-form' ), 0, 32 );
	}

	/** Prints the fields. $form names the form, the same text is needed when it is read. */
	public static function fields( string $form ): void {
		printf(
			'<div style="position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%%)" aria-hidden="true"><label>%1$s <input type="text" name="%2$s" value="" tabindex="-1" autocomplete="off"></label></div><input type="hidden" name="%3$s" value="%4$s">',
			esc_html__( 'Leave this field empty', 'alastor' ),
			esc_attr( self::TRAP ),
			esc_attr( self::TIME ),
			esc_attr( self::stamp( $form ) )
		);
	}

	/**
	 * Reads the fields from a sent form.
	 *
	 * @return array{trap:bool,time:string,seconds:int,strict:bool}
	 */
	public static function read( array $post, string $form, bool $strict = false ): array {
		$trap  = $post[ self::TRAP ] ?? '';
		$stamp = $post[ self::TIME ] ?? '';
		$out   = [ 'trap' => ! is_string( $trap ) || '' !== trim( $trap ), 'time' => 'ok', 'seconds' => 0, 'strict' => $strict ];
		if ( '' === $stamp ) {
			return [ 'time' => 'missing' ] + $out;
		}
		if ( ! is_string( $stamp ) || ! preg_match( '/^(\d{9,11})\.([0-9a-f]{32})$/D', $stamp, $m ) || ! hash_equals( self::sign( $form, (int) $m[1] ), $m[2] ) ) {
			return [ 'time' => 'invalid' ] + $out;
		}
		// A server whose clock is slightly ahead can have made the page: no conclusion from that.
		$out['seconds'] = max( 0, time() - (int) $m[1] );
		if ( time() >= (int) $m[1] && $out['seconds'] < (int) Settings::get( 'spam.min_seconds', 3 ) ) {
			$out['time'] = 'fast';
		} elseif ( $out['seconds'] > (int) Settings::get( 'spam.max_days', 60 ) * DAY_IN_SECONDS ) {
			$out['time'] = 'old';
		}
		return $out;
	}
}
