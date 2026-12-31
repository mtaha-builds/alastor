<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Hardening;

defined( 'ABSPATH' ) || exit;

/**
 * Edits the text of wp-config.php. It is read as text and never run. New
 * lines go into one marked block; an older line with the same name is kept as
 * a comment, so taking the block out gives the original text back.
 */
final class ConfigFile {

	private const BEGIN = '/* BEGIN ALASTOR: written by the ALASTOR plugin. Change it under Hardening. */';
	private const END   = '/* END ALASTOR */';
	private const KEEP  = '/* ALASTOR switched this line off: ';

	public const SALTS = [ 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' ];

	/**
	 * define() lines with a plain value.
	 *
	 * @return array<array{name:string,start:int,end:int,value:string,simple:bool}> "simple": it stands alone, outside of any condition.
	 */
	public static function defines( string $code ): array {
		$out    = [];
		$tokens = \PhpToken::tokenize( $code );
		$n      = count( $tokens );
		$depth  = 0;
		$last   = null;
		for ( $i = 0; $i < $n; $i++ ) {
			$t = $tokens[ $i ];
			if ( $t->is( [ T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ] ) ) {
				continue;
			}
			if ( $t->is( '{' ) ) {
				++$depth;
			} elseif ( $t->is( '}' ) ) {
				--$depth;
			}
			if ( $t->is( T_STRING ) && 'define' === strtolower( $t->text ) ) {
				$alone = 0 === $depth && ( null === $last || $last->is( [ ';', '}', T_OPEN_TAG ] ) );
				$name  = '';
				$value = '';
				$level = 0;
				$part  = 0;
				for ( $j = $i + 1; $j < $n; $j++ ) {
					$u = $tokens[ $j ];
					if ( $u->is( '(' ) && 1 === ++$level ) {
						continue;
					}
					if ( $u->is( ')' ) ) {
						--$level;
					}
					if ( $u->is( ';' ) ) {
						break;
					}
					if ( $u->is( ',' ) && 1 === $level ) {
						++$part;
					} elseif ( 0 === $part && $u->is( T_CONSTANT_ENCAPSED_STRING ) ) {
						$name = trim( $u->text, '\'"' );
					} elseif ( 1 === $part && $level > 0 && ! $u->is( [ T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ] ) ) {
						$value .= $u->text;
					}
				}
				if ( '' !== $name && $j < $n ) {
					$out[] = [ 'name' => $name, 'start' => $t->pos, 'end' => $tokens[ $j ]->pos + 1, 'value' => $value, 'simple' => $alone ];
				}
				$i    = $j;
				$last = $tokens[ $j ] ?? null;
				continue;
			}
			$last = $t;
		}
		return $out;
	}

	/** The text without anything ALASTOR added. */
	public static function strip( string $code ): string {
		$code = (string) preg_replace( '~' . preg_quote( self::BEGIN, '~' ) . '.*?' . preg_quote( self::END, '~' ) . '\R?~s', '', $code );
		return (string) preg_replace( '~' . preg_quote( self::KEEP, '~' ) . '(.*?) \*/~s', '$1', $code );
	}

	/**
	 * @param array<string,bool|string> $values  Constant => value. Empty removes the block.
	 * @param bool                      $silent  Also switch off display_errors.
	 */
	public static function with( string $code, array $values, bool $silent = false ): string|\WP_Error {
		$code = self::strip( $code );
		if ( ! $values && ! $silent ) {
			return $code;
		}
		foreach ( array_reverse( self::defines( $code ) ) as $d ) {
			if ( ! array_key_exists( $d['name'], $values ) ) {
				continue;
			}
			$line = substr( $code, $d['start'], $d['end'] - $d['start'] );
			if ( ! $d['simple'] || str_contains( $line, '*/' ) ) {
				/* translators: %s: name of a constant. */
				return new \WP_Error( 'alastor_config_complex', sprintf( __( '%s is set inside a condition in wp-config.php. ALASTOR does not change that; edit it by hand.', 'alastor' ), $d['name'] ), [ 'status' => 409 ] );
			}
			$code = substr( $code, 0, $d['start'] ) . self::KEEP . $line . ' */' . substr( $code, $d['end'] );
		}
		if ( ! preg_match( '/^<\?php(\r\n|\n|\s)/', $code, $m ) || preg_match( '/^\s*(declare\s*\(|namespace\s)/mi', $code ) ) {
			return new \WP_Error( 'alastor_config_start', __( 'wp-config.php does not start in the usual way, so ALASTOR leaves it alone.', 'alastor' ), [ 'status' => 409 ] );
		}
		$eol   = str_contains( $code, "\r\n" ) ? "\r\n" : "\n";
		$lines = [ self::BEGIN ];
		foreach ( $values as $name => $value ) {
			$lines[] = 'define( ' . var_export( (string) $name, true ) . ', ' . var_export( $value, true ) . ' );'; // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Writes a value as PHP code, not for debugging.
		}
		if ( $silent ) {
			$lines[] = "ini_set( 'display_errors', '0' );";
		}
		$lines[] = self::END;
		$at      = 5 + strlen( $m[1] );
		return substr( $code, 0, $at ) . implode( $eol, $lines ) . $eol . substr( $code, $at );
	}

	/** Replaces the eight security keys. Fails when one of them is missing, repeated or not a plain line. */
	public static function with_salts( string $code, array $salts ): string|\WP_Error {
		$found = [];
		foreach ( self::defines( $code ) as $d ) {
			if ( in_array( $d['name'], self::SALTS, true ) ) {
				if ( isset( $found[ $d['name'] ] ) || ! $d['simple'] || ! preg_match( '/^([\'"]).*\1$/s', $d['value'] ) ) {
					$found = [];
					break;
				}
				$found[ $d['name'] ] = $d;
			}
		}
		if ( count( $found ) !== 8 ) {
			return new \WP_Error( 'alastor_salts_place', __( 'The eight keys are not plain lines in wp-config.php. They may come from another file or from the server. Change them there.', 'alastor' ), [ 'status' => 409 ] );
		}
		usort( $found, static fn( $a, $b ) => $b['start'] <=> $a['start'] );
		foreach ( $found as $d ) {
			$code = substr( $code, 0, $d['start'] ) . sprintf( "define( '%s', '%s' );", $d['name'], $salts[ $d['name'] ] ) . substr( $code, $d['end'] );
		}
		return $code;
	}

	public static function new_salts(): array {
		$chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#%^&*()-_[]{}<>~+=,.;:/|';
		$out   = [];
		foreach ( self::SALTS as $name ) {
			$text = '';
			for ( $i = 0; $i < 64; $i++ ) {
				$text .= $chars[ random_int( 0, strlen( $chars ) - 1 ) ];
			}
			$out[ $name ] = str_replace( '*/', '*-', $text );
		}
		return $out;
	}
}
