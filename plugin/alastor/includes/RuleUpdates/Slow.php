<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\RuleUpdates;

defined( 'ABSPATH' ) || exit;

/**
 * Looks for patterns that need far too many steps on an awkward text. Without any WordPress code, because the tools use it too.
 *
 * It reads the pattern and builds texts from it: what the pattern wants up to each repeated part, then a long run of
 * what this part accepts, then an end that does not fit. Steps are counted, not time, so the answer is the same on
 * every server. It finds the usual mistakes. It cannot prove that a pattern is always fast.
 */
final class Slow {

	private const RUN   = 300;  // Characters in a run.
	private const TEXTS = 1500; // Most texts for one pattern.
	private const STEPS = '1000000'; // Work that grows with the square of the text stays below it, as in many good rules. Its cube does not.
	private const ABC   = "a1 \n(,;\"'<>/\\=.:-_\$%&?!#@*+[]{}|^~`)\tbcdefghijklmnopqrstuvwxyz023456789ABCDEFGHIJKLMNOPQRSTUVWXYZ\r";

	private string $p;
	private int $at = 0;
	/** @var array<string,true> What comes before a repeated part. */
	private array $before = [ '' => true ];
	/** @var array<string,true> Pieces that a repeated part accepts. */
	private array $pieces = [];
	/** @var array<string,string> Source of a single-character part => the characters it accepts. */
	private array $sets = [];

	private function __construct( string $p, private string $flags ) {
		$this->p = $p;
	}

	/** True when the pattern is slow. The caller has checked that it compiles. */
	public static function is( string $p, string $flags ): bool {
		$old = ini_set( 'pcre.backtrack_limit', self::STEPS ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- Only for this one test, and set back below.
		try {
			return ( new self( $p, $flags ) )->test();
		} finally {
			ini_set( 'pcre.backtrack_limit', (string) $old ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- Sets the old value back.
		}
	}

	private function test(): bool {
		$whole = $this->branches( '', 0 );
		// Characters that one part accepts, and those that two parts accept: there the engine has a choice.
		$chars = array_fill_keys( [ 'a', '1', ' ', "\n" ], true );
		$sets  = array_slice( array_values( array_unique( array_filter( $this->sets, 'strlen' ) ) ), 0, 40 );
		foreach ( $sets as $i => $one ) {
			$chars[ $one[0] ] = true;
			foreach ( array_slice( $sets, $i + 1 ) as $two ) {
				$both = strpbrk( $one, $two );
				if ( false !== $both ) {
					$chars[ $both[0] ] = true;
				}
			}
		}
		$runs = array_map( static fn( $c ) => str_repeat( (string) $c, self::RUN ), array_slice( array_keys( $chars ), 0, 40 ) );
		foreach ( array_slice( array_keys( $this->pieces ), 0, 30 ) as $piece ) {
			$runs[] = self::fill( (string) $piece );
		}
		array_push( $runs, self::fill( $whole ), self::fill( substr( $whole, 0, -1 ) ), self::fill( 'a ' ), self::fill( 'a,' ) );
		// Without the shortcuts of the engine: a real text can contain what they look for. The limit counts each starting
		// place anew, so for a bare run the places are a part of the pattern and count together.
		$end  = '~' . $this->flags . 'A';
		$here = '~(*NO_JIT)(*NO_START_OPT)(*NO_AUTO_POSSESS)' . str_replace( '~', '\~', $this->p );
		$any  = '~(*NO_JIT)(*NO_START_OPT)(*NO_AUTO_POSSESS)(?s:.*?)(?:' . str_replace( '~', '\~', $this->p ) . ( str_contains( $this->flags, 'x' ) ? "\n)" : ')' ); // The new line ends a remark.
		$n = 0;
		foreach ( array_keys( $this->before ) as $start ) {
			$start = (string) $start;
			foreach ( $runs as $run ) {
				if ( ++$n > self::TEXTS ) {
					return false;
				}
				if ( self::stops( ( '' === $start || str_contains( $this->p, '(?<=' ) ? $any : $here ) . $end, $start . $run . "\x01" ) ) {
					return true;
				}
			}
		}
		return false;
	}

	private static function stops( string $re, string $text ): bool {
		return false === @preg_match( $re, $text ) && in_array( preg_last_error(), [ PREG_BACKTRACK_LIMIT_ERROR, PREG_RECURSION_LIMIT_ERROR ], true ); // phpcs:ignore
	}

	private static function fill( string $piece ): string {
		return '' === $piece ? '' : str_repeat( $piece, max( 2, intdiv( self::RUN, strlen( $piece ) ) ) );
	}

	/** Reads "a|b|c" up to the closing bracket. Returns a text that fits the first one. */
	private function branches( string $before, int $deep, array &$all = [] ): string {
		$all = [ $this->sequence( $before, $deep ) ];
		while ( '|' === $this->char() ) {
			++$this->at;
			$all[] = $this->sequence( $before, $deep );
		}
		return $all[0];
	}

	private function sequence( string $before, int $deep ): string {
		$text = '';
		while ( '' !== $this->char() && '|' !== $this->char() && ')' !== $this->char() ) {
			$from = $this->at;
			$kept = $this->before;
			$all  = [];
			$one  = '(' === $this->char() ? $this->group( $before . $text, $deep, $all ) : $this->single();
			[ $min, $many ] = $this->times();
			if ( $many ) {
				$this->before[ substr( $before . $text, -2000 ) ] = true;
				foreach ( $all ?: [ $one ] as $piece ) {
					strlen( $piece ) > 1 && $this->pieces[ substr( $piece, 0, 200 ) ] = true;
				}
			} elseif ( $this->at === $from ) {
				++$this->at; // Never stand still.
			}
			$text = substr( $text . str_repeat( $one, max( 1, min( $min, 100 ) ) ), 0, 2000 );
		}
		return $text;
	}

	private function group( string $before, int $deep, array &$all ): string {
		++$this->at;
		$rest = substr( $this->p, $this->at, 80 );
		if ( '*' === ( $rest[0] ?? '' ) || str_starts_with( $rest, '?#' ) || preg_match( '/^\?[a-zA-Z^-]*\)/', $rest ) ) {
			// A command, a remark or flags for the rest: no text.
			$this->at = ( strpos( $this->p, ')', $this->at ) ?: strlen( $this->p ) ) + 1;
			return '';
		}
		$look = preg_match( '/^\?<?[=!]/', $rest );
		if ( preg_match( '/^\?(?:<?[=!]|P?<\w+>|\'\w+\'|[a-zA-Z^-]*:|[>|])/', $rest, $m ) ) {
			$this->at += strlen( $m[0] );
		}
		$text = $deep < 50 ? $this->branches( $before, $deep + 1, $all ) : '';
		++$this->at;
		$all = $look ? [] : $all;
		return $look && ! str_starts_with( $rest, '?<=' ) ? '' : $text;
	}

	/** One character, class or escape. Returns a character that fits, or nothing for a place such as "^" or "\b". */
	private function single(): string {
		$rest = substr( $this->p, $this->at );
		if ( str_contains( $this->flags, 'x' ) && preg_match( '/^(?:\s+|#[^\n]*\n?)/', $rest, $m ) ) {
			$this->at += strlen( $m[0] );
			return '';
		}
		if ( ! preg_match( '/^(?:\[\^?\]?(?:\[:\^?\w+:\]|\\\\.|[^\]\\\\])*\]|\\\\x\{[0-9a-f]+\}|\\\\x[0-9a-f]{0,2}|\\\\[pP](?:\{[^}]*\}|.)|\\\\[gk](?:\{[^}]*\}|<[^>]*>|\'[^\']*\'|-?\d+)|\\\\.|.)/is', $rest, $m ) ) {
			++$this->at;
			return '';
		}
		$this->at += strlen( $m[0] );
		if ( in_array( $m[0], [ '^', '$' ], true ) || preg_match( '/^\\\\(?:[bBAzZGKQE1-9gk])/', $m[0] ) ) {
			return '';
		}
		if ( ! isset( $this->sets[ $m[0] ] ) ) {
			$found = @preg_match_all( '~' . str_replace( '~', '\~', $m[0] ) . '~' . str_replace( [ 'x', 'A', 'D', 'U' ], '', $this->flags ), self::ABC, $f ); // phpcs:ignore
			$this->sets[ $m[0] ] = $found ? implode( '', $f[0] ) : '';
		}
		return $this->sets[ $m[0] ][0] ?? '';
	}

	/** @return array{0:int,1:bool} How often at least, and whether the number is open or large. */
	private function times(): array {
		if ( ! preg_match( '/^(?:([*+?])|\{(\d*)(,?)(\d*)\})[?+]?/', substr( $this->p, $this->at, 40 ), $m ) || ( '' === $m[1] && '' === $m[2] . $m[4] ) ) {
			return [ 1, false ];
		}
		$this->at += strlen( $m[0] );
		if ( '' !== $m[1] ) {
			return [ 1, '?' !== $m[1] ];
		}
		return [ max( 1, (int) $m[2] ), '' === $m[4] ? '' !== $m[3] : (int) $m[4] > 9 ];
	}

	private function char(): string {
		return $this->p[ $this->at ] ?? '';
	}
}
