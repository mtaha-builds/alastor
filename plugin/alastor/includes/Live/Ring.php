<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Live;

defined( 'ABSPATH' ) || exit;

/**
 * A file with a fixed number of places of a fixed size. When it is full, the newest line takes the place of
 * the oldest one, so the file can never grow beyond LIMIT bytes, however many requests arrive.
 */
final class Ring {

	public const PLACES = 2000;
	public const SIZE   = 320;
	public const HEAD   = 32;
	public const LIMIT  = self::HEAD + self::PLACES * self::SIZE;
	private const MARK  = 'ALLIVE1 ';

	public function __construct( private string $file ) {}

	public function create(): bool {
		return false !== @file_put_contents( $this->file, self::head( 0 ), LOCK_EX ) && @chmod( $this->file, 0600 ); // phpcs:ignore
	}

	/** Writes one line of at most SIZE - 1 bytes. Never waits: when another request writes at this moment, the line is left out. */
	public function add( string $line ): bool {
		$h = @fopen( $this->file, 'r+b' ); // phpcs:ignore -- does not create a file that was deleted.
		if ( ! $h ) {
			return false;
		}
		$free = false;
		for ( $i = 0; $i < 3 && ! ( $free = flock( $h, LOCK_EX | LOCK_NB ) ); $i++ ) { // phpcs:ignore
			usleep( 100 );
		}
		$n = $free ? self::count( (string) fread( $h, self::HEAD ) ) : null; // phpcs:ignore
		if ( null !== $n && strlen( $line ) < self::SIZE ) {
			fseek( $h, self::HEAD + ( $n % self::PLACES ) * self::SIZE );
			@fwrite( $h, str_pad( $line, self::SIZE - 1 ) . "\n" ); // phpcs:ignore
			rewind( $h );
			@fwrite( $h, self::head( $n + 1 ) ); // phpcs:ignore -- a full disk must not fill the error log too.
		}
		fclose( $h ); // phpcs:ignore -- also gives the lock back.
		return null !== $n;
	}

	/** @return array<int,string> Number of the line => text, newest first. */
	public function lines(): array {
		$h = @fopen( $this->file, 'rb' ); // phpcs:ignore
		if ( ! $h ) {
			return [];
		}
		flock( $h, LOCK_SH );
		$n    = self::count( (string) fread( $h, self::HEAD ) ); // phpcs:ignore
		$text = null === $n ? '' : (string) stream_get_contents( $h, self::LIMIT );
		fclose( $h ); // phpcs:ignore
		$out = [];
		for ( $i = (int) $n - 1; $i >= max( 0, (int) $n - self::PLACES ); $i-- ) {
			$line = rtrim( substr( $text, ( $i % self::PLACES ) * self::SIZE, self::SIZE ), "\0\n " );
			if ( '' !== $line ) {
				$out[ $i + 1 ] = $line;
			}
		}
		return $out;
	}

	/** Overwrites every line for which $old says true. */
	public function wipe( callable $old ): int {
		$h = @fopen( $this->file, 'r+b' ); // phpcs:ignore
		if ( ! $h || ! flock( $h, LOCK_EX ) ) {
			return 0;
		}
		$gone = 0;
		for ( $i = 0; $i < self::PLACES; $i++ ) {
			fseek( $h, self::HEAD + $i * self::SIZE );
			$line = fread( $h, self::SIZE ); // phpcs:ignore
			if ( ! is_string( $line ) || '' === $line ) {
				break;
			}
			$line = rtrim( $line, "\0\n " );
			if ( '' !== $line && $old( $line ) ) {
				fseek( $h, self::HEAD + $i * self::SIZE );
				fwrite( $h, str_repeat( ' ', self::SIZE - 1 ) . "\n" ); // phpcs:ignore
				++$gone;
			}
		}
		fclose( $h ); // phpcs:ignore
		return $gone;
	}

	private static function head( int $n ): string {
		return str_pad( self::MARK . $n, self::HEAD - 1 ) . "\n";
	}

	private static function count( string $head ): ?int {
		return str_starts_with( $head, self::MARK ) ? (int) trim( substr( $head, strlen( self::MARK ) ) ) : null;
	}
}
