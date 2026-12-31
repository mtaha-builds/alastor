<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Budget;

defined( 'ABSPATH' ) || exit;

/**
 * Reads a whole backup back: every archive file against its hash, then every
 * stored file and table block against the index.
 */
final class Verifier {

	/** $only_parts compares the archive files with their hashes and stops there. */
	public static function start( bool $parts = true, bool $only_parts = false ): array {
		return [ 'only' => $only_parts, 'phase' => $parts ? 'parts' : 'entries', 'n' => 0, 'o' => 0, 'h' => null, 'at' => [ 0, 0 ], 'seg' => 0, 'done' => 0, 'files' => 0, 'tables' => 0 ];
	}

	/** One slice. Throws when something does not match. "phase" is "end" when everything did. */
	public static function step( Reader $r, array $v, Budget $budget ): array {
		if ( 'parts' === $v['phase'] ) {
			$files = $r->files();
			while ( $v['n'] < count( $files ) ) {
				$f = $files[ $v['n'] ];
				if ( ! is_file( "$r->dir/{$f['file']}" ) || filesize( "$r->dir/{$f['file']}" ) !== $f['size'] ) {
					throw new Damaged( sprintf( 'The file %s is missing or does not have its recorded size.', $f['file'] ) );
				}
				[ $hash, $v['o'], $v['h'] ] = self::hash( "$r->dir/{$f['file']}", $v['o'], $v['h'], $budget );
				if ( null === $hash ) {
					return $v;
				}
				if ( $hash !== $f['sha256'] ) {
					throw new Damaged( sprintf( 'The file %s does not match its recorded hash.', $f['file'] ) );
				}
				++$v['n'];
				[ $v['o'], $v['h'] ] = [ 0, null ];
			}
			$v['phase'] = $v['only'] ? 'end' : 'entries';
			if ( $v['only'] ) {
				return $v;
			}
		}
		foreach ( $r->entries( $v['at'] ) as $next => $e ) {
			if ( isset( $e['t'] ) ) {
				$rows = 0;
				foreach ( $e['s'] as [ $part, $offset, $len, $n ] ) {
					$sql = $r->segment( $r->part_name( (int) $part ), (int) $offset, (int) $len );
					if ( ! str_ends_with( $sql, ";\n" ) ) {
						throw new Damaged( sprintf( 'The data of table %s is incomplete.', $e['t'] ) );
					}
					$rows += $n;
				}
				if ( $rows !== $e['r'] ) {
					throw new Damaged( sprintf( 'Table %s has %d rows in the backup but %d were counted.', $e['t'], $rows, $e['r'] ) );
				}
				++$v['tables'];
			} elseif ( isset( $e['f'] ) ) {
				$hash = null === $v['h'] ? hash_init( 'sha256' ) : self::wake( $v['h'] );
				$size = 0;
				foreach ( $r->content( $e, $v['seg'] ) as $n => $text ) {
					hash_update( $hash, $text );
					if ( $n < count( $e['s'] ) && ! $budget->ok() ) {
						return [ 'seg' => $n, 'h' => self::sleep( $hash ) ] + $v;
					}
				}
				if ( hash_final( $hash ) !== $e['h'] ) {
					throw new Damaged( sprintf( 'The stored copy of %s does not match its recorded hash.', $e['f'] ) );
				}
				[ $v['seg'], $v['h'] ] = [ 0, null ];
				++$v['files'];
			}
			$v['at'] = $next;
			++$v['done'];
			if ( ! $budget->ok() ) {
				return $v;
			}
		}
		$v['phase'] = 'end';
		return $v;
	}

	/** Hash of a large file over several requests. The first item is null until the end is reached. */
	public static function hash( string $file, int $offset, ?string $state, Budget $budget ): array {
		$hash = null === $state ? hash_init( 'sha256' ) : self::wake( $state );
		$h    = fopen( $file, 'rb' );
		if ( ! $h ) {
			throw new \RuntimeException( 'A backup file could not be opened.' );
		}
		$size = (int) fstat( $h )['size'];
		fseek( $h, $offset );
		try {
			while ( ! feof( $h ) ) {
				$text = (string) fread( $h, MB_IN_BYTES );
				hash_update( $hash, $text );
				$offset += strlen( $text );
				if ( $offset < $size && ! $budget->ok() ) {
					return [ null, $offset, self::sleep( $hash ) ];
				}
			}
		} finally {
			fclose( $h );
		}
		return [ hash_final( $hash ), $offset, null ];
	}

	public static function sleep( \HashContext $h ): string {
		return base64_encode( serialize( $h ) ); // phpcs:ignore -- own data in the job checkpoint.
	}

	public static function wake( string $text ): \HashContext {
		$h = unserialize( (string) base64_decode( $text ), [ 'allowed_classes' => [ 'HashContext' ] ] ); // phpcs:ignore
		return $h instanceof \HashContext ? $h : throw new \RuntimeException( 'The saved state of this job is not valid.' );
	}
}
