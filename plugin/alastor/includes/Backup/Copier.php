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
 * Moves a backup to the storage and back, in pieces. The manifest goes last
 * on the way out, so a backup without one is known to be incomplete.
 */
final class Copier {

	public static function start(): array {
		return [ 'phase' => 'send', 'n' => 0, 'o' => 0, 'up' => [], 'h' => null, 'bytes' => 0 ];
	}

	/** @return array<int,array{file:string,size:int,sha256:string}> */
	private static function files( array $row ): array {
		$r = Reader::of( $row );
		return array_merge( $r->files(), [ [ 'file' => 'manifest.json', 'size' => (int) filesize( "$r->dir/manifest.json" ), 'sha256' => $row['manifest_sha'] ] ] );
	}

	/** Sends all files, then reads each one back and compares its hash. "phase" is "end" when both are done. */
	public static function push( array $row, Target $t, array $c, bool $read_back, Budget $budget ): array {
		$files = self::files( $row );
		$dir   = Store::dir( $row['uid'] );
		while ( 'send' === $c['phase'] ) {
			$f = $files[ $c['n'] ] ?? null;
			if ( ! $f ) {
				$c = [ 'phase' => $read_back ? 'read' : 'end', 'n' => 0, 'o' => 0 ] + $c;
				break;
			}
			$path = $row['uid'] . '/' . $f['file'];
			$data = (string) file_get_contents( "$dir/{$f['file']}", false, null, $c['o'], $t->piece( $f['size'] ) );
			if ( '' === $data ) {
				throw new Damaged( sprintf( 'The file %s is missing or empty on this server.', $f['file'] ) );
			}
			$c['up']     = $t->send( $path, $data, $c['o'], $f['size'], $c['up'] );
			$c['o']     += strlen( $data );
			$c['bytes'] += strlen( $data );
			if ( $c['o'] >= $f['size'] ) {
				if ( $t->size( $path ) !== $f['size'] ) {
					/* translators: %s: file name. */
					throw new \RuntimeException( sprintf( __( 'The size of %s in the storage is not right.', 'alastor' ), $f['file'] ) );
				}
				[ $c['o'], $c['up'] ] = [ 0, [] ];
				++$c['n'];
			}
			if ( ! $budget->ok() ) {
				return $c;
			}
		}
		return self::check( $row, $t, $files, $c, $budget );
	}

	/** Reads every file from the storage and compares hashes, without keeping the content. */
	public static function check( array $row, Target $t, ?array $files, array $c, Budget $budget ): array {
		$files ??= self::remote_files( $row );
		while ( 'read' === $c['phase'] ) {
			$f = $files[ $c['n'] ] ?? null;
			if ( ! $f ) {
				$c['phase'] = 'end';
				break;
			}
			$hash = null === $c['h'] ? hash_init( 'sha256' ) : Verifier::wake( $c['h'] );
			while ( $c['o'] < $f['size'] ) {
				$text = $t->read( $row['uid'] . '/' . $f['file'], $c['o'], min( 8 * MB_IN_BYTES, $f['size'] - $c['o'] ) );
				if ( '' === $text ) {
					throw new Damaged( sprintf( 'The copy of %s in the storage is incomplete.', $f['file'] ) );
				}
				hash_update( $hash, $text );
				$c['o']     += strlen( $text );
				$c['bytes'] += strlen( $text );
				if ( $c['o'] < $f['size'] && ! $budget->ok() ) {
					$c['h'] = Verifier::sleep( $hash );
					return $c;
				}
			}
			if ( hash_final( $hash ) !== $f['sha256'] ) {
				throw new Damaged( sprintf( 'The copy of %s in the storage does not match its hash.', $f['file'] ) );
			}
			[ $c['o'], $c['h'] ] = [ 0, null ];
			++$c['n'];
			if ( ! $budget->ok() ) {
				return $c;
			}
		}
		return $c;
	}

	private static function remote_files( array $row ): array {
		return array_merge( $row['meta']['parts'] ?? [], isset( $row['meta']['index'] ) ? [ $row['meta']['index'] ] : [] );
	}

	/** Downloads all files. Verify the backup afterwards; this only moves bytes. */
	public static function pull( array $row, Target $t, array $c, Budget $budget ): array {
		$dir = Store::dir( $row['uid'] );
		if ( ! wp_mkdir_p( $dir ) ) {
			throw new \RuntimeException( 'The backup folder could not be created.' );
		}
		if ( ! is_file( "$dir/manifest.json" ) ) {
			$text = self::manifest( $row['uid'], $t );
			if ( '' !== $row['manifest_sha'] && hash( 'sha256', $text ) !== $row['manifest_sha'] ) {
				throw new Damaged( 'The manifest in the storage is not the one of this backup.' );
			}
			file_put_contents( "$dir/manifest.json", $text );
		}
		$files = Reader::of( $row )->files();
		while ( isset( $files[ $c['n'] ] ) ) {
			$f    = $files[ $c['n'] ];
			$free = Store::free();
			if ( null !== $free && $free < $f['size'] - $c['o'] + 50 * MB_IN_BYTES ) {
				throw new Damaged( __( 'There is not enough free disk space to bring the backup back to this server.', 'alastor' ) );
			}
			$h = fopen( "$dir/{$f['file']}", 'c+b' );
			if ( ! $h || ! ftruncate( $h, $c['o'] ) ) {
				throw new \RuntimeException( 'A backup file could not be written.' );
			}
			fseek( $h, $c['o'] );
			try {
				while ( $c['o'] < $f['size'] ) {
					$text = $t->read( $row['uid'] . '/' . $f['file'], $c['o'], min( 8 * MB_IN_BYTES, $f['size'] - $c['o'] ) );
					if ( '' === $text || strlen( $text ) !== fwrite( $h, $text ) ) {
						throw new \RuntimeException( 'A backup file could not be read from the storage or written here.' );
					}
					$c['o']     += strlen( $text );
					$c['bytes'] += strlen( $text );
					if ( $c['o'] < $f['size'] && ! $budget->ok() ) {
						return $c;
					}
				}
			} finally {
				fclose( $h );
			}
			$c['o'] = 0;
			++$c['n'];
			if ( ! $budget->ok() ) {
				return $c;
			}
		}
		$c['phase'] = 'end';
		return $c;
	}

	public static function manifest( string $uid, Target $t ): string {
		$size = $t->size( "$uid/manifest.json" );
		if ( ! $size || $size > 50 * MB_IN_BYTES ) {
			throw new \RuntimeException( 'This backup has no manifest in the storage.' );
		}
		return $t->read( "$uid/manifest.json", 0, $size );
	}
}
