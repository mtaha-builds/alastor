<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Db;

defined( 'ABSPATH' ) || exit;

/**
 * Opens a finished backup. Nothing in the manifest is trusted before it has
 * been checked: it may come from a storage that somebody else can write to.
 */
final class Reader {

	public const SEGMENT = 4194304;

	public array $manifest;
	private ?Sealer $sealer = null;
	/** @var array<string,resource> */
	private array $open = [];

	public function __construct( public readonly string $dir, ?string $key = null, ?string $manifest_sha = null ) {
		clearstatcache( true, "$dir/manifest.json" ); // PHP sets the whole length aside before it reads, so only as much as the file has.
		$text = is_file( "$dir/manifest.json" ) ? (string) file_get_contents( "$dir/manifest.json", false, null, 0, min( 50 * MB_IN_BYTES, (int) filesize( "$dir/manifest.json" ) ) ) : '';
		if ( '' === $text ) {
			throw new \RuntimeException( 'The manifest of this backup is missing.' );
		}
		if ( null !== $manifest_sha && '' !== $manifest_sha && ! hash_equals( $manifest_sha, hash( 'sha256', $text ) ) ) {
			throw new \RuntimeException( 'The manifest was changed after this backup was made.' );
		}
		$this->manifest = self::parse( $text );
		if ( $this->manifest['encrypted'] ) {
			if ( null === $key ) {
				throw new \RuntimeException( 'This backup is encrypted and its key is not known on this site. Enter its passphrase.' );
			}
			$this->sealer = new Sealer( $key, $this->manifest['uid'] );
			$mac          = $this->manifest['mac'];
			if ( ! hash_equals( $this->sealer->mac( self::unsigned( $this->manifest ) ), $mac ) ) {
				throw new \RuntimeException( 'The manifest does not belong to this backup or was changed.' );
			}
		}
	}

	/** A Reader for a row of the backup list. */
	public static function of( array $row ): self {
		return new self( Store::dir( $row['uid'] ), $row['encrypted'] ? Sealer::kept( $row['data_key'] ) : null, $row['manifest_sha'] );
	}

	public static function unsigned( array $m ): string {
		unset( $m['mac'] );
		return (string) wp_json_encode( $m, JSON_UNESCAPED_SLASHES );
	}

	public static function parse( string $text ): array {
		$m  = json_decode( $text, true );
		$ok = is_array( $m ) && 'alastor-backup' === ( $m['format'] ?? '' ) && 1 === ( $m['version'] ?? 0 ) && is_string( $m['uid'] ?? null ) && Store::valid_uid( $m['uid'] )
			&& is_array( $m['parts'] ?? null ) && is_array( $m['index']['segs'] ?? null ) && is_bool( $m['encrypted'] ?? null ) && is_string( $m['prefix'] ?? null ) && is_int( $m['created_at'] ?? null );
		foreach ( $ok ? array_merge( $m['parts'], [ $m['index'] ] ) : [] as $p ) {
			$ok = $ok && preg_match( '/^(files-\d{4,}\.tar\.gz|database-\d{4,}\.sql\.gz|index\.jsonl\.gz)(\.albk)?$/', (string) ( $p['file'] ?? '' ) ) && is_int( $p['size'] ?? null ) && preg_match( '/^[a-f0-9]{64}$/', (string) ( $p['sha256'] ?? '' ) );
		}
		if ( ! $ok || ( $m['encrypted'] && ! is_string( $m['mac'] ?? null ) ) ) {
			throw new \RuntimeException( 'This is not an ALASTOR backup, or it was made by a newer version.' );
		}
		return $m;
	}

	/** All files of the backup except the manifest. @return array<int,array{file:string,size:int,sha256:string}> */
	public function files(): array {
		return array_merge( $this->manifest['parts'], [ $this->manifest['index'] ] );
	}

	/** Decoded content of one block. */
	public function segment( string $file, int $offset, int $length ): string {
		if ( $length < 1 || $length > 2 * self::SEGMENT + 65536 || $offset < 0 ) {
			throw new \RuntimeException( "The index of $file is not valid." );
		}
		if ( ! isset( $this->open[ $file ] ) ) {
			$h = @fopen( "$this->dir/$file", 'rb' ); // phpcs:ignore
			if ( ! $h ) {
				throw new \RuntimeException( "The file $file is missing." );
			}
			$this->open[ $file ] = $h;
		}
		fseek( $this->open[ $file ], $offset );
		$raw = (string) stream_get_contents( $this->open[ $file ], $length );
		if ( strlen( $raw ) !== $length ) {
			throw new \RuntimeException( "The file $file is incomplete." );
		}
		if ( $this->sealer ) {
			if ( unpack( 'N', $raw )[1] !== $length - 4 ) {
				throw new \RuntimeException( "The index of $file is not valid." );
			}
			$raw = $this->sealer->open( substr( $raw, 4 ), $file, $offset );
		}
		$plain = @gzdecode( $raw, 4 * self::SEGMENT ); // phpcs:ignore
		if ( false === $plain ) {
			throw new \RuntimeException( "Part of $file is damaged." );
		}
		return $plain;
	}

	public function part_name( int $n ): string {
		return $this->manifest['parts'][ $n ]['file'] ?? throw new \RuntimeException( 'The index names a file that is not in this backup.' );
	}

	/** Entries of the index from a position on. The key is [ block, line ] of the entry that follows. */
	public function entries( array $from = [ 0, 0 ] ): \Generator {
		$file   = $this->manifest['index']['file'];
		$offset = $this->manifest['encrypted'] ? strlen( Sealer::MAGIC ) : 0;
		foreach ( $this->manifest['index']['segs'] as $n => $len ) {
			if ( $n >= $from[0] ) {
				$lines = explode( "\n", rtrim( $this->segment( $file, $offset, (int) $len ), "\n" ) );
				for ( $i = $n === $from[0] ? $from[1] : 0, $c = count( $lines ); $i < $c; $i++ ) {
					$e = Db::decode( $lines[ $i ] );
					if ( null === $e ) {
						throw new \RuntimeException( 'The index of this backup is damaged.' );
					}
					yield ( $i + 1 < $c ? [ $n, $i + 1 ] : [ $n + 1, 0 ] ) => $e;
				}
			}
			$offset += (int) $len;
		}
	}

	/** Content of a file entry, piece by piece. $from is the number of blocks to skip. */
	public function content( array $e, int $from = 0 ): \Generator {
		$file   = $this->part_name( (int) $e['a'] );
		$offset = (int) $e['o'];
		$left   = (int) $e['z'];
		foreach ( (array) $e['s'] as $n => $len ) {
			$size = min( $left, 0 === $n ? self::SEGMENT - (int) $e['l'] : self::SEGMENT );
			if ( $n >= $from ) {
				$plain = $this->segment( $file, $offset, (int) $len );
				yield $n + 1 => substr( $plain, 0 === $n ? (int) $e['l'] : 0, $size );
			}
			$left   -= $size;
			$offset += (int) $len;
		}
	}

	/** Entries of all tables, by name. */
	public function tables(): array {
		$out = [];
		foreach ( $this->entries() as $e ) {
			if ( ! isset( $e['t'] ) ) {
				break; // Tables come first.
			}
			$out[ $e['t'] ] = $e;
		}
		return $out;
	}

	/** One file entry by name. */
	public function find( string $name ): ?array {
		foreach ( $this->entries() as $e ) {
			if ( ( $e['f'] ?? null ) === $name ) {
				return $e;
			}
		}
		return null;
	}

	public function __destruct() {
		foreach ( $this->open as $h ) {
			fclose( $h );
		}
	}
}
