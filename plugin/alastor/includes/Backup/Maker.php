<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Audit;
use Alastor\Core\Budget;
use Alastor\Core\Db;
use Alastor\Core\Paths;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Makes a backup in slices. The archives are ordinary .tar.gz and .sql.gz
 * files that other tools can open. Each file or group of rows is one gzip
 * block, so a single file can be read later without unpacking the rest.
 */
final class Maker {

	private const SEGMENT = Reader::SEGMENT;
	/** File types that are already compressed. */
	private const PACKED  = '/\.(jpe?g|png|gif|webp|avif|zip|gz|tgz|bz2|xz|7z|rar|mp4|m4v|mov|webm|mp3|m4a|ogg|woff2?|pdf|docx|xlsx|pptx)$/i';

	private string $dir;
	private ?Sealer $sealer = null;
	/** @var resource|null */
	private $part = null;
	/** @var resource|null */
	private $index = null;
	/** @var string[] */
	public array $warnings = [];

	/** @param array $s State; saved by the caller after each step. */
	private function __construct( public array $s ) {
		$this->dir = Store::dir( $s['uid'] );
		if ( $s['encrypted'] ) {
			$row          = Store::get( $s['id'] );
			$key          = $row ? Sealer::kept( $row['data_key'] ) : null;
			$this->sealer = new Sealer( (string) $key, $s['uid'] );
		}
	}

	/**
	 * Checks what can be checked now and creates the folder and the list entry.
	 *
	 * @param array $scope what (db|files|both), paths, tables, kind, note, job_id, from_list (internal: file with names).
	 */
	public static function start( array $scope ): array {
		$what = in_array( $scope['what'] ?? '', [ 'db', 'files', 'both' ], true ) ? $scope['what'] : 'both';
		$uid  = 'alastor-' . gmdate( 'Ymd-His' ) . '-' . bin2hex( random_bytes( 4 ) );
		$dir  = Store::dir( $uid );
		if ( ! wp_mkdir_p( $dir ) ) {
			throw new \RuntimeException( 'The backup folder could not be created. Check the permissions of the vault folder.' );
		}
		$encrypt = (bool) Settings::get( 'backup.encrypt', false );
		$key     = '';
		$lock    = null;
		if ( $encrypt ) {
			$pass = Settings::secret( 'backup.passphrase' );
			if ( null === $pass ) {
				throw new \RuntimeException( 'Encryption is on but the passphrase is missing or can no longer be read. Enter it again under Backups, Settings.' );
			}
			$key  = random_bytes( SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES );
			$lock = Sealer::lock( $key, $pass );
		}
		$tables = [];
		$bytes  = 0;
		if ( 'files' !== $what ) {
			$link = new Link();
			[ $tables, $bytes ] = self::choose_tables( $link->tables(), $scope['tables'] ?? null );
			$link->close();
		}
		$id = Store::insert( [
			'uid'       => $uid,
			'kind'      => $scope['kind'] ?? 'manual',
			'state'     => 'creating',
			'what'      => $what,
			'job_id'    => (int) ( $scope['job_id'] ?? 0 ),
			'note'      => Db::text( (string) ( $scope['note'] ?? '' ), 250 ),
			'encrypted' => $encrypt ? 1 : 0,
			'data_key'  => $encrypt ? Sealer::keep( $key ) : '',
			'local'     => 1,
		] );
		Audit::log( 'backup.started', $uid, 'success', [ 'what' => $what, 'kind' => $scope['kind'] ?? 'manual' ] );
		$roots = [];
		if ( 'db' !== $what && empty( $scope['from_list'] ) ) {
			foreach ( (array) ( $scope['paths'] ?? [] ) ?: self::roots() as $p ) {
				$roots[] = (string) $p;
			}
		}
		touch( "$dir/list.work" );
		touch( "$dir/index.work" );
		return [
			'id' => $id, 'uid' => $uid, 'what' => $what, 'encrypted' => $encrypt, 'lock' => $lock, 'created_at' => time(), 'phase' => 'scan',
			'kind' => $scope['kind'] ?? 'manual', 'note' => (string) ( $scope['note'] ?? '' ), 'paths' => (array) ( $scope['paths'] ?? [] ), 'part' => ! empty( $scope['tables'] ) || ! empty( $scope['from_list'] ),
			'roots' => $roots, 'root' => 0, 'walk' => [], 'from_list' => $scope['from_list'] ?? '', 'list_len' => 0, 'list_at' => 0,
			'tables' => $tables, 'table' => 0, 'at' => null, 'sum' => [ 0, 0, 0, 0 ], 'rows' => 0, 'segs' => [], 'db_bytes' => $bytes, 'db_steps' => 0, 'late' => [], 'transactional' => true,
			'files' => 0, 'dirs' => 0, 'bytes' => 0, 'files_done' => 0, 'rows_total' => 0, 'file' => null, 'skipped' => [],
			'parts' => [], 'part_len' => 0, 'index_len' => 0, 'segments' => [], 'v' => null, 'n' => 0, 'h' => null, 'o' => 0,
		];
	}

	/** Folders and files that belong to the site. */
	public static function roots(): array {
		$out = [ '' ];
		foreach ( Paths::roots() as $root ) {
			if ( 0 !== strcasecmp( $root, Paths::root() ) ) {
				$out[] = $root;
			}
		}
		$config = Paths::config();
		if ( null !== $config && ! str_starts_with( strtolower( $config ), strtolower( Paths::root() ) ) ) {
			$out[] = $config;
		}
		return $out;
	}

	/** @return array{0:string[],1:int} Names and their size in bytes. */
	private static function choose_tables( array $have, ?array $want ): array {
		global $wpdb;
		$own   = [ Db::table( 'jobs' ), Store::table() ]; // They describe this very run.
		$names = [];
		$bytes = 0;
		foreach ( $have as $name => $info ) {
			$name = (string) $name;
			$take = $want ? in_array( $name, $want, true ) : str_starts_with( $name, $wpdb->base_prefix );
			if ( $take && ! in_array( $name, $own, true ) && ! preg_match( '/^al[ro]_[a-f0-9]{8}_\d+$/', $name ) ) {
				$names[] = $name;
				$bytes  += $info['bytes'];
			}
		}
		if ( $want && array_diff( $want, $names ) ) {
			throw new \RuntimeException( 'These tables do not exist or cannot be saved: ' . implode( ', ', array_diff( $want, $names ) ) );
		}
		if ( ! $names ) {
			throw new \RuntimeException( 'No database tables were found.' );
		}
		return [ $names, $bytes ];
	}

	/** Works until the budget is used up. "phase" is "end" when the backup is complete and verified. */
	public static function step( array $s, Budget $budget ): self {
		$m = new self( $s );
		try {
			do {
				$phase = $m->s['phase'];
				$more  = match ( $phase ) {
					'scan'     => $m->scan( $budget ),
					'db'       => $m->database( $budget ),
					'files'    => $m->files( $budget ),
					'index'    => $m->seal_index( $budget ),
					'hash'     => $m->hash_parts( $budget ),
					'verify'   => $m->verify( $budget ),
					default    => false,
				};
			} while ( $more && $budget->ok() );
		} finally {
			$m->close();
		}
		return $m;
	}

	public static function abort( array $s, string $error ): void {
		foreach ( [ 'list.work', 'index.work' ] as $f ) {
			@unlink( Store::dir( $s['uid'] ) . '/' . $f ); // phpcs:ignore
		}
		Store::remove_local( $s['uid'] );
		Store::update( $s['id'], [ 'state' => 'failed', 'local' => 0, 'verify_error' => Db::text( $error, 500 ), 'finished_at' => time() ] );
	}

	/** done, total and text for the progress line. */
	public function progress(): array {
		$s = $this->s;
		return match ( $s['phase'] ) {
			'scan'   => [ $s['files'], null, __( 'Counting files', 'alastor' ) ],
			/* translators: %s: table name. */
			'db'     => [ $s['table'], count( $s['tables'] ), sprintf( __( 'Saving database table %s', 'alastor' ), $s['tables'][ $s['table'] ] ?? '' ) ],
			'files'  => [ $s['files_done'], $s['files'] + $s['dirs'], __( 'Saving files', 'alastor' ) ],
			'verify' => [ $s['v']['done'] ?? 0, $s['files'] + $s['dirs'] + count( $s['tables'] ), __( 'Reading the backup back to verify it', 'alastor' ) ],
			default  => [ $s['files_done'], $s['files'] + $s['dirs'], __( 'Closing the archive', 'alastor' ) ],
		};
	}

	/* ---------- 1. What is there ---------- */

	private function scan( Budget $budget ): bool {
		$s    = &$this->s;
		$list = $this->work( 'list.work', $s['list_len'] );
		if ( '' !== $s['from_list'] ) {
			foreach ( new \SplFileObject( $s['from_list'] ) as $line ) {
				$e = '' === trim( (string) $line ) ? null : Db::decode( trim( (string) $line ) );
				if ( $e && ! empty( $e['old'] ) ) {
					$path = Store::target( $e['f'] );
					$s['list_len'] += $this->put( $list, Db::encode( [ $path ] ) . "\n" );
					++$s['files'];
					$s['bytes'] += (int) @filesize( (string) $path ); // phpcs:ignore
				}
			}
			$s['root'] = count( $s['roots'] );
		}
		$exclude = array_merge( [ '.maintenance' ], (array) Settings::get( 'backup.exclude', [] ) );
		$max     = (int) Settings::get( 'backup.max_file_mb', 0 ) * MB_IN_BYTES;
		while ( $s['root'] < count( $s['roots'] ) ) {
			$root = $s['roots'][ $s['root'] ];
			$path = Paths::safe( '' === $root ? Paths::root() : $root );
			if ( null === $path ) {
				/* translators: %s: path. */
				$this->warnings[] = sprintf( __( '%s does not exist or is outside this site. It is not in the backup.', 'alastor' ), $root );
				++$s['root'];
				continue;
			}
			if ( is_file( $path ) ) {
				$found = [ 'files' => [ $path ], 'state' => [], 'done' => true, 'skipped' => [] ];
			} else {
				$found = Paths::walk( $path, $s['walk'], $budget, [ 'exclude' => $exclude, 'dirs' => true, 'max' => 2000 ] ); // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
			}
			$text = '';
			foreach ( $found['files'] as $f ) {
				if ( null === Store::name( $f ) ) {
					$s['skipped']['outside'] = ( $s['skipped']['outside'] ?? 0 ) + 1;
					continue;
				}
				$dir  = is_dir( $f );
				$size = $dir ? 0 : (int) @filesize( $f ); // phpcs:ignore
				if ( $max && $size > $max ) {
					$s['skipped']['too_big'] = ( $s['skipped']['too_big'] ?? 0 ) + 1;
					/* translators: 1: path, 2: size. */
					$this->warnings[] = sprintf( __( 'Not saved because of the size limit: %1$s (%2$s)', 'alastor' ), Paths::rel( $f ), size_format( $size, 1 ) );
					continue;
				}
				$text .= Db::encode( [ $f ] ) . "\n";
				++$s[ $dir ? 'dirs' : 'files' ];
				$s['bytes'] += $size;
			}
			$s['list_len'] += $this->put( $list, $text );
			foreach ( $found['skipped'] as $k ) {
				$s['skipped'][ $k['reason'] ] = ( $s['skipped'][ $k['reason'] ] ?? 0 ) + 1;
				if ( 'excluded' !== $k['reason'] && 'gone' !== $k['reason'] ) {
					$why = [ 'link' => __( 'link, not followed', 'alastor' ), 'unreadable' => __( 'not readable', 'alastor' ), 'too_deep' => __( 'folders nested too deep', 'alastor' ) ];
					/* translators: 1: path, 2: reason. */
					$this->warnings[] = sprintf( __( 'Not saved: %1$s (%2$s)', 'alastor' ), Paths::rel( $k['path'] ), $why[ $k['reason'] ] ?? $k['reason'] );
				}
			}
			$s['walk'] = $found['state'];
			if ( $found['done'] ) {
				++$s['root'];
				$s['walk'] = [];
			}
			if ( ! $budget->ok() ) {
				return false;
			}
		}
		fclose( $list );
		if ( 'db' !== $s['what'] && ! $s['files'] && '' === $s['from_list'] ) {
			throw new Damaged( 'There are no files to save in the chosen folders.' );
		}
		$free = Store::free();
		$need = $s['bytes'] + intdiv( $s['db_bytes'], 2 ) + self::reserve();
		if ( null !== $free && $free < $need ) {
			/* translators: 1: size, 2: size. */
			throw new Damaged( sprintf( __( 'Not enough free disk space: this backup may need up to %1$s and %2$s are free.', 'alastor' ), size_format( $need, 1 ), size_format( $free, 1 ) ?: '0 B' ) );
		}
		$s['phase'] = $s['tables'] ? 'db' : 'files';
		return true;
	}

	private static function reserve(): int {
		return max( 20, (int) Settings::get( 'backup.reserve_mb', 200 ) ) * MB_IN_BYTES;
	}

	/* ---------- 2. Database ---------- */

	private function database( Budget $budget ): bool {
		$s    = &$this->s;
		$link = new Link();
		$link->run( 'SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ' );
		$link->run( 'START TRANSACTION WITH CONSISTENT SNAPSHOT' );
		++$s['db_steps'];
		$max  = max( 65536, min( MB_IN_BYTES, intdiv( $link->packet(), 2 ) ) );
		$have = $link->tables();
		while ( $s['table'] < count( $s['tables'] ) ) {
			$name = $s['tables'][ $s['table'] ];
			if ( ! isset( $have[ $name ] ) ) {
				/* translators: %s: table name. */
				$this->warnings[] = sprintf( __( 'Table %s was removed while the backup was running.', 'alastor' ), $name );
				array_splice( $s['tables'], $s['table'], 1 );
				[ $s['at'], $s['sum'], $s['rows'], $s['segs'] ] = [ null, [ 0, 0, 0, 0 ], 0, [] ];
				continue;
			}
			$t = new Table( $link, $name );
			if ( null === $s['at'] && ! $s['segs'] ) {
				$this->roll( 'database' );
				[ $create, $keys ] = $t->create();
				$this->write( "\nDROP TABLE IF EXISTS " . Link::id( $name ) . ";\n$create;\n" );
				$s['transactional'] = $s['transactional'] && 'InnoDB' === $have[ $name ]['engine'];
			}
			$head = $t->insert();
			$sql  = '';
			$line = '';
			$rows = 0;
			$end  = false;
			while ( ! $end ) {
				$n = 0;
				foreach ( $t->read( $s['at'], 1000 ) as $row ) {
					$s['at']  = $t->position( $row, $s['at'] );
					$s['sum'] = Table::add( $s['sum'], $row );
					[ $values, $more, $big ] = $t->values( $row, $max );
					if ( $big ) {
						/* translators: %s: table name. */
						$this->warnings[] = sprintf( __( 'A row of table %s is longer than this database server accepts in one statement and the table has no key. Restoring that table may fail.', 'alastor' ), $name );
					}
					if ( '' !== $line && ( $more || strlen( $line ) + strlen( $values ) > $max ) ) {
						$sql .= $line . ";\n";
						$line = '';
					}
					$line .= '' === $line ? $head . $values : ",$values";
					if ( $more ) {
						$sql .= $line . ";\n" . implode( '', $more );
						$line = '';
					}
					++$rows;
					++$n;
					if ( strlen( $sql ) + strlen( $line ) > self::SEGMENT / 2 ) {
						$sql .= '' === $line ? '' : $line . ";\n";
						$this->rows_done( $sql, $rows );
						[ $sql, $line, $rows ] = [ '', '', 0 ];
					}
				}
				$end = $n < 1000;
				if ( ! $end && ! $budget->ok() ) {
					break;
				}
			}
			$sql .= '' === $line ? '' : $line . ";\n";
			if ( '' !== $sql ) {
				$this->rows_done( $sql, $rows );
			}
			if ( ! $end ) {
				return false;
			}
			[ $create, $keys ] = $t->create();
			$triggers          = $t->triggers();
			foreach ( $keys as $k ) {
				$s['late'][] = 'ALTER TABLE ' . Link::id( $name ) . " ADD $k;\n";
			}
			foreach ( $triggers as $trigger ) {
				$s['late'][] = "DELIMITER ;;\n$trigger;;\nDELIMITER ;\n";
			}
			$this->index( [ 't' => $name, 'c' => $create, 'k' => $keys, 'g' => $triggers, 'r' => $s['rows'], 'x' => Table::sum( $s['sum'] ), 's' => $s['segs'] ] );
			$s['rows_total'] += $s['rows'];
			++$s['table'];
			[ $s['at'], $s['sum'], $s['rows'], $s['segs'] ] = [ null, [ 0, 0, 0, 0 ], 0, [] ];
			if ( ! $budget->ok() ) {
				return false;
			}
		}
		$this->write( "\n" . implode( '', $s['late'] ) . "SET foreign_key_checks = 1;\n" );
		$s['late']  = [];
		$s['phase'] = 'files';
		$link->close();
		return true;
	}

	private function rows_done( string $sql, int $rows ): void {
		$at                = $this->write( $sql );
		$this->s['segs'][] = [ $at[0], $at[1], $at[2], $rows ];
		$this->s['rows']  += $rows;
	}

	/* ---------- 3. Files ---------- */

	private function files( Budget $budget ): bool {
		$s    = &$this->s;
		$list = fopen( "$this->dir/list.work", 'rb' );
		fseek( $list, $s['list_at'] );
		try {
			while ( $s['list_at'] < $s['list_len'] ) {
				$line = (string) fgets( $list );
				$path = (string) ( Db::decode( rtrim( $line, "\n" ) )[0] ?? '' );
				if ( ! $this->file( $path, $budget ) ) {
					return false; // In the middle of a large file.
				}
				$s['list_at'] += strlen( $line );
				++$s['files_done'];
				if ( ! $budget->ok() ) {
					return false;
				}
			}
		} finally {
			fclose( $list );
		}
		if ( 'db' !== $s['what'] && $s['parts'] && str_starts_with( end( $s['parts'] )['file'], 'files' ) ) {
			$this->write( str_repeat( "\0", 1024 ) ); // End of the tar archive.
		}
		$s['phase'] = 'index';
		return true;
	}

	/** Adds one file or folder. False when it has to go on in the next slice. */
	private function file( string $path, Budget $budget ): bool {
		$s    = &$this->s;
		$name = Store::name( $path );
		if ( is_dir( $path ) ) {
			$this->roll( 'files' );
			$this->write( self::tar_head( "$name/", 0, (int) filemtime( $path ), fileperms( $path ) & 0777, '5' ) );
			$this->index( [ 'd' => $name, 'p' => fileperms( $path ) & 0777 ] );
			return true;
		}
		clearstatcache( true, $path );
		$in = is_file( $path ) && ! is_link( $path ) ? @fopen( $path, 'rb' ) : false; // phpcs:ignore
		if ( ! $in ) {
			$s['file'] = null;
			$gone      = ! file_exists( $path );
			$reason    = $gone ? 'gone' : 'unreadable';
			$s['skipped'][ $reason ] = ( $s['skipped'][ $reason ] ?? 0 ) + 1;
			$this->warnings[] = $gone
				/* translators: %s: path. */
				? sprintf( __( 'Removed while the backup was running: %s', 'alastor' ), Paths::rel( $path ) )
				/* translators: %s: path. */
				: sprintf( __( 'Not saved because the server does not allow reading it: %s', 'alastor' ), Paths::rel( $path ) );
			return true;
		}
		try {
			$f = $s['file'];
			if ( null === $f ) {
				$this->roll( 'files' );
				$stat = fstat( $in );
				$head = self::tar_head( $name, $stat['size'], $stat['mtime'], $stat['mode'] & 0777 );
				$f    = [ 'f' => $name, 'z' => $stat['size'], 'm' => $stat['mtime'], 'p' => $stat['mode'] & 0777, 'a' => 0, 'o' => 0, 'l' => strlen( $head ), 's' => [], 'done' => 0, 'ctx' => null, 'short' => false ];
			} else {
				$head = '';
			}
			$hash = null === $f['ctx'] ? hash_init( 'sha256' ) : Verifier::wake( $f['ctx'] );
			fseek( $in, $f['done'] );
			$pack = ! preg_match( self::PACKED, $name );
			do {
				$want = min( self::SEGMENT - strlen( $head ), $f['z'] - $f['done'] );
				$text = $want > 0 && ! $f['short'] ? (string) stream_get_contents( $in, $want ) : '';
				if ( strlen( $text ) < $want ) {
					$f['short'] = true; // The header already names the old size, so the rest is filled up.
					$text       = str_pad( $text, $want, "\0" );
				}
				hash_update( $hash, $text );
				$f['done'] += $want;
				$pad        = $f['done'] >= $f['z'] && $f['z'] % 512 ? str_repeat( "\0", 512 - $f['z'] % 512 ) : '';
				$at         = $this->write( $head . $text . $pad, $pack );
				if ( ! $f['s'] ) {
					[ $f['a'], $f['o'] ] = $at;
				}
				$f['s'][] = $at[2];
				$head     = '';
				if ( $f['done'] < $f['z'] && ! $budget->ok() ) {
					$f['ctx']  = Verifier::sleep( $hash );
					$s['file'] = $f;
					return false;
				}
			} while ( $f['done'] < $f['z'] );
			clearstatcache( true, $path );
			if ( $f['short'] || ! is_file( $path ) || filesize( $path ) !== $f['z'] || filemtime( $path ) !== $f['m'] ) {
				/* translators: %s: path. */
				$this->warnings[]        = sprintf( __( 'Changed while it was being saved, so the copy may be mixed: %s', 'alastor' ), Paths::rel( $path ) );
				$s['skipped']['changed'] = ( $s['skipped']['changed'] ?? 0 ) + 1;
			}
			$this->index( [ 'f' => $name, 'z' => $f['z'], 'm' => $f['m'], 'p' => $f['p'], 'h' => hash_final( $hash ), 'a' => $f['a'], 'o' => $f['o'], 'l' => $f['l'], 's' => $f['s'] ] );
			$s['file'] = null;
			return true;
		} finally {
			fclose( $in );
		}
	}

	/** Header of a tar entry. Names that are long or not plain ASCII get an extended header first. */
	public static function tar_head( string $name, int $size, int $mtime, int $mode, string $type = '0' ): string {
		$out = '';
		if ( strlen( $name ) > 100 || preg_match( '/[^\x20-\x7e]/', $name ) || $size > 8589934591 ) {
			$ext = self::pax( 'path', $name ) . ( $size > 8589934591 ? self::pax( 'size', (string) $size ) : '' );
			$out = self::ustar( 'pax/' . substr( md5( $name ), 0, 16 ), strlen( $ext ), $mtime, 0644, 'x' ) . str_pad( $ext, (int) ceil( strlen( $ext ) / 512 ) * 512, "\0" );
		}
		return $out . self::ustar( substr( (string) preg_replace( '/[^\x20-\x7e]/', '_', $name ), -100 ), min( $size, 8589934591 ), $mtime, $mode, $type );
	}

	private static function pax( string $key, string $value ): string {
		$text = " $key=$value\n";
		$len  = strlen( $text );
		$all  = $len + strlen( (string) $len );
		return ( $len + strlen( (string) $all ) ) . $text;
	}

	private static function ustar( string $name, int $size, int $mtime, int $mode, string $type ): string {
		$h = pack( 'a100a8a8a8a12a12A8a1a100a6a2a32a32a8a8a155a12', $name, sprintf( '%07o', $mode ), '0000000', '0000000', sprintf( '%011o', $size ), sprintf( '%011o', max( 0, $mtime ) ), '', $type, '', "ustar\0", '00', '', '', '0000000', '0000000', '', '' );
		return substr_replace( $h, sprintf( "%06o\0 ", array_sum( unpack( 'C*', $h ) ) ), 148, 8 );
	}

	/* ---------- 4. Index, hashes, manifest ---------- */

	private function seal_index( Budget $budget ): bool {
		$s    = &$this->s;
		$name = 'index.jsonl.gz' . ( $s['encrypted'] ? '.albk' : '' );
		$in   = fopen( "$this->dir/index.work", 'rb' );
		$out  = $this->work( $name, $s['o'] );
		fseek( $in, $s['n'] );
		if ( 0 === $s['o'] && $s['encrypted'] ) {
			$s['o'] = $this->put( $out, Sealer::MAGIC );
		}
		while ( $s['n'] < $s['index_len'] ) {
			$text = '';
			while ( strlen( $text ) < MB_IN_BYTES && false !== ( $line = fgets( $in ) ) ) { // phpcs:ignore
				$text .= $line;
			}
			$s['n']         += strlen( $text );
			$block           = $this->encode( $text, $name, $s['o'], true );
			$s['segments'][] = strlen( $block );
			$s['o']         += $this->put( $out, $block );
			if ( ! $budget->ok() ) {
				return false;
			}
		}
		fclose( $in );
		fclose( $out );
		$s['parts'][] = [ 'file' => $name, 'size' => $s['o'] ];
		[ $s['n'], $s['o'], $s['h'], $s['phase'] ] = [ 0, 0, null, 'hash' ];
		return true;
	}

	private function hash_parts( Budget $budget ): bool {
		$s = &$this->s;
		while ( $s['n'] < count( $s['parts'] ) ) {
			$p                          = &$s['parts'][ $s['n'] ];
			[ $hash, $s['o'], $s['h'] ] = Verifier::hash( "$this->dir/{$p['file']}", $s['o'], $s['h'], $budget );
			if ( null === $hash ) {
				return false;
			}
			$p['sha256'] = $hash;
			$p['size']   = $s['o'];
			unset( $p );
			++$s['n'];
			[ $s['o'], $s['h'] ] = [ 0, null ];
		}
		$this->manifest();
		$s['v']     = Verifier::start( false );
		$s['phase'] = 'verify';
		return true;
	}

	private function manifest(): void {
		global $wpdb, $wp_version;
		$s     = &$this->s;
		$parts = $s['parts'];
		$index = array_pop( $parts );
		$m     = [
			'format' => 'alastor-backup', 'version' => 1, 'uid' => $s['uid'], 'created_at' => $s['created_at'], 'plugin' => ALASTOR_VERSION,
			'site' => home_url(), 'wp' => $wp_version, 'php' => PHP_VERSION, 'db' => $wpdb->db_server_info(), 'prefix' => $wpdb->base_prefix,
			'what' => $s['what'], 'kind' => $s['kind'], 'note' => $s['note'], 'paths' => $s['paths'], 'part' => ! empty( $s['part'] ),
			'counts' => [ 'files' => $s['files'], 'folders' => $s['dirs'], 'bytes' => $s['bytes'], 'tables' => count( $s['tables'] ), 'rows' => $s['rows_total'] ],
			'consistent' => $s['tables'] ? 1 === $s['db_steps'] && $s['transactional'] : null,
			'skipped' => (object) $s['skipped'], 'parts' => $parts, 'index' => $index + [ 'segs' => $s['segments'] ], 'encrypted' => $s['encrypted'], 'lock' => $s['lock'],
		];
		$m     = json_decode( (string) wp_json_encode( $m, JSON_UNESCAPED_SLASHES ), true );
		if ( $this->sealer ) {
			$m['mac'] = $this->sealer->mac( Reader::unsigned( $m ) );
		}
		$text = (string) wp_json_encode( $m, JSON_UNESCAPED_SLASHES );
		if ( strlen( $text ) !== file_put_contents( "$this->dir/manifest.json", $text ) ) {
			throw new \RuntimeException( 'The manifest could not be written. The disk may be full.' );
		}
		Store::update( $s['id'], [
			'manifest_sha' => hash( 'sha256', $text ),
			'size'         => array_sum( array_column( $s['parts'], 'size' ) ) + strlen( $text ),
			'files'        => $s['files'],
			'tables_n'     => count( $s['tables'] ),
			'rows_n'       => $s['rows_total'],
			'meta'         => self::meta( $m ),
		] );
	}

	/** The part of a manifest that is kept in the database. */
	public static function meta( array $m ): array {
		return [ 'site' => $m['site'] ?? '', 'wp' => $m['wp'] ?? '', 'prefix' => $m['prefix'], 'paths' => $m['paths'] ?? [], 'part' => ! empty( $m['part'] ) || in_array( $m['kind'] ?? '', [ 'safety', 'update' ], true ), 'consistent' => $m['consistent'] ?? null, 'skipped' => $m['skipped'] ?? [], 'parts' => $m['parts'], 'index' => array_intersect_key( $m['index'], [ 'file' => 1, 'size' => 1, 'sha256' => 1 ] ), 'counts' => $m['counts'] ?? [] ];
	}

	/* ---------- 5. Read back ---------- */

	private function verify( Budget $budget ): bool {
		$s      = &$this->s;
		$s['v'] = Verifier::step( Reader::of( Store::get( $s['id'] ) ), $s['v'], $budget );
		if ( 'end' !== $s['v']['phase'] ) {
			return false;
		}
		$now = time();
		Store::update( $s['id'], [ 'state' => 'ready', 'verified_at' => $now, 'verify_error' => '', 'finished_at' => $now ] );
		foreach ( [ 'list.work', 'index.work' ] as $f ) {
			@unlink( "$this->dir/$f" ); // phpcs:ignore
		}
		$s['phase'] = 'end';
		return false;
	}

	/* ---------- Writing ---------- */

	/** Starts a new archive file when there is none of this kind yet or the last one is full. */
	private function roll( string $kind ): void {
		$s    = &$this->s;
		$last = $s['parts'] ? end( $s['parts'] )['file'] : '';
		$max  = max( 10, (int) Settings::get( 'backup.part_mb', 100 ) ) * MB_IN_BYTES;
		if ( str_starts_with( $last, $kind ) && $s['part_len'] < $max ) {
			return;
		}
		if ( str_starts_with( $last, 'files' ) ) {
			$this->write( str_repeat( "\0", 1024 ) );
		}
		if ( $this->part ) {
			fclose( $this->part );
			$this->part = null;
		}
		$n             = count( array_filter( $s['parts'], static fn( $p ) => str_starts_with( $p['file'], $kind ) ) ) + 1;
		$s['parts'][]  = [ 'file' => sprintf( '%s-%04d.%s.gz', $kind, $n, 'files' === $kind ? 'tar' : 'sql' ) . ( $s['encrypted'] ? '.albk' : '' ), 'size' => 0 ];
		$s['part_len'] = 0;
		if ( $s['encrypted'] ) {
			$s['part_len'] = $this->put( $this->part(), Sealer::MAGIC );
		}
		if ( 'database' === $kind ) {
			$this->write( '-- Database backup of ' . home_url() . ', ' . gmdate( 'Y-m-d H:i:s' ) . " UTC\nSET NAMES utf8mb4;\nSET time_zone = '+00:00';\nSET foreign_key_checks = 0;\nSET sql_mode = 'NO_AUTO_VALUE_ON_ZERO';\n" );
		}
	}

	/** @return array{0:int,1:int,2:int} Archive number, offset, length. */
	private function write( string $plain, bool $pack = true ): array {
		$s     = &$this->s;
		$n     = count( $s['parts'] ) - 1;
		$at    = $s['part_len'];
		$block = $this->encode( $plain, $s['parts'][ $n ]['file'], $at, $pack );
		if ( null !== ( $free = Store::free() ) && $free < intdiv( self::reserve(), 2 ) ) { // phpcs:ignore
			throw new Damaged( __( 'The disk is almost full, so the backup was stopped. Free some space or lower what is saved.', 'alastor' ) );
		}
		$s['part_len'] += $this->put( $this->part(), $block );
		return [ $n, $at, strlen( $block ) ];
	}

	private function encode( string $plain, string $file, int $offset, bool $pack ): string {
		$gz = (string) gzencode( $plain, $pack ? 5 : 0 );
		if ( ! $this->sealer ) {
			return $gz;
		}
		$box = $this->sealer->seal( $gz, $file, $offset );
		return pack( 'N', strlen( $box ) ) . $box;
	}

	private function index( array $entry ): void {
		$this->index        ??= $this->work( 'index.work', $this->s['index_len'] );
		$this->s['index_len'] += $this->put( $this->index, Db::encode( $entry ) . "\n" );
	}

	/** @return resource */
	private function part() {
		return $this->part ??= $this->work( end( $this->s['parts'] )['file'], $this->s['part_len'] );
	}

	/** Opens a file for appending and cuts off what a stopped slice wrote after the last saved point. @return resource */
	private function work( string $name, int $length ) {
		$h = fopen( "$this->dir/$name", 'c+b' );
		if ( ! $h || ! ftruncate( $h, $length ) ) {
			throw new \RuntimeException( 'A backup file could not be opened for writing.' );
		}
		fseek( $h, $length );
		return $h;
	}

	/** @param resource $h */
	private function put( $h, string $text ): int {
		$n = fwrite( $h, $text );
		if ( $n !== strlen( $text ) ) {
			throw new \RuntimeException( 'The disk is full or not writable.' );
		}
		return $n;
	}

	private function close(): void {
		foreach ( [ $this->part, $this->index ] as $h ) {
			if ( is_resource( $h ) ) {
				fclose( $h );
			}
		}
		$this->part = $this->index = null;
	}
}
