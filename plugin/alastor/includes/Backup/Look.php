<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Budget;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Jobs;
use Alastor\Core\Paths;
use Alastor\Core\Settings;
use Alastor\Detection\Engine;
use Alastor\Scanner\ScanJob;
use Alastor\Scanner\Store as Seen;

defined( 'ABSPATH' ) || exit;

/**
 * Looks for harmful code in what a backup holds, in small steps. Everything is read as text; nothing in a backup
 * is ever run. A file with exactly the content the malware scan has read already is not read again.
 */
final class Look {

	/** While a backup is made, so many files may still be read. More means that there was no complete scan yet. */
	private const FEW     = 400;
	private const BATCH   = 100;
	private const ROW_MAX = 2097152;

	private static ?ScanJob $scan = null;
	private static ?Engine $engine = null;

	/** @param bool $inside True: read everything the backup holds. False: use what the last scans have read. */
	public static function start( array $row, bool $inside ): array {
		self::$engine = null;
		self::$scan   = null;
		return [
			'inside' => $inside, 'phase' => 'db' !== $row['what'] ? 'files' : ( $inside ? 'tables' : 'end' ), 'at' => [ 0, 0 ], 'known' => 0, 'read' => 0, 'rows' => 0,
			'hits' => [], 'unread' => [ 'n' => 0, 'code' => 0, 'names' => [] ], 'names' => null, 'loader' => null, 'table' => 0, 'last' => 0, 'given_up' => false,
			'engine' => self::engine()->version(), 'scans' => $inside || (bool) Jobs::last_completed( ScanJob::TYPE ),
		];
	}

	private static function engine(): Engine {
		return self::$engine ??= new Engine();
	}

	public static function step( array $row, array $l, Budget $budget ): array {
		if ( ! $l['scans'] ) {
			return [ 'given_up' => true, 'phase' => 'end' ] + $l;
		}
		$reader = Reader::of( $row );
		return match ( $l['phase'] ) {
			'files'  => self::files( $row, $reader, $l, $budget ),
			'tables' => self::tables( $row, $reader, $l, $budget ),
			'rows'   => self::rows( $l, $budget ),
			default  => $l,
		};
	}

	/* ---------- Files ---------- */

	private static function files( array $row, Reader $reader, array $l, Budget $budget ): array {
		$rel  = static fn( string $name ) => 'wp-config.php' === $name && null !== Paths::config() ? Paths::rel( Paths::config() ) : $name;
		$list = $reader->entries( $l['at'] );
		while ( $list->valid() ) {
			for ( $batch = []; $list->valid() && count( $batch ) < self::BATCH; $list->next() ) {
				$batch[] = [ $list->key(), $list->current() ];
			}
			$seen = 'found' === $row['kind'] ? [] : Seen::files( array_map( static fn( $b ) => $rel( $b[1]['f'] ), array_filter( $batch, static fn( $b ) => isset( $b[1]['f'] ) ) ) );
			foreach ( $batch as [ $next, $e ] ) {
				$l['at'] = $next;
				if ( ! isset( $e['f'] ) ) {
					continue;
				}
				$name = $rel( $e['f'] );
				$last = $seen[ sha1( $name ) ] ?? null;
				if ( $last && $last['engine'] === $l['engine'] && 0 === (int) $last['hits'] && $last['sha256'] === $e['h'] ) {
					++$l['known'];
					continue;
				}
				if ( ! $l['inside'] && $l['read'] >= self::FEW ) {
					return [ 'given_up' => true, 'phase' => 'end' ] + $l;
				}
				$l = self::file( $reader, $e, $name, $l );
				if ( ! $budget->ok() ) {
					return $l;
				}
			}
			if ( ! $budget->ok() ) {
				return $l;
			}
		}
		$l['phase'] = 'files' !== $row['what'] && $l['inside'] ? 'tables' : 'end';
		return $l;
	}

	private static function file( Reader $reader, array $e, string $name, array $l ): array {
		$code_file = in_array( Engine::kind( $name ), array_merge( ScanJob::QUICK, [ 'js', 'html', 'svg' ] ), true ); // What a server or a browser runs.
		// WordPress itself brings a few scripts over the usual limit. Without reading them no backup of a whole site could ever be called clean.
		$own = $l['inside'] && $code_file && preg_match( '~^wp-(?:includes|admin)/~', $name ) && $e['z'] <= 32 * MB_IN_BYTES && Budget::limit() - memory_get_usage() > 4 * $e['z'];
		if ( ! $own && $e['z'] > (int) Settings::get( 'scanner.max_mb', 5 ) * MB_IN_BYTES ) {
			return self::unread( $l, $code_file, $name );
		}
		$text = '';
		foreach ( $reader->content( $e ) as $piece ) {
			$text .= $piece;
		}
		if ( hash( 'sha256', $text ) !== $e['h'] ) {
			throw new Damaged( sprintf( 'The file %s in the backup does not match its hash.', $e['f'] ) );
		}
		++$l['read'];
		self::$scan ??= new ScanJob();
		foreach ( self::$scan->check( $name, $text, $e['h'] ) as $hit ) {
			$l = self::hit( $l, $hit, $name, $name, $e['h'] );
		}
		return self::$scan->incomplete() ? self::unread( $l, true, $name ) : $l;
	}

	/** @param bool $code True: without it nobody can say that the backup is clean. */
	private static function unread( array $l, bool $code, string $name ): array {
		++$l['unread'][ $code ? 'code' : 'n' ];
		if ( $code && count( $l['unread']['names'] ?? [] ) < 5 ) {
			$l['unread']['names'][] = Db::text( $name, 200 );
		}
		return $l;
	}

	/** Keeps a serious hit. One the owner dismissed for the same content does not count. */
	private static function hit( array $l, array $hit, string $object, string $where, string $sha ): array {
		if ( ! in_array( $hit['severity'], [ 'critical', 'high' ], true ) || count( $l['hits'] ) >= 100 ) {
			return $l;
		}
		$f = self::finding( Findings::fingerprint( 'scanner', (string) $hit['rule_id'], $object ) );
		if ( $f && 'dismissed' === $f['status'] && ( '' === $sha || ( $f['evidence']['sha256'] ?? '' ) === $sha ) ) {
			return $l;
		}
		$l['hits'][] = [ 'title' => Db::text( (string) $hit['title'], 120 ), 'object' => Db::text( $where, 300 ), 'id' => $f && ( '' === $sha || ( $f['evidence']['sha256'] ?? '' ) === $sha ) ? (int) $f['id'] : 0 ];
		return $l;
	}

	private static function finding( string $print ): ?array {
		global $wpdb;
		$id = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM ' . Db::table( 'findings' ) . ' WHERE fingerprint = %s', $print ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Own table; the value is prepared.
		return $id ? Findings::get( $id ) : null;
	}

	/* ---------- Database: loaded next to the tables in use, read, and removed again ---------- */

	private static function tables( array $row, Reader $reader, array $l, Budget $budget ): array {
		if ( null === $l['names'] ) {
			$prefix     = preg_quote( (string) ( $row['meta']['prefix'] ?? '' ), '/' );
			$l['names'] = [];
			foreach ( array_keys( $reader->tables() ) as $name ) {
				if ( preg_match( '/^' . $prefix . '(?:\d+_)?(' . implode( '|', ScanJob::TABLES ) . ')$/', (string) $name, $m ) ) {
					$l['names'][] = [ (string) $name, $m[1] ];
				}
			}
			$l['loader'] = $l['names'] ? Loader::start( array_column( $l['names'], 0 ), bin2hex( random_bytes( 4 ) ) ) : null;
			return $l['names'] ? $l : [ 'phase' => 'end' ] + $l; // Saved first, so that the tables are removed after a stop too.
		}
		$l['loader'] = Loader::step( $reader, $l['loader'], $budget );
		return $l['loader']['end'] ? [ 'phase' => 'rows' ] + $l : $l;
	}

	private static function rows( array $l, Budget $budget ): array {
		$link = new Link();
		while ( $l['table'] < count( $l['names'] ) ) {
			[ $name, $kind ] = $l['names'][ $l['table'] ];
			$rows            = $link->rows( self::query( $kind, Link::id( Loader::temp( $l['loader']['hex'], $l['table'] ) ), (int) $l['last'] ) );
			foreach ( $rows as $r ) {
				$l         = self::row( $l, $kind, $r );
				$l['last'] = (int) $r['id'];
				++$l['rows'];
				if ( ! $budget->ok() ) {
					return $l;
				}
			}
			if ( ! $rows ) {
				$l['last'] = 0;
				++$l['table'];
			}
			if ( ! $budget->ok() ) {
				return $l;
			}
		}
		self::drop( $l );
		return [ 'phase' => 'end', 'loader' => null ] + $l;
	}

	/** The same columns the malware scan reads in the tables in use. */
	private static function query( string $kind, string $table, int $last ): string {
		$cut = static fn( string $col ) => "IF(LENGTH($col) > " . self::ROW_MAX . ", NULL, IFNULL($col, ''))";
		return match ( $kind ) {
			'posts'    => "SELECT ID AS id, ID AS owner, 'post_content' AS name, " . $cut( 'post_content' ) . " AS value, post_excerpt AS more FROM $table WHERE ID > $last AND post_type <> 'revision' ORDER BY ID LIMIT 50",
			'postmeta' => 'SELECT meta_id AS id, post_id AS owner, meta_key AS name, ' . $cut( 'meta_value' ) . " AS value, '' AS more FROM $table WHERE meta_id > $last ORDER BY meta_id LIMIT 200",
			'comments' => "SELECT comment_ID AS id, comment_ID AS owner, 'comment_content' AS name, " . $cut( 'comment_content' ) . " AS value, comment_author_url AS more FROM $table WHERE comment_ID > $last ORDER BY comment_ID LIMIT 200",
			default    => 'SELECT option_id AS id, 0 AS owner, option_name AS name, ' . $cut( 'option_value' ) . " AS value, '' AS more FROM $table WHERE option_id > $last ORDER BY option_id LIMIT 50",
		};
	}

	private static function row( array $l, string $kind, array $r ): array {
		if ( null === $r['value'] ) {
			return self::unread( $l, true, $kind . ': ' . ( 'options' === $kind ? $r['name'] : $r['owner'] ) );
		}
		$text = $r['value'] . ( '' !== (string) $r['more'] ? "\n" . $r['more'] : '' );
		if ( strlen( $text ) < 20 ) {
			return $l;
		}
		$text   = str_replace( [ '\\/', '\\"' ], [ '/', '"' ], $text ); // Page builders store HTML inside JSON.
		$name   = Db::text( (string) $r['name'], 190 );
		$object = match ( $kind ) {
			'options'  => $name,
			'comments' => admin_url( 'comment.php?action=editcomment&c=' . $r['owner'] ),
			'postmeta' => 'post:' . $r['owner'] . '#' . $name,
			default    => 'post:' . $r['owner'],
		};
		foreach ( self::engine()->text( $text, 'db', $kind . ': ' . $r['name'] ) as $hit ) {
			$l = self::hit( $l, $hit, $object, 'options' === $kind ? $kind . ': ' . $name : $kind . ': ' . $r['owner'], '' );
		}
		return self::engine()->gave_up ? self::unread( $l, true, $kind . ': ' . ( 'options' === $kind ? $name : $r['owner'] ) ) : $l;
	}

	public static function drop( array $l ): void {
		if ( ! empty( $l['loader'] ) ) {
			Loader::drop( $l['loader'] );
		}
	}

	/** What is kept with the backup. */
	public static function facts( array $row, array $l ): array {
		$now   = time();
		$files = 'db' !== $row['what'] && ! $l['given_up'] ? [ 'known' => $l['known'], 'read' => $l['read'] ] : null;
		$db    = null;
		if ( 'files' !== $row['what'] ) {
			$db = $l['inside'] ? ( $l['names'] ? [ 'how' => 'inside', 'at' => $now, 'from' => $now, 'unread' => 0 ] : null ) : Clean::db_scan( $row );
		}
		return [ 'at' => $now, 'how' => $l['inside'] ? 'inside' : 'scan', 'engine' => $l['engine'], 'files' => $files, 'db' => $db, 'hits' => $l['hits'], 'unread' => $l['unread'] ];
	}
}
