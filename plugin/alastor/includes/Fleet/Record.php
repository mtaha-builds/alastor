<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Jobs;

defined( 'ABSPATH' ) || exit;

/**
 * The file record of a site, kept on the hub. A site can only add to it: each new
 * record is compared with the last one, and every difference is written down with
 * its time. There is no message that changes or removes an entry.
 *
 * official: 0 no official copy known, 1 same as the official file, 2 different,
 * 3 a file that the official package does not have.
 */
final class Record {

	public const PART = 1000;
	private const MAX     = 200000;
	private const HISTORY = 500000;
	private const NAMES   = 500 * self::PART; // Bytes of all paths in one part. Real paths have about 80.
	private const STARTS  = 20;               // New records per hour from one site.

	/** One part of a record. @return array{ok:bool,why:string} */
	public static function take( array $site, array $in ): array {
		global $wpdb;
		$no  = static fn( string $why ) => [ 'ok' => false, 'why' => $why ];
		$id  = (int) $site['id'];
		$tag = is_int( $in['record'] ?? null ) ? $in['record'] : 0;
		$n   = is_int( $in['part'] ?? null ) ? $in['part'] : 0;
		if ( ! in_array( 'files', explode( ',', $site['rights'] ), true ) ) {
			return $no( 'right' );
		}
		if ( $tag < 1 || $tag > time() + Sign::WINDOW || $n < 1 || ! is_array( $in['files'] ?? null ) || count( $in['files'] ) > self::PART ) {
			return $no( 'form' );
		}
		if ( strlen( implode( '', array_keys( $in['files'] ) ) ) > self::NAMES ) {
			return $no( 'form' );
		}
		if ( 1 === $n && $tag > (int) $site['record_tag'] ) {
			if ( Sites::often( $id, 'record', self::STARTS ) ) {
				return $no( 'often' );
			}
			$site = [ 'record_tag' => $tag, 'record_no' => (int) $site['record_no'] + 1, 'record_part' => 0 ] + $site;
		} elseif ( $tag !== (int) $site['record_tag'] || $n > (int) $site['record_part'] + 1 ) {
			return $no( 'order' );
		}
		$run   = (int) $site['record_no'];
		$first = 0 === (int) $site['record_at']; // Until one record is complete there is nothing to compare with.
		$files = [];
		foreach ( $in['files'] as $path => $f ) {
			$path = (string) $path;
			if ( ! is_array( $f ) || '' === $path || strlen( $path ) > 2000 || preg_match( '~(^|/)\.\.(/|$)|[\x00-\x1f]~', $path ) || ! is_int( $f[0] ?? null )
				|| ! is_string( $f[1] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/', $f[1] ) || ! is_string( $f[2] ?? null ) || ! preg_match( '/^[a-f0-9]{32}$/', $f[2] ) ) {
				return $no( 'form' );
			}
			$files[ sha1( $path ) ] = [ $path, max( 0, $f[0] ), $f[1], $f[2] ];
		}
		$t   = Sites::t( 'files' );
		$now = time();
		// Checked before anything is written, so a site that was broken into cannot fill the database of the hub.
		if ( (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $t WHERE site_id = %d", $id ) ) + count( $files ) > self::MAX + self::PART // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			|| (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Sites::t( 'changes' ) . ' WHERE site_id = %d', $id ) ) > self::HISTORY ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			return $no( 'many' );
		}
		foreach ( array_chunk( $files, 250, true ) as $some ) {
			$marks = implode( ',', array_fill( 0, count( $some ), '%s' ) );
			$old   = array_column( (array) $wpdb->get_results( $wpdb->prepare( "SELECT path_hash, sha256 FROM $t WHERE site_id = %d AND path_hash IN ($marks)", $id, ...array_keys( $some ) ), ARRAY_A ), 'sha256', 'path_hash' ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
			$rows  = [];
			$diff  = [];
			foreach ( $some as $hash => [ $path, $size, $sha, $md5 ] ) {
				$rows[] = $wpdb->prepare( '(%d,%s,%s,%d,%s,%s,%d,%d)', $id, $hash, $path, $size, $sha, $md5, $now, $run );
				$was    = $old[ $hash ] ?? null;
				if ( ! $first && $was !== $sha ) {
					$diff[] = $wpdb->prepare( '(%d,%s,%s,%s,%s,%s,%d)', $id, $hash, $path, null === $was ? 'added' : 'changed', (string) $was, $sha, $now );
				}
			}
			// The history first: if the server stops in between, the difference is found again and nothing is lost.
			if ( $diff && false === $wpdb->query( 'INSERT INTO ' . Sites::t( 'changes' ) . ' (site_id,path_hash,path,kind,old_hash,new_hash,at) VALUES ' . implode( ',', $diff ) ) ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				return $no( 'store' );
			}
			$ok = $wpdb->query( "INSERT INTO $t (site_id,path_hash,path,size,sha256,md5,since,seen) VALUES " . implode( ',', $rows ) . ' ON DUPLICATE KEY UPDATE since = IF(sha256=VALUES(sha256),since,VALUES(since)), official = IF(sha256=VALUES(sha256),official,0), size = VALUES(size), md5 = VALUES(md5), sha256 = VALUES(sha256), seen = VALUES(seen)' ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			if ( false === $ok ) {
				return $no( 'store' );
			}
		}
		$change = [ 'record_tag' => $tag, 'record_no' => $run, 'record_part' => max( $n, (int) $site['record_part'] ) ];
		if ( true === ( $in['last'] ?? false ) ) {
			$change += self::complete( $site, $run, is_array( $in['skipped'] ?? null ) ? $in['skipped'] : [], $first ) + [ 'record_parts' => Db::encode( self::parts( $in['parts'] ?? null ) ) ];
		}
		Sites::update( $id, $change );
		if ( isset( $change['record_at'] ) ) {
			self::count( $id );
			Jobs::dispatch( OfficialJob::TYPE, [], 'fleet' ); // A running one takes this site as well, or the hourly task does.
		}
		return [ 'ok' => true, 'why' => '' ];
	}

	/** What was installed when the record was made: kind, slug, version, folder. It decides which official list fits. */
	private static function parts( mixed $in ): array {
		$out = [];
		foreach ( array_slice( array_filter( (array) $in, 'is_array' ), 0, 401 ) as $p ) {
			[ $kind, $slug, $version, $dir, $locale ] = array_map( static fn( $v ) => is_string( $v ) ? $v : '', array_slice( array_pad( array_values( $p ), 5, '' ), 0, 5 ) );
			$fits = 'core' === $kind ? '' === $dir : ( 'plugin' === $kind && preg_match( '~^wp-content/plugins/[^/\x00-\x1f]{1,200}$~', $dir ) && ! str_ends_with( $dir, '/..' ) );
			if ( $fits && preg_match( '/^[a-z0-9][a-z0-9_\-]{0,150}$/', $slug ) && preg_match( '/^[0-9A-Za-z][0-9A-Za-z.\-+_]{0,40}$/', $version ) ) {
				$out[] = [ $kind, $slug, $version, $dir, preg_match( '/^[A-Za-z_0-9]{2,20}$/', $locale ) ? $locale : 'en_US' ];
			}
		}
		return $out;
	}

	/** All parts are here: what was not seen in them is gone from the site. */
	private static function complete( array $site, int $run, array $skipped, bool $first ): array {
		global $wpdb;
		$id   = (int) $site['id'];
		$t    = Sites::t( 'files' );
		$skip = array_slice( array_values( array_filter( $skipped, 'is_string' ) ), 0, 1000 );
		$last = 0;
		do {
			$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT id,path_hash,path,sha256 FROM $t WHERE site_id = %d AND seen <> %d AND id > %d ORDER BY id LIMIT 500", $id, $run, $last ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$last = $rows ? (int) end( $rows )['id'] : 0;
			// "Could not be read" is not "gone". Those files keep their last known state.
			$gone = array_filter( $rows, static function ( $g ) use ( $skip ): bool {
				foreach ( $skip as $s ) {
					if ( $g['path'] === $s || str_starts_with( $g['path'], rtrim( $s, '/' ) . '/' ) ) {
						return false;
					}
				}
				return true;
			} );
			if ( ! $gone ) {
				continue;
			}
			if ( ! $first ) {
				$list = array_map( static fn( $g ) => $wpdb->prepare( "(%d,%s,%s,'removed',%s,'',%d)", $id, $g['path_hash'], $g['path'], $g['sha256'], time() ), $gone );
				if ( false === $wpdb->query( 'INSERT INTO ' . Sites::t( 'changes' ) . ' (site_id,path_hash,path,kind,old_hash,new_hash,at) VALUES ' . implode( ',', $list ) ) ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
					throw new \RuntimeException( 'The history could not be written: ' . $wpdb->last_error );
				}
			}
			$wpdb->query( "DELETE FROM $t WHERE id IN (" . implode( ',', array_map( 'intval', array_column( $gone, 'id' ) ) ) . ')' ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		} while ( $rows );
		return [
			'record_at'      => time(),
			'record_files'   => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $t WHERE site_id = %d", $id ) ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			'record_skipped' => count( $skip ),
			'compare_due'    => 1,
		];
	}

	/** Numbers for the posture: files that differ from the official ones, and changes nobody looked at. */
	public static function count( int $id ): array {
		global $wpdb;
		$n = [
			'files_bad' => (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Sites::t( 'files' ) . ' WHERE site_id = %d AND official IN (2,3)', $id ) ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			// A file that counts as different above is not counted a second time here.
			'files_new' => (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(DISTINCT c.path_hash) FROM ' . Sites::t( 'changes' ) . ' c LEFT JOIN ' . Sites::t( 'files' ) . " f ON f.site_id = c.site_id AND f.path_hash = c.path_hash AND f.official IN (2,3) WHERE c.site_id = %d AND c.reviewed_at = 0 AND c.official <> 1 AND c.kind <> 'removed' AND f.id IS NULL", $id ) ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		];
		Sites::update( $id, $n );
		return $n;
	}

	/** Called when the official lists were compared. A new difference is told to the owner of the hub. */
	public static function compared( int $id ): void {
		global $wpdb;
		$c = Sites::t( 'changes' );
		// A verdict in the history is never taken back to "not known": a broken-into site could ask for that by hiding a plugin.
		$wpdb->query( $wpdb->prepare( "UPDATE $c c JOIN " . Sites::t( 'files' ) . ' f ON f.site_id = c.site_id AND f.path_hash = c.path_hash AND f.sha256 = c.new_hash SET c.official = f.official WHERE c.site_id = %d AND f.official <> 0 AND c.official <> f.official', $id ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$site = Sites::get( $id );
		if ( ! $site ) {
			return;
		}
		$n = self::count( $id );
		Sites::update( $id, [ 'compared_at' => time() ] );
		if ( $n['files_bad'] > (int) $site['files_bad'] ) {
			$some = $wpdb->get_col( $wpdb->prepare( 'SELECT path FROM ' . Sites::t( 'files' ) . ' WHERE site_id = %d AND official IN (2,3) ORDER BY since DESC LIMIT 5', $id ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			Audit::log( 'fleet.files_differ', $site['url'], 'info', [ 'files' => $n['files_bad'], 'examples' => $some ], 'critical' );
		}
	}

	/** Marks the changes as seen. The entries stay. */
	public static function review( int $id, int $until ): int {
		global $wpdb;
		$n = (int) $wpdb->query( $wpdb->prepare( 'UPDATE ' . Sites::t( 'changes' ) . ' SET reviewed_at = %d WHERE site_id = %d AND reviewed_at = 0 AND id <= %d', time(), $id, $until ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		self::count( $id );
		return $n;
	}

	/** @param array{view:string,search:string,page:int,per_page:int} $a */
	public static function changes( int $id, array $a ): array {
		global $wpdb;
		$differ = 'differ' === $a['view'];
		$t      = Sites::t( $differ ? 'files' : 'changes' );
		$where  = 'site_id = %d' . ( $differ ? ' AND official IN (2,3)' : ( 'new' === $a['view'] ? ' AND reviewed_at = 0 AND official <> 1' : '' ) );
		$vals   = [ $id ];
		if ( '' !== $a['search'] ) {
			$where .= ' AND path LIKE %s';
			$vals[] = '%' . $wpdb->esc_like( $a['search'] ) . '%';
		}
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $t WHERE $where ORDER BY id DESC LIMIT %d OFFSET %d", ...[ ...$vals, $a['per_page'], ( $a['page'] - 1 ) * $a['per_page'] ] ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		return [
			'items' => array_map( static fn( $r ) => [
				'id'       => (int) $r['id'],
				'path'     => $r['path'],
				'kind'     => $r['kind'] ?? 'now',
				'old'      => $r['old_hash'] ?? '',
				'new'      => $r['new_hash'] ?? $r['sha256'],
				'at'       => (int) ( $r['at'] ?? $r['since'] ),
				'official' => (int) $r['official'],
				'reviewed' => (int) ( $r['reviewed_at'] ?? 0 ),
			], $rows ),
			'total' => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $t WHERE $where", ...$vals ) ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
			'newest' => (int) $wpdb->get_var( $wpdb->prepare( 'SELECT MAX(id) FROM ' . Sites::t( 'changes' ) . ' WHERE site_id = %d', $id ) ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		];
	}
}
