<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Integrity;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Findings;

defined( 'ABSPATH' ) || exit;

/**
 * Tables of the file check: parts of the site, file lists (official and
 * local), present differences, baselines and the change history.
 */
final class Store {

	private const PART       = 300000;
	private const KEEP_BASES = 10;

	public static function schema( string $charset, string $p ): array {
		return [
			"CREATE TABLE {$p}alastor_integrity_components (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  ckey varchar(190) NOT NULL DEFAULT '',
  type varchar(10) NOT NULL DEFAULT '',
  slug varchar(190) NOT NULL DEFAULT '',
  name varchar(190) NOT NULL DEFAULT '',
  version varchar(60) NOT NULL DEFAULT '',
  origin varchar(10) NOT NULL DEFAULT '',
  source varchar(250) NOT NULL DEFAULT '',
  why varchar(20) NOT NULL DEFAULT '',
  state varchar(12) NOT NULL DEFAULT 'waiting',
  error varchar(500) NOT NULL DEFAULT '',
  files bigint(20) unsigned NOT NULL DEFAULT 0,
  other bigint(20) unsigned NOT NULL DEFAULT 0,
  excluded bigint(20) unsigned NOT NULL DEFAULT 0,
  ref_at bigint(20) unsigned NOT NULL DEFAULT 0,
  snap_at bigint(20) unsigned NOT NULL DEFAULT 0,
  checked_at bigint(20) unsigned NOT NULL DEFAULT 0,
  removed_at bigint(20) unsigned NOT NULL DEFAULT 0,
  finding_id bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY ckey (ckey)
) $charset;",
			"CREATE TABLE {$p}alastor_integrity_lists (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  owner varchar(190) NOT NULL DEFAULT '',
  part int(10) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  data longtext NULL,
  PRIMARY KEY  (id),
  UNIQUE KEY owner_part (owner,part)
) $charset;",
			"CREATE TABLE {$p}alastor_integrity_items (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  component_id bigint(20) unsigned NOT NULL DEFAULT 0,
  path_hash char(40) NOT NULL DEFAULT '',
  path text NULL,
  state varchar(12) NOT NULL DEFAULT '',
  origin varchar(10) NOT NULL DEFAULT '',
  why varchar(20) NOT NULL DEFAULT '',
  minor tinyint(1) unsigned NOT NULL DEFAULT 0,
  expected varchar(64) NOT NULL DEFAULT '',
  hash varchar(64) NOT NULL DEFAULT '',
  size bigint(20) unsigned NOT NULL DEFAULT 0,
  mtime bigint(20) unsigned NOT NULL DEFAULT 0,
  perms varchar(4) NOT NULL DEFAULT '',
  finding_id bigint(20) unsigned NOT NULL DEFAULT 0,
  run bigint(20) unsigned NOT NULL DEFAULT 0,
  first_seen bigint(20) unsigned NOT NULL DEFAULT 0,
  changed_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY component_path (component_id,path_hash),
  KEY state (state),
  KEY finding_id (finding_id)
) $charset;",
			"CREATE TABLE {$p}alastor_integrity_bases (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  component_id bigint(20) unsigned NOT NULL DEFAULT 0,
  active tinyint(1) unsigned NOT NULL DEFAULT 0,
  version varchar(60) NOT NULL DEFAULT '',
  source varchar(20) NOT NULL DEFAULT '',
  note varchar(500) NOT NULL DEFAULT '',
  files bigint(20) unsigned NOT NULL DEFAULT 0,
  sha256 char(64) NOT NULL DEFAULT '',
  copies text NULL,
  seen_at bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  created_by bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY component_id (component_id,active)
) $charset;",
			"CREATE TABLE {$p}alastor_integrity_history (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  component_id bigint(20) unsigned NOT NULL DEFAULT 0,
  event varchar(20) NOT NULL DEFAULT '',
  path text NULL,
  from_hash varchar(64) NOT NULL DEFAULT '',
  to_hash varchar(64) NOT NULL DEFAULT '',
  detail varchar(500) NOT NULL DEFAULT '',
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY created_at (created_at),
  KEY component_id (component_id)
) $charset;",
		];
	}

	private static function t( string $name ): string {
		return Db::table( 'integrity_' . $name );
	}

	/* Parts of the site */

	/** Row of a part; created when it is new. */
	public static function component( array $def ): array {
		global $wpdb;
		$row  = self::by_key( $def['key'] );
		$data = [ 'type' => $def['type'], 'slug' => Db::text( $def['slug'], 190 ), 'name' => Db::text( $def['name'], 190 ), 'removed_at' => 0 ];
		if ( ! $row ) {
			$wpdb->insert( self::t( 'components' ), $data + [ 'ckey' => Db::text( $def['key'], 190 ), 'version' => Db::text( $def['version'], 60 ) ] );
			return self::by_id( (int) $wpdb->insert_id ) + [ 'fresh' => true ];
		}
		$wpdb->update( self::t( 'components' ), $data, [ 'id' => $row['id'] ] );
		return $data + $row;
	}

	public static function by_key( string $key ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . self::t( 'components' ) . ' WHERE ckey = %s', Db::text( $key, 190 ) ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::numbers( $row ) : null;
	}

	public static function by_id( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . self::t( 'components' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::numbers( $row ) : null;
	}

	public static function update( int $id, array $data ): void {
		global $wpdb;
		foreach ( [ 'error' => 500, 'source' => 250, 'version' => 60 ] as $k => $max ) {
			if ( isset( $data[ $k ] ) ) {
				$data[ $k ] = Db::text( (string) $data[ $k ], $max );
			}
		}
		$wpdb->update( self::t( 'components' ), $data, [ 'id' => $id ] );
	}

	/** Installed parts with their numbers of differences and the active baseline. */
	public static function components(): array {
		global $wpdb;
		$rows = array_map( [ self::class, 'numbers' ], (array) $wpdb->get_results( 'SELECT * FROM ' . self::t( 'components' ) . " WHERE removed_at = 0 ORDER BY FIELD(type,'core','plugin','theme','area'), name", ARRAY_A ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$n    = [];
		foreach ( (array) $wpdb->get_results( 'SELECT component_id, state, minor, COUNT(*) AS n FROM ' . self::t( 'items' ) . ' GROUP BY component_id, state, minor', ARRAY_A ) as $r ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$k = in_array( $r['state'], [ 'unreadable', 'unchecked' ], true ) ? $r['state'] : ( $r['minor'] ? 'minor' : $r['state'] );
			$n[ $r['component_id'] ][ $k ] = ( $n[ $r['component_id'] ][ $k ] ?? 0 ) + (int) $r['n'];
		}
		$bases = [];
		foreach ( (array) $wpdb->get_results( 'SELECT * FROM ' . self::t( 'bases' ) . ' WHERE active = 1', ARRAY_A ) as $b ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$bases[ $b['component_id'] ] = self::base_shape( $b );
		}
		return array_map( static fn( $r ) => $r + [ 'counts' => (object) ( $n[ $r['id'] ] ?? [] ), 'baseline' => $bases[ $r['id'] ] ?? null ], $rows );
	}

	/** Marks parts that are no longer installed. */
	public static function retire( array $keys ): void {
		global $wpdb;
		foreach ( (array) $wpdb->get_results( 'SELECT id, ckey, name FROM ' . self::t( 'components' ) . ' WHERE removed_at = 0', ARRAY_A ) as $r ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			if ( in_array( $r['ckey'], $keys, true ) ) {
				continue;
			}
			$id = (int) $r['id'];
			self::sweep( $id, PHP_INT_MAX, __( 'The plugin or theme was removed.', 'alastor' ), 'gone' );
			self::resolve( (int) self::by_id( $id )['finding_id'], __( 'The plugin or theme was removed.', 'alastor' ) );
			self::update( $id, [ 'removed_at' => time(), 'finding_id' => 0, 'snap_at' => 0 ] );
			foreach ( self::bases( $id ) as $b ) {
				self::drop_base( $b );
			}
			self::drop_list( 'snap:' . $id );
			self::log( $id, 'part_removed', '', '', '', $r['name'] );
		}
	}

	/* File lists. A list is [ path inside the part => [ hashes ] ]. */

	public static function put_part( string $owner, int $part, array $files ): void {
		global $wpdb;
		$text = '';
		foreach ( $files as $path => $hashes ) {
			$text .= $path . "\t" . implode( ',', (array) $hashes ) . "\0";
		}
		$ok = $wpdb->replace( self::t( 'lists' ), [ 'owner' => $owner, 'part' => $part, 'created_at' => time(), 'data' => base64_encode( (string) gzcompress( $text, 6 ) ) ] );
		if ( ! $ok ) {
			throw new \RuntimeException( 'The file list could not be saved: ' . $wpdb->last_error );
		}
	}

	public static function put_list( string $owner, array $files ): void {
		self::drop_list( $owner );
		// Hashes do not compress, so the size follows from their number.
		foreach ( $files ? array_chunk( $files, (int) ( self::PART / 90 ), true ) : [ [] ] as $i => $chunk ) {
			self::put_part( $owner, $i, $chunk );
		}
	}

	/** @return array<string,string[]>|null */
	public static function get_list( string $owner ): ?array {
		global $wpdb;
		$parts = $wpdb->get_col( $wpdb->prepare( 'SELECT data FROM ' . self::t( 'lists' ) . ' WHERE owner = %s ORDER BY part', $owner ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( ! $parts ) {
			return null;
		}
		$out = [];
		foreach ( $parts as $p ) {
			$text = @gzuncompress( (string) base64_decode( (string) $p ) ); // phpcs:ignore -- damaged data is handled below.
			if ( false === $text ) {
				return null;
			}
			foreach ( explode( "\0", rtrim( $text, "\0" ) ) as $line ) {
				$at = strrpos( $line, "\t" );
				if ( false !== $at ) {
					$out[ substr( $line, 0, $at ) ] = explode( ',', substr( $line, $at + 1 ) );
				}
			}
		}
		return $out;
	}

	public static function list_time( string $owner ): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT created_at FROM ' . self::t( 'lists' ) . ' WHERE owner = %s AND part = 0', $owner ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function drop_list( string $owner ): void {
		global $wpdb;
		$wpdb->delete( self::t( 'lists' ), [ 'owner' => $owner ] );
	}

	/** Removes half-written lists and official lists nobody used for a year. */
	public static function prune( int $history_days ): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . self::t( 'lists' ) . " WHERE (owner LIKE 'work:%%' AND created_at < %d) OR (owner LIKE 'ref:%%' AND created_at < %d)", time() - WEEK_IN_SECONDS, time() - YEAR_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.LikeWildcardsInQuery -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . self::t( 'history' ) . ' WHERE created_at < %d', time() - $history_days * DAY_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/* Differences */

	public static function item( int $component_id, string $path ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . self::t( 'items' ) . ' WHERE component_id = %d AND path_hash = %s', $component_id, sha1( $path ) ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::numbers( $row ) : null;
	}

	public static function item_by_id( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . self::t( 'items' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::numbers( $row ) : null;
	}

	/** Item behind a finding. */
	public static function item_by_finding( int $finding_id ): ?array {
		global $wpdb;
		$row = $finding_id ? $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . self::t( 'items' ) . ' WHERE finding_id = %d', $finding_id ), ARRAY_A ) : null; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::numbers( $row ) : null;
	}

	/** Findings about a part and its files. @return int[] */
	public static function finding_ids( int $component_id ): array {
		global $wpdb;
		$ids = $wpdb->get_col( $wpdb->prepare( 'SELECT finding_id FROM ' . self::t( 'items' ) . ' WHERE component_id = %d AND finding_id > 0 UNION SELECT finding_id FROM ' . self::t( 'components' ) . ' WHERE id = %d AND finding_id > 0', $component_id, $component_id ) ); // phpcs:ignore
		return array_map( 'intval', $ids );
	}

	/** Saves a difference and writes history when it is new or changed again. Repeating it changes nothing. */
	public static function put_item( int $component_id, string $path, array $data, int $run ): array {
		global $wpdb;
		$old  = self::item( $component_id, $path );
		$now  = time();
		$data = array_intersect_key( $data, array_flip( [ 'state', 'origin', 'why', 'minor', 'expected', 'hash', 'size', 'mtime', 'perms' ] ) ) + [ 'run' => $run ];
		$new  = ! $old || $old['state'] !== $data['state'] || $old['hash'] !== (string) $data['hash'];
		if ( $new ) {
			$data['changed_at'] = $now;
		}
		if ( $old ) {
			$wpdb->update( self::t( 'items' ), $data, [ 'id' => $old['id'] ] );
		} else {
			$wpdb->insert( self::t( 'items' ), $data + [ 'component_id' => $component_id, 'path_hash' => sha1( $path ), 'path' => Db::text( $path, 4000 ), 'first_seen' => $now ] );
		}
		if ( $new && 'unchecked' !== $data['state'] ) {
			self::log( $component_id, $data['state'], $path, $old && '' !== $old['hash'] ? $old['hash'] : (string) $data['expected'], (string) $data['hash'] );
		}
		return self::item( $component_id, $path );
	}

	public static function set_finding( array $item, int $finding_id ): void {
		global $wpdb;
		if ( $item['finding_id'] && $item['finding_id'] !== $finding_id ) {
			self::resolve( $item['finding_id'], __( 'The file is in a different state now.', 'alastor' ) );
		}
		if ( $item['finding_id'] !== $finding_id ) {
			$wpdb->update( self::t( 'items' ), [ 'finding_id' => $finding_id ], [ 'id' => $item['id'] ] );
		}
	}

	/** Removes differences an older run saw and this one did not. Returns how many. */
	public static function sweep( int $component_id, int $run, string $reason, string $event = 'back' ): int {
		global $wpdb;
		$rows = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . self::t( 'items' ) . ' WHERE component_id = %d AND run <> %d', $component_id, $run ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		foreach ( $rows as $r ) {
			self::remove_item( self::numbers( $r ), $reason, $event );
		}
		return count( $rows );
	}

	public static function remove_item( array $item, string $reason, string $event ): void {
		global $wpdb;
		self::resolve( $item['finding_id'], $reason );
		$wpdb->delete( self::t( 'items' ), [ 'id' => $item['id'] ] );
		if ( '' !== $event && 'unchecked' !== $item['state'] ) {
			self::log( $item['component_id'], $event, $item['path'], $item['hash'], 'back' === $event ? $item['expected'] : $item['hash'], $reason );
		}
	}

	/** Closes an open finding. Dismissed ones stay as the owner left them. */
	public static function resolve( int $finding_id, string $reason ): void {
		$f = $finding_id ? Findings::get( $finding_id ) : null;
		if ( $f && ! in_array( $f['status'], [ 'resolved', 'dismissed' ], true ) ) {
			Findings::set_status( $finding_id, 'resolved', $reason );
		}
	}

	/** @return array{items:array,total:int} */
	public static function items( array $a ): array {
		global $wpdb;
		$where = [ '1=1' ];
		$vals  = [];
		if ( ! empty( $a['component'] ) ) {
			$where[] = 'i.component_id = %d';
			$vals[]  = (int) $a['component'];
		}
		$states = array_values( array_intersect( (array) ( $a['state'] ?? [] ), Checker::STATES ) );
		if ( $states ) {
			$where[] = 'i.state IN (' . implode( ',', array_fill( 0, count( $states ), '%s' ) ) . ')';
			$vals    = array_merge( $vals, $states );
		}
		if ( ! empty( $a['important'] ) ) {
			$where[] = "i.minor = 0 AND i.state <> 'unchecked'";
		}
		if ( '' !== (string) ( $a['search'] ?? '' ) ) {
			$where[] = 'i.path LIKE %s';
			$vals[]  = '%' . $wpdb->esc_like( (string) $a['search'] ) . '%';
		}
		$from  = 'FROM ' . self::t( 'items' ) . ' i JOIN ' . self::t( 'components' ) . ' c ON c.id = i.component_id WHERE ' . implode( ' AND ', $where );
		$count = "SELECT COUNT(*) $from";
		$total = (int) $wpdb->get_var( $vals ? $wpdb->prepare( $count, $vals ) : $count ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$by    = [ 'path' => 'i.path', 'state' => 'i.state', 'size' => 'i.size', 'changed_at' => 'i.changed_at', 'component' => 'c.name', 'mtime' => 'i.mtime' ][ $a['orderby'] ?? '' ] ?? 'i.minor ASC, i.changed_at';
		$dir   = 'asc' === strtolower( (string) ( $a['order'] ?? '' ) ) ? 'ASC' : 'DESC';
		$per   = max( 1, min( 200, (int) ( $a['per_page'] ?? 25 ) ) );
		$vals[] = $per;
		$vals[] = ( max( 1, (int) ( $a['page'] ?? 1 ) ) - 1 ) * $per;
		$rows  = (array) $wpdb->get_results( $wpdb->prepare( "SELECT i.*, c.name AS component, c.version AS component_version, c.type AS component_type $from ORDER BY $by $dir, i.id DESC LIMIT %d OFFSET %d", $vals ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		return [ 'items' => array_map( [ self::class, 'numbers' ], $rows ), 'total' => $total ];
	}

	/** Numbers of differences by state; minor and unchecked ones apart. */
	public static function counts(): array {
		global $wpdb;
		$out = array_fill_keys( array_merge( Checker::STATES, [ 'minor' ] ), 0 );
		foreach ( (array) $wpdb->get_results( 'SELECT state, minor, COUNT(*) AS n FROM ' . self::t( 'items' ) . ' GROUP BY state, minor', ARRAY_A ) as $r ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$out[ $r['minor'] && ! in_array( $r['state'], [ 'unchecked', 'unreadable' ], true ) ? 'minor' : $r['state'] ] += (int) $r['n'];
		}
		return $out;
	}

	/* Baselines */

	public static function base( int $component_id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . self::t( 'bases' ) . ' WHERE component_id = %d AND active = 1 ORDER BY id DESC LIMIT 1', $component_id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::base_shape( $row ) : null;
	}

	/** All baselines of a part, newest first. */
	public static function bases( int $component_id ): array {
		global $wpdb;
		return array_map( [ self::class, 'base_shape' ], (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . self::t( 'bases' ) . ' WHERE component_id = %d ORDER BY id DESC', $component_id ), ARRAY_A ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** @param array<string,int> $copies Vault entries of watched files, by path. */
	public static function add_base( int $component_id, string $version, string $source, string $note, array $files, int $seen_at, array $copies = [] ): int {
		global $wpdb;
		ksort( $files, SORT_STRING );
		$wpdb->insert( self::t( 'bases' ), [
			'component_id' => $component_id,
			'version'      => Db::text( $version, 60 ),
			'source'       => $source,
			'note'         => Db::text( $note, 500 ),
			'files'        => count( $files ),
			'sha256'       => hash( 'sha256', implode( "\n", array_map( static fn( $p, $h ) => $p . "\t" . implode( ',', (array) $h ), array_keys( $files ), $files ) ) ),
			'copies'       => Db::encode( $copies ),
			'seen_at'      => $seen_at,
			'created_at'   => time(),
			'created_by'   => get_current_user_id(),
		] );
		$id = (int) $wpdb->insert_id;
		if ( ! $id ) {
			throw new \RuntimeException( 'The baseline could not be saved: ' . $wpdb->last_error );
		}
		self::put_list( 'base:' . $id, $files );
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . self::t( 'bases' ) . ' SET active = IF(id = %d, 1, 0) WHERE component_id = %d', $id, $component_id ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		foreach ( array_slice( self::bases( $component_id ), self::KEEP_BASES ) as $old ) {
			self::drop_base( $old );
		}
		return $id;
	}

	private static function drop_base( array $base ): void {
		global $wpdb;
		self::drop_list( 'base:' . $base['id'] );
		$wpdb->delete( self::t( 'bases' ), [ 'id' => $base['id'] ] );
		$used = array_merge( [], ...array_map( static fn( $b ) => array_values( $b['copies'] ), self::bases( $base['component_id'] ) ) );
		foreach ( array_diff( $base['copies'], $used ) as $vault_id ) {
			\Alastor\Core\Vault::delete( (int) $vault_id );
		}
	}

	private static function base_shape( array $r ): array {
		$r           = self::numbers( $r );
		$r['active'] = (bool) $r['active'];
		$r['copies'] = Db::decode( $r['copies'] ) ?? [];
		$r['by']     = $r['created_by'] ? Findings::user_name( $r['created_by'] ) : '';
		return $r;
	}

	/* History */

	public static function log( int $component_id, string $event, string $path = '', string $from = '', string $to = '', string $detail = '' ): void {
		global $wpdb;
		$wpdb->insert( self::t( 'history' ), [ 'created_at' => time(), 'component_id' => $component_id, 'event' => $event, 'path' => Db::text( $path, 4000 ), 'from_hash' => $from, 'to_hash' => $to, 'detail' => Db::text( $detail, 500 ), 'user_id' => get_current_user_id() ] );
	}

	/** @return array{items:array,total:int} */
	public static function history( array $a ): array {
		global $wpdb;
		$where = [ '1=1' ];
		$vals  = [];
		foreach ( [ 'component' => 'h.component_id = %d', 'event' => 'h.event = %s', 'path' => 'h.path = %s' ] as $k => $sql ) {
			if ( ! empty( $a[ $k ] ) ) {
				$where[] = $sql;
				$vals[]  = $a[ $k ];
			}
		}
		if ( '' !== (string) ( $a['search'] ?? '' ) ) {
			$where[] = 'h.path LIKE %s';
			$vals[]  = '%' . $wpdb->esc_like( (string) $a['search'] ) . '%';
		}
		$from   = 'FROM ' . self::t( 'history' ) . ' h LEFT JOIN ' . self::t( 'components' ) . ' c ON c.id = h.component_id WHERE ' . implode( ' AND ', $where );
		$count  = "SELECT COUNT(*) $from";
		$total  = (int) $wpdb->get_var( $vals ? $wpdb->prepare( $count, $vals ) : $count ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$per    = max( 1, min( 200, (int) ( $a['per_page'] ?? 25 ) ) );
		$vals[] = $per;
		$vals[] = ( max( 1, (int) ( $a['page'] ?? 1 ) ) - 1 ) * $per;
		$rows   = (array) $wpdb->get_results( $wpdb->prepare( "SELECT h.*, c.name AS component $from ORDER BY h.id DESC LIMIT %d OFFSET %d", $vals ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		return [ 'items' => array_map( static fn( $r ) => self::numbers( $r ) + [ 'user' => $r['user_id'] ? Findings::user_name( (int) $r['user_id'] ) : '' ], $rows ), 'total' => $total ];
	}

	/** Changes seen since a time, minor ones included. */
	public static function changes_since( int $time ): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . self::t( 'history' ) . " WHERE created_at >= %d AND event IN ('modified','missing','unexpected','unreadable')", $time ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	private const TOLD = 'alastor_integrity_told';

	/** The last entry of the history that the activity log knows about. A check that stopped halfway leaves the rest for the next one. */
	public static function untold(): int {
		$top  = self::mark();
		$told = get_option( self::TOLD );
		if ( false === $told || (int) $told > $top ) { // The first check of this site, or the history was emptied.
			update_option( self::TOLD, $top, false );
			return $top;
		}
		return (int) $told;
	}

	/** The newest entry of the history. What a check adds comes after it. */
	public static function mark(): int {
		global $wpdb;
		return (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . self::t( 'history' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- The name of the table comes from a fixed list in the code.
	}

	/** One entry in the activity log for all changes that a check saw, however many files there are. */
	public static function tell( int $mark, bool $first = false ): void {
		global $wpdb;
		$mark = max( $mark, (int) get_option( self::TOLD, 0 ) ); // The end of a check can run a second time.
		$top  = self::mark();
		$from = 'FROM ' . self::t( 'history' ) . ' h LEFT JOIN ' . self::t( 'items' ) . " i ON i.component_id = h.component_id AND i.path_hash = SHA1(h.path) WHERE h.id > %d AND h.event IN ('modified','missing','unexpected')";
		$n    = array_map( 'intval', array_column( (array) $wpdb->get_results( $wpdb->prepare( "SELECT h.event, COUNT(*) AS n $from GROUP BY h.event", $mark ), ARRAY_A ), 'n', 'event' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Names of tables come from a fixed list in the code; values are prepared.
		update_option( self::TOLD, $top, false );
		if ( ! $n ) {
			return;
		}
		$moved = array_column( (array) $wpdb->get_results( $wpdb->prepare( 'SELECT DISTINCT h.component_id, c.name FROM ' . self::t( 'history' ) . ' h JOIN ' . self::t( 'components' ) . " c ON c.id = h.component_id WHERE h.id > %d AND h.event = 'version' LIMIT 100", $mark ), ARRAY_A ), 'name', 'component_id' ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables come from a fixed list in the code; values are prepared.
		$known = implode( ',', array_map( 'intval', array_keys( $moved ) ) ?: [ 0 ] ); // Parts with a new version. Their files had to change.
		$rows  = (array) $wpdb->get_results( $wpdb->prepare( "SELECT h.event, h.path, (COALESCE(i.minor,0) = 1 OR h.component_id IN ($known)) AS minor $from ORDER BY minor, RIGHT(h.path,4) = '.php' DESC, LEFT(h.path,19) = 'wp-content/uploads/' DESC, h.id LIMIT 10", $mark ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Names of tables come from a fixed list in the code; values are prepared.
		$names = array_slice( array_map( static fn( $r ) => basename( $r['path'] ), $rows ), 0, 3 );
		$paths = [];
		foreach ( [ 'modified' => 'changed', 'unexpected' => 'new', 'missing' => 'gone' ] as $event => $word ) {
			$paths[ $word ] = array_values( array_column( array_filter( $rows, static fn( $r ) => $r['event'] === $event ), 'path' ) );
		}
		Audit::log( $first ? 'file.differs' : 'file.changed', Db::text( implode( ', ', $names ), 190 ), 'info', [
			'number' => array_sum( $n ),
			'counts' => [ $n['modified'] ?? 0, $n['unexpected'] ?? 0, $n['missing'] ?? 0 ],
		] + array_filter( $paths ) + ( $moved ? [ 'new_version_of' => array_slice( array_values( $moved ), 0, 10 ) ] : [] ), $first || '1' === $rows[0]['minor'] ? 'notice' : 'warning' );
	}

	private static function numbers( array $r ): array {
		foreach ( [ 'id', 'component_id', 'files', 'other', 'excluded', 'ref_at', 'snap_at', 'checked_at', 'removed_at', 'finding_id', 'minor', 'size', 'mtime', 'run', 'first_seen', 'changed_at', 'active', 'seen_at', 'created_at', 'created_by', 'user_id' ] as $k ) {
			if ( isset( $r[ $k ] ) ) {
				$r[ $k ] = (int) $r[ $k ];
			}
		}
		return $r;
	}
}
