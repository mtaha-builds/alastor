<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Persistence;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Crypto;
use Alastor\Core\Db;
use Alastor\Core\Findings;

defined( 'ABSPATH' ) || exit;

/**
 * What was found at each surface, the snapshot it is compared with, and copies for undo.
 *
 * States: known (as in the snapshot), new, changed, gone.
 */
final class Store {

	private const STATE = 'alastor_persistence_state';

	public static function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_persistence_items (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  surface varchar(40) NOT NULL DEFAULT '',
  item_hash char(40) NOT NULL DEFAULT '',
  item_key varchar(1000) NOT NULL DEFAULT '',
  label varchar(255) NOT NULL DEFAULT '',
  object_type varchar(20) NOT NULL DEFAULT '',
  object varchar(1000) NOT NULL DEFAULT '',
  hash char(64) NOT NULL DEFAULT '',
  known_hash varchar(64) NOT NULL DEFAULT '',
  state varchar(10) NOT NULL DEFAULT 'known',
  data longtext NULL,
  known_data longtext NULL,
  keep_value longtext NULL,
  known_value longtext NULL,
  signals longtext NULL,
  actions varchar(255) NOT NULL DEFAULT '',
  finding_id bigint(20) unsigned NOT NULL DEFAULT 0,
  first_seen bigint(20) unsigned NOT NULL DEFAULT 0,
  last_seen bigint(20) unsigned NOT NULL DEFAULT 0,
  changed_at bigint(20) unsigned NOT NULL DEFAULT 0,
  removed_at bigint(20) unsigned NOT NULL DEFAULT 0,
  scan_id bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY surface_item (surface,item_hash),
  KEY state (state),
  KEY finding_id (finding_id)
) $charset;",
			"CREATE TABLE {$prefix}alastor_persistence_copies (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  kind varchar(20) NOT NULL DEFAULT '',
  label varchar(255) NOT NULL DEFAULT '',
  object varchar(1000) NOT NULL DEFAULT '',
  data longtext NULL,
  item_id bigint(20) unsigned NOT NULL DEFAULT 0,
  known_hash varchar(64) NOT NULL DEFAULT '',
  finding_id bigint(20) unsigned NOT NULL DEFAULT 0,
  created_by bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  restored_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY created_at (created_at)
) $charset;",
		];
	}

	/** Per surface: snapshot_at, checked_at, count, skipped (list), problem. */
	public static function states(): array {
		$s = get_option( self::STATE, [] );
		return is_array( $s ) ? $s : [];
	}

	public static function set_state( string $surface, array $state ): void {
		$all             = self::states();
		$all[ $surface ] = $state + ( $all[ $surface ] ?? [] );
		update_option( self::STATE, $all, false );
	}

	/**
	 * Stores items of one surface and writes or updates their findings.
	 *
	 * @param bool $first Take everything as the snapshot.
	 */
	public static function record( Surface $surface, array $items, int $scan_id, bool $first ): void {
		global $wpdb;
		$table = Db::table( 'persistence_items' );
		foreach ( array_chunk( $items, 200 ) as $chunk ) {
			$keys = array_map( static fn( $i ) => sha1( $i['key'] ), $chunk );
			$old  = array_column( (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $table WHERE surface = %s AND item_hash IN (" . implode( ',', array_fill( 0, count( $keys ), '%s' ) ) . ')', array_merge( [ $surface->id() ], $keys ) ), ARRAY_A ), null, 'item_hash' ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			foreach ( $chunk as $n => $item ) {
				self::one( $surface, $item, $keys[ $n ], $old[ $keys[ $n ] ] ?? null, $scan_id, $first );
			}
		}
	}

	private static function one( Surface $surface, array $item, string $key, ?array $row, int $scan_id, bool $first ): void {
		global $wpdb;
		$table   = Db::table( 'persistence_items' );
		$now     = time();
		$hash    = hash( 'sha256', (string) $item['hash'] );
		$signals = array_values( (array) ( $item['signals'] ?? [] ) );
		$known   = (string) ( $row['known_hash'] ?? '' );
		$back    = $row && (int) $row['removed_at'] > 0;
		if ( $first && ! $back && ( ! $row || '' === $known ) ) {
			$known = $hash;
		}
		if ( ! empty( $item['own'] ) || ! empty( $item['hosted'] ) ) { // A file of ALASTOR, compared with the one in the plugin, or one of the host.
			$known = $hash;
			$back  = false;
		}
		$state = $known === $hash ? 'known' : ( '' === $known ? 'new' : 'changed' );
		$data  = Db::encode( (array) ( $item['data'] ?? [] ) );
		$keep  = isset( $item['keep'] ) ? Crypto::encrypt( (string) $item['keep'] ) : null;
		if ( $back ) {
			$state     = 'new';
			$signals[] = Surfaces::signal( 'back', __( 'Back after it was removed', 'alastor' ), 'high', 'high', sprintf( /* translators: %s: date and time. */ __( 'It was removed on %s. Something on the site, or someone with access, created it again. If you put it back yourself, mark it as known.', 'alastor' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $row['removed_at'] ) ) );
		} elseif ( 'known' !== $state ) {
			$change = $item[ $state ] ?? null;
			if ( $change instanceof \Closure ) {
				$change = $change( Db::decode( $row['known_data'] ?? '' ) ?? [] );
			}
			if ( $change ) {
				$signals[] = $change;
			}
		}

		$print   = sha1( "persistence\n{$surface->id()}\n{$item['key']}\n" . $hash );
		$signals = array_map( static fn( $s ) => [ 'text' => mb_substr( (string) $s['text'], 0, 500 ) ] + $s, array_slice( $signals, 0, 12 ) );
		$actions = array_values( (array) ( $item['actions'] ?? [] ) );
		$finding = 0;
		if ( $signals ) {
			$top     = Surfaces::top( $signals );
			$offers  = array_values( array_diff( $actions, [ 'file_vault' ], 'changed' === $state ? [] : [ 'option_restore', 'role_restore' ] ) );
			$finding = Findings::upsert( [
				'module'         => 'persistence',
				'type'           => 'persistence.' . $surface->id(),
				'rule_id'        => str_starts_with( $top['rule'], 'AL-' ) ? $top['rule'] : 'persistence.' . $surface->id() . '.' . $top['rule'],
				'rule_version'   => '1',
				'title'          => 'app_passwords' === $surface->id() ? $top['title'] . ' (' . $item['label'] . ')' : $top['title'] . ': ' . $item['label'], // "password: x" would be redacted.
				'severity'       => $top['severity'],
				'confidence'     => $top['confidence'],
				'method'         => $item['method'] ?? 'persistence',
				'object_type'    => $item['object_type'],
				'object'         => $item['object'],
				'reason'         => implode( ' ', array_map( static fn( $s ) => $s['title'] . '. ' . $s['text'], $signals ) ),
				'evidence'       => [ 'place' => $surface->label(), 'state' => $state ] + (array) ( $item['data'] ?? [] ),
				'recommendation' => $item['recommendation'] ?? '',
				'limitation'     => $item['limitation'] ?? '',
				'fingerprint'    => $print,
				'scan_id'        => $scan_id,
				'actions'        => array_merge( array_map( static fn( $a ) => 'persistence.' . $a, $offers ), 'known' === $state ? [] : [ 'persistence.accept' ] ),
			] );
		}

		$new = [
			'label'       => Db::text( (string) $item['label'], 255 ),
			'object_type' => $item['object_type'],
			'object'      => Db::text( (string) $item['object'], 1000 ),
			'hash'        => $hash,
			'known_hash'  => $known,
			'state'       => $state,
			'data'        => $data,
			'keep_value'  => $keep,
			'signals'     => $signals ? Db::encode( $signals ) : '',
			'actions'     => implode( ',', $actions ),
			'finding_id'  => $finding,
			'last_seen'   => $now,
			'scan_id'     => $scan_id,
		];
		if ( 'known' === $state ) {
			// Same content as the snapshot, so this also repairs a value that new security keys made unreadable.
			$new += [ 'known_data' => $data, 'known_value' => $keep ];
		}
		if ( $row ) {
			if ( $row['hash'] !== $hash || 'gone' === $row['state'] ) {
				$new['changed_at'] = $now;
			}
			$wpdb->update( $table, $new, [ 'id' => $row['id'] ] );
		} else {
			$wpdb->insert( $table, $new + [ 'surface' => $surface->id(), 'item_hash' => $key, 'item_key' => Db::text( (string) $item['key'], 1000 ), 'first_seen' => $now, 'changed_at' => $first ? 0 : $now ] );
		}
	}

	/** After a complete pass: what this pass did not see is gone. */
	public static function close( string $surface, int $scan_id ): int {
		global $wpdb;
		return (int) $wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'persistence_items' ) . " SET state = 'gone', changed_at = %d, finding_id = 0, signals = '' WHERE surface = %s AND scan_id <> %d AND state <> 'gone'", time(), $surface, $scan_id ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function get( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'persistence_items' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::shape( $row ) + [ 'known_value' => $row['known_value'], 'known_hash' => $row['known_hash'], 'item_key' => $row['item_key'] ] : null;
	}

	public static function by_finding( int $finding_id ): ?array {
		global $wpdb;
		$id = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM ' . Db::table( 'persistence_items' ) . ' WHERE finding_id = %d', $finding_id ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $id ? self::get( $id ) : null;
	}

	/** Filters: surface, state (value or list), search, page, per_page, orderby, order. */
	public static function query( array $a ): array {
		global $wpdb;
		$table = Db::table( 'persistence_items' );
		$where = [ '1=1' ];
		$vals  = [];
		foreach ( [ 'surface', 'state' ] as $k ) {
			$list = array_values( array_filter( array_map( 'strval', (array) ( $a[ $k ] ?? [] ) ), 'strlen' ) );
			if ( $list ) {
				$where[] = "$k IN (" . implode( ',', array_fill( 0, count( $list ), '%s' ) ) . ')';
				$vals    = array_merge( $vals, $list );
			}
		}
		if ( '' !== (string) ( $a['search'] ?? '' ) ) {
			$where[] = '(label LIKE %s OR object LIKE %s)';
			$like    = '%' . $wpdb->esc_like( (string) $a['search'] ) . '%';
			array_push( $vals, $like, $like );
		}
		$sql   = implode( ' AND ', $where );
		$by    = [ 'label' => 'label', 'surface' => 'surface', 'state' => 'state', 'first_seen' => 'first_seen', 'changed_at' => 'changed_at' ][ $a['orderby'] ?? '' ] ?? "FIELD(state,'known','gone','changed','new')";
		$order = 'asc' === strtolower( (string) ( $a['order'] ?? '' ) ) ? 'ASC' : 'DESC';
		$per   = min( 200, max( 1, (int) ( $a['per_page'] ?? 25 ) ) );
		$page  = max( 1, (int) ( $a['page'] ?? 1 ) );
		$count = "SELECT COUNT(*) FROM $table WHERE $sql";
		$rows  = (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $table WHERE $sql ORDER BY $by $order, finding_id > 0 DESC, id LIMIT %d OFFSET %d", array_merge( $vals, [ $per, ( $page - 1 ) * $per ] ) ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		return [ 'items' => array_map( [ self::class, 'shape' ], $rows ), 'total' => (int) $wpdb->get_var( $vals ? $wpdb->prepare( $count, $vals ) : $count ) ]; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Number of items per surface and state. */
	public static function counts(): array {
		global $wpdb;
		$out = [];
		foreach ( (array) $wpdb->get_results( 'SELECT surface, state, COUNT(*) AS n FROM ' . Db::table( 'persistence_items' ) . ' GROUP BY surface, state', ARRAY_A ) as $r ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$out[ $r['surface'] ][ $r['state'] ] = (int) $r['n'];
		}
		return $out;
	}

	private static function shape( array $r ): array {
		return [
			'id'         => (int) $r['id'],
			'surface'    => $r['surface'],
			'label'      => $r['label'],
			'object_type' => $r['object_type'],
			'object'     => $r['object'],
			'state'      => $r['state'],
			'data'       => Db::decode( $r['data'] ) ?? [],
			'known_data' => 'changed' === $r['state'] ? Db::decode( $r['known_data'] ) : null,
			'signals'    => Db::decode( $r['signals'] ) ?? [],
			'actions'    => array_values( array_filter( explode( ',', $r['actions'] ) ) ),
			'finding_id' => (int) $r['finding_id'],
			'first_seen' => (int) $r['first_seen'],
			'last_seen'  => (int) $r['last_seen'],
			'changed_at' => (int) $r['changed_at'],
			'removed_at' => (int) $r['removed_at'],
		];
	}

	/** Takes the present state of these items as known. An empty list means all. Returns how many changed. */
	public static function accept( array $ids ): int {
		global $wpdb;
		$table = Db::table( 'persistence_items' );
		$ids   = array_values( array_filter( array_map( 'intval', $ids ) ) );
		$only  = $ids ? ' AND id IN (' . implode( ',', $ids ) . ')' : '';
		$done  = 0;
		foreach ( (array) $wpdb->get_results( "SELECT id, state, signals, finding_id FROM $table WHERE state <> 'known'$only LIMIT 5000", ARRAY_A ) as $r ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- numbers only.
			++$done;
			if ( 'gone' === $r['state'] ) {
				$wpdb->delete( $table, [ 'id' => $r['id'] ] );
				continue;
			}
			$left = array_values( array_filter( Db::decode( $r['signals'] ) ?? [], static fn( $s ) => ! in_array( $s['rule'], [ 'new', 'changed', 'back' ], true ) ) );
			$wpdb->query( $wpdb->prepare( "UPDATE $table SET state = 'known', known_hash = hash, known_data = data, known_value = keep_value, removed_at = 0, signals = %s, finding_id = %d WHERE id = %d", $left ? Db::encode( $left ) : '', $left ? $r['finding_id'] : 0, $r['id'] ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$finding = $r['finding_id'] && ! $left ? Findings::get( (int) $r['finding_id'] ) : null;
			if ( $finding && $finding['open'] ) {
				Findings::set_status( $finding['id'], 'resolved', __( 'Marked as known.', 'alastor' ) );
			}
		}
		return $done;
	}

	/** The owner removed it: if it shows up again, that is news. */
	public static function removed( int $id ): void {
		global $wpdb;
		$wpdb->update( Db::table( 'persistence_items' ), [ 'state' => 'gone', 'known_hash' => '', 'removed_at' => time(), 'changed_at' => time(), 'signals' => '', 'finding_id' => 0 ], [ 'id' => $id ] );
	}

	/** @return int|\WP_Error Copy id. */
	public static function copy( string $kind, array $item, array $data ): int|\WP_Error {
		global $wpdb;
		$ok = $wpdb->insert( Db::table( 'persistence_copies' ), [
			'kind'       => $kind,
			'label'      => Db::text( $item['label'], 255 ),
			'object'     => Db::text( $item['object'], 1000 ),
			// Not JSON: values may hold bytes that JSON cannot carry.
			'data'       => Crypto::encrypt( serialize( $data ) ), // phpcs:ignore
			'item_id'    => $item['id'],
			'known_hash' => $item['known_hash'] ?? '',
			'finding_id' => $item['finding_id'],
			'created_by' => get_current_user_id(),
			'created_at' => time(),
		] );
		return $ok ? (int) $wpdb->insert_id : new \WP_Error( 'alastor_copy', __( 'The recovery copy could not be stored, so nothing was changed.', 'alastor' ), [ 'status' => 500 ] );
	}

	public static function get_copy( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'persistence_copies' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( ! $row ) {
			return null;
		}
		$text        = Crypto::decrypt( (string) $row['data'] );
		$row['data'] = null === $text ? null : unserialize( $text, [ 'allowed_classes' => false ] ); // phpcs:ignore -- encrypted and signed by ALASTOR.
		return $row;
	}

	public static function copies( int $limit = 100 ): array {
		global $wpdb;
		return array_map( static fn( $r ) => [ 'id' => (int) $r['id'], 'kind' => $r['kind'], 'label' => $r['label'], 'object' => $r['object'], 'finding_id' => (int) $r['finding_id'], 'by' => Findings::user_name( (int) $r['created_by'] ), 'created_at' => (int) $r['created_at'], 'restored_at' => (int) $r['restored_at'] ], (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'persistence_copies' ) . ' ORDER BY id DESC LIMIT %d', $limit ), ARRAY_A ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Undo happened: the item is as it was before the removal. */
	public static function restored( array $copy ): void {
		global $wpdb;
		$wpdb->update( Db::table( 'persistence_copies' ), [ 'restored_at' => time() ], [ 'id' => $copy['id'] ] );
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'persistence_items' ) . " SET removed_at = 0, known_hash = %s, state = IF(%s = '', 'new', IF(hash = %s, 'known', 'changed')) WHERE id = %d", $copy['known_hash'], $copy['known_hash'], $copy['known_hash'], $copy['item_id'] ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** New security keys: encrypted values are written again. */
	public static function rekey( callable $convert ): void {
		global $wpdb;
		foreach ( [ 'persistence_items' => [ 'keep_value', 'known_value' ], 'persistence_copies' => [ 'data' ] ] as $name => $columns ) {
			$table = Db::table( $name );
			foreach ( $columns as $c ) {
				foreach ( (array) $wpdb->get_results( "SELECT id, $c AS v FROM $table WHERE $c IS NOT NULL AND $c <> ''", ARRAY_A ) as $r ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- fixed names.
					$new = $convert( $r['v'] );
					if ( null !== $new ) {
						$wpdb->update( $table, [ $c => $new ], [ 'id' => $r['id'] ] );
					}
				}
			}
		}
	}
}
