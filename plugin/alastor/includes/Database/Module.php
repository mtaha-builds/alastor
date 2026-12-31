<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Database;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Db;
use Alastor\Core\Redact;
use Alastor\Persistence\Surfaces;

defined( 'ABSPATH' ) || exit;

/**
 * Read-only look into the database, and the database places of the return path check.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'database';
	}

	public function label(): string {
		return __( 'Database', 'alastor' );
	}

	public function boot(): void {
		self::surfaces();
	}

	private static function surfaces(): void {
		if ( ! has_filter( 'alastor_persistence_surfaces', [ self::class, 'add' ] ) ) {
			add_filter( 'alastor_persistence_surfaces', [ self::class, 'add' ], 20 );
		}
	}

	public static function add( array $list ): array {
		return array_merge( $list, [ new StoredCode(), new Snippets(), new Options(), new Scripts(), new Autoload(), new Content() ] );
	}

	public function routes( \Alastor\Core\Rest $r ): void {
		self::surfaces();
		$r->get( '/database', [ self::class, 'summary' ] );
		$r->get( '/database/tables', [ self::class, 'tables' ] );
		$r->get( '/database/options', [ self::class, 'options' ], [ 'search' => 'string', 'autoload' => 'string', 'page' => 'integer', 'per_page' => 'integer', 'orderby' => 'string', 'order' => 'string' ] );
		$r->get( '/database/option', [ self::class, 'option' ], [ 'name' => [ 'type' => 'string', 'required' => true ] ] );
		$r->get( '/database/code', [ self::class, 'code' ] );
	}

	private static function core_tables(): array {
		global $wpdb;
		return array_values( $wpdb->tables( 'all' ) );
	}

	/** Rows are an estimate of the database, except where noted. */
	public static function tables(): array {
		global $wpdb;
		$old  = $wpdb->suppress_errors( true );
		$rows = $wpdb->get_results( 'SELECT TABLE_NAME AS name, ENGINE AS engine, TABLE_ROWS AS row_count, DATA_LENGTH + INDEX_LENGTH AS size, TABLE_COLLATION AS charset, TABLE_TYPE AS kind FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() ORDER BY TABLE_NAME', ARRAY_A );
		$bad  = '' !== $wpdb->last_error;
		$wpdb->suppress_errors( $old );
		if ( $bad ) {
			return [ 'items' => [], 'problem' => __( 'The database user may not read the list of tables.', 'alastor' ) ];
		}
		$core = self::core_tables();
		$own  = $wpdb->prefix . 'alastor_';
		return [
			'items'   => array_map( static fn( $t ) => [
				'id'      => $t['name'],
				'name'    => $t['name'],
				'owner'   => in_array( $t['name'], $core, true ) ? 'core' : ( str_starts_with( $t['name'], $own ) ? 'alastor' : ( str_starts_with( $t['name'], $wpdb->base_prefix ) ? 'other' : 'foreign' ) ),
				'view'    => 'VIEW' === $t['kind'],
				'engine'  => (string) $t['engine'],
				'rows'    => (int) $t['row_count'],
				'size'    => (int) $t['size'],
				'charset' => (string) $t['charset'],
			], (array) $rows ),
			'problem' => '',
		];
	}

	public static function summary(): array {
		global $wpdb;
		$tables = self::tables();
		$in     = implode( ',', array_fill( 0, count( Autoload::VALUES ), '%s' ) );
		$auto   = $wpdb->get_row( $wpdb->prepare( "SELECT COUNT(*) AS n, SUM(LENGTH(option_value)) AS size FROM $wpdb->options WHERE autoload IN ($in)", Autoload::VALUES ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		$all    = $tables['items'];
		return [
			'server'       => $wpdb->db_server_info(),
			'charset'      => $wpdb->charset,
			'prefix'       => $wpdb->prefix,
			'tables'       => count( $all ),
			'size'         => array_sum( array_column( $all, 'size' ) ),
			'other_tables' => count( array_filter( $all, static fn( $t ) => in_array( $t['owner'], [ 'other', 'foreign' ], true ) ) ),
			'options'      => (int) $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->options" ),
			'autoloaded'   => (int) $auto['n'],
			'autoload_size' => (int) $auto['size'],
			'missing'      => $tables['problem'] ? [] : array_values( array_diff( self::core_tables(), array_column( $all, 'name' ) ) ),
			'problem'      => $tables['problem'],
			'findings'     => array_map( static fn( $f ) => [ 'id' => $f['id'], 'title' => $f['title'], 'severity' => $f['severity'], 'object' => $f['object'], 'last_seen' => $f['last_seen'] ], \Alastor\Core\Findings::query( [ 'module' => 'persistence', 'type' => [ 'persistence.triggers', 'persistence.snippets', 'persistence.options', 'persistence.scripts', 'persistence.content', 'persistence.settings', 'persistence.roles' ], 'status' => 'open', 'per_page' => 50 ] )['items'] ),
			'checked_at'   => class_exists( \Alastor\Persistence\Store::class ) ? ( \Alastor\Persistence\Store::states()['options']['checked_at'] ?? null ) : null,
		];
	}

	public static function options( \WP_REST_Request $q ): array {
		global $wpdb;
		$where = [ '1=1' ];
		$vals  = [];
		if ( '' !== (string) $q['search'] ) {
			$where[] = 'option_name LIKE %s';
			$vals[]  = '%' . $wpdb->esc_like( (string) $q['search'] ) . '%';
		}
		$in = implode( ',', array_fill( 0, count( Autoload::VALUES ), '%s' ) );
		if ( in_array( $q['autoload'], [ 'yes', 'no' ], true ) ) {
			$where[] = 'autoload ' . ( 'yes' === $q['autoload'] ? 'IN' : 'NOT IN' ) . " ($in)";
			$vals    = array_merge( $vals, Autoload::VALUES );
		}
		$sql   = implode( ' AND ', $where );
		$by    = [ 'name' => 'option_name', 'id' => 'option_id' ][ $q['orderby'] ?? '' ] ?? 'LENGTH(option_value)';
		$order = 'asc' === strtolower( (string) $q['order'] ) ? 'ASC' : 'DESC';
		$per   = min( 200, max( 1, (int) ( $q['per_page'] ?: 25 ) ) );
		$count = "SELECT COUNT(*) FROM $wpdb->options WHERE $sql";
		$rows  = (array) $wpdb->get_results( $wpdb->prepare( "SELECT option_id AS id, option_name AS name, LENGTH(option_value) AS size, autoload FROM $wpdb->options WHERE $sql ORDER BY $by $order, option_id LIMIT %d OFFSET %d", array_merge( $vals, [ $per, ( max( 1, (int) $q['page'] ) - 1 ) * $per ] ) ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		return [
			'items' => array_map( static fn( $r ) => [ 'id' => (int) $r['id'], 'name' => $r['name'], 'size' => (int) $r['size'], 'autoload' => in_array( $r['autoload'], Autoload::VALUES, true ) ], $rows ),
			'total' => (int) $wpdb->get_var( $vals ? $wpdb->prepare( $count, $vals ) : $count ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		];
	}

	/** Structure and beginning of one value. Secrets are never sent to the browser. */
	public static function option( \WP_REST_Request $q ): array|\WP_Error {
		$name = (string) $q['name'];
		$raw  = Surfaces::raw_option( $name );
		if ( null === $raw ) {
			return new \WP_Error( 'alastor_not_found', __( 'This option no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		$value  = Surfaces::plain( $raw );
		$type   = is_array( $value ) ? 'list' : ( is_object( $value ) ? 'object' : ( is_serialized( $raw ) ? get_debug_type( $value ) : 'text' ) );
		$secret = Redact::is_secret_key( $name ) || str_starts_with( $name, 'alastor_' ) || preg_match( '/(?:licen[cs]e|smtp|oauth|stripe|paypal|_key$)/i', $name );
		$text   = '';
		if ( ! $secret ) {
			$text = is_array( $value ) ? (string) wp_json_encode( self::veil( Redact::data( $value ) ), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR ) : Redact::text( self::mask( is_scalar( $value ) ? (string) $value : $raw ) );
		}
		return [ 'name' => $name, 'type' => $type, 'size' => strlen( $raw ), 'hidden' => (bool) $secret, 'text' => mb_substr( $text, 0, 6000 ), 'cut' => mb_strlen( $text ) > 6000, 'sha256' => hash( 'sha256', $raw ), 'signs' => array_map( static fn( $s ) => [ 'title' => $s['title'], 'severity' => $s['severity'] ], Surfaces::code( stripslashes( $raw ), 'option' ) ) ];
	}

	private static function veil( array $data ): array {
		array_walk_recursive( $data, static function ( &$v ): void {
			$v = is_string( $v ) ? self::mask( $v ) : $v;
		} );
		return $data;
	}

	/** Email addresses and long random texts may be personal data or keys. */
	private static function mask( string $text ): string {
		$text = (string) preg_replace( '/\b([A-Za-z0-9])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/', '$1***@$2', $text );
		return (string) preg_replace( '/(?<![\/\w.-])(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{28,}(?![\/\w.-])/', Redact::MARK, $text );
	}

	/** Triggers, events, routines and snippets, live. */
	public static function code(): array {
		[ $rows, $problem ] = StoredCode::read();
		return [
			'stored'   => array_map( static fn( $r ) => [ 'id' => $r['kind'] . ':' . $r['name'], 'kind' => strtolower( $r['kind'] ), 'name' => $r['name'], 'table' => $r['tbl'], 'runs' => $r['runs'], 'definer' => $r['definer'], 'created' => $r['made'], 'code' => mb_substr( Redact::text( $r['body'] ), 0, 6000 ) ], $rows ),
			'problem'  => $problem,
			'snippets' => array_map( static fn( $s ) => [ 'id' => $s['key'], 'name' => $s['name'], 'plugin' => $s['plugin'], 'active' => $s['active'], 'size' => strlen( $s['code'] ), 'code' => mb_substr( Redact::text( $s['code'] ), 0, 6000 ) ], Snippets::read() ),
		];
	}
}
