<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Database;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Budget;
use Alastor\Persistence\Surface;
use Alastor\Persistence\Surfaces;

defined( 'ABSPATH' ) || exit;

/**
 * Code that snippet and header plugins keep in the database.
 */
final class Snippets extends Surface {

	public function id(): string {
		return 'snippets';
	}

	public function label(): string {
		return __( 'Code snippets in the database', 'alastor' );
	}

	public function group(): string {
		return 'database';
	}

	public function effect(): string {
		return 'request';
	}

	public function about(): array {
		return [
			'checks' => __( 'Snippets saved by Code Snippets, WPCode, Woody Code Snippets, Simple Custom CSS and JS, Header Footer Code Manager and XYZ Insert PHP: suspicious code, and new or changed snippets.', 'alastor' ),
			'needs'  => __( 'Nothing beyond WordPress itself.', 'alastor' ),
			'limits' => __( 'Other plugins that store code in tables of their own are not covered.', 'alastor' ),
			'doubt'  => __( 'You or your developer add snippets on purpose.', 'alastor' ),
			'fix'    => __( 'Switch the snippet off in the plugin it belongs to. The finding names it.', 'alastor' ),
		];
	}

	public function scan( array $state, Budget $budget ): array {
		$items = [];
		foreach ( self::read() as $s ) {
			$items[] = [
				'key'            => $s['key'],
				'label'          => $s['name'] ?: $s['key'],
				'hash'           => $s['code'] . '|' . ( $s['active'] ? 1 : 0 ),
				'object_type'    => $s['post'] ? 'post' : 'setting',
				'object'         => $s['post'] ? (string) $s['post'] : $s['key'],
				'data'           => [ 'plugin' => $s['plugin'], 'active' => $s['active'], 'size' => strlen( $s['code'] ), 'starts_with' => Surfaces::piece( ltrim( $s['code'] ), 0 ) ],
				'signals'        => array_map( static fn( $x ) => $s['active'] ? $x : [ 'severity' => 'critical' === $x['severity'] ? 'high' : 'low' ] + $x, Surfaces::code( $s['code'], 'snippet' ) ),
				'new'            => $s['active'] ? Surfaces::signal( 'new', __( 'New active code snippet', 'alastor' ), 'medium', 'medium', __( 'It was not active or not there when the snapshot was taken.', 'alastor' ) ) : null,
				'changed'        => $s['active'] ? Surfaces::signal( 'changed', __( 'Changed code snippet', 'alastor' ), 'medium', 'medium', __( 'The code or its state differs from the snapshot.', 'alastor' ) ) : null,
				/* translators: %s: plugin name. */
				'recommendation' => sprintf( __( 'Open the snippet in %s and check who wrote it. Switch it off there if nobody knows it.', 'alastor' ), $s['plugin'] ),
				'limitation'     => __( 'ALASTOR compares text with known patterns. It does not run the code.', 'alastor' ),
			];
		}
		return self::all( $items );
	}

	/** @return array<array{key:string,name:string,plugin:string,active:bool,code:string,post:int}> */
	public static function read(): array {
		global $wpdb;
		$out = [];
		$old = $wpdb->suppress_errors( true );
		foreach ( [
			[ $wpdb->prefix . 'snippets', 'Code Snippets', 'id', 'name', 'code', 'active' ],
			[ $wpdb->prefix . 'hfcm_scripts', 'Header Footer Code Manager', 'script_id', 'name', 'snippet', 'status' ],
			[ $wpdb->prefix . 'xyz_ips_short_code', 'XYZ Insert PHP Code Snippet', 'id', 'title', 'content', 'status' ],
		] as [ $table, $plugin, $id, $name, $code, $on ] ) {
			if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) ) !== $table ) {
				continue;
			}
			foreach ( (array) $wpdb->get_results( "SELECT `$id` AS id, `$name` AS name, SUBSTRING(`$code`, 1, 500000) AS code, `$on` AS state FROM `$table` LIMIT 1000", ARRAY_A ) as $r ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- fixed names.
				$out[] = [ 'key' => "$table:" . $r['id'], 'name' => (string) $r['name'], 'plugin' => $plugin, 'active' => in_array( (string) $r['state'], [ '1', 'active' ], true ), 'code' => html_entity_decode( (string) $r['code'], ENT_QUOTES ), 'post' => 0 ];
			}
		}
		$types = [ 'wpcode' => 'WPCode', 'wbcr-snippets' => 'Woody Code Snippets', 'custom-css-js' => 'Simple Custom CSS and JS' ];
		foreach ( (array) $wpdb->get_results( "SELECT ID, post_title, post_type, post_status, SUBSTRING(post_content, 1, 500000) AS code FROM $wpdb->posts WHERE post_type IN ('wpcode','wbcr-snippets','custom-css-js') AND post_status NOT IN ('trash','auto-draft') LIMIT 1000", ARRAY_A ) as $r ) {
			$out[] = [ 'key' => 'post:' . $r['ID'], 'name' => (string) $r['post_title'], 'plugin' => $types[ $r['post_type'] ], 'active' => 'publish' === $r['post_status'], 'code' => (string) $r['code'], 'post' => (int) $r['ID'] ];
		}
		$wpdb->suppress_errors( $old );
		return $out;
	}
}
