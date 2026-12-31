<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\RuleUpdates\Pack;
use Alastor\RuleUpdates\Packs;

defined( 'ABSPATH' ) || exit;

/**
 * What the hub can send to several sites: templates with minimum settings, and signed rule packs.
 */
final class Sets {

	private const PACKS = 5;

	/** Templates that were read in this request. The list of sites asks for the same few again and again. */
	private static array $read = [];

	public static function get( int $id, string $kind ): ?array {
		global $wpdb;
		if ( 'template' === $kind && array_key_exists( $id, self::$read ) ) {
			return self::$read[ $id ];
		}
		$r = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Sites::t( 'sets' ) . ' WHERE id = %d AND kind = %s', $id, $kind ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$r = $r ? self::shape( $r ) : null;
		if ( 'template' === $kind ) {
			self::$read[ $id ] = $r;
		}
		return $r;
	}

	public static function templates(): array {
		global $wpdb;
		$used = array_column( (array) $wpdb->get_results( 'SELECT template_id, COUNT(*) AS n FROM ' . Sites::t() . " WHERE state = 'active' AND template_id > 0 GROUP BY template_id", ARRAY_A ), 'n', 'template_id' ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return array_map( static fn( $r ) => self::shape( $r ) + [ 'sites' => (int) ( $used[ $r['id'] ] ?? 0 ) ], (array) $wpdb->get_results( 'SELECT * FROM ' . Sites::t( 'sets' ) . " WHERE kind = 'template' ORDER BY name", ARRAY_A ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Rule packs that are kept for sending, newest first, without their content. */
	public static function packs(): array {
		global $wpdb;
		return array_map( static fn( $r ) => [ 'id' => (int) $r['id'], 'name' => $r['name'], 'updated_at' => (int) $r['updated_at'] ], (array) $wpdb->get_results( 'SELECT id, name, updated_at FROM ' . Sites::t( 'sets' ) . " WHERE kind = 'pack' ORDER BY id DESC LIMIT 20", ARRAY_A ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Can this hub check the signature of a pack? */
	public static function has_key(): bool {
		return class_exists( Packs::class ) && Packs::keys();
	}

	private static function shape( array $r ): array {
		return [
			'id'         => (int) $r['id'],
			'name'       => $r['name'],
			'updated_at' => (int) $r['updated_at'],
			'data'       => 'template' === $r['kind'] ? Minimum::clean( Db::decode( $r['data'] ) ?? [] ) : (string) $r['data'],
		];
	}

	/** @param int $id 0 for a new template. */
	public static function save( int $id, string $name, array $values ): array|\WP_Error {
		global $wpdb;
		$name = mb_substr( trim( sanitize_text_field( $name ) ), 0, 100 );
		$data = Minimum::clean( $values );
		if ( '' === $name ) {
			return new \WP_Error( 'alastor_invalid', __( 'Give the template a name.', 'alastor' ), [ 'status' => 400, 'fields' => [ 'name' => __( 'Enter a name.', 'alastor' ) ] ] );
		}
		if ( ! $data ) {
			return new \WP_Error( 'alastor_invalid', __( 'Choose at least one setting.', 'alastor' ), [ 'status' => 400 ] );
		}
		if ( $id && ! self::get( $id, 'template' ) ) {
			return new \WP_Error( 'alastor_not_found', __( 'This template no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		$row = [ 'kind' => 'template', 'name' => $name, 'data' => Db::encode( $data ), 'updated_at' => time() ];
		$ok  = $id ? $wpdb->update( Sites::t( 'sets' ), $row, [ 'id' => $id ] ) : $wpdb->insert( Sites::t( 'sets' ), $row );
		if ( false === $ok ) {
			return new \WP_Error( 'alastor_db', __( 'The template could not be stored in the database.', 'alastor' ), [ 'status' => 500 ] );
		}
		$id         = $id ?: (int) $wpdb->insert_id;
		self::$read = [];
		Audit::log( 'fleet.template', $name, 'success', [ 'settings' => count( $data ) ] );
		return self::get( $id, 'template' );
	}

	public static function delete( int $id ): array|\WP_Error {
		global $wpdb;
		$t = self::get( $id, 'template' );
		if ( ! $t ) {
			return new \WP_Error( 'alastor_not_found', __( 'This template no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		$wpdb->delete( Sites::t( 'sets' ), [ 'id' => $id ] );
		self::$read = [];
		$wpdb->update( Sites::t(), [ 'template_id' => 0, 'drift_told' => '' ], [ 'template_id' => $id ] );
		Audit::log( 'fleet.template_deleted', $t['name'], 'success' );
		return [ 'ok' => true ];
	}

	/** Checks a rule pack with the keys that this hub trusts and keeps it for sending. The site checks it again with its own keys. */
	public static function add_pack( string $content ): array|\WP_Error {
		global $wpdb;
		if ( ! class_exists( Packs::class ) ) {
			return new \WP_Error( 'alastor_rules_none', __( 'Rule updates are not available in this copy of ALASTOR.', 'alastor' ), [ 'status' => 409 ] );
		}
		$keys = Packs::keys();
		if ( ! $keys ) {
			return new \WP_Error( 'alastor_rules_key', __( 'Add the public key of whoever signs the pack under "Rule updates" first.', 'alastor' ), [ 'status' => 409 ] );
		}
		try {
			$open = Pack::open( $content, $keys );
		} catch ( \UnexpectedValueException $e ) {
			/* translators: %s: technical reason in English. */
			return new \WP_Error( 'alastor_rules_pack', sprintf( __( 'The pack was refused: %s', 'alastor' ), $e->getMessage() ), [ 'status' => 400 ] );
		}
		$name = $open['pack']['name'] . ' ' . $open['pack']['version'];
		$ok   = $wpdb->insert( Sites::t( 'sets' ), [ 'kind' => 'pack', 'name' => $name, 'data' => $content, 'updated_at' => time() ] );
		if ( ! $ok ) {
			return new \WP_Error( 'alastor_db', __( 'The database did not store the pack. It may be too large for this server.', 'alastor' ), [ 'status' => 500 ] );
		}
		$id = (int) $wpdb->insert_id;
		Audit::log( 'fleet.pack', $name, 'success', [ 'key_id' => $open['key_id'] ] );
		// Older packs go, unless a site still waits for one.
		foreach ( (array) $wpdb->get_col( 'SELECT id FROM ' . Sites::t( 'sets' ) . " WHERE kind = 'pack' ORDER BY id DESC LIMIT 100 OFFSET " . self::PACKS ) as $old ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			if ( ! $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM ' . Sites::t( 'tasks' ) . " WHERE kind = 'rules' AND state IN ('queued','sent') AND args = %s LIMIT 1", Db::encode( [ 'set' => (int) $old ] ) ) ) ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				$wpdb->delete( Sites::t( 'sets' ), [ 'id' => $old ] );
			}
		}
		return [ 'id' => $id, 'name' => $name, 'notes' => sanitize_textarea_field( (string) ( $open['pack']['notes'] ?? '' ) ), 'created' => $open['pack']['created'], 'key_id' => $open['key_id'] ];
	}
}
