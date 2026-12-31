<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Crypto;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Paths;
use Alastor\Core\Redact;
use Alastor\Core\Settings;
use Alastor\Core\Vault;

defined( 'ABSPATH' ) || exit;

/**
 * Keeps what was found, and what the object looked like, before anything is
 * changed. Every record carries a keyed checksum, so a later change to it shows.
 */
final class Evidence {

	private const KEY = 'alastor_evidence_key';

	/**
	 * Stores the finding and the present state of its object.
	 *
	 * @param bool $copy Also store an encrypted copy of a file.
	 * @return int|\WP_Error Evidence id.
	 */
	public static function capture( array $finding, int $incident_id = 0, string $why = '', bool $copy = true ): int|\WP_Error {
		global $wpdb;
		$state = Indicator::state( $finding );
		$vault = 0;
		$note  = '';
		$path  = 'file' === $finding['object_type'] ? Paths::safe( $finding['object'] ) : null;
		if ( $copy && null !== $path && is_file( $path ) ) {
			$same = self::copy_of( (string) ( $state['sha256'] ?? '' ) );
			$max  = (int) Settings::get( 'incident.evidence_copy_mb', 10 ) * MB_IN_BYTES;
			if ( $same ) {
				$vault = $same;
			} elseif ( filesize( $path ) > $max ) {
				/* translators: %s: file size limit. */
				$note = sprintf( __( 'The file is larger than %s, so only its details were kept.', 'alastor' ), size_format( $max ) );
			} else {
				/* translators: %d: finding number. */
				$put = Vault::put( $path, [ 'kind' => 'evidence', 'reason' => sprintf( __( 'Evidence for finding %d', 'alastor' ), $finding['id'] ), 'finding_id' => $finding['id'], 'incident_id' => $incident_id ] );
				if ( is_wp_error( $put ) ) {
					return $put;
				}
				$vault = $put;
			}
		}
		$json = Db::encode( [ 'finding' => $finding, 'state' => $state, 'note' => $note ] );
		$row  = [
			'incident_id' => $incident_id,
			'finding_id'  => (int) $finding['id'],
			'fingerprint' => $finding['fingerprint'],
			'object_type' => $finding['object_type'],
			'object'      => Db::text( $finding['object'], 4000 ),
			'why'         => Db::text( $why, 255 ),
			'sha256'      => (string) ( $state['sha256'] ?? '' ),
			'vault_id'    => $vault,
			'data'        => $json,
			'actor_id'    => get_current_user_id(),
			'created_at'  => time(),
		];
		$row['mac'] = self::mac( $row );
		if ( ! $wpdb->insert( Db::table( 'incident_evidence' ), $row ) ) {
			return new \WP_Error( 'alastor_evidence', __( 'The evidence could not be saved, so nothing was changed.', 'alastor' ), [ 'status' => 500 ] );
		}
		$id = (int) $wpdb->insert_id;
		Audit::log( 'evidence.kept', $finding['object'], 'success', [ 'evidence_id' => $id, 'finding_id' => $finding['id'], 'incident_id' => $incident_id, 'sha256' => $row['sha256'] ] );
		return $id;
	}

	/** Records of an incident or a finding, oldest first. */
	public static function list( array $args ): array {
		global $wpdb;
		$where = [];
		$vals  = [];
		foreach ( [ 'incident_id', 'finding_id' ] as $key ) {
			if ( ! empty( $args[ $key ] ) ) {
				$where[] = "$key = %d";
				$vals[]  = (int) $args[ $key ];
			}
		}
		if ( ! $where ) {
			return [];
		}
		$rows = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'incident_evidence' ) . ' WHERE ' . implode( ' AND ', $where ) . ' ORDER BY id ASC LIMIT 2000', $vals ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		return array_map( [ self::class, 'shape' ], $rows );
	}

	/** Oldest record of a finding, or null. It shows the object as it was first seen. */
	public static function first( int $finding_id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'incident_evidence' ) . ' WHERE finding_id = %d ORDER BY id ASC LIMIT 1', $finding_id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::shape( $row ) : null;
	}

	/** Hashes of a finding's file that are known to be bad: every state recorded before a change. */
	public static function hashes( int $finding_id ): array {
		global $wpdb;
		return array_values( array_filter( (array) $wpdb->get_col( $wpdb->prepare( 'SELECT DISTINCT sha256 FROM ' . Db::table( 'incident_evidence' ) . " WHERE finding_id = %d AND sha256 <> '' AND why <> 'after'", $finding_id ) ) ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Moves loose records of these findings into an incident. */
	public static function adopt( int $incident_id, array $finding_ids ): void {
		global $wpdb;
		$table = Db::table( 'incident_evidence' );
		foreach ( $finding_ids as $id ) {
			$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $table WHERE incident_id = 0 AND finding_id = %d", $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			foreach ( $rows as $row ) {
				if ( ! hash_equals( $row['mac'], self::mac( $row ) ) ) {
					continue; // A changed record is not signed again.
				}
				$row['incident_id'] = $incident_id;
				$wpdb->update( $table, [ 'incident_id' => $incident_id, 'mac' => self::mac( $row ) ], [ 'id' => $row['id'] ] );
			}
		}
	}

	private static function copy_of( string $sha ): int {
		if ( '' === $sha ) {
			return 0;
		}
		foreach ( Vault::list( [ 'kind' => 'evidence', 'state' => 'stored', 'limit' => 1000 ] ) as $item ) {
			if ( $item['sha256'] === $sha ) {
				return $item['id'];
			}
		}
		return 0;
	}

	private static function shape( array $row ): array {
		$data = Db::decode( $row['data'] ) ?? [];
		return [
			'id'          => (int) $row['id'],
			'incident_id' => (int) $row['incident_id'],
			'finding_id'  => (int) $row['finding_id'],
			'fingerprint' => $row['fingerprint'],
			'object_type' => $row['object_type'],
			'object'      => $row['object'],
			'why'         => $row['why'],
			'sha256'      => $row['sha256'],
			'vault_id'    => (int) $row['vault_id'],
			'finding'     => (array) ( $data['finding'] ?? [] ),
			'state'       => (array) ( $data['state'] ?? [] ),
			'note'        => (string) ( $data['note'] ?? '' ),
			'actor'       => Findings::user_name( (int) $row['actor_id'] ),
			'created_at'  => (int) $row['created_at'],
			'intact'      => hash_equals( (string) $row['mac'], self::mac( $row ) ),
		];
	}

	/** The key is separate from the WordPress salts, because a clean-up changes those. */
	private static function mac( array $row ): string {
		$text = implode( "\n", array_map( static fn( $k ) => (string) $row[ $k ], [ 'incident_id', 'finding_id', 'fingerprint', 'object_type', 'object', 'why', 'sha256', 'vault_id', 'data', 'actor_id', 'created_at' ] ) );
		return hash_hmac( 'sha256', $text, Crypto::stored_key( self::KEY ) );
	}
}
