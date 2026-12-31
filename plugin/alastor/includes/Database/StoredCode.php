<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Database;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Budget;
use Alastor\Core\Redact;
use Alastor\Persistence\Surface;
use Alastor\Persistence\Surfaces;

defined( 'ABSPATH' ) || exit;

/**
 * Triggers, events and routines: code that the database itself runs.
 */
final class StoredCode extends Surface {

	public function id(): string {
		return 'triggers';
	}

	public function label(): string {
		return __( 'Triggers and events of the database', 'alastor' );
	}

	public function group(): string {
		return 'database';
	}

	public function effect(): string {
		return 'schedule';
	}

	public function about(): array {
		return [
			'checks' => __( 'Triggers, scheduled events and stored routines in the database of this site. WordPress uses none of them. One of them can bring back an administrator after you deleted it.', 'alastor' ),
			'needs'  => __( 'The rights TRIGGER and EVENT for the database user. Without them the list stays empty, and ALASTOR says so.', 'alastor' ),
			'limits' => __( 'Other databases on the same server are not looked at.', 'alastor' ),
			'doubt'  => __( 'A few statistics and shop plugins use triggers.', 'alastor' ),
			'fix'    => __( 'ALASTOR shows the exact command to remove it. Run it in phpMyAdmin after a backup, because a trigger cannot be put back safely by a plugin.', 'alastor' ),
		];
	}

	/** Names of what the database user may not see. */
	public static function blind(): array {
		global $wpdb;
		$old    = $wpdb->suppress_errors( true );
		$grants = strtoupper( implode( "\n", (array) $wpdb->get_col( 'SHOW GRANTS FOR CURRENT_USER()' ) ) );
		$failed = '' !== $wpdb->last_error;
		$wpdb->suppress_errors( $old );
		if ( str_contains( $grants, 'ALL PRIVILEGES' ) ) {
			return [];
		}
		return $failed || '' === $grants ? [ 'TRIGGER', 'EVENT' ] : array_values( array_filter( [ 'TRIGGER', 'EVENT' ], static fn( $g ) => ! preg_match( "/\b$g\b/", $grants ) ) );
	}

	/** @return array{0:array[],1:string} Rows and a problem text. */
	public static function read(): array {
		global $wpdb;
		$old   = $wpdb->suppress_errors( true );
		$out   = [];
		$error = false;
		$jobs  = [
			'TRIGGER' => 'SELECT TRIGGER_NAME AS name, EVENT_OBJECT_TABLE AS tbl, CONCAT(ACTION_TIMING, " ", EVENT_MANIPULATION) AS runs, ACTION_STATEMENT AS body, DEFINER AS definer, CREATED AS made FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE()',
			'EVENT'   => 'SELECT EVENT_NAME AS name, "" AS tbl, CONCAT(STATUS, IFNULL(CONCAT(", every ", INTERVAL_VALUE, " ", INTERVAL_FIELD), "")) AS runs, EVENT_DEFINITION AS body, DEFINER AS definer, CREATED AS made FROM information_schema.EVENTS WHERE EVENT_SCHEMA = DATABASE()',
			'ROUTINE' => 'SELECT ROUTINE_NAME AS name, "" AS tbl, ROUTINE_TYPE AS runs, ROUTINE_DEFINITION AS body, DEFINER AS definer, CREATED AS made FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = DATABASE()',
		];
		foreach ( $jobs as $kind => $sql ) {
			$rows  = $wpdb->get_results( $sql, ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- fixed text.
			$error = $error || '' !== $wpdb->last_error;
			foreach ( (array) $rows as $r ) {
				$out[] = [ 'kind' => 'ROUTINE' === $kind ? (string) $r['runs'] : $kind ] + array_map( 'strval', $r );
			}
		}
		$wpdb->suppress_errors( $old );
		$blind   = self::blind();
		$problem = $error ? __( 'The list of triggers and events cannot be read.', 'alastor' ) : '';
		if ( ! $problem && $blind ) {
			/* translators: %s: names of database rights. */
			$problem = sprintf( __( 'The database user has no right to see everything (%s). There may be more.', 'alastor' ), implode( ', ', $blind ) );
		}
		return [ $out, $problem ];
	}

	public function scan( array $state, Budget $budget ): array {
		global $wpdb;
		[ $rows, $problem ] = self::read();
		$items              = [];
		$key_tables         = [ $wpdb->users, $wpdb->usermeta, $wpdb->options, $wpdb->posts, $wpdb->comments ];
		foreach ( $rows as $r ) {
			$body    = $r['body'];
			$signals = [];
			$rights  = preg_match( '/administrator|' . preg_quote( $wpdb->users, '/' ) . '|' . preg_quote( $wpdb->usermeta, '/' ) . '/i', $body ) && preg_match( '/\b(?:insert|update|replace)\b/i', $body );
			if ( $rights && in_array( $r['kind'], [ 'TRIGGER', 'EVENT' ], true ) ) {
				$signals[] = Surfaces::signal( 'rights', __( 'The database itself can create or change users', 'alastor' ), 'critical', 'high', __( 'It writes to the user tables without WordPress taking part.', 'alastor' ) );
			} elseif ( 'TRIGGER' === $r['kind'] && in_array( $r['tbl'], $key_tables, true ) ) {
				/* translators: %s: table name. */
				$signals[] = Surfaces::signal( 'core_table', __( 'Database trigger on a WordPress table', 'alastor' ), 'high', 'medium', sprintf( __( 'It runs whenever %s changes. WordPress itself has no triggers.', 'alastor' ), $r['tbl'] ) );
			} elseif ( 'TRIGGER' === $r['kind'] || 'EVENT' === $r['kind'] ) {
				$signals[] = Surfaces::signal( 'present', 'EVENT' === $r['kind'] ? __( 'Scheduled event in the database', 'alastor' ) : __( 'Database trigger', 'alastor' ), 'medium', 'medium', __( 'WordPress itself uses none.', 'alastor' ) );
			} elseif ( $rights ) {
				$signals[] = Surfaces::signal( 'routine', __( 'Stored routine that changes users', 'alastor' ), 'high', 'medium', __( 'It does nothing until something calls it.', 'alastor' ) );
			}
			$name    = $r['name'];
			$items[] = [
				'key'            => strtolower( $r['kind'] ) . ':' . $name,
				'label'          => $name,
				'hash'           => $r['runs'] . '|' . $r['tbl'] . '|' . $body,
				'object_type'    => 'setting',
				'object'         => strtolower( $r['kind'] ) . ':' . $name,
				'data'           => [ 'kind' => strtolower( $r['kind'] ), 'table' => $r['tbl'], 'runs' => $r['runs'], 'created_by' => $r['definer'], 'created' => $r['made'], 'code' => mb_substr( Redact::text( $body ), 0, 1500 ) ],
				'signals'        => $signals,
				'new'            => Surfaces::signal( 'new', __( 'New code in the database', 'alastor' ), 'high', 'medium', __( 'It was not there when the snapshot was taken.', 'alastor' ) ),
				'changed'        => Surfaces::signal( 'changed', __( 'Changed code in the database', 'alastor' ), 'high', 'medium', __( 'It differs from the snapshot.', 'alastor' ) ),
				/* translators: %s: SQL command. */
				'recommendation' => sprintf( __( 'Ask your developer whether a plugin needs it. To remove it, make a backup and run this in phpMyAdmin: %s', 'alastor' ), sprintf( 'DROP %s `%s`;', $r['kind'], str_replace( '`', '``', $name ) ) ),
				'limitation'     => __( 'ALASTOR reads the text of the code. It does not run or remove it.', 'alastor' ),
			];
		}
		return self::all( $items, $problem );
	}
}
