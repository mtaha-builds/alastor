<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Findings;

defined( 'ABSPATH' ) || exit;

/**
 * Tasks that wait on the hub until the site asks for them. State: queued, sent, done, failed, refused, expired.
 */
final class Queue {

	private const RETRY = 15 * MINUTE_IN_SECONDS;
	private const WAIT  = 7 * DAY_IN_SECONDS;

	private static function t(): string {
		return Sites::t( 'tasks' );
	}

	public static function add( int $site, string $batch, string $kind, string $label, array $args ): void {
		global $wpdb;
		// A newer task of the same kind takes the place of one that still waits.
		$text = Db::encode( $args );
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . self::t() . " SET state = 'expired', done_at = %d, message = %s WHERE site_id = %d AND kind = %s AND state = 'queued'" . ( 'check' === $kind ? $wpdb->prepare( ' AND args = %s', $text ) : '' ), time(), __( 'Replaced by a newer task.', 'alastor' ), $site, $kind ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.NotPrepared -- The placeholders are made to fit the number of values. Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$wpdb->insert( self::t(), [ 'site_id' => $site, 'batch' => $batch, 'kind' => $kind, 'label' => mb_substr( $label, 0, 190 ), 'args' => $text, 'created_by' => get_current_user_id(), 'created_at' => time() ] );
	}

	/** Tasks for a site that just asked. A task without an answer is offered again, three times in all. */
	public static function take( int $site ): array {
		global $wpdb;
		$rows = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . self::t() . " WHERE site_id = %d AND ( state = 'queued' OR ( state = 'sent' AND sent_at < %d ) ) ORDER BY id LIMIT 10", $site, time() - self::RETRY ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$out  = [];
		$pack = false;
		foreach ( $rows as $r ) {
			$args = Db::decode( $r['args'] ) ?? [];
			if ( (int) $r['tries'] >= 3 ) {
				self::close( (int) $r['id'], 'failed', __( 'The site fetched the task three times but sent no result.', 'alastor' ) );
				continue;
			}
			if ( 'check' !== $r['kind'] ) {
				if ( 'rules' === $r['kind'] && $pack ) {
					continue; // One pack per answer keeps it small.
				}
				$set = Sets::get( (int) ( $args['set'] ?? 0 ), 'rules' === $r['kind'] ? 'pack' : 'template' );
				if ( ! $set ) {
					self::close( (int) $r['id'], 'failed', __( 'The template or pack was deleted before the site asked for it.', 'alastor' ) );
					continue;
				}
				$pack = $pack || 'rules' === $r['kind'];
				$args = 'rules' === $r['kind'] ? [ 'pack' => $set['data'] ] : [ 'values' => $set['data'] ];
			}
			$wpdb->query( $wpdb->prepare( 'UPDATE ' . self::t() . " SET state = 'sent', sent_at = %d, tries = tries + 1 WHERE id = %d", time(), $r['id'] ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$out[] = [ 'id' => (int) $r['id'], 'kind' => $r['kind'], 'label' => $r['label'], 'args' => $args ];
		}
		return $out;
	}

	/** Results from a site. It can only answer its own tasks. */
	public static function results( int $site, mixed $list ): void {
		global $wpdb;
		foreach ( array_slice( array_filter( (array) $list, 'is_array' ), 0, 100 ) as $r ) {
			if ( ! is_int( $r['id'] ?? null ) || ! in_array( $r['state'] ?? '', [ 'done', 'failed', 'refused' ], true ) ) {
				continue;
			}
			$row = $wpdb->get_row( $wpdb->prepare( 'SELECT id FROM ' . self::t() . " WHERE id = %d AND site_id = %d AND state = 'sent'", $r['id'], $site ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			if ( $row ) {
				self::close( (int) $row['id'], $r['state'], is_string( $r['message'] ?? null ) ? sanitize_text_field( $r['message'] ) : '' );
			}
		}
	}

	private static function close( int $id, string $state, string $message ): void {
		global $wpdb;
		$wpdb->update( self::t(), [ 'state' => $state, 'message' => mb_substr( $message, 0, 500 ), 'done_at' => time() ], [ 'id' => $id ] );
	}

	public static function waiting( int $site, string $kind = '' ): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . self::t() . " WHERE site_id = %d AND state IN ('queued','sent')" . ( '' === $kind ? '' : ' AND kind = %s' ), ...array_filter( [ $site, $kind ] ) ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.NotPrepared -- The placeholders are made to fit the number of values. Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function expire(): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . self::t() . " SET state = 'expired', done_at = %d, message = %s WHERE state IN ('queued','sent') AND created_at < %d", time(), __( 'The site did not ask for it within 7 days.', 'alastor' ), time() - self::WAIT ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Rows for the screen, newest first. */
	public static function list( array $a ): array {
		global $wpdb;
		$where = '1=1';
		$vals  = [];
		foreach ( [ 'site_id' => '%d', 'batch' => '%s', 'state' => '%s' ] as $k => $form ) {
			if ( ! empty( $a[ $k ] ) ) {
				$where .= " AND t.$k = $form";
				$vals[] = $a[ $k ];
			}
		}
		$from  = ' FROM ' . self::t() . ' t LEFT JOIN ' . Sites::t() . " s ON s.id = t.site_id WHERE $where";
		$count = 'SELECT COUNT(*)' . $from;
		$rows  = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT t.*, s.name AS site_name, s.url AS site_url' . $from . ' ORDER BY t.id DESC LIMIT %d OFFSET %d', ...[ ...$vals, $a['per_page'], ( $a['page'] - 1 ) * $a['per_page'] ] ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		return [
			'items' => array_map( static fn( $r ) => [
				'id'         => (int) $r['id'],
				'site_id'    => (int) $r['site_id'],
				'site'       => (string) $r['site_name'],
				'url'        => (string) $r['site_url'],
				'batch'      => $r['batch'],
				'kind'       => $r['kind'],
				'label'      => $r['label'],
				'state'      => $r['state'],
				'message'    => $r['message'],
				'by'         => $r['created_by'] ? Findings::user_name( (int) $r['created_by'] ) : '',
				'created_at' => (int) $r['created_at'],
				'done_at'    => (int) $r['done_at'],
			], $rows ),
			'total' => (int) $wpdb->get_var( $vals ? $wpdb->prepare( $count, ...$vals ) : $count ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		];
	}

	/* ---------- One action for several sites ---------- */

	/** What an action would do on each chosen site. @return array{label:string,rows:array,state:string}|\WP_Error */
	private static function plan( string $do, array $ids, string $check, int $set ): array|\WP_Error {
		$sites = array_filter( array_map( [ Sites::class, 'get' ], array_slice( array_unique( array_map( 'intval', $ids ) ), 0, Sites::MAX ) ), static fn( $s ) => $s && 'ended' !== $s['state'] );
		if ( ! $sites ) {
			return new \WP_Error( 'alastor_not_found', __( 'Choose at least one connected site.', 'alastor' ), [ 'status' => 404 ] );
		}
		$item  = null;
		$label = '';
		if ( 'check' === $do ) {
			$label = Tasks::checks()[ $check ]['label'] ?? '';
		} elseif ( 'template' === $do || 'rules' === $do ) {
			$item  = Sets::get( $set, 'rules' === $do ? 'pack' : 'template' );
			/* translators: %s: name of a template or a rule pack. */
			$label = $item ? sprintf( 'rules' === $do ? __( 'Rule pack %s', 'alastor' ) : __( 'Template %s', 'alastor' ), $item['name'] ) : '';
		} elseif ( 'remove' === $do ) {
			$label = __( 'Remove from the hub', 'alastor' );
		}
		if ( '' === $label ) {
			return new \WP_Error( 'alastor_not_found', __( 'This check, template or pack does not exist.', 'alastor' ), [ 'status' => 404 ] );
		}
		$right = 'remove' === $do ? '' : Tasks::right( 'template' === $do ? 'settings' : $do, [ 'check' => $check ] );
		$rows  = [];
		foreach ( $sites as $s ) {
			$go   = 'remove' === $do || ( 'active' === $s['state'] && in_array( $right, explode( ',', $s['rights'] ), true ) );
			$text = __( 'Waits until the site asks, usually within 15 minutes.', 'alastor' );
			if ( 'active' !== $s['state'] && 'remove' !== $do ) {
				$text = __( 'Left out: the site has ended the connection.', 'alastor' );
			} elseif ( ! $go ) {
				$text = __( 'Left out: the owner of the site does not allow this.', 'alastor' );
			} elseif ( 'template' === $do ) {
				$below = Minimum::below( $item['data'], (array) ( Db::decode( $s['facts'] )['settings'] ?? [] ) );
				$text  = $below ? implode( '; ', array_map( static fn( $b ) => "{$b['label']}: {$b['from']} \u{2192} {$b['to']}", $below ) ) : __( 'Nothing to raise. The site is watched for falling below the template.', 'alastor' );
			} elseif ( 'remove' === $do ) {
				$text = 'active' === $s['state'] ? __( 'The connection ends, and the data and the file record of this site are deleted here.', 'alastor' ) : __( 'The data and the file record of this site are deleted here.', 'alastor' );
			}
			$rows[] = [ 'site' => $s, 'go' => $go, 'text' => $text ];
		}
		return [ 'label' => $label, 'rows' => $rows, 'state' => sha1( (string) wp_json_encode( [ $item['updated_at'] ?? 0, $item['data'] ?? '', array_map( static fn( $r ) => [ $r['site']['id'], $r['site']['state'], $r['go'], $r['text'] ], $rows ) ] ) ) ];
	}

	public static function preview( string $do, array $ids, string $check, int $set ): array|\WP_Error {
		$p = self::plan( $do, $ids, $check, $set );
		if ( is_wp_error( $p ) ) {
			return $p;
		}
		$n = count( array_filter( $p['rows'], static fn( $r ) => $r['go'] ) );
		if ( ! $n ) {
			return new \WP_Error( 'alastor_fleet_right', __( 'None of the chosen sites allows this. Its owner can change that on the page "Many sites" of that site.', 'alastor' ), [ 'status' => 409 ] );
		}
		$warn = [];
		if ( 'template' === $do ) {
			$warn[] = __( 'A template only makes settings stricter. To make one weaker again, change it on the site itself.', 'alastor' );
		} elseif ( 'rules' === $do ) {
			$warn[] = __( 'A site takes the pack only when its owner trusts the key that signed it.', 'alastor' );
		} elseif ( 'remove' === $do ) {
			$warn[] = __( 'The file record is the memory of what the files looked like. It cannot be brought back.', 'alastor' );
		}
		return [
			/* translators: 1: name of the action, 2: number of sites. */
			'summary'    => sprintf( _n( '%1$s: %2$d site.', '%1$s: %2$d sites.', $n, 'alastor' ), $p['label'], $n ),
			'changes'    => array_map( static fn( $r ) => [ 'label' => $r['site']['name'] ?: $r['site']['url'], 'detail' => $r['text'] ], $p['rows'] ),
			'reversible' => 'check' === $do || 'rules' === $do,
			'warnings'   => $warn,
			'state'      => $p['state'],
		];
	}

	public static function run( string $do, array $ids, string $check, int $set ): array|\WP_Error {
		$p = self::plan( $do, $ids, $check, $set );
		if ( is_wp_error( $p ) ) {
			return $p;
		}
		$batch = bin2hex( random_bytes( 8 ) );
		$n     = 0;
		foreach ( $p['rows'] as $r ) {
			if ( ! $r['go'] ) {
				continue;
			}
			$id = (int) $r['site']['id'];
			++$n;
			if ( 'remove' === $do ) {
				Sites::end( $r['site'] );
				continue;
			}
			if ( 'template' === $do ) {
				Sites::update( $id, [ 'template_id' => $set, 'drift_told' => '' ] );
			}
			self::add( $id, $batch, 'template' === $do ? 'settings' : $do, $p['label'], 'check' === $do ? [ 'check' => $check ] : [ 'set' => $set ] );
		}
		if ( 'remove' === $do ) {
			/* translators: %d: number of sites. */
			return [ 'ok' => true, 'batch' => '', 'message' => sprintf( _n( '%d site removed.', '%d sites removed.', $n, 'alastor' ), $n ) ];
		}
		Audit::log( 'fleet.sent', $p['label'], 'success', [ 'sites' => $n ], 'notice' );
		/* translators: %d: number of sites. */
		return [ 'ok' => true, 'batch' => $batch, 'message' => sprintf( _n( 'Waiting for %d site to ask for it.', 'Waiting for %d sites to ask for it.', $n, 'alastor' ), $n ) ];
	}
}
