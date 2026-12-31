<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Cron;
use Alastor\Core\Db;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Routes for the screen. All of them need the right to manage ALASTOR.
 */
final class Api {

	private const PAGE = [ 'page' => [ 'type' => 'integer', 'default' => 1, 'minimum' => 1 ], 'per_page' => [ 'type' => 'integer', 'default' => 25, 'minimum' => 1, 'maximum' => 100 ] ];

	public static function register( Rest $r ): void {
		$rights = [ 'type' => 'array', 'items' => [ 'type' => 'string', 'enum' => Rights::ALL ], 'default' => [] ];
		$code   = [ 'type' => 'string', 'required' => true, 'maxLength' => 2500 ];

		$r->get( '/fleet', static fn() => [ 'hub' => Gate::on(), 'reach' => Reach::on(), 'link' => Client::visible(), 'rights' => Rights::texts() ] );
		$r->post( '/fleet/hub', [ self::class, 'switch_hub' ], [ 'on' => [ 'type' => 'boolean', 'required' => true ] ] );

		// This site as a member.
		$r->post( '/fleet/link/read', [ self::class, 'read_code' ], [ 'code' => $code ] );
		$r->post( '/fleet/link', static fn( \WP_REST_Request $q ) => Client::pair( (string) $q['code'], (array) $q['rights'] ), [ 'code' => $code, 'rights' => $rights ] );
		$r->put( '/fleet/link/rights', static fn( \WP_REST_Request $q ) => Client::set_rights( (array) $q['rights'] ), [ 'rights' => $rights ] );
		$r->post( '/fleet/link/contact', static fn() => Client::contact() );
		$r->get( '/fleet/link/sent', static fn() => [ 'status' => Status::collect() ] );
		$r->delete( '/fleet/link', static fn() => Client::leave() );

		if ( ! Gate::on() ) {
			return;
		}
		$r->get( '/fleet/hub/sites', [ self::class, 'sites' ], self::PAGE + [
			'search'  => [ 'type' => 'string', 'default' => '', 'maxLength' => 200 ],
			'level'   => [ 'type' => 'array', 'items' => [ 'type' => 'string', 'enum' => [ 'problem', 'attention', 'unknown', 'ok' ] ], 'default' => [] ],
			'label'   => [ 'type' => 'string', 'default' => '', 'maxLength' => 100 ],
			'orderby' => [ 'type' => 'string', 'enum' => [ 'posture', 'name', 'contact_at', 'open', 'holes', 'backup', 'scan' ], 'default' => 'posture' ],
			'order'   => [ 'type' => 'string', 'enum' => [ 'asc', 'desc' ], 'default' => 'desc' ],
		] );
		$with = static fn( callable $f ) => static function ( \WP_REST_Request $q ) use ( $f ) {
			$s = Sites::get( (int) $q['id'] );
			return $s && 'ended' !== $s['state'] ? $f( $s, $q ) : new \WP_Error( 'alastor_not_found', __( 'This site is not connected.', 'alastor' ), [ 'status' => 404 ] );
		};
		$days = [ 'days' => [ 'type' => 'integer', 'default' => 30, 'minimum' => 1, 'maximum' => 366 ] ];
		$r->get( '/fleet/hub/sites/{id}', $with( [ self::class, 'site' ] ) );
		$r->put( '/fleet/hub/sites/{id}', $with( [ self::class, 'label' ] ), [ 'label' => [ 'type' => 'string', 'required' => true, 'maxLength' => 100 ] ] );
		$r->post( '/fleet/hub/sites/{id}/look', $with( [ Reach::class, 'now' ] ) );
		$r->get( '/fleet/hub/sites/{id}/changes', $with( static fn( array $s, \WP_REST_Request $q ) => Record::changes( (int) $s['id'], $q->get_params() ) ), self::PAGE + [ 'view' => [ 'type' => 'string', 'enum' => [ 'new', 'all', 'differ' ], 'default' => 'new' ], 'search' => [ 'type' => 'string', 'default' => '', 'maxLength' => 200 ] ] );
		$r->post( '/fleet/hub/sites/{id}/review', $with( static function ( array $s, \WP_REST_Request $q ) {
			$n = Record::review( (int) $s['id'], (int) $q['until'] );
			Audit::log( 'fleet.changes_reviewed', $s['url'], 'success', [ 'changes' => $n ] );
			return [ 'ok' => true, 'changes' => $n ];
		} ), [ 'until' => [ 'type' => 'integer', 'required' => true, 'minimum' => 1 ] ] );
		$r->get( '/fleet/hub/sites/{id}/report', $with( static fn( array $s, \WP_REST_Request $q ) => [ 'name' => $s['name'], 'html' => Report::html( $s, (int) $q['days'] ) ] ), $days );
		$r->get( '/fleet/hub/sites/{id}/report/file', $with( static fn( array $s, \WP_REST_Request $q ) => Rest::file( 'security-report-' . sanitize_title( (string) wp_parse_url( $s['url'], PHP_URL_HOST ) ) . '-' . wp_date( 'Y-m-d' ) . '.html', Report::html( $s, (int) $q['days'] ), 'text/html; charset=utf-8' ) ), $days );

		$r->post( '/fleet/hub/code', static fn( \WP_REST_Request $q ) => Sites::code( mb_substr( sanitize_text_field( (string) $q['label'] ), 0, 100 ), (array) $q['asks'] ), [ 'label' => [ 'type' => 'string', 'default' => '', 'maxLength' => 100 ], 'asks' => $rights ] );
		$r->get( '/fleet/hub/code/{uid}', static fn( \WP_REST_Request $q ) => Sites::code_state( (string) $q['uid'] ) );

		$r->get( '/fleet/hub/tasks', static fn( \WP_REST_Request $q ) => Queue::list( $q->get_params() ), self::PAGE + [ 'site_id' => 'integer', 'batch' => [ 'type' => 'string', 'pattern' => '^[a-f0-9]{0,16}$' ], 'state' => [ 'type' => 'string', 'enum' => [ '', 'queued', 'sent', 'done', 'failed', 'refused', 'expired' ] ] ] );

		$body = [ 'name' => [ 'type' => 'string', 'required' => true, 'maxLength' => 200 ], 'values' => [ 'type' => 'object', 'required' => true ] ];
		$r->get( '/fleet/hub/templates', static fn() => [ 'items' => Sets::templates(), 'fields' => array_map( static fn( $k, $f ) => [ 'id' => $k ] + $f, array_keys( Minimum::fields() ), Minimum::fields() ), 'own' => Minimum::current(), 'packs' => Sets::packs(), 'has_key' => Sets::has_key() ] );
		$r->get( '/fleet/hub/choose', static fn() => [ 'items' => array_map( static fn( $s ) => [ 'id' => (int) $s['id'], 'name' => $s['name'], 'url' => $s['url'], 'label' => $s['label'], 'state' => $s['state'], 'rights' => explode( ',', $s['rights'] ), 'template_id' => (int) $s['template_id'] ], Sites::all() ) ] );
		$r->post( '/fleet/hub/templates', static fn( \WP_REST_Request $q ) => Sets::save( 0, (string) $q['name'], (array) $q['values'] ), $body );
		$r->put( '/fleet/hub/templates/{id}', static fn( \WP_REST_Request $q ) => Sets::save( (int) $q['id'], (string) $q['name'], (array) $q['values'] ), $body );
		$r->delete( '/fleet/hub/templates/{id}', static fn( \WP_REST_Request $q ) => Sets::delete( (int) $q['id'] ) );
		$r->post( '/fleet/hub/packs', static fn( \WP_REST_Request $q ) => Sets::add_pack( (string) $q['content'] ), [ 'content' => [ 'type' => 'string', 'required' => true, 'maxLength' => 3145728 ] ] );

		$do = static fn( callable $f ) => static fn( \WP_REST_Request $q ) => $f( (string) $q['do'], (array) $q['sites'], (string) $q['check'], (int) $q['set'] );
		$r->confirmed( '/fleet/hub/do', $do( [ Queue::class, 'preview' ] ), $do( [ Queue::class, 'run' ] ), [
			'do'    => [ 'type' => 'string', 'required' => true, 'enum' => [ 'check', 'template', 'rules', 'remove' ] ],
			'sites' => [ 'type' => 'array', 'required' => true, 'items' => [ 'type' => 'integer' ], 'minItems' => 1, 'maxItems' => Sites::MAX ],
			'check' => [ 'type' => 'string', 'enum' => [ '', ...array_keys( Tasks::checks() ) ], 'default' => '' ],
			'set'   => [ 'type' => 'integer', 'default' => 0, 'minimum' => 0 ],
		] );
	}

	/** The routes of the hub exist from the next request on. */
	public static function switch_hub( \WP_REST_Request $q ): array|\WP_Error {
		global $wpdb;
		$on = (bool) $q['on'];
		if ( ! $on ) {
			$n = (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Sites::t() . " WHERE state = 'active'" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			if ( $n ) {
				/* translators: %d: number of sites. */
				return new \WP_Error( 'alastor_fleet_sites', sprintf( _n( '%d site still reports here. Remove it first.', '%d sites still report here. Remove them first.', $n, 'alastor' ), $n ), [ 'status' => 409 ] );
			}
		}
		Settings::update( 'fleet', [ 'hub' => $on ] + ( $on ? [] : [ 'reach' => false ] ) );
		if ( ! $on ) {
			Sites::clear();
		}
		Cron::schedule();
		return [ 'hub' => $on ];
	}

	/** What a code says, before anything is sent. */
	public static function read_code( \WP_REST_Request $q ): array|\WP_Error {
		$c = Code::read( (string) $q['code'] );
		return is_wp_error( $c ) ? $c : [ 'name' => $c['name'], 'host' => (string) wp_parse_url( $c['rest'], PHP_URL_HOST ), 'key' => Sign::short( $c['key'] ), 'until' => $c['until'], 'asks' => $c['asks'] ];
	}

	public static function sites( \WP_REST_Request $q ): array {
		$all    = array_map( [ Sites::class, 'shape' ], Sites::all() );
		$counts = [ 'problem' => 0, 'attention' => 0, 'unknown' => 0, 'ok' => 0 ];
		$labels = [];
		foreach ( $all as $s ) {
			++$counts[ $s['posture']['level'] ];
			if ( '' !== $s['label'] ) {
				$labels[ $s['label'] ] = ( $labels[ $s['label'] ] ?? 0 ) + 1;
			}
		}
		$find = mb_strtolower( trim( (string) $q['search'] ) );
		$rows = array_values( array_filter( $all, static fn( $s ) => ( ! $q['level'] || in_array( $s['posture']['level'], $q['level'], true ) )
			&& ( '' === $q['label'] || $s['label'] === $q['label'] )
			&& ( '' === $find || str_contains( mb_strtolower( $s['name'] . ' ' . $s['url'] . ' ' . $s['label'] ), $find ) ) ) );
		$key  = match ( $q['orderby'] ) {
			'name'       => static fn( $s ) => mb_strtolower( $s['name'] ),
			'contact_at' => static fn( $s ) => $s['contact_at'],
			'open'       => static fn( $s ) => ( $s['open']['critical'] ?? 0 ) * 1e9 + ( $s['open']['high'] ?? 0 ) * 1e6 + ( $s['open']['medium'] ?? 0 ) * 1e3 + ( $s['open']['low'] ?? 0 ),
			'holes'      => static fn( $s ) => null === $s['holes'] ? -1 : $s['holes']['exploited'] * 1e6 + $s['holes']['urgent'] * 1e3 + $s['holes']['other'],
			'backup'     => static fn( $s ) => (int) $s['backup'],
			'scan'       => static fn( $s ) => (int) ( $s['checks']['scan'] ?? 0 ),
			default      => static fn( $s ) => $s['posture']['weight'],
		};
		$sign = 'asc' === $q['order'] ? 1 : -1;
		usort( $rows, static fn( $a, $b ) => $sign * ( $key( $a ) <=> $key( $b ) ) ?: strcasecmp( $a['name'], $b['name'] ) );
		ksort( $labels );
		return [
			'items'  => array_slice( $rows, ( $q['page'] - 1 ) * $q['per_page'], $q['per_page'] ),
			'total'  => count( $rows ),
			'all'    => count( $all ),
			'counts' => $counts,
			'reach'  => Reach::summary(),
			'labels' => array_map( static fn( $k, $n ) => [ 'value' => (string) $k, 'count' => $n ], array_keys( $labels ), $labels ),
		];
	}

	public static function site( array $s ): array {
		global $wpdb;
		$status = Db::decode( $s['status'] ) ?? [];
		return Sites::shape( $s ) + [
			'findings'       => $status['findings'] ?? [],
			'hole_list'      => $status['holes'] ?? null,
			'software'       => $status['software'] ?? [],
			'drift'          => array_values( Sites::drift( $s ) ),
			'template'       => $s['template_id'] ? Sets::get( (int) $s['template_id'], 'template' )['name'] ?? '' : '',
			'reach'          => Reach::of( $s ),
			'waiting'        => Queue::waiting( (int) $s['id'] ),
			'record_files'   => (int) $s['record_files'],
			'record_skipped' => (int) $s['record_skipped'],
			'compared_at'    => (int) $s['compared_at'],
			'key'            => '' === $s['site_public'] ? '' : Sign::short( $s['site_public'] ),
			'days'           => array_map( static fn( $d ) => [ 'day' => (int) strtotime( $d['day'] . ' 12:00:00 UTC' ), 'critical' => (int) $d['critical'], 'high' => (int) $d['high'], 'medium' => (int) $d['medium'] ], array_reverse( (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Sites::t( 'days' ) . ' WHERE site_id = %d ORDER BY day DESC LIMIT 60', $s['id'] ), ARRAY_A ) ) ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		];
	}

	public static function label( array $s, \WP_REST_Request $q ): array {
		Sites::update( (int) $s['id'], [ 'label' => mb_substr( sanitize_text_field( (string) $q['label'] ), 0, 100 ) ] );
		return Sites::shape( Sites::get( (int) $s['id'] ) );
	}
}
