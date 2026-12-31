<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Integrity;

use Alastor\Core\Findings;
use Alastor\Core\Jobs;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/** REST routes of the file check. */
final class Routes {

	public function register( Rest $r ): void {
		$list = [ 'component' => 'integer', 'search' => 'string', 'page' => 'integer', 'per_page' => 'integer', 'orderby' => 'string', 'order' => 'string' ];
		$r->get( '/integrity/summary', [ $this, 'summary' ] );
		$r->get( '/integrity/parts/{id}', [ $this, 'part' ] );
		$r->get( '/integrity/files', static fn( $q ) => Store::items( $q->get_params() ), $list + [ 'state' => [ 'type' => 'array', 'items' => [ 'type' => 'string' ] ], 'important' => 'boolean' ] );
		$r->get( '/integrity/files/{id}', [ $this, 'file' ] );
		$r->get( '/integrity/history', static fn( $q ) => Store::history( $q->get_params() ), $list + [ 'event' => 'string' ] );
		$r->post( '/integrity/check', [ $this, 'check' ], [ 'part_id' => 'integer', 'refresh' => 'boolean' ] );
		$r->confirmed( '/integrity/files/{id}/restore', static fn( $q ) => self::item( $q, [ Restorer::class, 'preview' ] ), static fn( $q ) => self::item( $q, [ Restorer::class, 'run' ] ) );
		$r->confirmed(
			'/integrity/files/{id}/accept',
			static fn( $q ) => self::item( $q, static fn( $i ) => Restorer::accept_preview( $i['component_id'], $i['path'] ) ),
			static fn( $q ) => self::item( $q, static fn( $i ) => Restorer::accept( $i['component_id'], $i['path'], sanitize_text_field( (string) $q->get_param( 'reason' ) ) ) ),
			[ 'reason' => 'string' ]
		);
		$r->confirmed(
			'/integrity/parts/{id}/accept',
			static fn( $q ) => Restorer::accept_preview( (int) $q['id'] ),
			static fn( $q ) => Restorer::accept( (int) $q['id'], '', sanitize_text_field( (string) $q->get_param( 'reason' ) ) ),
			[ 'reason' => 'string' ]
		);
	}

	private static function item( \WP_REST_Request $q, callable $do ): mixed {
		$item = Store::item_by_id( (int) $q['id'] );
		return $item ? $do( $item ) : new \WP_Error( 'alastor_not_found', __( 'This difference is no longer listed. The file may be back to normal.', 'alastor' ), [ 'status' => 404 ] );
	}

	public function summary(): array {
		$last = Jobs::last_completed( CheckJob::TYPE );
		$full = null;
		foreach ( Jobs::history( CheckJob::TYPE, 30 ) as $job ) {
			if ( str_starts_with( $job->state, 'completed' ) && ! empty( $job->summary['full'] ) ) {
				$full = $job;
				break;
			}
		}
		return [
			'parts'    => Store::components(),
			'counts'   => Store::counts(),
			'last'     => $last?->to_array(),
			'full_at'  => $full ? $full->finished_at : null,
			'week'     => Store::changes_since( time() - WEEK_IN_SECONDS ),
			'schedule' => Settings::get( 'integrity.schedule', 'daily' ),
			'next_at'  => wp_next_scheduled( 'alastor_integrity_check' ) ?: null,
			'exclude'  => Targets::excluded(), // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
			'may_ask'  => \Alastor\Core\General::may_ask_wporg(),
		];
	}

	public function part( \WP_REST_Request $q ): array|\WP_Error {
		$id = (int) $q['id'];
		foreach ( Store::components() as $c ) {
			if ( $c['id'] === $id ) {
				$def = Targets::get( $c['ckey'] );
				return $c + [
					'bases'   => Store::bases( $id ),
					'folders' => array_map( [ \Alastor\Core\Paths::class, 'rel' ], $def['dirs'] ?? [] ),
					'singles' => 'area' === $c['type'] ? array_map( [ \Alastor\Core\Paths::class, 'rel' ], $def['files'] ?? [] ) : [],
					'code'    => (bool) ( $def['code'] ?? false ),
				];
			}
		}
		return new \WP_Error( 'alastor_not_found', __( 'This part is no longer installed.', 'alastor' ), [ 'status' => 404 ] );
	}

	public function file( \WP_REST_Request $q ): array|\WP_Error {
		return self::item( $q, static function ( array $item ): array {
			$c = Store::by_id( $item['component_id'] );
			$f = $item['finding_id'] ? Findings::get( $item['finding_id'] ) : null;
			return $item + [
				'component'         => $c['name'],
				'component_version' => $c['version'],
				'component_type'    => $c['type'],
				'ckey'              => $c['ckey'],
				'source'            => $c['source'],
				'can_restore'       => Restorer::possible( $item ),
				'can_accept'        => 'local' === $item['origin'] && in_array( $item['state'], [ 'modified', 'missing', 'unexpected' ], true ),
				'finding'           => $f ? [ 'id' => $f['id'], 'severity' => $f['severity'], 'status' => $f['status'], 'reason' => $f['reason'], 'recommendation' => $f['recommendation'], 'limitation' => $f['limitation'] ] : null,
				'comparison'        => in_array( $item['state'], [ 'modified', 'missing', 'unexpected' ], true ) ? Restorer::comparison( $item ) : null,
				'history'           => Store::history( [ 'component' => $item['component_id'], 'path' => $item['path'], 'per_page' => 20 ] )['items'],
			];
		} );
	}

	public function check( \WP_REST_Request $q ): array|\WP_Error {
		$scope = array_filter( [ 'refresh' => (bool) $q->get_param( 'refresh' ) ] );
		if ( $q->get_param( 'part_id' ) ) {
			$c = Store::by_id( (int) $q->get_param( 'part_id' ) );
			if ( ! $c ) {
				return new \WP_Error( 'alastor_not_found', __( 'This part is no longer installed.', 'alastor' ), [ 'status' => 404 ] );
			}
			$scope['part'] = $c['ckey'];
		}
		$id = Jobs::dispatch( CheckJob::TYPE, $scope );
		return is_wp_error( $id ) ? $id : [ 'job' => Jobs::get( $id )->to_array() ];
	}
}
