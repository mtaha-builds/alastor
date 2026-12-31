<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\IncidentDesk;

use Alastor\Core\Audit;
use Alastor\Core\Plugin;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * REST routes of the incident desk. All of them are for people who may open ALASTOR.
 * The helper from outside has no route here, only the page in HelperPage.
 */
final class Routes {

	public static function register( Rest $r ): void {
		$text = static fn( int $max, bool $needed = false ) => [ 'type' => 'string', 'maxLength' => $max ] + ( $needed ? [ 'required' => true ] : [] );
		$ids  = [ 'type' => 'array', 'items' => [ 'type' => 'integer', 'minimum' => 1 ], 'maxItems' => 200 ];
		$one  = [
			'title'       => $text( 190 ),
			'kind'        => [ 'type' => 'string', 'enum' => Tickets::KINDS ],
			'impact'      => [ 'type' => 'array', 'items' => [ 'type' => 'string', 'maxLength' => 20 ], 'maxItems' => 10 ],
			'assignee_id' => [ 'type' => 'integer', 'minimum' => 0 ],
			'due'         => $text( 25 ),
			'remind'      => [ 'type' => 'integer', 'enum' => Tickets::REMIND ],
		];
		$page = [ 'page' => [ 'type' => 'integer', 'minimum' => 1, 'default' => 1 ], 'per_page' => [ 'type' => 'integer', 'minimum' => 1, 'maximum' => 200, 'default' => 25 ], 'search' => $text( 200 ) + [ 'default' => '' ] ];

		$r->get( '/desk', [ self::class, 'info' ] );
		$r->get( '/desk/tickets', static fn( $q ) => Tickets::list( $q->get_params() ), $page + [ 'status' => 'string', 'priority' => 'string', 'assignee' => 'string', 'orderby' => 'string', 'order' => 'string' ] );
		$r->post( '/desk/tickets', [ self::class, 'create' ], $one + [
			'text'        => $text( 8000 ),
			'finding_ids' => $ids,
			'incident_id' => [ 'type' => 'integer', 'minimum' => 0 ],
			'record'      => [ 'type' => 'boolean', 'default' => false ],
			'backup'      => [ 'type' => 'boolean', 'default' => false ],
		] );
		$r->get( '/desk/tickets/{id}', static fn( $q ) => Tickets::view( (int) $q['id'] ) );
		$r->put( '/desk/tickets/{id}', [ self::class, 'update' ], $one + [ 'status' => 'string', 'priority' => 'string' ] );
		$r->post( '/desk/tickets/{id}/note', static fn( $q ) => self::after( $q, Tickets::note( (int) $q['id'], (string) $q['text'] ) ), [ 'text' => $text( 8000, true ) ] );
		$r->post( '/desk/tickets/{id}/link', static fn( $q ) => self::after( $q, Tickets::link( (int) $q['id'], (array) $q['finding_ids'], (int) $q['incident_id'] ) ), [ 'finding_ids' => $ids, 'incident_id' => [ 'type' => 'integer', 'minimum' => 0 ] ] );
		$r->post( '/desk/tickets/{id}/tasks', static function ( $q ) {
			$due = self::moment( (string) $q['due'] );
			return self::after( $q, is_wp_error( $due ) ? $due : Tickets::add_task( (int) $q['id'], (string) $q['title'], $due ) );
		}, [ 'title' => $text( 255, true ), 'due' => $text( 25 ) ] );
		$r->post( '/desk/tickets/{id}/tasks/{task_id}', static fn( $q ) => self::after( $q, Tickets::task( (int) $q['id'], (int) $q['task_id'], (string) $q['do'] ) ), [ 'do' => [ 'type' => 'string', 'enum' => [ 'done', 'undone', 'remove' ], 'required' => true ] ] );
		$r->confirmed( '/desk/tickets/{id}/close', static fn( $q ) => Tickets::close_preview( (int) $q['id'], (string) $q['outcome'] ), static fn( $q ) => self::after( $q, Tickets::close( (int) $q['id'], (string) $q['outcome'], (string) $q['text'] ) ), [ 'outcome' => 'string', 'text' => $text( 8000 ) ] );
		$r->post( '/desk/tickets/{id}/reopen', static fn( $q ) => self::after( $q, Tickets::reopen( (int) $q['id'] ) ) );
		$r->confirmed( '/desk/tickets/{id}/delete', static fn( $q ) => Tickets::delete_preview( (int) $q['id'] ), static fn( $q ) => Tickets::delete( (int) $q['id'] ) );

		// Helper from outside.
		$r->post( '/desk/tickets/{id}/invites', static fn( $q ) => Invites::draft( (int) $q['id'], $q->get_params() ), [
			'name'       => $text( 100, true ),
			'email'      => $text( 190 ),
			'days'       => [ 'type' => 'integer', 'minimum' => 1, 'maximum' => Invites::MAX_DAYS, 'default' => 3 ],
			'may_answer' => [ 'type' => 'boolean', 'default' => true ],
			'parts'      => [ 'type' => 'array', 'items' => [ 'type' => 'string', 'maxLength' => 40 ], 'maxItems' => 40, 'required' => true ],
			'message'    => $text( 5000 ),
		] );
		$r->get( '/desk/invites/{id}/case', [ self::class, 'shared' ] );
		$r->post( '/desk/invites/{id}/open', static fn( $q ) => Invites::open( (int) $q['id'] ) );
		$r->post( '/desk/invites/{id}/revoke', static fn( $q ) => self::ok( Invites::revoke( (int) $q['id'] ) ) );
		$r->post( '/desk/invites/{id}/message', static fn( $q ) => self::ok( Invites::message( (int) $q['id'], (string) $q['text'] ) ), [ 'text' => $text( 8000, true ) ] );
		$r->confirmed( '/desk/invites/{id}/mail', static fn( $q ) => Invites::mail_preview( (int) $q['id'] ), static fn( $q ) => Invites::mail_case( (int) $q['id'] ) );

		// Records.
		$r->post( '/desk/tickets/{id}/records', static function ( $q ) {
			$id = Records::start( (int) $q['id'], (string) $q['kind'], (bool) $q['backup'] );
			return is_wp_error( $id ) ? $id : [ 'record_id' => $id, 'job_id' => Records::get( $id )['job_id'] ];
		}, [ 'kind' => [ 'type' => 'string', 'enum' => [ 'before', 'after' ], 'required' => true ], 'backup' => [ 'type' => 'boolean', 'default' => false ] ] );
		$r->post( '/desk/tickets/{id}/waive', static fn( $q ) => self::after( $q, Gate::waive( (int) $q['id'], (string) $q['why'] ) ), [ 'why' => $text( 500, true ) ] );
		$r->post( '/desk/records/{id}/verify', static fn( $q ) => Records::verify( (int) $q['id'] ) );
		$r->get( '/desk/records/{id}/file', static function ( $q ) {
			$text = Records::export( (int) $q['id'] );
			return is_wp_error( $text ) ? $text : Rest::file( 'alastor-record-' . (int) $q['id'] . '.json', $text, 'application/json' );
		} );
		$r->get( '/desk/tickets/{id}/compare', static fn( $q ) => Compare::of( (int) $q['id'] ) );
		$r->get( '/desk/tickets/{id}/compare/files', static fn( $q ) => Compare::files( (int) $q['id'], (string) $q['kind'], (string) $q['search'], (int) $q['page'], (int) $q['per_page'] ), $page + [ 'kind' => [ 'type' => 'string', 'enum' => [ 'added', 'removed', 'changed' ], 'default' => 'added' ] ] );

		// Checks and statements.
		$r->get( '/desk/tickets/{id}/checks', static fn( $q ) => Checks::of( (int) $q['id'] ) );
		$r->post( '/desk/tickets/{id}/checks/start', static fn( $q ) => Checks::start( (int) $q['id'] ) );
		$r->post( '/desk/tickets/{id}/checks/{check}', static function ( $q ) {
			$ok = Checks::confirm( (int) $q['id'], (string) $q['check'], (bool) $q['on'], (string) $q['note'] );
			return is_wp_error( $ok ) ? $ok : Checks::of( (int) $q['id'] );
		}, [ 'on' => [ 'type' => 'boolean', 'required' => true ], 'note' => $text( 500 ) ] );
		$r->post( '/desk/tickets/{id}/statements', static function ( $q ) {
			$id = Statements::make( (int) $q['id'], (string) $q['note'] );
			return is_wp_error( $id ) ? $id : [ 'id' => $id ];
		}, [ 'note' => $text( 2000 ) ] );
		$r->get( '/desk/statements/{id}', static function ( $q ) {
			$s = Statements::view( (int) $q['id'] );
			return is_wp_error( $s ) ? $s : array_diff_key( $s, [ 'data' => 1, 'text' => 1 ] );
		} );
		$r->get( '/desk/statements/{id}/file', [ self::class, 'statement' ], [ 'format' => [ 'type' => 'string', 'enum' => [ 'html', 'json' ], 'default' => 'html' ] ] );
	}

	/** Lists that every part of the screen needs. */
	public static function info(): array {
		$pairs = static fn( array $list ) => array_map( static fn( $k, $v ) => [ 'value' => $k, 'label' => $v ], array_keys( $list ), $list );
		return [
			'me'        => get_current_user_id(),
			'people'    => Tickets::people(),
			'kinds'     => array_map( static fn( $k ) => [ 'value' => $k, 'label' => Tickets::kind_label( $k ) ], Tickets::KINDS ),
			'statuses'  => array_map( static fn( $s ) => [ 'value' => $s, 'label' => Tickets::status_label( $s ) ], array_slice( Tickets::STATUSES, 0, 3 ) ),
			'outcomes'  => array_map( static fn( $o ) => [ 'value' => $o, 'label' => Tickets::outcome_label( $o ) ], Tickets::OUTCOMES ),
			'impacts'   => $pairs( Priority::impacts() ),
			'rules'     => Priority::rules(),
			'parts'     => Invites::parts(),
			'places'    => Places::all(),
			'places_at' => Places::CHECKED,
			'backup'    => isset( \Alastor\Core\Jobs::handlers()['backup.create'] ),
			'incident'  => (bool) Plugin::module( 'incident' ),
			'days'      => (int) Settings::get( 'desk.invite_days', 3 ),
			'max_days'  => Invites::MAX_DAYS,
			'https'     => str_starts_with( home_url(), 'https://' ),
		];
	}

	public static function create( \WP_REST_Request $q ): array|\WP_Error {
		$in  = $q->get_params();
		$due = self::moment( (string) ( $in['due'] ?? '' ) );
		if ( is_wp_error( $due ) ) {
			return $due;
		}
		$id = Tickets::create( [ 'due_at' => $due ] + $in );
		if ( is_wp_error( $id ) ) {
			return $id;
		}
		$out = [ 'id' => $id, 'record_error' => '' ];
		if ( $q['record'] ) {
			$rec                 = Records::start( $id, 'before', (bool) $q['backup'] );
			$out['record_error'] = is_wp_error( $rec ) ? $rec->get_error_message() : '';
		}
		return $out;
	}

	public static function update( \WP_REST_Request $q ): array|\WP_Error {
		$in = $q->get_params();
		if ( isset( $in['due'] ) ) {
			$old = Tickets::row( (int) $q['id'] );
			// An unchanged time may lie in the past.
			$in['due_at'] = $old && $old['due_at'] && wp_date( 'Y-m-d\TH:i', $old['due_at'] ) === substr( (string) $in['due'], 0, 16 ) ? $old['due_at'] : self::moment( (string) $in['due'] );
			if ( is_wp_error( $in['due_at'] ) ) {
				return $in['due_at'];
			}
		}
		return self::after( $q, Tickets::update( (int) $q['id'], $in ) );
	}

	/** "2026-12-28T09:30" in the time zone of the site. Nothing means no time. */
	private static function moment( string $text ): int|\WP_Error {
		$text = substr( trim( $text ), 0, 16 );
		if ( '' === $text ) {
			return 0;
		}
		$date = \DateTimeImmutable::createFromFormat( '!Y-m-d\TH:i', $text, wp_timezone() );
		return $date && $date->format( 'Y-m-d\TH:i' ) === $text ? $date->getTimestamp() : Tickets::invalid( 'due', __( 'Enter a date and a time.', 'alastor' ) );
	}

	/** The case file as the helper sees it, for the owner. */
	public static function shared( \WP_REST_Request $q ): array|\WP_Error {
		$i = Invites::get( (int) $q['id'] );
		if ( ! $i ) {
			return Tickets::missing();
		}
		$html = Invites::case_html( $i['id'] );
		return '' === $html ? new \WP_Error( 'alastor_case_gone', __( 'The case file was deleted when the invitation ended.', 'alastor' ), [ 'status' => 404 ] ) : [ 'html' => $html, 'sha256' => $i['case_sha256'] ];
	}

	public static function statement( \WP_REST_Request $q ): \WP_Error|\WP_REST_Response {
		$s = Statements::view( (int) $q['id'] );
		if ( is_wp_error( $s ) ) {
			return $s;
		}
		Audit::log( 'desk.statement_saved', 'ticket:' . $s['ticket_id'], 'success', [ 'statement_id' => $s['id'], 'format' => $q['format'] ] );
		$name = 'alastor-checks-' . wp_date( 'Y-m-d-Hi', $s['created_at'] );
		return 'json' === $q['format'] ? Rest::file( "$name.json", $s['text'], 'application/json' ) : Rest::file( "$name.html", $s['html'], 'text/html; charset=utf-8' );
	}

	private static function ok( bool|\WP_Error $result ): array|\WP_Error {
		return is_wp_error( $result ) ? $result : [ 'ok' => true ];
	}

	/** The ticket as it is after a change, or the error. */
	private static function after( \WP_REST_Request $q, bool|\WP_Error $result ): array|\WP_Error {
		return is_wp_error( $result ) ? $result : Tickets::view( (int) $q['id'] );
	}
}
