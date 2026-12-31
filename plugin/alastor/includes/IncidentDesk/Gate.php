<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\IncidentDesk;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Plugin;
use Alastor\Core\Redact;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Holds back repairs in ALASTOR while a ticket for a hacked site has no record of the state before.
 * Steps that only shut somebody out are never held back, because they cannot wait.
 */
final class Gate {

	public const OWN_ACTION = 'desk_ticket';

	/** Requests that change files, settings or stored evidence. */
	private const HELD = '~^/alastor/v1/(?:'
		. '(?:incident/)?findings/\d+/actions/(?P<action>[A-Za-z0-9._-]+?)'
		. '|incident/plan/run'
		. '|incident/quarantine/(?:\d+/restore|delete)'
		. '|integrity/files/\d+/restore'
		. '|persistence/items/\d+/(?P<item>[A-Za-z0-9._-]+?)'
		. '|persistence/copies/\d+/restore'
		. '|backup/\d+/(?:restore|delete)'
		. '|vulnerabilities/(?:update|deactivate)'
		. '|hardening/[A-Za-z0-9._-]+/(?:apply|undo)'
		. ')(?:/preview)?$~i'; // WordPress finds its routes in any case of letters.

	/** Actions that change no evidence, or that lock out an intruder. */
	private const FREE = '~(?:^|[._-])(?:desk_ticket|accept|login_sign_out|user_lock|user_unlock|user_demote|user_revoke|app_revoke)$~';

	public static function hooks(): void {
		add_filter( 'rest_request_before_callbacks', [ self::class, 'check' ], 10, 3 );
	}

	public static function check( mixed $answer, mixed $handler, \WP_REST_Request $q ): mixed {
		if ( is_wp_error( $answer ) || 'POST' !== $q->get_method() || ! self::holds( $q->get_route() ) || ! current_user_can( Plugin::CAP ) ) {
			return $answer; // Whoever may not open ALASTOR gets the usual refusal and learns nothing about tickets.
		}
		$t = self::waiting();
		if ( ! $t ) {
			return $answer;
		}
		$making = 'making' === self::state( $t )['record'];
		return new \WP_Error( 'alastor_record_first', $making
			/* translators: %d: ticket number. */
			? sprintf( __( 'The record for ticket %d is still being made. Wait until it is finished, then try again.', 'alastor' ), $t['id'] )
			/* translators: %d: ticket number. */
			: sprintf( __( 'Ticket %d has no record of the site before the clean-up yet. Open it in the incident desk and make the record first, or decide there to go on without one.', 'alastor' ), $t['id'] ), [ 'status' => 409, 'ticket_id' => $t['id'] ] );
	}

	/** Is this the address of a request that waits for the record? */
	public static function holds( string $route ): bool {
		if ( ! preg_match( self::HELD, $route, $m ) ) {
			return false;
		}
		$name = ( $m['action'] ?? '' ) . ( $m['item'] ?? '' );
		return '' === $name || ! preg_match( self::FREE, $name );
	}

	/** The first open ticket that holds repairs back. */
	private static function waiting(): ?array {
		foreach ( Tickets::open_ids( 'hacked' ) as $id ) {
			$t = Tickets::row( $id );
			if ( $t && self::state( $t )['on'] ) {
				return $t;
			}
		}
		return null;
	}

	/** @return array{on:bool,needed:bool,record:string,waived:?array} record: none, making or ready. */
	public static function state( array $t ): array {
		$needed = 'hacked' === $t['kind'] && 'closed' !== $t['status'];
		$record = 'none';
		foreach ( Records::of( $t['id'] ) as $r ) {
			if ( 'before' === $r['kind'] && 'failed' !== $r['state'] ) {
				$record = $r['state'];
				break;
			}
		}
		$waived = $t['waived'] ? [ 'at' => (int) $t['waived']['at'], 'by' => \Alastor\Core\Findings::user_name( (int) $t['waived']['by'] ), 'why' => (string) $t['waived']['why'] ] : null;
		return [
			'on'     => $needed && 'ready' !== $record && ! $waived && (bool) Settings::get( 'desk.hold', true ),
			'needed' => $needed,
			'record' => $record,
			'waived' => $waived,
		];
	}

	/** The owner goes on without a record. */
	public static function waive( int $ticket, string $why ): bool|\WP_Error {
		global $wpdb;
		$t   = Tickets::row( $ticket );
		$why = Db::text( trim( Redact::text( sanitize_textarea_field( $why ) ) ), 500 );
		if ( ! $t || 'closed' === $t['status'] ) {
			return $t ? Tickets::closed() : Tickets::missing();
		}
		if ( '' === $why ) {
			return Tickets::invalid( 'why', __( 'Write why there is no record. It appears in the statement.', 'alastor' ) );
		}
		$wpdb->update( Db::table( 'desk_tickets' ), [ 'waived' => Db::encode( [ 'at' => time(), 'by' => get_current_user_id(), 'why' => $why ] ) ], [ 'id' => $ticket ] );
		History::add( $ticket, 'record', __( 'Clean-up without a record before', 'alastor' ), $why );
		Audit::log( 'desk.record_skipped', 'ticket:' . $ticket, 'success', [ 'reason' => $why ], 'warning' );
		return true;
	}
}
