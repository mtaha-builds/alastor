<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\IncidentDesk;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Db;

defined( 'ABSPATH' ) || exit;

/**
 * Tells the person in charge when a time that the owner set comes near. Every reminder is sent once.
 */
final class Reminders {

	/** Returns the number of reminders sent. */
	public static function send_due(): int {
		global $wpdb;
		$now  = time();
		$t    = Db::table( 'desk_tickets' );
		$k    = Db::table( 'desk_tasks' );
		$sent = 0;
		$due  = (array) $wpdb->get_col( $wpdb->prepare( "SELECT id FROM $t WHERE status <> 'closed' AND due_at > 0 AND remind >= 0 AND reminded_at = 0 AND due_at - CAST(remind AS SIGNED) * 60 <= %d ORDER BY due_at ASC LIMIT 50", $now ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		foreach ( $due as $id ) {
			// Marked first, so two runs at the same time send one mail.
			if ( $wpdb->update( $t, [ 'reminded_at' => $now ], [ 'id' => $id, 'reminded_at' => 0 ] ) ) {
				$ticket = Tickets::row( (int) $id );
				/* translators: 1: ticket number, 2: title. */
				$line  = sprintf( $ticket['due_at'] <= $now ? __( 'Ticket %1$d is due: %2$s', 'alastor' ) : __( 'Ticket %1$d is due soon: %2$s', 'alastor' ), $ticket['id'], $ticket['title'] );
				$sent += (int) self::send( $ticket, $line, $ticket['due_at'] );
			}
		}
		$tasks = (array) $wpdb->get_results( $wpdb->prepare( "SELECT k.id, k.ticket_id, k.title, k.due_at FROM $k k JOIN $t t ON t.id = k.ticket_id WHERE t.status <> 'closed' AND k.done_at = 0 AND k.due_at > 0 AND k.reminded_at = 0 AND k.due_at <= %d ORDER BY k.due_at ASC LIMIT 50", $now ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		foreach ( $tasks as $task ) {
			if ( $wpdb->update( $k, [ 'reminded_at' => $now ], [ 'id' => $task['id'], 'reminded_at' => 0 ] ) ) {
				/* translators: 1: task, 2: ticket number. */
				$sent += (int) self::send( Tickets::row( (int) $task['ticket_id'] ), sprintf( __( 'Task is due: %1$s (ticket %2$d)', 'alastor' ), $task['title'], $task['ticket_id'] ), (int) $task['due_at'] );
			}
		}
		return $sent;
	}

	private static function send( array $ticket, string $line, int $due ): bool {
		/* translators: %s: date and time. */
		return Mail::person( $ticket, $line, [ sprintf( __( 'Due: %s', 'alastor' ), History::when( $due ) ), __( 'You set this time in ALASTOR. Nothing else happens when it passes.', 'alastor' ) ] );
	}
}
