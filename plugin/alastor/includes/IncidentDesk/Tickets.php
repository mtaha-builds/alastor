<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\IncidentDesk;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Plugin;
use Alastor\Core\Redact;

defined( 'ABSPATH' ) || exit;

/**
 * Tickets and their tasks.
 */
final class Tickets {

	public const KINDS    = [ 'hacked', 'finding', 'other' ];
	public const STATUSES = [ 'open', 'working', 'waiting', 'closed' ];
	public const OUTCOMES = [ 'solved', 'false_alarm', 'not_solved' ];
	/** Minutes before the due time. -1: no reminder. */
	public const REMIND = [ -1, 0, 60, 1440, 4320 ];
	private const TASKS = 100;

	public static function status_label( string $s ): string {
		return [
			'open'    => __( 'Not started', 'alastor' ),
			'working' => __( 'In progress', 'alastor' ),
			'waiting' => __( 'Waiting for somebody', 'alastor' ),
			'closed'  => __( 'Closed', 'alastor' ),
		][ $s ] ?? $s;
	}

	public static function kind_label( string $k ): string {
		return [
			'hacked'  => __( 'Hacked site', 'alastor' ),
			'finding' => __( 'Finding', 'alastor' ),
			'other'   => __( 'Something else', 'alastor' ),
		][ $k ] ?? $k;
	}

	public static function outcome_label( string $o ): string {
		return [
			'solved'      => __( 'Solved', 'alastor' ),
			'false_alarm' => __( 'False alarm', 'alastor' ),
			'not_solved'  => __( 'Not solved', 'alastor' ),
		][ $o ] ?? '';
	}

	/** Users who may open ALASTOR. Only they can see a ticket, so only they can be in charge. */
	public static function people(): array {
		$users = get_users( [ 'capability' => Plugin::CAP, 'number' => 200, 'orderby' => 'display_name' ] );
		$users = array_filter( $users, static fn( $u ) => user_can( $u, Plugin::CAP ) );
		return array_values( array_map( static fn( $u ) => [ 'id' => (int) $u->ID, 'name' => $u->display_name, 'login' => $u->user_login ], $users ) );
	}

	/**
	 * @param array $in title, text, kind, impact[], finding_ids[], incident_id, assignee_id, due_at (Unix time), remind.
	 * @return int|\WP_Error
	 */
	public static function create( array $in ): int|\WP_Error {
		global $wpdb;
		$incident = null;
		if ( ! empty( $in['incident_id'] ) ) {
			$incident = self::incident( (int) $in['incident_id'] );
			if ( ! $incident ) {
				return new \WP_Error( 'alastor_not_found', __( 'This incident does not exist.', 'alastor' ), [ 'status' => 404 ] );
			}
			$have = self::of_incident( $incident['id'] );
			if ( $have ) {
				/* translators: %d: ticket number. */
				return new \WP_Error( 'alastor_ticket_exists', sprintf( __( 'Ticket %d is already open for this incident.', 'alastor' ), $have ), [ 'status' => 409, 'ticket_id' => $have ] );
			}
		}
		$ids      = array_slice( array_values( array_unique( array_filter( array_map( 'intval', (array) ( $in['finding_ids'] ?? [] ) ) ) ) ), 0, 200 );
		$findings = $ids ? Findings::query( [ 'id' => $ids, 'per_page' => 200 ] )['items'] : [];
		if ( count( $findings ) < count( $ids ) ) {
			return new \WP_Error( 'alastor_not_found', __( 'One of these findings no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		$title = Db::text( Redact::text( sanitize_text_field( (string) ( $in['title'] ?? '' ) ) ), 190 );
		if ( '' === $title ) {
			$title = Db::text( (string) ( $incident['title'] ?? $findings[0]['title'] ?? '' ), 190 );
		}
		if ( '' === $title ) {
			return self::invalid( 'title', __( 'Write what the ticket is about.', 'alastor' ) );
		}
		$kind = $in['kind'] ?? ( $incident ? 'hacked' : ( $findings ? 'finding' : 'other' ) );
		$row  = self::checked( $in );
		if ( is_wp_error( $row ) ) {
			return $row;
		}
		$now = time();
		$ok  = $wpdb->insert( Db::table( 'desk_tickets' ), $row + [
			'title'       => $title,
			'kind'        => in_array( $kind, self::KINDS, true ) ? $kind : 'other',
			'status'      => 'open',
			'assignee_id' => user_can( get_current_user_id(), Plugin::CAP ) ? get_current_user_id() : 0,
			'incident_id' => $incident['id'] ?? 0,
			'finding_ids' => Db::encode( array_column( $findings, 'id' ) ),
			'created_by'  => get_current_user_id(),
			'created_at'  => $now,
			'updated_at'  => $now,
		] );
		if ( ! $ok ) {
			return new \WP_Error( 'alastor_ticket_store', __( 'The ticket could not be saved in the database.', 'alastor' ), [ 'status' => 500 ] );
		}
		$id = (int) $wpdb->insert_id;
		History::add( $id, 'change', __( 'Ticket opened', 'alastor' ), trim( Db::text( (string) ( $in['text'] ?? '' ) ) ) );
		Audit::log( 'desk.ticket_opened', 'ticket:' . $id, 'success', [ 'title' => $title, 'kind' => $kind ], 'notice' );
		self::refresh_priority( $id );
		if ( ! empty( $row['assignee_id'] ) && get_current_user_id() !== $row['assignee_id'] ) {
			Mail::assigned( self::row( $id ) );
		}
		return $id;
	}

	/** Changes title, status, impact, priority, person in charge, due time or reminder. Every change is written down. */
	public static function update( int $id, array $in ): bool|\WP_Error {
		global $wpdb;
		$old = self::row( $id );
		if ( ! $old ) {
			return self::missing();
		}
		if ( 'closed' === $old['status'] ) {
			return self::closed();
		}
		$new = self::checked( $in, $old );
		if ( is_wp_error( $new ) ) {
			return $new;
		}
		if ( isset( $in['title'] ) ) {
			$new['title'] = Db::text( Redact::text( sanitize_text_field( (string) $in['title'] ) ), 190 );
			if ( '' === $new['title'] ) {
				return self::invalid( 'title', __( 'Write what the ticket is about.', 'alastor' ) );
			}
		}
		if ( isset( $in['status'] ) ) {
			if ( ! in_array( $in['status'], [ 'open', 'working', 'waiting' ], true ) ) {
				return self::invalid( 'status', __( 'Use "Close" to close a ticket.', 'alastor' ) );
			}
			$new['status'] = $in['status'];
		}
		if ( isset( $in['kind'] ) ) {
			if ( ! in_array( $in['kind'], self::KINDS, true ) ) {
				return self::invalid( 'kind', __( 'Unknown kind of ticket.', 'alastor' ) );
			}
			$new['kind'] = $in['kind'];
		}
		if ( isset( $in['priority'] ) ) {
			$rank = array_search( $in['priority'], Priority::LEVELS, true );
			if ( 'auto' === $in['priority'] ) {
				$new['priority_own'] = 0;
			} elseif ( false === $rank ) {
				return self::invalid( 'priority', __( 'Unknown priority.', 'alastor' ) );
			} else {
				$new['priority_own'] = 1;
				$new['priority']     = $rank;
			}
		}
		$new = array_filter( $new, static fn( $v, $k ) => (string) $v !== (string) $old['raw'][ $k ], ARRAY_FILTER_USE_BOTH );
		if ( ! $new ) {
			return true;
		}
		if ( isset( $new['due_at'] ) || isset( $new['remind'] ) ) {
			$new['reminded_at'] = 0;
		}
		$wpdb->update( Db::table( 'desk_tickets' ), $new + [ 'updated_at' => time() ], [ 'id' => $id ] );
		foreach ( $new as $key => $value ) {
			$line = self::change_line( $key, $value, $old );
			if ( '' !== $line ) {
				History::add( $id, 'change', $line );
			}
		}
		self::refresh_priority( $id );
		if ( ! empty( $new['assignee_id'] ) && get_current_user_id() !== $new['assignee_id'] ) {
			Mail::assigned( self::row( $id ) );
		}
		return true;
	}

	private static function change_line( string $key, mixed $value, array $old ): string {
		$pair = static fn( string $what, string $from, string $to ) => $what . ': ' . ( '' !== $from ? $from : __( 'none', 'alastor' ) ) . ' > ' . ( '' !== $to ? $to : __( 'none', 'alastor' ) );
		$names = static fn( string $list ) => implode( ', ', array_intersect_key( Priority::impacts(), array_flip( explode( ',', $list ) ) ) );
		return match ( $key ) {
			'title'        => $pair( __( 'Title', 'alastor' ), $old['title'], $value ),
			'kind'         => $pair( __( 'Kind', 'alastor' ), self::kind_label( $old['kind'] ), self::kind_label( $value ) ),
			'status'       => $pair( __( 'Status', 'alastor' ), self::status_label( $old['status'] ), self::status_label( $value ) ),
			'priority'     => $pair( __( 'Priority chosen by hand', 'alastor' ), Priority::label( $old['priority'] ), Priority::label( Priority::LEVELS[ $value ] ) ),
			'priority_own' => $value ? '' : __( 'Priority follows the rules again', 'alastor' ),
			'impact'       => $pair( __( 'Damage', 'alastor' ), $names( $old['raw']['impact'] ), $names( $value ) ),
			'assignee_id'  => $pair( __( 'In charge', 'alastor' ), $old['assignee'], Findings::user_name( (int) $value ) ),
			'due_at'       => $pair( __( 'Due', 'alastor' ), History::when( (int) $old['due_at'] ), History::when( (int) $value ) ),
			default        => '',
		};
	}

	/** Checks the fields that creating and changing have in common. */
	private static function checked( array $in, array $old = [] ): array|\WP_Error {
		$out = [];
		if ( isset( $in['impact'] ) ) {
			$out['impact'] = implode( ',', array_values( array_intersect( array_keys( Priority::impacts() ), (array) $in['impact'] ) ) );
		}
		if ( isset( $in['assignee_id'] ) ) {
			$out['assignee_id'] = (int) $in['assignee_id'];
			if ( $out['assignee_id'] && ! user_can( $out['assignee_id'], Plugin::CAP ) ) {
				return self::invalid( 'assignee_id', __( 'This person may not open ALASTOR and could not read the ticket.', 'alastor' ) );
			}
		}
		if ( isset( $in['due_at'] ) ) {
			$out['due_at'] = max( 0, (int) $in['due_at'] );
			if ( $out['due_at'] && $out['due_at'] < time() && $out['due_at'] !== (int) ( $old['due_at'] ?? 0 ) ) {
				return self::invalid( 'due', __( 'Choose a time in the future.', 'alastor' ) );
			}
		}
		if ( isset( $in['remind'] ) ) {
			$out['remind'] = in_array( (int) $in['remind'], self::REMIND, true ) ? (int) $in['remind'] : -1;
		}
		return $out;
	}

	/** Adds findings, or the findings of an incident. */
	public static function link( int $id, array $finding_ids, int $incident_id = 0 ): bool|\WP_Error {
		global $wpdb;
		$t = self::row( $id );
		if ( ! $t || 'closed' === $t['status'] ) {
			return $t ? self::closed() : self::missing();
		}
		if ( $incident_id && $incident_id !== $t['incident_id'] ) {
			if ( $t['incident_id'] ) {
				return new \WP_Error( 'alastor_ticket_linked', __( 'This ticket already belongs to an incident.', 'alastor' ), [ 'status' => 409 ] );
			}
			$incident = self::incident( $incident_id );
			$other    = self::of_incident( $incident_id );
			if ( ! $incident || $other ) {
				/* translators: %d: ticket number. */
				return new \WP_Error( 'alastor_ticket_exists', $incident ? sprintf( __( 'Ticket %d is already open for this incident.', 'alastor' ), $other ) : __( 'This incident does not exist.', 'alastor' ), [ 'status' => $incident ? 409 : 404 ] );
			}
			$wpdb->update( Db::table( 'desk_tickets' ), [ 'incident_id' => $incident_id ], [ 'id' => $id ] );
			/* translators: 1: incident number, 2: its title. */
			History::add( $id, 'change', sprintf( __( 'Connected with incident %1$d: %2$s', 'alastor' ), $incident_id, $incident['title'] ) );
		}
		$ids = array_diff( array_map( 'intval', $finding_ids ), $t['finding_ids'] );
		$new = $ids ? Findings::query( [ 'id' => $ids, 'per_page' => 200 ] )['items'] : [];
		if ( $new ) {
			$wpdb->update( Db::table( 'desk_tickets' ), [ 'finding_ids' => Db::encode( array_slice( array_merge( $t['finding_ids'], array_column( $new, 'id' ) ), 0, 500 ) ) ], [ 'id' => $id ] );
			/* translators: %d: number of findings. */
			History::add( $id, 'change', sprintf( _n( '%d finding added', '%d findings added', count( $new ), 'alastor' ), count( $new ) ), implode( "\n", array_column( $new, 'title' ) ) );
		}
		self::refresh_priority( $id );
		return true;
	}

	/** Findings of the ticket and of its incident. */
	public static function findings( array $t ): array {
		$own  = $t['finding_ids'] ? Findings::query( [ 'id' => $t['finding_ids'], 'per_page' => 500 ] )['items'] : [];
		$list = $t['incident_id'] && Plugin::module( 'incident' ) ? \Alastor\Incident\Incidents::findings( $t['incident_id'] ) : [];
		return array_values( array_column( array_merge( $own, $list ), null, 'id' ) );
	}

	/** Stores the priority of the rules unless the owner chose one. */
	public static function refresh_priority( int $id ): void {
		global $wpdb;
		$t = self::row( $id );
		if ( ! $t || $t['priority_own'] || 'closed' === $t['status'] ) {
			return;
		}
		$now = Priority::suggest( $t['kind'], $t['impact'], self::findings( $t ) );
		if ( $now['level'] !== $t['priority'] ) {
			$wpdb->update( Db::table( 'desk_tickets' ), [ 'priority' => $now['rank'] ], [ 'id' => $id ] );
			/* translators: %s: priority. */
			History::add( $id, 'change', sprintf( __( 'Priority by the rules: %s', 'alastor' ), $now['label'] ), implode( "\n", $now['why'] ) );
		}
	}

	public static function close_preview( int $id, string $outcome ): array|\WP_Error {
		$t = self::row( $id );
		if ( ! $t || 'closed' === $t['status'] ) {
			return $t ? self::closed() : self::missing();
		}
		if ( ! in_array( $outcome, self::OUTCOMES, true ) ) {
			return self::invalid( 'outcome', __( 'Choose how it ended.', 'alastor' ) );
		}
		$warn  = [];
		$tasks = count( array_filter( self::tasks( $id ), static fn( $x ) => ! $x['done_at'] ) );
		$open  = count( array_filter( self::findings( $t ), static fn( $f ) => $f['open'] ) );
		$live  = count( array_filter( Invites::of( $id ), static fn( $i ) => in_array( $i['state'], [ 'draft', 'active' ], true ) ) );
		if ( $tasks ) {
			/* translators: %d: number of tasks. */
			$warn[] = sprintf( _n( '%d task is not done.', '%d tasks are not done.', $tasks, 'alastor' ), $tasks );
		}
		if ( $open ) {
			/* translators: %d: number of findings. */
			$warn[] = sprintf( _n( '%d finding stays open.', '%d findings stay open.', $open, 'alastor' ), $open );
		}
		if ( 'hacked' === $t['kind'] && 'solved' === $outcome ) {
			$last = Statements::of( $id )[0] ?? null;
			if ( ! $last || 'open' === $last['outcome'] ) {
				$warn[] = __( 'There is no statement that the needed checks passed.', 'alastor' );
			}
		}
		return [
			'summary'    => __( 'The ticket is closed. Its history, records and statements stay.', 'alastor' ),
			/* translators: %d: number of invitations. */
			'changes'    => $live ? [ sprintf( _n( '%d invitation ends now, and its case file is deleted.', '%d invitations end now, and their case files are deleted.', $live, 'alastor' ), $live ) ] : [],
			'reversible' => true,
			'undo'       => __( 'You can open it again. Ended invitations stay ended.', 'alastor' ),
			'warnings'   => $warn,
		];
	}

	public static function close( int $id, string $outcome, string $text ): bool|\WP_Error {
		global $wpdb;
		$ok = self::close_preview( $id, $outcome );
		if ( is_wp_error( $ok ) ) {
			return $ok;
		}
		foreach ( Invites::of( $id ) as $i ) {
			if ( in_array( $i['state'], [ 'draft', 'active' ], true ) ) {
				Invites::revoke( $i['id'] );
			}
		}
		$wpdb->update( Db::table( 'desk_tickets' ), [ 'status' => 'closed', 'outcome' => $outcome, 'closed_at' => time(), 'updated_at' => time() ], [ 'id' => $id ] );
		/* translators: %s: outcome. */
		History::add( $id, 'change', sprintf( __( 'Ticket closed: %s', 'alastor' ), self::outcome_label( $outcome ) ), trim( Db::text( $text ) ) );
		Audit::log( 'desk.ticket_closed', 'ticket:' . $id, 'success', [ 'outcome' => $outcome ], 'notice' );
		return true;
	}

	public static function reopen( int $id ): bool|\WP_Error {
		global $wpdb;
		$t = self::row( $id );
		if ( ! $t ) {
			return self::missing();
		}
		if ( 'closed' === $t['status'] ) {
			$other = $t['incident_id'] ? self::of_incident( $t['incident_id'] ) : 0;
			if ( $other ) {
				/* translators: %d: ticket number. */
				return new \WP_Error( 'alastor_ticket_exists', sprintf( __( 'Ticket %d is already open for this incident.', 'alastor' ), $other ), [ 'status' => 409 ] );
			}
			$wpdb->update( Db::table( 'desk_tickets' ), [ 'status' => 'working', 'outcome' => '', 'closed_at' => 0, 'updated_at' => time() ], [ 'id' => $id ] );
			History::add( $id, 'change', __( 'Ticket opened again', 'alastor' ) );
			Audit::log( 'desk.ticket_reopened', 'ticket:' . $id, 'success', [], 'notice' );
			self::refresh_priority( $id );
		}
		return true;
	}

	public static function delete_preview( int $id ): array|\WP_Error {
		$t = self::row( $id );
		if ( ! $t ) {
			return self::missing();
		}
		if ( 'closed' !== $t['status'] ) {
			return new \WP_Error( 'alastor_ticket_open', __( 'Close the ticket first.', 'alastor' ), [ 'status' => 409 ] );
		}
		return [
			'summary'    => __( 'The ticket is deleted for good. Findings, incidents and the activity log stay.', 'alastor' ),
			'changes'    => [
				/* translators: 1: number of history entries, 2: number of records, 3: number of statements. */
				sprintf( __( 'Deleted: %1$d history entries, %2$d records, %3$d statements.', 'alastor' ), History::count( $id ), count( Records::of( $id ) ), count( Statements::of( $id ) ) ),
			],
			'reversible' => false,
			'undo'       => __( 'This cannot be undone. Save the records and statements first if you may need them.', 'alastor' ),
		];
	}

	public static function delete( int $id ): array|\WP_Error {
		global $wpdb;
		$ok = self::delete_preview( $id );
		if ( is_wp_error( $ok ) ) {
			return $ok;
		}
		foreach ( Records::of( $id ) as $r ) {
			Records::remove( $r['id'] );
		}
		foreach ( [ 'desk_tasks', 'desk_history', 'desk_invites', 'desk_statements' ] as $table ) {
			$wpdb->delete( Db::table( $table ), [ 'ticket_id' => $id ] );
		}
		$wpdb->delete( Db::table( 'desk_tickets' ), [ 'id' => $id ] );
		Audit::log( 'desk.ticket_deleted', 'ticket:' . $id, 'success', [], 'warning' );
		return [ 'ok' => true, 'message' => __( 'The ticket is deleted.', 'alastor' ) ];
	}

	/* Tasks. */

	public static function tasks( int $ticket ): array {
		global $wpdb;
		return array_map( static fn( $r ) => [
			'id'      => (int) $r['id'],
			'title'   => $r['title'],
			'due_at'  => (int) $r['due_at'] ?: null,
			'done_at' => (int) $r['done_at'] ?: null,
			'done_by' => $r['done_by'] ? Findings::user_name( (int) $r['done_by'] ) : '',
		], (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'desk_tasks' ) . ' WHERE ticket_id = %d ORDER BY id ASC', $ticket ), ARRAY_A ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** A note of a person who works on the ticket. The helper does not see it. */
	public static function note( int $ticket, string $text ): bool|\WP_Error {
		$t    = self::row( $ticket );
		$text = trim( Db::text( $text ) );
		if ( ! $t ) {
			return self::missing();
		}
		if ( '' === $text ) {
			return self::invalid( 'text', __( 'Write something first.', 'alastor' ) );
		}
		History::add( $ticket, 'note', __( 'Note', 'alastor' ), $text );
		return true;
	}

	public static function add_task( int $ticket, string $title, int $due_at = 0 ): bool|\WP_Error {
		global $wpdb;
		$t     = self::row( $ticket );
		$title = Db::text( Redact::text( sanitize_text_field( $title ) ), 255 );
		if ( ! $t || 'closed' === $t['status'] ) {
			return $t ? self::closed() : self::missing();
		}
		if ( '' === $title ) {
			return self::invalid( 'title', __( 'Write what is to be done.', 'alastor' ) );
		}
		if ( $due_at && $due_at < time() ) {
			return self::invalid( 'due', __( 'Choose a time in the future.', 'alastor' ) );
		}
		if ( count( self::tasks( $ticket ) ) >= self::TASKS ) {
			return new \WP_Error( 'alastor_task_limit', __( 'A ticket can have 100 tasks.', 'alastor' ), [ 'status' => 409 ] );
		}
		$wpdb->insert( Db::table( 'desk_tasks' ), [ 'ticket_id' => $ticket, 'title' => $title, 'due_at' => $due_at, 'created_at' => time() ] );
		/* translators: %s: task. */
		History::add( $ticket, 'task', sprintf( __( 'Task added: %s', 'alastor' ), $title ) );
		return true;
	}

	/** @param string $do done, undone or remove */
	public static function task( int $ticket, int $task, string $do ): bool|\WP_Error {
		global $wpdb;
		$t   = self::row( $ticket );
		$row = array_column( self::tasks( $ticket ), null, 'id' )[ $task ] ?? null;
		if ( ! $t || ! $row ) {
			return self::missing();
		}
		if ( 'closed' === $t['status'] ) {
			return self::closed();
		}
		if ( 'remove' === $do ) {
			$wpdb->delete( Db::table( 'desk_tasks' ), [ 'id' => $task ] );
		} else {
			$wpdb->update( Db::table( 'desk_tasks' ), 'done' === $do ? [ 'done_at' => time(), 'done_by' => get_current_user_id() ] : [ 'done_at' => 0, 'done_by' => 0 ], [ 'id' => $task ] );
		}
		$text = [
			/* translators: %s: task. */
			'done'   => __( 'Task done: %s', 'alastor' ),
			/* translators: %s: task. */
			'undone' => __( 'Task not done after all: %s', 'alastor' ),
			/* translators: %s: task. */
			'remove' => __( 'Task removed: %s', 'alastor' ),
		][ $do ];
		History::add( $ticket, 'task', sprintf( $text, $row['title'] ) );
		return true;
	}

	/* Reading. */

	/** @return array{items:array,total:int} */
	public static function list( array $args = [] ): array {
		global $wpdb;
		$t     = Db::table( 'desk_tickets' );
		$where = [ '1=1' ];
		$vals  = [];
		if ( 'open' === ( $args['status'] ?? '' ) ) {
			$where[] = "status <> 'closed'";
		} elseif ( 'closed' === ( $args['status'] ?? '' ) ) {
			$where[] = "status = 'closed'";
		}
		$rank = array_search( $args['priority'] ?? '', Priority::LEVELS, true );
		if ( false !== $rank ) {
			$where[] = 'priority = %d';
			$vals[]  = $rank;
		}
		if ( ! empty( $args['assignee'] ) ) {
			$where[] = 'assignee_id = %d';
			$vals[]  = 'me' === $args['assignee'] ? get_current_user_id() : (int) $args['assignee'];
		}
		if ( ! empty( $args['search'] ) ) {
			$where[] = 'title LIKE %s';
			$vals[]  = '%' . $wpdb->esc_like( (string) $args['search'] ) . '%';
		}
		$sql   = implode( ' AND ', $where );
		$by    = in_array( $args['orderby'] ?? '', [ 'title', 'status', 'priority', 'due_at', 'updated_at', 'created_at' ], true ) ? $args['orderby'] : 'updated_at';
		$dir   = 'asc' === ( $args['order'] ?? '' ) ? 'ASC' : 'DESC';
		$first = 'due_at' === $by ? 'due_at = 0 ASC, ' : ''; // Tickets without a due time come last.
		$per   = max( 1, min( 200, (int) ( $args['per_page'] ?? 25 ) ) );
		$skip  = ( max( 1, (int) ( $args['page'] ?? 1 ) ) - 1 ) * $per;
		$count = "SELECT COUNT(*) FROM $t WHERE $sql";
		return [
			'items' => array_map( static fn( $r ) => array_diff_key( self::shape( $r ), [ 'raw' => 1 ] ), (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $t WHERE $sql ORDER BY $first $by $dir, id DESC LIMIT %d OFFSET %d", array_merge( $vals, [ $per, $skip ] ) ), ARRAY_A ) ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
			'total' => (int) $wpdb->get_var( $vals ? $wpdb->prepare( $count, $vals ) : $count ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		];
	}

	public static function row( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'desk_tickets' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::shape( $row ) : null;
	}

	/** Everything the page of a ticket shows. */
	public static function view( int $id ): array|\WP_Error {
		global $wpdb;
		self::refresh_priority( $id );
		$t = self::row( $id );
		if ( ! $t ) {
			return self::missing();
		}
		if ( $t['unread'] ) {
			$wpdb->update( Db::table( 'desk_tickets' ), [ 'unread' => 0 ], [ 'id' => $id ] );
		}
		$findings = self::findings( $t );
		$incident = $t['incident_id'] ? self::incident( $t['incident_id'] ) : null;
		$total    = History::count( $id );
		$history  = History::of( $id, [], 0, 300 );
		return array_diff_key( $t, [ 'raw' => 1 ] ) + [
			'due_input'     => $t['due_at'] ? wp_date( 'Y-m-d\TH:i', $t['due_at'] ) : '',
			'impact_labels' => array_values( array_intersect_key( Priority::impacts(), array_flip( $t['impact'] ) ) ),
			'suggested'     => Priority::suggest( $t['kind'], $t['impact'], $findings ),
			'findings'      => array_map( static fn( $f ) => array_intersect_key( $f, array_flip( [ 'id', 'title', 'severity', 'status', 'open', 'object', 'object_type' ] ) ), $findings ),
			'incident'      => $incident ? array_intersect_key( $incident, array_flip( [ 'id', 'title', 'status' ] ) ) : null,
			'tasks'         => self::tasks( $id ),
			'invites'       => Invites::of( $id ),
			'records'       => Records::of( $id ),
			'hold'          => Gate::state( $t ),
			'statements'    => Statements::of( $id ),
			'history'       => $history,
			'history_total' => $total,
		];
	}

	/** The open ticket of an incident, or 0. */
	public static function of_incident( int $incident, bool $closed_too = false ): int {
		global $wpdb;
		return $incident ? (int) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM ' . Db::table( 'desk_tickets' ) . ' WHERE incident_id = %d' . ( $closed_too ? '' : " AND status <> 'closed'" ) . ' ORDER BY id DESC LIMIT 1', $incident ) ) : 0; // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** @return int[] */
	public static function open_ids( string $kind = '' ): array {
		global $wpdb;
		$sql = 'SELECT id FROM ' . Db::table( 'desk_tickets' ) . " WHERE status <> 'closed'";
		return array_map( 'intval', (array) $wpdb->get_col( ( $kind ? $wpdb->prepare( $sql . ' AND kind = %s', $kind ) : $sql ) . ' ORDER BY id ASC LIMIT 500' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function counts(): array {
		global $wpdb;
		$t = Db::table( 'desk_tickets' );
		$n = (array) $wpdb->get_row( $wpdb->prepare( "SELECT COUNT(*) total, SUM(due_at > 0 AND due_at < %d) late, SUM(unread) unread FROM $t WHERE status <> 'closed'", time() ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$u = $n['unread'] ? $wpdb->get_row( "SELECT id, title FROM $t WHERE status <> 'closed' AND unread > 0 ORDER BY updated_at DESC LIMIT 1", ARRAY_A ) : null; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$h = $n['total'] ? $wpdb->get_row( "SELECT id, title FROM $t WHERE status <> 'closed' AND kind = 'hacked' ORDER BY priority DESC, id DESC LIMIT 1", ARRAY_A ) : null; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [ 'open' => (int) $n['total'], 'late' => (int) $n['late'], 'unread' => (int) $n['unread'], 'unread_id' => (int) ( $u['id'] ?? 0 ), 'unread_title' => $u['title'] ?? '', 'hacked_id' => (int) ( $h['id'] ?? 0 ), 'hacked_title' => $h['title'] ?? '' ];
	}

	/** A deleted user cannot stay in charge. */
	public static function forget_person( int $user ): void {
		global $wpdb;
		foreach ( (array) $wpdb->get_col( $wpdb->prepare( 'SELECT id FROM ' . Db::table( 'desk_tickets' ) . ' WHERE assignee_id = %d', $user ) ) as $id ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$wpdb->update( Db::table( 'desk_tickets' ), [ 'assignee_id' => 0 ], [ 'id' => $id ] );
			History::add( (int) $id, 'change', __( 'Nobody is in charge: the account was deleted', 'alastor' ) );
		}
	}

	public static function incident( int $id ): ?array {
		return Plugin::module( 'incident' ) ? \Alastor\Incident\Incidents::get( $id ) : null;
	}

	private static function shape( array $r ): array {
		$due = (int) $r['due_at'];
		return [
			'id'             => (int) $r['id'],
			'title'          => $r['title'],
			'kind'           => $r['kind'],
			'kind_label'     => self::kind_label( $r['kind'] ),
			'status'         => $r['status'],
			'status_label'   => 'closed' === $r['status'] ? self::outcome_label( $r['outcome'] ) : self::status_label( $r['status'] ),
			'outcome'        => $r['outcome'],
			'priority'       => Priority::LEVELS[ (int) $r['priority'] ] ?? 'normal',
			'priority_label' => Priority::label( Priority::LEVELS[ (int) $r['priority'] ] ?? 'normal' ),
			'priority_own'   => (bool) $r['priority_own'],
			'impact'         => array_values( array_filter( explode( ',', $r['impact'] ) ) ),
			'assignee_id'    => (int) $r['assignee_id'],
			'assignee'       => $r['assignee_id'] ? Findings::user_name( (int) $r['assignee_id'] ) : '',
			'incident_id'    => (int) $r['incident_id'],
			'finding_ids'    => array_map( 'intval', Db::decode( $r['finding_ids'] ) ?? [] ),
			'waived'         => Db::decode( $r['waived'] ),
			'confirmed'      => Db::decode( $r['confirmed'] ) ?? [],
			'unread'         => (int) $r['unread'],
			'due_at'         => $due ?: null,
			'late'           => $due && $due < time() && 'closed' !== $r['status'],
			'remind'         => (int) $r['remind'],
			'created_by'     => Findings::user_name( (int) $r['created_by'] ),
			'creator_id'     => (int) $r['created_by'],
			'created_at'     => (int) $r['created_at'],
			'updated_at'     => (int) $r['updated_at'],
			'closed_at'      => (int) $r['closed_at'] ?: null,
			'raw'            => $r,
		];
	}

	public static function missing(): \WP_Error {
		return new \WP_Error( 'alastor_not_found', __( 'This entry does not exist.', 'alastor' ), [ 'status' => 404 ] );
	}

	public static function closed(): \WP_Error {
		return new \WP_Error( 'alastor_closed', __( 'This ticket is closed. Open it again first.', 'alastor' ), [ 'status' => 409 ] );
	}

	public static function invalid( string $field, string $text ): \WP_Error {
		return new \WP_Error( 'alastor_invalid', $text, [ 'status' => 400, 'fields' => [ $field => $text ] ] );
	}
}
