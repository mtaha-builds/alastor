<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\IncidentDesk;

use Alastor\Core\Cli;
use Alastor\Core\Findings;
use Alastor\Core\Plugin;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * From "I think I am hacked" to a dated list of checks that passed: tickets,
 * a helper of the owner's choice, a record before the clean-up, and a statement.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'desk';
	}

	public function label(): string {
		return __( 'Incident desk', 'alastor' );
	}

	public function defaults(): array {
		return [ 'hold' => true, 'mail_people' => true, 'mail_seal' => true, 'invite_days' => 3 ];
	}

	public function sanitize( array $in, array $old ): array {
		$in                = Settings::coerce( $in, $this->defaults() );
		$in['invite_days'] = max( 1, min( Invites::MAX_DAYS, $in['invite_days'] ) );
		return $in;
	}

	public function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_desk_tickets (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  title varchar(190) NOT NULL DEFAULT '',
  kind varchar(10) NOT NULL DEFAULT 'other',
  status varchar(10) NOT NULL DEFAULT 'open',
  outcome varchar(20) NOT NULL DEFAULT '',
  priority tinyint(1) unsigned NOT NULL DEFAULT 1,
  priority_own tinyint(1) unsigned NOT NULL DEFAULT 0,
  impact varchar(190) NOT NULL DEFAULT '',
  assignee_id bigint(20) unsigned NOT NULL DEFAULT 0,
  incident_id bigint(20) unsigned NOT NULL DEFAULT 0,
  finding_ids text NULL,
  waived text NULL,
  confirmed text NULL,
  unread int(10) unsigned NOT NULL DEFAULT 0,
  due_at bigint(20) unsigned NOT NULL DEFAULT 0,
  remind int(10) NOT NULL DEFAULT -1,
  reminded_at bigint(20) unsigned NOT NULL DEFAULT 0,
  created_by bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  updated_at bigint(20) unsigned NOT NULL DEFAULT 0,
  closed_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY status (status),
  KEY incident_id (incident_id)
) $charset;",
			"CREATE TABLE {$prefix}alastor_desk_tasks (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  ticket_id bigint(20) unsigned NOT NULL DEFAULT 0,
  title varchar(255) NOT NULL DEFAULT '',
  due_at bigint(20) unsigned NOT NULL DEFAULT 0,
  reminded_at bigint(20) unsigned NOT NULL DEFAULT 0,
  done_at bigint(20) unsigned NOT NULL DEFAULT 0,
  done_by bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY ticket_id (ticket_id)
) $charset;",
			"CREATE TABLE {$prefix}alastor_desk_history (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  ticket_id bigint(20) unsigned NOT NULL DEFAULT 0,
  invite_id bigint(20) unsigned NOT NULL DEFAULT 0,
  kind varchar(12) NOT NULL DEFAULT 'note',
  title varchar(255) NOT NULL DEFAULT '',
  detail text NULL,
  data text NULL,
  actor_id bigint(20) unsigned NOT NULL DEFAULT 0,
  actor_name varchar(100) NOT NULL DEFAULT '',
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY ticket_id (ticket_id),
  KEY invite_id (invite_id)
) $charset;",
			"CREATE TABLE {$prefix}alastor_desk_invites (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  ticket_id bigint(20) unsigned NOT NULL DEFAULT 0,
  state varchar(10) NOT NULL DEFAULT 'draft',
  name varchar(100) NOT NULL DEFAULT '',
  email varchar(190) NOT NULL DEFAULT '',
  may_answer tinyint(1) unsigned NOT NULL DEFAULT 1,
  days int(10) unsigned NOT NULL DEFAULT 3,
  token_hash char(64) NOT NULL DEFAULT '',
  code_hash char(64) NOT NULL DEFAULT '',
  tries int(10) unsigned NOT NULL DEFAULT 0,
  session_hash char(64) NOT NULL DEFAULT '',
  session_until bigint(20) unsigned NOT NULL DEFAULT 0,
  case_html longtext NULL,
  case_sha256 varchar(64) NOT NULL DEFAULT '',
  case_parts text NULL,
  visits int(10) unsigned NOT NULL DEFAULT 0,
  answers int(10) unsigned NOT NULL DEFAULT 0,
  last_visit bigint(20) unsigned NOT NULL DEFAULT 0,
  created_by bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  expires_at bigint(20) unsigned NOT NULL DEFAULT 0,
  ended_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY ticket_id (ticket_id),
  KEY state (state)
) $charset;",
			"CREATE TABLE {$prefix}alastor_desk_records (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  ticket_id bigint(20) unsigned NOT NULL DEFAULT 0,
  kind varchar(10) NOT NULL DEFAULT 'before',
  state varchar(10) NOT NULL DEFAULT 'making',
  job_id bigint(20) unsigned NOT NULL DEFAULT 0,
  facts longtext NULL,
  summary text NULL,
  files bigint(20) unsigned NOT NULL DEFAULT 0,
  digest char(64) NOT NULL DEFAULT '',
  fingerprint char(64) NOT NULL DEFAULT '',
  seal char(64) NOT NULL DEFAULT '',
  created_by bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  finished_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY ticket_id (ticket_id)
) $charset;",
			"CREATE TABLE {$prefix}alastor_desk_files (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  record_id bigint(20) unsigned NOT NULL DEFAULT 0,
  path_hash char(40) NOT NULL DEFAULT '',
  path text NULL,
  sha256 varchar(64) NOT NULL DEFAULT '',
  size bigint(20) unsigned NOT NULL DEFAULT 0,
  mtime bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY record_path (record_id,path_hash)
) $charset;",
			"CREATE TABLE {$prefix}alastor_desk_statements (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  ticket_id bigint(20) unsigned NOT NULL DEFAULT 0,
  outcome varchar(12) NOT NULL DEFAULT 'open',
  data longtext NULL,
  sha256 char(64) NOT NULL DEFAULT '',
  seal char(64) NOT NULL DEFAULT '',
  created_by bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY ticket_id (ticket_id)
) $charset;",
		];
	}

	public function boot(): void {
		HelperPage::hooks();
		Gate::hooks();
		add_action( 'init', [ $this, 'action' ] );
		add_action( 'deleted_user', [ Tickets::class, 'forget_person' ] );
		add_action( 'alastor_job_finished', [ Records::class, 'job_ended' ] );
		add_filter( 'alastor_incident_timeline', [ $this, 'timeline' ], 10, 4 );
	}

	/** "Open a ticket" on the page of every finding. */
	public function action(): void {
		Findings::register_action( Gate::OWN_ACTION, [
			'label'       => static fn() => __( 'Open a ticket', 'alastor' ),
			'description' => static fn() => __( 'Puts the finding into a new ticket of the incident desk, with a person in charge, tasks and a history.', 'alastor' ),
			'danger'      => false,
			'types'       => Findings::OBJECTS,
			'preview'     => static fn( array $f ) => [
				'summary'    => __( 'A new ticket is opened. Nothing on the site is changed.', 'alastor' ),
				'changes'    => [ [ 'label' => __( 'Finding in the ticket', 'alastor' ), 'detail' => $f['title'] ] ],
				'reversible' => true,
				'undo'       => __( 'You can close and delete the ticket.', 'alastor' ),
			],
			'run'         => static function ( array $f ): array|\WP_Error {
				$id = Tickets::create( [ 'finding_ids' => [ $f['id'] ], 'kind' => 'finding' ] );
				/* translators: %d: ticket number. */
				return is_wp_error( $id ) ? $id : [ 'ok' => true, 'message' => sprintf( __( 'Ticket %d is open. You find it in the incident desk.', 'alastor' ), $id ), 'ticket_id' => $id ];
			},
		] );
	}

	/** Steps of a ticket also appear in the timeline of its incident. */
	public function timeline( array $items, array $incident, int $from, int $to ): array {
		$ticket = Tickets::of_incident( (int) $incident['id'], true );
		foreach ( $ticket ? History::of( $ticket, [ 'record', 'statement', 'invite', 'answer' ] ) : [] as $h ) {
			if ( $h['created_at'] >= $from && $h['created_at'] <= $to ) {
				$items[] = [ 'id' => 'd' . $h['id'], 'time' => $h['created_at'], 'source' => 'action', 'tone' => 'neutral', 'title' => $h['title'], 'detail' => '', 'actor' => $h['actor'], 'to' => '/desk/' . $ticket, 'certain' => true ];
			}
		}
		return $items;
	}

	public function routes( Rest $r ): void {
		Routes::register( $r );
	}

	public function jobs(): array {
		return [ new RecordJob() ];
	}

	public function cron(): array {
		return [ 'alastor_desk_tick' => [ 'interval' => 'alastor_15min', 'callback' => [ self::class, 'tick' ] ] ];
	}

	/** Reminders, ended invitations and priorities. */
	public static function tick(): void {
		Invites::expire();
		Invites::forget_addresses();
		Reminders::send_due();
		foreach ( Tickets::open_ids() as $id ) {
			Tickets::refresh_priority( $id );
		}
	}

	public function overview(): array {
		$n = Tickets::counts();
		if ( ! $n['open'] ) {
			return [];
		}
		$out = [ 'back' => [ [
			'label'  => __( 'Open tickets', 'alastor' ),
			'value'  => $n['open'],
			/* translators: %d: number of tickets. */
			'detail' => $n['late'] ? sprintf( _n( '%d is past its due time', '%d are past their due time', $n['late'], 'alastor' ), $n['late'] ) : __( 'None is past its due time', 'alastor' ),
			'link'   => '#/desk',
		] ] ];
		if ( $n['unread'] ) {
			$out['next'][] = [ 'title' => __( 'Read the answer of your helper', 'alastor' ), 'why' => $n['unread_title'], 'link' => '#/desk/' . $n['unread_id'], 'priority' => 1 ];
		}
		if ( $n['hacked_id'] ) {
			$out['state']  = [ 'level' => 'attention', 'text' => __( 'A ticket for a hacked site is open.', 'alastor' ), 'checked_at' => time() ];
			$out['next'][] = [ 'title' => __( 'Continue the ticket for the hacked site', 'alastor' ), 'why' => $n['hacked_title'], 'link' => '#/desk/' . $n['hacked_id'], 'priority' => 2 ];
		}
		return $out;
	}

	public function commands(): array {
		return [ 'tickets' => [ self::class, 'cli' ] ];
	}

	/** wp alastor tickets list|record <ticket> [--kind=before|after]|checks <ticket> */
	public static function cli( array $args, array $assoc ): void {
		$verb = $args[0] ?? 'list';
		$id   = (int) ( $args[1] ?? 0 );
		if ( 'record' === $verb ) {
			$rec = Records::start( $id, 'after' === ( $assoc['kind'] ?? '' ) ? 'after' : 'before', false );
			if ( is_wp_error( $rec ) ) {
				Cli::error( $rec->get_error_message() );
				return;
			}
			\Alastor\Core\Jobs::run_to_end( Records::get( $rec )['job_id'] );
			$row = Records::get( $rec );
			'ready' === $row['state'] ? Cli::success( "Record $rec: {$row['files']} files. SHA-256 {$row['fingerprint']}" ) : Cli::error( 'The record was not finished.' );
		} elseif ( 'checks' === $verb ) {
			$c = Checks::of( $id );
			if ( is_wp_error( $c ) ) {
				Cli::error( $c->get_error_message() );
				return;
			}
			Cli::table( array_map( static fn( $x ) => [ 'check' => $x['label'], 'result' => $x['state'], 'needed' => $x['required'] ? 'yes' : 'no', 'detail' => $x['text'] ], $c['items'] ), [ 'check', 'result', 'needed', 'detail' ], $assoc );
		} else {
			Cli::table( Tickets::list( [ 'per_page' => 200 ] )['items'], [ 'id', 'status', 'priority', 'assignee', 'title' ], $assoc );
		}
	}

	public function privacy(): array {
		$here = __( 'Database of this site', 'alastor' );
		$gone = __( 'Until you delete the ticket', 'alastor' );
		return [
			[ 'data' => __( 'Tickets: titles, notes, tasks, due times and the names of the people who worked on them', 'alastor' ), 'purpose' => __( 'To show what is to be done and what was done', 'alastor' ), 'stored' => $here, 'retention' => $gone, 'leaves_site' => false ],
			[ 'data' => __( 'Records before and after a clean-up: file names and hashes, accounts that can write with their email addresses, plugins, tasks, tables, some settings, and keyed fingerprints of passwords and keys that show only whether they changed', 'alastor' ), 'purpose' => __( 'To compare the site before and after', 'alastor' ), 'stored' => $here, 'retention' => $gone, 'leaves_site' => false ],
			[ 'data' => __( 'Statements: checks, results, accounts of the people who confirmed something, and your note', 'alastor' ), 'purpose' => __( 'To show what was checked and when', 'alastor' ), 'stored' => $here, 'retention' => $gone, 'leaves_site' => false ],
			[ 'data' => __( 'Helper: name, email address, answers, and for every visit the time, the IP address and the browser', 'alastor' ), 'purpose' => __( 'To show who read the case file', 'alastor' ), 'stored' => $here, 'retention' => __( 'IP address and browser 90 days, the rest until you delete the ticket. The activity log also keeps the IP address of each sign-in and answer, without the name, for as long as you set there.', 'alastor' ), 'leaves_site' => false ],
			[ 'data' => __( 'Case file that you share with a helper', 'alastor' ), 'purpose' => __( 'The helper can read it on this site with a link and a code', 'alastor' ), 'stored' => $here, 'retention' => __( 'Deleted when the invitation ends, 14 days at most. If ALASTOR is switched off at that moment, it is deleted when ALASTOR runs again.', 'alastor' ), 'leaves_site' => true ],
			[ 'data' => __( 'Emails: reminders, messages, answers, invitations, the fingerprint of a record and, only if you send it, a copy of the case file', 'alastor' ), 'purpose' => __( 'To tell the person in charge and your helper', 'alastor' ), 'stored' => __( 'Your mail provider', 'alastor' ), 'retention' => __( 'Set by your mail provider', 'alastor' ), 'leaves_site' => true ],
		];
	}
}
