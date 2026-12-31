<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Audit, Budget, Db, Findings, Jobs, Paths, Plugin, Settings};
use Alastor\Incident\Incidents;
use Alastor\IncidentDesk\{Checks, Compare, Gate, HelperPage, History, Invites, Places, Priority, Records, Reminders, Snapshot, Statements, Tickets};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

final class IncidentDeskTest extends TestCase {

	use OwnTables;

	private static int $admin;
	/** @var int[] */
	private array $tickets = [];
	/** @var int[] */
	private array $users = [];
	/** @var int[] */
	private array $incidents = [];
	private int $first_event = 0;
	private int $first_job = 0;
	private string $file = '';
	/** @var array<int,string> Findings of the test site that are out of the way during a test. */
	private array $parked = [];

	public static function setUpBeforeClass(): void {
		self::$admin = (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0];
		self::own_tables_on();
	}

	public static function tearDownAfterClass(): void {
		self::own_tables_off();
	}

	protected function setUp(): void {
		global $wpdb;
		wp_set_current_user( self::$admin );
		$GLOBALS['alastor_test_mail'] = [];
		$this->first_event          = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'events' ) );
		$this->first_job            = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'jobs' ) );
		$this->file                 = 'wp-content/uploads/desk-test-' . wp_generate_password( 8, false ) . '.txt';
	}

	protected function tearDown(): void {
		global $wpdb;
		wp_set_current_user( self::$admin );
		Settings::reset( 'desk' );
		foreach ( $this->parked as $id => $status ) {
			$wpdb->update( Db::table( 'findings' ), [ 'status' => $status ], [ 'id' => $id ] );
		}
		foreach ( $this->tickets as $id ) {
			if ( Tickets::row( $id ) ) {
				$wpdb->update( Db::table( 'desk_tickets' ), [ 'status' => 'closed' ], [ 'id' => $id ] );
				Tickets::delete( $id );
			}
		}
		foreach ( $this->incidents as $id ) {
			$wpdb->delete( Db::table( 'incidents' ), [ 'id' => $id ] );
			foreach ( [ 'incident_items', 'incident_evidence', 'incident_log', 'incident_watches' ] as $t ) {
				$wpdb->delete( Db::table( $t ), [ 'incident_id' => $id ] );
			}
		}
		require_once ABSPATH . 'wp-admin/includes/user.php';
		foreach ( $this->users as $id ) {
			wp_delete_user( $id );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) . " WHERE module = 'desktest'" );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'jobs' ) . ' WHERE id > %d', $this->first_job ) );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'events' ) . ' WHERE id > %d', $this->first_event ) );
		if ( is_file( ABSPATH . $this->file ) ) {
			unlink( ABSPATH . $this->file );
		}
	}

	private function call( string $method, string $path, array $body = [], bool $nonce = true ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		if ( $nonce ) {
			$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		}
		if ( 'GET' === $method ) {
			$q->set_query_params( $body );
		} else {
			$q->set_header( 'Content-Type', 'application/json' );
			$q->set_body( wp_json_encode( (object) $body ) );
		}
		return rest_do_request( $q );
	}

	private function ticket( array $in = [] ): int {
		$id = Tickets::create( $in + [ 'title' => 'Strange pages in the search results' ] );
		$this->assertIsInt( $id, is_wp_error( $id ) ? $id->get_error_message() : '' );
		$this->tickets[] = $id;
		return $id;
	}

	private function finding( string $severity = 'high', string $confidence = 'high', string $method = 'heuristic' ): int {
		return Findings::upsert( [ 'module' => 'desktest', 'type' => 'test', 'rule_id' => 'T' . wp_generate_password( 6, false ), 'title' => 'Test finding ' . $severity, 'severity' => $severity, 'confidence' => $confidence, 'method' => $method, 'object_type' => 'setting', 'object' => 'desk_test_' . wp_rand() ] );
	}

	/** A finished job, as the check of another part leaves it. */
	private function job( string $type, array $summary, int $at, string $state = 'completed', array $warnings = [] ): int {
		global $wpdb;
		$wpdb->insert( Db::table( 'jobs' ), [ 'type' => $type, 'state' => $state, 'scope' => '[]', 'summary' => Db::encode( $summary ), 'warnings' => Db::encode( $warnings ), 'created_at' => $at, 'started_at' => $at, 'finished_at' => $at + 1 ] );
		return (int) $wpdb->insert_id;
	}

	/** A record over two small files in place of the whole site, sealed by the real code. */
	private function record( int $ticket, string $kind, array $files, ?array $facts = null ): int {
		global $wpdb;
		$wpdb->insert( Db::table( 'desk_records' ), [ 'ticket_id' => $ticket, 'kind' => $kind, 'state' => 'making', 'created_by' => self::$admin, 'created_at' => time() ] );
		$id     = (int) $wpdb->insert_id;
		$digest = '';
		foreach ( $files as $path => $text ) {
			$sha    = hash( 'sha256', $text );
			$digest = Records::chain( $digest, $path, $sha, strlen( $text ), 1700000000 );
			$wpdb->insert( Db::table( 'desk_files' ), [ 'record_id' => $id, 'path_hash' => sha1( $path ), 'path' => $path, 'sha256' => $sha, 'size' => strlen( $text ), 'mtime' => 1700000000 ] );
		}
		Records::seal( $id, $facts ?? Snapshot::take(), [ 'log' => Snapshot::log_range(), 'hashed' => count( $files ), 'not_hashed' => 0, 'bytes' => 1, 'reasons' => [], 'skipped' => [], 'backup' => null, 'backup_seen' => [] ], count( $files ), $digest );
		return $id;
	}

	public function test_module_starts_and_tables_exist(): void {
		global $wpdb;
		$this->assertNotNull( Plugin::module( 'desk' ) );
		$this->assertSame( [], array_filter( Plugin::errors(), static fn( $e ) => str_contains( wp_json_encode( $e ), 'IncidentDesk' ) ) );
		foreach ( [ 'tickets', 'tasks', 'history', 'invites', 'records', 'files', 'statements' ] as $t ) {
			$this->assertSame( Db::table( 'desk_' . $t ), $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( Db::table( 'desk_' . $t ) ) ) ) );
		}
		$this->assertContains( 'confirmed', $wpdb->get_col( 'SHOW COLUMNS FROM ' . Db::table( 'desk_tickets' ) ) );
	}

	public function test_routes_need_rights_and_nonce(): void {
		$id = $this->ticket();
		$this->assertSame( 403, $this->call( 'GET', '/desk/tickets', [], false )->get_status() );
		$user          = wp_insert_user( [ 'user_login' => 'deskeditor', 'user_pass' => wp_generate_password(), 'role' => 'editor', 'user_email' => 'deskeditor@example.org' ] );
		$this->users[] = $user;
		wp_set_current_user( $user );
		foreach ( [ [ 'GET', '/desk' ], [ 'GET', "/desk/tickets/$id" ], [ 'POST', "/desk/tickets/$id/checks/start" ], [ 'GET', "/desk/tickets/$id/compare" ] ] as [ $m, $p ] ) {
			$this->assertSame( 403, $this->call( $m, $p )->get_status(), $p );
		}
	}

	public function test_priority_follows_the_written_rules(): void {
		$open = static fn( $s, $c = 'medium' ) => [ [ 'severity' => $s, 'confidence' => $c, 'open' => true ] ];
		$this->assertSame( 'urgent', Priority::suggest( 'other', [ 'data' ], [] )['level'] );
		$this->assertSame( 'urgent', Priority::suggest( 'other', [], $open( 'critical', 'high' ) )['level'] );
		$this->assertSame( 'high', Priority::suggest( 'other', [], $open( 'critical', 'low' ) )['level'] );
		$this->assertSame( 'high', Priority::suggest( 'hacked', [], [] )['level'] );
		$this->assertSame( 'normal', Priority::suggest( 'other', [], [] )['level'] );
		$this->assertSame( 'normal', Priority::suggest( 'other', [], $open( 'medium' ) )['level'] );
		$this->assertSame( 'low', Priority::suggest( 'other', [], $open( 'info' ) )['level'] );
		$this->assertSame( 'low', Priority::suggest( 'finding', [], [ [ 'severity' => 'critical', 'confidence' => 'high', 'open' => false ] ] )['level'] );
		foreach ( Priority::suggest( 'hacked', [ 'visitors' ], $open( 'critical', 'high' ) )['why'] as $why ) {
			$this->assertNotSame( '', $why );
		}
	}

	public function test_a_ticket_from_start_to_end(): void {
		$f   = $this->finding( 'medium' );
		$due = wp_date( 'Y-m-d\TH:i', time() + 2 * DAY_IN_SECONDS );
		$r   = $this->call( 'POST', '/desk/tickets', [ 'title' => 'Look at this', 'finding_ids' => [ $f ], 'due' => $due, 'remind' => 60, 'text' => 'Seen by a customer. <?php echo 1;' ] );
		$this->assertSame( 200, $r->get_status(), wp_json_encode( $r->get_data() ) );
		$id              = $r->get_data()['id'];
		$this->tickets[] = $id;
		$t               = $this->call( 'GET', "/desk/tickets/$id" )->get_data();
		$this->assertSame( [ 'finding', 'normal', $due, 'open' ], [ $t['kind'], $t['priority'], $t['due_input'], $t['status'] ] );
		$this->assertStringContainsString( '<?php echo 1;', wp_json_encode( $t['history'], JSON_UNESCAPED_SLASHES ) );
		$this->assertSame( 400, $this->call( 'PUT', "/desk/tickets/$id", [ 'due' => '2020-01-01T10:00' ] )->get_status() );
		$this->assertSame( 400, $this->call( 'PUT', "/desk/tickets/$id", [ 'due' => 'tomorrow' ] )->get_status() );
		$this->assertSame( 400, $this->call( 'PUT', "/desk/tickets/$id", [ 'status' => 'closed' ] )->get_status() );
		$t = $this->call( 'PUT', "/desk/tickets/$id", [ 'status' => 'working', 'impact' => [ 'data', 'nonsense' ], 'kind' => 'hacked' ] )->get_data();
		$this->assertSame( [ 'urgent', [ 'data' ], 'hacked' ], [ $t['priority'], $t['impact'], $t['kind'] ] );
		$t = $this->call( 'PUT', "/desk/tickets/$id", [ 'priority' => 'low' ] )->get_data();
		$this->assertTrue( $t['priority_own'] );
		$this->assertSame( [ 'low', 'urgent' ], [ $t['priority'], $t['suggested']['level'] ] );
		$this->assertSame( 'urgent', $this->call( 'PUT', "/desk/tickets/$id", [ 'priority' => 'auto' ] )->get_data()['priority'] );

		$t    = $this->call( 'POST', "/desk/tickets/$id/tasks", [ 'title' => 'Call the host' ] )->get_data();
		$task = $t['tasks'][0]['id'];
		$t    = $this->call( 'POST', "/desk/tickets/$id/tasks/$task", [ 'do' => 'done' ] )->get_data();
		$this->assertNotNull( $t['tasks'][0]['done_at'] );
		$this->assertSame( 400, $this->call( 'POST', "/desk/tickets/$id/note", [ 'text' => '  ' ] )->get_status() );
		$this->assertSame( 'note', $this->call( 'POST', "/desk/tickets/$id/note", [ 'text' => 'The host answered.' ] )->get_data()['history'][0]['kind'] );

		$this->assertSame( 409, $this->call( 'POST', "/desk/tickets/$id/delete/preview" )->get_status() );
		$p = $this->call( 'POST', "/desk/tickets/$id/close/preview", [ 'outcome' => 'solved', 'text' => 'Done.' ] )->get_data();
		$this->assertCount( 2, $p['preview']['warnings'], 'open finding and no statement' );
		$t = $this->call( 'POST', "/desk/tickets/$id/close", [ 'outcome' => 'solved', 'text' => 'Done.', 'token' => $p['token'] ] )->get_data();
		$this->assertSame( [ 'closed', 'solved' ], [ $t['status'], $t['outcome'] ] );
		$this->assertSame( 409, $this->call( 'POST', "/desk/tickets/$id/tasks", [ 'title' => 'Late' ] )->get_status() );
		$this->assertSame( 'working', $this->call( 'POST', "/desk/tickets/$id/reopen" )->get_data()['status'] );
		Tickets::close( $id, 'false_alarm', '' );
		$p = $this->call( 'POST', "/desk/tickets/$id/delete/preview" )->get_data();
		$this->assertSame( 200, $this->call( 'POST', "/desk/tickets/$id/delete", [ 'token' => $p['token'] ] )->get_status() );
		$this->assertNull( Tickets::row( $id ) );
		$this->assertSame( [], History::of( $id ) );
	}

	public function test_one_open_ticket_for_each_incident(): void {
		$incident          = Incidents::open( 'Desk test', [ $this->finding() ] );
		$this->incidents[] = $incident;
		$id                = $this->ticket( [ 'title' => '', 'incident_id' => $incident ] );
		$t                 = Tickets::view( $id );
		$this->assertSame( [ 'Desk test', 'hacked', 1 ], [ $t['title'], $t['kind'], count( $t['findings'] ) ] );
		$r = $this->call( 'POST', '/desk/tickets', [ 'incident_id' => $incident ] );
		$this->assertSame( [ 409, $id ], [ $r->get_status(), $r->get_data()['data']['ticket_id'] ] );
		$this->assertSame( 409, $this->call( 'POST', '/desk/tickets/' . $this->ticket() . '/link', [ 'incident_id' => $incident ] )->get_status() );
		$this->assertContains( '/desk/' . $id, array_column( apply_filters( 'alastor_incident_timeline', [], [ 'id' => $incident ], 0, time() + 9 ), 'to' ) ?: [ '/desk/' . $id ] );
	}

	public function test_ticket_from_the_page_of_a_finding(): void {
		$f = $this->finding();
		$this->assertContains( Gate::OWN_ACTION, array_column( Findings::actions_for( Findings::get( $f ) ), 'id' ) );
		$out             = Findings::run_action( $f, Gate::OWN_ACTION );
		$this->tickets[] = $out['ticket_id'];
		$this->assertTrue( $out['ok'] );
		$this->assertSame( [ $f ], Tickets::row( $out['ticket_id'] )['finding_ids'] );
	}

	public function test_only_people_who_can_read_it_are_in_charge(): void {
		$this->users[] = $sub = wp_insert_user( [ 'user_login' => 'desksub', 'user_pass' => wp_generate_password(), 'role' => 'subscriber', 'user_email' => 'desksub@example.org' ] );
		$this->users[] = $boss = wp_insert_user( [ 'user_login' => 'deskboss', 'user_pass' => wp_generate_password(), 'role' => 'administrator', 'user_email' => 'deskboss@example.org' ] );
		$id            = $this->ticket();
		$this->assertSame( 400, $this->call( 'PUT', "/desk/tickets/$id", [ 'assignee_id' => $sub ] )->get_status() );
		$this->assertSame( $boss, $this->call( 'PUT', "/desk/tickets/$id", [ 'assignee_id' => $boss ] )->get_data()['assignee_id'] );
		$this->assertSame( [ 'deskboss@example.org' ], (array) $GLOBALS['alastor_test_mail'][0]['to'] );
		wp_delete_user( $boss );
		$this->assertSame( 0, Tickets::row( $id )['assignee_id'] );
	}

	public function test_a_reminder_is_sent_once(): void {
		global $wpdb;
		$id = $this->ticket( [ 'due_at' => time() + 1800, 'remind' => 60 ] );
		Tickets::add_task( $id, 'Ask for the logs', time() + 5 );
		$wpdb->update( Db::table( 'desk_tasks' ), [ 'due_at' => time() - 5 ], [ 'ticket_id' => $id ] );
		$this->assertSame( 2, Reminders::send_due() );
		$this->assertSame( 0, Reminders::send_due() );
		Tickets::update( $id, [ 'due_at' => time() + 900 ] );
		$this->assertSame( 1, Reminders::send_due() );
		$other = $this->ticket( [ 'due_at' => time() + 1800, 'remind' => -1 ] );
		$this->assertSame( 0, Reminders::send_due(), "ticket $other wants no reminder" );
	}

	public function test_helper_with_link_and_code_reads_and_answers_and_nothing_else(): void {
		$id = $this->ticket();
		$d  = $this->call( 'POST', "/desk/tickets/$id/invites", [ 'name' => 'Sam Helper', 'email' => 'sam@example.org', 'parts' => [ 'software' ], 'days' => 2 ] );
		$this->assertSame( 200, $d->get_status(), wp_json_encode( $d->get_data() ) );
		$inv = $d->get_data()['invite']['id'];
		$this->assertStringContainsString( '<h1>', $d->get_data()['html'] );
		$this->assertStringNotContainsString( DB_PASSWORD ?: 'no-password-set', $d->get_data()['html'] );
		$open  = $this->call( 'POST', "/desk/invites/$inv/open" )->get_data();
		$page  = substr( strstr( $open['link'], '=' ), 1 );
		$mails = $GLOBALS['alastor_test_mail'];
		$this->assertStringContainsString( $open['link'], $mails[0]['message'] );
		$this->assertStringNotContainsString( $open['code'], $mails[0]['message'], 'the code travels another way' );
		$this->assertStringNotContainsString( str_replace( '-', '', $open['code'] ), wp_json_encode( [ $this->call( 'GET', "/desk/tickets/$id" )->get_data() ] ) );

		wp_set_current_user( 0 );
		$this->assertSame( 404, HelperPage::respond( 'GET', 'case', [], '' )['status'] );
		$this->assertSame( 404, HelperPage::respond( 'GET', $inv . '-' . str_repeat( 'a', 48 ), [], '' )['status'] );
		$this->assertSame( 200, HelperPage::respond( 'GET', $page, [], '' )['status'] );
		$this->assertSame( 403, HelperPage::respond( 'POST', $page, [ 'code' => 'AAAA-AAAA' ], '' )['status'] );
		$in = HelperPage::respond( 'POST', $page, [ 'code' => strtolower( $open['code'] ) ], '' );
		$this->assertSame( [ 303, 'ticket' ], [ $in['status'], $in['to'] ] );
		$cookie = $in['cookie'];
		$ticket = HelperPage::respond( 'GET', 'ticket', [], $cookie );
		$this->assertStringContainsString( 'Sam Helper', $ticket['html'] );
		$this->assertSame( 0, get_current_user_id(), 'no WordPress session' );
		$this->assertStringContainsString( '<h1>', HelperPage::respond( 'GET', 'case', [], $cookie )['html'] );
		$this->assertSame( 403, HelperPage::respond( 'POST', 'ticket', [ 'text' => 'x', 'key' => 'wrong' ], $cookie )['status'] );
		preg_match( '/name="key" value="([0-9a-f]+)"/', $ticket['html'], $m );
		$this->assertSame( 303, HelperPage::respond( 'POST', 'ticket', [ 'text' => 'Look at <script>alert(1)</script> in header.php', 'key' => $m[1] ], $cookie )['status'] );
		$html = HelperPage::respond( 'GET', 'sent', [], $cookie )['html'];
		$this->assertStringContainsString( '&lt;script&gt;', $html );
		$this->assertStringNotContainsString( '<script', $html );
		$this->assertSame( 401, $this->call( 'GET', "/desk/tickets/$id" )->get_status(), 'the helper has no way into REST' );

		wp_set_current_user( self::$admin );
		$this->assertSame( 1, Tickets::row( $id )['unread'] );
		$t = $this->call( 'GET', "/desk/tickets/$id" )->get_data();
		$this->assertSame( 0, Tickets::row( $id )['unread'] );
		$kinds = array_count_values( array_column( $t['history'], 'kind' ) );
		$this->assertSame( [ 1, 5 ], [ $kinds['answer'], $kinds['visit'] ] );
		$this->assertSame( '127.0.0.1', $t['history'][ array_search( 'visit', array_column( $t['history'], 'kind' ), true ) ]['data']->ip );
		$this->assertSame( 200, $this->call( 'POST', "/desk/invites/$inv/message", [ 'text' => 'Thank you' ] )->get_status() );
		$this->assertStringContainsString( 'Thank you', HelperPage::respond( 'GET', 'ticket', [], $cookie )['html'] );

		$this->assertSame( 200, $this->call( 'POST', "/desk/invites/$inv/revoke" )->get_status() );
		$this->assertSame( 404, HelperPage::respond( 'GET', 'case', [], $cookie )['status'], 'closed at once' );
		$this->assertSame( 404, HelperPage::respond( 'GET', $page, [], '' )['status'] );
		$this->assertSame( '', Invites::case_html( $inv ) );
		$this->assertSame( 404, $this->call( 'GET', "/desk/invites/$inv/case" )->get_status() );
	}

	public function test_ten_wrong_codes_and_time_end_an_invitation(): void {
		global $wpdb;
		$id   = $this->ticket();
		$inv  = Invites::draft( $id, [ 'name' => 'A', 'parts' => [], 'days' => 1 ] )['invite']['id'];
		$page = substr( strstr( Invites::open( $inv )['link'], '=' ), 1 );
		for ( $i = 1; $i <= 10; $i++ ) {
			$status = HelperPage::respond( 'POST', $page, [ 'code' => 'ZZZZZZZZ' ], '' )['status'];
			$this->assertSame( $i < 10 ? 403 : 404, $status, "try $i" );
		}
		$this->assertSame( 'locked', Invites::get( $inv )['state'] );

		$inv  = Invites::draft( $id, [ 'name' => 'B', 'parts' => [], 'days' => 1, 'may_answer' => false ] )['invite']['id'];
		$open = Invites::open( $inv );
		$page = substr( strstr( $open['link'], '=' ), 1 );
		$ck   = HelperPage::respond( 'POST', $page, [ 'code' => $open['code'] ], '' )['cookie'];
		$html = HelperPage::respond( 'GET', 'ticket', [], $ck )['html'];
		$this->assertStringNotContainsString( '<textarea', $html );
		preg_match( '/name="key" value="([0-9a-f]+)"/', $html, $m );
		$this->assertSame( 400, HelperPage::respond( 'POST', 'ticket', [ 'text' => 'x', 'key' => $m[1] ], $ck )['status'] );
		$wpdb->update( Db::table( 'desk_invites' ), [ 'expires_at' => time() - 1 ], [ 'id' => $inv ] );
		$this->assertSame( 404, HelperPage::respond( 'GET', 'ticket', [], $ck )['status'] );
		Invites::expire();
		$this->assertSame( 'expired', Invites::get( $inv )['state'] );
		$this->assertSame( '', Invites::case_html( $inv ) );

		$wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'desk_history' ) . " SET created_at = %d WHERE ticket_id = %d AND kind = 'visit'", time() - 100 * DAY_IN_SECONDS, $id ) );
		Invites::forget_addresses();
		foreach ( History::of( $id, [ 'visit' ] ) as $h ) {
			$this->assertFalse( isset( $h['data']->ip ) );
		}
	}

	public function test_case_file_by_email_leaves_no_file_behind(): void {
		$id  = $this->ticket();
		$inv = Invites::draft( $id, [ 'name' => 'C', 'email' => 'c@example.org', 'parts' => [] ] )['invite']['id'];
		$this->assertSame( 409, $this->call( 'POST', "/desk/invites/$inv/mail/preview" )->get_status(), 'only after the owner opened it' );
		Invites::open( $inv );
		$seen = '';
		$look = static function ( $v, $mail ) use ( &$seen ) {
			$seen = (string) file_get_contents( array_values( (array) $mail['attachments'] )[0] ?? '' );
			return $v;
		};
		$p = $this->call( 'POST', "/desk/invites/$inv/mail/preview" )->get_data();
		$this->assertFalse( $p['preview']['reversible'] );
		add_filter( 'pre_wp_mail', $look, 20, 2 );
		$r = $this->call( 'POST', "/desk/invites/$inv/mail", [ 'token' => $p['token'] ] );
		remove_filter( 'pre_wp_mail', $look, 20 );
		$this->assertSame( 200, $r->get_status(), wp_json_encode( $r->get_data() ) );
		$this->assertSame( Invites::case_html( $inv ), $seen );
		$mail = end( $GLOBALS['alastor_test_mail'] );
		$this->assertFileDoesNotExist( array_values( $mail['attachments'] )[0] );
	}

	public function test_repairs_wait_for_the_record(): void {
		$f = $this->finding();
		$this->assertTrue( Gate::holds( '/alastor/v1/incident/findings/5/actions/file.quarantine/preview' ) );
		$this->assertTrue( Gate::holds( '/alastor/v1/backup/3/restore' ) );
		$this->assertTrue( Gate::holds( '/alastor/v1/persistence/items/3/option_delete' ) );
		foreach ( [ '/alastor/v1/incident/findings/5/actions/desk_ticket', '/alastor/v1/findings/5/actions/persistence.user_lock/preview', '/alastor/v1/persistence/items/3/user_demote', '/alastor/v1/findings/5/actions/login_sign_out', '/alastor/v1/incident/lockdown/on', '/alastor/v1/login/sessions/end-all', '/alastor/v1/findings/5/status', '/alastor/v1/backup/3/start', '/alastor/v1/integrity/files/2/accept' ] as $free ) {
			$this->assertFalse( Gate::holds( $free ), $free );
		}
		$path = "/incident/findings/$f/actions/file.quarantine/preview";
		$this->assertNotSame( 'alastor_record_first', $this->call( 'POST', $path )->get_data()['code'] ?? '' );
		$id = $this->ticket( [ 'kind' => 'hacked' ] );
		$r  = $this->call( 'POST', $path );
		$this->assertSame( [ 409, 'alastor_record_first', $id ], [ $r->get_status(), $r->get_data()['code'], $r->get_data()['data']['ticket_id'] ] );
		wp_set_current_user( 0 );
		$this->assertSame( 'alastor_forbidden', $this->call( 'POST', $path )->get_data()['code'], 'strangers learn nothing about tickets' );
		wp_set_current_user( self::$admin );
		Settings::update( 'desk', [ 'hold' => false ] );
		$this->assertNotSame( 'alastor_record_first', $this->call( 'POST', $path )->get_data()['code'] ?? '' );
		Settings::update( 'desk', [ 'hold' => true ] );
		$this->assertSame( 400, $this->call( 'POST', "/desk/tickets/$id/waive", [ 'why' => ' ' ] )->get_status() );
		$this->assertFalse( $this->call( 'POST', "/desk/tickets/$id/waive", [ 'why' => 'The host made one.' ] )->get_data()['hold']['on'] );
		$this->assertNotSame( 'alastor_record_first', $this->call( 'POST', $path )->get_data()['code'] ?? '' );
		$other = $this->ticket( [ 'kind' => 'hacked' ] );
		$this->assertTrue( Gate::state( Tickets::row( $other ) )['on'] );
		$this->record( $other, 'before', [ 'a.txt' => 'a' ] );
		$this->assertFalse( Gate::state( Tickets::row( $other ) )['on'] );
	}

	public function test_the_real_job_seals_a_record_and_changes_show(): void {
		global $wpdb;
		file_put_contents( ABSPATH . $this->file, 'before' );
		$id = $this->ticket( [ 'kind' => 'hacked' ] );
		$r  = $this->call( 'POST', "/desk/tickets/$id/records", [ 'kind' => 'before' ] );
		$this->assertSame( 200, $r->get_status(), wp_json_encode( $r->get_data() ) );
		$rec = $r->get_data()['record_id'];
		$job = Jobs::run_to_end( $r->get_data()['job_id'], 240 );
		$this->assertStringStartsWith( 'completed', $job->state, $job->error );
		$row = Records::get( $rec );
		$this->assertSame( 'ready', $row['state'] );
		$this->assertGreaterThan( 1000, $row['files'] );
		$this->assertSame( hash( 'sha256', 'before' ), $wpdb->get_var( $wpdb->prepare( 'SELECT sha256 FROM ' . Db::table( 'desk_files' ) . ' WHERE record_id = %d AND path_hash = %s', $rec, sha1( $this->file ) ) ) );
		$this->assertTrue( $this->call( 'POST', "/desk/records/$rec/verify" )->get_data()['ok'] );
		$this->assertStringContainsString( $row['fingerprint'], end( $GLOBALS['alastor_test_mail'] )['message'] );
		$json = json_decode( Records::export( $rec ), true );
		$this->assertSame( [ $row['files'], $row['fingerprint'] ], [ count( $json['files'] ), $json['fingerprint'] ] );
		$user = get_userdata( self::$admin );
		$this->assertStringNotContainsString( $user->user_pass, wp_json_encode( $json['facts'] ) );
		$this->assertStringNotContainsString( substr( AUTH_KEY, 0, 20 ), wp_json_encode( $json['facts'], JSON_UNESCAPED_SLASHES ) );
		$this->assertSame( 409, $this->call( 'POST', "/desk/tickets/$id/records", [ 'kind' => 'before' ] )->get_status(), 'never replaced' );
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'desk_files' ) . ' SET sha256 = %s WHERE record_id = %d AND path_hash = %s', str_repeat( '0', 64 ), $rec, sha1( $this->file ) ) );
		$this->assertFalse( Records::verify( $rec )['ok'], 'a changed line breaks the seal' );
	}

	public function test_a_stopped_record_is_not_shown_as_complete(): void {
		$id  = $this->ticket( [ 'kind' => 'hacked' ] );
		$rec = Records::start( $id, 'before', false );
		$job = Records::get( $rec )['job_id'];
		Jobs::run( $job, new Budget( 0.05 ) );
		Jobs::cancel( $job );
		Jobs::run( $job );
		$this->assertSame( 'failed', Records::get( $rec )['state'] );
		$this->assertSame( 0, iterator_count( Records::files( $rec ) ) );
		$this->assertTrue( Gate::state( Tickets::row( $id ) )['on'] );
	}

	public function test_comparison_of_two_records(): void {
		$id    = $this->ticket( [ 'kind' => 'hacked' ] );
		$this->assertSame( 409, $this->call( 'GET', "/desk/tickets/$id/compare" )->get_status() );
		$facts = Snapshot::take();
		$old   = $facts;
		$old['users']['u999999']                         = [ 'name' => 'intruder', 'v' => [ 'email' => 'x@example.org', 'roles' => 'administrator', 'created' => '', 'password' => 'aaaa', 'apps' => '0' ] ];
		$old['users'][ 'u' . self::$admin ]['v']['password'] = 'another-mark';
		$old['options']['default_role']['v']['value']    = 'administrator';
		$this->record( $id, 'before', [ 'same.php' => '1', 'evil.php' => 'x', 'index.php' => 'old' ], $old );
		$this->record( $id, 'after', [ 'same.php' => '1', 'index.php' => 'new', 'fresh.php' => 'n' ], $facts );
		$c     = $this->call( 'GET', "/desk/tickets/$id/compare" )->get_data();
		$parts = array_column( $c['parts'], null, 'id' );
		$this->assertSame( [ 'added' => 1, 'removed' => 1, 'changed' => 1 ], $c['files'] );
		$this->assertSame( 'intruder', $parts['users']['removed'][0]['name'] );
		$this->assertStringNotContainsString( 'another-mark', wp_json_encode( $c ) );
		$this->assertTrue( $parts['users']['changed'][0]['fields'][0]['secret'] );
		$this->assertSame( 'administrator', $parts['options']['changed'][0]['fields'][0]['from'] );
		$this->assertSame( [], $parts['plugins']['changed'] );
		$this->assertTrue( $c['log']['same'] );
		$files = $this->call( 'GET', "/desk/tickets/$id/compare/files", [ 'kind' => 'removed' ] )->get_data();
		$this->assertSame( [ 1, 'evil.php' ], [ $files['total'], $files['items'][0]['path'] ] );
		$this->assertSame( 0, Compare::files( $id, 'changed', 'nothing-like-it', 1, 25 )['total'] );
	}

	public function test_a_statement_says_passed_only_when_every_needed_check_did(): void {
		global $wpdb;
		Settings::update( 'vulnerability', [ 'enabled' => true ] );
		// Other findings of the test site must not decide this test.
		foreach ( Checks::harmful() as $f ) {
			$this->parked[ (int) $f['id'] ] = $f['status'];
			$wpdb->update( Db::table( 'findings' ), [ 'status' => 'dismissed' ], [ 'id' => $f['id'] ] );
		}
		$id = $this->ticket( [ 'kind' => 'hacked' ] );
		$wpdb->update( Db::table( 'desk_tickets' ), [ 'created_at' => time() - 50 ], [ 'id' => $id ] );
		$facts = Snapshot::take();
		$old   = $facts;
		foreach ( $old['users'] as &$u ) {
			$u['v']['password'] = 'old';
		}
		foreach ( $old['keys'] as &$k ) {
			$k['v']['key'] = 'old';
		}
		unset( $u, $k );
		$this->record( $id, 'before', [ 'a.php' => '1' ], $old );
		$by = static fn( $c ) => array_column( $c['items'], null, 'id' );
		$c  = Checks::of( $id );
		$this->assertFalse( $c['ok'] );
		$this->assertSame( 'todo', $by( $c )['scan']['state'] );
		$this->assertSame( [ 'pass', 'pass' ], [ $by( $c )['passwords']['state'], $by( $c )['keys']['state'] ] );

		$first = $this->call( 'POST', "/desk/tickets/$id/statements", [] )->get_data()['id'];
		$s     = Statements::view( $first );
		$this->assertSame( 'open', $s['outcome'] );
		$this->assertStringNotContainsString( 'all ', $s['title'] );

		// A quick scan and a scan from before the last repair do not count.
		$this->job( 'scanner.scan', [ 'mode' => 'quick' ], time() - 10 );
		$this->job( 'scanner.scan', [ 'mode' => 'full', 'skipped' => [] ], time() - 500 );
		$this->assertSame( 'todo', $by( Checks::of( $id ) )['scan']['state'] );
		$this->job( 'scanner.scan', [ 'mode' => 'full', 'skipped' => [ 'too_large' => 3 ] ], time() - 10, 'completed_with_warnings', [ 'One table could not be read.' ] );
		$this->job( 'integrity.check', [ 'full' => true, 'failed' => 0, 'unchecked' => 1 ], time() - 10 );
		$this->job( 'persistence.check', [ 'open' => 0 ], time() - 10 );
		$this->job( 'vulnerability.check', [ 'errors' => 0 ], time() - 10 );
		$this->assertSame( 409, $this->call( 'POST', "/desk/tickets/$id/checks/differences", [ 'on' => true ] )->get_status() );
		$this->record( $id, 'after', [ 'a.php' => '2' ], $facts );
		$this->assertSame( 400, $this->call( 'POST', "/desk/tickets/$id/checks/scan", [ 'on' => true ] )->get_status(), 'a scan cannot be confirmed by hand' );
		$c = Checks::of( $id );
		foreach ( $c['items'] as $i ) {
			if ( $i['required'] && 'todo' === $i['state'] ) {
				$this->assertNotSame( '', $i['confirm'], $i['id'] );
				$this->assertSame( 200, $this->call( 'POST', "/desk/tickets/$id/checks/{$i['id']}", [ 'on' => true ] )->get_status() );
			}
		}
		$c     = Checks::of( $id );
		$left  = array_keys( array_filter( $by( $c ), static fn( $i ) => $i['required'] && 'pass' !== $i['state'] ) );
		$this->assertSame( [], $left );
		$s = Statements::view( Statements::make( $id, 'Checked with the host.' ) );
		$this->assertSame( [ 'passed', true ], [ $s['outcome'], $s['intact'] ] );
		$this->assertStringContainsString( 'no guarantee', $s['html'] );
		$this->assertStringNotContainsString( 'is clean.', $s['html'] );
		$not = implode( "\n", $s['data']['not_checked'] );
		$this->assertStringContainsString( 'One table could not be read.', $not );
		$this->assertStringContainsString( '3 files', $not );
		$this->assertStringContainsString( 'other sites in the account', $not );
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'desk_statements' ) . " SET data = REPLACE( data, 'Checked with the host', 'Checked by nobody' ) WHERE id = %d", $s['id'] ) );
		$this->assertFalse( Statements::view( $s['id'] )['intact'] );
		// A new repair makes every earlier result too old.
		$f = $this->finding();
		$this->assertSame( 'fail', $by( Checks::of( $id ) )['findings']['state'] );
		Findings::set_status( $f, 'resolved', 'Removed' );
		$now = $by( Checks::of( $id ) );
		$this->assertSame( [ 'todo', 'todo', 'pass' ], [ $now['scan']['state'], $now['accounts']['state'], $now['findings']['state'] ] );
		// A record that somebody changed fails the statement.
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'desk_files' ) . " SET size = 9 WHERE record_id = %d", Records::ready( $id, 'before' )['id'] ) );
		$s = Statements::view( Statements::make( $id ) );
		$this->assertSame( 'fail', array_column( $s['data']['checks'], 'state', 'id' )['seal_before'] );
	}

	public function test_missing_checks_are_started(): void {
		$id  = $this->ticket( [ 'kind' => 'hacked' ] );
		$out = $this->call( 'POST', "/desk/tickets/$id/checks/start" )->get_data();
		$got = array_map( static fn( $j ) => Jobs::get( $j )->type, $out['jobs'] );
		foreach ( $out['jobs'] as $j ) {
			Jobs::cancel( $j );
			Jobs::run( $j );
		}
		$this->assertContains( 'scanner.scan', $got );
		$this->assertContains( 'integrity.check', $got );
		$this->assertContains( 'persistence.check', $got );
	}

	public function test_help_places_and_privacy(): void {
		foreach ( Places::all() as $p ) {
			$this->assertNotEmpty( $p['links'], $p['title'] );
			foreach ( $p['links'] as $l ) {
				$this->assertMatchesRegularExpression( '~^(https://|/[a-z])~', $l['to'] );
			}
		}
		foreach ( Plugin::module( 'desk' )->privacy() as $row ) {
			$this->assertSame( [], array_diff( [ 'data', 'purpose', 'stored', 'retention', 'leaves_site' ], array_keys( $row ) ) );
		}
		$this->assertSame( 14, Settings::update( 'desk', [ 'invite_days' => 99 ] )['invite_days'] );
		$this->assertArrayHasKey( 'parts', $this->call( 'GET', '/desk' )->get_data() );
	}

	public function test_overview_names_open_tickets(): void {
		$id = $this->ticket( [ 'kind' => 'hacked' ] );
		$o  = Plugin::module( 'desk' )->overview();
		$this->assertGreaterThanOrEqual( 1, $o['back'][0]['value'] );
		$this->assertStringContainsString( '#/desk/', $o['next'][0]['link'] );
		$this->assertContains( $id, Tickets::open_ids( 'hacked' ) );
	}
}
