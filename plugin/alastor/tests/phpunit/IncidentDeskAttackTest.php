<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Audit, Db, Findings, Plugin, Settings};
use Alastor\IncidentDesk\{Checks, Gate, HelperPage, History, Invites, Snapshot, Statements, Tickets};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

/** Attacks on the invitation, the case file, the emails, the routes and the statement. */
final class IncidentDeskAttackTest extends TestCase {

	use OwnTables;

	private static int $admin;
	/** @var int[] */
	private array $tickets = [];
	private int $user = 0;
	private int $first_event = 0;
	private int $first_job = 0;
	private array $modules = [];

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
		$this->modules              = Plugin::modules();
	}

	protected function tearDown(): void {
		global $wpdb;
		$this->set_modules( $this->modules );
		wp_set_current_user( self::$admin );
		foreach ( $this->tickets as $id ) {
			$wpdb->update( Db::table( 'desk_tickets' ), [ 'status' => 'closed' ], [ 'id' => $id ] );
			Tickets::delete( $id );
		}
		if ( $this->user ) {
			require_once ABSPATH . 'wp-admin/includes/user.php';
			wp_delete_user( $this->user );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) . " WHERE module = 'deskattack' OR rule_id = 'DESKATTACK'" );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'jobs' ) . " WHERE id > %d AND source = 'deskattack'", $this->first_job ) );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE id > %d AND ( action LIKE 'desk.%%' OR object = 'deskattack' )", $this->first_event ) );
	}

	private function set_modules( array $list ): void {
		( new ReflectionProperty( Plugin::class, 'modules' ) )->setValue( null, $list );
	}

	private function without( string $folder ): void {
		$this->set_modules( array_filter( $this->modules, static fn( $m ) => get_class( $m ) !== "Alastor\\$folder\\Module" ) );
	}

	private function ticket( array $in = [] ): int {
		$id = Tickets::create( $in + [ 'title' => 'Attack test' ] );
		$this->assertIsInt( $id );
		$this->tickets[] = $id;
		return $id;
	}

	/** @return array{id:int,page:string,code:string,cookie:string} */
	private function helper( int $ticket, array $in = [] ): array {
		$id   = Invites::draft( $ticket, $in + [ 'name' => 'Helper', 'parts' => [], 'days' => 1 ] )['invite']['id'];
		$open = Invites::open( $id );
		$page = substr( strstr( $open['link'], '=' ), 1 );
		return [ 'id' => $id, 'page' => $page, 'code' => $open['code'], 'cookie' => HelperPage::respond( 'POST', $page, [ 'code' => $open['code'] ], '' )['cookie'] ];
	}

	private function key( string $cookie ): string {
		return preg_match( '/name="key" value="([0-9a-f]{64})"/', HelperPage::respond( 'GET', 'ticket', [], $cookie )['html'], $m ) ? $m[1] : '';
	}

	private function job( string $type, array $summary ): void {
		global $wpdb;
		$wpdb->insert( Db::table( 'jobs' ), [ 'type' => $type, 'state' => 'completed', 'source' => 'deskattack', 'scope' => '[]', 'summary' => Db::encode( $summary ), 'warnings' => '[]', 'created_at' => time() + 1, 'started_at' => time() + 1, 'finished_at' => time() + 2 ] );
	}

	private function check( int $ticket, string $id ): array {
		return array_column( Checks::of( $ticket )['items'], null, 'id' )[ $id ];
	}

	public function test_the_firewall_lets_only_the_answer_of_a_signed_in_helper_pass(): void {
		$h     = $this->helper( $this->ticket() );
		$watch = $this->helper( $this->ticket(), [ 'may_answer' => false ] );
		$key   = $this->key( $h['cookie'] );
		$code  = '<' . '?php ' . 'ev' . 'al( base64_' . 'decode( $_POST[1] ) );';
		$saved = [ $_GET, $_POST, $_COOKIE, $_SERVER['REQUEST_METHOD'] ?? null ];
		$try   = static function ( string $cookie, array $post, string $page = 'ticket' ): array {
			$_SERVER['REQUEST_METHOD'] = 'POST';
			$_GET                      = [ HelperPage::QUERY => $page ];
			$_POST                     = $post;
			$_COOKIE[ HelperPage::COOKIE ] = $cookie;
			$r       = \Alastor\Firewall\Request::make( [ 'ip' => '8.8.4.78', 'method' => 'POST', 'uri' => '/?alastor_helper=' . $page, 'body' => $post ] );
			$r->free = ( new ReflectionMethod( \Alastor\Firewall\Guard::class, 'free_text' ) )->invoke( null );
			return array_unique( array_column( \Alastor\Firewall\Engine::inspect( $r ), 'field' ) );
		};
		$this->assertSame( [], $try( $h['cookie'], [ 'key' => $key, 'text' => $code ] ) );
		$this->assertSame( [ 'other' ], $try( $h['cookie'], [ 'key' => $key, 'text' => $code, 'other' => $code ] ), 'other fields stay checked' );
		$this->assertSame( [ 'text' ], $try( $h['cookie'], [ 'key' => 'wrong', 'text' => $code ] ), 'wrong form key' );
		$this->assertSame( [ 'text' ], $try( '1-' . str_repeat( 'a', 64 ), [ 'key' => $key, 'text' => $code ] ), 'no session' );
		$this->assertSame( [ 'text' ], $try( $h['cookie'], [ 'key' => $key, 'text' => $code ], 'other' ), 'another page' );
		$this->assertSame( [ 'text' ], $try( $watch['cookie'], [ 'key' => $key, 'text' => $code ] ), 'may not answer' );
		$this->without( 'IncidentDesk' );
		$this->assertSame( [ 'text' ], $try( $h['cookie'], [ 'key' => $key, 'text' => $code ] ), 'module off' );
		[ $_GET, $_POST, $_COOKIE, $_SERVER['REQUEST_METHOD'] ] = $saved;
	}

	public function test_a_link_of_one_ticket_opens_no_other(): void {
		$a = $this->helper( $this->ticket( [ 'title' => 'First' ] ) );
		$b = $this->helper( $other = $this->ticket( [ 'title' => 'Second' ] ) );
		Invites::message( $b['id'], 'Only for the second' );
		Tickets::note( $other, 'Internal note' );
		$secret = explode( '-', $a['page'] )[1];
		$sess   = explode( '-', $a['cookie'] )[1];
		wp_set_current_user( 0 );
		// The secret of one with the number of the other, tokens as sessions, and odd forms.
		foreach ( [ $b['id'] . '-' . $secret, $a['page'] . "\n", strtoupper( $a['page'] ) . 'x', $a['id'] . '-', '-' . $secret, $a['cookie'], '../ticket', '' ] as $bad ) {
			$this->assertSame( 404, HelperPage::respond( 'GET', $bad, [], '' )['status'], $bad );
		}
		foreach ( [ $b['id'] . '-' . $sess, $a['page'], $a['id'] . '-' . str_repeat( '0', 48 ), $a['id'] . '-' ] as $bad ) {
			$this->assertSame( 404, HelperPage::respond( 'GET', 'case', [], $bad )['status'], $bad );
		}
		$html = HelperPage::respond( 'GET', 'ticket', [], $a['cookie'] )['html'];
		$this->assertStringContainsString( 'First', $html );
		$this->assertStringNotContainsString( 'Second', $html );
		$this->assertStringNotContainsString( 'Only for the second', $html );
		$this->assertStringNotContainsString( 'Internal note', HelperPage::respond( 'GET', 'ticket', [], $b['cookie'] )['html'] );
		// The form key of one session does not work in the other.
		$this->assertSame( 403, HelperPage::respond( 'POST', 'ticket', [ 'text' => 'x', 'key' => $this->key( $a['cookie'] ) ], $b['cookie'] )['status'] );
	}

	public function test_an_ended_invitation_cannot_be_replayed_or_extended(): void {
		global $wpdb;
		$t = $this->ticket();
		$a = $this->helper( $t );
		$this->assertSame( 409, Invites::open( $a['id'] )->get_error_data()['status'], 'no second link' );
		// A new sign-in ends the older session, and signing out ends it for good.
		$new = HelperPage::respond( 'POST', $a['page'], [ 'code' => $a['code'] ], '' )['cookie'];
		$this->assertSame( 404, HelperPage::respond( 'GET', 'ticket', [], $a['cookie'] )['status'] );
		$out = HelperPage::respond( 'POST', 'ticket', [ 'leave' => '1', 'key' => $this->key( $new ) ], $new );
		$this->assertSame( '', $out['cookie'] );
		$this->assertSame( 404, HelperPage::respond( 'GET', 'case', [], $new )['status'] );
		// A session never outlives the invitation.
		$again = HelperPage::respond( 'POST', $a['page'], [ 'code' => $a['code'] ], '' )['cookie'];
		$row   = $wpdb->get_row( $wpdb->prepare( 'SELECT session_until, expires_at FROM ' . Db::table( 'desk_invites' ) . ' WHERE id = %d', $a['id'] ) );
		$this->assertLessThanOrEqual( (int) $row->expires_at, (int) $row->session_until );
		// Closing the ticket ends everything, and opening it again brings nothing back.
		Tickets::close( $t, 'solved', '' );
		Tickets::reopen( $t );
		$this->assertSame( 404, HelperPage::respond( 'GET', 'ticket', [], $again )['status'] );
		$this->assertSame( 404, HelperPage::respond( 'POST', $a['page'], [ 'code' => $a['code'] ], '' )['status'] );
		$this->assertInstanceOf( WP_Error::class, Invites::open( $a['id'] ) );
	}

	public function test_the_right_code_does_not_help_after_ten_wrong_ones(): void {
		$t    = $this->ticket();
		$id   = Invites::draft( $t, [ 'name' => 'H', 'parts' => [] ] )['invite']['id'];
		$open = Invites::open( $id );
		$old  = Invites::by_token( substr( strstr( $open['link'], '=' ), 1 ) );
		// Requests that all read the row before the first one counted.
		for ( $n = 0; $n < 10; $n++ ) {
			$this->assertNull( Invites::enter( $old, 'WRONG' . $n ) );
		}
		$this->assertNull( Invites::enter( $old, $open['code'] ), 'the count in the database decides, not the old row' );
		$this->assertSame( 'locked', Invites::get( $id )['state'] );
		$this->assertSame( '', Invites::case_html( $id ) );
	}

	public function test_html_and_line_breaks_stay_text(): void {
		$bad = "<img src=x onerror=alert(1)>\r\nBcc: all@example.org";
		$t   = $this->ticket( [ 'title' => 'Title "><svg onload=alert(1)>' . "\r\nBcc: x@example.org" ] );
		$h   = $this->helper( $t, [ 'name' => $bad . 'Eve', 'email' => 'eve@example.org', 'message' => '<script>alert(2)</script>' ] );
		foreach ( [ "a@example.org\r\nBcc: b@example.org", 'a@example.org, b@example.org', '<a@example.org>' ] as $mail ) {
			$this->assertInstanceOf( WP_Error::class, Invites::draft( $t, [ 'name' => 'X', 'parts' => [], 'email' => $mail ] ), $mail );
		}
		Invites::message( $h['id'], '</pre><script>alert(3)</script>' );
		$text = '</textarea></pre><iframe src=//example.org></iframe>';
		HelperPage::respond( 'POST', 'ticket', [ 'text' => $text, 'key' => $this->key( $h['cookie'] ) ], $h['cookie'] );
		$pages = HelperPage::respond( 'GET', 'ticket', [], $h['cookie'] )['html'] . HelperPage::respond( 'GET', 'case', [], $h['cookie'] )['html']
			. HelperPage::respond( 'POST', 'ticket', [ 'text' => $text, 'key' => 'no' ], $h['cookie'] )['html'];
		$this->assertDoesNotMatchRegularExpression( '/<(script|iframe|svg|img)/i', $pages );
		Tickets::update( $t, [ 'title' => 'A <b>new</b> title' ] );
		$this->assertDoesNotMatchRegularExpression( '/<(script|iframe|svg|img)/i', Statements::view( Statements::make( $t, '<script>alert(4)</script>' ) )['html'] );
		$this->assertNotEmpty( $GLOBALS['alastor_test_mail'] );
		foreach ( $GLOBALS['alastor_test_mail'] as $mail ) {
			$this->assertDoesNotMatchRegularExpression( '/[\r\n]/', $mail['subject'] );
			$this->assertEmpty( $mail['headers'] );
			$this->assertCount( 1, (array) $mail['to'] );
		}
	}

	public function test_secrets_and_names_stay_out_of_the_case_file(): void {
		$user = get_userdata( self::$admin );
		$pass = 'Hunter2-' . wp_generate_password( 10, false );
		Findings::upsert( [ 'module' => 'deskattack', 'type' => 'test', 'rule_id' => 'DESKATTACK', 'title' => 'Code sends to mallory@example.org from 203.0.113.77', 'severity' => 'high', 'confidence' => 'high', 'method' => 'heuristic', 'object_type' => 'url', 'object' => home_url( '/?reset=' . $pass ),
			'reason' => "define('DB_PASSWORD', '$pass'); for " . $user->user_login . ' in ' . ABSPATH . ' with ' . AUTH_KEY, 'evidence' => [ 'line' => "\$db_password = '$pass';", 'password' => $pass ] ] );
		$t    = $this->ticket();
		$html = Invites::draft( $t, [ 'name' => 'H', 'parts' => [ 'findings', 'evidence', 'checks', 'changes', 'admins', 'software', 'incidents', 'files', 'no-such-part' ], 'message' => "The key is password=$pass" ] )['html'];
		$this->assertStringContainsString( 'Code sends to', $html );
		foreach ( [ $pass, esc_html( AUTH_KEY ), 'mallory@example.org', '203.0.113.77', $user->user_email, rtrim( ABSPATH, '/' ) ] as $secret ) {
			$this->assertStringNotContainsString( $secret, $html );
		}
	}

	public function test_a_helper_gets_nothing_from_rest(): void {
		$t = $this->ticket();
		$h = $this->helper( $t );
		wp_set_current_user( 0 );
		$_COOKIE[ HelperPage::COOKIE ] = $h['cookie'];
		$n = 0;
		foreach ( rest_get_server()->get_routes( 'alastor/v1' ) as $route => $handlers ) {
			if ( ! str_starts_with( $route, '/alastor/v1/desk' ) ) {
				continue;
			}
			$path = preg_replace( [ '/\(\?P<\w*id>\\\\d\+\)/', '/\(\?P<\w+>[^)]+\)/' ], [ (string) $t, 'scan' ], $route );
			foreach ( $handlers as $x ) {
				foreach ( array_keys( $x['methods'] ) as $method ) {
					$q = new WP_REST_Request( $method, $path );
					$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
					$q->set_body_params( [ 'text' => 'x', 'why' => 'x', 'title' => 'x', 'do' => 'done', 'on' => true, 'kind' => str_contains( $path, 'records' ) ? 'before' : ( str_contains( $path, 'compare' ) ? 'added' : 'other' ), 'name' => 'x', 'parts' => [], 'token' => 'x', 'finding_ids' => [] ] );
					$this->assertSame( 401, rest_do_request( $q )->get_status(), "$method $path" );
					++$n;
				}
			}
		}
		unset( $_COOKIE[ HelperPage::COOKIE ] );
		$this->assertGreaterThan( 30, $n );
	}

	public function test_a_check_that_could_not_look_is_not_passed(): void {
		$t = $this->ticket();
		$this->job( 'integrity.check', [ 'full' => true, 'parts' => 9, 'failed' => 1 ] );
		$this->assertSame( 'unknown', $this->check( $t, 'integrity' )['state'] );
		$this->job( 'integrity.check', [ 'full' => true, 'parts' => 9, 'failed' => 0 ] );
		$this->assertSame( 'pass', $this->check( $t, 'integrity' )['state'] );
		$this->job( 'persistence.check', [ 'places' => 12, 'incomplete' => 1 ] );
		$this->assertSame( 'unknown', $this->check( $t, 'persistence' )['state'] );
		$this->job( 'scanner.scan', [ 'mode' => 'full', 'listed' => 0, 'files' => 0 ] );
		$this->assertSame( 'unknown', $this->check( $t, 'scan' )['state'] );
		$old = Settings::get( 'vulnerability.enabled' );
		Settings::update( 'vulnerability', [ 'enabled' => true ] );
		$this->job( 'vulnerability.check', [ 'components' => 5, 'errors' => 5 ] );
		$now = $this->check( $t, 'holes' );
		Settings::update( 'vulnerability', [ 'enabled' => $old ] );
		$this->assertSame( 'unknown', $now['state'] );
	}

	public function test_a_missing_part_never_shortens_the_list(): void {
		$t = $this->ticket();
		foreach ( [ 'Scanner' => 'scan', 'Integrity' => 'integrity', 'Persistence' => 'persistence', 'Vulnerability' => 'holes' ] as $folder => $id ) {
			$this->without( $folder );
			$i = $this->check( $t, $id );
			$this->assertSame( [ 'unknown', true, '' ], [ $i['state'], $i['required'], $i['start'] ], $folder );
			$this->assertSame( 'open', Statements::view( Statements::make( $t ) )['outcome'] );
		}
		// The desk works on its own.
		$this->set_modules( array_filter( $this->modules, static fn( $m ) => 'desk' === $m->id() ) );
		$this->assertFalse( Checks::of( $t )['ok'] );
		$this->assertIsArray( Tickets::view( $t ) );
		$this->assertIsArray( Checks::start( $t ) );
		$this->assertArrayHasKey( 'users', Snapshot::take() );
		$this->assertIsArray( Plugin::module( 'desk' )->overview() );
	}

	public function test_an_open_way_back_and_an_unfinished_repair_count(): void {
		$t = $this->ticket();
		$n = count( Checks::harmful() );
		Findings::upsert( [ 'module' => 'persistence', 'type' => 'persistence.settings', 'rule_id' => 'DESKATTACK', 'title' => 'New users become administrators', 'severity' => 'high', 'confidence' => 'high', 'method' => 'configuration', 'object_type' => 'option', 'object' => 'default_role' ] );
		$this->assertCount( $n + 1, Checks::harmful() );
		$this->assertSame( 'fail', $this->check( $t, 'findings' )['state'] );
		global $wpdb;
		$wpdb->update( Db::table( 'desk_tickets' ), [ 'created_at' => time() - 100 ], [ 'id' => $t ] );
		$before = Checks::since( Tickets::row( $t ) );
		Audit::log( 'backup.restore_undone', 'deskattack', 'partial' );
		$this->assertGreaterThan( $before, Checks::since( Tickets::row( $t ) ) );
	}

	public function test_a_changed_column_does_not_turn_a_statement_into_passed(): void {
		global $wpdb;
		$t = $this->ticket();
		$s = Statements::make( $t );
		$wpdb->update( Db::table( 'desk_statements' ), [ 'outcome' => 'passed' ], [ 'id' => $s ] );
		$this->assertSame( 'open', Statements::view( $s )['outcome'] );
	}

	public function test_the_hold_cannot_be_passed_with_capital_letters(): void {
		$this->ticket( [ 'kind' => 'hacked' ] );
		foreach ( [ '/alastor/v1/backup/3/restore', '/alastor/v1/BACKUP/3/Restore', '/ALASTOR/v1/integrity/files/3/RESTORE' ] as $path ) {
			$q = new WP_REST_Request( 'POST', $path );
			$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
			$q->set_body_params( [ 'token' => 'x', 'what' => 'both' ] );
			$this->assertSame( 'alastor_record_first', rest_do_request( $q )->get_data()['code'], $path );
		}
	}

	public function test_the_name_of_the_helper_is_not_in_the_activity_log_and_uninstall_finds_everything(): void {
		$t = $this->ticket();
		$h = $this->helper( $t, [ 'name' => 'Quentin Unusual' ] );
		HelperPage::respond( 'POST', 'ticket', [ 'text' => 'Hello', 'key' => $this->key( $h['cookie'] ) ], $h['cookie'] );
		$log = Audit::query( [ 'action' => 'desk.*', 'object' => 'ticket:' . $t, 'per_page' => 50 ] )['items'];
		$this->assertNotEmpty( $log );
		$this->assertStringNotContainsString( 'Quentin', wp_json_encode( $log ) );
		$own = Db::own_tables();
		foreach ( [ 'tickets', 'tasks', 'history', 'invites', 'records', 'files', 'statements' ] as $name ) {
			$this->assertContains( Db::table( 'desk_' . $name ), $own );
		}
		History::mac( 'x' );
		$this->assertStringStartsWith( 'alastor_', ( new ReflectionClassConstant( History::class, 'KEY' ) )->getValue() );
	}
}
