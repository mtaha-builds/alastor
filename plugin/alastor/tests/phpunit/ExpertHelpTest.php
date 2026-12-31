<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Audit, Db, Findings, Paths, Vault};
use Alastor\ExpertHelp\{CaseFile, Facts, Guide, Scrub};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

final class ExpertHelpTest extends TestCase {

	use OwnTables;

	private static int $admin;
	private static mixed $before;
	/** @var int[] */
	private array $users = [];
	/** @var int[] */
	private array $vault = [];
	/** @var int[] */
	private array $findings = [];
	private int $first_event = 0;
	private string $file = '';

	public static function setUpBeforeClass(): void {
		self::own_tables_on();
		self::$admin  = (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0];
		self::$before = get_option( Guide::OPTION );
	}

	public static function tearDownAfterClass(): void {
		if ( false !== self::$before ) {
			update_option( Guide::OPTION, self::$before, false );
		}
		self::own_tables_off();
	}

	protected function setUp(): void {
		global $wpdb;
		wp_set_current_user( self::$admin );
		delete_option( Guide::OPTION );
		$this->first_event = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'events' ) );
		$this->file        = 'wp-content/alastor-expert-test.txt';
	}

	protected function tearDown(): void {
		global $wpdb;
		delete_option( Guide::OPTION );
		require_once ABSPATH . 'wp-admin/includes/user.php';
		foreach ( $this->users as $id ) {
			wp_delete_user( $id );
		}
		foreach ( $this->vault as $id ) {
			Vault::delete( $id );
			$wpdb->delete( Db::table( 'vault' ), [ 'id' => $id ] );
		}
		if ( is_file( ABSPATH . $this->file ) ) {
			unlink( ABSPATH . $this->file );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) . " WHERE module = 'experttest'" );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE id > %d AND (action LIKE 'expert.%%' OR object LIKE 'alexpert%%')", $this->first_event ) );
		foreach ( $this->findings as $id ) {
			$wpdb->delete( Db::table( 'events' ), [ 'object' => 'finding:' . $id ] );
		}
		foreach ( $this->vault as $id ) {
			$wpdb->delete( Db::table( 'events' ), [ 'object' => 'vault:' . $id ] );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'jobs' ) . " WHERE source = 'experttest'" );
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

	private function finding( array $more = [] ): int {
		return $this->findings[] = Findings::upsert( $more + [ 'module' => 'experttest', 'type' => 'sample', 'rule_id' => 'EX-1', 'title' => 'Expert sample', 'severity' => 'critical', 'confidence' => 'high', 'method' => 'heuristic', 'object_type' => 'file', 'object' => $this->file ] );
	}

	private function scan( int $at, string $state = 'completed', string $mode = 'full' ): void {
		global $wpdb;
		$wpdb->insert( Db::table( 'jobs' ), [ 'type' => 'scanner.experttest', 'state' => $state, 'scope' => wp_json_encode( [ 'mode' => $mode ] ), 'source' => 'experttest', 'created_at' => $at, 'started_at' => $at, 'finished_at' => $at ] );
	}

	private function step( string $id ): array {
		return array_column( Guide::view()['steps'], null, 'id' )[ $id ];
	}

	public function test_only_a_manager_with_a_nonce_gets_in(): void {
		foreach ( [ [ 'GET', '/expert/guide' ], [ 'POST', '/expert/start' ], [ 'POST', '/expert/end/preview' ], [ 'GET', '/expert/case' ], [ 'POST', '/expert/case', [ 'parts' => [] ] ] ] as $r ) {
			$this->assertSame( 403, $this->call( $r[0], $r[1], $r[2] ?? [], false )->get_status(), $r[1] );
		}
		wp_set_current_user( 0 );
		$this->assertSame( 401, $this->call( 'GET', '/expert/guide' )->get_status() );
		$this->users[] = $id = (int) wp_insert_user( [ 'user_login' => 'alexpert_editor', 'user_pass' => wp_generate_password(), 'role' => 'editor' ] );
		wp_set_current_user( $id );
		$this->assertSame( 403, $this->call( 'POST', '/expert/case', [ 'parts' => [ 'findings' ] ] )->get_status() );
	}

	public function test_nothing_is_proven_before_the_guide_is_opened(): void {
		$d = $this->call( 'GET', '/expert/guide' )->get_data();
		$this->assertFalse( $d['started'] );
		$this->assertSame( 0, $d['counts']['done'] );
		foreach ( $d['steps'] as $s ) {
			$this->assertNotSame( 'done', $s['state'], $s['id'] );
			$this->assertFalse( $s['manual'], $s['id'] );
		}
		$this->assertSame( 409, $this->call( 'POST', '/expert/steps/computer', [ 'done' => true ] )->get_status() );
	}

	public function test_start_checks_the_time(): void {
		$this->assertSame( 400, $this->call( 'POST', '/expert/start', [ 'noticed' => 'yesterday' ] )->get_status() );
		$this->assertSame( 400, $this->call( 'POST', '/expert/start', [ 'noticed' => '2026-02-31T10:00' ] )->get_status() );
		$this->assertSame( 400, $this->call( 'POST', '/expert/start', [ 'noticed' => wp_date( 'Y-m-d\TH:i', time() + DAY_IN_SECONDS ) ] )->get_status() );
		$this->assertFalse( get_option( Guide::OPTION ) );
		$at = time() - 2 * DAY_IN_SECONDS;
		$r  = $this->call( 'POST', '/expert/start', [ 'noticed' => wp_date( 'Y-m-d\TH:i', $at ) ] );
		$this->assertSame( 200, $r->get_status() );
		$this->assertEqualsWithDelta( $at, $r->get_data()['noticed_at'], 60 );
		$this->assertSame( 409, $this->call( 'POST', '/expert/start' )->get_status() );
		$this->assertSame( 1, Audit::query( [ 'action' => 'expert.guide_started', 'from' => time() - 60 ] )['total'] );
	}

	public function test_the_owner_ticks_only_what_alastor_cannot_check(): void {
		Guide::start( null );
		$this->assertSame( 200, $this->call( 'POST', '/expert/steps/computer', [ 'done' => true ] )->get_status() );
		$s = $this->step( 'computer' );
		$this->assertSame( [ 'done', 'owner' ], [ $s['state'], $s['proof'] ] );
		$this->call( 'POST', '/expert/steps/computer', [ 'done' => false ] );
		$this->assertSame( 'todo', $this->step( 'computer' )['state'] );
		$this->finding();
		$this->assertSame( 409, $this->call( 'POST', '/expert/steps/findings', [ 'done' => true ] )->get_status() );
		$this->assertSame( 404, $this->call( 'POST', '/expert/steps/nothing', [ 'done' => true ] )->get_status() );
	}

	public function test_no_open_finding_without_a_check_is_not_clean(): void {
		global $wpdb;
		// Other findings of the test site are set aside inside a transaction and come back with the rollback.
		$wpdb->query( 'START TRANSACTION' );
		try {
			$wpdb->query( 'UPDATE ' . Db::table( 'findings' ) . " SET status = 'dismissed' WHERE severity IN ('critical','high')" );
			Guide::start( null );
			$state = [ $this->step( 'findings' )['state'] ];
			$this->scan( time() + 1 );
			$state[] = $this->step( 'findings' )['state'] . ' ' . $this->step( 'findings' )['proof'];
			$this->finding();
			$state[] = $this->step( 'findings' )['state'];
		} finally {
			$wpdb->query( 'ROLLBACK' );
			wp_cache_flush();
		}
		$this->assertSame( [ 'unknown', 'done alastor', 'todo' ], $state );
	}

	public function test_an_old_or_failed_scan_proves_nothing(): void {
		Guide::start( null );
		$since = Guide::since();
		$this->scan( $since - 100 );
		$this->scan( $since + 5, 'failed' );
		$this->scan( $since + 5, 'completed', 'quick' );
		$this->assertNull( Facts::scan( $since ) );
		$this->assertNotNull( Facts::scan( $since, true ) );
		$this->assertNotSame( 'done', $this->step( 'scan' )['state'] );
		$this->scan( $since + 5 );
		$this->assertNotNull( Facts::scan( $since ) );
		$this->assertSame( 'done', $this->step( 'scan' )['state'] );
	}

	public function test_a_repair_after_the_scan_asks_for_a_new_scan(): void {
		Guide::start( time() - HOUR_IN_SECONDS );
		$this->scan( time() - 60 );
		$id = $this->finding();
		Findings::set_status( $id, 'resolved', 'test' );
		$this->assertGreaterThanOrEqual( time() - 5, Facts::last_repair() );
		$this->assertNull( Facts::scan( Facts::last_repair() ) );
		$this->assertNotSame( 'done', $this->step( 'rescan' )['state'] );
	}

	public function test_new_passwords_are_seen_only_after_the_problem(): void {
		$this->users[] = (int) wp_insert_user( [ 'user_login' => 'alexpert_admin', 'user_pass' => wp_generate_password(), 'role' => 'administrator', 'user_registered' => '2020-01-01 00:00:00' ] );
		$since         = time() - 100;
		$row           = static fn() => array_column( Facts::admins( $since ), null, 'login' )['alexpert_admin'];
		$this->assertNull( $row()['changed_at'] );
		$this->assertFalse( $row()['new'] );
		Audit::log( 'user.password_changed', 'alexpert_admin', 'success' );
		$this->assertNotNull( $row()['changed_at'] );
		$this->assertNull( array_column( Facts::admins( time() + 100 ), null, 'login' )['alexpert_admin']['changed_at'] );
	}

	public function test_keys_count_as_replaced_only_when_all_changed(): void {
		Guide::start( null );
		$this->assertSame( 'todo', $this->step( 'salts' )['state'] );
		$s                 = get_option( Guide::OPTION );
		$s['keys']['auth'] = str_repeat( '0', 16 );
		update_option( Guide::OPTION, $s );
		$this->assertSame( 'todo', $this->step( 'salts' )['state'] );
		$s['keys'] = array_map( static fn() => str_repeat( '0', 16 ), $s['keys'] );
		update_option( Guide::OPTION, $s );
		$this->assertSame( 'done', $this->step( 'salts' )['state'] );
		$this->assertStringNotContainsString( wp_salt( 'auth' ), wp_json_encode( Guide::view() ) );
	}

	public function test_ending_needs_the_preview_and_removes_everything(): void {
		Guide::start( null );
		Guide::notes( 'My note' );
		$this->assertSame( 409, $this->call( 'POST', '/expert/end', [ 'token' => 'x' ] )->get_status() );
		$p = $this->call( 'POST', '/expert/end/preview' )->get_data();
		$this->assertFalse( $p['preview']['reversible'] );
		$this->assertSame( 200, $this->call( 'POST', '/expert/end', [ 'token' => $p['token'] ] )->get_status() );
		$this->assertFalse( get_option( Guide::OPTION ) );
		$this->assertSame( 409, $this->call( 'POST', '/expert/end', [ 'token' => $p['token'] ] )->get_status() );
	}

	public function test_scrub_hides_people_addresses_and_secrets(): void {
		$c = new Scrub();
		$c->know( 'almaria', 'Maria Example' );
		$t = $c->text( 'Maria Example (maria@example.org, 203.0.113.9, 2001:db8::7) signed in as almaria at 12:30:45 with plugin 6.5.1, https://example.org/a?key=visitor&x=1 ' . DB_NAME . ' ' . AUTH_KEY . ' ' . ABSPATH . 'x.php uploads/almaria/a.php' );
		foreach ( [ 'Maria Example', 'maria@example.org', '203.0.113.9', '2001:db8::7', 'as almaria', 'key=visitor', AUTH_KEY, rtrim( ABSPATH, '/\\' ) ] as $gone ) {
			$this->assertStringNotContainsString( $gone, $t );
		}
		foreach ( [ '12:30:45', '6.5.1', 'https://example.org/a', 'uploads/almaria/a.php', 'account 1' ] as $kept ) {
			$this->assertStringContainsString( $kept, $t );
		}
		$this->assertSame( 'account 1', $c->target( 'user', 'almaria' ) );
		$this->assertStringNotContainsString( 'secretvalue', $c->target( 'request', '/shop?name=secretvalue' ) );
		$open = new Scrub( true, true );
		$this->assertStringContainsString( '203.0.113.9', $open->text( 'maria@example.org 203.0.113.9' ) );
		$this->assertStringContainsString( 'maria@example.org', $open->text( 'maria@example.org 203.0.113.9' ) );
		$this->assertStringNotContainsString( AUTH_KEY, $open->text( AUTH_KEY ) );
	}

	public function test_case_file_leaves_private_data_out_unless_added(): void {
		$this->users[] = (int) wp_insert_user( [ 'user_login' => 'alexpert_admin', 'user_email' => 'alexpert@example.org', 'display_name' => 'Al Expert Person', 'user_pass' => wp_generate_password(), 'role' => 'administrator' ] );
		file_put_contents( ABSPATH . $this->file, 'harmless marker text' );
		$this->finding( [ 'title' => 'Seen by Al Expert Person', 'reason' => 'Uploaded from 203.0.113.9 by alexpert@example.org', 'evidence' => [ 'line' => 'marker-evidence' ] ] );
		$this->finding( [ 'rule_id' => 'EX-2', 'object_type' => 'user', 'object' => 'alexpert_admin' ] );
		Audit::log( 'user.password_changed', 'alexpert_admin', 'success' );
		Guide::start( null );
		Guide::notes( 'private-note' );
		$on = array_column( array_filter( CaseFile::parts(), static fn( $p ) => $p['on'] ), 'id' );
		$r  = $this->call( 'POST', '/expert/case', [ 'parts' => $on ] )->get_data();
		foreach ( [ 'html', 'json' ] as $k ) {
			foreach ( [ 'alexpert_admin', 'Al Expert Person', 'alexpert@example.org', '203.0.113.9', 'marker-evidence', 'private-note', 'harmless marker text', DB_NAME, AUTH_KEY, get_userdata( self::$admin )->user_email, str_replace( '\\', '/', rtrim( ABSPATH, '/\\' ) ) ] as $gone ) {
				$this->assertStringNotContainsString( $gone, $r[ $k ], $k . ' ' . $gone );
			}
			$this->assertStringContainsString( hash( 'sha256', 'harmless marker text' ), $r[ $k ] );
			$this->assertSame( hash( 'sha256', $r[ $k ] ), $r[ $k . '_sha256' ] );
		}
		$this->assertStringNotContainsString( '<script', $r['html'] );
		$d = json_decode( $r['json'], true );
		$this->assertSame( 'alastor-case', $d['format'] );
		$this->assertSame( array_column( $d['sections'], 'id' ), array_column( $r['contains'], 'id' ) );
		$this->assertSame( $d['left_out'], $r['left_out'] );
		$full = $this->call( 'POST', '/expert/case', [ 'parts' => array_merge( $on, [ 'names', 'addresses', 'evidence', 'notes' ] ), 'contact' => 'owner@example.org', 'message' => 'Please help' ] )->get_data();
		foreach ( [ 'alexpert_admin', '203.0.113.9', 'marker-evidence', 'private-note', 'owner@example.org', 'Please help' ] as $there ) {
			$this->assertStringContainsString( $there, $full['json'] );
			$this->assertStringContainsString( $there, $full['html'] );
		}
		$this->assertStringNotContainsString( AUTH_KEY, $full['json'] );
		$log = Audit::query( [ 'action' => 'expert.case_created', 'from' => time() - 60 ] )['items'];
		$this->assertContains( 'names', ( (array) $log[0]['context'] )['added_by_owner'] );
	}

	public function test_text_from_the_site_cannot_become_markup(): void {
		$this->finding( [ 'title' => '<img src=x onerror=alert(1)>', 'object' => 'wp-content/"><b>x.txt' ] );
		$r = $this->call( 'POST', '/expert/case', [ 'parts' => [ 'findings', 'evidence' ], 'message' => '<b>hi</b>' ] )->get_data();
		$this->assertStringNotContainsString( '<img', $r['html'] );
		$this->assertStringNotContainsString( '<b>', $r['html'] );
	}

	public function test_whole_files_only_when_picked_and_never_secret_ones(): void {
		file_put_contents( ABSPATH . $this->file, "marker <?php\n\$x = '" . AUTH_KEY . "';\npassword = hunter2hunter2" );
		$ok  = $this->finding();
		$bad = $this->finding( [ 'rule_id' => 'EX-3', 'object' => 'wp-config.php' ] );
		$out = $this->finding( [ 'rule_id' => 'EX-4', 'object' => '../../outside.txt' ] );
		$this->assertNotContains( $bad, array_column( CaseFile::files(), 'id' ) );
		$r = $this->call( 'POST', '/expert/case', [ 'parts' => [], 'files' => [ $ok, $bad, $out ] ] )->get_data();
		$f = array_column( json_decode( $r['json'], true )['sections'], null, 'id' )['files']['rows'];
		$this->assertCount( 1, $f );
		$this->assertStringContainsString( 'marker', $f[0]['text'] );
		$this->assertStringNotContainsString( AUTH_KEY, $r['json'] );
		$this->assertStringNotContainsString( 'hunter2', $r['json'] );
		$this->assertStringNotContainsString( DB_NAME . "'", $r['json'] );
		$this->assertGreaterThanOrEqual( 3, count( $r['warnings'] ) );
		$this->assertSame( 400, $this->call( 'POST', '/expert/case', [ 'parts' => [], 'files' => range( 1, 11 ) ] )->get_status() );
	}

	public function test_the_list_of_files_has_each_file_once_and_only_files_that_can_be_added(): void {
		$listed = fn() => array_values( array_filter( CaseFile::files(), fn( $f ) => $f['path'] === $this->file ) );
		$old    = $this->finding( [ 'rule_id' => 'EX-6' ] );
		$new    = $this->finding( [ 'rule_id' => 'EX-7' ] );
		$this->assertSame( [], $listed(), 'A file that is gone, without a stored copy, cannot be added.' );
		file_put_contents( ABSPATH . $this->file, 'marker' );
		Findings::set_status( $old, 'resolved', 'test' );
		$this->assertSame( [ [ $new, true, false ] ], array_map( static fn( $f ) => [ $f['id'], $f['open'], $f['quarantined'] ], $listed() ), 'The open finding stands for the file.' );
		$this->vault[] = Vault::quarantine( Paths::abs( $this->file ), [ 'finding_id' => $new, 'reason' => 'test' ] );
		$this->assertSame( [ [ $new, true ] ], array_map( static fn( $f ) => [ $f['id'], $f['quarantined'] ], $listed() ) );
	}

	public function test_a_quarantined_file_comes_from_the_vault(): void {
		file_put_contents( ABSPATH . $this->file, 'marker in quarantine' );
		$id            = $this->finding();
		$this->vault[] = $v = Vault::quarantine( Paths::abs( $this->file ), [ 'finding_id' => $id, 'reason' => 'test' ] );
		$this->assertIsInt( $v );
		$r = $this->call( 'POST', '/expert/case', [ 'parts' => [], 'files' => [ $id ] ] )->get_data();
		$this->assertStringContainsString( 'marker in quarantine', $r['json'] );
		$this->assertStringContainsString( hash( 'sha256', 'marker in quarantine' ), $r['json'] );
		$this->assertFileDoesNotExist( ABSPATH . $this->file );
	}
}
