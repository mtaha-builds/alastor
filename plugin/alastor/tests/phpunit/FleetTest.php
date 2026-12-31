<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Audit, Crypto, Db, Findings, Http, Jobs, Settings};
use Alastor\Fleet\{Client, Code, Gate, Minimum, Module, OfficialJob, Posture, Queue, Record, RecordJob, Report, Rights, Sets, Sign, Sites, Status, Tasks, Wire};
use Alastor\RuleUpdates\Pack;
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnSettings.php';
require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

/**
 * The test site is hub and member at once. Every message goes through the whole
 * way: it is signed, "sent" to the REST route of the hub, checked and answered.
 */
final class FleetTest extends TestCase {

	use OwnSettings;
	use OwnTables;

	private const TABLES = [ 'codes', 'sites', 'nonces', 'tasks', 'sets', 'files', 'changes', 'days', 'looks' ];

	private int $events;
	private int $jobs;
	private array $dirs = [];

	/** @var array<int,array{url:string,args:array,status:int}> */
	private array $sent = [];

	/** @var array<string,array{int,string}> Answers of outside services by address. */
	private array $web = [];

	/** Changes a message on its way. @var callable|null */
	private $between = null;

	public static function setUpBeforeClass(): void {
		self::own_tables_on();
	}

	public static function tearDownAfterClass(): void {
		self::own_tables_off();
	}

	protected function setUp(): void {
		global $wpdb;
		if ( Client::link() || $wpdb->get_var( 'SELECT id FROM ' . Sites::t() . ' LIMIT 1' ) ) {
			$this->markTestSkipped( 'This test site is connected to a hub, or is one.' );
		}
		$this->own_settings_on();
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		$this->events = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'events' ) );
		$this->jobs   = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'jobs' ) );
		add_filter( 'pre_http_request', [ $this, 'carry' ], 1, 3 );
		add_filter( 'pre_update_option_cron', [ $this, 'keep' ], 10, 2 );
		Http::$resolver = static fn() => [ '93.184.216.34' ];
		Settings::update( 'fleet', [ 'hub' => true ] );
		$GLOBALS['wp_rest_server'] = null; // The routes of a hub are added when the server starts.
		rest_get_server();
	}

	protected function tearDown(): void {
		global $wpdb;
		if ( ! isset( $this->events ) ) {
			return;
		}
		foreach ( self::TABLES as $t ) {
			$wpdb->query( 'DELETE FROM ' . Sites::t( $t ) );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE id > {$this->events} AND ( action LIKE 'fleet.%' OR object LIKE 'fleet.%' )" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'jobs' ) . " WHERE id > {$this->jobs} AND type LIKE 'fleet.%'" );
		delete_option( 'alastor_fleet_link' );
		delete_option( 'alastor_fleet_log' );
		$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '\\_transient%alastor\\_fleet\\_%' OR option_name LIKE 'alastor\\_fleet\\_n\\_%'" );
		delete_option( 'alastor_fleet_seen' );
		wp_cache_flush();
		remove_filter( 'pre_http_request', [ $this, 'carry' ], 1 );
		remove_filter( 'pre_update_option_cron', [ $this, 'keep' ], 10 );
		Http::$resolver    = null;
		RecordJob::$only   = null;
		$this->own_settings_off();
		$GLOBALS['wp_rest_server'] = null;
		foreach ( $this->dirs as $d ) {
			foreach ( glob( $d . '/{,.}*[!.]', GLOB_BRACE ) ?: [] as $f ) {
				is_dir( $f ) ? rmdir( $f ) : unlink( $f );
			}
			rmdir( $d );
		}
	}

	public function keep( $new, $old ) {
		return $old;
	}

	/** Takes the place of the network. */
	public function carry( $done, array $args, string $url ) {
		$at = strpos( $url, Wire::NS );
		if ( false === $at ) {
			$key = strtok( $url, '?' );
			return isset( $this->web[ $key ] )
				? [ 'headers' => [], 'body' => $this->web[ $key ][1], 'response' => [ 'code' => $this->web[ $key ][0], 'message' => '' ], 'cookies' => [], 'filename' => null ]
				: new WP_Error( 'no_network', 'The tests have no network.' );
		}
		$q = new WP_REST_Request( 'POST', substr( $url, $at ) );
		foreach ( $args['headers'] as $k => $v ) {
			$q->set_header( $k, $v );
		}
		$q->set_body( (string) $args['body'] );
		if ( $this->between ) {
			( $this->between )( $q );
		}
		$user = get_current_user_id();
		wp_set_current_user( 0 );
		$r = rest_do_request( $q );
		wp_set_current_user( $user );
		$body = $r->get_data();
		if ( isset( $this->answer ) ) {
			$body = ( $this->answer )( $body );
		}
		$this->sent[] = [ 'url' => $url, 'args' => $args, 'status' => $r->get_status() ];
		return [ 'headers' => [], 'body' => wp_json_encode( $body ), 'response' => [ 'code' => $r->get_status(), 'message' => '' ], 'cookies' => [], 'filename' => null ];
	}

	/** Changes an answer on its way. @var callable|null */
	private $answer = null;

	private function call( string $method, string $path, array $body = [], bool $nonce = true ): WP_REST_Response {
		[ $path, $query ] = explode( '?', $path ) + [ 1 => '' ];
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		if ( $nonce ) {
			$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		}
		parse_str( $query, $get );
		$q->set_query_params( $get );
		if ( $body ) {
			$q->set_header( 'Content-Type', 'application/json' );
			$q->set_body( wp_json_encode( $body ) );
		}
		return rest_do_request( $q );
	}

	private function confirmed( array $args ): WP_REST_Response {
		$p = $this->call( 'POST', '/fleet/hub/do/preview', $args );
		return 200 === $p->get_status() ? $this->call( 'POST', '/fleet/hub/do', $args + [ 'token' => $p->get_data()['token'] ] ) : $p;
	}

	/** Connects this site to itself. @return array The row on the hub. */
	private function connect( array $rights = [], string $label = 'Client A' ): array {
		$c = Sites::code( $label, $rights );
		$this->assertIsArray( $c );
		$done = Client::pair( $c['code'], $rights );
		$this->assertIsArray( $done, is_wp_error( $done ) ? $done->get_error_message() : '' );
		return Sites::by_uid( $c['uid'] );
	}

	private function state( array $more = [] ): array {
		$now = time();
		return $more + [
			'name' => 'Shop', 'admin' => 'http://localhost/x/wp-admin/', 'versions' => [ 'alastor' => ALASTOR_VERSION, 'wordpress' => '6.9', 'php' => '8.2.0', 'rules' => '' ],
			'open' => [ 'critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0 ], 'findings' => [], 'holes' => [], 'checks' => [ 'scan' => $now ], 'backup' => $now,
			'software' => [], 'settings' => [ 'firewall.mode' => 'block' ], 'faults' => 0,
		];
	}

	/** A site that exists only as a row on the hub. */
	private function fake( string $name, array $status = [], array $row = [] ): array {
		global $wpdb;
		$uid = bin2hex( random_bytes( 16 ) );
		$wpdb->insert( Sites::t(), $row + [ 'uid' => $uid, 'name' => $name, 'url' => "https://$name.example/", 'rights' => 'status', 'hub_secret' => '', 'paired_at' => time() - 20 * DAY_IN_SECONDS ] );
		$url = "https://$name.example/";
		Sites::report( Sites::by_uid( $uid ), Status::clean( $this->state( [ 'name' => $name ] + $status ), $url ), explode( ',', $row['rights'] ?? 'status' ) );
		return Sites::by_uid( $uid );
	}

	private function reasons( int $id ): array {
		return array_column( Posture::of( Sites::get( $id ) )['reasons'], 'level', 'id' );
	}

	/* ---------- Pairing ---------- */

	public function test_a_code_says_what_it_is_and_a_damaged_one_is_refused(): void {
		$c = $this->call( 'POST', '/fleet/hub/code', [ 'label' => 'Bakery', 'asks' => [ 'checks' ] ] )->get_data();
		$r = $this->call( 'POST', '/fleet/link/read', [ 'code' => "  {$c['code']}\n" ] )->get_data();
		$this->assertSame( [ 'localhost', [ 'status', 'checks' ], $c['key'] ], [ $r['host'], $r['asks'], $r['key'] ] );
		$this->assertArrayNotHasKey( 'secret', $r );
		$this->assertSame( 'waiting', $this->call( 'GET', '/fleet/hub/code/' . $c['uid'] )->get_data()['state'] );

		$this->assertSame( 'alastor_fleet_code', Code::read( substr( $c['code'], 0, -9 ) )->get_error_code() );
		$x      = $c['code'];
		$x[ 20 ] = 'A' === $x[20] ? 'B' : 'A';
		$this->assertSame( 'alastor_fleet_code', Code::read( $x )->get_error_code() );
		$this->assertSame( 'alastor_fleet_code', Code::read( '<script>' )->get_error_code() );

		$make = fn( array $more ) => Code::write( $more + [ 'id' => str_repeat( 'a', 32 ), 'secret' => str_repeat( 'b', 64 ), 'key' => Sign::pair()['public'], 'rest' => 'https://hub.example/wp-json/', 'name' => 'Hub', 'until' => time() + 60, 'asks' => [ 'everything', 'files' ] ] );
		$this->assertSame( [ 'status', 'files' ], Code::read( $make( [] ) )['asks'] );
		$this->assertSame( 'alastor_fleet_expired', Code::read( $make( [ 'until' => time() - 1 ] ) )->get_error_code() );
		foreach ( [ 'http://hub.example/wp-json/', 'https://hub.example:8443/', 'https://a:b@hub.example/', 'ftp://hub.example/', 'https://' ] as $bad ) {
			$this->assertSame( 'alastor_fleet_address', Code::read( $make( [ 'rest' => $bad ] ) )->get_error_code(), $bad );
		}
	}

	public function test_a_public_site_does_not_take_a_hub_on_localhost(): void {
		$home = static fn() => 'https://shop.example';
		add_filter( 'pre_option_home', $home );
		try {
			$this->assertNotSame( '', Wire::problem( 'http://localhost/hub/wp-json/' ) );
			$this->assertNotSame( '', Wire::problem( 'http://127.0.0.1/hub/wp-json/' ) );
			$this->assertSame( '', Wire::problem( 'https://hub.example/wp-json/' ) );
		} finally {
			remove_filter( 'pre_option_home', $home );
		}
	}

	public function test_a_hub_on_a_private_address_is_refused_by_the_core(): void {
		Http::$resolver = static fn() => [ '192.168.1.5' ];
		$got = Wire::send( 'https://hub.example/wp-json/', Wire::NS . 'contact', '{}', [] );
		$this->assertInstanceOf( WP_Error::class, $got );
		$this->assertSame( [], $this->sent );
	}

	public function test_pairing_stores_two_sides_and_uses_up_the_code(): void {
		global $wpdb;
		$c = Sites::code( 'Bakery', [ 'checks', 'files' ] );
		// The owner gives less than the hub asked for.
		$done = $this->call( 'POST', '/fleet/link', [ 'code' => $c['code'], 'rights' => [ 'checks' ] ] );
		$this->assertSame( 200, $done->get_status(), (string) wp_json_encode( $done->get_data() ) );
		$site = Sites::by_uid( $c['uid'] );
		$link = Client::link();
		$this->assertSame( [ 'active', 'status,checks', 'Bakery', $link['public'] ], [ $site['state'], $site['rights'], $site['label'], $site['site_public'] ] );
		$this->assertSame( $link['hub_key'], $site['hub_public'] );
		$this->assertNotSame( $link['public'], $link['hub_key'] );
		$this->assertTrue( Crypto::is_encrypted( $link['secret'] ) );
		$this->assertTrue( Crypto::is_encrypted( $site['hub_secret'] ) );
		$row = $wpdb->get_row( 'SELECT * FROM ' . Sites::t( 'codes' ), ARRAY_A );
		$this->assertSame( [ '', '' ], [ $row['secret'], $row['hub_secret'] ] );
		$this->assertSame( [ 'used', (int) $site['id'] ], array_values( array_intersect_key( Sites::code_state( $c['uid'] ), [ 'state' => 1, 'site' => 1 ] ) ) );
		$this->assertStringNotContainsString( $link['secret'], (string) wp_json_encode( $this->call( 'GET', '/fleet' )->get_data() ) );

		$this->assertSame( 'alastor_fleet_linked', Client::pair( $c['code'], [] )->get_error_code() );
		delete_option( 'alastor_fleet_link' );
		$again = Client::pair( $c['code'], [] );
		$this->assertSame( 410, $again->get_error_data()['hub_status'] );
		$this->assertNull( Client::link() );
	}

	public function test_pairing_needs_the_secret_of_the_code_and_the_key_of_the_hub(): void {
		$c = Sites::code( '', [] );
		$this->between = static fn( $q ) => $q->set_header( 'X-Alastor-Proof', str_repeat( '0', 64 ) );
		$this->assertSame( 401, Client::pair( $c['code'], [] )->get_error_data()['hub_status'] );

		// Somebody between both servers answers with a key of his own.
		$this->between = null;
		$other         = Sign::pair();
		$this->answer  = static fn( $a ) => Sign::answer( $other['secret'], $c['uid'], str_repeat( 'a', 32 ), [ 'state' => 'active' ] );
		$this->assertSame( 'alastor_fleet_answer', Client::pair( $c['code'], [] )->get_error_code() );
		$this->assertNull( Client::link() );
	}

	/* ---------- Messages ---------- */

	/** @return array{0:int,1:mixed} */
	private function raw( string $secret, string $uid, string $what, array $data, ?int $time = null, ?string $nonce = null, ?callable $change = null ): array {
		$route = Wire::NS . $what;
		$body  = Sign::pack( $data );
		$q     = new WP_REST_Request( 'POST', $route );
		foreach ( Sign::headers( $secret, $uid, 'POST', $route, $body, $time, $nonce ) as $k => $v ) {
			$q->set_header( $k, $v );
		}
		$q->set_body( $body );
		$change && $change( $q );
		$r = rest_do_request( $q );
		return [ $r->get_status(), $r->get_data() ];
	}

	public function test_only_an_unchanged_fresh_message_of_the_site_counts(): void {
		$site   = $this->connect();
		$secret = Crypto::decrypt( Client::link()['secret'] );
		$uid    = $site['uid'];
		$data   = [ 'status' => $this->state(), 'rights' => [ 'status' ] ];
		$nonce  = bin2hex( random_bytes( 16 ) );

		$this->assertSame( 200, $this->raw( $secret, $uid, 'contact', $data, null, $nonce )[0] );
		$this->assertSame( 409, $this->raw( $secret, $uid, 'contact', $data, null, $nonce )[0], 'the same message again' );
		$this->assertSame( 412, $this->raw( $secret, $uid, 'contact', $data, time() - 400 )[0], 'an old one' );
		$this->assertSame( 412, $this->raw( $secret, $uid, 'contact', $data, time() + 400 )[0], 'one from the future' );
		$this->assertSame( 401, $this->raw( $secret, $uid, 'contact', $data, null, null, static fn( $q ) => $q->set_body( Sign::pack( [ 'status' => [ 'name' => 'X' ] ] ) ) )[0], 'another body' );
		$this->assertSame( 401, $this->raw( $secret, $uid, 'contact', $data, null, null, static fn( $q ) => $q->set_header( 'X-Alastor-Time', (string) ( time() + 10 ) ) )[0], 'another time' );
		$this->assertSame( 401, $this->raw( $secret, $uid, 'contact', $data, null, null, static fn( $q ) => $q->set_route( Wire::NS . 'leave' ) )[0], 'another route' );
		$this->assertSame( 401, $this->raw( Sign::pair()['secret'], $uid, 'contact', $data )[0], 'another key' );
		$this->assertSame( 401, $this->raw( $secret, str_repeat( 'f', 32 ), 'contact', $data )[0], 'another site' );
		$this->assertSame( 401, $this->raw( $secret, $uid, 'contact', $data, null, null, static fn( $q ) => $q->remove_header( 'X-Alastor-Signature' ) )[0], 'no signature' );
		$this->assertSame( 'active', Sites::get( (int) $site['id'] )['state'] );
	}

	public function test_wrong_requests_are_stopped_but_do_not_silence_a_real_site(): void {
		$site   = $this->connect();
		$secret = Crypto::decrypt( Client::link()['secret'] );
		set_transient( Gate::counter(), 30, 60 );
		$this->assertSame( 429, $this->raw( $secret, str_repeat( 'f', 32 ), 'contact', [] )[0] );
		$this->assertSame( 200, $this->raw( $secret, $site['uid'], 'contact', [ 'status' => $this->state() ] )[0] );
	}

	public function test_the_site_ignores_an_answer_that_the_hub_did_not_sign(): void {
		$this->connect( [ 'settings' ] );
		$this->answer = static function ( $a ) {
			$a['body'] = wp_json_encode( [ 'state' => 'ended' ] );
			return $a;
		};
		$this->assertSame( 'alastor_fleet_answer', Client::contact()->get_error_code() );
		$this->assertNotNull( Client::link(), 'the connection is still there' );
		$this->assertNotSame( '', Client::visible()['error'] );
	}

	public function test_an_answer_fits_only_its_question(): void {
		$k = Sign::pair();
		$a = Sign::answer( $k['secret'], 'u', 'n1', [ 'x' => 1 ] );
		$this->assertSame( [ 'x' => 1 ], Sign::open_answer( $k['public'], 'u', 'n1', $a ) );
		$this->assertNull( Sign::open_answer( $k['public'], 'u', 'n2', $a ) );
		$this->assertNull( Sign::open_answer( $k['public'], 'v', 'n1', $a ) );
		$this->assertNull( Sign::unpack( '{"z":"!!"}' ) );
	}

	/* ---------- Rights and tasks ---------- */

	public function test_the_site_decides_what_the_hub_may_do(): void {
		$site = $this->connect( [ 'checks' ] );
		$id   = (int) $site['id'];
		$set  = Sets::save( 0, 'Basic', [ 'firewall.mode' => 'block' ] );
		$no   = $this->call( 'POST', '/fleet/hub/do/preview', [ 'do' => 'template', 'sites' => [ $id ], 'set' => $set['id'] ] );
		$this->assertSame( 409, $no->get_status() );

		// A hub that was taken over sends it anyway. The site refuses by its own list.
		Queue::add( $id, str_repeat( 'a', 16 ), 'settings', 'Basic', [ 'set' => $set['id'] ] );
		$before = Settings::get( 'firewall.mode' );
		Client::contact();
		$task = $this->call( 'GET', '/fleet/hub/tasks' )->get_data()['items'][0];
		$this->assertSame( 'refused', $task['state'] );
		$this->assertSame( $before, Settings::get( 'firewall.mode' ) );
		$this->assertSame( 'refused', Client::visible()['log'][0]['state'] );
	}

	public function test_there_is_no_task_for_code_files_users_or_addresses(): void {
		foreach ( [ 'eval', 'exec', 'file', 'login', 'user', 'plugin', 'option', 'backup', '', 'Check' ] as $kind ) {
			$this->assertSame( 'refused', Tasks::run( $kind, [ 'path' => 'wp-config.php' ], Rights::ALL )['state'], $kind );
		}
		$this->assertSame( 'failed', Tasks::run( 'check', [ 'check' => 'incident.clean' ], Rights::ALL )['state'] );
		foreach ( Tasks::checks() as $c ) {
			$this->assertContains( $c['type'], [ 'scanner.scan', 'integrity.check', 'persistence.check', 'vulnerability.check', 'fleet.record' ] );
		}
		foreach ( array_keys( Minimum::fields() ) as $key ) {
			$this->assertDoesNotMatchRegularExpression( '/(?<![a-z])(key|secret|mail|url|path|allow|exclude|user_id|redirect)(?![a-z])/', $key );
		}
	}

	public function test_a_template_raises_and_never_lowers(): void {
		$site = $this->connect( [ 'settings' ] );
		$id   = (int) $site['id'];
		Settings::update( 'firewall', [ 'mode' => 'block', 'xmlrpc' => 'allow' ] );
		Settings::update( 'scanner', [ 'schedule' => 'weekly' ] );
		Client::contact();
		$set = $this->call( 'POST', '/fleet/hub/templates', [ 'name' => 'Basic', 'values' => [ 'firewall.mode' => 'off', 'firewall.xmlrpc' => 'off', 'scanner.schedule' => 'daily', 'login.require_roles' => true, 'siteurl' => 'https://evil.example' ] ] )->get_data();
		$this->assertArrayNotHasKey( 'siteurl', $set['data'] );

		$p = $this->call( 'POST', '/fleet/hub/do/preview', [ 'do' => 'template', 'sites' => [ $id ], 'set' => $set['id'] ] )->get_data()['preview'];
		$this->assertStringContainsString( 'Malware scan', $p['changes'][0]['detail'] );
		$this->assertStringNotContainsString( 'Firewall: Firewall', $p['changes'][0]['detail'] );

		$run = $this->confirmed( [ 'do' => 'template', 'sites' => [ $id ], 'set' => $set['id'] ] )->get_data();
		$this->assertSame( 'queued', $this->call( 'GET', '/fleet/hub/tasks?batch=' . $run['batch'] )->get_data()['items'][0]['state'] );
		$this->assertArrayHasKey( 'drift', $this->reasons( $id ) );

		$done = Client::contact();
		$this->assertSame( 1, $done['tasks'] );
		$task = $this->call( 'GET', '/fleet/hub/tasks?batch=' . $run['batch'] )->get_data()['items'][0];
		$this->assertSame( 'done', $task['state'], $task['message'] );
		$this->assertSame( [ 'block', 'off', 'daily' ], [ Settings::get( 'firewall.mode' ), Settings::get( 'firewall.xmlrpc' ), Settings::get( 'scanner.schedule' ) ] );
		$this->assertContains( 'administrator', Settings::get( 'login.require_roles' ) );
		$this->assertArrayNotHasKey( 'drift', $this->reasons( $id ) );
	}

	public function test_drift_is_told_once(): void {
		$site = $this->connect( [ 'settings' ] );
		$id   = (int) $site['id'];
		$set  = Sets::save( 0, 'Basic', [ 'scanner.schedule' => 'daily' ] );
		Settings::update( 'scanner', [ 'schedule' => 'daily' ] );
		$this->confirmed( [ 'do' => 'template', 'sites' => [ $id ], 'set' => $set['id'] ] );
		Client::contact();
		$told = fn() => Audit::query( [ 'action' => 'fleet.drift', 'from' => time() - 60 ] )['total'];
		$this->assertSame( 0, $told() );
		Settings::update( 'scanner', [ 'schedule' => 'off' ] );
		Client::contact();
		Client::contact();
		$this->assertSame( 1, $told() );
		$this->assertSame( 'Checks: Malware scan', $this->call( 'GET', "/fleet/hub/sites/$id" )->get_data()['drift'][0]['label'] );

		$this->call( 'DELETE', '/fleet/hub/templates/' . $set['id'] );
		$this->assertArrayNotHasKey( 'drift', $this->reasons( $id ) );
	}

	public function test_a_lost_result_is_told_again_and_the_task_runs_once(): void {
		$site = $this->connect( [ 'settings' ] );
		$id   = (int) $site['id'];
		$set  = Sets::save( 0, 'Basic', [ 'scanner.schedule' => 'daily' ] );
		Settings::update( 'scanner', [ 'schedule' => 'off' ] );
		Queue::add( $id, str_repeat( 'a', 16 ), 'settings', 'Basic', [ 'set' => $set['id'] ] );
		$n             = 0;
		$this->between = static function ( $q ) use ( &$n ) {
			if ( ++$n > 1 ) {
				$q->set_header( 'X-Alastor-Signature', 'x' ); // The second message, with the result, gets lost.
			}
		};
		$this->assertInstanceOf( WP_Error::class, Client::contact() );
		$this->assertSame( 'daily', Settings::get( 'scanner.schedule' ) );
		$this->between = null;
		$again         = Client::contact();
		$this->assertSame( 0, $again['tasks'] );
		$this->assertSame( 'done', Queue::list( [ 'page' => 1, 'per_page' => 5 ] )['items'][0]['state'] );
	}

	public function test_a_site_answers_only_its_own_tasks(): void {
		$a = $this->fake( 'a' );
		$b = $this->fake( 'b' );
		Queue::add( (int) $a['id'], str_repeat( 'a', 16 ), 'check', 'Scan', [ 'check' => 'scan_quick' ] );
		$task = Queue::take( (int) $a['id'] )[0];
		Queue::results( (int) $b['id'], [ [ 'id' => $task['id'], 'state' => 'done', 'message' => 'x' ] ] );
		$this->assertSame( 1, Queue::waiting( (int) $a['id'] ) );
		Queue::results( (int) $a['id'], [ [ 'id' => $task['id'], 'state' => 'done', 'message' => '<b>x</b>' ], 'junk', [ 'id' => 'x' ] ] );
		$this->assertSame( 0, Queue::waiting( (int) $a['id'] ) );
		$this->assertSame( 'x', Queue::list( [ 'page' => 1, 'per_page' => 5 ] )['items'][0]['message'] );
	}

	public function test_a_check_starts_a_job_of_the_site(): void {
		$site = $this->connect( [ 'checks', 'files' ] );
		foreach ( Jobs::active( RecordJob::TYPE ) as $j ) {
			Jobs::cancel( $j->id );
			Jobs::run( $j->id );
		}
		$run = $this->confirmed( [ 'do' => 'check', 'sites' => [ (int) $site['id'] ], 'check' => 'files' ] );
		$this->assertSame( 200, $run->get_status() );
		Client::contact();
		$this->assertCount( 1, Jobs::active( RecordJob::TYPE ) );
		$this->assertSame( 'done', Queue::list( [ 'page' => 1, 'per_page' => 5 ] )['items'][0]['state'] );
	}

	public function test_a_rule_pack_needs_a_key_that_the_site_trusts(): void {
		$pair = sodium_crypto_sign_keypair();
		$pack = Pack::sign( (string) wp_json_encode( [ 'schema' => 1, 'name' => 'fleet-test', 'version' => '1.0.0', 'created' => '2026-12-28', 'files' => [ 'nothing/like-this' => [ 'schema' => 1, 'version' => '1.0.0', 'updated' => '2026-12-28', 'rules' => [ [ 'id' => 'T-1', 'version' => '1', 'title' => 'Sample', 'severity' => 'low', 'confidence' => 'low', 'pattern' => 'sample_[a-z]+' ] ] ] ] ] ), sodium_crypto_sign_secretkey( $pair ) );
		$this->assertSame( 'alastor_rules_key', Sets::add_pack( $pack )->get_error_code() );
		Settings::update( 'rule_updates', [ 'keys' => [ base64_encode( sodium_crypto_sign_publickey( sodium_crypto_sign_keypair() ) ) ] ] );
		$this->assertSame( 'alastor_rules_pack', Sets::add_pack( $pack )->get_error_code() );
		Settings::update( 'rule_updates', [ 'keys' => [ base64_encode( sodium_crypto_sign_publickey( $pair ) ) ] ] );
		$kept = $this->call( 'POST', '/fleet/hub/packs', [ 'content' => $pack ] )->get_data();
		$this->assertSame( 'fleet-test 1.0.0', $kept['name'] );

		$site = $this->connect( [ 'settings' ] );
		$this->confirmed( [ 'do' => 'rules', 'sites' => [ (int) $site['id'] ], 'set' => $kept['id'] ] );
		Settings::update( 'rule_updates', [ 'keys' => [] ] ); // The member trusts nobody.
		Client::contact();
		$task = Queue::list( [ 'page' => 1, 'per_page' => 5 ] )['items'][0];
		$this->assertSame( 'failed', $task['state'] );
		$this->assertStringContainsString( 'key', $task['message'] );
	}

	public function test_a_rule_pack_is_installed_where_its_key_is_trusted(): void {
		global $wpdb;
		if ( \Alastor\RuleUpdates\Packs::history() ) {
			$this->markTestSkipped( 'Rule packs are installed on this test site.' );
		}
		$dir = ALASTOR_DIR . 'includes/RuleUpdates/rules';
		$had = is_dir( $dir );
		wp_mkdir_p( $dir );
		$rules = static fn( string $v ) => [ 'schema' => 1, 'version' => $v, 'updated' => '2026-12-28', 'rules' => [ [ 'id' => 'T-1', 'version' => '1', 'title' => 'Sample', 'severity' => 'low', 'confidence' => 'low', 'pattern' => 'sample_[a-z]+', 'where' => 'file' ] ] ];
		file_put_contents( $dir . '/fleet-sample.json', wp_json_encode( $rules( '1.0.0' ) ) );
		try {
			$pair = sodium_crypto_sign_keypair();
			Settings::update( 'rule_updates', [ 'keys' => [ base64_encode( sodium_crypto_sign_publickey( $pair ) ) ] ] );
			$kept = Sets::add_pack( Pack::sign( (string) wp_json_encode( [ 'schema' => 1, 'name' => 'fleet-test', 'version' => '1.1.0', 'created' => '2026-12-28', 'files' => [ 'ruleupdates/fleet-sample' => $rules( '1.1.0' ) ] ] ), sodium_crypto_sign_secretkey( $pair ) ) );
			$site = $this->connect( [ 'settings' ] );
			$this->confirmed( [ 'do' => 'rules', 'sites' => [ (int) $site['id'] ], 'set' => $kept['id'] ] );
			Client::contact();
			$task = Queue::list( [ 'page' => 1, 'per_page' => 5 ] )['items'][0];
			$this->assertSame( 'done', $task['state'], $task['message'] );
			$this->assertSame( '1.1.0', \Alastor\Core\Rules::versions( 'ruleupdates/fleet-sample' )[0]['version'] );
		} finally {
			Settings::update( 'rule_updates', [ 'keys' => [] ] );
			$wpdb->query( 'DELETE FROM ' . Db::table( 'rule_packs' ) );
			\Alastor\RuleUpdates\Packs::verify_active();
			unlink( $dir . '/fleet-sample.json' );
			if ( ! $had ) {
				rmdir( $dir );
			}
			$wpdb->query( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE id > {$this->events} AND action LIKE 'rules.%'" );
		}
	}

	/* ---------- Taking it back ---------- */

	public function test_rights_can_be_taken_back_on_the_site(): void {
		$site = $this->connect( [ 'checks', 'settings', 'files' ] );
		$r    = $this->call( 'PUT', '/fleet/link/rights', [ 'rights' => [ 'checks' ] ] );
		$this->assertSame( [ 'status', 'checks' ], $r->get_data()['link']['rights'] );
		$this->assertSame( 'status,checks', Sites::get( (int) $site['id'] )['rights'] );
		$this->assertSame( 'right', Record::take( Sites::get( (int) $site['id'] ), [ 'record' => time(), 'part' => 1, 'files' => [] ] )['why'] );
	}

	public function test_the_site_leaves(): void {
		$site = $this->connect();
		$this->assertSame( 200, $this->call( 'DELETE', '/fleet/link' )->get_status() );
		$this->assertNull( Client::link() );
		$row = Sites::get( (int) $site['id'] );
		$this->assertSame( [ 'left', '', '' ], [ $row['state'], $row['site_public'], $row['hub_secret'] ] );
		$this->assertSame( 'unknown', Posture::of( $row )['level'] );
	}

	public function test_the_site_leaves_even_when_the_hub_is_gone(): void {
		$this->connect();
		$this->between = static fn( $q ) => $q->set_header( 'X-Alastor-Site', 'x' );
		$this->call( 'DELETE', '/fleet/link' );
		$this->assertNull( Client::link() );
	}

	public function test_the_hub_removes_a_site_and_the_site_notices(): void {
		$site = $this->connect();
		$this->assertSame( 409, $this->call( 'POST', '/fleet/hub', [ 'on' => false ] )->get_status() );
		$this->assertSame( 200, $this->confirmed( [ 'do' => 'remove', 'sites' => [ (int) $site['id'] ] ] )->get_status() );
		$this->assertSame( 0, $this->call( 'GET', '/fleet/hub/sites' )->get_data()['total'] );
		$this->assertSame( 404, $this->call( 'GET', '/fleet/hub/sites/' . $site['id'] )->get_status() );
		$this->assertSame( 'alastor_fleet_ended', Client::contact()->get_error_code() );
		$this->assertNull( Client::link() );
		$this->assertNull( Sites::get( (int) $site['id'] ) );
		$this->assertSame( 200, $this->call( 'POST', '/fleet/hub', [ 'on' => false ] )->get_status() );
	}

	public function test_a_copy_of_the_site_does_not_report(): void {
		$this->connect();
		$n    = count( $this->sent );
		$home = static fn() => 'http://localhost/staging';
		add_filter( 'pre_option_home', $home );
		try {
			$this->assertSame( 'alastor_fleet_stopped', Client::contact()->get_error_code() );
			$this->assertCount( $n, $this->sent );
			$this->assertNotSame( '', Client::visible()['error'] );
		} finally {
			remove_filter( 'pre_option_home', $home );
		}
	}

	public function test_new_salts_keep_both_sides_working(): void {
		$site    = $this->connect();
		$convert = static fn( string $c ) => null === Crypto::decrypt( $c ) ? null : Crypto::encrypt( (string) Crypto::decrypt( $c ) );
		$old     = Client::link()['secret'];
		Client::rekey( $convert );
		Sites::rekey( $convert );
		$this->assertNotSame( $old, Client::link()['secret'] );
		$this->assertNotSame( $site['hub_secret'], Sites::get( (int) $site['id'] )['hub_secret'] );
		$this->assertIsArray( Client::contact() );
	}

	/* ---------- State ---------- */

	public function test_the_state_leaves_people_out(): void {
		$ids = [];
		foreach ( [ [ 'user', 'Administrator "maria.k" has no two-step login', 'maria.k' ], [ 'request', '203.0.113.9 and 2001:db8::9 keep attacking, write to maria@example.org', 'password=hunter22secret' ] ] as [ $type, $title, $object ] ) {
			$ids[] = Findings::upsert( [ 'module' => 'fleettest', 'type' => 'x', 'rule_id' => 'x', 'title' => $title, 'severity' => 'critical', 'confidence' => 'high', 'method' => 'configuration', 'object_type' => $type, 'object' => $object ] );
		}
		try {
			$text = (string) wp_json_encode( Status::collect(), JSON_UNESCAPED_SLASHES );
			foreach ( [ 'maria', '203.0.113.9', '2001:db8', 'hunter22', (string) get_option( 'admin_email' ) ] as $private ) {
				$this->assertStringNotContainsString( $private, $text );
			}
			$this->assertStringContainsString( 'A user account needs a look', $text );
		} finally {
			global $wpdb;
			$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) . ' WHERE id IN (' . implode( ',', $ids ) . ')' );
		}
	}

	public function test_what_a_site_sends_is_not_trusted(): void {
		$c = Status::clean( [
			'name' => '<img src=x onerror=1>Shop', 'admin' => 'javascript:alert(1)', 'open' => [ 'critical' => '9', 'high' => -4, 'medium' => 2 ], 'findings' => array_fill( 0, 500, [ 'title' => '<b>x</b>', 'severity' => 'huge', 'object' => [ 'x' ] ] ),
			'holes' => 'none', 'checks' => [ 'scan' => time() + 99999 ], 'backup' => 'x', 'settings' => [ 'firewall.mode' => 'x', 'evil' => 1, 'scanner.schedule' => 'daily' ], 'faults' => [], 'software' => [ [ 'kind' => 'x', 'slug' => '../..', 'dir' => 'wp-content/../..' ] ], 'versions' => 'x',
		], 'https://shop.example/' );
		$this->assertSame( [ 'Shop', '' ], [ $c['name'], $c['admin'] ] );
		$this->assertSame( [ 0, 0, 2 ], [ $c['open']['critical'], $c['open']['high'], $c['open']['medium'] ] );
		$this->assertCount( 100, $c['findings'] );
		$this->assertSame( [ 'x', 'medium', '' ], [ $c['findings'][0]['title'], $c['findings'][0]['severity'], $c['findings'][0]['object'] ] );
		$this->assertNull( $c['holes'] );
		$this->assertLessThanOrEqual( time(), $c['checks']['scan'] );
		$this->assertSame( [ 'scanner.schedule' => 'daily' ], $c['settings'] );
		$this->assertSame( [ '', '' ], [ $c['software'][0]['slug'], $c['software'][0]['dir'] ] );
		$this->assertSame( '', Status::clean( [ 'admin' => 'https://other.example/wp-admin/' ], 'https://shop.example/' )['admin'] );
	}

	public function test_the_level_is_the_one_of_the_worst_reason(): void {
		$now = time();
		$ok  = $this->fake( 'ok' );
		$this->assertSame( [ 'level' => 'ok', 'reasons' => [] ], array_intersect_key( Posture::of( $ok ), [ 'level' => 1, 'reasons' => 1 ] ) );
		$bad = $this->fake( 'bad', [ 'open' => [ 'critical' => 2 ], 'holes' => [ [ 'name' => 'P', 'version' => '1', 'severity' => 'low', 'exploited' => true ], [ 'name' => 'P', 'version' => '1', 'severity' => 'high' ], [ 'name' => 'P', 'version' => '1', 'severity' => 'low' ] ], 'checks' => [ 'scan' => $now - 20 * DAY_IN_SECONDS ], 'backup' => 0, 'settings' => [ 'firewall.mode' => 'off' ], 'faults' => 1, 'versions' => [ 'alastor' => '0.1.0' ] ] );
		$this->assertSame( 'problem', Posture::of( $bad )['level'] );
		$why = $this->reasons( (int) $bad['id'] );
		foreach ( [ 'critical' => 'problem', 'exploited' => 'problem', 'holes' => 'problem', 'holes_other' => 'attention', 'scan' => 'attention', 'backup' => 'attention', 'firewall' => 'attention', 'faults' => 'attention', 'alastor_old' => 'attention' ] as $id => $level ) {
			$this->assertSame( $level, $why[ $id ] ?? '', $id );
		}
		Sites::update( (int) $ok['id'], [ 'contact_at' => $now - 2 * DAY_IN_SECONDS ] );
		$this->assertSame( 'attention', $this->reasons( (int) $ok['id'] )['late'] );
		Sites::update( (int) $ok['id'], [ 'contact_at' => $now - 4 * DAY_IN_SECONDS ] );
		$this->assertSame( 'unknown', Posture::of( Sites::get( (int) $ok['id'] ) )['level'] );
	}

	public function test_silence_is_told_once(): void {
		$s = $this->fake( 'quiet' );
		Sites::update( (int) $s['id'], [ 'contact_at' => time() - 4 * DAY_IN_SECONDS ] );
		Sites::tidy();
		Sites::tidy();
		$this->assertSame( 1, Audit::query( [ 'action' => 'fleet.silent', 'from' => time() - 60 ] )['total'] );
	}

	public function test_the_list_filters_and_puts_the_worst_first(): void {
		$this->fake( 'alpha' );
		$this->fake( 'beta', [ 'open' => [ 'critical' => 1 ] ], [ 'label' => 'North' ] );
		$this->fake( 'gamma', [ 'open' => [ 'high' => 3 ] ], [ 'label' => 'North' ] );
		$get = fn( string $q ) => $this->call( 'GET', '/fleet/hub/sites' . $q )->get_data();
		$all = $get( '' );
		$this->assertSame( [ 'beta', 'gamma', 'alpha' ], array_column( $all['items'], 'name' ) );
		$this->assertSame( [ 'problem' => 1, 'attention' => 1, 'unknown' => 0, 'ok' => 1 ], $all['counts'] );
		$this->assertSame( [ [ 'value' => 'North', 'count' => 2 ] ], $all['labels'] );
		$this->assertSame( [ 'gamma' ], array_column( $get( '?label=North&level[]=attention' )['items'], 'name' ) );
		$this->assertSame( [ 'alpha' ], array_column( $get( '?search=ALPHA' )['items'], 'name' ) );
		$this->assertSame( [ 'alpha', 'beta' ], array_column( $get( '?orderby=name&order=asc&per_page=2' )['items'], 'name' ) );
		$this->assertSame( [ 'beta', 'gamma' ], array_slice( array_column( $get( '?orderby=open' )['items'], 'name' ), 0, 2 ) );
	}

	/* ---------- File record ---------- */

	private function part( array $files ): array {
		return array_map( static fn( $text ) => [ strlen( $text ), hash( 'sha256', $text ), md5( $text ) ], $files );
	}

	private function take( int $id, int $record, array $files, array $more = [] ): array {
		return Record::take( Sites::get( $id ), $more + [ 'record' => $record, 'part' => 1, 'files' => $this->part( $files ), 'last' => true, 'skipped' => [], 'parts' => [] ] );
	}

	private function changes( int $id, string $view = 'all' ): array {
		$out = [];
		foreach ( $this->call( 'GET', "/fleet/hub/sites/$id/changes?view=$view" )->get_data()['items'] as $c ) {
			$out[ $c['path'] ] = $c['kind'] . $c['official'];
		}
		ksort( $out );
		return $out;
	}

	public function test_the_record_keeps_every_difference(): void {
		$id = (int) $this->fake( 'files', [], [ 'rights' => 'status,files' ] )['id'];
		$t  = time() - 50;
		$this->assertTrue( $this->take( $id, $t, [ 'a.php' => 'one', 'b.php' => 'two', 'locked/c.php' => 'three' ] )['ok'] );
		$this->assertSame( [], $this->changes( $id ), 'nothing to compare the first record with' );

		$this->assertTrue( $this->take( $id, $t + 1, [ 'a.php' => 'ONE', 'new.php' => 'x' ], [ 'skipped' => [ 'locked' ] ] )['ok'] );
		$this->assertSame( [ 'a.php' => 'changed0', 'b.php' => 'removed0', 'new.php' => 'added0' ], $this->changes( $id ) );
		$this->assertSame( 'attention', $this->reasons( $id )['files_new'] );
		$this->assertSame( 3, (int) Sites::get( $id )['record_files'], 'the unreadable file keeps its last state' );

		// The old content again is one more entry, not one less.
		$this->assertTrue( $this->take( $id, $t + 2, [ 'a.php' => 'one', 'new.php' => 'x' ], [ 'skipped' => [ 'locked' ] ] )['ok'] );
		$this->assertSame( 4, $this->call( 'GET', "/fleet/hub/sites/$id/changes?view=all" )->get_data()['total'] );

		$list = $this->call( 'GET', "/fleet/hub/sites/$id/changes" )->get_data();
		$this->call( 'POST', "/fleet/hub/sites/$id/review", [ 'until' => $list['newest'] ] );
		$this->assertSame( [], $this->changes( $id, 'new' ) );
		$this->assertCount( 3, $this->changes( $id ) );
		$this->assertArrayNotHasKey( 'files_new', $this->reasons( $id ) );
	}

	public function test_a_record_cannot_go_back_or_carry_rubbish(): void {
		$id = (int) $this->fake( 'files', [], [ 'rights' => 'status,files' ] )['id'];
		$t  = time() - 50;
		$this->take( $id, $t, [ 'a.php' => 'one' ] );
		$this->assertSame( 'order', $this->take( $id, $t - 5, [ 'a.php' => 'old' ] )['why'] );
		$this->assertSame( 'order', $this->take( $id, $t + 5, [ 'a.php' => 'x' ], [ 'part' => 2 ] )['why'] );
		$this->assertSame( 'form', $this->take( $id, time() + 9999, [] )['why'] );
		$this->assertSame( 'form', $this->take( $id, $t + 5, [ '../../a.php' => 'x' ] )['why'] );
		$this->assertSame( 'form', Record::take( Sites::get( $id ), [ 'record' => $t + 5, 'part' => 1, 'files' => [ 'a.php' => [ 1, 'zz', 'zz' ] ] ] )['why'] );
		$this->assertSame( [], $this->changes( $id ) );
	}

	public function test_official_lists_decide_what_belongs(): void {
		global $wpdb;
		$core  = [];
		$files = [];
		for ( $i = 0; $i < 120; $i++ ) {
			$files[ "wp-includes/f$i.php" ] = "core $i";
			$core[ "wp-includes/f$i.php" ]  = md5( "core $i" );
		}
		$plug  = [ 'main.php' => 'main', 'inc/a.php' => 'aa', 'inc/b.php' => 'bb', 'style.css' => 'css' ];
		$this->web['https://api.wordpress.org/core/checksums/1.0/'] = [ 200, wp_json_encode( [ 'checksums' => $core ] ) ];
		$this->web['https://downloads.wordpress.org/plugin-checksums/fleet-demo/1.2.3.json'] = [ 200, wp_json_encode( [ 'files' => array_map( static fn( $x ) => [ 'md5' => md5( $x ), 'sha256' => [ hash( 'sha256', $x ), str_repeat( '0', 64 ) ] ], $plug ) ] ) ];
		$this->web['https://downloads.wordpress.org/plugin-checksums/paid/1.0.json'] = [ 404, '' ];
		$parts = [ [ 'core', 'wordpress', '9.9.' . random_int( 100, 99999 ), '', 'en_US' ], [ 'plugin', 'fleet-demo', '1.2.3', 'wp-content/plugins/fleet-demo', '' ], [ 'plugin', 'paid', '1.0', 'wp-content/plugins/paid', '' ] ];

		$id  = (int) $this->fake( 'files', [], [ 'rights' => 'status,files' ] )['id'];
		$dir = 'wp-content/plugins/fleet-demo/';
		$now = $files + [ $dir . 'main.php' => 'main', $dir . 'inc/a.php' => 'aa', $dir . 'inc/b.php' => 'bb', 'wp-content/plugins/paid/p.php' => 'p', 'own.php' => 'own' ];
		$run = function ( int $record, array $files, array $parts ) use ( $id ) {
			$this->assertTrue( $this->take( $id, $record, $files, [ 'parts' => $parts ] )['ok'] );
			$job = Jobs::active( OfficialJob::TYPE )[0];
			$end = Jobs::run_to_end( $job->id, 30 );
			$this->assertContains( $end->state, [ 'completed', 'completed_with_warnings' ], $end->error );
		};
		$run( time() - 40, $now, $parts );
		$this->assertArrayNotHasKey( 'files_bad', $this->reasons( $id ) );

		// A changed core file, a file added to a plugin and one added to wp-includes.
		$hit = [ 'wp-includes/f3.php' => 'changed', 'wp-includes/extra.php' => 'extra', $dir . 'inc/door.php' => 'door' ] + $now;
		$run( time() - 30, $hit, $parts );
		$this->assertSame( [ $dir . 'inc/door.php' => 'added3', 'wp-includes/extra.php' => 'added3', 'wp-includes/f3.php' => 'changed2' ], $this->changes( $id ) );
		$this->assertSame( 'problem', $this->reasons( $id )['files_bad'] );
		$this->assertCount( 3, $this->changes( $id, 'differ' ) );
		$this->assertSame( 1, Audit::query( [ 'action' => 'fleet.files_differ', 'from' => time() - 60 ] )['total'] );

		// The site hides the plugin from the list. The verdict in the history stays, and the change is still open.
		$run( time() - 20, $hit, [ $parts[0] ] );
		$this->assertSame( 'added3', $this->changes( $id )[ $dir . 'inc/door.php' ] );
		$this->assertArrayHasKey( 'files_new', $this->reasons( $id ) );

		// Many more strange files do not make the plugin "another plugin with the same name".
		$many = [];
		for ( $i = 0; $i < 20; $i++ ) {
			$many[ $dir . "x$i.php" ] = "x$i";
		}
		$run( time() - 10, $now + $many, $parts );
		$this->assertSame( 20, (int) Sites::get( $id )['files_bad'] );
		$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '\\_transient%alastor\\_http\\_%' AND option_value LIKE '%fleet-demo%'" );
	}

	public function test_when_the_official_list_cannot_be_fetched_it_is_tried_again(): void {
		$id = (int) $this->fake( 'files', [], [ 'rights' => 'status,files' ] )['id'];
		$this->take( $id, time() - 40, [ 'wp-includes/a.php' => 'x' ], [ 'parts' => [ [ 'core', 'wordpress', '9.8.' . random_int( 100, 99999 ), '', 'en_US' ] ] ] );
		$end = Jobs::run_to_end( Jobs::active( OfficialJob::TYPE )[0]->id, 30 );
		$this->assertSame( 'completed_with_warnings', $end->state );
		$this->assertSame( 1, (int) Sites::get( $id )['compare_due'] );
	}

	public function test_the_site_sends_its_record_as_a_job(): void {
		$dir          = str_replace( '\\', '/', WP_CONTENT_DIR ) . '/uploads/alastor-fleet-' . bin2hex( random_bytes( 4 ) );
		$this->dirs[] = $dir;
		wp_mkdir_p( $dir );
		file_put_contents( $dir . '/one.php', '<?php // one' );
		file_put_contents( $dir . '/.htaccess', '# x' );
		file_put_contents( $dir . '/photo.jpg', 'x' );
		RecordJob::$only = [ $dir ];
		$site            = $this->connect( [ 'files' ] );
		$end             = Jobs::run_to_end( Jobs::active( RecordJob::TYPE )[0]->id, 30 );
		$this->assertSame( 'completed', $end->state, $end->error );
		$this->assertSame( 2, $end->summary['files'] );
		$row = Sites::get( (int) $site['id'] );
		$this->assertSame( 2, (int) $row['record_files'], 'the photo is not part of the record' );
		$this->assertSame( 'core', Db::decode( $row['record_parts'] )[0][0] );
		$this->assertStringNotContainsString( '// one', implode( '', array_map( static fn( $s ) => (string) wp_json_encode( Sign::unpack( $s['args']['body'] ) ), $this->sent ) ) );

		Client::set_rights( [] );
		$job = Jobs::dispatch( RecordJob::TYPE );
		$this->assertSame( 'failed', Jobs::run_to_end( $job, 30 )->state );
	}

	/* ---------- Report, routes, privacy ---------- */

	public function test_the_report_carries_the_brand_and_escapes_what_sites_send(): void {
		Settings::update( 'fleet', [ 'brand_name' => 'Studio <b>North</b> & Co', 'brand_colour' => '#FFE08A', 'brand_note' => "Call us.\n<script>x</script>" ] );
		$s = $this->fake( 'shop', [ 'open' => [ 'high' => 1 ], 'findings' => [ [ 'title' => 'Changed "file"', 'severity' => 'high', 'confidence' => 'high', 'object' => "wp-includes/a'.php", 'since' => time() ] ] ] );
		$d = $this->call( 'GET', "/fleet/hub/sites/{$s['id']}/report?days=30" )->get_data();
		foreach ( [ '<script', '<b>North' ] as $no ) {
			$this->assertStringNotContainsString( $no, $d['html'] );
		}
		$this->assertStringContainsString( 'Studio North &amp; Co', $d['html'] );
		$this->assertStringContainsString( 'background: #ffe08a', $d['html'] );
		$this->assertStringNotContainsString( 'color: #ffe08a; text-wrap', $d['html'], 'a light colour is not used for text' );
		$this->assertStringContainsString( 'a&#039;.php', $d['html'] );
		$this->assertGreaterThan( 20, Report::contrast( '#000000' ) );
		$file = $this->call( 'GET', "/fleet/hub/sites/{$s['id']}/report/file" );
		$this->assertStringContainsString( 'security-report-shop-example', $file->get_headers()['Content-Disposition'] );
		$this->assertSame( 400, $this->call( 'PUT', '/settings/fleet', [ 'brand_colour' => 'red' ] )->get_status() );
	}

	public function test_only_a_manager_reaches_the_screens_and_only_a_hub_has_a_gate(): void {
		foreach ( [ [ 'GET', '/fleet' ], [ 'GET', '/fleet/hub/sites' ], [ 'POST', '/fleet/hub/code' ], [ 'DELETE', '/fleet/link' ] ] as [ $m, $p ] ) {
			$this->assertSame( 403, $this->call( $m, $p, [], false )->get_status(), $p );
		}
		wp_set_current_user( 0 );
		$this->assertSame( 401, $this->call( 'GET', '/fleet/hub/sites' )->get_status() );
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		Settings::update( 'fleet', [ 'hub' => false ] );
		$GLOBALS['wp_rest_server'] = null;
		$routes = array_keys( rest_get_server()->get_routes() );
		$this->assertNotContains( Wire::NS . 'pair', $routes );
		$this->assertNotContains( '/alastor/v1/fleet/hub/sites', $routes );
		$this->assertContains( '/alastor/v1/fleet', $routes );
	}

	public function test_the_privacy_rows_say_what_leaves(): void {
		$m = new Module();
		$this->assertCount( 2, $m->privacy(), 'one row for reports, one for the counter of wrong requests' );
		$this->connect( [ 'files' ] );
		$rows = $m->privacy();
		$this->assertTrue( $rows[0]['leaves_site'] );
		$this->assertStringContainsString( 'checksums', $rows[0]['data'] );
		Client::set_rights( [] );
		$this->assertStringNotContainsString( 'checksums', $m->privacy()[0]['data'] );
		$this->assertSame( 'alastor_15min', $m->cron()['alastor_fleet_contact']['interval'] );
		$this->assertSame( 'off', $m->cron()['alastor_fleet_record']['interval'] );
	}
}
