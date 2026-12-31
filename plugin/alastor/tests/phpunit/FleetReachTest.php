<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Audit, Db, Http, Notifier, Settings};
use Alastor\Fleet\{Api, Module, Posture, Reach, Report, Rights, Sites, Status};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnSettings.php';

/**
 * Does the hub notice that a connected site does not answer? The network is
 * replaced: each address gets the answer that a test chooses.
 */
final class FleetReachTest extends TestCase {

	use OwnSettings;

	private int $events;
	private mixed $hosts;

	/** @var array<string,array|WP_Error|callable> Host => answer. */
	private array $web = [];

	/** @var string[] Addresses that were opened. */
	private array $asked = [];

	protected function setUp(): void {
		global $wpdb;
		if ( $wpdb->get_var( 'SELECT id FROM ' . Sites::t() . ' LIMIT 1' ) ) {
			$this->markTestSkipped( 'This test site is a hub.' );
		}
		$this->own_settings_on();
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		$this->events = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'events' ) );
		$this->hosts  = get_option( 'alastor_http_hosts' );
		add_filter( 'pre_http_request', [ $this, 'carry' ], 1, 3 );
		add_filter( 'pre_update_option_cron', [ $this, 'keep' ], 10, 2 );
		Http::$resolver = static fn( $host ) => match ( $host ) {
			'nowhere.example' => [],
			'inside.example'  => [ '192.168.1.20' ],
			default           => [ '93.184.216.34' ],
		};
		Settings::update( 'fleet', [ 'hub' => true, 'reach' => true ] );
		$GLOBALS['wp_rest_server'] = null;
		rest_get_server();
	}

	protected function tearDown(): void {
		global $wpdb;
		if ( ! isset( $this->events ) ) {
			return;
		}
		foreach ( [ 'sites', 'days', 'looks' ] as $t ) {
			$wpdb->query( 'DELETE FROM ' . Sites::t( $t ) );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE id > {$this->events} AND ( action LIKE 'fleet.%' OR object LIKE 'fleet.%' )" );
		false === $this->hosts ? delete_option( 'alastor_http_hosts' ) : update_option( 'alastor_http_hosts', $this->hosts, false );
		remove_filter( 'pre_http_request', [ $this, 'carry' ], 1 );
		remove_filter( 'pre_update_option_cron', [ $this, 'keep' ], 10 );
		Http::$resolver = null;
		$this->own_settings_off();
		$GLOBALS['wp_rest_server'] = null;
	}

	public function keep( $new, $old ) {
		return $old;
	}

	public function carry( $done, array $args, string $url ) {
		$this->asked[] = $url;
		$a = $this->web[ (string) wp_parse_url( $url, PHP_URL_HOST ) ] ?? 200;
		$a = is_callable( $a ) ? $a( $url ) : $a;
		return is_wp_error( $a ) ? $a : [ 'headers' => is_array( $a ) ? $a[1] : [], 'body' => '<html></html>', 'response' => [ 'code' => is_array( $a ) ? $a[0] : $a, 'message' => '' ], 'cookies' => [], 'filename' => null ];
	}

	private function site( string $name, string $rights = 'status,reach', string $url = '' ): int {
		global $wpdb;
		$url = $url ?: "https://$name.example/";
		$wpdb->insert( Sites::t(), [ 'uid' => bin2hex( random_bytes( 16 ) ), 'name' => $name, 'url' => $url, 'rights' => $rights, 'hub_secret' => '', 'paired_at' => time() - DAY_IN_SECONDS, 'contact_at' => time() ] );
		return (int) $wpdb->insert_id;
	}

	/** Lets time pass, for everything that Reach has stored. */
	private function later( int $seconds ): void {
		global $wpdb;
		foreach ( [ 'reach_at', 'reach_ok', 'reach_down' ] as $c ) {
			$wpdb->query( 'UPDATE ' . Sites::t() . " SET $c = $c - $seconds WHERE $c > 0" );
		}
		$wpdb->query( 'UPDATE ' . Sites::t( 'looks' ) . " SET at = at - $seconds" );
	}

	private function told( string $action ): array {
		global $wpdb;
		return (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'events' ) . ' WHERE id > %d AND action = %s ORDER BY id', $this->events, $action ), ARRAY_A );
	}

	private function reasons( int $id ): array {
		return array_column( Posture::of( Sites::get( $id ) )['reasons'], 'text', 'id' );
	}

	private function call( string $method, string $path, bool $nonce = true ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		if ( $nonce ) {
			$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		}
		return rest_do_request( $q );
	}

	private function lost( int $curl = 7 ): WP_Error {
		return new WP_Error( 'http_request_failed', "cURL error $curl: sample" );
	}

	/* ---------- Consent ---------- */

	public function test_nothing_is_opened_unless_both_sides_agree(): void {
		$this->site( 'without', 'status,checks,settings,files' );
		$left = $this->site( 'left' );
		Sites::update( $left, [ 'state' => 'left' ] );
		$this->assertSame( 0, Reach::run() );
		$yes = $this->site( 'agreed' );
		Settings::update( 'fleet', [ 'reach' => false ] );
		$this->assertSame( 0, Reach::run() );
		$this->assertSame( 409, $this->call( 'POST', "/fleet/hub/sites/$yes/look" )->get_status() );
		$this->assertSame( [], $this->asked );
		Settings::update( 'fleet', [ 'reach' => true ] );
		$this->assertSame( 1, Reach::run() );
		$this->assertSame( [ 'https://agreed.example/' ], $this->asked );
	}

	public function test_it_is_off_at_the_start_and_with_the_hub(): void {
		$this->assertFalse( ( new Module() )->defaults()['reach'] );
		$this->assertSame( 'alastor_15min', ( new Module() )->cron()['alastor_fleet_reach']['interval'] );
		$q = new WP_REST_Request( 'POST', '/alastor/v1/fleet/hub' );
		$q->set_param( 'on', false );
		Api::switch_hub( $q );
		$this->assertFalse( Settings::get( 'fleet.reach' ) );
		$this->assertSame( 'off', ( new Module() )->cron()['alastor_fleet_reach']['interval'] );
		$this->assertNotContains( 'reach', Rights::clean( [ 'files' ] ) );
		$this->assertContains( 'reach', Rights::clean( [ 'reach' ] ) );
	}

	public function test_a_right_taken_back_removes_the_answers(): void {
		global $wpdb;
		$id = $this->site( 'shop' );
		Reach::run();
		$this->assertSame( '1', $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Sites::t( 'looks' ) ) );
		Sites::report( Sites::get( $id ), Status::clean( [], 'https://shop.example/' ), [ 'status' ] );
		$this->assertSame( '0', $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Sites::t( 'looks' ) ) );
		$this->assertSame( '0', Sites::get( $id )['reach_at'] );
		$this->assertArrayNotHasKey( 'shop.example', (array) get_option( 'alastor_http_hosts', [] ) );
	}

	public function test_a_site_that_leaves_takes_its_answers_with_it(): void {
		global $wpdb;
		$id = $this->site( 'shop' );
		Reach::run();
		Sites::left( Sites::get( $id ) );
		$this->assertSame( '0', $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Sites::t( 'looks' ) ) );
		$this->assertSame( [ '0', '' ], [ Sites::get( $id )['reach_at'], Sites::get( $id )['reach_state'] ] );
		$this->assertArrayNotHasKey( 'shop.example', (array) get_option( 'alastor_http_hosts', [] ) );
	}

	public function test_a_right_taken_back_during_a_look_counts(): void {
		global $wpdb;
		$id = $this->site( 'shop' );
		$this->web['shop.example'] = static function () use ( $id ) {
			Sites::update( $id, [ 'rights' => 'status' ] );
			return 500;
		};
		Reach::run();
		$this->assertSame( '0', $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Sites::t( 'looks' ) ) );
		$this->assertSame( [ '', '0' ], [ Sites::get( $id )['reach_state'], Sites::get( $id )['reach_at'] ] );
		$this->assertArrayNotHasKey( 'shop.example', (array) get_option( 'alastor_http_hosts', [] ) );
	}

	/* ---------- Telling ---------- */

	public function test_the_second_failure_in_a_row_is_told_once_and_the_return_too(): void {
		$id = $this->site( 'shop' );
		Reach::run();
		$this->assertSame( 'up', Sites::get( $id )['reach_state'] );
		$this->web['shop.example'] = 500;
		$this->later( 900 );
		Reach::run();
		$this->assertSame( 'once', Sites::get( $id )['reach_state'] );
		$this->assertCount( 0, $this->told( 'fleet.unreachable' ) );
		$this->assertArrayNotHasKey( 'down', $this->reasons( $id ) );
		foreach ( [ 1, 2, 3 ] as $i ) {
			$this->later( 900 );
			Reach::run();
			$this->assertCount( 1, $this->told( 'fleet.unreachable' ), "after failure " . ( $i + 1 ) );
		}
		$e = $this->told( 'fleet.unreachable' )[0];
		$this->assertSame( [ 'critical', 'https://shop.example/', 'failed' ], [ $e['level'], $e['object'], $e['outcome'] ] );
		$this->assertStringContainsString( '500', $e['context'] );
		$this->assertStringContainsString( '500', $this->reasons( $id )['down'] );
		$this->assertStringContainsString( '45 min', $this->reasons( $id )['down'], 'counted from the first failure' );
		$this->web['shop.example'] = 200;
		$this->later( 900 );
		Reach::run();
		$this->later( 900 );
		Reach::run();
		$this->assertCount( 1, $this->told( 'fleet.back' ) );
		$this->assertArrayNotHasKey( 'down', $this->reasons( $id ) );
		$r = Reach::of( Sites::get( $id ) );
		$this->assertSame( [ 7, 3, 4 ], [ $r['looks'], $r['up'], $r['failed'] ] );
		$this->assertCount( 1, $r['outages'] );
		$this->assertSame( 4, $r['outages'][0]['looks'] );
		$this->assertEqualsWithDelta( 3600, $r['outages'][0]['to'] - $r['outages'][0]['from'], 5, 'the test itself may take some seconds' );
	}

	public function test_one_failure_between_good_answers_is_told_to_nobody(): void {
		$id = $this->site( 'shop' );
		foreach ( [ 200, 502, 200, 502, 200 ] as $code ) {
			$this->web['shop.example'] = $code;
			Reach::run();
			$this->later( 900 );
		}
		$this->assertCount( 0, $this->told( 'fleet.unreachable' ) );
		$this->assertCount( 0, $this->told( 'fleet.back' ) );
		$this->assertSame( [], Reach::of( Sites::get( $id ) )['outages'] );
	}

	public function test_two_failures_with_a_long_pause_between_are_not_in_a_row(): void {
		$id = $this->site( 'shop' );
		$this->web['shop.example'] = $this->lost();
		Reach::run();
		$this->later( DAY_IN_SECONDS );
		Reach::run();
		$this->assertSame( 'once', Sites::get( $id )['reach_state'] );
		$this->assertCount( 0, $this->told( 'fleet.unreachable' ) );
	}

	public function test_the_button_does_not_make_two_failures_of_one(): void {
		$id = $this->site( 'shop' );
		$this->web['shop.example'] = $this->lost();
		$this->assertSame( 200, $this->call( 'POST', "/fleet/hub/sites/$id/look" )->get_status() );
		$this->assertSame( 429, $this->call( 'POST', "/fleet/hub/sites/$id/look" )->get_status() );
		$this->later( 60 );
		$this->assertSame( 'once', $this->call( 'POST', "/fleet/hub/sites/$id/look" )->get_data()['state'] );
		$this->assertCount( 0, $this->told( 'fleet.unreachable' ) );
		$this->later( 900 );
		$this->assertSame( 'down', $this->call( 'POST', "/fleet/hub/sites/$id/look" )->get_data()['state'] );
		$this->assertCount( 1, $this->told( 'fleet.unreachable' ) );
		$this->assertSame( 403, $this->call( 'POST', "/fleet/hub/sites/$id/look", false )->get_status() );
	}

	public function test_many_sites_at_once_make_one_message(): void {
		foreach ( [ 'a', 'b', 'c', 'd' ] as $n ) {
			$this->site( $n );
			$this->web[ "$n.example" ] = $this->lost( 28 );
		}
		Reach::run();
		$this->later( 900 );
		Reach::run();
		$e = $this->told( 'fleet.unreachable' );
		$this->assertCount( 1, $e );
		$this->assertStringContainsString( 'https://d.example/', $e[0]['object'] );
		$this->assertTrue( Reach::summary()['none'] );
		$this->web = [];
		$this->later( 900 );
		Reach::run();
		$this->assertCount( 1, $this->told( 'fleet.back' ) );
		$this->assertFalse( Reach::summary()['none'] );
	}

	public function test_the_messages_go_to_the_channels(): void {
		Settings::update( 'notifications', [ 'enabled' => true ] );
		foreach ( [ 'fleet.back' => 'notice', 'fleet.certificate' => 'warning', 'fleet.unreachable' => 'critical' ] as $action => $level ) {
			$this->assertTrue( Notifier::wants_event( [ 'action' => $action, 'level' => $level ] ), $action );
		}
		$this->assertFalse( Notifier::wants_event( [ 'action' => 'fleet.site_connected', 'level' => 'notice' ] ) );
	}

	public function test_a_refusal_is_neither_an_answer_nor_a_failure(): void {
		$id = $this->site( 'shop' );
		$this->web['shop.example'] = 403;
		foreach ( [ 1, 2, 3 ] as $i ) {
			Reach::run();
			$this->later( 900 );
		}
		$this->assertCount( 0, $this->told( 'fleet.unreachable' ) );
		$r = Reach::of( Sites::get( $id ) );
		$this->assertSame( [ 'blocked', 0, 0, 3 ], [ $r['state'], $r['up'], $r['failed'], $r['blocked'] ] );
		$this->web['shop.example'] = 500;
		Reach::run();
		$this->later( 900 );
		Reach::run();
		$this->assertCount( 1, $this->told( 'fleet.unreachable' ) );
		$this->web['shop.example'] = 403;
		$this->later( 900 );
		Reach::run();
		$this->assertCount( 0, $this->told( 'fleet.back' ), 'a refusal does not prove that visitors get the page' );
		$this->web['shop.example'] = 200;
		$this->later( 900 );
		Reach::run();
		$this->assertCount( 1, $this->told( 'fleet.back' ) );
	}

	/* ---------- Reading answers ---------- */

	public function test_what_each_answer_means(): void {
		$to = static fn( string $where ) => static fn( string $url ) => str_ends_with( $url, '/' ) && ! str_contains( $url, 'final' ) ? [ 302, [ 'location' => $where ] ] : 200;
		foreach ( [
			'ok'      => [ 200, 'up', '' ],
			'gone'    => [ 404, 'down', 'http' ],
			'broken'  => [ 503, 'down', 'http' ],
			'limit'   => [ 429, 'blocked', 'refused' ],
			'slow'    => [ $this->lost( 28 ), 'down', 'time' ],
			'expired' => [ $this->lost( 60 ), 'down', 'cert' ],
			'closed'  => [ $this->lost( 7 ), 'down', 'connect' ],
			'nowhere' => [ 200, 'down', 'dns' ],
			'inside'  => [ 200, 'skipped', 'private' ],
			'moved'   => [ $to( 'https://moved.example/final' ), 'up', '' ],
			'away'    => [ $to( 'https://other.invalid/' ), 'up', 'away' ],
			'plain'   => [ $to( 'http://plain.example/final' ), 'up', 'away' ],
			'circle'  => [ [ 302, [ 'location' => 'https://circle.example/' ] ], 'blocked', 'loop' ],
			'closedwp' => [ new WP_Error( 'http_request_not_executed', 'x' ), 'skipped', 'off' ],
		] as $name => [ $answer, $state, $why ] ) {
			$this->web[ "$name.example" ] = $answer;
			$r = Reach::look( "https://$name.example/" );
			$this->assertSame( [ $state, $why ], [ $r['state'], $r['why'] ], $name );
			$this->assertSame( '' === $why, '' === Reach::why( $r['why'], $r['code'] ), "$name has a text" );
		}
	}

	public function test_a_redirect_never_leads_to_another_address(): void {
		$this->site( 'other' );
		Reach::declare(); // Now "other" is a known host. Its answer must still not count for "shop".
		$this->web['shop.example']  = [ 302, [ 'location' => 'https://other.example/' ] ];
		$this->web['other.example'] = 500;
		$r = Reach::look( 'https://shop.example/' );
		$this->assertSame( [ 'up', 'away' ], [ $r['state'], $r['why'] ] );
		$this->assertSame( [ 'https://shop.example/' ], $this->asked );

		// The name leads to a public address first and to a private one at the second request.
		$n = 0;
		Http::$resolver = static function () use ( &$n ) {
			return ++$n > 1 ? [ '192.168.1.20' ] : [ '93.184.216.34' ];
		};
		$this->asked = [];
		$this->web['shop.example'] = [ 302, [ 'location' => '/next' ] ];
		$this->assertSame( 'private', Reach::look( 'https://shop.example/' )['why'] );
		$this->assertSame( [ 'https://shop.example/' ], $this->asked );
	}

	public function test_a_local_test_site_cannot_send_the_hub_into_the_network(): void {
		$args = null;
		$see  = static function ( $done, $a ) use ( &$args ) {
			$args = $a;
			return $done;
		};
		$home = static fn() => 'http://localhost/hub';
		add_filter( 'pre_option_home', $home );
		add_filter( 'pre_http_request', $see, 2, 2 );
		$this->web['localhost'] = [ 302, [ 'location' => 'http://192.168.1.1/' ] ];
		$r = Reach::look( 'http://localhost/shop/' );
		remove_filter( 'pre_http_request', $see, 2 );
		remove_filter( 'pre_option_home', $home );
		$this->assertSame( [ 'up', 302 ], [ $r['state'], $r['code'] ] );
		$this->assertSame( 0, $args['redirection'] );
	}

	public function test_a_very_long_page_is_an_answer(): void {
		$cut = new WP_Error( 'http_request_failed', 'cURL error 42: Callback aborted' );
		$this->assertSame( [ 'up', 'down' ], [ Reach::read( $cut, 200 )['state'], Reach::read( $cut, 500 )['state'] ] );
		$this->assertSame( 'down', Reach::read( $cut )['state'], 'ended before any answer' );
	}

	public function test_addresses_that_are_never_opened(): void {
		foreach ( [ 'http://shop.example/' => 'plain', 'https://shop.example:8443/' => 'address', 'https://10.0.0.5/' => 'address', 'https://a:b@shop.example/' => 'address', 'https://inside.example/' => 'private' ] as $url => $why ) {
			$this->assertSame( [ 'skipped', $why ], [ Reach::look( $url )['state'], Reach::look( $url )['why'] ], $url );
		}
		$this->assertSame( [], $this->asked );
	}

	public function test_a_public_hub_does_not_open_its_own_computer(): void {
		$home = static fn() => 'https://hub.example';
		add_filter( 'pre_option_home', $home );
		$r = Reach::look( 'http://localhost/admin/' );
		remove_filter( 'pre_option_home', $home );
		$this->assertSame( [ 'skipped', 'private' ], [ $r['state'], $r['why'] ] );
		$this->assertSame( [], $this->asked );
	}

	/* ---------- Certificate ---------- */

	/** A certificate made for this test. PHP on Windows finds no openssl.cnf by itself, so a small one is written. */
	private function pem( int $days ): string {
		$conf = tempnam( get_temp_dir(), 'reach' );
		file_put_contents( $conf, "[req]\ndistinguished_name=dn\n[dn]\n" );
		$o    = [ 'config' => $conf, 'digest_alg' => 'sha256', 'private_key_bits' => 2048 ];
		$key  = openssl_pkey_new( $o );
		$csr  = openssl_csr_new( [ 'commonName' => 'shop.example' ], $key, $o );
		openssl_x509_export( openssl_csr_sign( $csr, null, $key, $days, $o ), $pem );
		unlink( $conf );
		return $pem;
	}

	public function test_the_end_of_a_certificate(): void {
		$long  = Reach::certificate( $this->pem( 90 ) );
		$short = Reach::certificate( $this->pem( 6 ) );
		$this->assertEqualsWithDelta( time() + 90 * DAY_IN_SECONDS, $long['until'], 60 );
		$this->assertSame( 14 * DAY_IN_SECONDS, $long['until'] - $long['warn'] );
		$this->assertEqualsWithDelta( 1.5 * DAY_IN_SECONDS, $short['until'] - $short['warn'], 60 );
		$this->assertSame( [], Reach::certificate( '' ) );
		$this->assertSame( [], Reach::certificate( 'rubbish' ) );
	}

	public function test_a_certificate_near_its_end_is_a_reason(): void {
		$id = $this->site( 'shop' );
		Reach::run();
		$this->assertArrayNotHasKey( 'certificate', $this->reasons( $id ) );
		Sites::update( $id, [ 'cert_until' => time() + 5 * DAY_IN_SECONDS + 60, 'cert_warn' => time() - DAY_IN_SECONDS ] );
		$this->assertStringContainsString( '5 days', $this->reasons( $id )['certificate'] );
		Sites::update( $id, [ 'cert_until' => time() - 60 ] );
		$this->assertStringContainsString( 'ended', $this->reasons( $id )['certificate'] );
	}

	/** Two servers behind one name: one still has the old certificate. */
	public function test_an_old_certificate_is_told_once_even_when_a_new_one_shows_up_in_between(): void {
		$id   = $this->site( 'shop' );
		$note = new ReflectionMethod( Reach::class, 'certificate_seen' );
		$old  = [ 'until' => time() + 5 * DAY_IN_SECONDS, 'warn' => time() - 9 * DAY_IN_SECONDS ];
		$new  = [ 'until' => time() + 80 * DAY_IN_SECONDS, 'warn' => time() + 66 * DAY_IN_SECONDS ];
		foreach ( [ $old, $new, $old, $new, $old ] as $c ) {
			Sites::update( $id, $note->invoke( null, Sites::get( $id ), $c ) );
			$this->assertSame( (string) $c['until'], Sites::get( $id )['cert_until'] );
		}
		$this->assertCount( 1, $this->told( 'fleet.certificate' ) );
		Sites::update( $id, $note->invoke( null, Sites::get( $id ), [ 'warn' => time() - 60 ] + $new ) );
		$this->assertCount( 2, $this->told( 'fleet.certificate' ), 'the next one that ends is told again' );
	}

	/* ---------- Many sites, old data ---------- */

	public function test_a_large_hub_takes_turns_and_looks_again_first(): void {
		for ( $i = 0; $i < 25; $i++ ) {
			$this->site( "s$i" );
		}
		$this->web['s3.example'] = 500;
		$this->assertSame( Reach::BATCH, Reach::run() );
		$this->assertSame( 5, Reach::run(), 'only the ones that were not looked at yet' );
		$this->assertSame( 0, Reach::run() );
		$this->assertSame( 1800, Reach::every() );
		$this->later( 900 );
		$this->asked = [];
		Reach::run();
		$this->assertSame( 'https://s3.example/', $this->asked[0] );
		$this->assertCount( 1, $this->told( 'fleet.unreachable' ) );
	}

	public function test_an_old_result_is_not_shown_as_the_state_of_now(): void {
		$id = $this->site( 'shop' );
		$this->web['shop.example'] = 500;
		Reach::run();
		$this->later( 900 );
		Reach::run();
		$this->assertArrayHasKey( 'down', $this->reasons( $id ) );
		$this->later( 2 * HOUR_IN_SECONDS );
		$this->assertArrayNotHasKey( 'down', $this->reasons( $id ) );
		$this->assertTrue( Reach::of( Sites::get( $id ) )['stale'] );
		$this->assertTrue( (bool) Reach::summary()['late'] );
	}

	public function test_looks_are_deleted_after_30_days_and_with_the_site(): void {
		global $wpdb;
		$id = $this->site( 'shop' );
		$wpdb->insert( Sites::t( 'looks' ), [ 'site_id' => $id, 'at' => time() - 31 * DAY_IN_SECONDS, 'state' => 'up', 'code' => 200 ] );
		$wpdb->insert( Sites::t( 'looks' ), [ 'site_id' => $id, 'at' => time() - 29 * DAY_IN_SECONDS, 'state' => 'up', 'code' => 200 ] );
		Sites::tidy();
		$count = 'SELECT COUNT(*) FROM ' . Sites::t( 'looks' );
		$this->assertSame( '1', $wpdb->get_var( $count ) );
		Sites::update( $id, [ 'reach_at' => time() - 31 * DAY_IN_SECONDS, 'reach_state' => 'up', 'cert_until' => time() ] );
		Sites::tidy();
		$this->assertSame( [ '', '0' ], [ Sites::get( $id )['reach_state'], Sites::get( $id )['cert_until'] ], 'the last result does not stay longer' );
		$wpdb->insert( Sites::t( 'looks' ), [ 'site_id' => $id, 'at' => time(), 'state' => 'up', 'code' => 200 ] );
		Sites::end( Sites::get( $id ) );
		$this->assertSame( '0', $wpdb->get_var( $count ) );
	}

	/* ---------- What people see ---------- */

	public function test_the_screens_the_report_and_the_privacy_list_say_it(): void {
		$id = $this->site( 'shop' );
		Reach::run();
		$one = $this->call( 'GET', "/fleet/hub/sites/$id" )->get_data();
		$this->assertSame( 'up', $one['reach']['state'] );
		$this->assertTrue( $this->call( 'GET', '/fleet/hub/sites' )->get_data()['reach']['on'] );
		$this->assertStringContainsString( '1 of 1 looks', Report::html( Sites::get( $id ), 90 ) );
		$GLOBALS['wp_rest_server'] = null;
		rest_get_server();
		$this->assertContains( 'shop.example', array_column( Http::hosts(), 'host' ) );
		$rows = ( new Module() )->privacy();
		$this->assertContains( true, array_column( $rows, 'leaves_site' ) );
		Settings::update( 'fleet', [ 'reach' => false ] );
		$this->assertNotContains( true, array_column( ( new Module() )->privacy(), 'leaves_site' ) );
		$this->assertStringNotContainsString( 'The site answered', Report::html( Sites::get( $id ), 90 ) );
	}
}
