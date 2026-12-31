<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Audit, Crypto, Db, Rest, Settings};
use Alastor\Edge\{Blocks, Cloudflare, Edge, Module};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/FakeCloudflare.php';
require_once dirname( __DIR__ ) . '/fixtures/OwnSettings.php';
require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

/** Runs against tests/fixtures/FakeCloudflare.php, not against Cloudflare. */
final class EdgeTest extends TestCase {

	use OwnSettings;
	use OwnTables;

	private FakeCloudflare $api;
	private mixed $state;
	private array $bans = [];

	public static function setUpBeforeClass(): void {
		self::own_tables_on();
	}

	public static function tearDownAfterClass(): void {
		self::own_tables_off();
	}

	protected function setUp(): void {
		$this->own_settings_on();
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		$this->state    = get_option( 'alastor_edge_state' );
		if ( $this->state ) {
			$this->markTestSkipped( 'An account is connected on this test site.' );
		}
		$this->api       = new FakeCloudflare();
		$this->api->zone = Edge::host();
		$this->api->on();
	}

	protected function tearDown(): void {
		if ( isset( $this->api ) ) {
			$this->api->off();
			delete_option( 'alastor_edge_state' );
			Blocks::forget();
			$this->own_settings_off();
			global $wpdb;
			$wpdb->query( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE action LIKE 'edge.%'" );
		}
		remove_all_filters( 'alastor_edge_bans' );
		add_filter( 'alastor_edge_bans', [ Blocks::class, 'from_firewall' ] );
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

	private function connect(): void {
		$r = $this->call( 'POST', '/edge/connect', [ 'token' => FakeCloudflare::TOKEN ] );
		$this->assertSame( 200, $r->get_status(), (string) wp_json_encode( $r->get_data() ) );
	}

	public function test_connect_stores_the_token_encrypted_and_never_returns_it(): void {
		$this->connect();
		$this->assertTrue( Edge::connected() );
		$this->assertStringNotContainsString( FakeCloudflare::TOKEN, (string) wp_json_encode( get_option( Settings::OPTION ) ) );
		$this->assertTrue( Crypto::is_encrypted( get_option( Settings::OPTION )['edge']['token'] ) );
		$show = $this->call( 'GET', '/edge' )->get_data();
		$this->assertStringNotContainsString( 'cfut_', (string) wp_json_encode( $show ) );
		$this->assertSame( 'Free Website', $show['state']['plan'] );
		$this->assertSame( 'medium', $show['state']['values']['security_level'] );
		$this->assertSame( [ 'set' => true ], Settings::visible( 'edge' )['token'] );
		foreach ( Audit::query( [ 'action' => 'edge.*', 'per_page' => 50 ] )['items'] as $e ) {
			$this->assertStringNotContainsString( 'cfut_', (string) wp_json_encode( $e ) );
		}
		// Connecting only reads.
		$this->assertSame( [ 'GET' ], array_values( array_unique( array_column( $this->api->log, 0 ) ) ) );
	}

	public function test_wrong_tokens_are_refused(): void {
		foreach ( [ str_repeat( 'a1', 18 ) . 'b', 'cfk_' . str_repeat( 'A', 46 ), 'short', str_repeat( 'x', 40 ) . '<b>' ] as $bad ) {
			$this->assertSame( 400, $this->call( 'POST', '/edge/connect', [ 'token' => $bad ] )->get_status() );
		}
		$this->assertSame( [], $this->api->log, 'A key of the wrong kind is never sent.' );
		$r = $this->call( 'POST', '/edge/connect', [ 'token' => str_repeat( 'x', 40 ) ] );
		$this->assertStringContainsString( 'refused the token', $r->get_data()['message'] );
		$this->api->denied = [ 'access_rules' ];
		$r = $this->call( 'POST', '/edge/connect', [ 'token' => FakeCloudflare::TOKEN ] );
		$this->assertStringContainsString( 'Firewall Services: Edit', $r->get_data()['message'] );
		$this->api->denied = [];
		$this->api->zone   = 'other-site.org';
		$this->assertSame( 'alastor_edge_zone', $this->call( 'POST', '/edge/connect', [ 'token' => FakeCloudflare::TOKEN ] )->get_data()['code'] );
		$this->assertFalse( Edge::connected() );
	}

	public function test_zone_is_the_longest_fitting_name(): void {
		$z = static fn( string $n ) => [ 'id' => md5( $n ), 'name' => $n ];
		$this->assertSame( 'shop.example.org', Cloudflare::pick_zone( [ $z( 'example.org' ), $z( 'shop.example.org' ) ], 'www.shop.example.org' )['name'] );
		$this->assertNull( Cloudflare::pick_zone( [ $z( 'ample.org' ) ], 'example.org' ) );
	}

	public function test_under_attack_needs_a_preview_and_restores_the_earlier_level(): void {
		$this->connect();
		$this->api->settings['security_level'] = 'high';
		$this->assertSame( 400, $this->call( 'POST', '/edge/attack', [ 'on' => true, 'hours' => 1 ] )->get_status() );
		$p = $this->call( 'POST', '/edge/attack/preview', [ 'on' => true, 'hours' => 1 ] )->get_data();
		$this->assertSame( 'high', $this->api->settings['security_level'], 'The preview changes nothing.' );
		$this->assertSame( 409, $this->call( 'POST', '/edge/attack', [ 'on' => true, 'hours' => 6, 'token' => $p['token'] ] )->get_status(), 'Other arguments than in the preview.' );
		$p = $this->call( 'POST', '/edge/attack/preview', [ 'on' => true, 'hours' => 1 ] )->get_data();
		$this->assertSame( 200, $this->call( 'POST', '/edge/attack', [ 'on' => true, 'hours' => 1, 'token' => $p['token'] ] )->get_status() );
		$this->assertSame( 'under_attack', $this->api->settings['security_level'] );
		$this->assertContains( 'PATCH', array_column( $this->api->log, 0 ) );
		$this->assertSame( 409, $this->call( 'POST', '/edge/attack', [ 'on' => true, 'hours' => 1, 'token' => $p['token'] ] )->get_status(), 'A token works once.' );
		$p = $this->call( 'POST', '/edge/attack/preview', [ 'on' => false ] )->get_data();
		$this->assertSame( 200, $this->call( 'POST', '/edge/attack', [ 'on' => false, 'token' => $p['token'] ] )->get_status() );
		$this->assertSame( 'high', $this->api->settings['security_level'] );
		$this->assertArrayNotHasKey( 'attack', Edge::state() );
	}

	public function test_under_attack_ends_by_itself(): void {
		$this->connect();
		Edge::attack( true, 1 );
		Edge::end_attack();
		$this->assertSame( 'under_attack', $this->api->settings['security_level'] );
		$s = Edge::state();
		$s['attack']['until'] = time() - 1;
		update_option( 'alastor_edge_state', $s );
		( new Module() )->sync();
		$this->assertSame( 'medium', $this->api->settings['security_level'] );
	}

	public function test_a_failed_change_is_reported_and_not_shown_as_done(): void {
		$this->connect();
		$this->api->denied = [ '/settings/' ];
		$this->assertTrue( is_wp_error( Edge::attack( true, 1 ) ) );
		Edge::refresh();
		$this->assertNull( Edge::state()['values']['security_level'], 'Unread is not the same as off.' );
		$this->api->denied = [];
		$this->api->down   = 503;
		$this->assertTrue( is_wp_error( Edge::refresh() ) );
		$this->assertNotEmpty( Edge::state()['error'] );
	}

	public function test_blocks_add_and_remove(): void {
		$this->connect();
		$r = $this->call( 'POST', '/edge/blocks', [ 'ip' => '198.51.100.7', 'days' => 1 ] );
		$this->assertSame( 400, $r->get_status(), 'A documentation address is not public.' );
		$r = $this->call( 'POST', '/edge/blocks', [ 'ip' => '45.33.32.10', 'days' => 1, 'note' => 'test' ] );
		$this->assertSame( 200, $r->get_status(), (string) wp_json_encode( $r->get_data() ) );
		$rule = array_values( $this->api->rules )[0];
		$this->assertSame( [ 'block', [ 'target' => 'ip', 'value' => '45.33.32.10' ] ], [ $rule['mode'], $rule['configuration'] ] );
		$this->assertStringNotContainsString( 'test', $rule['notes'], 'The note stays on this site.' );
		$this->assertSame( 409, $this->call( 'POST', '/edge/blocks', [ 'ip' => '45.33.32.10' ] )->get_status() );
		$this->assertSame( 200, $this->call( 'POST', '/edge/blocks', [ 'ip' => '2a00:1450:4001:81b::200e' ] )->get_status() );
		$this->assertSame( 'ip6', end( $this->api->rules )['configuration']['target'] );
		$list = $this->call( 'GET', '/edge/blocks', [ 'search' => '45.33' ] )->get_data();
		$this->assertSame( 1, $list['total'] );
		$this->assertSame( 200, $this->call( 'DELETE', '/edge/blocks/' . $list['items'][0]['id'] )->get_status() );
		$this->assertCount( 1, $this->api->rules );
	}

	public function test_own_and_cloudflare_addresses_are_never_blocked(): void {
		$this->connect();
		$before = $_SERVER['REMOTE_ADDR'];
		$_SERVER['REMOTE_ADDR'] = '45.33.32.11';
		try {
			$this->assertNotSame( '', Blocks::refusal( '45.33.32.11' ) );
		} finally {
			$_SERVER['REMOTE_ADDR'] = $before;
		}
		$this->assertNotSame( '', Blocks::refusal( '104.16.1.1' ) );
		$this->assertNotSame( '', Blocks::refusal( '10.0.0.1' ) );
		$this->assertNotSame( '', Blocks::refusal( '45.33.32.0/24' ) );
		$this->assertSame( '', Blocks::refusal( '45.33.32.11' ) );
	}

	public function test_the_owners_own_rules_stay(): void {
		$this->connect();
		$this->api->rules['aa'] = [ 'id' => 'aa', 'mode' => 'whitelist', 'configuration' => [ 'target' => 'ip', 'value' => '45.33.32.12' ], 'notes' => 'mine' ];
		$this->assertTrue( is_wp_error( Blocks::add( '45.33.32.12', 0, 'manual' ) ) );
		Blocks::add( '45.33.32.13', 0, 'manual' );
		$p = $this->call( 'POST', '/edge/disconnect/preview', [ 'rules' => true ] )->get_data();
		$this->assertSame( 200, $this->call( 'POST', '/edge/disconnect', [ 'rules' => true, 'token' => $p['token'] ] )->get_status() );
		$this->assertSame( [ 'aa' ], array_keys( $this->api->rules ) );
		$this->assertFalse( Edge::connected() );
		$this->assertNull( Settings::secret( 'edge.token' ) ?: null );
	}

	public function test_bans_are_sent_lifted_and_expire(): void {
		$this->connect();
		remove_all_filters( 'alastor_edge_bans' ); // Only the bans of this test, not those of the firewall.
		$bans = [ [ 'ip' => '45.33.32.20', 'until' => time() + 3600, 'reason' => 'login' ], [ 'ip' => '104.16.1.1', 'until' => 0, 'reason' => 'x' ], [ 'ip' => '45.33.32.21', 'until' => time() - 5 ] ];
		add_filter( 'alastor_edge_bans', static function () use ( &$bans ) {
			return $bans;
		} );
		$this->assertSame( 0, Blocks::sync()['added'], 'Off until the owner turns it on.' );
		Settings::update( 'edge', [ 'auto_push' => true ] );
		$this->assertSame( 1, Blocks::sync()['added'] );
		$this->assertSame( 0, Blocks::sync()['added'], 'Running again sends nothing twice.' );
		$bans = [];
		$this->assertSame( 1, Blocks::sync()['removed'] );
		$this->assertCount( 0, $this->api->rules );
		Blocks::add( '45.33.32.22', time() - 1, 'manual' );
		$this->assertSame( 1, Blocks::sync()['removed'] );
	}

	public function test_bans_of_the_firewall_are_read(): void {
		if ( ! class_exists( '\Alastor\Firewall\Bans' ) ) {
			$this->markTestSkipped( 'The firewall module is not here.' );
		}
		global $wpdb;
		$wpdb->insert( Db::table( 'fw_bans' ), [ 'ip' => '45.33.32.60', 'reason' => 'edge test', 'created_at' => time(), 'until' => time() + 600 ] );
		try {
			$hit = array_values( array_filter( Blocks::bans(), static fn( $b ) => '45.33.32.60' === $b['ip'] ) );
			$this->assertCount( 1, $hit );
			$this->assertGreaterThan( time(), $hit[0]['until'] );
		} finally {
			$wpdb->delete( Db::table( 'fw_bans' ), [ 'ip' => '45.33.32.60' ] );
		}
	}

	public function test_unlock_also_lifts_the_block_at_cloudflare(): void {
		$this->connect();
		Blocks::add( '45.33.32.30', 0, 'manual' );
		Blocks::add( '45.33.32.31', 0, 'manual' );
		do_action( 'alastor_unlock', [ 'ip' => '45.33.32.30', 'all' => false, 'user_id' => 0, 'source' => 'admin' ] );
		$this->assertSame( 1, Blocks::count_active() );
	}

	public function test_a_rule_deleted_at_cloudflare_counts_as_removed(): void {
		$this->connect();
		$new = Blocks::add( '45.33.32.40', 0, 'manual' );
		$this->assertIsArray( $new, is_wp_error( $new ) ? $new->get_error_message() : '' );
		$id  = $new['id'];
		$this->api->rules = [];
		$gone = Blocks::remove( $id );
		$this->assertIsArray( $gone, is_wp_error( $gone ) ? $gone->get_error_message() . wp_json_encode( $gone->get_error_data() ) : '' );
	}

	public function test_a_lost_token_can_be_entered_again_and_keeps_the_way_back(): void {
		$this->connect();
		Edge::attack( true, 6 );
		Blocks::add( '45.33.32.50', 0, 'manual' );
		Settings::update( 'edge', [ 'token' => [ 'clear' => true ] ] );
		$this->assertFalse( $this->call( 'GET', '/edge' )->get_data()['token'] );
		$this->connect();
		$this->assertSame( 'medium', Edge::state()['attack']['previous'] );
		$this->assertSame( 1, Blocks::count_active() );
		Settings::update( 'edge', [ 'token' => [ 'clear' => true ] ] );
		$this->assertTrue( Edge::disconnect( true )['ok'], 'Disconnecting works without a token.' );
	}

	public function test_permission_and_nonce(): void {
		$this->assertSame( 403, $this->call( 'GET', '/edge', [], false )->get_status() );
		wp_set_current_user( 0 );
		foreach ( [ [ 'GET', '/edge' ], [ 'POST', '/edge/refresh' ], [ 'POST', '/edge/sync' ], [ 'DELETE', '/edge/blocks/1' ] ] as [ $m, $p ] ) {
			$this->assertSame( 401, $this->call( $m, $p )->get_status(), $p );
		}
	}
}
