<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Db, Findings, Http, Settings};
use Alastor\Reputation\{Module, Sources};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnSettings.php';
require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

final class ReputationTest extends TestCase {

	use OwnSettings;
	use OwnTables;

	private const SITE = 'https://shop.alastor-check.org';
	private const KEY  = 'AIzaFakeFakeFakeFakeFakeFakeFakeFakeFak';
	private array $answers = [];
	private array $asked   = [];

	public static function setUpBeforeClass(): void {
		self::own_tables_on();
	}

	public static function tearDownAfterClass(): void {
		self::own_tables_off();
	}

	protected function setUp(): void {
		$this->own_settings_on();
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		add_filter( 'home_url', [ $this, 'home' ], 10, 2 );
		add_filter( 'pre_http_request', [ $this, 'answer' ], 10, 3 );
		Http::$resolver = static fn() => [ '1.1.1.1' ];
		delete_transient( 'alastor_reputation_wait' );
	}

	protected function tearDown(): void {
		global $wpdb;
		remove_filter( 'home_url', [ $this, 'home' ], 10 );
		remove_filter( 'pre_http_request', [ $this, 'answer' ], 10 );
		Http::$resolver = null;
		$this->own_settings_off();
		$wpdb->query( 'DELETE FROM ' . Db::table( 'reputation' ) . " WHERE address LIKE '%alastor-check.org%'" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) . " WHERE module = 'reputation' AND object LIKE '%alastor-check.org%'" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE action LIKE 'reputation.%'" );
		delete_transient( 'alastor_reputation_wait' );
	}

	public function home( $url, $path ): string {
		return self::SITE . '/' . ltrim( (string) $path, '/' );
	}

	public function answer( $before, array $args, string $url ) {
		$this->asked[] = [ $url, $args ];
		foreach ( $this->answers as $host => [ $status, $body ] ) {
			if ( str_contains( $url, $host ) ) {
				return [ 'response' => [ 'code' => $status, 'message' => '' ], 'headers' => [], 'body' => wp_json_encode( (object) $body ), 'cookies' => [], 'filename' => null ];
			}
		}
		return new WP_Error( 'http_request_failed', 'no answer' );
	}

	private function call( string $method, string $path, bool $nonce = true ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		if ( $nonce ) {
			$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		}
		return rest_do_request( $q );
	}

	private function dns( string $ip ): void {
		$this->answers['cloudflare-dns'] = [ 200, [ 'Status' => 0, 'Answer' => [ [ 'type' => 1, 'data' => $ip ] ] ] ];
	}

	private function open(): array {
		return Findings::query( [ 'module' => 'reputation', 'status' => 'open', 'search' => 'alastor-check' ] )['items'];
	}

	public function test_nothing_is_sent_until_a_service_is_on(): void {
		( new Module() )->check();
		$this->assertSame( [], $this->asked );
		$this->assertSame( 409, $this->call( 'POST', '/reputation/check' )->get_status() );
	}

	public function test_warning_appears_and_is_closed_again(): void {
		Settings::update( 'reputation', [ 'cloudflare_on' => true ] );
		$this->dns( '0.0.0.0' );
		$r = $this->call( 'POST', '/reputation/check' );
		$this->assertSame( 200, $r->get_status() );
		$this->assertSame( 'listed', $r->get_data()['sources'][0]['last']['state'] );
		$this->assertCount( 1, $this->open() );
		$this->assertStringContainsString( 'name=shop.alastor-check.org', $this->asked[0][0] );
		$this->assertSame( 429, $this->call( 'POST', '/reputation/check' )->get_status(), 'Not twice in a minute.' );
		( new Module() )->check();
		$this->assertCount( 1, $this->open(), 'Seen again, but not a second finding.' );
		$this->answers = [];
		( new Module() )->check();
		$this->assertCount( 1, $this->open(), 'No answer does not close a warning.' );
		$this->assertSame( 'problem', ( new Module() )->overview()['state']['level'] );
		$this->dns( '45.33.32.10' );
		( new Module() )->check();
		$this->assertCount( 0, $this->open() );
		$rows = $this->call( 'GET', '/reputation/history' )->get_data()['items'];
		$this->assertSame( [ 'not_listed', 'not_checked', 'listed', 'listed' ], array_slice( array_column( $rows, 'state' ), 0, 4 ) );
		$this->assertSame( [ true, false, false, true ], array_slice( array_column( $rows, 'changed' ), 0, 4 ) );
	}

	public function test_web_risk(): void {
		Settings::update( 'reputation', [ 'webrisk_on' => true, 'webrisk_key' => self::KEY ] );
		$this->assertTrue( Settings::update( 'reputation', [ 'webrisk_on' => true, 'cloudflare_on' => false ] )['webrisk_on'], 'A later save keeps the stored key.' );
		$this->answers['webrisk'] = [ 200, [ 'threat' => [ 'threatTypes' => [ 'SOCIAL_ENGINEERING' ], 'expireTime' => gmdate( 'Y-m-d\TH:i:s', time() + 600 ) . '.045123456Z' ] ] ];
		$c = Sources::check( 'webrisk' );
		$this->assertSame( 'listed', $c['state'] );
		$this->assertEqualsWithDelta( time() + 600, $c['expires_at'], 3 );
		[ $url, $args ] = $this->asked[0];
		$this->assertStringNotContainsString( self::KEY, $url );
		$this->assertSame( self::KEY, $args['headers']['X-Goog-Api-Key'] );
		$this->assertStringContainsString( rawurlencode( self::SITE . '/' ), $url );
		$this->answers['webrisk'] = [ 200, [] ];
		$this->assertSame( 'not_listed', Sources::check( 'webrisk' )['state'] );
		$this->answers['webrisk'] = [ 403, [ 'error' => [ 'message' => 'denied' ] ] ];
		$c = Sources::check( 'webrisk' );
		$this->assertSame( 'not_checked', $c['state'] );
		$this->assertStringContainsString( 'key', $c['message'] );
	}

	public function test_an_old_google_warning_is_not_shown_as_current(): void {
		global $wpdb;
		$wpdb->insert( Db::table( 'reputation' ), [ 'checked_at' => time() - 7200, 'source' => 'webrisk', 'address' => self::SITE . '/', 'state' => 'listed', 'threats' => 'MALWARE', 'expires_at' => time() - 3600 ] );
		$this->assertFalse( $this->call( 'GET', '/reputation' )->get_data()['sources'][1]['last']['current'] );
	}

	public function test_safe_browsing_only_for_non_commercial_sites(): void {
		foreach ( [ '', 'business' ] as $use ) {
			try {
				Settings::update( 'reputation', [ 'site_use' => $use, 'safebrowsing_on' => true, 'safebrowsing_key' => self::KEY ] );
				$this->fail( 'The save must be refused.' );
			} catch ( InvalidArgumentException $e ) {
				$this->assertStringContainsString( 'Web Risk', $e->getMessage() );
			}
		}
		Settings::update( 'reputation', [ 'site_use' => 'private', 'safebrowsing_on' => true, 'safebrowsing_key' => self::KEY ] );
		$this->answers['safebrowsing'] = [ 200, [ 'matches' => [ [ 'threatType' => 'MALWARE', 'cacheDuration' => '300.000s' ] ] ] ];
		$c = Sources::check( 'safebrowsing' );
		$this->assertSame( [ 'listed', [ 'MALWARE' ] ], [ $c['state'], $c['threats'] ] );
		$this->assertEqualsWithDelta( time() + 300, $c['expires_at'], 3 );
		$this->assertSame( [ [ 'url' => self::SITE . '/' ] ], json_decode( $this->asked[0][1]['body'], true )['threatInfo']['threatEntries'], 'Only the own address.' );
		$this->assertStringNotContainsString( self::KEY, (string) wp_json_encode( [ Settings::visible( 'reputation' ), get_option( Settings::OPTION ) ] ) );
	}

	public function test_a_local_site_is_not_checked(): void {
		remove_filter( 'home_url', [ $this, 'home' ], 10 );
		Settings::update( 'reputation', [ 'cloudflare_on' => true ] );
		$this->assertSame( 'not_checked', Sources::check( 'cloudflare' )['state'] );
		$this->assertSame( [], $this->asked );
	}

	public function test_permission_and_nonce(): void {
		$this->assertSame( 403, $this->call( 'POST', '/reputation/check', false )->get_status() );
		wp_set_current_user( 0 );
		$this->assertSame( 401, $this->call( 'GET', '/reputation' )->get_status() );
		$this->assertSame( 401, $this->call( 'GET', '/reputation/history' )->get_status() );
	}
}
