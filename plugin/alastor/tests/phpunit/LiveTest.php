<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\Settings;
use Alastor\Live\{Module, Recorder, Ring, Shape, State};
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/SignsIn.php';

/** The live view of requests. */
final class LiveTest extends TestCase {

	use SignsIn;

	private string $file;

	public static function setUpBeforeClass(): void {
		self::open_lab();
	}

	public static function tearDownAfterClass(): void {
		State::stop( 'test' );
		self::close_lab();
	}

	protected function setUp(): void {
		$this->new_visitor();
		$this->file = get_temp_dir() . 'alastor-ring-' . bin2hex( random_bytes( 5 ) );
		State::stop( 'test' );
		wp_set_current_user( 0 );
	}

	protected function tearDown(): void {
		is_file( $this->file ) && unlink( $this->file );
	}

	public function test_the_file_never_grows_beyond_its_limit(): void {
		$ring = new Ring( $this->file );
		$this->assertTrue( $ring->create() );
		for ( $i = 1; $i <= Ring::PLACES + 300; $i++ ) {
			$ring->add( "{\"t\":$i}" );
		}
		clearstatcache();
		$this->assertSame( Ring::LIMIT, filesize( $this->file ) );
		$this->assertLessThan( 640 * 1024, Ring::LIMIT );
		$lines = $ring->lines();
		$this->assertCount( Ring::PLACES, $lines );
		$this->assertSame( [ Ring::PLACES + 300, '{"t":2300}' ], [ array_key_first( $lines ), reset( $lines ) ] );
		$this->assertSame( '{"t":301}', end( $lines ) );
		$this->assertSame( 700, $ring->wipe( static fn( $l ) => (int) substr( $l, 5 ) <= 1000 ) );
		$this->assertCount( 1300, $ring->lines() );
		$this->assertStringNotContainsString( '{"t":1000}', (string) file_get_contents( $this->file ) );
		$ring->add( str_repeat( 'x', Ring::SIZE ) );
		$this->assertCount( 1300, $ring->lines(), 'Too long for one place.' );
	}

	public function test_a_busy_or_missing_file_costs_no_time(): void {
		$ring = new Ring( $this->file );
		$this->assertFalse( $ring->add( 'x' ), 'No file: nothing is created.' );
		$this->assertFileDoesNotExist( $this->file );
		$ring->create();
		$h = fopen( $this->file, 'r+b' );
		flock( $h, LOCK_EX );
		$at = microtime( true );
		$this->assertFalse( $ring->add( 'x' ) );
		$this->assertLessThan( 0.1, microtime( true ) - $at );
		fclose( $h );
		$this->assertTrue( $ring->add( 'x' ) );
	}

	public function test_addresses_are_shortened(): void {
		$this->assertSame( '203.0.113.x', Shape::address( '203.0.113.7' ) );
		$this->assertSame( '2001:db8:1::x', Shape::address( '2001:db8:1:2:3:4:5:6' ) );
		$this->assertSame( '', Shape::address( '' ) );
		$this->assertSame( '', Shape::address( 'nonsense' ) );
	}

	public function test_no_values_and_no_secrets(): void {
		$key = 'a1b2c3d4e5f6a7b8c9d0';
		$this->assertSame( '/reset/[hidden]/', Shape::path( "/reset/$key/?token=$key" ) );
		$this->assertSame( '/unsubscribe/[hidden]', Shape::path( '/unsubscribe/anna%40example.test' ) );
		$this->assertSame( '/tel/[hidden]', Shape::path( '/tel/0301234567' ) );
		$this->assertSame( '/2026/12/my-long-post-about-3-new-things/', Shape::path( '/2026/12/my-long-post-about-3-new-things/' ) );
		$this->assertSame( [ 's', 'page_id', '[hidden]' ], Shape::names( "/?s=my+illness&page_id=4&$key=1&$key" ) );
		$this->assertSame( [ 'f[name]' ], Shape::names( '/?f%5Bname%5D=Anna' ) );
		$this->assertSame( [], Shape::names( '/shop/' ) );
	}

	public function test_clients(): void {
		$this->assertSame( [ 'bot', 'Googlebot' ], Shape::client( 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', false ) );
		$this->assertSame( [ 'visitor', 'Firefox' ], Shape::client( 'Mozilla/5.0 (Windows NT 10.0; rv:130.0) Gecko/20100101 Firefox/130.0', false ) );
		$this->assertSame( [ 'user', 'Edge' ], Shape::client( 'Mozilla/5.0 Chrome/130.0 Safari/537.36 Edg/130.0', true ) );
		$this->assertSame( [ 'bot', '' ], Shape::client( '', false ) );
	}

	public function test_a_line_always_fits(): void {
		foreach ( [ '/', '/' . str_repeat( 'é"\\', 200 ), '/' . str_repeat( 'ab-', 300 ) . '?' . str_repeat( 'abcdefghijklmnopqrstuvwx=1&', 9 ) ] as $uri ) {
			$line = Recorder::line( $uri );
			$this->assertLessThan( Ring::SIZE, strlen( $line ) );
			$this->assertIsArray( json_decode( $line, true ) );
			$this->assertStringStartsWith( '{"t":1', $line );
		}
	}

	public function test_off_at_the_start_and_it_ends_by_itself(): void {
		$this->assertFalse( State::on() );
		$this->assertTrue( is_wp_error( State::start( 5000, 60 ) ), 'Not longer than a week.' );
		$this->assertTrue( State::start( 1, 15 ) );
		$file = State::file();
		$this->assertFileExists( $file );
		$this->assertSame( 'alastor_15min', ( new Module() )->cron()['alastor_live_tidy']['interval'] );
		update_option( State::OPTION, [ 'site' => 'copy' ] + (array) get_option( State::OPTION ) );
		$this->assertFalse( State::on(), 'A copy of the site does not write into the file of the original.' );
		$s = [ 'until' => time() - 1, 'since' => 1, 'keep' => 15, 'file' => $file, 'site' => md5( ABSPATH . '|' . get_current_blog_id() ) ];
		update_option( State::OPTION, $s );
		$this->assertFalse( State::on() );
		State::tidy();
		$this->assertFileDoesNotExist( $file );
		$this->assertFalse( get_option( State::OPTION ) );
	}

	public function test_old_lines_are_hidden_and_deleted(): void {
		State::start( 1, 15 );
		$ring = new Ring( State::file() );
		$line = static fn( int $ago, string $path ) => wp_json_encode( [ 't' => ( time() - $ago ) * 1000, 'm' => 'GET', 's' => 200, 'd' => 5, 'n' => 1, 'k' => 'page', 'w' => 'visitor', 'b' => '', 'a' => '203.0.113.x', 'x' => 0, 'q' => [], 'p' => $path ], JSON_UNESCAPED_SLASHES );
		$ring->add( $line( 1000, '/old' ) );
		$ring->add( $line( 10, '/new' ) );
		$this->assertSame( [ '/new' ], array_column( Module::view()['items'], 'path' ) );
		State::tidy();
		$this->assertStringNotContainsString( '/old', (string) file_get_contents( State::file() ) );
		$this->assertCount( 1, $ring->lines() );
		$this->assertSame( 0, Module::view( 'admin' )['total'] );
		$this->assertSame( 1, Module::view( 'page', 'ok', 'NEW' )['total'] );
	}

	public function test_routes_need_the_right_and_a_confirmation(): void {
		do_action( 'rest_api_init', rest_get_server() );
		wp_set_current_user( $this->user()->ID );
		$this->assertSame( 403, $this->call( 'GET', '/live' )->get_status() );
		$this->assertSame( 403, $this->call( 'POST', '/live/stop' )->get_status() );
		wp_set_current_user( self::admin() );
		$args = [ 'hours' => 1, 'keep' => 60 ];
		$this->assertNotSame( 200, $this->call( 'POST', '/live/start', $args )->get_status() );
		$this->assertFalse( State::on() );
		$token = $this->call( 'POST', '/live/start/preview', $args )->get_data()['token'];
		$this->assertSame( 200, $this->call( 'POST', '/live/start', $args + [ 'token' => $token ] )->get_status() );
		$this->assertTrue( $this->call( 'GET', '/live' )->get_data()['on'] );
		$this->assertStringContainsString( 'At times we watch', \Alastor\Core\Privacy::policy_text() );
		$this->assertStringNotContainsString( 'Normal visits are not recorded', \Alastor\Core\Privacy::policy_text() );
		$file = State::file();
		$this->assertSame( 200, $this->call( 'POST', '/live/stop' )->get_status() );
		$this->assertFileDoesNotExist( $file );
		$this->assertStringContainsString( 'Normal visits are not recorded', \Alastor\Core\Privacy::policy_text() );
	}

	/* ---- Over HTTP ---- */

	/** A request of the administrator with a session of its own. Returns the status. */
	private function as_admin( string $url ): int {
		$sessions = WP_Session_Tokens::get_instance( self::admin() );
		$token    = $sessions->create( time() + 300 );
		$cookie   = wp_generate_auth_cookie( self::admin(), time() + 300, 'logged_in', $token );
		$_COOKIE[ LOGGED_IN_COOKIE ] = $cookie;
		wp_set_current_user( self::admin() );
		$nonce     = wp_create_nonce( 'wp_rest' );
		$this->jar = [ LOGGED_IN_COOKIE => rawurlencode( $cookie ) ];
		[ $status ] = $this->http( $url, null, [ 'X-WP-Nonce' => $nonce ] );
		$this->jar = [];
		unset( $_COOKIE[ LOGGED_IN_COOKIE ] );
		wp_set_current_user( 0 );
		$sessions->destroy( $token );
		return $status;
	}

	public function test_http_requests_appear_without_contents(): void {
		self::section( 'firewall', [ 'mode' => 'block' ] );
		State::start( 1, 60 );
		$this->http( '?s=PRIVATEWORD&page_id=99999' );
		$this->http( 'wp-login.php', [ 'log' => 'SECRETNAME', 'pwd' => 'SECRETPASS' ] );
		$this->http( '?x=' . rawurlencode( '../../../../etc/pass' . 'wd' ) );
		$this->assertSame( 200, $this->as_admin( rest_url( 'alastor/v1/live' ) ) );
		$raw  = (string) file_get_contents( State::file() );
		$view = Module::view();
		$this->assertStringNotContainsString( 'PRIVATEWORD', $raw );
		$this->assertStringNotContainsString( 'SECRET', $raw );
		$this->assertStringNotContainsString( $this->ip, $raw );
		$this->assertCount( 3, $view['items'], 'The view does not list itself.' );
		[ $bad, $login, $page ] = $view['items'];
		$this->assertSame( [ 'refused', 403 ], [ $bad['group'], $bad['status'] ], 'Refused by the firewall.' );
		$this->assertSame( [ 'login', 'POST', 200 ], [ $login['kind'], $login['method'], $login['status'] ] );
		$this->assertSame( [ [ 's', 'page_id' ], '203.0.113.x', 'visitor', 'Firefox' ], [ $page['names'], $page['ip'], $page['who'], $page['client'] ] );
		$this->assertGreaterThan( 0, $page['ms'] );
		State::stop();
		$this->http( '?s=after' );
		$this->assertSame( [], Module::view()['items'] );
	}

	public function test_http_nobody_can_hide_a_request_and_an_ended_view_is_deleted_without_a_scheduled_task(): void {
		State::start( 1, 60 );
		$this->http( '?x=alastor/v1/live' );
		$this->http( rest_url( 'alastor/v1/live' ) );
		$this->assertCount( 2, Module::view()['items'], 'Only answers of the view itself are left out, not requests that name it.' );
		$file = State::file();
		update_option( State::OPTION, [ 'until' => time() - 1 ] + (array) get_option( State::OPTION ) );
		$this->http( '?s=after' );
		$this->assertFileDoesNotExist( $file );
	}

	public function test_a_key_with_dashes_is_hidden_as_a_whole(): void {
		$this->assertSame( '/invite/[hidden]/', Shape::path( '/invite/550e8400-e29b-41d4-a716-446655440000/' ) );
		$this->assertSame( '/t/[hidden]', Shape::path( '/t/eyJhbGciOiJIUzI1NiJ9.eyJzdWIi.c2lnbmF0' ) );
		$this->assertSame( '/unsubscribe/[hidden]', Shape::path( '/unsubscribe/anna%2540example.test' ) );
		$this->assertSame( '/wp-json/wp/v2/block-patterns/patterns', Shape::path( '/wp-json/wp/v2/block-patterns/patterns' ) );
	}
}
