<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\Db;
use Alastor\Core\Http;
use Alastor\Core\Jobs;
use Alastor\Core\Settings;
use Alastor\Geo\Files;
use Alastor\Geo\Guard;
use Alastor\Geo\Log;
use Alastor\Networks\AsnFile;
use Alastor\Networks\Data;
use Alastor\Networks\Module;
use Alastor\Networks\NameFile;
use Alastor\Networks\UpdateJob;
use PHPUnit\Framework\TestCase;

/** Rules for networks. Nothing is downloaded; answers are made here. */
final class NetworksTest extends TestCase {

	private const HOSTER = '5.39.0.1';   // AS64500
	private const MOBILE = '8.8.8.8';    // AS64501
	private const V6     = '2a00:1450::5'; // AS4200000001

	private array $options = [];
	private array $server  = [];
	private array $users   = [];
	private string $body   = '';
	private array $asked   = [];

	protected function setUp(): void {
		foreach ( [ Settings::OPTION, Data::OPTION, 'alastor_owner_ips' ] as $name ) {
			$this->options[ $name ] = get_option( $name, null );
		}
		// Files of the site itself stay: the option is only set aside, and clean() is given its own names.
		if ( '' !== ( $this->options[ Data::OPTION ]['file'] ?? '' ) ) {
			self::markTestSkipped( 'This site uses real network data; the test would replace it.' );
		}
		delete_option( Settings::OPTION );
		delete_option( 'alastor_owner_ips' );
		$this->forget_jobs();
		$this->server = $_SERVER;
		unset( $_SERVER['SERVER_ADDR'], $_SERVER['HTTP_USER_AGENT'] );
		$_SERVER['REMOTE_ADDR']    = self::MOBILE;
		$_SERVER['REQUEST_METHOD'] = 'GET';
		UpdateJob::$least = 2;
		Http::$resolver   = static fn() => [ '93.184.215.14' ];
		add_filter( 'pre_http_request', [ $this, 'answer' ], 10, 3 );
		foreach ( [ 'admin' => 'administrator', 'author' => 'author' ] as $key => $role ) {
			$name                = 'net_' . strtolower( wp_generate_password( 8, false ) );
			$this->users[ $key ] = wp_insert_user( [ 'user_login' => $name, 'user_pass' => 'pw-net-test', 'user_email' => $name . '@example.org', 'role' => $role ] );
		}
		wp_set_current_user( $this->users['admin'] );
	}

	protected function tearDown(): void {
		global $wpdb;
		if ( ! $this->users ) {
			return;
		}
		remove_filter( 'pre_http_request', [ $this, 'answer' ], 10 );
		Http::$resolver   = null;
		UpdateJob::$least = 100000;
		foreach ( [ 'network', 'networkname', 'networkwork' ] as $prefix ) {
			Files::clean( $prefix );
		}
		foreach ( $this->options as $name => $value ) {
			null === $value ? delete_option( $name ) : update_option( $name, $value );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'geo_log' ) . " WHERE kind = 'network'" ); // phpcs:ignore
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'login_log' ) . ' WHERE user_id = %d', $this->users['author'] ) ); // phpcs:ignore
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", '%alastor_geo_c_%' ) );
		$this->forget_jobs();
		$_SERVER = $this->server;
		wp_set_current_user( 0 );
		require_once ABSPATH . 'wp-admin/includes/user.php';
		array_map( 'wp_delete_user', $this->users );
	}

	private function forget_jobs(): void {
		global $wpdb;
		$wpdb->query( 'DELETE FROM ' . Db::table( 'jobs' ) . " WHERE type = 'networks_update'" ); // phpcs:ignore
	}

	public function answer( $pre, $args, $url ) {
		$this->asked[] = $url;
		if ( ! empty( $args['stream'] ) ) {
			file_put_contents( $args['filename'], $this->body );
		}
		return [ 'response' => [ 'code' => 200, 'message' => '' ], 'headers' => [ 'last-modified' => 'Sun, 27 Dec 2026 10:00:00 GMT' ], 'body' => $this->body, 'cookies' => [], 'filename' => $args['filename'] ?? null ];
	}

	private static function lines(): string {
		return implode( "\n", [
			"1.0.0.0\t1.0.0.255\t0\tNone\tNot routed",
			"5.39.0.0\t5.39.127.255\t64500\tFR\tEXAMPLEHOST - Example Hosting <b>SAS</b>",
			"5.39.128.0\t5.39.255.255\t64500\tFR\tEXAMPLEHOST - Example Hosting <b>SAS</b>",
			"8.8.8.0\t8.8.8.255\t64501\tUS\tMOBILE-NET - Mobile Example, Inc.",
			"2a00:1450::\t2a00:1450:ffff:ffff:ffff:ffff:ffff:ffff\t4200000001\tIE\tSIX - Zürich Example Host",
		] ) . "\n";
	}

	private function download( string $lines = '' ): \Alastor\Core\Job {
		$this->body = (string) gzencode( '' !== $lines ? $lines : self::lines() );
		$id         = Jobs::dispatch( 'networks_update', [], 'test' );
		self::assertIsInt( $id );
		return Jobs::run_to_end( $id, 60 );
	}

	private function ready(): void {
		Settings::update( 'networks', [ 'enabled' => true ] );
		self::assertSame( 'completed', $this->download()->state );
	}

	private function rest( string $method, string $path, array $args = [] ): \WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		$q->set_header( 'Content-Type', 'application/json' );
		$q->set_body( (string) wp_json_encode( (object) $args ) );
		if ( 'GET' === $method ) {
			$q->set_query_params( $args );
		}
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		return rest_do_request( $q );
	}

	private function enforce( int $asn, string $state, string $area = 'login' ): \WP_REST_Response {
		$args  = [ 'asn' => $asn, 'state' => $state, 'area' => $area ];
		$shown = $this->rest( 'POST', '/networks/rules/enforce/preview', $args );
		return 200 === $shown->get_status() ? $this->rest( 'POST', '/networks/rules/enforce', $args + [ 'token' => $shown->get_data()['token'] ] ) : $shown;
	}

	private static function totals( int $asn ): array {
		return array_map( static fn( $t ) => $t['hits'], Log::totals( time() - 60, 'network', 'AS' . $asn ) );
	}

	public function test_nothing_is_downloaded_until_it_is_switched_on(): void {
		self::assertFalse( Module::due() );
		self::assertSame( 0, Data::asn( self::HOSTER ) );
		$job = $this->download();
		self::assertSame( 'completed_with_warnings', $job->state );
		self::assertSame( [], $this->asked );
	}

	public function test_import_and_lookup(): void {
		$this->ready();
		self::assertSame( [ Data::URL ], $this->asked );
		self::assertSame( 64500, Data::asn( self::HOSTER ) );
		self::assertSame( 64500, Data::asn( '5.39.255.255' ) );
		self::assertSame( 64501, Data::asn( self::MOBILE ) );
		self::assertSame( 4200000001, Data::asn( self::V6 ) );
		self::assertSame( [ 0, 0, 0 ], [ Data::asn( '1.0.0.1' ), Data::asn( '9.9.9.9' ), Data::asn( '::1' ) ] );
		$s = Data::summary();
		self::assertSame( [ 2, 1, 3, false ], [ $s['ranges4'], $s['ranges6'], $s['networks'], $s['stale'] ], 'Ranges next to each other are joined' );
		self::assertSame( gmdate( 'Y-m-d', $s['edition'] ), '2026-12-27' );
		self::assertStringNotContainsString( 'lists', (string) wp_json_encode( $s ), 'No file path' );
		self::assertStringNotContainsString( '<', Data::name( 64500 ) );
		self::assertStringContainsString( '(EXAMPLEHOST)', Data::name( 64500 ) );
	}

	public function test_damaged_downloads_keep_the_data_in_use(): void {
		$this->ready();
		$file = Data::state()['file'];
		foreach ( [ "<html>error</html>\n", "9.0.0.0\t9.0.0.9\t1\tUS\tA\n8.0.0.0\t8.0.0.9\t2\tUS\tB\n", "8.0.0.0\t8.0.0.9\t2\tUS\tB\n" ] as $bad ) {
			self::assertSame( 'failed', $this->download( $bad )->state );
			self::assertSame( $file, Data::state()['file'] );
			self::assertNotSame( '', Data::state()['error'] );
			self::assertSame( 64500, Data::asn( self::HOSTER ) );
			$this->forget_jobs();
		}
		file_put_contents( $file, substr( (string) file_get_contents( $file ), 0, -5 ) );
		Data::save( [] );
		self::assertSame( 0, Data::asn( self::HOSTER ), 'A cut file gives no answer instead of a wrong one' );
	}

	public function test_search_by_number_address_and_name(): void {
		$this->ready();
		self::assertSame( 64501, $this->rest( 'GET', '/networks/find', [ 'q' => 'as64501' ] )->get_data()['items'][0]['asn'] );
		self::assertSame( 4200000001, $this->rest( 'GET', '/networks/find', [ 'q' => self::V6 ] )->get_data()['items'][0]['asn'] );
		$got = $this->rest( 'GET', '/networks/find', [ 'q' => 'zürich host' ] )->get_data();
		self::assertSame( [ 1, 4200000001 ], [ $got['total'], $got['items'][0]['asn'] ] );
		self::assertSame( 3, $this->rest( 'GET', '/networks/find', [ 'q' => 'example' ] )->get_data()['total'] );
		self::assertSame( 400, $this->rest( 'GET', '/networks/find', [ 'q' => 'x' ] )->get_status() );
	}

	public function test_rule_watches_first_and_needs_the_preview(): void {
		$this->ready();
		self::assertSame( 409, $this->enforce( 64500, 'block' )->get_status(), 'Watch first' );
		self::assertSame( 404, $this->rest( 'POST', '/networks/rules', [ 'asn' => 7 ] )->get_status() );
		self::assertSame( 200, $this->rest( 'POST', '/networks/rules', [ 'asn' => 64500 ] )->get_status() );
		self::assertSame( 400, $this->rest( 'PUT', '/settings/networks', [ 'rules' => [ [ 'asn' => 64500, 'state' => 'block', 'area' => 'site' ] ] ] )->get_status() );
		wp_set_current_user( 0 );
		self::assertInstanceOf( \WP_User::class, $this->sign_in( self::HOSTER ) );
		self::assertSame( [ 'blocked' => 0, 'challenged' => 0, 'would_block' => 1, 'would_challenge' => 0 ], self::totals( 64500 ) );
	}

	private function sign_in( string $ip ): mixed {
		$_SERVER['REMOTE_ADDR'] = $ip;
		$user                   = get_userdata( $this->users['author'] );
		return Guard::on_sign_in( $user, $user->user_login );
	}

	public function test_block_applies_to_the_sign_in_only(): void {
		$this->ready();
		$this->rest( 'POST', '/networks/rules', [ 'asn' => 64500 ] );
		self::assertSame( 200, $this->enforce( 64500, 'block' )->get_status() );
		wp_set_current_user( 0 );
		self::assertInstanceOf( \WP_Error::class, $this->sign_in( self::HOSTER ) );
		self::assertInstanceOf( \WP_User::class, $this->sign_in( self::MOBILE ) );
		$_SERVER['REQUEST_URI'] = '/shop';
		self::assertNull( Guard::check_request( self::HOSTER ), 'Pages stay open' );
	}

	public function test_block_of_the_whole_site_lets_search_engines_through(): void {
		$this->ready();
		$this->rest( 'POST', '/networks/rules', [ 'asn' => 64500 ] );
		self::assertSame( 200, $this->enforce( 64500, 'block', 'site' )->get_status() );
		wp_set_current_user( 0 );
		$_SERVER['REQUEST_URI'] = '/shop';
		self::assertSame( 'network', Guard::check_request( self::HOSTER )['kind'] );
		$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
		self::assertNull( Guard::check_request( self::HOSTER ) );
	}

	public function test_challenge_asks_for_a_code_and_never_blocks_pages(): void {
		$this->ready();
		$this->rest( 'POST', '/networks/rules', [ 'asn' => 64500 ] );
		self::assertSame( 200, $this->enforce( 64500, 'challenge', 'site' )->get_status() );
		self::assertSame( 'login', Module::rule( 64500 )['area'], 'A challenge belongs to the sign-in' );
		wp_set_current_user( 0 );
		$GLOBALS['alastor_test_mail'] = [];
		$got                        = $this->sign_in( self::HOSTER );
		self::assertInstanceOf( \WP_Error::class, $got );
		self::assertSame( 'alastor_geo_wait', $got->get_error_code() );
		self::assertCount( 1, $GLOBALS['alastor_test_mail'] );
		self::assertNull( Guard::check_request( self::HOSTER ) );
	}

	public function test_owner_cannot_shut_himself_out(): void {
		$this->ready();
		$this->rest( 'POST', '/networks/rules', [ 'asn' => 64501 ] );
		$got = $this->enforce( 64501, 'block' );
		self::assertSame( [ 409, 'alastor_networks_own' ], [ $got->get_status(), $got->get_data()['code'] ] );
		self::assertSame( 200, $this->enforce( 64501, 'challenge' )->get_status() );
	}

	public function test_old_data_enforces_nothing(): void {
		$this->ready();
		$this->rest( 'POST', '/networks/rules', [ 'asn' => 64500 ] );
		$this->enforce( 64500, 'block' );
		Data::save( [ 'built_at' => time() - Data::EXPIRED - DAY_IN_SECONDS ] );
		wp_set_current_user( 0 );
		self::assertInstanceOf( \WP_User::class, $this->sign_in( self::HOSTER ) );
	}

	public function test_warns_about_people_who_use_the_network(): void {
		global $wpdb;
		$this->ready();
		$user = get_userdata( $this->users['author'] );
		$wpdb->insert( Db::table( 'login_log' ), [ 'created_at' => time() - 60, 'name' => $user->user_login, 'user_id' => $user->ID, 'ip' => self::HOSTER, 'channel' => 'form', 'result' => 'success' ] );
		$this->rest( 'POST', '/networks/rules', [ 'asn' => 64500 ] );
		$shown = $this->rest( 'POST', '/networks/rules/enforce/preview', [ 'asn' => 64500, 'state' => 'block' ] )->get_data();
		self::assertStringContainsString( $user->user_login, implode( ' ', $shown['preview']['warnings'] ) );
		$seen = array_column( $this->rest( 'GET', '/networks/seen' )->get_data()['items'], null, 'asn' );
		self::assertSame( 1, $seen[64500]['signed_in'] );
	}

	public function test_switching_off_deletes_the_data(): void {
		$this->ready();
		$file = Data::state()['file'];
		self::assertSame( 200, $this->rest( 'POST', '/networks/enabled', [ 'on' => false ] )->get_status() );
		self::assertFileDoesNotExist( $file );
		self::assertSame( 0, Data::asn( self::HOSTER ) );
	}

	public function test_lookup_in_a_file_of_real_size_takes_less_than_two_milliseconds(): void {
		$work = Files::dir() . '/networkwork-test';
		$v4   = '';
		$v6   = '';
		for ( $i = 0; $i < 450000; $i++ ) {
			$v4 .= pack( 'NNN', 0x01000000 + $i * 4096, 0x01000000 + $i * 4096 + 4000, $i + 1 );
			if ( 0 === $i % 3 ) {
				$v6 .= pack( 'NNx8', 0x2A000000, $i ) . pack( 'NNx8', 0x2A000000, $i + 1 ) . pack( 'N', $i + 1 );
			}
		}
		file_put_contents( $work . '.v4', $v4 );
		file_put_contents( $work . '.v6', $v6 );
		AsnFile::assemble( $work . '.v4', $work . '.v6', $work . '.alr' );
		$times = [];
		for ( $n = 0; $n < 200; $n++ ) {
			$i       = random_int( 0, 449999 );
			$ip      = long2ip( 0x01000000 + $i * 4096 + 7 );
			$from    = hrtime( true );
			$asn     = AsnFile::find( $work . '.alr', $ip );
			$times[] = ( hrtime( true ) - $from ) / 1e6;
			self::assertSame( $i + 1, $asn );
		}
		sort( $times );
		self::assertSame( 0, AsnFile::find( $work . '.alr', long2ip( 0x01000000 + 4090 ) ), 'A gap' );
		self::assertSame( 4, AsnFile::find( $work . '.alr', '2a00:0:0:3::1' ) );
		self::assertLessThan( 2.0, $times[ (int) ( count( $times ) / 2 ) ], 'Median: other programs on the computer disturb single lookups.' );
	}

	public function test_names_file(): void {
		$file = Files::dir() . '/networkwork-names';
		NameFile::write( [ 9 => [ 'DE', str_repeat( 'ü', 200 ) ], 3 => [ '', 'Three' ] ], $file );
		self::assertSame( [ 'asn' => 3, 'country' => '', 'name' => 'Three' ], NameFile::get( $file, 3 ) );
		self::assertTrue( mb_check_encoding( NameFile::get( $file, 9 )['name'], 'UTF-8' ) );
		self::assertNull( NameFile::get( $file, 4 ) );
		file_put_contents( $file, 'ALNAMES1' );
		self::assertNull( NameFile::get( $file, 3 ) );
		self::assertSame( 0, NameFile::size( $file ) );
	}
}
