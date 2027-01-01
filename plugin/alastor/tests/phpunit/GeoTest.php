<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\Budget;
use Alastor\Core\Db;
use Alastor\Core\Http;
use Alastor\Core\Jobs;
use Alastor\Core\Settings;
use Alastor\Geo\Challenge;
use Alastor\Geo\Data;
use Alastor\Geo\Files;
use Alastor\Geo\Guard;
use Alastor\Geo\Log;
use Alastor\Geo\RangeFile;
use Alastor\Geo\UpdateJob;
use Alastor\ThreatLists\Lists;
use Alastor\ThreatLists\Sources;
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/NewKeys.php';

/** Country rules and address lists. Nothing is downloaded; answers are made here. */
final class GeoTest extends TestCase {

	use NewKeys;

	private const FR = '5.39.0.1';
	private const US = '8.8.8.8';
	private const V6 = '2a00:1450::5';

	private array $options = [];
	private array $server  = [];
	private array $files   = [];
	private array $answers = [];
	private array $asked   = [];
	private int $user      = 0;
	private int $admin     = 0;

	protected function setUp(): void {
		foreach ( [ Settings::OPTION, Data::OPTION, Lists::OPTION, 'alastor_owner_ips' ] as $name ) {
			$this->options[ $name ] = get_option( $name, null );
			delete_option( $name );
		}
		$this->forget_jobs();
		$this->server = $_SERVER;
		unset( $_SERVER['SERVER_ADDR'] );
		$_SERVER['REMOTE_ADDR'] = self::FR;
		$_SERVER['REQUEST_METHOD'] = 'GET';
		Log::clear();
		UpdateJob::$least = 2;
		Http::$resolver   = static fn() => [ '93.184.215.14' ];
		add_filter( 'pre_http_request', [ $this, 'answer' ], 10, 3 );
		$this->user  = wp_insert_user( [ 'user_login' => 'geo_' . wp_generate_password( 6, false ), 'user_pass' => 'pw-geo-test-1', 'user_email' => wp_generate_password( 6, false ) . '@example.org', 'role' => 'author' ] );
		$this->admin = wp_insert_user( [ 'user_login' => 'geoa_' . wp_generate_password( 6, false ), 'user_pass' => 'pw-geo-test-2', 'user_email' => wp_generate_password( 6, false ) . '@example.org', 'role' => 'administrator' ] );
		wp_set_current_user( 0 );
		$GLOBALS['alastor_test_mail'] = [];
	}

	public function test_known_addresses_survive_new_security_keys(): void {
		$user = get_userdata( $this->user );
		( new ReflectionMethod( Challenge::class, 'remember' ) )->invoke( null, $user, self::US );
		$look = static fn() => [ Challenge::passed( $user, self::US ), Challenge::passed( $user, self::FR ) ];
		self::assertSame( [ true, false ], $this->with_new_keys( $look ) );
		self::assertSame( [ true, false ], $look() );
		self::assertSame( [ false, false ], $this->with_new_keys( $look, false ), 'Keys changed by hand: ask again, do not trust.' );
	}

	protected function tearDown(): void {
		remove_filter( 'pre_http_request', [ $this, 'answer' ], 10 );
		Http::$resolver   = null;
		UpdateJob::$least = 50000;
		foreach ( [ Data::state()['file'], ...array_map( static fn( $id ) => Lists::state( $id )['file'], array_keys( Sources::all() ) ), ...$this->files ] as $file ) {
			if ( '' !== $file && is_file( $file ) ) {
				unlink( $file );
			}
		}
		foreach ( $this->options as $name => $value ) {
			null === $value ? delete_option( $name ) : update_option( $name, $value );
		}
		global $wpdb;
		$this->forget_jobs();
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", '%alastor_geo_c_%', '%alastor_ct_%' ) );
		Log::clear();
		$_SERVER = $this->server;
		$_POST   = [];
		wp_set_current_user( 0 );
		require_once ABSPATH . 'wp-admin/includes/user.php';
		wp_delete_user( $this->user );
		wp_delete_user( $this->admin );
		// Only the filter a Geo test added, not every callback on the hook:
		// remove_all_filters() would also strip Jetpack's long-lived callback
		// that is registered at plugin load time, which makes JetpackTest::
		// test_a_signature_jetpack_accepts_is_trusted fail later in the suite.
		remove_filter( 'alastor_ip_allowlisted', '__return_true' );
	}

	private function forget_jobs(): void {
		global $wpdb;
		$wpdb->query( 'DELETE FROM ' . Db::table( 'jobs' ) . " WHERE type IN ('geo_update','threatlists_update')" ); // phpcs:ignore
	}

	public function answer( $pre, $args, $url ) {
		$this->asked[] = [ $url, $args['headers'] ?? [], $args['user-agent'] ?? '' ];
		foreach ( $this->answers as $part => [ $status, $body, $headers ] ) {
			if ( str_contains( $url, $part ) ) {
				if ( ! empty( $args['stream'] ) ) {
					file_put_contents( $args['filename'], $body );
				}
				return [ 'response' => [ 'code' => $status, 'message' => '' ], 'headers' => $headers, 'body' => $body, 'cookies' => [], 'filename' => $args['filename'] ?? null ];
			}
		}
		return [ 'response' => [ 'code' => 404, 'message' => '' ], 'headers' => [], 'body' => '', 'cookies' => [] ];
	}

	private function list_file( array $ranges ): string {
		$file          = Files::dir() . '/test-' . bin2hex( random_bytes( 4 ) ) . '.alr';
		$this->files[] = $file;
		RangeFile::from_list( $ranges, $file );
		return $file;
	}

	/** Small country data: France, United States, an unassigned gap, IPv6. */
	private function countries(): void {
		$csv = "0.0.0.0,0.255.255.255,ZZ\n5.39.0.0,5.39.127.255,FR\n5.39.128.0,5.39.255.255,FR\n8.8.8.0,8.8.8.255,US\n8.8.9.0,8.8.9.255,DE\n2a00::,2a00:1fff:ffff:ffff:ffff:ffff:ffff:ffff,IE\n";
		$this->answers['dbip-country-lite'] = [ 200, gzencode( $csv ), [] ];
		$this->settings( [ 'mode' => 'monitor' ] );
		$job = $this->run_job( 'geo_update' );
		self::assertSame( 'completed', $job->state, $job->error );
	}

	private function run_job( string $type, array $scope = [] ): \Alastor\Core\Job {
		$id = Jobs::dispatch( $type, $scope, 'test' );
		self::assertIsInt( $id, is_wp_error( $id ) ? $id->get_error_message() : '' );
		return Jobs::run_to_end( $id, 60 );
	}

	/** Writes settings directly, to start from a state the screens reach in several steps. */
	private function settings( array $geo, array $lists = [] ): void {
		$all        = (array) get_option( Settings::OPTION, [] );
		$all['login'] = [ 'limit' => false ]; // The limit of the login module has its own tests.
		$all['geo']   = array_replace( Settings::section( 'geo' ), $geo );
		if ( $lists ) {
			$all['threatlists'] = array_replace( Settings::section( 'threatlists' ), [ 'lists' => array_replace( Settings::section( 'threatlists' )['lists'], $lists ) ] );
		}
		update_option( Settings::OPTION, $all );
	}

	private function rest( string $method, string $path, array $args = [], bool $nonce = true ): \WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		$q->set_header( 'Content-Type', 'application/json' );
		$q->set_body( (string) wp_json_encode( (object) $args ) );
		if ( $nonce ) {
			$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		}
		return rest_do_request( $q );
	}

	// Range file.

	public function test_every_edge_of_a_range_is_found_and_neighbours_are_not(): void {
		$ranges = [];
		for ( $i = 0; $i < 700; $i++ ) { // More than two blocks, with gaps.
			$ranges[] = ( 20 + intdiv( $i, 128 ) ) . '.' . ( ( $i % 128 ) * 2 ) . '.4.0/23';
			$ranges[] = '2a01:' . dechex( 2 * $i + 1 ) . '::/32';
		}
		shuffle( $ranges );
		$file = $this->list_file( $ranges );
		self::assertSame( [ 700, 700 ], RangeFile::counts( $file ) );
		foreach ( $ranges as $range ) {
			[ $a, $b ] = RangeFile::bounds( $range );
			self::assertNotNull( RangeFile::find( $file, inet_ntop( $a ) ), $range );
			self::assertNotNull( RangeFile::find( $file, inet_ntop( $b ) ), $range );
			self::assertNull( RangeFile::find( $file, inet_ntop( RangeFile::next( $b ) ) ), $range );
		}
		self::assertNull( RangeFile::find( $file, '1.1.1.1' ) );
		self::assertNull( RangeFile::find( $file, '255.255.255.255' ) );
		self::assertNull( RangeFile::find( $file, 'not an address' ) );
	}

	public function test_overlapping_and_neighbouring_ranges_are_joined(): void {
		$file = $this->list_file( [ '9.9.0.0/16', '9.9.9.9', '9.10.0.0/16', '9.12.0.1' ] );
		self::assertSame( [ 2, 0 ], RangeFile::counts( $file ) );
		self::assertNotNull( RangeFile::find( $file, '9.10.255.255' ) );
		self::assertNull( RangeFile::find( $file, '9.11.0.0' ) );
	}

	public function test_a_cut_file_is_refused_and_does_not_match(): void {
		$file = $this->list_file( [ '9.9.0.0/16', '2a01::/32' ] );
		file_put_contents( $file, substr( file_get_contents( $file ), 0, -5 ) );
		self::assertNull( RangeFile::counts( $file ) );
		self::assertNull( RangeFile::find( $file, '9.9.9.9' ) );
		self::assertNull( RangeFile::find( $file . '.gone', '9.9.9.9' ) );
	}

	// Country data.

	public function test_country_data_is_built_and_read(): void {
		$this->countries();
		self::assertSame( [ 'FR', 'US', 'IE', '', '' ], array_map( [ Data::class, 'country' ], [ self::FR, self::US, self::V6, '0.0.0.9', '99.99.99.99' ] ) );
		self::assertSame( 3, Data::state()['v4'], 'Neighbouring French ranges are one range.' );
		self::assertStringNotContainsString( 'http', $this->asked[0][2], 'The site address is not sent.' );
		self::assertSame( [], glob( Files::dir() . '/work-*' ), 'Working files are removed.' );
		self::assertArrayNotHasKey( 'file', Data::summary() );
	}

	public function test_reading_in_many_small_steps_gives_the_same_file(): void {
		$csv = '';
		for ( $i = 0; $i < 9000; $i++ ) {
			$ip   = long2ip( ( 20 << 24 ) + $i * 256 );
			$csv .= "$ip," . long2ip( ( 20 << 24 ) + $i * 256 + 255 ) . ',' . [ 'FR', 'FR', 'DE' ][ $i % 3 ] . "\n";
		}
		$csv .= "2a00::,2a00::ffff,IE\n";
		$this->answers['dbip-country-lite'] = [ 200, gzencode( $csv ), [] ];
		$this->settings( [ 'mode' => 'monitor' ] );
		self::assertSame( 'completed', $this->run_job( 'geo_update' )->state );
		$whole = md5_file( Data::state()['file'] );

		$handler = new UpdateJob();
		$id      = Jobs::dispatch( 'geo_update', [], 'test' );
		$job     = Jobs::get( $id );
		$c       = $handler->start( $job );
		$steps   = 0;
		do {
			$again  = $handler->step( $job, $c, new Budget( 0 ) ); // A budget that is used up at once.
			$result = 'read' === $c['phase'] ? $handler->step( $job, $c, new Budget( 0 ) ) : $again; // Repeated after a crash.
			$c      = $result->checkpoint;
			++$steps;
		} while ( ! $result->finished && $steps < 100 );
		Jobs::cancel( $id );
		self::assertGreaterThan( 5, $steps );
		self::assertSame( $whole, md5_file( Data::state()['file'] ) );
	}

	public function test_broken_country_data_keeps_the_old_file(): void {
		$this->countries();
		$old = Data::state()['file'];
		foreach ( [ "9.9.9.0,9.9.9.255,FR\n8.8.8.0,8.8.8.255,US\n10.0.0.0,10.0.0.1,US\n", "<html>\n", "9.9.9.0,9.9.9.255,FR\n" ] as $csv ) {
			$this->answers['dbip-country-lite'] = [ 200, gzencode( $csv ), [] ];
			$handler = new UpdateJob();
			$job     = Jobs::get( Jobs::dispatch( 'geo_update', [], 'test' ) );
			$c       = $handler->start( $job );
			$error   = '';
			try {
				do {
					$r = $handler->step( $job, $c, new Budget() );
					$c = $r->checkpoint;
				} while ( ! $r->finished );
			} catch ( RuntimeException $e ) {
				$error = $e->getMessage();
			}
			Jobs::cancel( $job->id );
			self::assertNotSame( '', $error );
			self::assertSame( $old, Data::state()['file'] );
			self::assertSame( 'FR', Data::country( self::FR ) );
			self::assertNotSame( '', Data::state()['error'] );
		}
		Files::clean( 'work' );
	}

	public function test_nothing_is_downloaded_while_the_rules_are_off(): void {
		$job = $this->run_job( 'geo_update' );
		self::assertSame( 'completed_with_warnings', $job->state );
		self::assertSame( [], $this->asked );
		( new \Alastor\Geo\Module() )->daily();
		( new \Alastor\ThreatLists\Module() )->hourly();
		self::assertSame( [], $this->asked );
	}

	// Decisions.

	public function test_monitor_records_and_block_refuses(): void {
		$this->countries();
		$this->settings( [ 'site' => [ 'policy' => 'block', 'countries' => [ 'FR' ] ] ] );
		self::assertNull( Guard::check_request( self::FR ) );
		$row = Log::query( [] )['items'][0];
		self::assertSame( [ 'would_block', 'FR', 'site', 1 ], [ $row['action'], $row['country'], $row['area'], $row['hits'] ] );
		$this->settings( [ 'mode' => 'block' ] );
		self::assertSame( 'site', Guard::check_request( self::FR )['area'] );
		Guard::check_request( self::FR );
		self::assertSame( 2, Log::totals( 0 )['blocked']['hits'] );
		self::assertSame( 1, Log::totals( 0 )['blocked']['addresses'] );
		self::assertNull( Guard::check_request( self::US ) );
		self::assertNull( Guard::check_request( '99.99.99.99' ), 'An unknown country is never blocked.' );
	}

	public function test_only_these_countries(): void {
		$this->countries();
		$this->settings( [ 'mode' => 'block', 'site' => [ 'policy' => 'only', 'countries' => [ 'US' ] ] ] );
		self::assertNull( Guard::check_request( self::US ) );
		self::assertNotNull( Guard::check_request( self::FR ) );
		self::assertNotNull( Guard::check_request( self::V6 ) );
	}

	public function test_paths(): void {
		foreach ( [ '/shop' => true, '/shop/cart' => true, '/shopping' => false, '/en/shop' => false, '/a/b/private' => true, '/' => false ] as $path => $hit ) {
			self::assertSame( $hit, Guard::path_hits( $path, [ '/shop/', '/a/*/private' ] ), $path );
		}
		self::assertTrue( Guard::path_hits( '/any', [ '/' ] ) );
		$home = rtrim( (string) wp_parse_url( home_url(), PHP_URL_PATH ), '/' );
		foreach ( [ '/shop?x=1', '//shop', '/index.php/shop', '/%73hop', '/SHOP', '/./shop' ] as $uri ) {
			$_SERVER['REQUEST_URI'] = $home . $uri;
			self::assertSame( '/shop', Guard::path(), $uri );
		}
	}

	public function test_owner_allowlist_and_search_engines_pass(): void {
		$this->countries();
		$this->settings( [ 'mode' => 'block', 'site' => [ 'policy' => 'block', 'countries' => [ 'FR' ] ] ] );
		self::assertNotNull( Guard::check_request( self::FR ) );

		wp_set_current_user( $this->admin );
		self::assertNull( Guard::check_request( self::FR ), 'A signed-in administrator.' );
		wp_set_current_user( $this->user );
		self::assertNotNull( Guard::check_request( self::FR ), 'Other users are not exempt.' );
		wp_set_current_user( 0 );

		update_option( 'alastor_owner_ips', [ self::FR => time() ] );
		self::assertNull( Guard::check_request( self::FR ), 'Address of a signed-in administrator.' );
		delete_option( 'alastor_owner_ips' );

		$this->settings( [ 'allow' => [ '5.39.0.0/24' ] ] );
		self::assertNull( Guard::check_request( self::FR ), 'Always allowed.' );
		$this->settings( [ 'allow' => [] ] );

		add_filter( 'alastor_ip_allowlisted', '__return_true' );
		self::assertNull( Guard::check_request( self::FR ), 'Allowed by another module.' );
		remove_filter( 'alastor_ip_allowlisted', '__return_true' );

		$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
		self::assertNull( Guard::check_request( self::FR ), 'Says it is a search engine.' );
		add_filter( 'alastor_search_engine', '__return_false' );
		self::assertNotNull( Guard::check_request( self::FR ), 'Another module found out that it is not.' );
		remove_filter( 'alastor_search_engine', '__return_false' );
		$_SERVER['SCRIPT_NAME'] = '/wp-login.php';
		self::assertNotNull( Guard::check_request( self::FR ), 'Search engines do not sign in.' );
	}

	public function test_sign_in_is_refused_before_the_password_matters(): void {
		$this->countries();
		$this->settings( [ 'mode' => 'block', 'login' => [ 'policy' => 'block', 'countries' => [ 'FR' ], 'action' => 'block' ] ] );
		$user = get_userdata( $this->user );
		$good = wp_authenticate( $user->user_login, 'pw-geo-test-1' );
		$bad  = wp_authenticate( $user->user_login, 'wrong' );
		self::assertSame( 'alastor_geo_blocked', $good->get_error_code() );
		self::assertSame( $good->get_error_message(), $bad->get_error_message(), 'The answer does not tell whether the password was right.' );
		$_SERVER['REMOTE_ADDR'] = self::US;
		self::assertInstanceOf( WP_User::class, wp_authenticate( $user->user_login, 'pw-geo-test-1' ) );
	}

	public function test_code_by_email(): void {
		$this->countries();
		$this->settings( [ 'mode' => 'block', 'login' => [ 'policy' => 'block', 'countries' => [ 'FR' ], 'action' => 'challenge' ] ] );
		$user = get_userdata( $this->user );
		$in   = fn( $pass = 'pw-geo-test-1' ) => wp_authenticate( $user->user_login, $pass );
		self::assertSame( 'incorrect_password', $in( 'wrong' )->get_error_code() );
		self::assertCount( 0, $GLOBALS['alastor_test_mail'], 'No mail for a wrong password.' );
		self::assertSame( 'alastor_geo_wait', $in()->get_error_code() );
		self::assertCount( 1, $GLOBALS['alastor_test_mail'] );
		self::assertSame( 1, preg_match( '/\b(\d{6})\b/', $GLOBALS['alastor_test_mail'][0]['message'], $m ) );
		self::assertSame( 'alastor_geo_wait', $in()->get_error_code() );
		self::assertCount( 1, $GLOBALS['alastor_test_mail'], 'The second try does not send another mail.' );
		$_POST['alastor_geo_code'] = '000000' === $m[1] ? '111111' : '000000';
		self::assertSame( 'alastor_geo_code', $in()->get_error_code() );
		$_POST['alastor_geo_code'] = $m[1];
		self::assertInstanceOf( WP_User::class, $in() );
		$_POST = [];
		self::assertInstanceOf( WP_User::class, $in(), 'The address is known now.' );
		$_SERVER['REMOTE_ADDR'] = '5.39.0.2';
		self::assertSame( 'alastor_geo_wait', $in()->get_error_code(), 'Another address is asked again.' );
	}

	public function test_old_confirmations_are_deleted_for_users_who_never_return(): void {
		update_user_meta( $this->user, '_alastor_geo_known', [ 'old' => time() - 5, 'new' => time() + 500 ] );
		Challenge::purge();
		self::assertSame( [ 'new' ], array_keys( get_user_meta( $this->user, '_alastor_geo_known', true ) ) );
		update_user_meta( $this->user, '_alastor_geo_known', [ 'old' => time() - 5 ] );
		Challenge::purge();
		self::assertSame( '', get_user_meta( $this->user, '_alastor_geo_known', true ) );
	}

	public function test_five_wrong_codes_end_the_try(): void {
		$user = get_userdata( $this->user );
		Challenge::ask( $user, self::FR );
		preg_match( '/\b(\d{6})\b/', $GLOBALS['alastor_test_mail'][0]['message'], $m );
		$_POST['alastor_geo_code'] = '000000' === $m[1] ? '111111' : '000000';
		for ( $i = 0; $i < 5; $i++ ) {
			self::assertWPError( Challenge::ask( $user, self::FR ) );
		}
		$_POST['alastor_geo_code'] = $m[1];
		self::assertWPError( Challenge::ask( $user, self::FR ) );
	}

	private static function assertWPError( mixed $v ): void {
		self::assertInstanceOf( WP_Error::class, $v );
	}

	public function test_block_page_has_the_required_credit_and_the_way_back(): void {
		$this->countries();
		$this->settings( [ 'mode' => 'block', 'site' => [ 'policy' => 'block', 'countries' => [ 'FR' ] ] ] );
		$m    = Guard::check_request( self::FR );
		$html = Guard::page( $m, Guard::sentence( $m, false ), '5.39.0.1<script>' );
		self::assertStringContainsString( '<a href="https://db-ip.com">IP Geolocation by DB-IP</a>', $html );
		self::assertStringContainsString( 'alastor_recovery=1', $html );
		self::assertStringNotContainsString( '<script', $html );
	}

	// Settings and routes.

	public function test_blocking_needs_monitor_mode_preview_and_token(): void {
		$this->countries();
		wp_set_current_user( $this->admin );
		$_SERVER['REMOTE_ADDR'] = self::US;
		$rule = [ 'site' => [ 'policy' => 'block', 'countries' => [ 'FR' ] ] ];
		self::assertSame( 200, $this->rest( 'PUT', '/settings/geo', $rule )->get_status() );
		self::assertSame( 400, $this->rest( 'PUT', '/settings/geo', [ 'mode' => 'block' ] )->get_status() );
		self::assertSame( 400, $this->rest( 'POST', '/geo/mode', [ 'mode' => 'block' ] )->get_status() );
		self::assertContains( $this->rest( 'POST', '/geo/enforce' )->get_status(), [ 400, 409 ] );
		$answer = $this->rest( 'POST', '/geo/enforce/preview' );
		self::assertSame( 200, $answer->get_status() );
		$token = $answer->get_data()['token'];
		self::assertSame( 200, $this->rest( 'POST', '/geo/enforce', [ 'token' => $token ] )->get_status() );
		self::assertSame( 'block', Settings::get( 'geo.mode' ) );
		self::assertContains( self::US, Settings::get( 'geo.allow' ), 'The owner is always allowed.' );
		self::assertSame( 409, $this->rest( 'POST', '/geo/enforce', [ 'token' => $token ] )->get_status() );
		self::assertSame( 200, $this->rest( 'POST', '/geo/mode', [ 'mode' => 'off' ] )->get_status() );
		self::assertSame( 409, $this->rest( 'POST', '/geo/enforce/preview' )->get_status() );
	}

	public function test_rules_that_stop_the_owner_are_refused(): void {
		$this->countries();
		$this->settings( [ 'mode' => 'block' ] );
		wp_set_current_user( $this->admin );
		$rule = [ 'login' => [ 'policy' => 'only', 'countries' => [ 'US' ], 'action' => 'block' ] ];
		self::assertSame( 400, $this->rest( 'PUT', '/settings/geo', $rule )->get_status() );
		self::assertSame( 200, $this->rest( 'PUT', '/settings/geo', $rule + [ 'allow' => [ self::FR ] ] )->get_status() );
	}

	public function test_blocking_is_refused_behind_an_unknown_proxy(): void {
		$this->countries();
		$this->settings( [ 'site' => [ 'policy' => 'block', 'countries' => [ 'FR' ] ] ] );
		wp_set_current_user( $this->admin );
		$_SERVER['HTTP_CF_CONNECTING_IP'] = self::US;
		$answer = $this->rest( 'POST', '/geo/enforce/preview' );
		self::assertSame( [ 409, 'alastor_proxy' ], [ $answer->get_status(), $answer->get_data()['code'] ] );
	}

	public function test_bad_settings_are_refused(): void {
		wp_set_current_user( $this->admin );
		foreach ( [
			[ 'allow' => [ '300.1.1.1' ] ],
			[ 'site' => [ 'policy' => 'block', 'countries' => [] ] ],
			[ 'site' => [ 'policy' => 'block', 'countries' => [ 'QQ' ] ] ],
			[ 'paths' => [ 'policy' => 'block', 'countries' => [ 'FR' ], 'paths' => [] ] ],
			[ 'paths' => [ 'policy' => 'block', 'countries' => [ 'FR' ], 'paths' => [ 'shop' ] ] ],
			[ 'paths' => [ 'policy' => 'block', 'countries' => [ 'FR' ], 'paths' => [ '/a*b*c*d*e' ] ] ],
		] as $bad ) {
			self::assertSame( 400, $this->rest( 'PUT', '/settings/geo', $bad )->get_status(), wp_json_encode( $bad ) );
		}
	}

	public function test_routes_need_permission_and_nonce(): void {
		foreach ( [ [ 'GET', '/geo' ], [ 'GET', '/geo/log' ], [ 'POST', '/geo/mode' ], [ 'POST', '/geo/lookup' ], [ 'POST', '/geo/enforce/preview' ], [ 'GET', '/threatlists' ], [ 'POST', '/threatlists/cins' ], [ 'POST', '/threatlists/cins/enforce/preview' ], [ 'POST', '/threatlists/update' ] ] as [ $method, $path ] ) {
			$args = [ 'mode' => 'off', 'ip' => self::US ];
			wp_set_current_user( $this->user );
			self::assertSame( 403, $this->rest( $method, $path, $args )->get_status(), $path );
			wp_set_current_user( $this->admin );
			self::assertSame( 403, $this->rest( $method, $path, $args, false )->get_status(), $path );
		}
	}

	// Address lists.

	private function drop_body( int $n, ?int $said = null ): string {
		$body = '';
		for ( $i = 0; $i < $n; $i++ ) {
			$body .= '{"cidr":"45.' . $i . '.0.0/20","sblid":"SBL1","rir":"arin"}' . "\n";
		}
		return $body . '{"type":"metadata","timestamp":1798471604,"size":1,"records":' . ( $said ?? $n ) . ',"copyright":"(c) 2026 The Spamhaus Project SLU","terms":"x"}' . "\n";
	}

	public function test_list_from_off_to_blocking_and_deleted_when_off(): void {
		$this->answers['drop_v4'] = [ 200, $this->drop_body( 150 ), [] ];
		$this->answers['drop_v6'] = [ 200, $this->drop_body( 0 ), [] ];
		wp_set_current_user( $this->admin );
		self::assertSame( [], $this->asked );
		$answer = $this->rest( 'POST', '/threatlists/spamhaus', [ 'state' => 'monitor' ] );
		self::assertSame( 200, $answer->get_status() );
		self::assertSame( 'completed', Jobs::run_to_end( $answer->get_data()['job_id'], 60 )->state );
		self::assertSame( 'ready', Lists::condition( 'spamhaus' ) );
		self::assertStringContainsString( '© 2026 The Spamhaus Project SLU, list date 2026-12-28', $this->rest( 'GET', '/threatlists' )->get_data()['items'][0]['credit'] );

		wp_set_current_user( 0 );
		$bad = '45.7.0.9';
		self::assertNull( Guard::check_request( $bad ), 'Monitor mode.' );
		self::assertSame( 1, Log::totals( 0, 'list', 'spamhaus' )['would_block']['hits'] );
		self::assertNull( Guard::check_request( '45.7.16.9' ) );

		wp_set_current_user( $this->admin );
		$_SERVER['REMOTE_ADDR'] = self::US;
		$token = $this->rest( 'POST', '/threatlists/spamhaus/enforce/preview' )->get_data()['token'];
		self::assertSame( 409, $this->rest( 'POST', '/threatlists/cins/enforce', [ 'token' => $token ] )->get_status(), 'The token belongs to one list.' );
		$token = $this->rest( 'POST', '/threatlists/spamhaus/enforce/preview' )->get_data()['token'];
		self::assertSame( 200, $this->rest( 'POST', '/threatlists/spamhaus/enforce', [ 'token' => $token ] )->get_status() );
		wp_set_current_user( 0 );
		self::assertSame( 'spamhaus', Guard::check_request( $bad )['source'] );
		$this->settings( [ 'allow' => [ $bad ] ] );
		self::assertNull( Guard::check_request( $bad ), 'The allowlist wins.' );

		$file = Lists::state( 'spamhaus' )['file'];
		wp_set_current_user( $this->admin );
		$this->rest( 'POST', '/threatlists/spamhaus', [ 'state' => 'off' ] );
		self::assertFileDoesNotExist( $file );
		self::assertSame( 'missing', Lists::condition( 'spamhaus' ) );
	}

	public function test_bad_list_answers_keep_the_old_copy(): void {
		$this->settings( [], [ 'cins' => [ 'state' => 'monitor', 'action' => 'site_block' ], 'spamhaus' => [ 'state' => 'monitor', 'action' => 'site_block' ] ] );
		$good = implode( "\n", array_map( static fn( $i ) => '45.1.' . intdiv( $i, 250 ) . '.' . $i % 250, range( 1, 600 ) ) );
		$this->answers['ci-badguys'] = [ 200, $good, [] ];
		self::assertSame( 'completed', $this->run_job( 'threatlists_update', [ 'lists' => [ 'cins' ] ] )->state );
		$old = Lists::state( 'cins' )['file'];
		foreach ( [ [ 500, '' ], [ 200, '<html>hello</html>' ], [ 200, "45.1.1.1\n45.1.1.2" ], [ 200, $good . str_repeat( "\n0.0.0.0/0", 90 ) ] ] as [ $status, $body ] ) {
			$this->answers['ci-badguys'] = [ $status, $body, [] ];
			$job = $this->run_job( 'threatlists_update', [ 'lists' => [ 'cins' ] ] );
			self::assertSame( 'completed_with_warnings', $job->state );
			self::assertSame( $old, Lists::state( 'cins' )['file'] );
			self::assertFileExists( $old );
			self::assertNotSame( '', Lists::state( 'cins' )['error'] );
		}
		$this->answers['drop_v4'] = [ 200, $this->drop_body( 150, 151 ), [] ];
		$this->answers['drop_v6'] = [ 200, $this->drop_body( 0 ), [] ];
		$this->run_job( 'threatlists_update', [ 'lists' => [ 'spamhaus' ] ] );
		self::assertSame( 'missing', Lists::condition( 'spamhaus' ), 'A list cut in the middle is not used.' );
	}

	public function test_private_and_huge_ranges_never_get_into_a_list(): void {
		$got = Sources::read_text( "127.0.0.1\n10.0.0.0/8\n192.168.1.1\n0.0.0.0/0\n40.0.0.0/7\n::1\n2000::/3\nabc\n45.1.1.1 # note\n2a01::/32\n" );
		self::assertSame( [ '45.1.1.1', '2a01::/32' ], $got['ranges'] );
		self::assertSame( 8, $got['dropped'] );
	}

	public function test_old_lists_expire(): void {
		$this->settings( [], [ 'cins' => [ 'state' => 'block', 'action' => 'site_block' ] ] );
		$file = $this->list_file( [ self::US ] );
		foreach ( [ [ 0, 'ready', true ], [ 3, 'stale', true ], [ 8, 'expired', false ] ] as [ $days, $condition, $blocks ] ) {
			Lists::save( 'cins', [ 'file' => $file, 'fetched_at' => time() - $days * DAY_IN_SECONDS ] );
			self::assertSame( $condition, Lists::condition( 'cins' ) );
			self::assertSame( $blocks, null !== Guard::check_request( self::US ) );
		}
		self::assertContains( 'cins', Lists::due() );
	}

	public function test_abuseipdb_needs_the_owners_key_and_statement(): void {
		wp_set_current_user( $this->admin );
		$key = str_repeat( 'a1b2', 20 );
		self::assertSame( 409, $this->rest( 'POST', '/threatlists/abuseipdb', [ 'state' => 'monitor' ] )->get_status() );
		self::assertSame( 400, $this->rest( 'PUT', '/settings/threatlists', [ 'abuseipdb_key' => $key ] )->get_status() );
		$saved = $this->rest( 'PUT', '/settings/threatlists', [ 'abuseipdb_key' => $key, 'abuseipdb_use' => 'private' ] );
		self::assertSame( 200, $saved->get_status() );
		self::assertStringNotContainsString( $key, wp_json_encode( [ $saved->get_data(), $this->rest( 'GET', '/threatlists' )->get_data(), get_option( Settings::OPTION ) ] ) );
		$this->answers['api/v2/blacklist'] = [ 200, "45.1.1.1\n45.1.1.2", [ 'x-generated-at' => '2026-12-28T10:00:00+00:00' ] ];
		$answer = $this->rest( 'POST', '/threatlists/abuseipdb', [ 'state' => 'monitor' ] );
		Jobs::run_to_end( $answer->get_data()['job_id'], 60 );
		self::assertSame( [ 'ready', '45.1.1.2' ], [ Lists::condition( 'abuseipdb' ), '45.1.1.2' ] );
		self::assertSame( $key, $this->asked[0][1]['Key'] );
		self::assertStringNotContainsString( $key, $this->asked[0][0], 'The key is not part of the address.' );
		self::assertSame( [ 'abuseipdb' ], Lists::containing( '45.1.1.2' ) );
		$this->answers['api/v2/blacklist'] = [ 429, '', [] ];
		self::assertSame( 'completed_with_warnings', $this->run_job( 'threatlists_update', [ 'lists' => [ 'abuseipdb' ] ] )->state );
	}

	public function test_old_entries_are_deleted(): void {
		global $wpdb;
		Log::add( [ 'kind' => 'country', 'source' => 'country', 'area' => 'site', 'country' => 'FR' ], 'blocked', self::FR, '/a' );
		Log::add( [ 'kind' => 'country', 'source' => 'country', 'area' => 'site', 'country' => 'US' ], 'blocked', self::US, '/a' );
		$wpdb->update( Db::table( 'geo_log' ), [ 'last_at' => time() - 20 * DAY_IN_SECONDS ], [ 'ip' => self::FR ] );
		self::assertSame( 1, Log::prune( 14 ) );
		self::assertSame( self::US, Log::query( [] )['items'][0]['ip'] );
	}
}
