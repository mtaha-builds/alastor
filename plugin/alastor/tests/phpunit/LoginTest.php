<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Crypto, Db, Findings, Http, Settings};
use Alastor\Login\Guard as LoginGuard;
use Alastor\Login\{Captcha, Devices, Module, Passwords, PersonalData, Qr, Sessions, Store, Totp, TwoFactor};
use PHPUnit\Framework\TestCase;

/**
 * The second half signs in over HTTP on the test site, with users that are
 * deleted afterwards. A trusted-proxy setting gives those requests addresses
 * from the documentation range, so nobody else on the machine is locked out.
 */
final class LoginTest extends TestCase {

	private const PASS = 'correct horse 42 battery';
	private static array $settings;
	private static array $general;
	private static int $mark;
	private static array $users = [];
	private static array $want  = [];
	private static int $next    = 10;
	private string $ip;
	private array $jar = [];

	public static function setUpBeforeClass(): void {
		global $wpdb;
		$all            = (array) get_option( Settings::OPTION, [] );
		self::$settings = $all['login'] ?? [];
		self::$general  = $all['general'] ?? [];
		self::$mark     = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'login_log' ) );
		self::section( 'login', [] );
		self::section( 'general', [ 'trusted_proxies' => [ '127.0.0.1', '::1' ], 'proxy_header' => 'X-Forwarded-For' ] + self::$general );
	}

	public static function tearDownAfterClass(): void {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/user.php';
		foreach ( self::$users as $id ) {
			wp_delete_user( $id );
		}
		self::section( 'login', self::$settings );
		self::section( 'general', self::$general );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'login_log' ) . " WHERE id > %d AND (ip LIKE '203.0.113.%%' OR name LIKE 'alt%%')", self::$mark ) );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'login_locks' ) . " WHERE subject LIKE '203.0.113.%' OR subject LIKE 'test%' OR label LIKE 'al%'" );
		// The entries of the activity log stay: they are sealed, and deleting one looks like tampering.
		$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) . " WHERE rule_id = 'login.admin_two_step' AND object LIKE 'alt%'" );
	}

	/** Writes a section without the checks and hooks of a normal save. */
	private static function section( string $id, array $values ): void {
		self::$want[ $id ] = $values;
		wp_cache_delete( 'alloptions', 'options' );
		wp_cache_delete( Settings::OPTION, 'options' );
		$all        = (array) get_option( Settings::OPTION, [] );
		$all[ $id ] = $values;
		if ( ! $values ) {
			unset( $all[ $id ] );
		}
		update_option( Settings::OPTION, $all, true );
	}

	protected function setUp(): void {
		$this->ip = '203.0.113.' . self::$next++;
		$this->jar = [];
		wp_set_current_user( 0 );
	}

	private function user( string $role = 'editor' ): WP_User {
		$name = 'alt' . strtolower( wp_generate_password( 8, false ) );
		$id   = wp_insert_user( [ 'user_login' => $name, 'user_pass' => self::PASS, 'user_email' => $name . '@example.test', 'role' => $role ] );
		$this->assertIsInt( $id );
		self::$users[] = $id;
		return get_userdata( $id );
	}

	/** @return array{0:int,1:string,2:string} Status, body, Location. */
	private function http( string $path, ?array $post = null, array $headers = [], bool $raw = false ): array {
		// Other tests on the same site may have written the settings in between.
		wp_cache_delete( 'alloptions', 'options' );
		$now = (array) get_option( Settings::OPTION, [] );
		foreach ( self::$want as $id => $values ) {
			if ( ( $now[ $id ] ?? [] ) !== $values ) {
				self::section( $id, $values );
			}
		}
		$url    = str_starts_with( $path, 'http' ) ? $path : site_url( $path );
		$pairs  = array_map( static fn( $k, $v ) => "$k=$v", array_keys( $this->jar ), $this->jar );
		$answer = wp_remote_request( $url, [
			'method'      => null === $post ? 'GET' : 'POST',
			'body'        => $raw ? $post[0] : $post,
			'redirection' => 0,
			'timeout'     => 30,
			'user-agent'  => 'Mozilla/5.0 (Windows NT 10.0) Firefox/130.0',
			'headers'     => $headers + [ 'X-Forwarded-For' => $this->ip, 'Cookie' => implode( '; ', $pairs ) ],
		] );
		$this->assertNotWPError( $answer );
		foreach ( wp_remote_retrieve_cookies( $answer ) as $c ) {
			if ( null !== $c->expires && $c->expires < time() ) {
				unset( $this->jar[ $c->name ] );
			} else {
				$this->jar[ $c->name ] = rawurlencode( $c->value );
			}
		}
		return [ (int) wp_remote_retrieve_response_code( $answer ), (string) wp_remote_retrieve_body( $answer ), (string) wp_remote_retrieve_header( $answer, 'location' ) ];
	}

	private function assertNotWPError( $v ): void {
		$this->assertFalse( is_wp_error( $v ), is_wp_error( $v ) ? $v->get_error_message() : '' );
	}

	private function login( string $name, string $pass = self::PASS ): array {
		return $this->http( 'wp-login.php', [ 'log' => $name, 'pwd' => $pass, 'testcookie' => 1 ], [ 'Cookie' => implode( '; ', array_map( static fn( $k, $v ) => "$k=$v", array_keys( $this->jar + [ TEST_COOKIE => 1 ] ), $this->jar + [ TEST_COOKIE => 'WP+Cookie+check' ] ) ) ] );
	}

	private function signed_in(): bool {
		return (bool) preg_grep( '/^wordpress_logged_in_/', array_keys( $this->jar ) );
	}

	private function fresh( int $id ): void {
		clean_user_cache( $id );
		wp_cache_delete( $id, 'user_meta' );
	}

	/** Two-step login switched on with a code of the step before, so the next code is still unused. */
	private function with_two_step( WP_User $user ): array {
		$secret = Totp::secret();
		$codes  = TwoFactor::enable( $user->ID, $secret, Totp::code( $secret, intdiv( time(), 30 ) - 1 ) );
		$this->assertIsArray( $codes );
		return [ $secret, $codes ];
	}

	public function test_totp_matches_the_published_test_values(): void {
		$secret = Totp::base32( '12345678901234567890' );
		$this->assertSame( 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', $secret );
		foreach ( [ 59 => '287082', 1111111109 => '081804', 1111111111 => '050471', 1234567890 => '005924', 2000000000 => '279037', 20000000000 => '353130' ] as $time => $code ) {
			$this->assertSame( $code, Totp::code( $secret, intdiv( $time, 30 ) ) );
			$this->assertSame( intdiv( $time, 30 ), Totp::match( $secret, $code, 0, $time ) );
		}
		$this->assertNull( Totp::match( $secret, '287082', 0, 59 + 90 ), 'Too old.' );
		$this->assertNull( Totp::match( $secret, '287082', 1, 59 ), 'Used already.' );
		$this->assertNull( Totp::match( '', '287082', 0, 59 ) );
	}

	public function test_qr_code_has_the_right_size_and_marks(): void {
		$grid = Qr::matrix( 'otpauth://totp/Site:name?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Site' );
		$this->assertCount( 37, $grid );
		$this->assertSame( [ 1, 1, 1, 1, 1, 1, 1, 0 ], array_slice( $grid[0], 0, 8 ) );
		$this->assertSame( 1, $grid[29][8], 'The dark module.' );
		$this->assertSame( [], Qr::matrix( str_repeat( 'a', 288 ) ) );
		$this->assertStringContainsString( '<svg', Qr::svg( 'a' ) );
	}

	public function test_code_works_once_and_recovery_codes_too(): void {
		$user = $this->user();
		[ $secret, $codes ] = $this->with_two_step( $user );
		$this->assertStringNotContainsString( $secret, serialize( get_user_meta( $user->ID ) ) );
		$this->assertStringNotContainsString( str_replace( '-', '', $codes[0] ), serialize( get_user_meta( $user->ID ) ) );
		$now = Totp::code( $secret, intdiv( time(), 30 ) );
		$this->assertSame( 'totp', TwoFactor::verify( $user->ID, $now ) );
		$this->assertWPErrorCode( 'alastor_code', TwoFactor::verify( $user->ID, $now ) );
		$this->assertCount( 10, $codes );
		$this->assertSame( 'recovery_code', TwoFactor::verify( $user->ID, strtoupper( $codes[3] ) ) );
		$this->assertWPErrorCode( 'alastor_code', TwoFactor::verify( $user->ID, $codes[3] ) );
		$this->assertSame( 9, TwoFactor::codes_left( $user->ID ) );
	}

	private function assertWPErrorCode( string $code, $v ): void {
		$this->assertTrue( is_wp_error( $v ) );
		$this->assertSame( $code, $v->get_error_code() );
	}

	public function test_many_wrong_codes_pause_the_app_but_not_the_recovery_codes(): void {
		$user = $this->user();
		[ $secret, $codes ] = $this->with_two_step( $user );
		for ( $i = 0; $i < 30; $i++ ) {
			TwoFactor::verify( $user->ID, '00000' . ( $i % 10 ) );
		}
		$this->assertWPErrorCode( 'alastor_code', TwoFactor::verify( $user->ID, Totp::code( $secret, intdiv( time(), 30 ) + 1 ) ) );
		$this->assertSame( 'recovery_code', TwoFactor::verify( $user->ID, $codes[0] ) );
		TwoFactor::disable( $user->ID, 'test' );
		$this->assertFalse( TwoFactor::enabled( $user->ID ) );
		$this->assertSame( [], get_user_meta( $user->ID, '_alastor_2fa_code', false ) );
	}

	public function test_secret_moves_to_new_security_keys(): void {
		$user = $this->user();
		$this->with_two_step( $user );
		TwoFactor::rekey( static fn( $c ) => Crypto::is_encrypted( $c ) ? 'moved:' . $c : null );
		$this->assertStringStartsWith( 'moved:', get_user_meta( $user->ID, '_alastor_2fa', true ) );
	}

	public function test_a_password_with_quotes_can_be_confirmed(): void {
		$user = $this->user();
		$pass = 'it\'s a "good" \\ one';
		$old  = $_SERVER['REMOTE_ADDR'];
		$_SERVER['REMOTE_ADDR'] = $this->ip;
		try {
			// The profile form of WordPress stores it with slashes, WP-CLI without.
			foreach ( [ wp_slash( $pass ), $pass ] as $stored ) {
				wp_set_password( $stored, $user->ID );
				$user = get_userdata( $user->ID );
				$this->assertTrue( LoginGuard::confirm_password( $user, $pass ) );
			}
			$this->assertSame( 'alastor_password', LoginGuard::confirm_password( $user, 'it\'s another' )->get_error_code() );
			$this->assertSame( 1, Store::row( 'user', 'user:' . $user->ID )['fails'], 'One wrong password counts once.' );
			$this->assertSame( 'alastor_password', LoginGuard::confirm_password( $user, '' )->get_error_code() );
		} finally {
			$_SERVER['REMOTE_ADDR'] = $old;
			Store::clear( 'user', 'user:' . $user->ID );
		}
	}

	public function test_the_log_has_words_for_passkeys(): void {
		$this->assertSame( [ 'Passkey', 'Passkey not accepted' ], [ Store::reason( 'passkey' ), Store::reason( 'alastor_passkey' ) ] );
		$this->assertNotSame( 'alastor_session_paused', Store::reason( 'alastor_session_paused' ) );
	}

	public function test_counter_locks_longer_each_time_and_delays(): void {
		$rule = [ 'limit' => 4, 'window' => 900, 'lock' => 60, 'delay' => true ];
		$this->assertSame( 0, Store::fail( 'ip', 'test-1', $rule )['wait_until'] );
		Store::fail( 'ip', 'test-1', $rule );
		$this->assertGreaterThan( time() - 1, Store::fail( 'ip', 'test-1', $rule )['wait_until'] );
		$row = Store::fail( 'ip', 'test-1', $rule );
		$this->assertTrue( $row['new_lock'] );
		$this->assertEqualsWithDelta( time() + 60, $row['locked_until'], 2 );
		global $wpdb;
		$wpdb->update( Db::table( 'login_locks' ), [ 'locked_until' => time() - 1 ], [ 'subject' => 'test-1' ] );
		for ( $i = 0; $i < 4; $i++ ) {
			$row = Store::fail( 'ip', 'test-1', $rule );
		}
		$this->assertEqualsWithDelta( time() + 120, $row['locked_until'], 2 );
		$this->assertFalse( Store::fail( 'ip', 'test-2', [ 'limit' => 1, 'never_lock' => true ] + $rule )['new_lock'] );
		Store::unlock( [ 'ip' => '', 'all' => false, 'user_id' => 0 ] );
		$this->assertNotNull( Store::row( 'ip', 'test-1' ) );
	}

	public function test_names_and_networks(): void {
		$user = $this->user();
		$this->assertSame( Store::user_subject( $user->user_login )[0], Store::user_subject( $user->user_email )[0] );
		$this->assertSame( 'hu…', Store::shown_name( 'hunter2-secret', null ) );
		$this->assertSame( 'admin', Store::shown_name( 'admin', null ) );
		$this->assertSame( '2001:db8:1:2::/64', Store::ip_subject( '2001:db8:1:2:aaaa::5' ) );
	}

	public function test_unknown_names_are_counted_under_a_keyed_hash(): void {
		$subject = Store::user_subject( 'hunter2-secret' )[0];
		$this->assertStringNotContainsString( substr( hash( 'sha256', 'hunter2-secret' ), 0, 40 ), $subject );
		$this->assertSame( $subject, Store::user_subject( 'Hunter2-Secret' )[0] );
		$this->assertLessThanOrEqual( 60, strlen( $subject ) );
	}

	public function test_nobody_is_locked_out_behind_an_unknown_proxy(): void {
		$ip   = '203.0.113.250';
		$was  = $_SERVER['REMOTE_ADDR'];
		$note = static fn() => [ 'ip' => $ip, 'header' => 'CF-Connecting-IP', 'at' => time() ];
		self::section( 'general', [] );
		$_SERVER['REMOTE_ADDR'] = $ip;
		try {
			for ( $i = 0; $i < 10; $i++ ) {
				LoginGuard::count( 'alt-nobody', 'incorrect_password', 'form' );
			}
			$this->assertSame( 'alastor_locked', LoginGuard::blocked( $ip )['why'] ?? '', 'A normal address is locked.' );
			add_filter( 'pre_option_alastor_fw_proxy', $note );
			$this->assertTrue( Module::proxy_hint() );
			$this->assertNull( LoginGuard::blocked( $ip ), 'An older lock no longer counts.' );
			Store::clear( 'ip', $ip );
			for ( $i = 0; $i < 12; $i++ ) {
				LoginGuard::count( 'alt-nobody', 'incorrect_password', 'form' );
			}
			$this->assertNull( Store::row( 'ip', $ip ), 'Neither a lock nor a delay for everybody.' );
			$this->assertGreaterThan( 0, Store::row( 'user', Store::user_subject( 'alt-nobody' )[0] )['fails'], 'The account still counts.' );
		} finally {
			remove_filter( 'pre_option_alastor_fw_proxy', $note );
			$_SERVER['REMOTE_ADDR'] = $was;
			Store::clear( 'ip', $ip );
			Store::clear( 'user', Store::user_subject( 'alt-nobody' )[0] );
			self::section( 'general', [ 'trusted_proxies' => [ '127.0.0.1', '::1' ], 'proxy_header' => 'X-Forwarded-For' ] + self::$general );
		}
	}

	public function test_old_devices_go_and_personal_data_can_be_exported_and_erased(): void {
		global $wpdb;
		$user   = $this->user();
		$device = static fn( int $last ) => [ 'hash' => str_repeat( 'a', 64 ), 'name' => 'Firefox on Linux', 'ip' => '203.0.113.9', 'first' => $last, 'last' => $last, 'until' => 0, 'pw' => '' ];
		update_user_meta( $user->ID, '_alastor_devices', [ $device( time() ), $device( time() - 400 * DAY_IN_SECONDS ) ] );
		Devices::purge();
		$this->assertCount( 1, get_user_meta( $user->ID, '_alastor_devices', true ) );
		update_user_meta( $user->ID, '_alastor_devices', [ $device( time() - 400 * DAY_IN_SECONDS ) ] );
		Devices::purge();
		$this->assertSame( '', get_user_meta( $user->ID, '_alastor_devices', true ) );

		update_user_meta( $user->ID, '_alastor_devices', [ $device( time() ) ] );
		Store::log( $user->user_login, $user->ID, 'success', 'password', 'form' );
		$id   = (int) $wpdb->insert_id;
		$json = (string) wp_json_encode( PersonalData::export( $user->user_email ) );
		$this->assertStringContainsString( $user->user_login, $json );
		$this->assertStringContainsString( 'Firefox on Linux', $json );
		$this->assertStringNotContainsString( str_repeat( 'a', 64 ), $json );
		$done = PersonalData::erase( $user->user_email );
		$this->assertSame( [ true, false, true ], [ $done['items_removed'], $done['items_retained'], $done['done'] ] );
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'login_log' ) . ' WHERE id = %d', $id ), ARRAY_A );
		$this->assertSame( [ '', '0', '', 'success' ], [ $row['name'], $row['user_id'], $row['ip'], $row['result'] ] );
		$this->assertSame( [], Devices::all( $user->ID ) );
		$this->assertSame( [], PersonalData::export( $user->user_email )['data'] );
		$wpdb->delete( Db::table( 'login_log' ), [ 'id' => $id ] );
		$this->assertArrayHasKey( 'alastor-login', apply_filters( 'wp_privacy_personal_data_erasers', [] ) );
	}

	public function test_password_rules(): void {
		self::section( 'login', [ 'pw_roles' => [ 'editor' ], 'pw_length' => 12 ] );
		$this->assertStringContainsString( '12', Passwords::problem( 'short', [ 'editor' ], [] ) );
		$this->assertSame( '', Passwords::problem( 'short', [ 'author' ], [] ) );
		$this->assertNotSame( '', Passwords::problem( 'aaaaaaaaaaaaaa', [ 'editor' ], [] ) );
		$this->assertNotSame( '', Passwords::problem( 'xx-Marlene-2026!', [ 'editor' ], [ 'marlene@example.test' ] ) );
		$this->assertSame( '', Passwords::problem( self::PASS, [ 'editor' ], [ 'marlene' ] ) );
		self::section( 'login', [] );
	}

	public function test_breach_check_sends_five_characters_only(): void {
		self::section( 'login', [ 'breach' => true ] );
		Passwords::hooks();
		$hash = strtoupper( sha1( self::PASS ) );
		$seen = [];
		$old  = Http::$resolver;
		Http::$resolver = static fn() => [ '104.17.1.1' ];
		$mock = static function ( $r, $args, $url ) use ( &$seen, $hash ) {
			$seen[] = [ $url, $args['headers'] ];
			return [ 'headers' => [], 'body' => "0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n" . substr( $hash, 5 ) . ":37\r\n", 'response' => [ 'code' => 200, 'message' => 'OK' ], 'cookies' => [] ];
		};
		add_filter( 'pre_http_request', $mock, 10, 3 );
		$this->assertSame( 37, Passwords::breaches( self::PASS ) );
		$this->assertStringContainsString( 'known data breaches', Passwords::problem( self::PASS, [ 'subscriber' ], [] ) );
		$this->assertSame( 'https://api.pwnedpasswords.com/range/' . substr( $hash, 0, 5 ), $seen[0][0] );
		$this->assertSame( 'true', $seen[0][1]['Add-Padding'] );
		remove_filter( 'pre_http_request', $mock, 10 );
		Http::$resolver = $old;
		self::section( 'login', [] );
	}

	public function test_captcha_refuses_a_wrong_answer_but_not_an_outage(): void {
		$page   = $GLOBALS['pagenow'] ?? null;
		$old    = Http::$resolver;
		$answer = [];
		Http::$resolver = static fn() => [ '104.17.1.1' ];
		$mock = static function ( $r, $args, $url ) use ( &$answer ) {
			return 'https://api.hcaptcha.com/siteverify' === $url && $answer ? [ 'headers' => [], 'body' => wp_json_encode( $answer ), 'response' => [ 'code' => 200, 'message' => 'OK' ], 'cookies' => [] ] : new WP_Error( 'down', 'No connection' );
		};
		add_filter( 'pre_http_request', $mock, 10, 3 );
		self::section( 'login', [ 'captcha' => 'hcaptcha', 'captcha_key' => 'site', 'captcha_secret' => Crypto::encrypt( 'secret' ) ] );
		try {
			Captcha::hooks();
			$GLOBALS['pagenow'] = 'index.php';
			$this->assertTrue( Captcha::passed(), 'Other forms have no CAPTCHA.' );
			$GLOBALS['pagenow'] = 'wp-login.php';
			$this->assertFalse( Captcha::passed(), 'Nothing was sent.' );
			$_POST['h-captcha-response'] = 'token';
			$answer = [ 'success' => false, 'error-codes' => [ 'invalid-input-response' ] ];
			$this->assertFalse( Captcha::passed() );
			$answer = [ 'success' => true ];
			$this->assertTrue( Captcha::passed() );
			$answer = [ 'success' => false, 'error-codes' => [ 'invalid-input-secret' ] ];
			$this->assertTrue( Captcha::passed(), 'Wrong keys do not shut the owner out.' );
			$answer = [];
			$this->assertTrue( Captcha::passed(), 'Neither does an outage.' );
		} finally {
			unset( $_POST['h-captcha-response'] );
			$GLOBALS['pagenow'] = $page;
			remove_filter( 'pre_http_request', $mock, 10 );
			remove_all_actions( 'login_form' );
			Http::$resolver = $old;
			self::section( 'login', [] );
		}
	}

	public function test_settings_are_checked(): void {
		$m    = new Module();
		$base = $m->defaults();
		$this->assertSame( 3, $m->sanitize( [ 'ip_fails' => 0 ] + $base, $base )['ip_fails'] );
		$this->assertSame( [ 'editor' ], $m->sanitize( [ 'require_roles' => [ 'editor', 'nobody' ] ] + $base, $base )['require_roles'] );
		foreach ( [ [ 'allow_ips' => [ '0.0.0.0/0' ] ], [ 'allow_ips' => [ 'x' ] ], [ 'slug' => 'login' ], [ 'slug' => 'a b' ], [ 'captcha' => 'turnstile' ] ] as $bad ) {
			try {
				$m->sanitize( $bad + $base, $base );
				$this->fail( wp_json_encode( $bad ) );
			} catch ( InvalidArgumentException $e ) {
				$this->assertNotSame( '', $e->getMessage() );
			}
		}
	}

	public function test_sessions_are_listed_without_tokens_and_ended(): void {
		$user  = $this->user();
		$store = WP_Session_Tokens::get_instance( $user->ID );
		$token = $store->create( time() + 3600 );
		$store->create( time() + 3600 );
		$list = Sessions::of( $user->ID );
		$this->assertCount( 2, $list );
		$this->assertStringNotContainsString( hash( 'sha256', $token ), wp_json_encode( $list ) );
		$this->assertTrue( Sessions::end( $user->ID, $list[0]['id'] ) );
		$this->assertFalse( Sessions::end( $user->ID, $list[0]['id'] ) );
		$this->assertCount( 1, Sessions::of( $user->ID ) );
		$this->assertSame( 1, Sessions::end_user( $user->ID ) );
		$this->assertCount( 0, Sessions::of( $user->ID ) );
	}

	public function test_routes_need_the_capability_and_a_confirmation(): void {
		do_action( 'rest_api_init', rest_get_server() );
		$user = $this->user();
		$this->with_two_step( $user );
		$call = static function ( string $method, string $path, array $args = [] ) {
			$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
			$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
			foreach ( $args as $k => $v ) {
				$q->set_param( $k, $v );
			}
			return rest_get_server()->dispatch( $q );
		};
		wp_set_current_user( $user->ID );
		foreach ( [ '/login/summary', '/login/log', '/login/locks', '/login/accounts', '/login/sessions', '/login/app-passwords' ] as $path ) {
			$this->assertSame( 403, $call( 'GET', $path )->get_status(), $path );
		}
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		foreach ( [ '/login/summary', '/login/log', '/login/locks', '/login/accounts', '/login/sessions', '/login/app-passwords' ] as $path ) {
			$this->assertSame( 200, $call( 'GET', $path )->get_status(), $path );
		}
		$this->assertStringNotContainsString( 'alenc1', wp_json_encode( $call( 'GET', '/login/accounts' )->get_data() ) );
		$path = '/login/accounts/' . $user->ID . '/reset';
		$this->assertNotSame( 200, $call( 'POST', $path )->get_status() );
		$token = $call( 'POST', $path . '/preview' )->get_data()['token'];
		$this->assertSame( 200, $call( 'POST', $path, [ 'token' => $token ] )->get_status() );
		$this->assertFalse( TwoFactor::enabled( $user->ID ) );
		[ $uuid ] = [ WP_Application_Passwords::create_new_application_password( $user->ID, [ 'name' => 'alt' ] )[1]['uuid'] ];
		$token = $call( 'POST', '/login/app-passwords/revoke/preview', [ 'user_id' => $user->ID, 'uuid' => $uuid ] )->get_data()['token'];
		$this->assertSame( 200, $call( 'POST', '/login/app-passwords/revoke', [ 'user_id' => $user->ID, 'uuid' => $uuid, 'token' => $token ] )->get_status() );
		$this->assertSame( [], WP_Application_Passwords::get_user_application_passwords( $user->ID ) );
	}

	public function test_review_lists_single_step_administrators(): void {
		$user = $this->user( 'administrator' );
		Module::review();
		$find = static fn( $status ) => Findings::query( [ 'module' => 'login', 'object' => $user->user_login, 'status' => $status ] )['total'];
		$this->assertSame( 1, $find( 'open' ) );
		$this->with_two_step( $user );
		Module::review();
		$this->assertSame( 0, $find( 'open' ) );
		$this->assertSame( 1, $find( 'resolved' ) );
	}

	/* ---- Over HTTP ---- */

	public function test_http_sign_in_and_same_answer_for_unknown_accounts(): void {
		$user = $this->user();
		[ , $wrong ] = $this->login( $user->user_login, 'nope' );
		[ , $none ]  = $this->login( 'al-nobody-here', 'nope' );
		$text        = 'The username or the password is not correct.';
		$this->assertStringContainsString( $text, $wrong );
		$this->assertStringContainsString( $text, $none );
		$this->assertFalse( $this->signed_in() );
		[ $code, , $to ] = $this->login( $user->user_login );
		$this->assertSame( 302, $code, $to );
		$this->assertTrue( $this->signed_in() );
		$log = Store::query( [ 'user_id' => $user->ID ] )['items'];
		$this->assertSame( [ 'success', 'failed' ], array_column( $log, 'result' ) );
		$this->assertSame( $this->ip, $log[0]['ip'] );
		[ $code, , $to ] = $this->http( 'wp-login.php?action=lostpassword', [ 'user_login' => 'al-nobody-here' ] );
		$this->assertStringContainsString( 'checkemail=confirm', $to );
	}

	public function test_http_delay_then_lockout_even_with_the_right_password(): void {
		self::section( 'login', [ 'ip_fails' => 4 ] );
		$user = $this->user();
		for ( $i = 0; $i < 3; $i++ ) {
			$this->login( $user->user_login, 'nope' );
		}
		global $wpdb;
		$ip   = $this->ip;
		$wait = static fn( int $until ) => $wpdb->update( Db::table( 'login_locks' ), [ 'wait_until' => $until ], [ 'subject' => $ip ] );
		$this->assertGreaterThan( 0, Store::row( 'ip', $ip )['wait_until'] );
		$wait( time() + 50 ); // A slow computer would otherwise be past the delay of one second.
		[ , $body ] = $this->login( $user->user_login );
		$this->assertStringContainsString( 'Too many failed attempts', $body );
		$this->assertFalse( $this->signed_in() );
		$wait( 0 );
		$this->login( $user->user_login, 'nope' );
		[ $code, $body ] = $this->login( $user->user_login );
		$this->assertSame( 429, $code );
		$this->assertStringContainsString( 'alastor_recovery=1', $body );
		$this->assertFalse( $this->signed_in() );
		// XML-RPC is covered by the same lock.
		[ , $body ] = $this->xmlrpc( $user->user_login, self::PASS );
		$this->assertStringContainsString( 'faultCode', $body );
		\Alastor\Core\Recovery::unlock( $this->ip, 'test' );
		$this->login( $user->user_login );
		$this->assertTrue( $this->signed_in() );
		self::section( 'login', [] );
	}

	private function xmlrpc( string $name, string $pass ): array {
		$xml = '<?xml version="1.0"?><methodCall><methodName>wp.getUsersBlogs</methodName><params><param><value><string>' . $name . '</string></value></param><param><value><string>' . $pass . '</string></value></param></params></methodCall>';
		return $this->http( 'xmlrpc.php', [ $xml ], [ 'Content-Type' => 'text/xml' ], true );
	}

	public function test_http_xmlrpc_counts_and_needs_an_application_password_with_two_step(): void {
		$user = $this->user();
		$this->assertStringContainsString( 'blogName', $this->xmlrpc( $user->user_login, self::PASS )[1] );
		$this->xmlrpc( $user->user_login, 'nope' );
		$this->assertSame( 1, Store::row( 'ip', $this->ip )['fails'] );
		$this->assertSame( 'xmlrpc', Store::query( [ 'user_id' => $user->ID ] )['items'][0]['channel'] );
		$this->with_two_step( $user );
		$this->assertStringContainsString( 'faultCode', $this->xmlrpc( $user->user_login, self::PASS )[1] );
		[ $app ] = WP_Application_Passwords::create_new_application_password( $user->ID, [ 'name' => 'alt' ] );
		if ( wp_is_application_passwords_available() ) {
			$this->assertStringContainsString( 'blogName', $this->xmlrpc( $user->user_login, $app )[1] );
		}
	}

	public function test_http_account_lock_spares_the_known_device(): void {
		self::section( 'login', [ 'user_fails' => 5 ] );
		$user = $this->user();
		$this->login( $user->user_login );
		$owner = [ $this->ip, $this->jar ];
		for ( $i = 0; $i < 5; $i++ ) {
			$this->ip  = '203.0.113.' . self::$next++;
			$this->jar = [];
			$this->login( $user->user_login, 'nope' );
		}
		$this->assertGreaterThan( time(), Store::row( 'user', 'user:' . $user->ID )['locked_until'] );
		$this->ip = '203.0.113.' . self::$next++;
		[ , $body ] = $this->login( $user->user_login );
		$this->assertStringContainsString( 'Too many failed attempts', $body );
		$this->assertFalse( $this->signed_in() );
		// The owner on another network, but in the known browser.
		$this->jar = array_filter( $owner[1], static fn( $k ) => str_starts_with( $k, 'alastor_device_' ), ARRAY_FILTER_USE_KEY );
		$this->assertCount( 1, $this->jar );
		$this->login( $user->user_login );
		$this->assertTrue( $this->signed_in() );
		self::section( 'login', [] );
	}

	public function test_http_second_step(): void {
		$user = $this->user();
		[ $secret, $codes ] = $this->with_two_step( $user );
		[ $code, , $to ] = $this->login( $user->user_login );
		$this->assertSame( 302, $code );
		$this->assertStringContainsString( 'action=alastor_2fa', $to );
		$this->assertFalse( $this->signed_in(), 'Not signed in before the code.' );
		$this->assertCount( 0, Sessions::of( $user->ID ) );
		[ , $body ] = $this->http( $to );
		$this->assertStringContainsString( 'alastor_code', $body );
		$held       = $this->jar;
		[ , $body ] = $this->http( $to, [ 'alastor_code' => '000000' ] );
		$this->assertFalse( $this->signed_in() );
		$now = Totp::code( $secret, intdiv( time(), 30 ) );
		[ $code ] = $this->http( $to, [ 'alastor_code' => $now, 'alastor_trust' => 1 ] );
		$this->assertSame( 302, $code );
		$this->assertTrue( $this->signed_in() );
		$this->assertSame( 200, $this->http( admin_url( 'profile.php' ) )[0] );
		$trusted = $this->jar;

		// The finished sign-in cannot be used again, and neither can the code.
		$this->jar  = $held;
		[ , $body ] = $this->http( $to, [ 'alastor_code' => $codes[0] ] );
		$this->assertFalse( $this->signed_in() );
		$this->jar = [];
		$this->login( $user->user_login );
		$this->http( $to, [ 'alastor_code' => $now ] );
		$this->assertFalse( $this->signed_in() );
		$this->http( $to, [ 'alastor_code' => $codes[0] ] );
		$this->assertTrue( $this->signed_in(), 'Recovery code.' );

		// The trusted browser needs the password only, until the password changes.
		$device    = array_filter( $trusted, static fn( $k ) => str_starts_with( $k, 'alastor_device_' ), ARRAY_FILTER_USE_KEY );
		$this->jar = $device;
		$this->login( $user->user_login );
		$this->assertTrue( $this->signed_in() );
		$this->fresh( $user->ID );
		wp_set_password( self::PASS . '!', $user->ID );
		$this->jar = $device;
		$this->login( $user->user_login, self::PASS . '!' );
		$this->assertFalse( $this->signed_in() );
	}

	public function test_http_second_step_ends_after_six_wrong_codes(): void {
		self::section( 'login', [ 'delay' => false, 'ip_fails' => 50 ] );
		$user = $this->user();
		[ $secret ] = $this->with_two_step( $user );
		[ , , $to ] = $this->login( $user->user_login );
		for ( $i = 0; $i < 6; $i++ ) {
			$this->http( $to, [ 'alastor_code' => '00000' . $i ] );
		}
		$this->http( $to, [ 'alastor_code' => Totp::code( $secret, intdiv( time(), 30 ) ) ] );
		$this->assertFalse( $this->signed_in() );
		self::section( 'login', [] );
	}

	public function test_http_role_that_needs_two_step_sets_it_up_at_sign_in(): void {
		self::section( 'login', [ 'require_roles' => [ 'author' ], 'grace_days' => 7 ] );
		$user = $this->user( 'author' );
		$this->login( $user->user_login );
		$this->assertTrue( $this->signed_in(), 'Within the time to set it up.' );
		$this->assertStringContainsString( 'Your role needs two-step login', $this->http( admin_url( 'profile.php' ) )[1] );
		self::section( 'login', [ 'require_roles' => [ 'author' ], 'grace_days' => 0 ] );
		$this->assertStringContainsString( 'alastor_2fa_setup', $this->http( admin_url( 'profile.php' ) )[2] );
		$this->jar = [];
		[ , , $to ] = $this->login( $user->user_login );
		$this->assertFalse( $this->signed_in() );
		[ , $body ] = $this->http( $to );
		$this->assertMatchesRegularExpression( '/al-key">([A-Z2-7 ]+)</', $body );
		preg_match( '/al-key">([A-Z2-7 ]+)</', $body, $m );
		[ , $body ] = $this->http( $to, [ 'alastor_code' => Totp::code( $m[1], intdiv( time(), 30 ) ) ] );
		$this->assertStringContainsString( 'Save your recovery codes', $body );
		$this->assertTrue( $this->signed_in() );
		$this->fresh( $user->ID );
		$this->assertTrue( TwoFactor::enabled( $user->ID ) );
		self::section( 'login', [] );
	}

	public function test_http_new_device_of_an_administrator_is_reported(): void {
		$user  = $this->user( 'administrator' );
		$count = static fn() => \Alastor\Core\Audit::query( [ 'action' => 'login.new_device', 'object' => $user->user_login ] )['total'];
		$this->login( $user->user_login );
		$this->assertSame( 0, $count(), 'The first device is only noted.' );
		$known = $this->jar;
		$this->jar = [];
		$this->login( $user->user_login );
		$this->assertSame( 1, $count() );
		$this->jar = array_filter( $known, static fn( $k ) => str_starts_with( $k, 'alastor_device_' ), ARRAY_FILTER_USE_KEY );
		$this->login( $user->user_login );
		$this->assertSame( 1, $count() );
	}

	public function test_http_idle_session_ends(): void {
		self::section( 'login', [ 'idle_minutes' => 10 ] );
		$user = $this->user();
		$this->login( $user->user_login );
		$this->assertSame( 200, $this->http( admin_url( 'profile.php' ) )[0] );
		$this->fresh( $user->ID );
		$raw = get_user_meta( $user->ID, 'session_tokens', true );
		foreach ( $raw as &$s ) {
			$s['login']      = time() - 3600;
			$s['alastor_seen'] = time() - 1200;
		}
		update_user_meta( $user->ID, 'session_tokens', $raw );
		$this->assertSame( 302, $this->http( admin_url( 'profile.php' ) )[0] );
		$this->fresh( $user->ID );
		$this->assertCount( 0, Sessions::of( $user->ID ) );
		self::section( 'login', [] );
	}

	public function test_http_own_login_address(): void {
		$slug = 'alt-door-' . wp_rand( 1000, 9999 );
		$user = $this->user();
		self::section( 'login', [ 'slug' => $slug ] );
		try {
			$this->assertSame( 404, $this->http( home_url( '/wp-login.php' ) )[0] );
			[ $code, , $to ] = $this->http( home_url( '/wp-admin/' ) );
			$this->assertSame( 404, $code );
			$this->assertStringNotContainsString( $slug, $this->http( home_url( '/login' ) )[2] );
			[ $code, $body ] = $this->http( home_url( "/$slug/" ) );
			$this->assertSame( 200, $code );
			$this->assertStringContainsString( "/$slug/", $body );
			$this->assertSame( 200, $this->http( home_url( '/wp-login.php?alastor_recovery=1' ) )[0], 'The way back in stays open.' );
			[ $code, , $to ] = $this->http( home_url( "/$slug/" ), [ 'log' => $user->user_login, 'pwd' => self::PASS ] );
			$this->assertSame( 302, $code );
			$this->assertTrue( $this->signed_in() );
			$this->assertSame( 200, $this->http( admin_url( 'profile.php' ) )[0] );
		} finally {
			self::section( 'login', [] );
		}
	}
}
