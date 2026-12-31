<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Settings};
use Alastor\Login\{Devices, EmailStep, Module, Store, Totp, TwoFactor};
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/SignsIn.php';

/** The code by email as the second step. */
final class EmailStepTest extends TestCase {

	use SignsIn;

	public static function setUpBeforeClass(): void {
		self::open_lab();
	}

	public static function tearDownAfterClass(): void {
		self::close_lab();
	}

	protected function setUp(): void {
		$this->new_visitor();
		$_SERVER['REMOTE_ADDR'] = $this->ip;
		wp_set_current_user( 0 );
		$GLOBALS['alastor_test_mail'] = [];
		self::section( 'login', [ 'email_step' => 'all', 'delay' => false, 'ip_fails' => 100 ] );
	}

	protected function tearDown(): void {
		$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
		is_file( self::$box . '-fail' ) && unlink( self::$box . '-fail' );
	}

	private static function code( string $text ): string {
		return preg_match( '/: (\d{4} \d{4})\b/', $text, $m ) ? $m[1] : '';
	}

	/** Switched on without the pages. @return string[] Recovery codes. */
	private function with_email( WP_User $user ): array {
		$state = EmailStep::send( $user, [], 'test' );
		$codes = EmailStep::enable( $user, $state, 'test', self::code( end( $GLOBALS['alastor_test_mail'] )['message'] ) );
		$this->assertIsArray( $codes );
		Store::clear( 'mail', 'user:' . $user->ID );
		Store::clear( 'ecode', substr( hash( 'sha256', 'test' ), 0, 40 ) );
		return $codes;
	}

	public function test_it_is_off_at_the_start_and_can_leave_administrators_out(): void {
		$editor = $this->user();
		$admin  = $this->user( 'administrator' );
		$this->assertSame( 'off', ( new Module() )->defaults()['email_step'] );
		foreach ( [ 'off' => [ false, false ], 'others' => [ true, false ], 'all' => [ true, true ] ] as $value => $want ) {
			self::section( 'login', [ 'email_step' => $value ] );
			$this->assertSame( $want, [ EmailStep::offered( $editor ), EmailStep::offered( $admin ) ], $value );
		}
		$this->assertSame( 'off', Settings::update( 'login', [ 'email_step' => 'nonsense' ] )['email_step'] );
	}

	public function test_a_code_fits_one_sign_in_and_is_not_stored(): void {
		$user  = $this->user();
		$state = EmailStep::send( $user, [], 'one' );
		$mail  = end( $GLOBALS['alastor_test_mail'] );
		$code  = self::code( $mail['message'] );
		$this->assertMatchesRegularExpression( '/^\d{4} \d{4}$/', $code );
		$this->assertStringNotContainsString( $code, $mail['subject'], 'The subject is shown on locked phones.' );
		$this->assertStringNotContainsString( str_replace( ' ', '', $code ), serialize( $state ) );
		$this->assertTrue( is_wp_error( EmailStep::check( $user, $state, 'two', $code ) ), 'Another browser.' );
		$this->assertTrue( is_wp_error( EmailStep::check( $user, [ 'code_until' => time() - 1 ] + $state, 'one', $code ) ), 'Too old.' );
		$this->assertSame( 'email_code', EmailStep::check( $user, $state, 'one', $code ) );
	}

	public function test_guesses_and_messages_have_limits(): void {
		$user  = $this->user();
		$state = EmailStep::send( $user, [], 'guess' );
		$code  = self::code( end( $GLOBALS['alastor_test_mail'] )['message'] );
		$this->assertSame( 'pause', EmailStep::send( $user, $state, 'guess' )['problem'], 'Not twice within a minute.' );
		for ( $i = 0; $i < 6; $i++ ) {
			$this->assertTrue( is_wp_error( EmailStep::check( $user, $state, 'guess', '0000000' . $i ) ) );
		}
		$this->assertTrue( is_wp_error( EmailStep::check( $user, $state, 'guess', $code ) ), 'After six guesses the right one is refused too.' );
		$this->assertSame( 'sends', EmailStep::send( $user, [ 'sent' => 3, 'sent_at' => 1 ] + $state, 'guess' )['problem'] );
		for ( $i = 0; $i < 5; $i++ ) {
			$this->assertSame( '', EmailStep::send( $user, [], "n$i" )['problem'] );
		}
		$count = count( $GLOBALS['alastor_test_mail'] );
		$this->assertSame( 'limit', EmailStep::send( $user, [], 'n6' )['problem'] );
		$this->assertCount( $count, $GLOBALS['alastor_test_mail'], 'No message beyond the limit.' );
		// Where the owner signed in before, the count of somebody else does not matter.
		Store::log( $user->user_login, $user->ID, 'success', 'password', 'form' );
		$this->assertSame( '', EmailStep::send( $user, [], 'n7' )['problem'] );
		// The recovery link lifts the limit for everybody else too.
		do_action( 'alastor_unlock', [ 'ip' => '203.0.113.250', 'all' => false, 'user_id' => $user->ID, 'source' => 'test' ] );
		$this->assertNull( Store::row( 'mail', 'user:' . $user->ID ) );
	}

	public function test_the_app_takes_its_place_and_a_reset_removes_it(): void {
		$user = $this->user( 'administrator' );
		$this->with_email( $user );
		$this->assertSame( [ true, 'email', 10, true ], array_values( array_intersect_key( TwoFactor::status( $user ), array_flip( [ 'enabled', 'method', 'codes_left', 'readable' ] ) ) ) );
		$this->assertFalse( TwoFactor::enabled( $user->ID ) );
		$this->assertSame( 'email', TwoFactor::next_step( $user ) );
		self::section( 'login', [ 'email_step' => 'off' ] );
		$this->assertSame( 'email', TwoFactor::next_step( $user ), 'Switching the offer off takes no protection away.' );
		$secret = Totp::secret();
		$this->assertIsArray( TwoFactor::enable( $user->ID, $secret, Totp::code( $secret, intdiv( time(), 30 ) ) ) );
		$this->assertFalse( EmailStep::enabled( $user->ID ) );
		$this->assertSame( 'verify', TwoFactor::next_step( $user ) );
		TwoFactor::disable( $user->ID, 'test' );
		$this->with_email( $user );
		ob_start();
		( new Module() )->commands()['2fa-reset']( [ $user->user_login ] );
		ob_end_clean();
		$this->assertFalse( TwoFactor::active( $user->ID ), 'The only administrator can get in from the command line.' );
		$this->assertSame( 0, TwoFactor::codes_left( $user->ID ) );
	}

	public function test_the_country_rule_does_not_ask_for_a_second_email(): void {
		$user = $this->user();
		$this->with_email( $user );
		$other = new ReflectionMethod( \Alastor\Geo\Challenge::class, 'other_step' );
		$this->assertTrue( $other->invoke( null, $user ) );
		$this->assertFalse( $other->invoke( null, $this->user() ) );
	}

	public function test_privacy_row_only_while_offered(): void {
		$rows = static fn() => count( array_filter( ( new Module() )->privacy(), static fn( $r ) => str_contains( $r['data'], 'Code by email' ) && $r['leaves_site'] ) );
		$this->assertSame( 1, $rows() );
		self::section( 'login', [] );
		$this->assertSame( 0, $rows() );
	}

	/* ---- Over HTTP ---- */

	public function test_http_from_setup_to_sign_in(): void {
		$user = $this->user();
		$this->login( $user->user_login );
		$this->assertTrue( $this->signed_in() );
		$page = 'wp-login.php?action=alastor_2fa_setup';
		[ , $body ] = $this->http( $page );
		$this->assertStringContainsString( 'weaker than an authenticator app', $body );
		preg_match( '/name="_wpnonce" value="(\w+)"/', $body, $m );
		$form = [ '_wpnonce' => $m[1], 'alastor_do' => 'email_send' ];
		$this->http( $page, $form + [ 'alastor_pass' => 'wrong' ] );
		$this->assertSame( [], $this->mail( $user->user_email ), 'Not without the password.' );
		[ , $body ] = $this->http( $page, $form + [ 'alastor_pass' => self::$pass ] );
		$code = self::code( $this->mail( $user->user_email )[0][2] );
		$this->assertStringContainsString( 'alastor-mail-code', $body );
		[ , $body ] = $this->http( $page, [ '_wpnonce' => $m[1], 'alastor_do' => 'email_enable', 'alastor_code' => '00000000' ] );
		$this->fresh( $user->ID );
		$this->assertFalse( EmailStep::enabled( $user->ID ) );
		[ , $body ] = $this->http( $page, [ '_wpnonce' => $m[1], 'alastor_do' => 'email_enable', 'alastor_code' => $code ] );
		$this->assertStringContainsString( 'Save your recovery codes', $body );
		preg_match_all( '/<li>([a-z2-7-]{19})<\/li>/', $body, $codes );
		$this->assertCount( 10, $codes[1] );

		// Sign in with the code. It works once.
		$this->jar = [];
		[ $status, , $to ] = $this->login( $user->user_login );
		$this->assertSame( 302, $status );
		$this->assertStringContainsString( 'action=alastor_2fa', $to );
		$this->assertFalse( $this->signed_in() );
		[ , $body ] = $this->http( $to );
		$this->assertStringContainsString( substr( $user->user_email, 0, 1 ) . '…@example.test', $body );
		$this->assertStringNotContainsString( $user->user_email, $body );
		$held = $this->jar;
		$code = self::code( $this->mail( $user->user_email )[0][2] );
		[ $status ] = $this->http( $to, [ 'alastor_code' => $code ] );
		$this->assertSame( 302, $status );
		$this->assertTrue( $this->signed_in() );
		$this->assertStringContainsString( 'By a code sent to the email address', $this->http( admin_url( 'profile.php' ) )[1] );
		$this->jar = $held;
		$this->http( $to, [ 'alastor_code' => $code ] );
		$this->assertFalse( $this->signed_in() );

		// A code of one browser is no use in another one.
		$this->jar = [];
		$this->login( $user->user_login );
		$code      = self::code( $this->mail( $user->user_email )[0][2] );
		$this->jar = [];
		$this->login( $user->user_login );
		$this->http( $to, [ 'alastor_code' => $code ] );
		$this->assertFalse( $this->signed_in() );

		// Mail is broken: a recovery code helps.
		touch( self::$box . '-fail' );
		$this->jar = [];
		$this->login( $user->user_login );
		[ , $body ] = $this->http( $to );
		$this->assertStringContainsString( 'could not send the email', $body );
		$this->assertFalse( $this->signed_in(), 'Without mail nobody gets in with the password alone.' );
		$this->http( $to, [ 'alastor_code' => $codes[1][2] ] );
		$this->assertTrue( $this->signed_in() );
	}

	public function test_http_wrong_codes_end_the_sign_in_and_a_new_code_waits_a_minute(): void {
		$user = $this->user();
		$this->with_email( $user );
		$this->login( $user->user_login );
		$to   = 'wp-login.php?action=alastor_2fa';
		$code = self::code( $this->mail( $user->user_email )[0][2] );
		$this->assertStringContainsString( 'less than a minute ago', $this->http( $to, [ 'alastor_do' => 'email_new' ] )[1] );
		$this->assertSame( [], $this->mail( $user->user_email ) );
		for ( $i = 0; $i < 6; $i++ ) {
			$this->http( $to, [ 'alastor_code' => '0000000' . $i ] );
		}
		$this->http( $to, [ 'alastor_code' => $code ] );
		$this->assertFalse( $this->signed_in() );
	}

	public function test_http_a_required_second_step_can_be_the_email(): void {
		self::section( 'login', [ 'email_step' => 'others', 'require_roles' => [ 'author' ], 'grace_days' => 0 ] );
		$user = $this->user( 'author' );
		$to   = 'wp-login.php?action=alastor_2fa';
		$this->login( $user->user_login );
		$this->assertStringContainsString( 'Get a code by email instead', $this->http( $to )[1] );
		$this->http( $to, [ 'alastor_do' => 'email_use' ] );
		$this->assertStringContainsString( 'Set up two-step login', $this->http( $to, [ 'alastor_do' => 'email_back' ] )[1] );
		[ , $body ] = $this->http( $to, [ 'alastor_do' => 'email_use' ] );
		$this->assertStringContainsString( 'Turn on and sign in', $body );
		$code = self::code( $this->mail( $user->user_email )[0][2] );
		[ , $body ] = $this->http( $to, [ 'alastor_code' => $code ] );
		$this->assertStringContainsString( 'Save your recovery codes', $body );
		$this->assertTrue( $this->signed_in() );
		$this->assertSame( 200, $this->http( admin_url( 'profile.php' ) )[0], 'The dashboard is open.' );
	}

	public function test_http_programs_cannot_skip_it_and_a_changed_address_ends_it(): void {
		$user = $this->user();
		$this->with_email( $user );
		$xml = '<?xml version="1.0"?><methodCall><methodName>wp.getProfile</methodName><params><param><value><int>1</int></value></param><param><value><string>' . $user->user_login . '</string></value></param><param><value><string>' . self::$pass . '</string></value></param></params></methodCall>';
		$out = wp_remote_retrieve_body( wp_remote_post( site_url( 'xmlrpc.php' ), [ 'body' => $xml, 'headers' => [ 'Content-Type' => 'text/xml', 'X-Forwarded-For' => $this->ip ] ] ) );
		$this->assertStringContainsString( 'faultCode', $out );
		$this->assertStringNotContainsString( $user->user_email, $out );
		$this->login( $user->user_login );
		$code = self::code( $this->mail( $user->user_email )[0][2] );
		add_filter( 'send_email_change_email', '__return_false' );
		wp_update_user( [ 'ID' => $user->ID, 'user_email' => 'alpnew' . $user->ID . '@example.test' ] );
		$this->http( 'wp-login.php?action=alastor_2fa', [ 'alastor_code' => $code ] );
		$this->assertFalse( $this->signed_in() );
	}

	public function test_http_a_new_code_gets_its_full_time_in_the_browser(): void {
		$user = $this->user();
		$this->with_email( $user );
		$this->login( $user->user_login );
		$key  = 'alastor_2fa_' . hash( 'sha256', $this->jar['alastor_second_step'] );
		$data = get_transient( $key );
		set_transient( $key, [ 'sent_at' => time() - 540, 'until' => time() + 60 ] + $data, 60 );
		$answer = wp_remote_post( site_url( 'wp-login.php?action=alastor_2fa' ), [ 'body' => [ 'alastor_do' => 'email_new' ], 'headers' => [ 'X-Forwarded-For' => $this->ip, 'Cookie' => 'alastor_second_step=' . $this->jar['alastor_second_step'] ] ] );
		$cookie = wp_remote_retrieve_cookie( $answer, 'alastor_second_step' );
		$this->assertInstanceOf( WP_Http_Cookie::class, $cookie );
		$this->assertGreaterThan( time() + 500, $cookie->expires );
	}

	public function test_setup_needs_a_code_that_arrived_at_the_present_address(): void {
		$user = $this->user();
		$this->login( $user->user_login );
		$page = 'wp-login.php?action=alastor_2fa_setup';
		preg_match( '/name="_wpnonce" value="(\w+)"/', $this->http( $page )[1], $m );
		$this->http( $page, [ '_wpnonce' => $m[1], 'alastor_do' => 'email_send', 'alastor_pass' => self::$pass ] );
		$code = self::code( $this->mail( $user->user_email )[0][2] );
		add_filter( 'send_email_change_email', '__return_false' );
		wp_update_user( [ 'ID' => $user->ID, 'user_email' => 'alpnew' . $user->ID . '@example.test' ] );
		$this->http( $page, [ '_wpnonce' => $m[1], 'alastor_do' => 'email_enable', 'alastor_code' => $code ] );
		$this->fresh( $user->ID );
		$this->assertFalse( EmailStep::enabled( $user->ID ) );
	}

	public function test_http_an_open_sign_in_cannot_go_around_a_newer_second_step(): void {
		$user = $this->user();
		$this->with_email( $user );
		$this->login( $user->user_login );
		$code   = self::code( $this->mail( $user->user_email )[0][2] );
		$secret = Totp::secret();
		$this->assertIsArray( TwoFactor::enable( $user->ID, $secret, Totp::code( $secret, intdiv( time(), 30 ) ) ) );
		$this->http( 'wp-login.php?action=alastor_2fa', [ 'alastor_code' => $code ] );
		$this->assertFalse( $this->signed_in(), 'The app took the place of the email.' );

		self::section( 'login', [ 'email_step' => 'all', 'require_roles' => [ 'author' ], 'grace_days' => 0 ] );
		$user = $this->user( 'author' );
		$this->new_visitor();
		$this->login( $user->user_login );
		$this->http( 'wp-login.php?action=alastor_2fa', [ 'alastor_do' => 'email_use' ] );
		$code = self::code( $this->mail( $user->user_email )[0][2] );
		$this->assertIsArray( TwoFactor::enable( $user->ID, $secret, Totp::code( $secret, intdiv( time(), 30 ) ) ) );
		$this->http( 'wp-login.php?action=alastor_2fa', [ 'alastor_code' => $code ] );
		$this->fresh( $user->ID );
		$this->assertFalse( $this->signed_in() );
		$this->assertTrue( TwoFactor::enabled( $user->ID ) );
	}
}
