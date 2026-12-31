<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Recovery;
use Alastor\Core\Settings;
use Alastor\Login\Totp;
use Alastor\Login\TwoFactor;
use Alastor\SessionGuard\Actions;
use Alastor\SessionGuard\Answer;
use Alastor\SessionGuard\Guard;
use Alastor\SessionGuard\Score;
use Alastor\SessionGuard\Signals;
use Alastor\SessionGuard\Store;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Stands for the end of a request: a page, a redirect or a JSON answer was sent. */
final class SessionGuardStop extends \RuntimeException {
	public function __construct( public string $type, public mixed $content ) {
		parent::__construct( $type );
	}
}

/** Sessions, their pauses, and actions that need a confirmation. */
final class SessionGuardTest extends TestCase {

	private const CHROME  = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.0.0 Safari/537.36';
	private const LINUX   = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36';
	private const FIREFOX = 'Mozilla/5.0 (X11; Linux x86_64; rv:141.0) Gecko/20100101 Firefox/141.0';
	private const PASS    = 'pw-Session-1 "quoted"';

	private array $server = [];
	private $options;
	private array $users = [];
	private \WP_User $admin;
	private \WP_User $other;
	private string $token = '';

	protected function setUp(): void {
		$this->options = get_option( Settings::OPTION, null );
		$this->server  = $_SERVER;
		update_option( Settings::OPTION, [ 'login' => [ 'limit' => false ] ] );
		$this->request( '/', self::agent() );
		$this->admin = $this->user( 'administrator' );
		$this->other = $this->user( 'subscriber' );
		add_filter( 'send_auth_cookies', '__return_false' );
		Answer::$stop = static fn( string $type, $content ) => throw new SessionGuardStop( $type, $content );
		$this->token = $this->sign_in( $this->admin );
	}

	protected function tearDown(): void {
		global $wpdb;
		Answer::$stop = null;
		update_option( Settings::OPTION, [ 'session_guard' => [ 'mode' => 'off', 'actions_mode' => 'off' ] ] );
		require_once ABSPATH . 'wp-admin/includes/user.php';
		foreach ( $this->users as $user ) {
			wp_delete_user( $user->ID );
			$wpdb->delete( Db::table( 'session_log' ), [ 'user_id' => $user->ID ] );
			foreach ( Findings::query( [ 'module' => 'session_guard', 'object' => $user->user_login ] )['items'] as $f ) {
				$wpdb->delete( Db::table( 'findings' ), [ 'id' => $f['id'] ] );
			}
		}
		null === $this->options ? delete_option( Settings::OPTION ) : update_option( Settings::OPTION, $this->options );
		remove_filter( 'send_auth_cookies', '__return_false' );
		add_filter( 'determine_current_user', 'wp_validate_auth_cookie' ); // A pause takes them away for the rest of a request.
		add_filter( 'determine_current_user', 'wp_validate_logged_in_cookie', 20 );
		$_SERVER = $this->server;
		$_POST   = $_GET = $_REQUEST = $_COOKIE = $_FILES = [];
		$GLOBALS['pagenow'] = 'index.php';
		wp_set_current_user( 0 );
		Actions::forget();
	}

	// Helpers.

	private static function agent( int $version = 140 ): string {
		return sprintf( self::CHROME, $version );
	}

	private function user( string $role ): \WP_User {
		$name          = 'sg_' . strtolower( wp_generate_password( 8, false ) );
		$id            = wp_insert_user( [ 'user_login' => $name, 'user_pass' => wp_slash( self::PASS ), 'user_email' => $name . '@example.org', 'role' => $role ] );
		$this->users[] = $user = get_userdata( $id );
		return $user;
	}

	private function settings( array $values ): void {
		$all                  = (array) get_option( Settings::OPTION, [] );
		$all['session_guard'] = array_replace( Settings::section( 'session_guard' ), $values );
		update_option( Settings::OPTION, $all );
	}

	/** A new request of the same browser, or of another one. */
	private function request( string $uri = '/', string $agent = '', string $ip = '', string $method = 'GET' ): void {
		$_SERVER['REQUEST_URI']    = $uri;
		$_SERVER['REQUEST_METHOD'] = $method;
		'' !== $agent && $_SERVER['HTTP_USER_AGENT'] = $agent;
		$_SERVER['REMOTE_ADDR'] = '' !== $ip ? $ip : ( $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1' );
		$_POST                  = $_GET = $_REQUEST = $_FILES = [];
		$GLOBALS['pagenow']     = 'index.php';
		unset( $_SERVER['HTTP_X_WP_NONCE'] );
		Actions::forget();
	}

	private function sign_in( \WP_User $user ): string {
		$token = \WP_Session_Tokens::get_instance( $user->ID )->create( time() + DAY_IN_SECONDS );
		$this->use_cookie( $user, $token );
		return $token;
	}

	private function use_cookie( \WP_User $user, string $token ): void {
		$_COOKIE[ LOGGED_IN_COOKIE ] = wp_generate_auth_cookie( $user->ID, time() + DAY_IN_SECONDS, 'logged_in', $token );
		$_COOKIE[ AUTH_COOKIE ]      = wp_generate_auth_cookie( $user->ID, time() + DAY_IN_SECONDS, 'auth', $token );
		wp_set_current_user( $user->ID );
	}

	private function mark( string $letter ): void {
		$_COOKIE[ Signals::cookie() ] = str_repeat( $letter, 64 );
	}

	private function row(): ?array {
		return Store::get( Store::id( $this->admin->ID, $this->token ) );
	}

	/** The row as if the last request was some time ago. */
	private function age( int $seconds ): void {
		Store::update( $this->row()['id'], [ 'seen_at' => time() - $seconds ] );
	}

	private function log_count( string $outcome, string $what = '' ): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COALESCE(SUM(hits),0) FROM ' . Db::table( 'session_log' ) . ' WHERE user_id = %d AND outcome = %s AND what = %s', $this->admin->ID, $outcome, $what ) ); // phpcs:ignore
	}

	private function stopped( callable $code ): ?SessionGuardStop {
		try {
			$code();
		} catch ( SessionGuardStop $stop ) {
			return $stop;
		}
		return null;
	}

	private function answer( string $answer, string $uri = '/wp-login.php?action=alastor_session', string $back = '' ): SessionGuardStop {
		$_SERVER['REQUEST_METHOD']  = 'POST';
		$_SERVER['REQUEST_URI']     = $uri;
		$_POST                      = [ Answer::FIELD => wp_slash( $answer ), 'alastor_session_nonce' => wp_create_nonce( 'alastor_session' ) ];
		$_REQUEST                   = $_POST + ( '' !== $back ? [ 'redirect_to' => $back ] : [] );
		$stop                       = $this->stopped( [ Answer::class, 'login_page' ] );
		self::assertNotNull( $stop );
		return $stop;
	}

	private function rest( string $method, string $route, array $args = [] ): \WP_REST_Response {
		$q = new WP_REST_Request( $method, $route );
		$q->set_header( 'Content-Type', 'application/json' );
		$q->set_body( (string) wp_json_encode( (object) $args ) );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		return rest_do_request( $q );
	}

	private static function browser( string $agent, string $brands = '', string $platform = '', bool $ssl = true ): array {
		return Signals::browser( $agent, $brands, $platform, $ssl );
	}

	private static function place( string $country, int $asn = 0, string $net = '0a0b' ): array {
		return [ 'key' => ( $asn ? 'a' . $asn : 'n' . $net ) . '|' . $country, 'net' => $net, 'asn' => $asn, 'country' => $country, 'proxy' => false ];
	}

	private static function signals( string $agent, array $place, string $mark = 'm1' ): array {
		return [ 'browser' => self::browser( $agent ), 'place' => $place, 'mark' => $mark, 'print' => '' ];
	}

	private static function start( array $now, int $time ): array {
		return [ 'mark_seen' => true ] + Store::learn( [ 'browsers' => [], 'places' => [], 'mark' => $now['mark'], 'mark_seen' => true, 'last' => '' ], $now, $time );
	}

	// Signals and score.

	public static function agents(): array {
		return [
			'Chrome'        => [ self::agent(), 'Chrome', 140, 'Windows' ],
			'Edge'          => [ self::agent() . ' Edg/139.0.0.0', 'Edge', 139, 'Windows' ],
			'Firefox'       => [ self::FIREFOX, 'Firefox', 141, 'Linux' ],
			'Safari phone'  => [ 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1', 'Safari', 18, 'iPhone' ],
			'Chrome on iOS' => [ 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0.1 Mobile/15E148 Safari/604.1', 'Chrome', 140, 'iPhone' ],
			'program'       => [ 'curl/8.5.0', 'curl', 8, '' ],
			'nothing'       => [ '', '', 0, '' ],
		];
	}

	#[DataProvider( 'agents' )]
	public function test_reads_browser( string $agent, string $family, int $major, string $system ): void {
		$b = self::browser( $agent );
		self::assertSame( [ $family, $major, $system ], [ $b['family'], $b['major'], $b['system'] ] );
	}

	/** What happens to honest people. None of it may reach the usual limit. */
	public static function honest(): array {
		$home = self::place( 'DE', 3320 );
		$was  = self::signals( self::agent( 138 ), $home );
		return [
			'browser update'               => [ $was, self::signals( self::agent( 145 ), $home ) ],
			'mobile network'               => [ $was, self::signals( self::agent( 138 ), self::place( 'DE', 6805 ) ) ],
			'VPN in another country'       => [ $was, self::signals( self::agent( 138 ), self::place( 'US', 9009 ) ) ],
			'journey and browser update'   => [ $was, self::signals( self::agent( 139 ), self::place( 'JP', 2516 ) ) ],
			'journey, version put back'    => [ $was, self::signals( self::agent( 120 ), self::place( 'JP', 2516 ) ) ],
			'other address, no data'       => [ self::signals( self::agent(), self::place( '', 0, '0a0b' ) ), self::signals( self::agent(), self::place( '', 0, '5bcd' ) ) ],
			'IPv4 to IPv6, no data'        => [ self::signals( self::agent(), self::place( '', 0, '0a0b' ) ), self::signals( self::agent(), self::place( '', 0, '20010db8' ) ) ],
			'phone view in developer tool' => [ $was, self::signals( 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1', $home ) ],
			'desktop view on a phone'      => [ self::signals( 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36', $home ), self::signals( self::LINUX, $home ) ],
			'cookie of ALASTOR deleted'      => [ $was, self::signals( self::agent( 138 ), $home, '' ) ],
		];
	}

	#[DataProvider( 'honest' )]
	public function test_honest_changes_stay_below_the_limit( array $was, array $now ): void {
		$got = Score::of( self::start( $was, 1000 ), $now, 2000 );
		self::assertLessThan( Score::LIMITS['balanced'], $got['score'], (string) wp_json_encode( $got['reasons'] ) );
	}

	/** A cookie used somewhere else. */
	public static function stolen(): array {
		$was = self::signals( self::agent(), self::place( 'DE', 3320 ) );
		return [
			'other computer, all cookies copied' => [ $was, self::signals( self::LINUX, self::place( 'NL', 14061 ) ), [ 'system', 'network', 'country' ] ],
			'same browser, only login cookie'    => [ $was, self::signals( self::agent(), self::place( 'DE', 24940 ), '' ), [ 'mark', 'network' ] ],
			'program'                            => [ $was, self::signals( 'curl/8.5.0', self::place( 'DE', 3320 ), '' ), [ 'browser', 'system', 'mark' ] ],
		];
	}

	#[DataProvider( 'stolen' )]
	public function test_stolen_cookie_reaches_the_limit( array $was, array $now, array $codes ): void {
		$got = Score::of( self::start( $was, 1000 ), $now, 2000 );
		self::assertGreaterThanOrEqual( Score::LIMITS['balanced'], $got['score'] );
		self::assertSame( $codes, array_column( $got['reasons'], 'code' ) );
		foreach ( Store::explain( $got['reasons'] ) as $reason ) {
			self::assertGreaterThan( 10, strlen( $reason['text'] ) );
			self::assertStringNotContainsString( '%', $reason['text'] );
		}
	}

	public function test_vpn_switched_on_and_off_is_not_two_people_but_going_back_and_forth_is(): void {
		$home  = self::signals( self::agent(), self::place( 'DE', 3320 ) );
		$away  = self::signals( self::agent(), self::place( 'US', 9009 ) );
		$state = self::start( $home, 1000 );
		foreach ( [ [ $away, 1100 ], [ $home, 1200 ] ] as [ $now, $time ] ) {
			self::assertLessThan( 60, Score::of( $state, $now, $time )['score'] );
			$state = Store::visit( $state, $now['place'], $time );
		}
		$got = Score::of( $state, $away, 1300 );
		self::assertContains( 'parallel', array_column( $got['reasons'], 'code' ) );
		self::assertGreaterThanOrEqual( 60, $got['score'] );
		self::assertNotContains( 'parallel', array_column( Score::of( $state, $away, 1300 + Score::PARALLEL )['reasons'], 'code' ) );
	}

	public function test_secure_cookie_that_is_not_sent_over_http_is_no_reason(): void {
		$place = self::place( 'DE', 3320 );
		$state = self::start( self::signals( self::agent(), $place ), 1000 );
		$plain = [ 'browser' => self::browser( self::agent(), '', '', false ) ] + self::signals( self::agent(), $place, '' );
		self::assertSame( 0, Score::of( $state, $plain, 2000 )['score'] );
	}

	public function test_browser_that_contradicts_itself(): void {
		$was = self::browser( self::agent(), '"Chromium";v="140", "Google Chrome";v="140"', '"Windows"' );
		$is  = self::browser( self::agent(), '"Chromium";v="140", "Google Chrome";v="140"', '"Linux"' );
		self::assertSame( [ 'hint' ], array_column( Score::browser( $was, $is ), 'code' ) );
	}

	// Sessions.

	public function test_watch_mode_records_once_and_stops_nobody(): void {
		$this->mark( 'a' );
		Guard::on_request();
		self::assertNotNull( $this->row() );
		$this->age( 120 );
		Guard::on_request(); // The browser sent its mark back.

		for ( $i = 0; $i < 3; $i++ ) {
			$this->request( '/wp-admin/', self::FIREFOX );
			unset( $_COOKIE[ Signals::cookie() ] );
			$i && $this->age( 120 );
			Guard::on_request();
		}
		self::assertSame( $this->admin->ID, get_current_user_id() );
		self::assertSame( 1, $this->log_count( 'would_ask' ) );
		self::assertSame( 0, $this->row()['paused_at'] );

		// What was accepted while watching does not count once the guard asks.
		$this->settings( [ 'mode' => 'enforce' ] );
		$this->age( 120 );
		self::assertSame( 'ask', Guard::judge( Guard::current(), Signals::now(), time() )['state'] );
	}

	private function pause(): void {
		$this->settings( [ 'mode' => 'enforce' ] );
		$this->mark( 'a' );
		Guard::on_request();
		$this->age( 120 );
		Guard::on_request();
		unset( $_COOKIE[ Signals::cookie() ] );
		$this->request( '/wp-json/wp/v2/users/me', self::FIREFOX );
		$_SERVER['HTTP_X_WP_NONCE'] = 'x';
		$stop                       = $this->stopped( [ Guard::class, 'on_request' ] );
		self::assertSame( 'json', $stop?->type );
		self::assertSame( [ 403, 'alastor_session_confirm' ], [ $stop->content['status'], $stop->content['body']['code'] ] );
		self::assertTrue( $stop->content['body']['data']['paused'] );
		self::assertGreaterThan( 0, $this->row()['paused_at'] );
	}

	public function test_pause_and_confirmation_with_the_password(): void {
		$second = \WP_Session_Tokens::get_instance( $this->admin->ID )->create( time() + DAY_IN_SECONDS );
		$this->pause();
		self::assertSame( 1, $this->log_count( 'asked' ) );
		$open = Findings::query( [ 'module' => 'session_guard', 'object' => $this->admin->user_login, 'status' => 'open' ] );
		self::assertSame( 1, $open['total'] );

		// The first browser is asked as well: nobody can tell from here which one is the user.
		$this->request( '/', self::agent() );
		Guard::on_request();
		self::assertSame( 0, get_current_user_id(), 'A page of the site is shown as to a visitor' );
		wp_set_current_user( $this->admin->ID );

		$wrong = $this->answer( 'not it' );
		self::assertSame( 'html', $wrong->type );
		self::assertStringContainsString( 'role="alert"', $wrong->content );
		self::assertGreaterThan( 0, $this->row()['paused_at'] );

		$right = $this->answer( self::PASS, '/wp-login.php?action=alastor_session', admin_url( 'edit.php' ) );
		self::assertSame( [ 'redirect', admin_url( 'edit.php' ) ], [ $right->type, $right->content ] );
		$store = \WP_Session_Tokens::get_instance( $this->admin->ID );
		self::assertFalse( $store->verify( $this->token ), 'The copied cookie no longer works' );
		self::assertTrue( $store->verify( $second ), 'Other sessions stay' );
		self::assertNull( $this->row() );
		$rows = array_values( array_filter( Store::sessions(), fn( $r ) => $r['user_id'] === $this->admin->ID ) );
		self::assertCount( 1, $rows );
		self::assertSame( 0, $rows[0]['paused_at'] );
		self::assertGreaterThan( time() - 60, $rows[0]['confirmed_at'] );
		self::assertSame( 0, Findings::query( [ 'module' => 'session_guard', 'object' => $this->admin->user_login, 'status' => 'open' ] )['total'] );
	}

	public function test_cookie_alone_cannot_get_a_new_session_on_the_login_page(): void {
		$this->pause();
		$before = count( \WP_Session_Tokens::get_instance( $this->admin->ID )->get_all() );
		$got    = wp_signon( [ 'user_login' => '', 'user_password' => '', 'remember' => false ] );
		self::assertInstanceOf( \WP_Error::class, $got );
		self::assertSame( 'alastor_session_paused', $got->get_error_code() );
		self::assertCount( $before, \WP_Session_Tokens::get_instance( $this->admin->ID )->get_all() );
		self::assertGreaterThan( 0, $this->row()['paused_at'] );
	}

	public function test_new_session_from_a_cookie_is_no_confirmation(): void {
		Guard::on_request();
		$got = wp_signon( [ 'user_login' => '', 'user_password' => '', 'remember' => false ] );
		self::assertInstanceOf( \WP_User::class, $got );
		foreach ( Store::sessions() as $row ) {
			$row['user_id'] === $this->admin->ID && self::assertSame( 0, $row['confirmed_at'] );
		}
	}

	public function test_signing_in_again_confirms_and_ends_the_paused_session(): void {
		$this->pause();
		$got = wp_signon( [ 'user_login' => $this->admin->user_login, 'user_password' => wp_slash( self::PASS ), 'remember' => false ] );
		self::assertInstanceOf( \WP_User::class, $got );
		self::assertNull( $this->row() );
		self::assertFalse( \WP_Session_Tokens::get_instance( $this->admin->ID )->verify( $this->token ) );
		$rows = array_values( array_filter( Store::sessions(), fn( $r ) => $r['user_id'] === $this->admin->ID ) );
		self::assertGreaterThan( 0, $rows[0]['confirmed_at'] );
	}

	public function test_five_wrong_answers_end_the_session(): void {
		$this->pause();
		for ( $i = 1; $i < Guard::TRIES; $i++ ) {
			self::assertSame( 'html', $this->answer( 'wrong' . $i )->type );
		}
		self::assertSame( 'html', $this->answer( '' )->type, 'An empty answer is not counted' );
		self::assertSame( 'redirect', $this->answer( 'wrong5' )->type );
		self::assertFalse( \WP_Session_Tokens::get_instance( $this->admin->ID )->verify( $this->token ) );
	}

	public function test_code_is_asked_when_two_step_login_is_on(): void {
		$secret = Totp::secret();
		$step   = intdiv( time(), 30 );
		self::assertIsArray( TwoFactor::enable( $this->admin->ID, $secret, Totp::code( $secret, $step - 1 ) ) );
		$this->pause();
		self::assertStringContainsString( 'one-time-code', $this->answer( self::PASS )->content, 'The password is not enough' );
		self::assertGreaterThan( 0, $this->row()['paused_at'] );
		self::assertSame( 'done', $this->answer( Totp::code( $secret, intdiv( time(), 30 ) ) )->type );
	}

	public function test_unlock_ends_the_pause_for_good(): void {
		$this->pause();
		Recovery::unlock( '', 'test', $this->admin->ID );
		self::assertSame( 0, $this->row()['paused_at'] );
		$this->age( 120 );
		self::assertSame( 'ok', Guard::judge( Guard::current(), Signals::now(), time() )['state'], 'The next request does not start the pause again' );
	}

	public function test_recovery_link_and_off_switch_lift_the_pause(): void {
		$this->pause();
		$until = time() + 600;
		$_COOKIE['alastor_recovery'] = $this->admin->ID . '|' . $until . '|' . \Alastor\Core\Crypto::hmac( $this->admin->ID . '|' . $until, 'recovery' );
		self::assertNull( $this->stopped( [ Guard::class, 'on_request' ] ) );
		unset( $_COOKIE['alastor_recovery'] );
		$this->settings( [ 'mode' => 'off' ] );
		self::assertNull( $this->stopped( [ Guard::class, 'on_request' ] ) );
	}

	public function test_open_page_gets_the_sign_in_window_of_wordpress(): void {
		$this->pause();
		$this->request( '/wp-admin/admin-ajax.php', self::FIREFOX, '', 'POST' );
		$_REQUEST['action'] = 'heartbeat';
		add_filter( 'wp_doing_ajax', '__return_true' );
		$stop = $this->stopped( [ Guard::class, 'on_request' ] );
		remove_filter( 'wp_doing_ajax', '__return_true' );
		self::assertFalse( $stop->content['body']['wp-auth-check'] );
	}

	public function test_customers_are_not_watched_by_default(): void {
		$this->sign_in( $this->other );
		Guard::on_request();
		self::assertSame( [], array_filter( Store::sessions(), fn( $r ) => $r['user_id'] === $this->other->ID ) );
	}

	public function test_page_escapes_and_keeps_the_way_out(): void {
		$html = Answer::page( Guard::current(), [ 'to' => '/x"><script>', 'error' => '<b>no</b>', 'text' => '<i>', 'note' => '', 'hidden' => [ 'a"b' => '"><img src=x>' ], 'cancel' => 'javascript:alert(1)' ] );
		self::assertStringNotContainsString( '<script', $html );
		self::assertStringNotContainsString( '<img', $html );
		self::assertStringNotContainsString( 'javascript:', $html );
		self::assertStringContainsString( 'alastor_recovery=1', $html );
		self::assertStringContainsString( 'reauth=1', $html );
	}

	// Actions.

	private function enforce_actions(): void {
		$this->settings( [ 'mode' => 'off', 'actions_mode' => 'enforce' ] );
	}

	/** Every way to take over the site that is guarded where the change is stored. */
	public static function changes(): array {
		return [
			'new administrator'      => [ 'admin', static fn( $t ) => wp_insert_user( [ 'user_login' => 'sg_new_admin', 'user_pass' => 'x', 'role' => 'administrator' ] ) ],
			'role by set_role'       => [ 'admin', static fn( $t ) => get_userdata( $t->ID )->set_role( 'administrator' ) ],
			'role by add_role'       => [ 'admin', static fn( $t ) => get_userdata( $t->ID )->add_role( 'administrator' ) ],
			'single right'           => [ 'admin', static fn( $t ) => get_userdata( $t->ID )->add_cap( 'install_plugins' ) ],
			'role by update'         => [ 'admin', static fn( $t ) => wp_update_user( [ 'ID' => $t->ID, 'role' => 'administrator' ] ) ],
			'smaller role'           => [ 'account', static fn( $t ) => get_userdata( $t->ID )->set_role( 'author' ) ],
			'email'                  => [ 'account', static fn( $t ) => wp_update_user( [ 'ID' => $t->ID, 'user_email' => 'sg-changed@example.org' ] ) ],
			'password'               => [ 'account', static fn( $t ) => wp_update_user( [ 'ID' => $t->ID, 'user_pass' => 'another' ] ) ],
			'deletion'               => [ 'account', static fn( $t ) => wp_delete_user( $t->ID ) ],
			'registration'           => [ 'site', static fn( $t ) => update_option( 'users_can_register', get_option( 'users_can_register' ) ? '0' : '1' ) ],
			'role of new users'      => [ 'site', static fn( $t ) => update_option( 'default_role', 'administrator' ) ],
			'email of the site'      => [ 'site', static fn( $t ) => update_option( 'new_admin_email', 'sg-new@example.org' ) ],
			'deactivating ALASTOR'     => [ 'protection', static fn( $t ) => do_action( 'deactivate_plugin', plugin_basename( ALASTOR_FILE ), false ) ],
		];
	}

	#[DataProvider( 'changes' )]
	public function test_change_is_held_before_it_is_stored( string $what, callable $change ): void {
		require_once ABSPATH . 'wp-admin/includes/user.php';
		$this->enforce_actions();
		$before = [ get_option( 'users_can_register' ), get_option( 'default_role' ), get_option( 'new_admin_email' ) ];
		$stop   = $this->stopped( fn() => $change( $this->other ) );
		self::assertNotNull( $stop, 'Held' );
		self::assertSame( 'html', $stop->type );
		self::assertStringContainsString( esc_html( Actions::label( $what ) ), $stop->content );
		clean_user_cache( $this->other->ID );
		$now = get_userdata( $this->other->ID );
		self::assertSame( [ [ 'subscriber' ], $this->other->user_email, $this->other->user_pass ], [ $now->roles, $now->user_email, $now->user_pass ] );
		self::assertSame( [ 'subscriber' => true ], $now->caps );
		self::assertFalse( username_exists( 'sg_new_admin' ) );
		self::assertSame( $before, [ get_option( 'users_can_register' ), get_option( 'default_role' ), get_option( 'new_admin_email' ) ] );
		self::assertSame( 1, $this->log_count( 'held', $what ) );
	}

	public function test_harmless_changes_are_not_questioned(): void {
		$this->enforce_actions();
		self::assertNull( $this->stopped( function (): void {
			wp_update_user( [ 'ID' => $this->other->ID, 'display_name' => 'New name', 'user_email' => strtoupper( $this->other->user_email ), 'role' => 'subscriber' ] );
			update_user_meta( $this->other->ID, 'nickname', 'x' );
			update_option( 'blogdescription', get_option( 'blogdescription' ) );
			update_option( 'default_role', get_option( 'default_role' ) );
			$this->users[] = get_userdata( wp_insert_user( [ 'user_login' => 'sg_' . wp_generate_password( 6, false ), 'user_pass' => 'x', 'role' => 'subscriber' ] ) );
		} ) );
	}

	public function test_confirmation_lasts_for_the_chosen_minutes(): void {
		$this->enforce_actions();
		self::assertFalse( Actions::may( 'plugins' ) );
		$_POST = [ Answer::FIELD => wp_slash( self::PASS ), 'alastor_session_nonce' => wp_create_nonce( 'alastor_session' ), 'alastor_session_what' => 'plugins', 'keep' => 'me' ];
		Guard::on_request();
		self::assertSame( [ 'keep' => 'me' ], $_POST, 'The original form goes on without the answer' );
		self::assertTrue( Actions::may( 'plugins' ) );
		self::assertTrue( \WP_Session_Tokens::get_instance( $this->admin->ID )->verify( $this->token ), 'The cookie stays, so nonces of open pages work' );
		Store::update( $this->row()['id'], [ 'confirmed_at' => time() - 16 * MINUTE_IN_SECONDS ] );
		self::assertFalse( Actions::may( 'plugins' ) );
	}

	public function test_form_is_carried_through_the_question(): void {
		$this->enforce_actions();
		$this->request( '/wp-admin/user-edit.php?user_id=5', '', '', 'POST' );
		$_POST = [ 'email' => 'a@example.org', 'list' => [ 'x' => [ 'one', "it\\'s" ] ] ];
		$stop  = $this->stopped( fn() => get_userdata( $this->other->ID )->set_role( 'author' ) );
		self::assertStringContainsString( 'action="/wp-admin/user-edit.php?user_id=5"', $stop->content );
		self::assertStringContainsString( 'name="list[x][1]" value="it&#039;s"', $stop->content );

		$_FILES = [ 'zip' => [ 'name' => 'plugin.zip' ] ];
		$stop   = $this->stopped( fn() => get_userdata( $this->other->ID )->set_role( 'author' ) );
		self::assertStringNotContainsString( 'a@example.org', $stop->content );
		self::assertStringContainsString( 'action=alastor_session', $stop->content );
	}

	public function test_watch_mode_of_actions_records_each_change_once(): void {
		get_userdata( $this->other->ID )->set_role( 'administrator' );
		self::assertSame( [ 'administrator' ], array_values( get_userdata( $this->other->ID )->roles ) );
		self::assertSame( 1, $this->log_count( 'would_confirm', 'admin' ) );
	}

	public function test_programs_with_an_application_password_and_the_command_line_are_left_alone(): void {
		$this->settings( [ 'mode' => 'enforce', 'actions_mode' => 'enforce' ] );
		$cookie  = $_COOKIE;
		$_COOKIE = [];
		self::assertNull( Guard::current() );
		self::assertTrue( Actions::may( 'admin' ) );
		self::assertNull( $this->stopped( [ Guard::class, 'on_request' ] ) );
		$_COOKIE = $cookie;
		self::assertNotNull( Guard::current() );
		$GLOBALS['wp_actions']['application_password_did_authenticate'] = 1;
		self::assertNull( Guard::current(), 'Also when a cookie is sent along' );
		unset( $GLOBALS['wp_actions']['application_password_did_authenticate'] );
	}

	public function test_dashboard_requests(): void {
		$cases = [
			[ 'update.php', false, 'GET', [ 'action' => 'install-plugin' ], 'plugins' ],
			[ 'update.php', false, 'POST', [ 'action' => 'upload-theme' ], 'plugins' ],
			[ 'update.php', false, 'GET', [ 'action' => 'upgrade-plugin' ], '' ],
			[ 'plugins.php', false, 'POST', [ 'action' => '-1', 'action2' => 'activate-selected' ], 'plugins' ],
			[ 'plugins.php', false, 'GET', [ 'action' => 'deactivate' ], '' ],
			[ 'admin-ajax.php', true, 'POST', [ 'action' => 'edit-theme-plugin-file' ], 'files' ],
			[ 'admin-ajax.php', true, 'POST', [ 'action' => 'update-plugin' ], '' ],
			[ 'theme-editor.php', false, 'POST', [ 'newcontent' => 'x' ], 'files' ],
			[ 'theme-editor.php', false, 'GET', [], '' ],
			[ 'authorize-application.php', false, 'POST', [ 'approve' => '1' ], 'app_access' ],
		];
		foreach ( $cases as [ $page, $ajax, $method, $fields, $want ] ) {
			$this->request( '/wp-admin/' . $page, '', '', $method );
			$_REQUEST = $_POST = $fields;
			self::assertSame( $want, Actions::of_admin( $page, $ajax ), $page . ' ' . wp_json_encode( $fields ) );
		}
		$this->use_cookie( $this->other, $this->sign_in( $this->other ) );
		$_REQUEST = [ 'action' => 'install-plugin' ];
		self::assertSame( '', Actions::of_admin( 'update.php' ), 'WordPress refuses somebody without the right by itself' );
	}

	public function test_rest_requests(): void {
		$this->enforce_actions();
		$id  = $this->other->ID;
		$got = $this->rest( 'POST', "/wp/v2/users/$id", [ 'roles' => [ 'administrator' ] ] );
		self::assertSame( [ 403, 'alastor_session_confirm' ], [ $got->get_status(), $got->get_data()['code'] ] );
		self::assertFalse( $got->get_data()['data']['paused'] );
		self::assertSame( 403, $this->rest( 'POST', '/wp/v2/users', [ 'username' => 'sg_new_admin', 'email' => 'sgn@example.org', 'password' => 'x', 'roles' => [ 'administrator' ] ] )->get_status() );
		self::assertFalse( username_exists( 'sg_new_admin' ) );
		self::assertSame( 403, $this->rest( 'POST', "/wp/v2/users/$id/application-passwords", [ 'name' => 'x' ] )->get_status() );
		self::assertSame( 403, $this->rest( 'POST', '/wp/v2/plugins', [ 'slug' => 'nothing-here' ] )->get_status() );
		self::assertSame( 403, $this->rest( 'PUT', '/alastor/v1/settings/session_guard', [ 'keep_days' => 9 ] )->get_status() );
		self::assertSame( 200, $this->rest( 'POST', "/wp/v2/users/$id", [ 'description' => 'x' ] )->get_status() );

		self::assertSame( 400, $this->rest( 'POST', '/alastor/v1/session-guard/confirm', [ 'answer' => 'no' ] )->get_status() );
		self::assertSame( 200, $this->rest( 'POST', '/alastor/v1/session-guard/confirm', [ 'answer' => self::PASS ] )->get_status() );
		self::assertSame( 200, $this->rest( 'PUT', '/alastor/v1/settings/session_guard', [ 'keep_days' => 9 ] )->get_status() );
		self::assertSame( 9, Settings::get( 'session_guard.keep_days' ) );
	}

	public function test_installer_of_another_plugin_gets_an_error_and_updates_pass(): void {
		$this->enforce_actions();
		self::assertInstanceOf( \WP_Error::class, apply_filters( 'upgrader_pre_download', false, 'https://example.org/x.zip', null, [ 'type' => 'plugin', 'action' => 'install' ] ) );
		self::assertFalse( apply_filters( 'upgrader_pre_download', false, 'https://example.org/x.zip', null, [ 'plugin' => 'a/b.php' ] ) );
	}

	public function test_own_requests_of_the_site_are_recognised_and_cannot_be_forged(): void {
		$args = apply_filters( 'http_request_args', [ 'cookies' => [ 'a' => 'b' ], 'headers' => [] ], home_url( '/' ) );
		self::assertArrayHasKey( 'X-Alastor-Own', $args['headers'] );
		self::assertArrayNotHasKey( 'X-Alastor-Own', apply_filters( 'http_request_args', [ 'cookies' => [ 'a' => 'b' ], 'headers' => [] ], 'https://example.org/' )['headers'] );
		$_SERVER['HTTP_X_ALASTOR_OWN'] = $args['headers']['X-Alastor-Own'];
		self::assertTrue( Guard::is_own() );
		$_SERVER['HTTP_X_ALASTOR_OWN'] = time() . '-' . str_repeat( '0', 64 );
		self::assertFalse( Guard::is_own() );
	}

	// Ways around the guard, found in review.

	public function test_either_login_cookie_alone_is_watched(): void {
		$this->settings( [ 'mode' => 'enforce', 'actions_mode' => 'enforce' ] );
		Guard::on_request();
		foreach ( [ null, 'x|1|y|z', $this->other->user_login . '|1|y|z' ] as $junk ) {
			unset( $_COOKIE[ LOGGED_IN_COOKIE ] );
			null === $junk || $_COOKIE[ LOGGED_IN_COOKIE ] = $junk;
			self::assertSame( $this->row()['id'], Guard::current()['id'] ?? null );
			self::assertFalse( Actions::may( 'admin' ) );
		}
		$this->request( '/wp-admin/', self::FIREFOX );
		unset( $_COOKIE[ Signals::cookie() ] );
		self::assertSame( 'redirect', $this->stopped( fn() => Answer::paused( 'admin' ) )?->type );
		self::assertSame( 'ask', Guard::judge( Guard::current(), Signals::now(), time() )['state'] );
	}

	public function test_forged_cookie_with_a_known_token_is_no_session(): void {
		unset( $_COOKIE[ AUTH_COOKIE ] );
		$_COOKIE[ LOGGED_IN_COOKIE ] = $this->admin->user_login . '|' . ( time() + 600 ) . '|' . $this->token . '|' . str_repeat( '0', 64 );
		self::assertNull( Guard::current() );
	}

	public function test_rest_cannot_find_the_user_of_a_paused_session_again(): void {
		$this->pause();
		$this->request( '/', self::FIREFOX );
		Guard::on_request();
		$GLOBALS['current_user'] = null; // What WP_REST_Server::serve_request() does with a visitor.
		self::assertSame( 0, get_current_user_id() );
	}

	public function test_rest_is_recognised_in_other_spellings(): void {
		foreach ( [ '/wp-json/x', '/%77p-json/x', '/index.php/wp%2Djson/x' ] as $uri ) {
			$this->request( $uri );
			self::assertSame( 'rest', Guard::kind(), $uri );
		}
		$this->request( '/', '', '', 'POST' );
		$_POST['rest_route'] = '/wp/v2/users';
		self::assertSame( 'rest', Guard::kind() );
	}

	public function test_name_and_password_that_count_as_empty_do_not_end_a_pause(): void {
		$this->pause();
		foreach ( [ [ '0 ', '0 ' ], [ '&', ' ' ], [ ' ', '0 ' ] ] as [ $name, $password ] ) {
			$got = wp_signon( [ 'user_login' => $name, 'user_password' => $password, 'remember' => false ] );
			self::assertInstanceOf( \WP_Error::class, $got, "'$name'" );
		}
		self::assertGreaterThan( 0, $this->row()['paused_at'] );
	}

	public function test_routes_are_recognised_in_any_spelling(): void {
		$this->enforce_actions();
		foreach ( [ '/WP/v2/users/me/application-passwords', "/wp/v2/users/me/application-passwords\n", '/Alastor/v1/session-guard/mode', '/ALASTOR/V1/settings/session_guard', '/WP/V2/plugins' ] as $route ) {
			$got = $this->rest( 'POST', $route, [ 'name' => 'x', 'part' => 'actions', 'mode' => 'off', 'slug' => 'nothing-here' ] );
			self::assertSame( [ 403, 'alastor_session_confirm' ], [ $got->get_status(), $got->get_data()['code'] ?? '' ], $route );
		}
		self::assertSame( 'enforce', Actions::mode() );
	}

	public function test_every_route_that_weakens_alastor_is_known_and_exists(): void {
		$routes = array_keys( rest_get_server()->get_routes( 'alastor/v1' ) );
		foreach ( [ 'tools/import', 'tools/reset/session_guard', 'geo/mode', 'networks/enabled', 'networks/rules', 'networks/rules/remove', 'passkeys/3/remove', 'login/accounts/3/reset', 'login/accounts/3/devices', 'firewall/mode', 'firewall/loader', 'firewall/rules/a', 'firewall/custom', 'firewall/custom/3', 'firewall/addresses', 'firewall/addresses/3', 'firewall/exceptions/3', 'firewall/bans/3', 'firewall/events/3/legit', 'incident/lockdown/off', 'fleet/link', 'fleet/link/rights', 'settings/geo/reset', 'settings/backup', 'settings/tripwires', 'settings/notifications', 'settings/channels', 'settings/logexport', 'hardening/xmlrpc/undo', 'switch/wordfence/import', 'logexport/targets', 'logexport/targets/3', 'logexport/targets/3/disable', 'logexport/targets/3/delete', 'approval/mode', 'approval/decide', 'settings/approval', 'updates/install', 'updates/use', 'updates/refuse', 'settings/rule_updates' ] as $path ) {
			self::assertSame( 'protection', Actions::of_rest( new WP_REST_Request( 'POST', "/alastor/v1/$path" ) ), $path );
			self::assertNotSame( [], array_filter( $routes, static fn( $r ) => preg_match( "@^$r$@i", "/alastor/v1/$path" ) ), $path );
		}
		foreach ( [ 'tools/import/preview', 'session-guard/confirm', 'session-guard/enforce', 'settings/reports', 'firewall/test', 'hardening/xmlrpc/apply', 'hardening/xmlrpc/undo/preview', 'switch/wordfence/import/preview', 'logexport/targets/3/test', 'logexport/targets/3/delete/preview' ] as $path ) {
			self::assertSame( '', Actions::of_rest( new WP_REST_Request( 'POST', "/alastor/v1/$path" ) ), $path );
		}
	}

	public function test_policy_text_names_the_cookie_while_sessions_are_watched(): void {
		$old = Settings::section( 'session_guard' );
		Settings::update( 'session_guard', [ 'mode' => 'watch', 'keep_days' => 41 ] );
		$on = \Alastor\Core\Privacy::policy_text();
		Settings::update( 'session_guard', [ 'mode' => 'off', 'actions_mode' => 'off' ] );
		$off = \Alastor\Core\Privacy::policy_text();
		Settings::update( 'session_guard', $old );
		self::assertStringContainsString( 'alastor_browser_', $on );
		self::assertStringContainsString( '41 days', $on );
		self::assertStringNotContainsString( 'alastor_browser_', $off );
	}

	public function test_link_to_a_backup_file_asks(): void {
		self::assertSame( 'backup', Actions::of_rest( new WP_REST_Request( 'POST', '/alastor/v1/backup/3/link' ) ) );
		self::assertSame( '', Actions::of_rest( new WP_REST_Request( 'GET', '/alastor/v1/backup/3' ) ) );
		self::assertCount( 1, preg_grep( '~^/alastor/v1/backup/.*/link$~', array_keys( rest_get_server()->get_routes() ) ) );
	}

	public function test_held_step_after_a_preview_goes_on_with_the_same_token(): void {
		$this->enforce_actions();
		$path  = '/alastor/v1/tools/reset/session_guard';
		$token = $this->rest( 'POST', $path . '/preview' )->get_data()['token'];
		self::assertSame( 'alastor_session_confirm', $this->rest( 'POST', $path, [ 'token' => $token ] )->get_data()['code'] );
		self::assertSame( 200, $this->rest( 'POST', '/alastor/v1/session-guard/confirm', [ 'answer' => self::PASS ] )->get_status() );
		self::assertSame( 200, $this->rest( 'POST', $path, [ 'token' => $token ] )->get_status() );
		self::assertSame( 'watch', Actions::mode() );
	}

	public function test_page_of_all_options_asks(): void {
		$this->enforce_actions();
		foreach ( [ [ 'option_page' => 'options' ], [], [ 'option_page' => ' options<b>' ] ] as $fields ) {
			$this->request( '/wp-admin/options.php', '', '', 'POST' );
			$GLOBALS['pagenow'] = 'options.php';
			$_POST              = $_REQUEST = $fields + [ 'action' => 'update', 'page_options' => 'Alastor_Settings' ];
			self::assertSame( 'html', $this->stopped( [ Actions::class, 'on_admin' ] )?->type );
		}
		$this->settings( [ 'mode' => 'off', 'actions_mode' => 'enforce', 'actions' => [ 'protection' ] ] );
		self::assertNotNull( $this->stopped( [ Actions::class, 'on_admin' ] ), 'Also when only ALASTOR is guarded' );
		$_POST = $_REQUEST = [ 'action' => 'update', 'option_page' => 'reading' ];
		self::assertNull( $this->stopped( [ Actions::class, 'on_admin' ] ) );
	}

	public function test_activation_through_the_update_page_asks_except_after_an_update(): void {
		require_once ABSPATH . 'wp-admin/includes/plugin.php'; // The update page has it. WordPress 6.5 does not load it here.
		$this->enforce_actions();
		$file = plugin_basename( ALASTOR_FILE );
		$this->request( '/wp-admin/update.php' );
		$_GET = $_REQUEST = [ 'action' => 'activate-plugin', 'plugin' => $file ];
		self::assertSame( 'plugins', Actions::of_admin( 'update.php' ) );
		apply_filters( 'upgrader_pre_install', true, [ 'plugin' => 'not/active.php' ] );
		self::assertSame( 'plugins', Actions::of_admin( 'update.php' ) );
		Actions::on_update( true, [ 'plugin' => $file ] );
		self::assertSame( '', Actions::of_admin( 'update.php' ) );
		$_GET['plugin'] = $_REQUEST['plugin'] = 'other/other.php';
		self::assertSame( 'plugins', Actions::of_admin( 'update.php' ) );
		delete_transient( 'alastor_session_updated_' . $this->admin->ID );
	}

	public function test_action_in_the_address_is_seen_behind_another_one_in_the_form(): void {
		$this->request( '/wp-admin/themes.php', '', '', 'POST' );
		$_GET  = [ 'action' => 'activate' ];
		$_POST = $_REQUEST = [ 'action' => 'nothing' ];
		self::assertSame( 'plugins', Actions::of_admin( 'themes.php' ) );
	}

	public function test_changes_by_other_code_are_held_where_they_are_stored(): void {
		$this->enforce_actions();
		self::assertNotNull( $this->stopped( fn() => WP_Application_Passwords::create_new_application_password( $this->admin->ID, [ 'name' => 'x' ] ) ) );
		self::assertSame( [], WP_Application_Passwords::get_user_application_passwords( $this->admin->ID ) );
		$theme = get_option( 'stylesheet' );
		self::assertNotNull( $this->stopped( static fn() => update_option( 'stylesheet', 'another-theme' ) ) );
		self::assertSame( $theme, get_option( 'stylesheet' ) );
		self::assertSame( 1, $this->log_count( 'held', 'app_access' ) );
	}

	public function test_more_power_for_somebody_who_has_some_is_giving_rights(): void {
		$this->other->add_cap( 'edit_users' ); // As a shop manager has.
		Actions::forget();
		$this->enforce_actions();
		$this->stopped( fn() => get_userdata( $this->other->ID )->set_role( 'administrator' ) );
		self::assertSame( 1, $this->log_count( 'held', 'admin' ) );
	}

	public function test_copied_login_cookie_with_the_same_browser_name_is_asked_without_network_data(): void {
		$was = self::signals( self::agent(), self::place( '', 0, '0a0b' ) );
		self::assertSame( 60, Score::of( self::start( $was, 1000 ), self::signals( self::agent(), self::place( '', 0, '0c0d' ), '' ), 2000 )['score'] );
		self::assertSame( 10, Score::of( self::start( $was, 1000 ), self::signals( self::agent(), self::place( '', 0, '0c0d' ) ), 2000 )['score'], 'The own phone in another network' );
	}

	public function test_confirmation_does_not_count_for_a_browser_without_the_mark(): void {
		$this->settings( [ 'mode' => 'enforce', 'actions_mode' => 'enforce' ] );
		$this->mark( 'a' );
		Guard::on_request();
		$this->age( 120 );
		Guard::on_request();
		Guard::confirmed( Guard::current() );
		self::assertTrue( Actions::may( 'admin' ) );
		unset( $_COOKIE[ Signals::cookie() ] );
		self::assertFalse( Actions::may( 'admin' ) );
		Guard::confirmed( Guard::current() ); // Somebody whose browser lost the cookie answers once and goes on.
		self::assertTrue( Actions::may( 'admin' ) );
	}

	public function test_forged_proxy_header_changes_nothing(): void {
		$this->settings( [ 'mode' => 'enforce' ] );
		$this->request( '/', self::agent(), '8.8.8.8' );
		Guard::on_request();
		$this->age( 120 );
		$this->request( '/', self::agent(), '1.1.1.1' );
		$_SERVER['HTTP_X_FORWARDED_FOR'] = '8.8.8.8';
		$now = Signals::now();
		self::assertContains( 'far', array_column( Score::of( [ 'mark_seen' => false ] + $this->row()['state'], [ 'place' => [ 'asn' => 0, 'country' => '', 'key' => 'n0101|' ] + $now['place'] ] + $now, time() )['reasons'], 'code' ) );
	}

	public function test_cost_of_a_request(): void {
		global $wpdb;
		Guard::on_request();
		$this->request( '/', self::agent() );
		Guard::on_request();
		$from = $wpdb->num_queries;
		Guard::on_request();
		self::assertSame( 1, $wpdb->num_queries - $from, 'Signed in: one row' );
		$_COOKIE = [];
		wp_set_current_user( 0 );
		$from = $wpdb->num_queries;
		Guard::on_request();
		self::assertSame( 0, $wpdb->num_queries - $from, 'Visitor' );
	}

	// Screen routes.

	public function test_asking_starts_only_after_the_preview(): void {
		self::assertSame( 400, $this->rest( 'PUT', '/alastor/v1/settings/session_guard', [ 'mode' => 'enforce' ] )->get_status() );
		$shown = $this->rest( 'POST', '/alastor/v1/session-guard/enforce/preview', [ 'part' => 'sessions' ] )->get_data();
		self::assertNotEmpty( $shown['preview']['changes'] );
		self::assertSame( 200, $this->rest( 'POST', '/alastor/v1/session-guard/enforce', [ 'part' => 'sessions', 'token' => $shown['token'] ] )->get_status() );
		self::assertSame( [ 'enforce', 'watch' ], [ Settings::get( 'session_guard.mode' ), Settings::get( 'session_guard.actions_mode' ) ] );
		self::assertSame( 200, $this->rest( 'POST', '/alastor/v1/session-guard/mode', [ 'part' => 'sessions', 'mode' => 'watch' ] )->get_status() );
		self::assertSame( 'watch', Settings::get( 'session_guard.mode' ) );
	}

	public function test_list_shows_living_sessions_without_secrets(): void {
		Guard::on_request();
		$all  = $this->rest( 'GET', '/alastor/v1/session-guard/sessions' )->get_data();
		$mine = array_values( array_filter( $all['items'], fn( $r ) => $r['user'] === $this->admin->user_login ) );
		self::assertCount( 1, $mine );
		self::assertTrue( $mine[0]['current'] );
		self::assertSame( 'Chrome on Windows', $mine[0]['browser'] );
		self::assertStringNotContainsString( $this->token, (string) wp_json_encode( $all ) );
		self::assertStringNotContainsString( hash( 'sha256', $this->token ), (string) wp_json_encode( $all ) );

		\WP_Session_Tokens::get_instance( $this->admin->ID )->destroy( $this->token );
		$all = $this->rest( 'GET', '/alastor/v1/session-guard/sessions' )->get_data();
		self::assertSame( [], array_filter( $all['items'], fn( $r ) => $r['user'] === $this->admin->user_login ) );
	}

	public function test_administrator_can_end_or_release_a_session(): void {
		$this->pause();
		$id    = $this->row()['id'];
		$shown = $this->rest( 'POST', '/alastor/v1/session-guard/release/preview', [ 'session' => $id ] )->get_data();
		self::assertSame( 200, $this->rest( 'POST', '/alastor/v1/session-guard/release', [ 'session' => $id, 'token' => $shown['token'] ] )->get_status() );
		self::assertSame( 0, $this->row()['paused_at'] );
		$shown = $this->rest( 'POST', '/alastor/v1/session-guard/sessions/end/preview', [ 'session' => $id ] )->get_data();
		self::assertSame( 200, $this->rest( 'POST', '/alastor/v1/session-guard/sessions/end', [ 'session' => $id, 'token' => $shown['token'] ] )->get_status() );
		self::assertFalse( \WP_Session_Tokens::get_instance( $this->admin->ID )->verify( $this->token ) );
	}

	public function test_record_and_clean_up(): void {
		global $wpdb;
		$this->pause();
		$got = $this->rest( 'GET', '/alastor/v1/session-guard/log', [] )->get_data();
		$row = array_values( array_filter( $got['items'], fn( $r ) => $r['user_id'] === $this->admin->ID && 'asked' === $r['outcome'] ) )[0];
		self::assertNotEmpty( $row['reasons'][0]['text'] );
		self::assertArrayNotHasKey( 'same', $row );
		$wpdb->update( Db::table( 'session_log' ), [ 'last_at' => time() - 40 * DAY_IN_SECONDS ], [ 'user_id' => $this->admin->ID ] );
		Store::prune( 30 );
		self::assertSame( 0, $this->log_count( 'asked' ) );
	}

	public function test_overview_privacy_and_routes_need_the_right(): void {
		$module = \Alastor\Core\Plugin::module( 'session_guard' );
		self::assertNotNull( $module );
		self::assertArrayHasKey( 'state', $module->overview() );
		self::assertCount( 3, $module->privacy() );
		$this->sign_in( $this->other );
		self::assertSame( 403, $this->rest( 'GET', '/alastor/v1/session-guard' )->get_status() );
	}
}
