<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 *
 * Jetpack itself is not installed here. A stand-in for its connection class says what the signature check
 * of Jetpack would say, so these tests cover what ALASTOR makes of the answer.
 */

namespace Automattic\Jetpack\Connection {
	if ( ! class_exists( Manager::class, false ) ) {
		class Manager {
			public const STAND_IN = true;
			public static mixed $answer    = false;
			public static bool $connected  = false;
			public static int $asked       = 0;
			public function verify_xml_rpc_signature(): mixed {
				++self::$asked;
				if ( self::$answer instanceof \Throwable ) {
					throw self::$answer;
				}
				return self::$answer;
			}
			public function is_connected(): bool {
				return self::$connected;
			}
		}
	}
}

namespace Automattic\Jetpack\Connection {
	if ( ! class_exists( SSO::class, false ) ) {
		class SSO {}
	}
}

namespace Automattic\Jetpack\Connection\SSO {
	if ( ! class_exists( Helpers::class, false ) ) {
		class Helpers {
			public static bool $two    = false;
			public static bool $hidden = false;
			public static function is_two_step_required(): bool {
				return self::$two;
			}
			public static function should_hide_login_form(): bool {
				return self::$hidden;
			}
		}
	}
}

namespace {

	use Automattic\Jetpack\Connection\Manager;
	use Alastor\Core\Http;
	use Alastor\Core\Ip;
	use Alastor\Core\Jetpack;
	use Alastor\Core\Settings;
	use Alastor\Firewall\Bans;
	use Alastor\Firewall\Controls;
	use Alastor\Firewall\Guard;
	use Alastor\Firewall\Lists;
	use Alastor\Firewall\Request;
	use Alastor\Hardening\Fixes;
	use PHPUnit\Framework\Attributes\DataProvider;
	use PHPUnit\Framework\TestCase;

	require_once __DIR__ . '/UndoesEverything.php';

	final class JetpackTest extends TestCase {

		use UndoesEverything;

		private const RANGES = [ '9.9.64.0/18', '8.8.4.4/32' ];
		private const INSIDE = '9.9.100.7';
		private const OTHER  = '8.8.4.78';

		private array $server;
		private array $get;

		protected function setUp(): void {
			if ( ! defined( Manager::class . '::STAND_IN' ) ) {
				$this->markTestSkipped( 'The real Jetpack is active on this site.' );
			}
			$this->server = $_SERVER;
			$this->get    = $_GET;
			$this->begin();
			delete_option( 'alastor_fw_proxy' );
			Manager::$answer    = false;
			Manager::$connected = false;
			Manager::$asked     = 0;
			update_option( 'alastor_jetpack_ranges', [ 'list' => self::RANGES, 'at' => time(), 'tried' => time() ], false );
			$this->reset();
		}

		protected function tearDown(): void {
			$this->undo();
			if ( ! isset( $this->server ) ) {
				return; // Skipped.
			}
			$_SERVER            = $this->server;
			$_GET               = $this->get;
			Manager::$answer    = false;
			Manager::$connected = false;
			$this->reset();
		}

		private function reset(): void {
			Jetpack::forget();
			foreach ( [ 'trust' => null, 'user' => 0, 'request' => null, 'done' => false ] as $name => $value ) {
				( new ReflectionProperty( Guard::class, $name ) )->setValue( null, $value );
			}
		}

		private function request( array $query, string $ip = self::OTHER ): Request {
			$_GET                    = $query;
			$_SERVER['REMOTE_ADDR']  = $ip;
			$_SERVER['REQUEST_URI']  = '/xmlrpc.php?' . http_build_query( $query );
			$_SERVER['SCRIPT_NAME']  = '/xmlrpc.php';
			$_SERVER['QUERY_STRING'] = http_build_query( $query );
			$this->reset();
			return Request::current();
		}

		private const SIGNED = [ 'for' => 'jetpack', 'token' => 'abc:1:0', 'timestamp' => '1', 'nonce' => 'n', 'body-hash' => '', 'signature' => 'c2ln' ];

		public function test_a_signature_jetpack_accepts_is_trusted(): void {
			Manager::$answer = [ 'type' => 'blog', 'token_key' => 'x', 'user_id' => 0 ];
			$this->request( self::SIGNED );
			self::assertSame( [ 'type' => 'blog', 'user_id' => 0 ], Jetpack::signed() );
			Jetpack::signed();
			self::assertSame( 1, Manager::$asked, 'One request asks once.' );
			self::assertTrue( apply_filters( 'alastor_ip_allowlisted', false, self::OTHER ), 'Country rules and address lists let it pass.' );
		}

		public static function forged(): array {
			$own = [ 'HTTP_USER_AGENT' => 'Jetpack by WordPress.com', 'HTTP_X_JETPACK_SIGNATURE' => 'yes', 'HTTP_AUTHORIZATION' => 'X_JETPACK token="abc:1:0" signature="c2ln"' ];
			return [
				'browser name and headers only'   => [ [], $own, [ 'type' => 'blog' ] ],
				'jetpack in the address only'     => [ [ 'for' => 'jetpack' ], $own, [ 'type' => 'blog' ] ],
				'token without signature'         => [ [ 'for' => 'jetpack', 'token' => 'abc:1:0' ], $own, [ 'type' => 'blog' ] ],
				'empty signature'                 => [ [ 'signature' => '' ] + self::SIGNED, $own, [ 'type' => 'blog' ] ],
				'signature as a list'             => [ [ 'signature' => [ 'x' ] ] + self::SIGNED, $own, [ 'type' => 'blog' ] ],
				'signature Jetpack refuses'       => [ self::SIGNED, $own, false ],
				'answer is an error'              => [ self::SIGNED, $own, new WP_Error( 'x', 'x' ) ],
				'check breaks'                    => [ self::SIGNED, $own, new RuntimeException( 'x' ) ],
				'answer without a type'           => [ self::SIGNED, $own, [ 'user_id' => 1 ] ],
				'person without a number'         => [ self::SIGNED, $own, [ 'type' => 'user', 'user_id' => 0 ] ],
				'answer is just true'             => [ self::SIGNED, $own, true ],
			];
		}

		#[DataProvider( 'forged' )]
		public function test_a_forged_request_gets_no_trust( array $query, array $server, mixed $answer ): void {
			Manager::$answer = $answer;
			$_SERVER         = $server + $_SERVER;
			$this->request( $query );
			self::assertNull( Jetpack::signed() );
			self::assertSame( '', Guard::trust() );
			self::assertFalse( apply_filters( 'alastor_ip_allowlisted', false, self::OTHER ) );
			self::assertTrue( Bans::add( self::OTHER, 'test', 60 ), 'It can still be banned.' );
		}

		/** Runs the real check of a request. Only one that is not refused comes back. */
		private function check(): void {
			( new ReflectionMethod( Guard::class, 'check' ) )->invoke( null );
		}

		public function test_a_signed_call_passes_ban_block_list_and_a_closed_door(): void {
			Settings::update( 'firewall', [ 'mode' => 'block', 'xmlrpc' => 'off', 'bans' => true ] );
			Bans::add( self::OTHER, 'test', 600, '', 'manual' );
			Lists::add( 'block', self::OTHER, 'test', 1 );
			Manager::$answer = [ 'type' => 'blog', 'user_id' => 0 ];
			$this->request( self::SIGNED );
			$this->check();
			self::assertSame( 'admin', Guard::trust() );
			self::assertNull( Controls::rest_users( null, rest_get_server(), new WP_REST_Request( 'GET', '/wp/v2/users' ) ) );
		}

		public function test_a_person_who_works_through_jetpack_keeps_only_the_own_rights(): void {
			$id = wp_insert_user( [ 'user_login' => 'jp_sub_' . wp_generate_password( 6, false ), 'user_pass' => wp_generate_password(), 'role' => 'subscriber' ] );
			try {
				Manager::$answer = [ 'type' => 'user', 'user_id' => $id ];
				$this->request( self::SIGNED );
				self::assertSame( '', Guard::trust(), 'A subscriber is checked like a visitor.' );
				( new WP_User( $id ) )->set_role( 'administrator' );
				$this->reset();
				self::assertSame( [ 'type' => 'user', 'user_id' => $id ], Jetpack::signed() );
			} finally {
				require_once ABSPATH . 'wp-admin/includes/user.php';
				wp_delete_user( $id );
			}
		}

		public function test_automatic_bans_leave_the_ranges_alone_while_connected(): void {
			$this->request( [] );
			self::assertTrue( Bans::add( self::INSIDE, 'test', 60 ), 'Without a connection the range means nothing.' );
			Bans::lift( self::INSIDE );
			Manager::$connected = true;
			self::assertFalse( Bans::add( self::INSIDE, 'test', 60 ) );
			self::assertTrue( Bans::add( self::OTHER, 'test', 60 ), 'Others are banned as before.' );
			self::assertTrue( Bans::add( self::INSIDE, 'test', 60, '', 'manual' ), 'The owner may still do it by hand.' );
		}

		public function test_without_the_list_no_automatic_ban_is_made_while_connected(): void {
			update_option( 'alastor_jetpack_ranges', [ 'tried' => time() ], false );
			Manager::$connected = true;
			$this->request( [] );
			self::assertFalse( Bans::add( self::OTHER, 'test', 60 ) );
		}

		public function test_the_list_is_taken_only_when_it_is_plausible(): void {
			self::assertSame( self::RANGES, Jetpack::clean( self::RANGES ) );
			foreach ( [ null, 'x', [], [ '0.0.0.0/0' ], [ '8.0.0.0/8' ], [ '10.0.0.0/16' ], [ '9.9.64.0/18', 'x' ], [ [ '9.9.64.0/18' ] ], array_fill( 0, 201, '9.9.64.0/18' ), [ '9.9.64.0/18', '2a04::/32' ], array_map( static fn( $i ) => "8.$i.0.0/16", range( 1, 5 ) ) ] as $bad ) {
				self::assertSame( [], Jetpack::clean( $bad ) );
			}
		}

		public function test_the_list_is_needed_only_while_something_bans(): void {
			$off = [ 'names_ban' => false, 'file_ban' => false, 'setting_ban' => false ];
			Settings::update( 'tripwires', $off );
			Settings::update( 'firewall', [ 'mode' => 'monitor', 'bans' => true ] );
			Manager::$connected = true;
			self::assertFalse( Jetpack::needs_ranges() );
			Settings::update( 'firewall', [ 'mode' => 'block' ] );
			self::assertTrue( Jetpack::needs_ranges() );
			delete_option( 'alastor_jetpack_ranges' );
			self::assertContains( 'Automatic bans are paused', array_column( ( new \Alastor\Firewall\Module() )->overview()['next'], 'title' ), 'The owner is told.' );
			Manager::$connected = false;
			self::assertFalse( Jetpack::needs_ranges() );
		}

		public function test_a_bad_download_keeps_the_old_list(): void {
			$answer = '["0.0.0.0/0"]';
			$fake   = static function ( $pre, $args, $url ) use ( &$answer ) {
				return str_contains( $url, 'ips-v4.json' ) ? [ 'headers' => [ 'content-type' => 'application/json' ], 'body' => $answer, 'response' => [ 'code' => 200, 'message' => 'OK' ], 'cookies' => [], 'filename' => null ] : $pre;
			};
			$old            = Http::$resolver;
			Http::$resolver = static fn() => [ '192.0.66.1' ];
			add_filter( 'pre_http_request', $fake, 10, 3 );
			try {
				update_option( 'alastor_jetpack_ranges', [ 'list' => self::RANGES, 'tried' => 0 ], false );
				self::assertSame( self::RANGES, Jetpack::refresh() );
				$answer = '["9.10.108.0/22"]';
				update_option( 'alastor_jetpack_ranges', [ 'list' => self::RANGES, 'tried' => 0 ], false );
				self::assertSame( [ '9.10.108.0/22' ], Jetpack::refresh() );
			} finally {
				remove_filter( 'pre_http_request', $fake, 10 );
				Http::$resolver = $old;
			}
		}

		public function test_closing_xmlrpc_is_refused_while_connected(): void {
			Settings::update( 'firewall', [ 'xmlrpc' => 'allow' ] );
			Settings::update( 'hardening', [ 'xmlrpc' => false ] );
			Manager::$connected = true;
			foreach ( [ [ 'firewall', 'off' ], [ 'hardening', true ] ] as [ $section, $value ] ) {
				try {
					Settings::update( $section, [ 'xmlrpc' => $value ] );
					self::fail( "$section closed XML-RPC." );
				} catch ( InvalidArgumentException $e ) {
					self::assertStringContainsString( 'Jetpack', $e->getMessage() );
				}
			}
			self::assertSame( 'limited', Settings::update( 'firewall', [ 'xmlrpc' => 'limited' ] )['xmlrpc'] );
			$no = Fixes::preview( 'xmlrpc', false );
			self::assertSame( 'alastor_jetpack', $no->get_error_code() );
			Manager::$connected = false;
			self::assertSame( 'off', Settings::update( 'firewall', [ 'xmlrpc' => 'off' ] )['xmlrpc'] );
			Manager::$connected = true;
			self::assertSame( 'off', Settings::update( 'firewall', [ 'bans' => true ] )['xmlrpc'], 'Other settings can be saved after Jetpack was connected later.' );
		}

		public function test_the_second_step_counts_only_when_no_password_gets_in_without_it(): void {
			$id = (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0];
			update_user_meta( $id, 'wpcom_user_id', '77' );
			Settings::update( 'login', [ 'xmlrpc' => 'app_only' ] );
			$sso = \Automattic\Jetpack\Connection\SSO\Helpers::class;
			try {
				$sso::$two = true;
				self::assertFalse( Jetpack::two_step( $id ), 'The normal form still takes the password alone.' );
				$sso::$hidden = true;
				self::assertTrue( Jetpack::two_step( $id ) );
				Settings::update( 'login', [ 'xmlrpc' => 'allow' ] );
				self::assertFalse( Jetpack::two_step( $id ), 'So does XML-RPC.' );
				Settings::update( 'login', [ 'xmlrpc' => 'app_only' ] );
				delete_user_meta( $id, 'wpcom_user_id' );
				self::assertFalse( Jetpack::two_step( $id ), 'An account without WordPress.com.' );
				update_user_meta( $id, 'wpcom_user_id', '77' );
				self::assertTrue( Jetpack::two_step( $id ) );
				class_alias( self::class, 'WooCommerce' ); // Its own sign-in form takes the password alone. No other test here asks for a yes.
				self::assertFalse( Jetpack::two_step( $id ) );
			} finally {
				$sso::$two    = false;
				$sso::$hidden = false;
			}
		}

		public function test_a_sign_in_that_wordpress_com_secures_counts_as_two_steps(): void {
			self::assertFalse( Jetpack::two_step( 1 ) );
			$yes = static fn() => true;
			add_filter( 'alastor_host_two_step', $yes );
			self::assertTrue( Jetpack::two_step( 1 ) );
			$admins = ( new ReflectionMethod( \Alastor\Login\Module::class, 'admins' ) )->invoke( null );
			\Alastor\Login\Module::review();
			self::assertNotEmpty( $admins );
			self::assertSame( 0, (int) \Alastor\Core\Findings::query( [ 'module' => 'login', 'type' => 'single_step_admin', 'status' => 'open' ] )['total'] );
			remove_filter( 'alastor_host_two_step', $yes );
			\Alastor\Login\Module::review();
		}
	}
}
