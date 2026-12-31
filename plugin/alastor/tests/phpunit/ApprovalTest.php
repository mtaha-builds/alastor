<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Approval\{Holds, Module, PersonalData};
use Alastor\Core\{Audit, Settings};
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/SignsIn.php';

/** The owner approves new accounts. */
final class ApprovalTest extends TestCase {

	use SignsIn;

	private static mixed $open;

	public static function setUpBeforeClass(): void {
		self::open_lab();
		self::$open = get_option( 'users_can_register' );
		update_option( 'users_can_register', 1 );
	}

	public static function tearDownAfterClass(): void {
		update_option( 'users_can_register', self::$open );
		self::close_lab();
	}

	protected function setUp(): void {
		$this->new_visitor();
		wp_set_current_user( 0 );
		$GLOBALS['alastor_test_mail'] = [];
		self::section( 'approval', [ 'mode' => 'on' ] );
		has_action( 'user_register', [ Holds::class, 'created' ] ) || Holds::hooks();
		Holds::$cli = true;
	}

	protected function tearDown(): void {
		Holds::$cli = false;
	}

	public function test_off_at_the_start_and_only_accounts_of_visitors_wait(): void {
		$this->assertSame( 'off', ( new Module() )->defaults()['mode'] );
		$visitor = $this->user( 'subscriber' );
		$this->assertSame( 'waiting', Holds::state( $visitor->ID )[0] );
		$this->assertTrue( Holds::holds( $visitor->ID ) );
		wp_set_current_user( self::admin() );
		$this->assertSame( '', Holds::state( $this->user( 'subscriber' )->ID )[0], 'Made by an administrator.' );
		wp_set_current_user( 0 );
		Holds::$cli = false;
		$this->assertSame( '', Holds::state( $this->user( 'subscriber' )->ID )[0], 'Made on the command line.' );
		self::section( 'approval', [ 'mode' => 'off' ] );
		$this->assertFalse( Holds::holds( $visitor->ID ), 'Switched off, nobody waits.' );
	}

	public function test_a_buyer_never_waits(): void {
		$shop = function (): string {
			apply_filters( 'woocommerce_new_customer_data', [] );
			return Holds::state( $this->user( 'subscriber' )->ID )[0];
		};
		$this->assertSame( '', $shop(), 'Shop accounts are left out at the start.' );
		self::section( 'approval', [ 'mode' => 'on', 'shop' => true ] );
		$this->assertSame( 'waiting', $shop() );
		$this->assertFalse( apply_filters( 'woocommerce_registration_auth_new_customer', true, end( self::$made ) ), 'The shop does not sign it in.' );
		do_action( 'woocommerce_before_checkout_process' );
		$this->assertSame( '', $shop(), 'During a purchase.' );
		unset( $GLOBALS['wp_actions']['woocommerce_before_checkout_process'] );
	}

	public function test_the_only_administrator_is_never_held_back(): void {
		$admin = $this->user( 'administrator' );
		$this->assertTrue( Holds::holds( $admin->ID ), 'Another administrator can decide.' );
		$others = get_users( [ 'role' => 'administrator', 'exclude' => [ $admin->ID ], 'fields' => 'ID' ] );
		foreach ( $others as $id ) {
			update_user_meta( (int) $id, Holds::META, 'waiting:1' );
		}
		$this->assertFalse( Holds::holds( $admin->ID ) );
		$this->assertFalse( Holds::holds( (int) $others[0] ), 'Nobody would be left.' );
		foreach ( $others as $id ) {
			delete_user_meta( (int) $id, Holds::META );
		}
	}

	public function test_routes_decide_and_need_the_right(): void {
		do_action( 'rest_api_init', rest_get_server() );
		[ $a, $b, $c ] = [ $this->user( 'subscriber' ), $this->user( 'subscriber' ), $this->user( 'author' ) ];
		wp_set_current_user( $this->user( 'editor' )->ID );
		$this->assertSame( 403, $this->call( 'GET', '/approval/accounts' )->get_status() );
		$this->assertSame( 403, $this->call( 'POST', '/approval/decide', [ 'ids' => [ $a->ID ], 'do' => 'approve' ] )->get_status() );
		wp_set_current_user( self::admin() );
		$this->assertContains( $a->user_login, array_column( $this->call( 'GET', '/approval/accounts' )->get_data()['items'], 'login' ) );
		$this->assertSame( 200, $this->call( 'POST', '/approval/decide', [ 'ids' => [ $a->ID ], 'do' => 'approve' ] )->get_status() );
		$this->assertFalse( Holds::holds( $a->ID ) );
		$this->assertSame( [ $a->user_email ], array_values( array_filter( array_column( $GLOBALS['alastor_test_mail'], 'to' ), static fn( $t ) => $t === $a->user_email ) ) );
		$this->assertSame( 409, $this->call( 'POST', '/approval/decide', [ 'ids' => [ $a->ID ], 'do' => 'refuse' ] )->get_status(), 'An approved account is not in this list any more.' );
		$this->assertSame( 200, $this->call( 'POST', '/approval/decide', [ 'ids' => [ $b->ID, $c->ID ], 'do' => 'refuse' ] )->get_status() );
		$this->assertSame( 'refused', Holds::state( $b->ID )[0] );
		$this->assertGreaterThan( 0, Audit::query( [ 'action' => 'user.refused', 'object' => $b->user_login ] )['total'] );

		// Deleting needs the confirmation, and spares accounts with content, approved ones and administrators.
		$post = wp_insert_post( [ 'post_title' => 'alp', 'post_author' => $c->ID, 'post_status' => 'draft' ] );
		$args = [ 'ids' => [ $a->ID, $b->ID, $c->ID, self::admin() ] ];
		$this->assertNotSame( 200, $this->call( 'POST', '/approval/delete', $args )->get_status() );
		$ask = $this->call( 'POST', '/approval/delete/preview', $args )->get_data();
		$this->assertSame( [ $b->user_login ], $ask['preview']['changes'] );
		$this->assertCount( 3, $ask['preview']['warnings'] );
		$this->assertSame( 200, $this->call( 'POST', '/approval/delete', $args + [ 'token' => $ask['token'] ] )->get_status() );
		$this->assertFalse( get_userdata( $b->ID ) );
		$this->assertNotFalse( get_userdata( $a->ID ) );
		$this->assertNotFalse( get_userdata( $c->ID ) );
		wp_delete_post( $post, true );
	}

	public function test_switching_needs_a_confirmation_and_tells_who_gets_in(): void {
		do_action( 'rest_api_init', rest_get_server() );
		$this->user( 'subscriber' );
		wp_set_current_user( self::admin() );
		$this->assertNotSame( 200, $this->call( 'POST', '/approval/mode', [ 'mode' => 'off' ] )->get_status() );
		$ask = $this->call( 'POST', '/approval/mode/preview', [ 'mode' => 'off' ] )->get_data();
		$this->assertStringContainsString( 'can log in too', $ask['preview']['changes'][0] );
		$this->assertSame( 200, $this->call( 'POST', '/approval/mode', [ 'mode' => 'off', 'token' => $ask['token'] ] )->get_status() );
		$this->assertSame( 'off', Settings::get( 'approval.mode' ) );
	}

	public function test_export_and_erase(): void {
		$user = $this->user( 'subscriber' );
		$this->assertCount( 1, PersonalData::export( $user->user_email )['data'] );
		$this->assertTrue( PersonalData::erase( $user->user_email )['items_retained'] );
		$this->assertTrue( Holds::holds( $user->ID ), 'Erasing opens no door.' );
		$this->assertSame( [], PersonalData::export( 'nobody@example.test' )['data'] );
	}

	/* ---- Over HTTP ---- */

	public function test_http_register_wait_approve_sign_in(): void {
		$name = 'alp' . strtolower( wp_generate_password( 8, false ) );
		$this->assertStringContainsString( 'checks new accounts', $this->http( 'wp-login.php?action=register' )[1] );
		[ $status ] = $this->http( 'wp-login.php?action=register', [ 'user_login' => $name, 'user_email' => $name . '@example.test' ] );
		$this->assertSame( 302, $status );
		$this->assertStringContainsString( 'after an administrator has approved', $this->http( 'wp-login.php?checkemail=registered' )[1] );
		$user = get_user_by( 'login', $name );
		$this->assertInstanceOf( WP_User::class, $user );
		self::$made[] = $user->ID;
		$this->assertSame( 'waiting', Holds::state( $user->ID )[0] );
		$this->assertStringContainsString( 'action=rp', $this->mail( $user->user_email )[0][2], 'The message of WordPress with the link for the password still comes.' );
		wp_set_password( self::$pass, $user->ID );

		$this->assertStringNotContainsString( 'waits for approval', $this->login( $name, 'wrong' )[1], 'Only the right password gets the answer.' );
		$this->assertStringContainsString( 'waits for approval', $this->login( $name )[1] );
		$this->assertFalse( $this->signed_in() );

		// A session made by other code opens nothing, and neither does an application password.
		$token = WP_Session_Tokens::get_instance( $user->ID )->create( time() + 900 );
		$this->jar = [ LOGGED_IN_COOKIE => rawurlencode( wp_generate_auth_cookie( $user->ID, time() + 900, 'logged_in', $token ) ), AUTH_COOKIE => rawurlencode( wp_generate_auth_cookie( $user->ID, time() + 900, 'auth', $token ) ) ];
		[ $status, $body ] = $this->http( admin_url( 'profile.php' ) );
		$this->assertSame( 403, $status );
		$this->assertStringNotContainsString( $user->user_email, $body );
		add_filter( 'wp_is_application_passwords_available', '__return_true' );
		$app  = WP_Application_Passwords::create_new_application_password( $user->ID, [ 'name' => 'alp' ] )[0];
		$auth = [ 'Authorization' => 'Basic ' . base64_encode( "$name:$app" ) ];
		$this->jar = [];
		$this->assertContains( $this->http( rest_url( 'wp/v2/users/me' ), null, $auth )[0], [ 401, 403 ] );

		Holds::approve( $user );
		$this->assertSame( 200, $this->http( rest_url( 'wp/v2/users/me' ), null, $auth )[0] );
		$this->login( $name );
		$this->assertTrue( $this->signed_in() );
		$this->assertSame( 200, $this->http( admin_url( 'profile.php' ) )[0] );
	}

	public function test_visitors_wait_also_where_no_other_administrator_can_be_found(): void {
		$others = get_users( [ 'role' => 'administrator', 'fields' => 'ID' ] );
		foreach ( $others as $id ) {
			update_user_meta( (int) $id, Holds::META, 'waiting:1' );
		}
		$state = Holds::state( $this->user( 'subscriber' )->ID )[0];
		foreach ( $others as $id ) {
			delete_user_meta( (int) $id, Holds::META );
		}
		$this->assertSame( 'waiting', $state );
	}
}
