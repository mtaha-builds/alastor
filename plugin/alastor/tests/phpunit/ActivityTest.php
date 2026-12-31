<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Activity\{Chain, CheckJob, Labels, Recorder};
use Alastor\Core\{Audit, Db, Findings, Jobs, Settings};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

final class ActivityTest extends TestCase {

	use OwnTables;

	private static int $admin;
	private int $mark;

	public static function setUpBeforeClass(): void {
		self::$admin  = (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0];
		self::own_tables_on();
		foreach ( [ 1, 2, 3 ] as $n ) {
			Audit::log( 'test.first', "first $n", 'success' );
		}
	}

	public static function tearDownAfterClass(): void {
		self::own_tables_off();
	}

	protected function setUp(): void {
		global $wpdb;
		wp_set_current_user( self::$admin );
		$this->mark = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'events' ) );
		Recorder::reset();
	}

	protected function tearDown(): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'events' ) . ' WHERE id > %d', $this->mark ) );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'jobs' ) . " WHERE type = 'activity.check'" );
	}

	private function logged(): array {
		return array_values( array_filter( Audit::query( [ 'per_page' => 50 ] )['items'], fn( $e ) => $e['id'] > $this->mark ) );
	}

	private function check(): array {
		$id = Jobs::dispatch( CheckJob::TYPE );
		$this->assertIsInt( $id );
		return Jobs::run_to_end( $id, 60 )->summary;
	}

	private function assertIntact( array $sum ): void {
		$this->assertFalse( $sum['broken'], $sum['text'] . ' ' . wp_json_encode( [ $sum['changed'], $sum['missing'] ] ) );
	}

	private function call( string $method, string $path, array $args = [] ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		'GET' === $method ? $q->set_query_params( $args ) : $q->set_body_params( $args );
		return rest_do_request( $q );
	}

	public function test_records_users_roles_and_removal(): void {
		$id = wp_insert_user( [ 'user_login' => 'alastor_act_test', 'user_pass' => wp_generate_password(), 'user_email' => 'alastor-act@example.org', 'role' => 'subscriber' ] );
		$this->assertIsInt( $id );
		( new WP_User( $id ) )->set_role( 'administrator' );
		wp_update_user( [ 'ID' => $id, 'user_email' => 'alastor-act2@example.org' ] );
		( new WP_User( $id ) )->add_role( 'editor' );
		Recorder::write_roles();
		require_once ABSPATH . 'wp-admin/includes/user.php';
		wp_delete_user( $id );
		$got = array_column( $this->logged(), 'action' );
		foreach ( [ 'user.created', 'user.role_changed', 'user.admin_created', 'user.updated', 'user.deleted' ] as $want ) {
			$this->assertContains( $want, $got );
		}
		$this->assertSame( 2, count( array_keys( $got, 'user.role_changed', true ) ), 'creating an account is not a role change' );
	}

	public function test_records_content_options_and_logins_once(): void {
		$post = wp_insert_post( [ 'post_title' => 'Alastor activity test', 'post_status' => 'publish', 'post_content' => 'a' ] );
		wp_update_post( [ 'ID' => $post, 'post_content' => 'b' ] );
		wp_delete_post( $post, true );
		$old = get_option( 'blogdescription' );
		update_option( 'blogdescription', 'Alastor test ' . time() );
		update_option( 'blogdescription', $old );
		do_action( 'wp_login_failed', 'alastor-nobody', new WP_Error( 'invalid_username', 'x' ) );
		do_action( 'wp_login_failed', 'alastor-nobody', new WP_Error( 'invalid_username', 'x' ) );
		$got = array_column( $this->logged(), 'action' );
		foreach ( [ 'content.published', 'content.updated', 'content.deleted', 'option.updated', 'login.failed' ] as $want ) {
			$this->assertContains( $want, $got );
		}
		$this->assertCount( 1, array_keys( $got, 'login.failed', true ) );
	}

	public function test_typed_names_and_secret_settings_are_not_stored(): void {
		$last = static fn() => \Alastor\Core\Audit::query( [ 'per_page' => 1 ] )['items'][0];
		do_action( 'wp_login_failed', 'my-real-password', new WP_Error( 'invalid_username', 'x' ) );
		$this->assertSame( [ 'login.failed', 'my…' ], [ $last()['action'], $last()['object'] ] );
		$n = $last()['id'];
		Recorder::reset();
		foreach ( [ 'alastor_locked', 'alastor_wait' ] as $code ) {
			do_action( 'wp_login_failed', 'my-real-password', new WP_Error( $code, 'x' ) );
		}
		$this->assertSame( $n, $last()['id'], 'A refused attempt has no line of its own.' );

		$extra = static function ( $all ) {
			$all                              = (array) $all;
			$all['activity']['extra_options'] = [ 'shop_api_key', 'shop_options' ];
			return $all;
		};
		add_filter( 'option_alastor_settings', $extra );
		add_filter( 'default_option_alastor_settings', $extra ); // A new site has no saved settings yet.
		Recorder::option( 'shop_api_key', 'old-value-1', 'new-value-2' );
		$key = (array) $last()['context'];
		Recorder::option( 'shop_options', [ 'color' => 'red', 'smtp_password' => 'hush-1' ], [ 'color' => 'blue', 'smtp_password' => 'hush-2' ] );
		$list = (array) $last()['context'];
		remove_filter( 'option_alastor_settings', $extra );
		remove_filter( 'default_option_alastor_settings', $extra );
		$this->assertSame( [ '[redacted]', '[redacted]' ], [ $key['from'], $key['to'] ] );
		$this->assertStringContainsString( 'blue', $list['to'] );
		$this->assertStringNotContainsString( 'hush', $list['from'] . $list['to'] );
	}

	public function test_what_was_done_to_an_account_is_exported_and_erased_too(): void {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/user.php';
		wp_delete_user( (int) username_exists( 'alastor_about_test' ) );
		$id = wp_insert_user( [ 'user_login' => 'alastor_about_test', 'user_pass' => wp_generate_password(), 'user_email' => 'alastor-about@example.org', 'role' => 'subscriber' ] );
		Audit::log( 'user.role_changed', 'alastor_about_test', 'success', [ 'user_id' => $id, 'to' => 'editor' ] );
		$other = (int) $wpdb->insert_id;
		Audit::log( 'recovery.used', 'user:' . $id, 'success' );
		Audit::log( 'plugin.activated', 'alastor_about_test', 'success' );
		$plugin = (int) $wpdb->insert_id;
		Chain::restart();
		$data = \Alastor\Core\Privacy::export( 'alastor-about@example.org' );
		$this->assertStringContainsString( 'user.role_changed', (string) wp_json_encode( $data ) );
		$this->assertStringContainsString( 'of another user', (string) wp_json_encode( $data ) );
		$done = Chain::erase( 'alastor-about@example.org' );
		$this->assertTrue( $done['items_removed'] );
		$this->assertTrue( $done['items_retained'], 'It says that other records stay.' );
		$this->assertNotSame( '', $done['messages'][0] );
		$this->assertTrue( $done['done'] );
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'events' ) . ' WHERE id = %d', $other ), ARRAY_A );
		$this->assertSame( '[erased]', $row['object'] );
		$this->assertSame( (string) self::$admin, (string) $row['actor_id'], 'Who changed the account stays.' );
		$this->assertStringNotContainsString( 'user_id', $row['context'] );
		$this->assertSame( 'alastor_about_test', $wpdb->get_var( $wpdb->prepare( 'SELECT object FROM ' . Db::table( 'events' ) . ' WHERE id = %d', $plugin ) ), 'A plugin of the same name is no person.' );
		$this->assertSame( [], \Alastor\Core\Privacy::export( 'alastor-about@example.org' )['data'] );
		$this->assertIntact( $this->check() );
		wp_delete_user( $id );
	}

	public function test_seal_detects_change_delete_and_cut(): void {
		global $wpdb;
		$e = Db::table( 'events' );
		Chain::restart();
		foreach ( [ 1, 2, 3, 4 ] as $n ) {
			Audit::log( 'test.chain', "entry $n", 'success' );
		}
		Chain::seal();
		$this->assertIntact( $this->check() );

		$id = (int) $wpdb->get_var( "SELECT id FROM $e WHERE object = 'entry 2' ORDER BY id DESC LIMIT 1" );
		$wpdb->update( $e, [ 'object' => 'entry two' ], [ 'id' => $id ] );
		$sum = $this->check();
		$this->assertTrue( $sum['broken'] );
		$this->assertSame( [ $id ], $sum['changed'] );
		$this->assertSame( 1, Findings::query( [ 'rule_id' => 'activity.seal', 'status' => 'open' ] )['total'] );

		$wpdb->update( $e, [ 'object' => 'entry 2' ], [ 'id' => $id ] );
		$this->assertIntact( $this->check() );
		$this->assertSame( 0, Findings::query( [ 'rule_id' => 'activity.seal', 'status' => 'open' ] )['total'] );

		// The core changes this column itself.
		$wpdb->update( $e, [ 'notify' => 2 ], [ 'id' => $id ] );
		$this->assertIntact( $this->check() );

		$wpdb->delete( $e, [ 'id' => $id ] );
		$this->assertSame( [ $id ], $this->check()['missing'] );

		Chain::restart();
		$c = Db::table( 'event_chain' );
		$wpdb->query( "DELETE FROM $c ORDER BY seq DESC LIMIT 1" );
		$state = Chain::begin();
		while ( empty( $state['end'] ) ) {
			$state = Chain::verify( $state );
		}
		$this->assertTrue( Chain::check_end( $state )['cut'] );
	}

	public function test_age_and_erasing_keep_the_seal_valid(): void {
		global $wpdb;
		$e  = Db::table( 'events' );
		require_once ABSPATH . 'wp-admin/includes/user.php';
		wp_delete_user( (int) username_exists( 'alastor_erase_test' ) ); // Left over when an earlier run was stopped.
		$id = wp_insert_user( [ 'user_login' => 'alastor_erase_test', 'user_pass' => wp_generate_password(), 'user_email' => 'alastor-erase@example.org', 'role' => 'subscriber' ] );
		wp_set_current_user( $id );
		Audit::log( 'test.erase', 'mine', 'success' );
		wp_set_current_user( self::$admin );
		Chain::restart();
		$out = apply_filters( 'wp_privacy_personal_data_erasers', [] )['alastor']['callback']( 'alastor-erase@example.org', 1 );
		$this->assertTrue( $out['items_removed'] );
		$this->assertSame( '0', $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $e WHERE actor_id = %d", $id ) ) );
		$sum = $this->check();
		$this->assertFalse( $sum['broken'], $sum['text'] );
		$this->assertGreaterThan( 0, $sum['erased'] );
		require_once ABSPATH . 'wp-admin/includes/user.php';
		wp_delete_user( $id );

		// Two old entries at the start go away because of their age.
		$first = $wpdb->get_col( "SELECT id FROM $e ORDER BY id LIMIT 2" );
		$wpdb->query( 'UPDATE ' . $e . ' SET created_at = 1000 WHERE id IN (' . implode( ',', array_map( 'intval', $first ) ) . ')' );
		Chain::restart();
		$wpdb->query( "DELETE FROM $e WHERE created_at = 1000" );
		Chain::trim();
		$sum = $this->check();
		$this->assertFalse( $sum['broken'], $sum['text'] );
		Audit::log( 'test.chain', 'after', 'success' );
		$this->assertGreaterThan( 0, Chain::seal() );
		$this->assertIntact( $this->check() );
	}

	public function test_routes_filter_and_export(): void {
		Audit::log( 'plugin.activated', 'Alastor route test', 'success', [ 'password' => 'hunter2' ], 'notice' );
		$list = $this->call( 'GET', '/activity', [ 'area' => [ 'software' ], 'search' => 'Alastor route test' ] )->get_data();
		$this->assertSame( 1, $list['total'] );
		$this->assertSame( 'Plugin activated', $list['items'][0]['title'] );
		$one = $this->call( 'GET', '/activity/' . $list['items'][0]['id'] )->get_data();
		$this->assertStringNotContainsString( 'hunter2', wp_json_encode( $one ) );
		$this->assertContains( $one['seal']['state'], [ 'waiting', 'sealed' ] );
		$this->assertSame( 0, $this->call( 'GET', '/activity', [ 'area' => [ 'nonsense' ] ] )->get_data()['total'] );
		$sum = $this->call( 'GET', '/activity/summary' )->get_data();
		$this->assertCount( 30, $sum['days'] );
		$this->assertStringContainsString( 'attachment', $this->call( 'GET', '/activity/export', [ 'format' => 'json' ] )->get_headers()['Content-Disposition'] );
		wp_set_current_user( 0 );
		$this->assertSame( 401, $this->call( 'GET', '/activity' )->get_status() );
	}

	public function test_labels_cover_unknown_actions(): void {
		$this->assertSame( 'Some: new thing', Labels::title( 'some.new_thing' ) );
		$this->assertSame( 'logins', Labels::area( 'login.failed' ) );
		foreach ( [ 'session.x' => 'logins', 'networks.x' => 'firewall', 'desk.x' => 'scans', 'fleet.x' => 'alastor', 'logexport.x' => 'alastor' ] as $action => $area ) {
			$this->assertSame( $area, Labels::area( $action ), $action );
		}
	}

	public function test_objects_get_plain_words_and_a_link(): void {
		$this->assertSame( [ 'Finding 522', '/findings/522' ], Labels::object( 'finding.status', 'finding:522' ) );
		$this->assertSame( [ 'Incident 7', '/incidents/7' ], Labels::object( 'incident.opened', 'incident:7' ) );
		$this->assertSame( [ 'my-plugin/my-plugin.php', '' ], Labels::object( 'plugin.activated', 'my-plugin/my-plugin.php' ) );
		$this->assertSame( [ 'scanner', '' ], Labels::object( 'login.success', 'scanner' ), 'An account may have the name of a part.' );
		$this->assertNotSame( 'persistence.check', Labels::object( 'job.finished', 'persistence.check' )[0] );
	}

	public function test_a_sign_in_belongs_to_the_account_that_signed_in(): void {
		$user = get_userdata( self::$admin );
		wp_set_current_user( 0 );
		do_action( 'wp_login', $user->user_login, $user );
		$rows = array_values( array_filter( $this->logged(), static fn( $e ) => 'login.success' === $e['action'] ) );
		$this->assertCount( 1, $rows );
		$this->assertSame( [ $user->user_login, $user->user_login ], [ $rows[0]['actor'], $rows[0]['object'] ] );
		do_action( 'wp_logout', $user->ID ); // WordPress has already forgotten the user here.
		$out = array_values( array_filter( $this->logged(), static fn( $e ) => 'login.logout' === $e['action'] ) );
		$this->assertSame( [ [ $user->user_login, 'Done' ] ], array_map( static fn( $e ) => [ $e['actor'], Labels::add( $e )['outcome_label'] ], $out ) );
	}

	/** Another request may have moved the start of the chain while this one still remembers the old one. */
	public function test_start_is_not_read_from_the_cache(): void {
		Chain::restart();
		$now = Chain::begin();
		wp_cache_set( 'alastor_chain_start', [ 'seq' => 1, 'hash' => 'old', 'sig' => 'old' ], 'options' );
		$this->assertSame( $now, Chain::begin() );
		wp_cache_delete( 'alastor_chain_start', 'options' );
		$this->assertIntact( $this->check() );
	}
}
