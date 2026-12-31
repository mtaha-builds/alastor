<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Db, Findings, Plugin, Settings};
use Alastor\Firewall\Bans;
use Alastor\Tripwires\{Decoys, Hits, Module, Trial, Watch};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnSettings.php';

/** Settings and the record of the decoys live in memory here, so the decoys of the test site stay as they are. */
final class TripwiresTest extends TestCase {

	use OwnSettings;

	private const IP   = '9.9.9.77';
	private const NAME = 'alastor-decoy-test';

	private array $options = [];
	private array $server;
	private int $last_hit;
	private int $last_finding;
	private int $last_kept = 0;
	private int $admin;

	protected function setUp(): void {
		global $wpdb;
		$this->own_settings_on();
		foreach ( [ 'alastor_tripwires', 'alastor_tripwires_checked', 'alastor_fw_proxy' ] as $name ) {
			$this->options[ $name ] = [];
			add_filter( "pre_option_$name", fn() => $this->options[ $name ], 99 );
			add_filter( "pre_update_option_$name", function ( $new, $old ) use ( $name ) {
				$this->options[ $name ] = $new;
				return $old;
			}, 99, 2 );
		}
		$this->server       = $_SERVER;
		$this->last_hit     = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'tripwire_hits' ) );
		$this->last_finding = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'findings' ) );
		$this->last_kept    = (int) $GLOBALS['wpdb']->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'vault' ) );
		$this->admin        = (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0];
		$_SERVER['REMOTE_ADDR']     = self::IP;
		$_SERVER['HTTP_USER_AGENT'] = 'ALASTOR test';
		wp_set_current_user( 0 );
		Settings::update( 'tripwires', [ 'names' => [ self::NAME ] ] ); // Places both decoys through the settings hook.
	}

	protected function tearDown(): void {
		global $wpdb;
		Decoys::disarm( 'file' );
		Decoys::disarm( 'setting' );
		foreach ( array_keys( $this->options ) as $name ) {
			remove_all_filters( "pre_option_$name", 99 );
			remove_all_filters( "pre_update_option_$name", 99 );
		}
		foreach ( $wpdb->get_col( $wpdb->prepare( 'SELECT id FROM ' . Db::table( 'vault' ) . " WHERE id > %d AND state = 'stored' AND reason = 'Changed decoy file'", $this->last_kept ) ) as $id ) {
			Alastor\Core\Vault::delete( (int) $id );
		}
		$this->own_settings_off();
		Bans::lift( self::IP );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'tripwire_hits' ) . ' WHERE id > %d AND ip IN (%s, %s)', $this->last_hit, self::IP, '' ) );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'findings' ) . " WHERE id > %d AND module = 'tripwires'", $this->last_finding ) );
		$_SERVER = $this->server;
		$_POST   = [];
		wp_set_current_user( 0 );
	}

	private function hits(): array {
		return array_values( array_filter( Hits::query( [ 'per_page' => 100 ] )['items'], fn( $h ) => $h['id'] > $this->last_hit ) );
	}

	private function call( string $method, string $path, array $args = [] ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		'GET' === $method ? $q->set_query_params( $args ) : $q->set_body_params( $args );
		return rest_do_request( $q );
	}

	public function test_no_ban_is_on_at_the_start(): void {
		$d = ( new Module() )->defaults();
		$this->assertSame( [ false, false, false ], [ $d['names_ban'], $d['file_ban'], $d['setting_ban'] ] );
	}

	public function test_a_decoy_name_is_reported_once_a_day_and_not_banned_by_default(): void {
		Watch::login( strtoupper( self::NAME ) );
		Watch::login( self::NAME );
		Watch::login( 'somebody-else' );
		$hits = $this->hits();
		$this->assertCount( 1, $hits );
		$this->assertSame( [ 'username', self::NAME, self::IP, 2, false ], [ $hits[0]['kind'], $hits[0]['detail'], $hits[0]['ip'], $hits[0]['n'], $hits[0]['banned'] ] );
		$this->assertNull( Bans::find( self::IP ) );
		$f = Findings::query( [ 'module' => 'tripwires', 'object' => self::NAME ] )['items'][0];
		$this->assertSame( [ 'low', 'tripwires.username' ], [ $f['severity'], $f['type'] ] );
	}

	public function test_ban_goes_through_the_firewall_when_chosen(): void {
		Settings::update( 'tripwires', [ 'names_ban' => true, 'ban_minutes' => 30 ] );
		Watch::login( self::NAME );
		$ban = Bans::find( self::IP );
		$this->assertSame( 'AL-TW-NAMES', $ban['rule_id'] );
		$this->assertTrue( $this->hits()[0]['banned'] );
	}

	public function test_no_ban_for_an_administrator_an_owner_address_or_a_recovery_visit(): void {
		Settings::update( 'tripwires', [ 'names_ban' => true ] );
		wp_set_current_user( $this->admin );
		Watch::login( self::NAME );
		$this->assertNull( Bans::find( self::IP ), 'signed-in administrator' );
		wp_set_current_user( 0 );
		$owner = static fn() => [ self::IP => time() ];
		add_filter( 'pre_option_alastor_owner_ips', $owner );
		$name = ( new ReflectionClassConstant( \Alastor\Core\Recovery::class, 'OWNERS' ) )->getValue();
		add_filter( "pre_option_$name", $owner );
		Watch::login( self::NAME );
		remove_filter( "pre_option_$name", $owner );
		remove_filter( 'pre_option_alastor_owner_ips', $owner );
		$this->assertNull( Bans::find( self::IP ), 'address of an administrator' );
		$until = (string) ( time() + 60 );
		$_COOKIE['alastor_recovery'] = "1|$until|" . \Alastor\Core\Crypto::hmac( "1|$until", 'recovery' );
		$this->assertTrue( \Alastor\Core\Recovery::bypass() );
		Watch::login( self::NAME );
		unset( $_COOKIE['alastor_recovery'] );
		$this->assertNull( Bans::find( self::IP ), 'recovery link' );
	}

	public function test_a_name_with_an_account_is_no_decoy(): void {
		$login = get_userdata( $this->admin )->user_login;
		$this->expectException( InvalidArgumentException::class );
		( new Module() )->sanitize( [ 'names' => [ $login ] ] + ( new Module() )->defaults(), ( new Module() )->defaults() );
	}

	public function test_the_file_is_watched(): void {
		$s = Decoys::state( 'file' );
		$this->assertFileExists( Decoys::path( $s ) );
		Decoys::check();
		$this->assertSame( [], $this->hits() );
		file_put_contents( Decoys::path( $s ), 'x', FILE_APPEND );
		Decoys::check();
		Decoys::check();
		$this->assertSame( [ 'file_changed' ], array_column( $this->hits(), 'kind' ) );
		$this->assertSame( 1, $this->hits()[0]['n'], 'reported once' );
		$this->assertSame( '', $this->hits()[0]['ip'], 'the address that ran the check is not the culprit' );
		$old = Decoys::path( $s );
		$this->assertTrue( Decoys::renew( 'file' )['ok'] );
		$this->assertFileDoesNotExist( $old );
		$this->assertNotSame( $s['name'], Decoys::state( 'file' )['name'] );
		$kept = Alastor\Core\Vault::list( [ 'search' => $s['name'] ] );
		$this->assertCount( 1, $kept, 'the changed file is kept' );
		Alastor\Core\Vault::delete( $kept[0]['id'] );
	}

	public function test_added_and_deleted_files_are_noticed(): void {
		$s   = Decoys::state( 'file' );
		$dir = dirname( Decoys::path( $s ) );
		file_put_contents( "$dir/note.txt", 'x' );
		$this->assertSame( 'file_added', Decoys::look( 'file' )['how'] );
		Decoys::disarm( 'file' );
		$this->assertFileExists( "$dir/note.txt", 'a file of somebody else stays' );
		unlink( "$dir/note.txt" );
		rmdir( $dir );
		Decoys::arm( 'file' );
		$s = Decoys::state( 'file' );
		unlink( Decoys::path( $s ) );
		$this->assertSame( 'file_deleted', Decoys::look( 'file' )['how'] );
	}

	public function test_a_missing_decoy_says_what_helps(): void {
		foreach ( [ 'alastor_tripwires', 'alastor_tripwires_checked' ] as $name ) {
			add_filter( 'pre_option_' . $name, '__return_empty_array', 99 );
		}
		$file = static fn() => array_column( ( new Module() )->status()['wires'], null, 'id' )['file'];
		try {
			add_filter( 'alastor_reads_htaccess', '__return_true', 99 );
			$one = $file();
			$this->assertSame( 'problem', $one['state'] );
			$this->assertStringContainsString( 'Check now', $one['problem'] );
			remove_filter( 'alastor_reads_htaccess', '__return_true', 99 );
			add_filter( 'alastor_reads_htaccess', '__return_false', 99 );
			$two = $file();
			$this->assertSame( 'off', $two['state'] );
			$this->assertStringContainsString( 'ignores .htaccess', $two['problem'], 'Another check would place none here either.' );
		} finally {
			remove_filter( 'alastor_reads_htaccess', '__return_true', 99 );
			remove_filter( 'alastor_reads_htaccess', '__return_false', 99 );
			foreach ( [ 'alastor_tripwires', 'alastor_tripwires_checked' ] as $name ) {
				remove_filter( 'pre_option_' . $name, '__return_empty_array', 99 );
			}
		}
	}

	public function test_the_setting_is_watched_past_wordpress(): void {
		global $wpdb;
		$s = Decoys::state( 'setting' );
		$this->assertStringNotContainsString( (string) Decoys::raw( $s['name'] ), wp_json_encode( $this->options ) );
		$wpdb->update( $wpdb->options, [ 'option_value' => 'other' ], [ 'option_name' => $s['name'] ] );
		Decoys::check();
		$this->assertSame( [ 'setting_changed' ], array_column( $this->hits(), 'kind' ) );
		Decoys::renew( 'setting' );
		$this->assertNull( Decoys::raw( $s['name'] ) );
	}

	public function test_a_change_through_wordpress_is_reported_at_once(): void {
		remove_all_actions( 'wp_login_failed', 20 );
		Watch::hooks();
		update_option( Decoys::state( 'setting' )['name'], 'other' );
		$this->assertSame( [ 'setting_changed' ], array_column( $this->hits(), 'kind' ) );
		$this->assertSame( self::IP, $this->hits()[0]['ip'], 'this request made the change' );
	}

	public function test_the_value_in_a_request_is_noticed(): void {
		$s     = Decoys::state( 'setting' );
		$value = (string) Decoys::raw( $s['name'] );
		$this->assertMatchesRegularExpression( Decoys::VALUE, $value );
		$_SERVER['REQUEST_METHOD'] = 'POST';
		$_POST = [ 'a' => [ 'b' => 'ab_' . str_repeat( '0', 40 ) ] ];
		Watch::submitted();
		$this->assertSame( [], $this->hits(), 'another value of the same form' );
		$_POST = [ 'a' => [ 'b' => 'key=' . $value ] ];
		wp_set_current_user( $this->admin );
		Watch::submitted();
		$this->assertSame( [], $this->hits(), 'administrator' );
		wp_set_current_user( 0 );
		Watch::submitted();
		$_POST = [];
		$_SERVER['REQUEST_URI'] = '/?k=' . $value;
		Watch::submitted();
		$hits = $this->hits();
		$this->assertSame( [ [ 'setting_used' ], 2 ], [ array_column( $hits, 'kind' ), $hits[0]['n'] ] );
		$f = Findings::query( [ 'module' => 'tripwires', 'object' => $s['name'] ] )['items'][0];
		$this->assertSame( 'critical', $f['severity'] );
		$this->assertStringNotContainsString( $value, wp_json_encode( $f ) );
	}

	public function test_switching_off_and_deactivation_leave_nothing(): void {
		$file    = Decoys::path( Decoys::state( 'file' ) );
		$setting = Decoys::state( 'setting' )['name'];
		Settings::update( 'tripwires', [ 'file_on' => false ] );
		$this->assertDirectoryDoesNotExist( dirname( $file ) );
		$this->assertNotNull( Decoys::raw( $setting ) );
		( new Module() )->deactivate();
		$this->assertNull( Decoys::raw( $setting ) );
		$this->assertSame( [], Decoys::state() );
	}

	public function test_the_name_test_proves_itself_without_an_alarm(): void {
		global $wpdb;
		wp_set_current_user( $this->admin );
		remove_all_actions( 'wp_login_failed', 20 );
		Watch::hooks();
		$log    = 'SELECT COUNT(*) FROM ' . Db::table( 'login_log' );
		$before = $wpdb->get_var( $log . $wpdb->prepare( ' WHERE ip = %s', self::IP ) );
		$out    = $this->call( 'POST', '/tripwires/test', [ 'wire' => 'names' ] )->get_data();
		$this->assertTrue( $out['ok'], wp_json_encode( $out ) );
		$this->assertSame( [], $this->hits() );
		$this->assertSame( $before, $wpdb->get_var( $log . $wpdb->prepare( ' WHERE ip = %s', self::IP ) ) );
		$this->assertNotFalse( has_action( 'wp_login_failed', [ \Alastor\Login\Guard::class, 'failed' ] ), 'other listeners are back' );
		remove_all_actions( 'wp_login_failed', 20 );
		$this->assertFalse( Trial::run( 'names' )['ok'], 'the test fails when nothing listens' );
	}

	public function test_only_this_server_can_mark_a_request_as_a_test(): void {
		$_SERVER['HTTP_X_ALASTOR_TRIPWIRE'] = time() . ':aa:' . str_repeat( '0', 64 );
		$this->assertFalse( Trial::noticed( 'file' ) );
	}

	public function test_routes(): void {
		$this->assertContains( $this->call( 'GET', '/tripwires' )->get_status(), [ 401, 403 ] );
		wp_set_current_user( $this->admin );
		$d = $this->call( 'GET', '/tripwires' )->get_data();
		$this->assertSame( [ 'armed', 'armed', 'armed' ], array_column( $d['wires'], 'state' ) );
		$this->assertStringNotContainsString( (string) Decoys::raw( Decoys::state( 'setting' )['name'] ), wp_json_encode( $d ) );
		$this->assertSame( 400, $this->call( 'POST', '/tripwires/renew', [ 'wire' => 'file' ] )->get_status() );
		$old = Decoys::state( 'file' )['name'];
		$p   = $this->call( 'POST', '/tripwires/renew/preview', [ 'wire' => 'file' ] )->get_data();
		$this->assertTrue( $this->call( 'POST', '/tripwires/renew', [ 'wire' => 'file', 'token' => $p['token'] ] )->get_data()['ok'] );
		$this->assertNotSame( $old, Decoys::state( 'file' )['name'] );
		$this->assertSame( 400, $this->call( 'POST', '/tripwires/test', [ 'wire' => 'x' ] )->get_status() );
	}

	/** Every route of this area, also ones that are added later. */
	public function test_no_route_answers_without_the_right_or_the_nonce(): void {
		$seen = 0;
		foreach ( rest_get_server()->get_routes( 'alastor/v1' ) as $route => $handlers ) {
			if ( ! preg_match( '~^/alastor/v1/tripwires(/|$)~', $route ) ) {
				continue;
			}
			foreach ( $handlers as $handler ) {
				foreach ( array_keys( $handler['methods'] ) as $method ) {
					++$seen;
					$q = new WP_REST_Request( $method, $route );
					wp_set_current_user( 0 );
					$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
					$this->assertTrue( is_wp_error( $handler['permission_callback']( $q ) ), "$method $route visitor" );
					$cap = static fn( $all ) => [ 'read' => true, 'edit_posts' => true, 'moderate_comments' => true ];
					wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
					add_filter( 'user_has_cap', $cap, 999 );
					$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
					$this->assertTrue( is_wp_error( $handler['permission_callback']( $q ) ), "$method $route editor" );
					remove_filter( 'user_has_cap', $cap, 999 );
					$q->set_header( 'X-WP-Nonce', 'wrong' );
					$this->assertTrue( is_wp_error( $handler['permission_callback']( $q ) ), "$method $route nonce" );
				}
			}
		}
		$this->assertGreaterThanOrEqual( 6, $seen );
	}

	public function test_an_error_while_reporting_never_stops_the_sign_in(): void {
		$bad = static fn() => throw new RuntimeException( 'ALASTOR test' );
		add_action( 'alastor_event', $bad );
		try {
			Watch::login( self::NAME );
		} finally {
			remove_action( 'alastor_event', $bad );
		}
		$this->assertCount( 1, $this->hits() );
	}

	public function test_a_second_process_reports_nothing_twice_and_keeps_a_newer_decoy(): void {
		$old = $this->options['alastor_tripwires'];
		file_put_contents( Decoys::path( $old['file'] ), 'x', FILE_APPEND );
		$reads = 0;
		// The first look at the record is the one from before another process placed a new decoy.
		$new   = [ 'file' => [ 'name' => 'newer.csv' ] + $old['file'] ] + $old;
		$first = static function () use ( &$reads, $old, $new ) {
			return 0 === $reads++ ? $old : $new;
		};
		add_filter( 'pre_option_alastor_tripwires', $first, 100 );
		Decoys::check_one( 'file' );
		remove_filter( 'pre_option_alastor_tripwires', $first, 100 );
		$this->assertGreaterThan( 1, $reads );
		$this->assertSame( [], $this->hits() );
		$this->assertSame( 0, Decoys::state( 'file' )['tripped'] );
	}

	public function test_nothing_is_called_unchanged_while_a_test_runs(): void {
		wp_set_current_user( $this->admin );
		$hold = static fn() => 1;
		add_filter( 'pre_transient_alastor_tripwires_hold', $hold );
		$check = $this->call( 'POST', '/tripwires/check' )->get_status();
		$trial = $this->call( 'POST', '/tripwires/test', [ 'wire' => 'file' ] )->get_status();
		remove_filter( 'pre_transient_alastor_tripwires_hold', $hold );
		$this->assertSame( [ 409, 409 ], [ $check, $trial ] );
	}

	public function test_a_file_that_stays_behind_is_named(): void {
		$s    = Decoys::state( 'file' );
		$path = Decoys::path( $s );
		$open = null;
		if ( '\\' === DIRECTORY_SEPARATOR ) {
			$open = fopen( $path, 'r' ); // Windows does not remove a file that is open.
			chmod( $path, 0444 );
		} else {
			$this->markTestSkipped( 'Needs a file that cannot be removed.' );
		}
		$out = Decoys::renew( 'file' );
		fclose( $open );
		$left = file_exists( $path );
		if ( $left ) {
			chmod( $path, 0666 );
			unlink( $path );
			@rmdir( dirname( $path ) );
		}
		$this->assertTrue( $left );
		$this->assertStringContainsString( $s['name'], $out['message'] );
	}

	public function test_a_missing_decoy_is_never_shown_as_checked(): void {
		Decoys::disarm( 'setting' );
		$w = array_column( ( new Module() )->status()['wires'], null, 'id' )['setting'];
		$this->assertSame( [ 'problem', null ], [ $w['state'], $w['checked_at'] ] );
		$this->assertNotSame( '', $w['problem'] );
		wp_set_current_user( $this->admin );
		$w = array_column( $this->call( 'POST', '/tripwires/check' )->get_data()['wires'], null, 'id' )['setting'];
		$this->assertSame( [ 'armed', '' ], [ $w['state'], $w['problem'] ] );
	}
}
