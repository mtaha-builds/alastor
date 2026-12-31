<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Audit, Budget, Cli, Crypto, Db, Findings, Http, Ip, Job, JobCleanup, JobHandler, Jobs, Notifier, Paths, Plugin, Recovery, Redact, Rest, Settings, StepResult, Vault};
use PHPUnit\Framework\TestCase;

final class CoreTest extends TestCase {

	private static int $admin;
	private static string $dir;
	/** @var array<string,mixed> */
	private static array $kept = [];
	/** @var int[] */
	private array $vault = [];

	public static function setUpBeforeClass(): void {
		foreach ( [ 'alastor_errors', 'alastor_http_hosts' ] as $name ) {
			self::$kept[ $name ] = get_option( $name );
		}
		self::$admin = (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0];
		self::$dir   = str_replace( '\\', '/', WP_CONTENT_DIR ) . '/alastor-core-test';
		wp_mkdir_p( self::$dir . '/a/b' );
	}

	public static function tearDownAfterClass(): void {
		foreach ( self::$kept as $name => $value ) {
			false === $value ? delete_option( $name ) : update_option( $name, $value, false );
		}
		foreach ( [ '/one.txt', '/two.txt', '/a/three.txt', '/a/b/four.txt', '/big.bin' ] as $f ) {
			if ( is_file( self::$dir . $f ) ) {
				unlink( self::$dir . $f );
			}
		}
		rmdir( self::$dir . '/a/b' );
		rmdir( self::$dir . '/a' );
		rmdir( self::$dir );
	}

	protected function setUp(): void {
		wp_set_current_user( self::$admin );
	}

	protected function tearDown(): void {
		global $wpdb;
		foreach ( $this->vault as $id ) {
			Vault::delete( $id );
			$wpdb->delete( Db::table( 'vault' ), [ 'id' => $id ] );
		}
		// What an action on a sample leaves: the evidence and the return watch.
		foreach ( (array) $wpdb->get_col( 'SELECT id FROM ' . Db::table( 'findings' ) . " WHERE module = 'coretest'" ) as $id ) {
			$wpdb->delete( Db::table( 'incident_evidence' ), [ 'finding_id' => $id ] );
			$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'incident_watches' ) . ' WHERE indicators LIKE %s', '[{"finding_id":' . (int) $id . ',%' ) );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) . " WHERE module = 'coretest'" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'suppressions' ) . " WHERE rule_id LIKE 'CT-%'" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'jobs' ) . " WHERE type LIKE 'coretest.%'" );
		// Log entries stay: the activity log is checked for missing rows.
		Http::$resolver = null;
	}

	private function finding( array $more = [] ): array {
		return $more + [ 'module' => 'coretest', 'type' => 'sample', 'rule_id' => 'CT-1', 'rule_version' => '1', 'title' => 'Sample', 'severity' => 'high', 'confidence' => 'medium', 'method' => 'heuristic', 'object_type' => 'file', 'object' => 'wp-content/x.txt' ];
	}

	private function call( string $method, string $path, array $body = [], bool $nonce = true ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		if ( $nonce ) {
			$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		}
		if ( 'GET' === $method ) {
			$q->set_query_params( $body );
		} else {
			$q->set_header( 'Content-Type', 'application/json' );
			$q->set_body( wp_json_encode( (object) $body ) );
		}
		return rest_do_request( $q );
	}

	public function test_tables_and_capability(): void {
		foreach ( [ 'events', 'findings', 'suppressions', 'jobs', 'vault' ] as $t ) {
			$this->assertContains( Db::table( $t ), Db::tables() );
		}
		$this->assertTrue( current_user_can( 'alastor_manage' ) );
		$this->assertFalse( user_can( 0, 'alastor_manage' ) );
	}

	public function test_crypto(): void {
		$c = Crypto::encrypt( 'hello' );
		$this->assertStringNotContainsString( 'hello', $c );
		$this->assertSame( 'hello', Crypto::decrypt( $c ) );
		$this->assertNotSame( $c, Crypto::encrypt( 'hello' ) );
		$this->assertNull( Crypto::decrypt( 'plain' ) );
		$at    = strlen( $c ) - 6;
		$c[ $at ] = 'A' === $c[ $at ] ? 'B' : 'A';
		$this->assertNull( Crypto::decrypt( $c ) );
		$this->assertNotSame( Crypto::hmac( 'x', 'a' ), Crypto::hmac( 'x', 'b' ) );
	}

	public function test_settings_round_trip_and_refusal(): void {
		$before = get_option( Settings::OPTION );
		try {
			$new = Settings::update( 'general', [ 'job_seconds' => '500', 'trusted_proxies' => [ '10.0.0.0/8' ], 'unknown' => 1 ] );
			$this->assertSame( 30, $new['job_seconds'] );
			$this->assertArrayNotHasKey( 'unknown', $new );
			$this->assertSame( 30, Settings::get( 'general.job_seconds' ) );
			$this->assertSame( 'd', Settings::get( 'general.nothing', 'd' ) );
			$this->assertSame( 400, $this->call( 'PUT', '/settings/general', [ 'trusted_proxies' => [ 'nonsense' ] ] )->get_status() );
			$this->assertSame( [ '10.0.0.0/8' ], Settings::get( 'general.trusted_proxies' ) );
		} finally {
			update_option( Settings::OPTION, $before );
		}
	}

	public function test_audit_redacts(): void {
		Audit::log( 'test.redact', 'coretest', 'success', [ 'password' => 'hunter2222', 'nested' => [ 'apiKey' => 'abc123456' ], 'note' => 'token=abcdef123456', 'compass' => 'north', 'passed' => 3 ] );
		$e = (array) Audit::query( [ 'object' => 'coretest', 'per_page' => 1 ] )['items'][0]['context'];
		$this->assertSame( Redact::MARK, $e['password'] );
		$this->assertSame( Redact::MARK, $e['nested']['apiKey'] );
		$this->assertStringNotContainsString( 'abcdef123456', $e['note'] );
		$this->assertSame( 'north', $e['compass'] );
		$this->assertSame( 3, $e['passed'] );
		$line = "define( 'AUTH_KEY', 'some;long value' ); define('DB_PASSWORD', 'p\"w');";
		$this->assertStringNotContainsString( 'some;long', Redact::text( $line ) );
		$this->assertStringNotContainsString( 'p"w', Redact::text( $line ) );
	}

	public function test_finding_life_cycle(): void {
		$id = Findings::upsert( $this->finding( [ 'scan_id' => 1, 'evidence' => [ 'secret' => 'abcdefgh', 'line' => str_repeat( 'x', 9000 ) ] ] ) );
		$f  = Findings::get( $id );
		$this->assertSame( 'new', $f['status'] );
		$this->assertSame( Redact::MARK, $f['evidence']['secret'] );
		$this->assertSame( $id, Findings::upsert( $this->finding( [ 'scan_id' => 2 ] ) ) );
		$this->assertSame( 0, Findings::resolve_missing( 'coretest', 2, [ 'sample' ] ) );
		$this->assertSame( 0, Findings::resolve_missing( 'coretest', 3, [ 'other' ] ) );
		$this->assertSame( 1, Findings::resolve_missing( 'coretest', 3, [ 'sample' ] ) );
		$this->assertSame( 'resolved', Findings::get( $id )['status'] );
		Findings::upsert( $this->finding( [ 'scan_id' => 4 ] ) );
		$f = Findings::get( $id );
		$this->assertSame( 'reopened', $f['status'] );
		$this->assertSame( 1, $f['times_returned'] );
		$this->assertSame( 1, Findings::query( [ 'module' => 'coretest', 'status' => 'open', 'severity' => [ 'high' ], 'search' => 'x.txt' ] )['total'] );
	}

	public function test_dismissal_needs_reason_stays_and_expires(): void {
		global $wpdb;
		$id = Findings::upsert( $this->finding() );
		$this->assertWPError( Findings::set_status( $id, 'dismissed' ) );
		$this->assertTrue( Findings::set_status( $id, 'dismissed', 'Known file', time() + 1000 ) );
		Findings::upsert( $this->finding() );
		$this->assertSame( 'dismissed', Findings::get( $id )['status'] );
		$wpdb->update( Db::table( 'suppressions' ), [ 'expires_at' => time() - 1 ], [ 'finding_id' => $id ] );
		$this->assertGreaterThanOrEqual( 1, Findings::expire() );
		$this->assertSame( 'reopened', Findings::get( $id )['status'] );
	}

	public function test_bad_finding_is_refused(): void {
		$this->expectException( InvalidArgumentException::class );
		Findings::upsert( $this->finding( [ 'severity' => 'huge' ] ) );
	}

	private function handler( int $steps, ?callable $each = null ): JobHandler {
		return new class( $steps, $each ) implements JobHandler, JobCleanup {
			public int $cleaned = 0;
			public function __construct( private int $steps, private $each ) {}
			public function type(): string { return 'coretest.count'; }
			public function label(): string { return 'Count'; }
			public function start( Job $job ): array { return [ 'n' => 0, 'name' => "bad\xff" ]; }
			public function step( Job $job, array $c, Budget $b ): StepResult {
				++$c['n'];
				if ( $this->each ) { ( $this->each )( $job, $c ); }
				return $c['n'] >= $this->steps ? StepResult::done( $c )->warn( 'careful' ) : StepResult::next( $c, $c['n'], $this->steps, 'counting' );
			}
			public function finish( Job $job, array $c ): array { return [ 'n' => $c['n'], 'raw' => bin2hex( $c['name'] ) ]; }
			public function cleanup( Job $job, array $c ): void { ++$this->cleaned; }
		};
	}

	public function test_job_runs_and_refuses_a_second_one(): void {
		Jobs::register( $this->handler( 5 ) );
		$id = Jobs::dispatch( 'coretest.count', [ 'a' => 1 ] );
		$this->assertIsInt( $id );
		$again = Jobs::dispatch( 'coretest.count' );
		$this->assertSame( 'alastor_job_active', $again->get_error_code() );
		$this->assertSame( $id, $again->get_error_data()['job_id'] );
		$job = Jobs::run( $id );
		$this->assertSame( 'completed_with_warnings', $job->state );
		$this->assertSame( [ 'n' => 5, 'raw' => '626164ff' ], $job->summary );
		$this->assertSame( [ 'careful' ], $job->warnings );
		$this->assertSame( [ 'a' => 1 ], $job->scope );
	}

	public function test_job_pause_resume_cancel(): void {
		$h = $this->handler( 6, static function ( $job, $c ) {
			if ( 2 === $c['n'] ) {
				Jobs::pause( $job->id );
			} elseif ( 4 === $c['n'] ) {
				Jobs::cancel( $job->id );
			}
		} );
		Jobs::register( $h );
		$id = Jobs::dispatch( 'coretest.count' );
		$this->assertSame( 'paused', Jobs::run( $id )->state );
		$this->assertSame( 2, Jobs::run( $id )->done );
		$this->assertTrue( Jobs::resume( $id ) );
		$this->assertSame( 'cancelled', Jobs::run( $id )->state );
		$this->assertSame( 1, $h->cleaned );
		$this->assertWPError( Jobs::resume( $id ) );
	}

	public function test_job_survives_a_dead_worker_and_gives_up_in_the_end(): void {
		global $wpdb;
		Jobs::register( $this->handler( 3 ) );
		$id = Jobs::dispatch( 'coretest.count' );
		$t  = Db::table( 'jobs' );
		$wpdb->update( $t, [ 'lock_token' => 'dead', 'lock_until' => time() + 60 ], [ 'id' => $id ] );
		$this->assertSame( 'queued', Jobs::run( $id )->state, 'A valid lock is respected.' );
		$wpdb->update( $t, [ 'lock_until' => time() - 5 ], [ 'id' => $id ] );
		$this->assertSame( 'completed_with_warnings', Jobs::run( $id )->state );

		Jobs::register( $this->handler( 3, static function () { throw new RuntimeException( 'nope' ); } ) );
		$id = Jobs::dispatch( 'coretest.count' );
		for ( $i = 0; $i < 6; $i++ ) {
			$job = Jobs::run( $id );
		}
		$this->assertSame( 'failed', $job->state );
		$this->assertSame( 'nope', $job->error );
	}

	public function test_job_becomes_stale_and_resumes(): void {
		global $wpdb;
		Jobs::register( $this->handler( 3 ) );
		$id = Jobs::dispatch( 'coretest.count' );
		$wpdb->update( Db::table( 'jobs' ), [ 'heartbeat_at' => time() - DAY_IN_SECONDS ], [ 'id' => $id ] );
		Jobs::mark_stale();
		$this->assertSame( 'stale', Jobs::get( $id )->state );
		$this->assertTrue( Jobs::resume( $id ) );
		$this->assertSame( 'completed_with_warnings', Jobs::run( $id )->state );
	}

	public function test_job_runs_from_wp_cron_alone(): void {
		Jobs::register( $this->handler( 3 ) );
		wp_clear_scheduled_hook( Jobs::HOOK );
		$id = Jobs::dispatch( "coretest.count" );
		$this->assertIsInt( wp_next_scheduled( Jobs::HOOK ) );
		do_action( Jobs::HOOK );
		$this->assertSame( "completed_with_warnings", Jobs::get( $id )->state );
		$this->assertSame( 3, Jobs::get( $id )->done );
	}

	public function test_rekey_keeps_secrets_readable_with_new_salts(): void {
		$before = get_option( Settings::OPTION );
		$hook   = static function ( callable $convert ) use ( &$moved ) {
			$moved = $convert( Crypto::encrypt( "otp seed" ) );
		};
		add_action( "alastor_rekey", $hook );
		try {
			$this->assertGreaterThanOrEqual( 1, Crypto::rekey( "new key", "new salt" )["converted"] );
			$bridge = get_option( "alastor_rekey" );
			$this->assertNotNull( $moved );
			$this->assertSame( "otp seed", Crypto::decrypt( $moved ), "Both keys work until the change is settled." );
			delete_option( "alastor_rekey" );
			$this->assertNull( Crypto::decrypt( $moved ), "Afterwards the old salts no longer open it." );
			$key = hash_hkdf( "sha256", Crypto::stored_key( "alastor_crypto_key" ), 32, "alastor|secretbox", "new keynew salt" );
			$raw = base64_decode( substr( $moved, strlen( Crypto::PREFIX ) ) );
			$this->assertSame( "otp seed", sodium_crypto_secretbox_open( substr( $raw, 24 ), substr( $raw, 0, 24 ), $key ) );
		} finally {
			remove_action( "alastor_rekey", $hook );
			update_option( "alastor_rekey", [ "at" => 1 ] + $bridge, false );
			Crypto::settle(); // Turns the stored values of all modules back.
			update_option( Settings::OPTION, $before );
		}
	}

	public function test_paths_stay_inside(): void {
		file_put_contents( self::$dir . '/one.txt', '1' );
		$this->assertSame( self::$dir . '/one.txt', Paths::safe( self::$dir . '/a/../one.txt' ) );
		$this->assertSame( self::$dir . '/one.txt', Paths::safe( 'wp-content/alastor-core-test/one.txt' ) );
		foreach ( [ dirname( ABSPATH ), ABSPATH . '../', 'php://filter/x', "wp-config.php\0", '../../outside.txt', 'no-such-file' ] as $bad ) {
			$this->assertNull( Paths::safe( $bad ), $bad );
		}
		$this->assertSame( self::$dir . '/new/x.txt', Paths::safe_new( self::$dir . '/new/x.txt' ) );
		$this->assertNull( Paths::safe_new( self::$dir . '/new/../../../../x.txt' ) );
		$this->assertSame( 'wp-content/alastor-core-test/one.txt', Paths::rel( self::$dir . '/one.txt' ) );
	}

	public function test_walk_resumes_without_gaps(): void {
		foreach ( [ '/one.txt', '/two.txt', '/a/three.txt', '/a/b/four.txt' ] as $f ) {
			file_put_contents( self::$dir . $f, $f );
		}
		$state = [];
		$all   = [];
		$calls = 0;
		do {
			$r     = Paths::walk( self::$dir, $state, new Budget( 5 ), [ 'max' => 1 ] );
			$state = json_decode( json_encode( $r['state'] ), true );
			$all   = array_merge( $all, $r['files'] );
		} while ( ! $r['done'] && ++$calls < 20 );
		sort( $all );
		$this->assertSame( [ self::$dir . '/a/b/four.txt', self::$dir . '/a/three.txt', self::$dir . '/one.txt', self::$dir . '/two.txt' ], $all );
		$r = Paths::walk( self::$dir, [], new Budget( 5 ), [ 'exclude' => [ 'wp-content/alastor-core-test/a', '**/two.*' ] ] );
		$this->assertSame( [ self::$dir . '/one.txt' ], $r['files'] );
		$this->assertCount( 2, $r['skipped'] );
	}

	public function test_walk_does_not_follow_links(): void {
		if ( ! Paths::is_link( WP_PLUGIN_DIR . '/alastor' ) ) {
			$this->markTestSkipped( 'The plugin folder is not a link here.' );
		}
		$r = Paths::walk( WP_PLUGIN_DIR, [], new Budget( 20 ), [ 'max' => 100000 ] );
		$this->assertContains( 'link', array_column( $r['skipped'], 'reason' ) );
		$this->assertNull( Paths::safe( WP_PLUGIN_DIR . '/alastor/alastor.php' ) );
	}

	public function test_vault_quarantine_and_restore(): void {
		$file = self::$dir . '/big.bin';
		$data = random_bytes( 2500000 );
		file_put_contents( $file, $data );
		touch( $file, 1700000000 );
		$id = Vault::quarantine( $file, [ 'reason' => 'test' ] );
		$this->assertIsInt( $id );
		$this->vault[] = $id;
		$this->assertFileDoesNotExist( $file );
		$this->assertTrue( Vault::verify( $id ) );
		$stored = file_get_contents( Vault::dir() . '/' . Vault::get( $id )['file'] );
		$this->assertStringNotContainsString( substr( $data, 100, 32 ), $stored );

		file_put_contents( $file, 'another file' );
		$this->assertSame( 'alastor_vault_exists', Vault::restore( $id )->get_error_code() );
		$this->assertSame( 'another file', file_get_contents( $file ) );
		$this->assertTrue( Vault::restore( $id, [ 'overwrite' => true ] ) );
		clearstatcache();
		$this->assertSame( hash( 'sha256', $data ), hash_file( 'sha256', $file ) );
		$this->assertSame( 1700000000, filemtime( $file ) );
		$copy          = Vault::list( [ 'limit' => 1 ] )[0];
		$this->vault[] = $copy['id'];
		$this->assertSame( 'another file', Vault::read( $copy['id'] ) );

		$path = Vault::dir() . '/' . $copy['file'];
		$raw  = file_get_contents( $path );
		$raw[ strlen( $raw ) - 3 ] = chr( ord( $raw[ strlen( $raw ) - 3 ] ) ^ 1 );
		file_put_contents( $path, $raw );
		$this->assertFalse( Vault::verify( $copy['id'] ) );
		$this->assertWPError( Vault::put( 'C:/Windows/win.ini' ) );
		$this->assertWPError( Vault::put( '/etc/hosts' ) );
	}

	public function test_http_refuses_unsafe_targets(): void {
		Http::allow( 'allowed.example.org', 'test', 'coretest' );
		$code = static fn( $r ) => is_wp_error( $r ) ? $r->get_error_code() : 'ok';
		foreach ( [ 'http://allowed.example.org/', 'https://u:p@allowed.example.org/', 'https://allowed.example.org:8443/', 'file:///etc/passwd' ] as $url ) {
			$this->assertSame( 'alastor_http_url', $code( Http::get( $url ) ) );
		}
		$this->assertSame( 'alastor_http_host', $code( Http::get( 'https://127.0.0.1/' ) ) );
		$this->assertSame( 'alastor_http_host', $code( Http::get( 'https://other.example.org/' ) ) );
		foreach ( [ '127.0.0.1', '10.1.2.3', '169.254.169.254', '::1', '::ffff:10.0.0.1', '100.64.1.1', 'fd00::1' ] as $ip ) {
			Http::$resolver = static fn() => [ '93.184.216.34', $ip ];
			$this->assertSame( 'alastor_http_private', $code( Http::get( 'https://allowed.example.org/' ) ), $ip );
		}
	}

	public function test_http_cache_stale_redirect_and_size(): void {
		Http::allow( 'allowed.example.org', 'test', 'coretest' );
		Http::$resolver = static fn() => [ '93.184.216.34' ];
		$mode = 'ok';
		$mock = static function ( $pre, $args, $url ) use ( &$mode ) {
			$answer = static fn( $code, $body, $headers = [] ) => [ 'response' => [ 'code' => $code, 'message' => '' ], 'body' => $body, 'headers' => $headers, 'cookies' => [], 'filename' => null ];
			return match ( $mode ) {
				'ok'       => $answer( 200, '{"a":1}' ),
				'redirect' => $answer( 302, '', [ 'location' => 'https://127.0.0.1/admin' ] ),
				'big'      => $answer( 200, str_repeat( 'x', 2000 ) ),
				default    => new WP_Error( 'down', 'down' ),
			};
		};
		add_filter( 'pre_http_request', $mock, 10, 3 );
		$url = 'https://allowed.example.org/' . wp_generate_password( 8, false );
		$r   = Http::get( $url, [ 'ttl' => 60 ] );
		$this->assertSame( [ 'a' => 1 ], $r['json'] );
		$mode = 'down';
		$this->assertTrue( Http::get( $url, [ 'ttl' => 60 ] )['cached'] );
		sleep( 2 );
		$this->assertTrue( Http::get( $url, [ 'ttl' => 1 ] )['stale'] );
		$this->assertWPError( Http::get( $url . 'x' ) );
		$mode = 'redirect';
		$this->assertSame( 'alastor_http_host', Http::get( $url . 'y' )->get_error_code() );
		$mode = 'big';
		$this->assertSame( 'alastor_http_size', Http::get( $url . 'z', [ 'max_bytes' => 100 ] )->get_error_code() );
		remove_filter( 'pre_http_request', $mock );
		delete_transient( 'alastor_http_' . md5( $url . '[]' ) );
	}

	public function test_ip_and_proxies(): void {
		$this->assertTrue( Ip::in_range( '10.1.2.3', '10.0.0.0/8' ) );
		$this->assertFalse( Ip::in_range( '11.1.2.3', '10.0.0.0/8' ) );
		$this->assertTrue( Ip::in_range( '2001:db8::5', '2001:db8::/33' ) );
		$this->assertSame( '1.2.3.4', Ip::normalize( '::ffff:1.2.3.4' ) );
		$this->assertTrue( Ip::is_public( '8.8.8.8' ) );
		$before = get_option( Settings::OPTION );
		$server = $_SERVER;
		try {
			$_SERVER['REMOTE_ADDR']          = '10.0.0.9';
			$_SERVER['HTTP_X_FORWARDED_FOR'] = '6.6.6.6, 5.5.5.5, 10.0.0.8';
			$this->assertSame( '10.0.0.9', Ip::client(), 'Headers are ignored without a trusted proxy.' );
			Settings::update( 'general', [ 'trusted_proxies' => [ '10.0.0.0/8' ] ] );
			$this->assertSame( '5.5.5.5', Ip::client(), 'The nearest untrusted hop counts, not what the visitor wrote.' );
		} finally {
			$_SERVER = $server;
			update_option( Settings::OPTION, $before );
		}
	}

	public function test_rest_needs_capability_and_nonce(): void {
		$this->assertSame( 200, $this->call( 'GET', '/bootstrap' )->get_status() );
		$this->assertSame( 403, $this->call( 'GET', '/bootstrap', [], false )->get_status() );
		wp_set_current_user( 0 );
		$this->assertSame( 401, $this->call( 'GET', '/bootstrap' )->get_status() );
	}

	public function test_core_routes_answer(): void {
		foreach ( [ '/overview', '/settings', '/settings/general', '/jobs', '/findings', '/suppressions', '/events', '/privacy/hosts', '/diagnostics', '/notifications/channels' ] as $path ) {
			$r = $this->call( 'GET', $path );
			$this->assertSame( 200, $r->get_status(), $path . ' ' . wp_json_encode( $r->get_data() ) );
		}
		$text = wp_json_encode( $this->call( 'GET', '/diagnostics' )->get_data(), JSON_UNESCAPED_SLASHES );
		$this->assertStringNotContainsString( rtrim( Paths::root(), '/' ), $text );
		$this->assertStringNotContainsString( AUTH_KEY, $text );
	}

	public function test_confirmed_action_token(): void {
		$ran = 0;
		Findings::register_action( 'coretest_fix', [ 'label' => 'Fix', 'types' => [ 'sample' ], 'preview' => static fn( $f ) => [ 'summary' => 'Fixes ' . $f['object'], 'reversible' => true ], 'run' => static function () use ( &$ran ) {
			++$ran;
			return [ 'ok' => true, 'message' => 'Fixed', 'status' => 'resolved' ];
		} ] );
		$id    = Findings::upsert( $this->finding() );
		$other = Findings::upsert( $this->finding( [ 'object' => 'y' ] ) );
		$path  = "/findings/$id/actions/coretest_fix";
		$this->assertContains( 'coretest_fix', array_column( $this->call( 'GET', "/findings/$id" )->get_data()['offered'], 'id' ) );
		$this->assertGreaterThanOrEqual( 400, $this->call( 'POST', $path )->get_status() );
		$p = $this->call( 'POST', $path . '/preview' )->get_data();
		$this->assertSame( 'Fixes wp-content/x.txt', $p['preview']['summary'] );
		$this->assertSame( 409, $this->call( 'POST', "/findings/$other/actions/coretest_fix", [ 'token' => $p['token'] ] )->get_status(), 'Bound to its target.' );
		$this->assertSame( 409, $this->call( 'POST', $path, [ 'token' => $p['token'], 'extra' => 1 ] )->get_status(), 'Bound to its arguments.' );
		$this->assertSame( 200, $this->call( 'POST', $path, [ 'token' => $p['token'] ] )->get_status() );
		$this->assertSame( 409, $this->call( 'POST', $path, [ 'token' => $p['token'] ] )->get_status(), 'Works once.' );
		$this->assertSame( 1, $ran );
		$this->assertSame( 'resolved', Findings::get( $id )['status'] );
	}

	public function test_bulk_and_dismiss_routes(): void {
		$a = Findings::upsert( $this->finding() );
		$b = Findings::upsert( $this->finding( [ 'object' => 'y' ] ) );
		$this->assertSame( 400, $this->call( 'POST', '/findings/bulk', [ 'ids' => [ $a, $b ], 'status' => 'dismissed' ] )->get_status() );
		$this->assertSame( 2, $this->call( 'POST', '/findings/bulk', [ 'ids' => [ $a, $b ], 'status' => 'dismissed', 'reason' => 'Ours', 'days' => 30 ] )->get_data()['changed'] );
		$row = array_values( array_filter( $this->call( 'GET', '/suppressions' )->get_data()['items'], static fn( $s ) => $s['finding_id'] === $a ) )[0];
		$this->assertSame( 200, $this->call( 'DELETE', '/suppressions/' . $row['id'] )->get_status() );
		$this->assertSame( 'reopened', Findings::get( $a )['status'] );
	}

	public function test_recovery_and_unlock(): void {
		$seen = null;
		add_action( 'alastor_unlock', static function ( $c ) use ( &$seen ) {
			$seen = $c;
		} );
		$this->assertTrue( Cli::call( 'unlock', [ '8.8.8.8' ] )['ok'] );
		$this->assertSame( '8.8.8.8', $seen['ip'] );
		$this->assertFalse( Cli::call( 'unlock', [ 'x' ] )['ok'] );
		$this->assertStringContainsString( 'alastor_key=', Cli::call( 'recovery-link' )['output'] );
		Recovery::forget_links();
		$_COOKIE['alastor_recovery'] = '1|' . ( time() + 100 ) . '|forged';
		$this->assertFalse( Recovery::bypass() );
		unset( $_COOKIE['alastor_recovery'] );
		$this->assertStringContainsString( 'ALASTOR', Cli::call( 'status' )['output'] );
	}

	public function test_notifier_groups_messages(): void {
		global $wpdb;
		$GLOBALS['alastor_test_mail'] = [];
		$before = get_option( Settings::OPTION );
		try {
			Settings::update( 'notifications', [ 'enabled' => true, 'min_severity' => 'high', 'recipients' => [ 'owner@example.com' ] ] );
			$wpdb->query( 'UPDATE ' . Db::table( 'findings' ) . " SET notified_at = 1 WHERE notified_at = 0 AND module <> 'coretest'" );
			$wpdb->query( 'UPDATE ' . Db::table( 'events' ) . ' SET notify = 2 WHERE notify = 1' ); // Events of other tests would come in further messages.
			delete_option( 'alastor_notify_last' );
			$a = Findings::upsert( $this->finding() );
			Findings::upsert( $this->finding( [ 'object' => 'y', 'severity' => 'critical' ] ) );
			Findings::upsert( $this->finding( [ 'object' => 'z', 'severity' => 'low' ] ) );
			Notifier::flush();
			$this->assertCount( 1, $GLOBALS['alastor_test_mail'] );
			$this->assertStringContainsString( '2 things to look at', $GLOBALS['alastor_test_mail'][0]['subject'] );
			delete_option( 'alastor_notify_last' );
			Notifier::flush();
			$this->assertCount( 1, $GLOBALS['alastor_test_mail'], 'Nothing is sent twice.' );
		} finally {
			update_option( Settings::OPTION, $before );
			wp_clear_scheduled_hook( 'alastor_notify_flush' );
		}
	}

	private function assertWPError( mixed $value ): void {
		$this->assertInstanceOf( WP_Error::class, $value );
	}
}
