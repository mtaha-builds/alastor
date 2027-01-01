<?php
/**
 * How the modules work together: saving at the same time, requests of ALASTOR to itself, shared texts and shared answers.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Activity\Labels;
use Alastor\Core\{Audit, Cli, Db, Findings, Http, Notifier, Paths, Plugin, Redact, Settings, Vault};
use Alastor\Firewall\{Lists, Loader};
use Alastor\Hardening\{Checks, Probe};
use Alastor\Incident\{Cleaner, Evidence, FileActions, Plan};
use Alastor\Integrity\{Checker, Targets};
use Alastor\Login\{Guard, Store as Logins};
use Alastor\Persistence\MuPlugins;
use Alastor\Scanner\ScanJob;
use PHPUnit\Framework\TestCase;

final class ConnectionsTest extends TestCase {

	private const IP = '8.8.4.78';

	private static int $admin;
	private string $dir;
	private array $server;

	public static function setUpBeforeClass(): void {
		self::$admin = (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0];
	}

	protected function setUp(): void {
		wp_set_current_user( self::$admin );
		$this->server = $_SERVER;
		$this->dir    = str_replace( '\\', '/', WP_CONTENT_DIR ) . '/alastor-connect-test';
		wp_mkdir_p( $this->dir );
	}

	protected function tearDown(): void {
		global $wpdb;
		// Two tests in this class register a 'conntest' channel with
		// Notifier::register_channel(). The Notifier stores channels in a
		// static property, so without an explicit removal the test channel
		// would keep firing (and returning truthy) for every mail-sending
		// test that runs later in the suite, making OwnerAlertsTruthTest /
		// SpamTest believe mail is always delivered. Drop it here.
		$channels = new \ReflectionProperty( Notifier::class, 'channels' );
		$list     = $channels->getValue();
		unset( $list['conntest'] );
		$channels->setValue( null, $list );
		$_SERVER = $this->server;
		$ids     = array_map( 'intval', $wpdb->get_col( 'SELECT id FROM ' . Db::table( 'findings' ) . " WHERE module = 'conntest' OR object LIKE '%alastor-connect-test%'" ) );
		foreach ( $ids as $id ) {
			foreach ( Evidence::list( [ 'finding_id' => $id ] ) as $e ) {
				$wpdb->delete( Db::table( 'incident_evidence' ), [ 'id' => $e['id'] ] );
			}
			$wpdb->delete( Db::table( 'findings' ), [ 'id' => $id ] );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'incident_watches' ) . " WHERE indicators LIKE '%alastor-connect-test%'" );
		foreach ( Vault::list( [ 'search' => 'alastor-connect-test', 'limit' => 200 ] ) as $v ) {
			Vault::delete( $v['id'] );
			$wpdb->delete( Db::table( 'vault' ), [ 'id' => $v['id'] ] );
		}
		// Entries of the activity log stay: they are sealed, and a removed one looks like tampering.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'login_log' ) . ' WHERE ip = %s', self::IP ) );
		Logins::clear( 'ip', Logins::ip_subject( self::IP ) );
		Logins::clear( 'user', Logins::user_subject( 'conntest-nobody' )[0] );
		array_map( 'unlink', array_filter( (array) glob( $this->dir . '/*' ), 'is_file' ) );
		rmdir( $this->dir );
	}

	private function file( string $name, string $text ): string {
		file_put_contents( $this->dir . '/' . $name, $text );
		return 'wp-content/alastor-connect-test/' . $name;
	}

	private function finding( string $object, array $more = [] ): array {
		return Findings::get( Findings::upsert( $more + [ 'module' => 'conntest', 'type' => 'sample', 'rule_id' => 'CT-1', 'rule_version' => '1', 'title' => 'Sample', 'severity' => 'high', 'confidence' => 'high', 'method' => 'signature', 'object_type' => 'file', 'object' => $object ] ) );
	}

	private function call( string $path, array $body = [] ): WP_REST_Response {
		$q = new WP_REST_Request( 'POST', '/alastor/v1' . $path );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		$q->set_header( 'Content-Type', 'application/json' );
		$q->set_body( (string) wp_json_encode( $body ) );
		return rest_do_request( $q );
	}

	private static function hidden( string $class, string $method, mixed ...$args ): mixed {
		return ( new ReflectionMethod( $class, $method ) )->invoke( null, ...$args );
	}

	/** Starts PHP code in its own process, as a second request would. @return array{0:resource,1:resource} */
	private function second( string $code ) {
		$file = $this->dir . '/second.php';
		file_put_contents( $file, "<?php\n\$_SERVER['HTTP_HOST'] = 'localhost'; \$_SERVER['REMOTE_ADDR'] = '127.0.0.1';\nrequire " . var_export( ABSPATH . 'wp-load.php', true ) . ";\n$code\n" );
		$run = proc_open( [ PHP_BINARY, $file ], [ 1 => [ 'pipe', 'w' ], 2 => [ 'file', $this->dir . '/error.txt', 'w' ] ], $pipes );
		$this->assertIsResource( $run );
		return [ $run, $pipes[1] ];
	}

	private function lock_name( string $name ): string {
		global $wpdb;
		return 'alastor_' . md5( DB_NAME . '|' . $wpdb->prefix . '|' . $name );
	}

	public function test_two_saves_at_the_same_moment_keep_both(): void {
		$old = [ 'scanner' => Settings::section( 'scanner' ), 'login' => Settings::section( 'login' ) ];
		try {
			Settings::update( 'scanner', [ 'reread_days' => 7, 'max_mb' => 5 ] );
			Settings::update( 'login', [ 'limit' => true ] );
			$this->assertSame( 7, Settings::get( 'scanner.reread_days' ) ); // This request has read the option now.
			[ $run, $out ] = $this->second( "Alastor\\Core\\Settings::update( 'scanner', [ 'reread_days' => 11 ] ); Alastor\\Core\\Settings::update( 'login', [ 'window' => 33 ] ); echo 'done';" );
			$said = stream_get_contents( $out );
			proc_close( $run );
			$this->assertSame( 'done', $said, (string) file_get_contents( $this->dir . '/error.txt' ) );
			$this->assertSame( 7, Settings::get( 'scanner.reread_days' ), 'The copy in this request is old, as in a real second request.' );

			Settings::update( 'scanner', [ 'max_mb' => 6 ] );
			$this->assertSame( 11, Settings::get( 'scanner.reread_days' ), 'Same section, other value.' );
			$this->assertSame( 6, Settings::get( 'scanner.max_mb' ) );
			$this->assertSame( 33, Settings::get( 'login.window' ), 'Other section.' );
		} finally {
			foreach ( $old as $id => $values ) {
				Settings::update( $id, $values );
			}
		}
	}

	public function test_a_save_waits_for_the_one_before_it(): void {
		$old   = Settings::section( 'scanner' );
		$other = new wpdb( DB_USER, DB_PASSWORD, DB_NAME, DB_HOST );
		$read  = static fn(): int => (int) ( maybe_unserialize( $other->get_var( "SELECT option_value FROM {$GLOBALS['wpdb']->options} WHERE option_name = 'alastor_settings'" ) )['scanner']['reread_days'] ?? 0 );
		try {
			Settings::update( 'scanner', [ 'reread_days' => 7 ] );
			$this->assertSame( '1', $other->get_var( $other->prepare( 'SELECT GET_LOCK(%s, 5)', $this->lock_name( 'settings' ) ) ) );
			[ $run, $out ] = $this->second( "echo \"ready\\n\"; flush(); Alastor\\Core\\Settings::update( 'scanner', [ 'reread_days' => 12 ] ); echo 'done';" );
			$this->assertSame( "ready\n", fgets( $out ) );
			usleep( 1500000 );
			$this->assertSame( 7, $read(), 'It waits.' );
			$other->get_var( $other->prepare( 'SELECT RELEASE_LOCK(%s)', $this->lock_name( 'settings' ) ) );
			$this->assertSame( 'done', stream_get_contents( $out ) );
			proc_close( $run );
			$this->assertSame( 12, $read() );
		} finally {
			$other->close();
			Settings::update( 'scanner', $old );
		}
	}

	public function test_locked_code(): void {
		$other = new wpdb( DB_USER, DB_PASSWORD, DB_NAME, DB_HOST );
		$other->get_var( $other->prepare( 'SELECT GET_LOCK(%s, 5)', $this->lock_name( 'conntest' ) ) );
		$this->assertNull( Db::locked( 'conntest', static fn() => 'ran', 0, true ) );
		$this->assertSame( 'ran', Db::locked( 'conntest', static fn() => 'ran', 0 ), 'Without "must" the work is done late rather than never.' );
		$other->get_var( $other->prepare( 'SELECT RELEASE_LOCK(%s)', $this->lock_name( 'conntest' ) ) );
		$this->assertSame( 'inner', Db::locked( 'conntest', static fn() => Db::locked( 'conntest', static fn() => 'inner', 0, true ), 0, true ), 'The same process may ask again.' );
		try {
			Db::locked( 'conntest', static fn() => throw new LogicException( 'x' ), 0, true );
			$this->fail( 'The error must come through.' );
		} catch ( LogicException ) {
			$this->assertSame( '1', $other->get_var( $other->prepare( 'SELECT IS_FREE_LOCK(%s)', $this->lock_name( 'conntest' ) ) ) );
		}
		$other->close();
		// A database without such locks answers NULL. The work is done then.
		$none = static fn( $sql ) => str_contains( $sql, 'GET_LOCK' ) ? 'SELECT NULL' : $sql;
		add_filter( 'query', $none );
		$this->assertSame( 'ran', Db::locked( 'conntest', static fn() => 'ran', 0, true ) );
		remove_filter( 'query', $none );
	}

	public function test_titles_stay_readable_and_secrets_do_not(): void {
		foreach ( [ 'New application password: name', 'Second step switched off: anna', 'The token: how it is used' ] as $title ) {
			$this->assertSame( $title, Redact::title( $title ) );
			$this->assertSame( $title, Redact::data( [ 'title' => $title ] )['title'] );
		}
		$f = $this->finding( $this->file( 't.txt', 'x' ), [ 'title' => 'New application password: backup tool' ] );
		$this->assertSame( 'New application password: backup tool', $f['title'] );
		foreach ( [ 'password=hunter2hunter2', '{"password":"hunter2hunter2"}', 'Authorization: Bearer hunter2hunter2hunter2' ] as $text ) {
			$this->assertStringNotContainsString( 'hunter2', Redact::text( $text ) );
			$this->assertStringNotContainsString( 'hunter2', Redact::title( $text ) );
		}
	}

	public function test_texts_of_two_modules_for_one_host_are_both_shown(): void {
		Http::allow( 'conntest.example.org', 'First purpose', 'one', 'The version' );
		Http::allow( 'conntest.example.org', 'Second purpose.', 'two', 'The version' );
		$host = array_column( Http::hosts(), null, 'host' )['conntest.example.org'];
		$this->assertSame( 'First purpose. Second purpose.', $host['purpose'] );
		$this->assertSame( 'one, two', $host['module'] );
		$this->assertSame( 1, substr_count( $host['sends'], 'The version' ) );
		$wp = array_column( Http::hosts(), null, 'host' )['api.wordpress.org'];
		$this->assertStringContainsString( 'scanner', $wp['module'] );
		$this->assertStringContainsString( 'integrity', $wp['module'] );
	}

	public function test_evidence_is_kept_for_actions_outside_the_incident_screens(): void {
		$text = "<?php\n// harmless sample\n";
		$f    = $this->finding( $this->file( 'e.php', $text ) );
		$path = "/findings/{$f['id']}/actions/file.quarantine";
		$show = $this->call( "$path/preview" )->get_data();
		$ran  = $this->call( $path, [ 'token' => $show['token'] ] );
		$this->assertSame( 200, $ran->get_status(), (string) wp_json_encode( $ran->get_data() ) );
		$kept = Evidence::list( [ 'finding_id' => $f['id'] ] );
		$this->assertCount( 1, $kept );
		$this->assertSame( hash( 'sha256', $text ), $kept[0]['sha256'] );

		$g = $this->finding( $this->file( 'e2.php', $text ), [ 'rule_id' => 'CT-2' ] );
		$this->assertTrue( Findings::run_action( $g['id'], 'file.quarantine' )['ok'] );
		$this->assertCount( 1, Evidence::list( [ 'finding_id' => $g['id'] ] ), 'Called directly, as WP-CLI does.' );

		$h    = $this->finding( $this->file( 'e3.php', $text ), [ 'rule_id' => 'CT-3' ] );
		$stop = static fn() => new WP_Error( 'conntest', 'No.' );
		add_filter( 'alastor_before_finding_action', $stop );
		$this->assertWPErrorCode( 'conntest', Findings::run_action( $h['id'], 'file.quarantine' ) );
		remove_filter( 'alastor_before_finding_action', $stop );
		$this->assertFileExists( $this->dir . '/e3.php' );
	}

	private function assertWPErrorCode( string $code, mixed $got ): void {
		$this->assertInstanceOf( WP_Error::class, $got );
		$this->assertSame( $code, $got->get_error_code() );
	}

	/** Pretends that the present request is this one. */
	private function request( string $url, string $mark, string $method = 'GET' ): void {
		$_SERVER['REQUEST_METHOD']     = $method;
		$_SERVER['REQUEST_URI']        = (string) preg_replace( '~^https?://[^/]+~', '', $url );
		$_SERVER['HTTP_X_ALASTOR_CHECK'] = $mark;
	}

	public function test_the_mark_of_an_own_request_is_no_pass_for_strangers(): void {
		$url  = home_url( '/?alastor_check=1&n=a%20b' );
		$make = static fn() => self::hidden( Probe::class, 'mark', $url );

		$this->request( $url, '' );
		$this->assertFalse( Probe::is_own_request() );
		$this->request( $url, '1' );
		$this->assertFalse( Probe::is_own_request() );

		$mark = $make();
		$this->request( $url, $mark, 'POST' );
		$this->assertFalse( Probe::is_own_request(), 'Never for a form or a sign-in.' );
		$this->request( home_url( '/wp-login.php' ), $mark );
		$this->assertFalse( Probe::is_own_request(), 'Another address.' );
		$this->request( $url, substr( $mark, 0, -1 ) . ( str_ends_with( $mark, '0' ) ? '1' : '0' ) );
		$this->assertFalse( Probe::is_own_request(), 'Changed signature.' );
		$this->request( $url, preg_replace( '/^\d+/', (string) ( time() + 60 ), $mark ) );
		$this->assertFalse( Probe::is_own_request(), 'Changed time.' );

		$this->request( $url, $mark );
		$this->assertTrue( Probe::is_own_request() );
		$this->assertTrue( Probe::is_own_request(), 'The same request may ask twice.' );
		preg_match( '/:([0-9a-f]{24}):/', $mark, $m );
		$this->assertFalse( self::hidden( Probe::class, 'first_use', $m[1] ), 'The next request with this mark is a copy.' );
	}

	public function test_a_blocked_address_and_the_site_itself(): void {
		$ip = '127.0.0.1';
		if ( ! str_contains( home_url(), 'localhost' ) ) {
			$this->markTestSkipped( 'Needs a site on this computer.' );
		}
		$old   = Settings::section( 'firewall' );
		$lists = get_option( 'alastor_fw_lists', null );
		$index = get_option( 'alastor_fw_index', null );
		try {
			Settings::update( 'firewall', [ 'mode' => 'block' ] );
			foreach ( [ $ip, '::1' ] as $one ) {
				Lists::add( 'block', $one, 'conntest', 1 );
			}
			$own    = Probe::get( home_url( '/?alastor_check=2' ) );
			$guest  = wp_remote_retrieve_response_code( wp_remote_get( home_url( '/?alastor_check=2' ), [ 'timeout' => 20 ] ) );
			$forged = wp_remote_retrieve_response_code( wp_remote_get( home_url( '/?alastor_check=3' ), [ 'timeout' => 20, 'headers' => [ 'X-Alastor-Check' => self::hidden( Probe::class, 'mark', home_url( '/?alastor_check=2' ) ) ] ] ) );
		} finally {
			Settings::update( 'firewall', $old );
			null === $lists ? delete_option( 'alastor_fw_lists' ) : update_option( 'alastor_fw_lists', $lists );
			null === $index ? delete_option( 'alastor_fw_index' ) : update_option( 'alastor_fw_index', $index );
		}
		$this->assertSame( 200, $own['status'], $own['error'] );
		$this->assertSame( 403, $guest );
		$this->assertSame( 403, $forged );
	}

	public function test_only_wrong_passwords_and_codes_count_as_failed(): void {
		$_SERVER['REMOTE_ADDR'] = self::IP;
		unset( $_SERVER['HTTP_X_ALASTOR_CHECK'], $_SERVER['HTTP_X_FORWARDED_FOR'] );
		$row = static fn( string $kind ) => 'ip' === $kind ? Logins::row( 'ip', Logins::ip_subject( self::IP ) ) : Logins::row( 'user', Logins::user_subject( 'conntest-nobody' )[0] );
		foreach ( [ 'alastor_geo_blocked', 'alastor_geo_wait', 'alastor_two_step', 'alastor_lockdown', 'alastor_captcha' ] as $code ) {
			Guard::count( 'conntest-nobody', $code, 'form' );
			$this->assertNull( $row( 'ip' ), $code );
			$this->assertNull( $row( 'user' ), $code );
			$this->assertNotSame( $code, Logins::reason( $code ), 'The log has words for it.' );
		}
		$this->assertNotSame( Logins::reason( 'alastor_two_step' ), Logins::reason( 'alastor_geo_wait' ) );
		Guard::count( 'conntest-nobody', 'alastor_geo_code', 'form' );
		$this->assertSame( 1, $row( 'ip' )['fails'] );
		$this->assertNull( $row( 'user' ), 'A wrong code does not lock the account.' );
		Guard::count( 'conntest-nobody', 'incorrect_password', 'form' );
		$this->assertSame( 2, $row( 'ip' )['fails'] );
		$this->assertSame( 1, $row( 'user' )['fails'] );

		$url = home_url( '/?alastor_check=4' );
		$this->request( $url, self::hidden( Probe::class, 'mark', $url ) );
		Guard::count( 'conntest-nobody', 'incorrect_password', 'form' );
		$this->assertSame( 2, $row( 'ip' )['fails'], 'A request of ALASTOR itself.' );
	}

	public function test_the_own_firewall_loader_is_recognised(): void {
		$had = Loader::state();
		if ( 'foreign' === $had ) {
			$this->markTestSkipped( 'Somebody else is testing the loader.' );
		}
		try {
			$this->assertTrue( Loader::install() );
			$rel  = Paths::rel( (string) realpath( Loader::target() ) );
			$item = $this->mu_plugin();
			$this->assertTrue( $item['own'] );
			$this->assertArrayNotHasKey( 'signals', $item );
			$this->assertContains( $rel, Targets::get( 'area:mu-plugins' )['exclude'] );
			// One more line and it is no longer ours.
			file_put_contents( Loader::target(), "\n// changed", FILE_APPEND );
			$this->assertFalse( Loader::is_ours( Loader::target() ) );
			$this->assertArrayNotHasKey( 'own', $this->mu_plugin() );
		} finally {
			file_put_contents( Loader::target(), (string) file_get_contents( Loader::source() ) );
			if ( 'off' === $had ) {
				Loader::remove();
			}
		}
	}

	private function mu_plugin(): array {
		$items = ( new MuPlugins() )->scan( [], new Alastor\Core\Budget( 10 ) )['items'];
		return array_values( array_filter( $items, static fn( $i ) => str_contains( $i['object'], 'alastor-firewall.php' ) ) )[0];
	}

	public function test_hardening_titles_say_what_is_wrong(): void {
		$this->assertSame( 'PHP can run in the uploads folder', Checks::problem( 'uploads_php' ) );
		foreach ( array_diff( array_keys( Checks::all() ), [ 'prefix' ] ) as $id ) { // The prefix is information only.
			$this->assertNotSame( 'none', Checks::problem( $id, 'none' ), "$id has no text of its own." );
		}
	}

	public function test_comparison_copies_cannot_be_deleted_anywhere(): void {
		$this->file( 'b.txt', 'baseline' );
		$id = Vault::put( $this->dir . '/b.txt', [ 'kind' => 'baseline' ] );
		$this->assertIsInt( $id );
		$this->assertSame( 409, $this->call( '/incident/quarantine/delete/preview', [ 'ids' => [ $id ] ] )->get_status() );
		$cli = Cli::call( 'quarantine', [ 'delete', (string) $id ], [ 'yes' => true ] );
		$this->assertFalse( $cli['ok'] );
		$this->assertSame( 'baseline', Vault::read( $id ) );
		$copy = Vault::put( $this->dir . '/b.txt', [ 'kind' => 'copy' ] );
		$this->assertTrue( Cli::call( 'quarantine', [ 'delete', (string) $copy ], [ 'yes' => true ] )['ok'] );
	}

	public function test_backup_module_answers_for_the_clean_up(): void {
		global $wpdb;
		$this->assertSame( [ 'at' => 5 ], apply_filters( 'alastor_backup_status', [ 'at' => 5 ] ), 'An answer that is there stays.' );
		$t    = \Alastor\Backup\Store::table();
		$add  = static function ( array $row ) use ( $wpdb, $t ): int {
			$wpdb->insert( $t, $row + [ 'uid' => 'conntest' . bin2hex( random_bytes( 6 ) ), 'kind' => 'manual', 'state' => 'ready', 'what' => 'both', 'note' => 'conntest', 'created_at' => time() + 10 ] );
			return (int) $wpdb->insert_id;
		};
		try {
			$before = apply_filters( 'alastor_backup_status', null );
			$add( [ 'what' => 'db', 'created_at' => time() + 30 ] );
			$add( [ 'state' => 'failed', 'created_at' => time() + 31 ] );
			$add( [ 'kind' => 'update', 'created_at' => time() + 32 ] );
			$this->assertSame( $before, apply_filters( 'alastor_backup_status', null ), 'Parts and failed ones do not count.' );
			if ( null === $before ) {
				$text = \Alastor\Incident\Backups::status()['text'];
				$this->assertStringContainsString( 'no complete backup', $text );
				$this->assertStringContainsString( 'only the database', $text );
				$this->assertStringNotContainsString( 'integrity check', $text );
				$add( [ 'what' => 'files', 'verified_at' => time(), 'created_at' => time() + 33 ] );
				$text = \Alastor\Incident\Backups::status()['text'];
				$this->assertStringContainsString( 'only the files', $text );
				$this->assertStringContainsString( 'passed the integrity check', $text );
			}
			$add( [ 'verified_at' => time(), 'created_at' => time() + 20 ] );
			$add( [ 'created_at' => time() + 40 ] );
			$got = apply_filters( 'alastor_backup_status', null );
			$this->assertTrue( $got['verified'], 'A checked one before a newer one that nobody checked.' );
			$this->assertSame( 'conntest', $got['label'] );
			$this->assertSame( 'ok', \Alastor\Incident\Backups::status()['level'] );
		} finally {
			$wpdb->query( "DELETE FROM $t WHERE note = 'conntest'" );
		}
	}

	public function test_scanner_names_the_block_and_the_cleaner_checks_it(): void {
		$own  = "<?php\n/** Own file. */\nfunction own() { return 1; }\n";
		$bad  = "<?php \$a = 'x'; ?>";
		$rel  = $this->file( 'k.php', $bad . $own );
		$file = $this->dir . '/k.php';
		$b    = Cleaner::find_block( $file, $bad . $own, [ 1 ] );
		$this->assertSame( [ 0, strlen( $bad ), hash( 'sha256', $bad ), false ], [ $b['offset'], $b['length'], $b['sha256'], $b['exact'] ] );
		$plan = Cleaner::plan( $this->finding( $rel, [ 'evidence' => [ 'block' => $b ] ] ) );
		$this->assertIsArray( $plan );
		$this->assertSame( $own, $plan['after'] );
		$this->assertFalse( $plan['exact'], 'The preview keeps its warning.' );
		$this->assertInstanceOf( WP_Error::class, Cleaner::plan( $this->finding( $rel, [ 'rule_id' => 'CT-2', 'evidence' => [ 'block' => [ 'sha256' => str_repeat( '0', 64 ) ] + $b ] ] ) ) );
		$this->assertNull( Cleaner::find_block( $file, $bad . $own, [ 3 ] ), 'The line is in the own code.' );
	}

	public function test_replace_comes_before_remove(): void {
		$rel  = $this->file( 'o.php', "<?php \$a = 'x'; ?><?php\necho 1;\n" );
		$more = [ 'method' => 'integrity', 'type' => 'integrity.modified', 'actions' => [ 'integrity.restore' ], 'evidence' => [ 'line' => 1 ] ];
		$f    = $this->finding( $rel, $more );
		$this->assertFalse( FileActions::usable( $f, FileActions::CLEAN ) );
		$this->assertTrue( FileActions::usable( $f, FileActions::RESTORE ) );
		$this->assertTrue( FileActions::usable( [ 'actions' => [] ] + $f, FileActions::CLEAN ), 'Without the other one it is offered.' );
		$items = [];
		foreach ( Plan::make()['groups'] as $g ) {
			$items += array_column( $g['items'], null, 'id' );
		}
		$this->assertSame( FileActions::RESTORE, $items[ $f['id'] ]['action'] );
		$this->assertTrue( $items[ $f['id'] ]['batch'] );
	}

	public function test_the_module_that_reported_a_file_looks_again(): void {
		$bad   = "<?php\n" . 'ev' . "al( \$_PO" . "ST['x'] );\n"; // Put together here, never run.
		$rel   = $this->file( 'w.php', $bad );
		$rules = array_column( ( new ScanJob() )->check( $rel, $bad, hash( 'sha256', $bad ) ), 'rule_id' );
		$this->assertNotEmpty( $rules );
		$f   = [ 'module' => 'scanner', 'rule_id' => $rules[0], 'status' => 'resolved', 'object_type' => 'file', 'object' => $rel, 'evidence' => [] ];
		$was = [ 'open' => false, 'existed' => true, 'sha256' => '', 'bad' => [] ];
		$ask = static fn( array $f, array $was ) => apply_filters( 'alastor_recheck_finding', null, $f, $was )['state'] ?? null;
		$this->assertSame( 'returned', $ask( $f, $was ) );
		$this->assertSame( 'present', $ask( $f, [ 'open' => true ] + $was ) );
		$this->file( 'w.php', "<?php\necho 1;\n" );
		$this->assertSame( 'clean', $ask( $f, $was ) );
		$this->assertNull( $ask( $f, [ 'existed' => false ] + $was ), 'A file that is back is not called clean.' );
		$this->assertNull( $ask( [ 'module' => 'conntest' ] + $f, $was ) );

		$i = [ 'module' => 'integrity', 'evidence' => [ 'expected' => md5( "<?php\necho 1;\n" ) ] ] + $f;
		$this->assertSame( 'clean', $ask( $i, $was ) );
		$this->file( 'w.php', "<?php\necho 2;\n" );
		$this->assertNull( $ask( $i, $was ) );
		unlink( $this->dir . '/w.php' );
		$this->assertNull( $ask( $f, $was ) );
	}

	/** Every action that the code writes to the log has words and an area. */
	public function test_every_logged_action_has_a_label(): void {
		$names = [];
		foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( ALASTOR_DIR . 'includes', FilesystemIterator::SKIP_DOTS ) ) as $f ) {
			if ( 'php' === $f->getExtension() && preg_match_all( "/Audit::log\\(([^;]{1,160})/", (string) file_get_contents( $f->getPathname() ), $m ) ) {
				foreach ( $m[1] as $args ) {
					preg_match_all( "/'([a-z_]+\\.[a-z_]+)'/", explode( ', ', $args, 2 )[0], $n );
					$names = array_merge( $names, $n[1] );
				}
			}
		}
		foreach ( array_keys( \Alastor\Persistence\Actions::all() ) as $id ) {
			$names[] = 'persistence.' . $id;
		}
		foreach ( array_keys( \Alastor\Tripwires\Hits::KINDS ) as $id ) {
			$names[] = 'tripwire.' . $id;
		}
		$names = array_diff( array_unique( [ ...$names, 'job.completed', 'job.completed_with_warnings', 'job.failed', 'job.paused', 'job.resumed', 'spam.spam', 'spam.not_spam', 'notification.sent', 'notification.skipped', 'notification.failed', 'backup.copy_sent', 'backup.copy_checked', 'backup.copy_fetched' ] ), [ 'backup.copy_', 'persistence.accept' ] );
		$this->assertGreaterThan( 100, count( $names ) );
		$bare = array_filter( $names, static fn( $n ) => Labels::title( $n ) === ucfirst( str_replace( [ '.', '_' ], [ ': ', ' ' ], $n ) ) );
		$this->assertSame( [], array_values( $bare ) );
		$prefixes = Labels::prefixes( array_column( Labels::areas(), 'id' ) );
		$lost     = array_filter( $names, static fn( $n ) => ! array_filter( $prefixes, static fn( $p ) => str_starts_with( $n, $p ) ) );
		$this->assertSame( [], array_values( $lost ) );
	}

	public function test_messages_name_the_event_as_it_was(): void {
		$title = static fn( string $action, array $context = [], string $outcome = 'success' ) => self::hidden( Notifier::class, 'event_title', [ 'action' => $action, 'context' => Db::encode( $context ), 'outcome' => $outcome, 'object' => 'x' ] );
		$own   = $title( 'plugin.deactivated', [ 'self' => true ] );
		$other = $title( 'plugin.deactivated' );
		$this->assertStringContainsString( 'ALASTOR', $own );
		$this->assertStringNotContainsString( 'ALASTOR', $other );
		$this->assertNotSame( $other, $title( 'plugin.deactivated', [], 'failed' ), 'It was not switched off then.' );
		$this->assertSame( Labels::title( 'user.role_changed' ), $title( 'user.role_changed' ) );
		$events = Settings::defaults( 'notifications' )['events'];
		foreach ( [ 'backup.failed', 'twofactor.disabled', 'twofactor.recovery_code_used' ] as $name ) {
			$this->assertContains( $name, $events );
		}
	}

	public function test_a_skipped_message_is_logged_as_skipped_with_its_subject(): void {
		$say = 'skipped';
		Notifier::register_channel( 'conntest', 'Test', static function () use ( &$say ) {
			return $say;
		}, static fn() => false );
		$send = static fn() => self::hidden( Notifier::class, 'deliver', 'conntest', [ 'kind' => 'alert', 'subject' => 'conntest subject', 'items' => [] ] );
		$last = static fn() => Audit::query( [ 'object' => 'conntest', 'per_page' => 1 ] )['items'][0];
		$this->assertSame( 'skipped', $send() );
		$this->assertSame( [ 'notification.skipped', 'conntest subject' ], [ $last()['action'], ( (array) $last()['context'] )['subject'] ] );
		$say = true;
		$this->assertTrue( $send() );
		$this->assertSame( 'notification.sent', $last()['action'] );
		$say = new WP_Error( 'x', 'Broken' );
		$this->assertInstanceOf( WP_Error::class, $send() );
		$this->assertSame( 'notification.failed', $last()['action'] );
	}

	public function test_a_second_process_sends_nothing(): void {
		global $wpdb;
		$other = new wpdb( DB_USER, DB_PASSWORD, DB_NAME, DB_HOST );
		$sent  = 0;
		$on    = true;
		Notifier::register_channel( 'conntest', 'Test', static function () use ( &$sent ) {
			++$sent;
			return true;
		}, static function () use ( &$on ) {
			return $on;
		} );
		$old  = Settings::section( 'notifications' );
		$last = get_option( 'alastor_notify_digest', null );
		$wpdb->insert( Db::table( 'events' ), [ 'created_at' => time(), 'action' => 'backup.failed', 'object' => 'conntest', 'level' => 'critical', 'notify' => 1 ] );
		try {
			Settings::update( 'notifications', [ 'enabled' => true, 'digest' => 'daily' ] );
			$other->get_var( $other->prepare( 'SELECT GET_LOCK(%s, 5)', $this->lock_name( 'notify' ) ) );
			Notifier::flush();
			$this->assertSame( 0, $sent );
			update_option( 'alastor_notify_digest', wp_date( 'Y-m-d' ), false );
			Notifier::digest();
			$this->assertSame( 0, $sent, 'The summary of today went out already.' );
			update_option( 'alastor_notify_digest', '2020-01-01', false );
			Notifier::digest();
			Notifier::digest();
			$this->assertSame( 1, $sent );
		} finally {
			$on = false;
			$other->close();
			Settings::update( 'notifications', $old );
			null === $last ? delete_option( 'alastor_notify_digest' ) : update_option( 'alastor_notify_digest', $last, false );
		}
	}

	public function test_privacy_rows_say_when_data_leaves_the_site(): void {
		$leaves = static fn( string $id ) => (bool) array_filter( Plugin::module( $id )->privacy(), static fn( $r ) => ! empty( $r['leaves_site'] ) );
		foreach ( [ 'vulnerability' => [ 'enabled' => true ], 'backup' => [ 'destination' => 'sftp' ] ] as $id => $set ) {
			$fake = static function ( $all ) use ( $id, $set ) {
				$all        = is_array( $all ) ? $all : [];
				$all[ $id ] = $set + ( $all[ $id ] ?? [] );
				return $all;
			};
			add_filter( 'option_alastor_settings', $fake );
			$this->assertTrue( $leaves( $id ), $id );
			remove_filter( 'option_alastor_settings', $fake );
		}
	}

	public function test_new_security_keys_never_empty_a_waiting_message(): void {
		global $wpdb;
		$t = Db::table( 'deliveries' );
		$wpdb->insert( $t, [ 'created_at' => time(), 'updated_at' => time(), 'channel' => 'conntest', 'kind' => 'alert', 'subject' => 'conntest', 'state' => 'failed', 'payload' => 'cipher' ] );
		$id   = (int) $wpdb->insert_id;
		$read = static fn() => $wpdb->get_var( $wpdb->prepare( "SELECT payload FROM $t WHERE id = %d", $id ) );
		try {
			// Only the row of this test is converted; the others answer "not readable" and must stay as well.
			\Alastor\Notifications\Log::rekey( static fn( string $c ): ?string => null );
			$this->assertSame( 'cipher', $read() );
			\Alastor\Notifications\Log::rekey( static fn( string $c ): ?string => 'cipher' === $c ? 'new' : null );
			$this->assertSame( 'new', $read() );
		} finally {
			$wpdb->delete( $t, [ 'id' => $id ] );
		}
	}
}
