<?php
/**
 * One test for each fault found in the review of the core.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Admin, Audit, Budget, Crypto, Db, Findings, Http, Job, JobHandler, Jobs, Lifecycle, Notifier, Paths, Plugin, Recovery, Redact, Settings, StartableJob, StepResult, Vault};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

final class CoreReviewTest extends TestCase {

	use OwnTables;

	private static int $admin;
	private string $dir;

	public static function setUpBeforeClass(): void {
		self::$admin = (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0];
	}

	protected function setUp(): void {
		wp_set_current_user( self::$admin );
		$this->dir = str_replace( '\\', '/', WP_CONTENT_DIR ) . '/alastor-review-test-' . bin2hex( random_bytes( 4 ) );
		mkdir( $this->dir );
	}

	protected function tearDown(): void {
		global $wpdb;
		self::remove( $this->dir );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) . " WHERE module = 'reviewtest'" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'suppressions' ) . " WHERE rule_id LIKE 'RT-%'" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'jobs' ) . " WHERE type LIKE 'reviewtest.%'" );
		// Entries of the activity log stay: they are sealed, and a removed one looks like tampering.
		Http::$resolver = null;
	}

	private static function remove( string $dir ): void {
		foreach ( array_diff( (array) scandir( $dir ), [ '.', '..' ] ) as $name ) {
			is_dir( "$dir/$name" ) ? self::remove( "$dir/$name" ) : unlink( "$dir/$name" );
		}
		rmdir( $dir );
	}

	/** Calls a private method. */
	private static function call( string $class, string $method, mixed ...$args ): mixed {
		return ( new ReflectionMethod( $class, $method ) )->invoke( null, ...$args );
	}

	/** One notice after the activation: once, only for people with the right, not for a whole network. */
	public function test_the_notice_after_the_activation_comes_once(): void {
		$old  = get_option( Lifecycle::WELCOME );
		$show = static function (): string {
			ob_start();
			Admin::welcome();
			return (string) ob_get_clean();
		};
		update_option( Lifecycle::WELCOME, time() );
		wp_set_current_user( 0 );
		$this->assertSame( '', $show() );
		$this->assertNotFalse( get_option( Lifecycle::WELCOME ), 'It waits for somebody with the right.' );
		wp_set_current_user( self::$admin );
		$first = $show();
		$this->assertStringContainsString( 'admin.php?page=alastor', $first );
		$this->assertStringContainsString( 'is-dismissible', $first );
		$this->assertSame( '', $show() );
		$this->assertFalse( get_option( Lifecycle::WELCOME ) );
		Lifecycle::activate();
		$done = self::call( Lifecycle::class, 'checked' );
		$this->assertSame( ! $done, (bool) get_option( Lifecycle::WELCOME ), 'Whoever has checked before needs no first check.' );
		delete_option( Lifecycle::WELCOME );
		$old && update_option( Lifecycle::WELCOME, $old );
	}

	/** Runs PHP code in a new process. $before runs before WordPress loads. */
	private function php( string $code, string $before = '', array $flags = [] ): string {
		$file = $this->dir . '/run.php';
		file_put_contents( $file, "<?php\n\$_SERVER['HTTP_HOST'] = 'localhost'; \$_SERVER['REMOTE_ADDR'] = '127.0.0.1';\n$before\nrequire " . var_export( ABSPATH . 'wp-load.php', true ) . ";\n$code\n" );
		$out = [];
		exec( implode( ' ', array_map( 'escapeshellarg', array_merge( [ PHP_BINARY ], $flags, [ $file ] ) ) ) . ' 2>&1', $out );
		unlink( $file );
		return implode( "\n", $out );
	}

	private function finding( array $more = [] ): array {
		return $more + [ 'module' => 'reviewtest', 'type' => 'sample', 'rule_id' => 'RT-1', 'title' => 'Sample', 'severity' => 'medium', 'confidence' => 'medium', 'method' => 'heuristic', 'object_type' => 'file', 'object' => 'wp-content/reviewtest.txt' ];
	}

	private function post( string $path, array $body = [] ): WP_REST_Response {
		$q = new WP_REST_Request( 'POST', '/alastor/v1' . $path );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		$q->set_header( 'Content-Type', 'application/json' );
		$q->set_body( wp_json_encode( (object) $body ) );
		return rest_do_request( $q );
	}

	/** A job whose parts are the given functions. */
	private function job( array $parts = [], string $type = 'reviewtest.job' ): JobHandler {
		$h = new class( $parts, $type ) implements JobHandler {
			public array $calls = [ 'start' => 0, 'step' => 0, 'finish' => 0 ];
			public function __construct( private array $parts, private string $type ) {}
			private function part( string $name, Job $job, mixed $default ): mixed {
				++$this->calls[ $name ];
				return isset( $this->parts[ $name ] ) ? $this->parts[ $name ]( $job ) ?? $default : $default;
			}
			public function type(): string { return $this->type; }
			public function label(): string { return 'Review'; }
			public function start( Job $job ): array { return $this->part( 'start', $job, [ 'n' => 0 ] ); }
			public function step( Job $job, array $c, Budget $b ): StepResult { return $this->part( 'step', $job, StepResult::done( $c ) ); }
			public function finish( Job $job, array $c ): array { return $this->part( 'finish', $job, [] ); }
		};
		Jobs::register( $h );
		return $h;
	}

	/** Settings for this process only, so tests that run at the same time do not meet. */
	private function with_settings( array $sections, callable $code ): void {
		$all    = (array) get_option( Settings::OPTION, [] );
		$filter = static fn() => array_replace_recursive( $all, $sections );
		add_filter( 'pre_option_' . Settings::OPTION, $filter );
		try {
			$code();
		} finally {
			remove_filter( 'pre_option_' . Settings::OPTION, $filter );
		}
	}

	public function test_01_an_existing_key_is_never_replaced(): void {
		global $wpdb;
		$name = 'alastor_reviewtest_key';
		$key  = random_bytes( 32 );
		try {
			get_option( $name ); // The cache now says that the option does not exist.
			$wpdb->insert( $wpdb->options, [ 'option_name' => $name, 'option_value' => base64_encode( $key ), 'autoload' => 'no' ] ); // Another request stores one.
			$this->assertSame( bin2hex( $key ), bin2hex( Crypto::stored_key( $name ) ) );
			$this->assertSame( bin2hex( $key ), bin2hex( Crypto::stored_key( $name ) ) );
			$wpdb->update( $wpdb->options, [ 'option_value' => 'damaged' ], [ 'option_name' => $name ] );
			wp_cache_delete( $name, 'options' );
			try {
				Crypto::stored_key( $name );
				$this->fail( 'A damaged key must not be replaced.' );
			} catch ( RuntimeException ) {
				$this->assertSame( 'damaged', $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM $wpdb->options WHERE option_name = %s", $name ) ) );
			}
			$wpdb->delete( $wpdb->options, [ 'option_name' => $name ] );
			wp_cache_delete( $name, 'options' );
			$this->assertSame( bin2hex( Crypto::stored_key( $name ) ), bin2hex( base64_decode( get_option( $name ) ) ), 'A missing key is created and found.' );
		} finally {
			delete_option( $name );
		}
		$this->assertIsString( get_option( Vault::KEY ), 'The vault key exists before the first quarantine.' );
	}

	public function test_02_too_little_memory_or_time_does_not_switch_a_module_off(): void {
		$error = static fn( $type, $message ) => Plugin::is_code_error( [ 'type' => $type, 'message' => $message, 'file' => '', 'line' => 1 ] );
		$this->assertFalse( $error( E_ERROR, 'Allowed memory size of 134217728 bytes exhausted (tried to allocate 20480 bytes)' ) );
		$this->assertFalse( $error( E_ERROR, 'Out of memory (allocated 2097152) (tried to allocate 20480 bytes)' ) );
		$this->assertFalse( $error( E_ERROR, 'Maximum execution time of 30 seconds exceeded' ) );
		$this->assertFalse( $error( E_WARNING, 'anything' ) );
		$this->assertTrue( $error( E_PARSE, 'syntax error, unexpected token' ) );
		$this->assertTrue( $error( E_COMPILE_ERROR, 'Declaration of A::b() must be compatible with C::b()' ) );
	}

	public function test_02_a_stopped_module_is_tried_again(): void {
		$before = static fn( $until ) => '$GLOBALS["wp_filter"]["pre_option_alastor_module_faults"][10]["t"] = [ "accepted_args" => 1, "function" => static fn() => [ "Reports" => [ "stamp" => ( new ReflectionMethod( "Alastor\\Core\\Plugin", "stamp" ) )->invoke( null, "Reports" ), "text" => "x", "at" => time(), "until" => time() + ' . $until . ' ] ] ];';
		$code   = 'echo "started:" . (int) ( null !== Alastor\Core\Plugin::module( "reports" ) );';
		$this->assertStringContainsString( 'started:0', $this->php( $code, $before( 300 ) ) );
		$this->assertStringContainsString( 'started:1', $this->php( $code, $before( -1 ) ) );
	}

	public function test_03_walk_finds_every_file_under_any_locale(): void {
		$names = [ 'a.php', 'B-shell.php', 'c.php', 'D-shell.php', 'e.php', '_f.php' ];
		foreach ( $names as $n ) {
			file_put_contents( "$this->dir/$n", 'x' );
		}
		$old = setlocale( LC_ALL, '0' );
		try {
			if ( ! setlocale( LC_ALL, 'English_United States.1252', 'en_US.UTF-8', 'en_US.utf8', 'en_GB.UTF-8' ) ) {
				$this->markTestSkipped( 'No other locale is installed.' );
			}
			$state = [];
			$found = [];
			do {
				$r     = Paths::walk( $this->dir, $state, new Budget( 5 ), [ 'max' => 1 ] );
				$state = $r['state'];
				$found = array_merge( $found, array_map( 'basename', $r['files'] ) );
			} while ( ! $r['done'] && count( $found ) < 20 );
		} finally {
			setlocale( LC_ALL, 'C' );
			if ( ! str_contains( (string) $old, ';' ) ) {
				setlocale( LC_ALL, $old );
			}
		}
		sort( $found );
		sort( $names );
		$this->assertSame( $names, $found );
	}

	public function test_04_a_dismissal_ends_when_the_content_or_the_severity_changes(): void {
		$one = [ 'evidence' => [ 'long' => str_repeat( 'x', 1900 ), 'sha256' => str_repeat( 'a', 64 ) ] ];
		$two = [ 'evidence' => [ 'sha256' => str_repeat( 'b', 64 ) ] ];
		$id  = Findings::upsert( $this->finding( $one ) );
		$this->assertTrue( Findings::set_status( $id, 'dismissed', 'ok file' ) );
		Findings::upsert( $this->finding( $one + [ 'severity' => 'low' ] ) );
		$this->assertSame( 'dismissed', Findings::get( $id )['status'], 'The same content stays dismissed.' );
		$told = 0;
		add_action( 'alastor_finding_reopened', $hook = static function ( $f ) use ( &$told, $id ) {
			$told += $f['id'] === $id ? 1 : 0;
		} );
		Findings::upsert( $this->finding( $two ) );
		$f = Findings::get( $id );
		$this->assertSame( 'reopened', $f['status'] );
		$this->assertStringContainsString( 'changed', $f['status_reason'] );
		$this->assertSame( 1, $told );

		Findings::set_status( $id, 'dismissed', 'still ok' );
		Findings::upsert( $this->finding( $two + [ 'severity' => 'critical' ] ) );
		$this->assertSame( 'reopened', Findings::get( $id )['status'], 'A worse result is shown.' );
		remove_action( 'alastor_finding_reopened', $hook );
	}

	public function test_04_the_file_itself_is_compared_when_a_module_gives_no_hash(): void {
		$file = $this->dir . '/plain.txt';
		file_put_contents( $file, 'first' );
		$f  = $this->finding( [ 'object' => Paths::rel( $file ) ] );
		$id = Findings::upsert( $f );
		Findings::set_status( $id, 'dismissed', 'ok file' );
		Findings::upsert( $f );
		$this->assertSame( 'dismissed', Findings::get( $id )['status'] );
		file_put_contents( $file, 'second' );
		Findings::upsert( $f );
		$this->assertSame( 'reopened', Findings::get( $id )['status'] );
	}

	public function test_04_an_old_dismissed_finding_is_removed_and_does_not_come_back_as_new(): void {
		global $wpdb;
		$id = Findings::upsert( $this->finding() );
		$this->assertTrue( Findings::set_status( $id, 'dismissed', 'Known and fine.' ) );
		Findings::prune();
		$this->assertNotNull( Findings::get( $id ), 'A fresh one stays.' );
		$old = time() - 4000 * DAY_IN_SECONDS;
		$wpdb->update( Db::table( 'findings' ), [ 'last_seen' => $old, 'status_at' => $old ], [ 'id' => $id ] );
		Findings::prune();
		$this->assertNull( Findings::get( $id ) );
		$again = Findings::get( Findings::upsert( $this->finding() ) );
		$this->assertSame( [ 'dismissed', 'Known and fine.' ], [ $again['status'], $again['status_reason'] ] );
		Findings::set_status( $again['id'], 'resolved' );
	}

	public function test_04_temporary_names_do_not_show_the_code_of_a_php_file(): void {
		$this->assertMatchesRegularExpression( '~^/a/b/\.alastor-[0-9a-f]{16}\.tmp\.php$~', Paths::temp( '/a/b/wp-config.php' ) );
		$this->assertStringEndsWith( '.tmp.php', Paths::temp( '/a/b/x.PHTML' ) );
		$this->assertStringEndsWith( '.tmp', Paths::temp( '/a/b/photo.jpg' ) );
	}

	public function test_04_the_policy_text_names_every_time_and_the_cookie(): void {
		$text = \Alastor\Core\Privacy::policy_text();
		foreach ( [ 'alastor_device_', 'browser', 'made by users', sprintf( 'for %d days on this server', Settings::get( 'general.event_retention_days' ) ), sprintf( 'keep it for %d days', Settings::get( 'login.log_days' ) ) ] as $part ) {
			$this->assertStringContainsString( $part, $text );
		}
	}

	public function test_04_records_of_single_features_are_exported_and_erased(): void {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/user.php';
		$mail = 'alastor-records@example.org';
		wp_delete_user( (int) username_exists( 'alastor_records_test' ) );
		$id  = wp_insert_user( [ 'user_login' => 'alastor_records_test', 'user_pass' => wp_generate_password(), 'user_email' => $mail, 'role' => 'subscriber' ] );
		$ip  = '203.0.113.77';
		$row = [ 'created_at' => time(), 'last_at' => time(), 'title' => 'Test', 'path' => '/x', 'ip' => $ip, 'agent' => 'Browser X', 'matches' => '[{"text":"typed by the person"}]' ];
		$wpdb->insert( Db::table( 'fw_events' ), $row + [ 'same' => md5( 'mine' . $id ), 'user_id' => $id ] );
		$mine = (int) $wpdb->insert_id;
		$wpdb->insert( Db::table( 'fw_events' ), $row + [ 'same' => md5( 'stranger' . $id ), 'user_id' => 0 ] );
		$stranger = (int) $wpdb->insert_id;
		$items    = Db::table( 'persistence_items' );
		foreach ( [ [ 'admins', 'user:' . $id, 'gone' ], [ 'app_passwords', $id . ':abc', 'known' ], [ 'app_passwords', $id . '1:abc', 'gone' ] ] as [ $surface, $key, $state ] ) {
			$wpdb->insert( $items, [ 'surface' => $surface, 'item_key' => $key, 'item_hash' => sha1( $key ), 'label' => 'alastor_records_test', 'state' => $state, 'data' => Db::encode( [ 'login' => 'alastor_records_test', 'email' => $mail ] ) ] );
		}
		$log = Db::table( 'session_log' );
		$ses = Db::table( 'session_guard' );
		$wpdb->insert( $log, [ 'same' => sha1( 'mine' . $id ), 'user_id' => $id, 'name' => 'alastor_records_test', 'outcome' => 'noted', 'browser' => 'Browser X', 'ip' => $ip, 'country' => 'SE', 'asn' => 64500, 'first_at' => time(), 'last_at' => time() ] );
		$noted = (int) $wpdb->insert_id;
		$wpdb->insert( $ses, [ 'id' => str_pad( (string) $id, 24, 'a' ), 'user_id' => $id, 'state' => '{"browsers":[{"family":"Firefox","system":"Linux"}],"places":[{"country":"SE"},{"country":"SE"}]}', 'ip' => $ip, 'created_at' => time(), 'seen_at' => time(), 'expires_at' => time() + 60 ] );
		$left = static fn() => $wpdb->get_col( "SELECT item_key FROM $items WHERE label = 'alastor_records_test' ORDER BY id" );
		try {
			$this->assertArrayHasKey( 'alastor-records', apply_filters( 'wp_privacy_personal_data_exporters', [] ) );
			$out = \Alastor\Core\PersonalRecords::export( $mail );
			$ids = array_column( $out['data'], 'item_id' );
			$this->assertContains( 'alastor-firewall-' . $mine, $ids );
			$this->assertNotContains( 'alastor-firewall-' . $stranger, $ids, 'The same address is not the same person.' );
			$this->assertCount( 2, array_filter( $ids, static fn( $i ) => str_starts_with( $i, 'alastor-administrator-' ) ) );
			$this->assertTrue( $out['done'] );
			$this->assertContains( 'alastor-session-log-' . $noted, $ids );
			$one = array_values( array_filter( $out['data'], static fn( $g ) => 'alastor-sessions' === $g['group_id'] ) );
			$this->assertCount( 1, $one );
			$this->assertContains( 'Firefox Linux', array_column( $one[0]['data'], 'value' ) );
			$this->assertContains( 'SE', array_column( $one[0]['data'], 'value' ) );

			$done = \Alastor\Core\PersonalRecords::erase( $mail );
			$this->assertStringContainsString( 'open sessions', implode( ' ', $done['messages'] ) );
			$gone = $wpdb->get_row( $wpdb->prepare( "SELECT user_id, name, browser, ip, country, asn, outcome FROM $log WHERE id = %d", $noted ), ARRAY_A );
			$this->assertSame( [ '0', '', '', '', '', '0', 'noted' ], array_map( 'strval', array_values( $gone ) ) );
			$this->assertTrue( $done['items_removed'] && $done['items_retained'] && $done['done'] );
			$this->assertStringContainsString( 'administrative rights', implode( ' ', $done['messages'] ) );
			$this->assertStringContainsString( 'no user', implode( ' ', $done['messages'] ) );
			$after = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'fw_events' ) . ' WHERE id = %d', $mine ), ARRAY_A );
			$this->assertSame( [ '0', '', '', '[]', 'Test' ], [ (string) $after['user_id'], $after['ip'], $after['agent'], $after['matches'], $after['title'] ] );
			$this->assertSame( [ $id . ':abc', $id . '1:abc' ], $left(), 'Only the old entry of this person goes.' );
			$this->assertSame( [], preg_grep( '/^alastor-firewall-/', array_column( \Alastor\Core\PersonalRecords::export( $mail )['data'], 'item_id' ) ) );
		} finally {
			$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'fw_events' ) . ' WHERE id IN (%d, %d)', $mine, $stranger ) );
			$wpdb->query( "DELETE FROM $items WHERE label = 'alastor_records_test'" );
			$wpdb->delete( $log, [ 'id' => $noted ] );
			$wpdb->delete( $ses, [ 'user_id' => $id ] );
			wp_delete_user( $id );
		}
	}

	public function test_05_only_startable_jobs_start_from_the_browser(): void {
		$this->job();
		$this->assertSame( 403, $this->post( '/jobs', [ 'type' => 'reviewtest.job' ] )->get_status() );
		$this->assertSame( [], Jobs::history( 'reviewtest.job' ) );
		$this->assertSame( 400, $this->post( '/jobs', [ 'type' => 'reviewtest.unknown' ] )->get_status() );
		Jobs::register( new class() implements StartableJob {
			public function type(): string { return 'reviewtest.open'; }
			public function label(): string { return 'Open'; }
			public function scope( array $input ): array|WP_Error { return in_array( $input['mode'] ?? 'quick', [ 'quick', 'full' ], true ) ? [ 'mode' => $input['mode'] ?? 'quick' ] : new WP_Error( 'bad', 'Unknown mode.' ); }
			public function start( Job $job ): array { return []; }
			public function step( Job $job, array $c, Budget $b ): StepResult { return StepResult::done( $c ); }
			public function finish( Job $job, array $c ): array { return []; }
		} );
		$this->assertSame( 400, $this->post( '/jobs', [ 'type' => 'reviewtest.open', 'scope' => [ 'mode' => 'x' ] ] )->get_status() );
		$r = $this->post( '/jobs', [ 'type' => 'reviewtest.open', 'scope' => [ 'mode' => 'full', 'path' => '/etc' ] ] );
		$this->assertSame( 200, $r->get_status() );
		$this->assertSame( [ 'mode' => 'full' ], Jobs::get( $r->get_data()['id'] )->scope );
	}

	public function test_05_the_checks_that_screens_start_say_so(): void {
		foreach ( [ 'activity.check' => [], 'scanner.scan' => [ 'mode' => 'quick', 'reread' => false ], 'persistence.check' => [], 'vulnerability.check' => [] ] as $type => $scope ) {
			$handler = Jobs::handlers()[ $type ] ?? null;
			$this->assertInstanceOf( StartableJob::class, $handler, $type );
			$this->assertSame( $scope, $handler->scope( [] ), $type );
		}
		$this->assertInstanceOf( WP_Error::class, Jobs::handlers()['scanner.scan']->scope( [ 'mode' => 'custom' ] ) );
		$this->assertInstanceOf( WP_Error::class, Jobs::handlers()['persistence.check']->scope( [ 'surfaces' => [ 'nothing' ] ] ) );
		foreach ( Jobs::handlers() as $type => $handler ) {
			if ( str_starts_with( $type, 'backup' ) ) {
				$this->assertNotInstanceOf( StartableJob::class, $handler, $type );
			}
		}
	}

	public function test_06_the_vault_works_without_disk_free_space(): void {
		file_put_contents( $this->dir . '/a.txt', 'abc' );
		$out = $this->php( '$id = Alastor\Core\Vault::put( ' . var_export( $this->dir . '/a.txt', true ) . ' ); echo is_int( $id ) ? "stored:" . Alastor\Core\Vault::read( $id ) : "failed"; if ( is_int( $id ) ) { Alastor\Core\Vault::delete( $id ); $wpdb->delete( Alastor\Core\Db::table( "vault" ), [ "id" => $id ] ); }', '', [ '-d', 'disable_functions=disk_free_space' ] );
		$this->assertStringContainsString( 'stored:abc', $out );
	}

	public function test_07_a_vault_folder_of_another_site_is_left_alone(): void {
		$this->assertTrue( self::call( Vault::class, 'owned', $this->dir ), 'A folder without an owner is taken.' );
		$this->assertTrue( self::call( Vault::class, 'owned', $this->dir, true ) );
		$this->assertSame( $this->dir, self::call( Vault::class, 'locate', $this->dir, '' ) );
		file_put_contents( $this->dir . '/owner.txt', str_repeat( 'a', 64 ) . "\n" . str_repeat( 'b', 64 ) . "\n" );
		$this->assertFalse( self::call( Vault::class, 'owned', $this->dir ) );
		$this->assertNull( self::call( Vault::class, 'locate', $this->dir, '' ) );
		$this->assertNull( self::call( Vault::class, 'locate', $this->dir, 'C:/somewhere/else' ) );
		$here = Vault::dir();
		if ( str_starts_with( $here, str_replace( '\\', '/', WP_CONTENT_DIR ) . '/' ) ) {
			$short = substr( $here, strlen( str_replace( '\\', '/', WP_CONTENT_DIR ) ) + 1 ); // With ALASTOR_VAULT_DIR there can be a folder in between.
			$this->assertSame( $short, get_option( 'alastor_vault_dir' ), 'Saved without the way to wp-content.' );
			if ( basename( $here ) === $short ) {
				$this->assertSame( $here, self::call( Vault::class, 'locate', '/old/server/wp-content/' . $short, '' ), 'Found again after a move.' );
			}
			Vault::dir();
		}
	}

	public function test_07_uninstall_deletes_only_files_of_this_site(): void {
		global $wpdb;
		foreach ( [ $wpdb->options, Db::table( 'vault' ) ] as $t ) {
			if ( 'InnoDB' !== $wpdb->get_var( $wpdb->prepare( 'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s', $t ) ) ) {
				$this->markTestSkipped( 'Needs a database that can take changes back.' );
			}
		}
		$vault = $this->dir . '/shared';
		mkdir( $vault );
		$mine  = str_repeat( '1', 40 ) . '.alvault';
		$other = str_repeat( '2', 40 ) . '.alvault';
		touch( "$vault/$mine" );
		touch( "$vault/$other" );
		// Everything the other process does in the database is taken back.
		$out = $this->php(
			'add_filter( "pre_option_alastor_vault_dir", static fn() => ' . var_export( $vault, true ) . ' ); $wpdb->query( "START TRANSACTION" ); $wpdb->insert( Alastor\Core\Db::table( "vault" ), [ "file" => "' . $mine . '" ] );'
			. 'if ( Alastor\Core\Vault::dir( false ) === ' . var_export( $vault, true ) . ' ) { Alastor\Core\Vault::destroy(); echo "done"; } $wpdb->query( "ROLLBACK" );',
			'define( "ALASTOR_VAULT_DIR", ' . var_export( $vault, true ) . ' );'
		);
		$this->assertStringContainsString( 'done', $out );
		$this->assertFileDoesNotExist( "$vault/$mine" );
		$this->assertFileExists( "$vault/$other" );
		wp_cache_delete( Vault::KEY, 'options' );
		$this->assertIsString( get_option( Vault::KEY ) );
	}

	public function test_08_a_job_whose_finish_fails_ends_as_failed(): void {
		$h  = $this->job( [ 'finish' => static fn() => throw new RuntimeException( 'finish broke' ) ] );
		$id = Jobs::dispatch( 'reviewtest.job' );
		for ( $i = 0; $i < 12; $i++ ) {
			$job = Jobs::run( $id );
		}
		$this->assertSame( 'failed', $job->state );
		$this->assertSame( 'finish broke', $job->error );
		$this->assertSame( 4, $h->calls['finish'] );
	}

	public function test_09_activation_resumes_what_deactivation_paused(): void {
		$this->job();
		$this->job( [], 'reviewtest.byhand' );
		$auto = Jobs::dispatch( 'reviewtest.job' );
		$hand = Jobs::dispatch( 'reviewtest.byhand' );
		Jobs::pause( $auto );
		Jobs::pause( $hand );
		update_option( 'alastor_paused_jobs', [ $auto ], false ); // As deactivate() leaves it.
		self::call( Lifecycle::class, 'install' );
		$this->assertSame( 'queued', Jobs::get( $auto )->state );
		$this->assertSame( 'paused', Jobs::get( $hand )->state );
		$this->assertFalse( get_option( 'alastor_paused_jobs' ) );
	}

	public function test_09_a_paused_job_that_blocks_the_schedule_is_reported(): void {
		global $wpdb;
		$this->job();
		$id = Jobs::dispatch( 'reviewtest.job' );
		Jobs::pause( $id );
		$refused = static fn() => Audit::query( [ 'action' => 'job.refused', 'object' => 'reviewtest.job' ] )['total'];
		$before  = $refused();
		try {
			$this->assertInstanceOf( WP_Error::class, Jobs::dispatch( 'reviewtest.job', [], 'schedule' ) );
			$this->assertSame( $before + 1, $refused() );
			$this->assertNotContains( $id, array_column( Jobs::forgotten(), 'id' ) );
			$wpdb->update( Db::table( 'jobs' ), [ 'heartbeat_at' => time() - 2 * DAY_IN_SECONDS ], [ 'id' => $id ] );
			$this->assertContains( $id, array_column( Jobs::forgotten(), 'id' ) );
		} finally {
			delete_transient( 'alastor_refused_' . md5( 'reviewtest.job' ) );
		}
	}

	public function test_10_secrets_with_common_names_are_removed(): void {
		$lines = [
			'$db_password = \'hunter2secret\';',
			'DB_PASSWORD=hunter2secret',
			'\'smtp_password\' => \'hunter2secret\'',
			'STRIPE_SECRET_KEY=hunter2secret123456',
			'mysqli_connect(\'localhost\',\'root\',\'hunter2secret\',\'db\')',
			'new PDO( $dsn, "root", "hunter2secret" );',
			'password = \'hunter2(secret\'',
			'"password": "a b; hunter2secret"',
			'define( \'DB_PASSWORD\', \'it\\\'s hunter2secret\' );',
			'$c[\'db\'][\'password\'] = "x\\"hunter2secret";',
			'password = \'hunter2(secret and cut off',
		];
		foreach ( $lines as $line ) {
			$clean = Redact::text( $line );
			$this->assertDoesNotMatchRegularExpression( '/hunter2|secret[^_]/', $clean, $line );
			$this->assertStringContainsString( Redact::MARK, $clean );
			$this->assertSame( $clean, Redact::text( $clean ), 'A second pass changes nothing.' );
		}
		foreach ( [ 'compass: north', 'passed: 300', '$token = base64_decode( $x );', 'Token::create()' ] as $line ) {
			$this->assertSame( $line, Redact::text( $line ) );
		}
		$start = microtime( true );
		Redact::text( str_repeat( 'aB3xpass', 20000 ) . str_repeat( 'x=\'y', 10000 ) );
		$this->assertLessThan( 3, microtime( true ) - $start );
	}

	public function test_11_strangers_cannot_cancel_or_use_up_the_recovery_link(): void {
		$GLOBALS['alastor_test_mail'] = [];
		$key  = static fn( $url ) => (string) preg_replace( '/^.*alastor_key=/', '', $url );
		$take = static fn( $url ) => self::call( Recovery::class, 'take', $key( $url ) );
		$mail = get_userdata( self::$admin )->user_email;
		try {
			Recovery::forget_links();
			$links = [];
			for ( $i = 0; $i < 5; $i++ ) {
				$links[] = Recovery::create_link( self::$admin );
			}
			self::call( Recovery::class, 'mail_link', $mail, '192.0.2.1' );
			$this->assertCount( 0, $GLOBALS['alastor_test_mail'], 'Five links are open, so no new one replaces them.' );
			$this->assertSame( self::$admin, $take( $links[0] ), 'The first link still works.' );
			$this->assertSame( 0, $take( $links[0] ), 'It works once.' );
			$this->assertSame( self::$admin, $take( $links[4] ) );
			$this->assertSame( 0, $take( 'x?alastor_key=' . str_repeat( 'a', 64 ) ) );
			self::call( Recovery::class, 'mail_link', $mail, '192.0.2.1' );
			$this->assertCount( 1, $GLOBALS['alastor_test_mail'] );
			self::call( Recovery::class, 'mail_link', 'nobody@example.org', '192.0.2.1' );
			$this->assertCount( 1, $GLOBALS['alastor_test_mail'] );
		} finally {
			Recovery::forget_links();
		}
	}

	public function test_12_file_names_with_any_bytes_can_be_stored_and_found(): void {
		$root = Paths::root();
		foreach ( [ "sh\xffell.php", "\xe9t\xe9.php", 'été.php', '100%.txt', '%FF.php', '%25.php', "%\xff%25", 'a%20b.txt' ] as $name ) {
			$rel = Paths::rel( $root . $name );
			$this->assertTrue( mb_check_encoding( $rel, 'UTF-8' ) );
			$this->assertSame( bin2hex( $root . $name ), bin2hex( Paths::abs( $rel ) ), $rel );
			$this->assertSame( $rel, Paths::rel( $rel ), 'A relative path is not changed again.' );
		}
		$this->assertSame( 'été 100% a%20b.txt', Paths::rel( $root . 'été 100% a%20b.txt' ), 'Normal names look the same.' );
		$id = Findings::upsert( $this->finding( [ 'object' => $root . "wp-content/sh\xffell.php" ] ) );
		$this->assertSame( 'wp-content/sh%FFell.php', Findings::get( $id )['object'] );
	}

	public function test_13_secrets_survive_when_the_new_salts_are_not_written(): void {
		$moved = Crypto::encrypt( 'otp seed' );
		$hook  = static function ( callable $convert ) use ( &$moved ) {
			$moved = $convert( $moved ) ?? $moved;
		};
		add_action( 'alastor_rekey', $hook );
		try {
			$before = $moved;
			$during = null;
			$r      = Crypto::rekey( 'new key', 'new salt', static function () use ( &$during, &$moved ) {
				$during = Crypto::decrypt( $moved );
				throw new RuntimeException( 'wp-config.php is read-only' );
			} );
			$this->assertFalse( $r['written'] );
			$this->assertSame( 'otp seed', $during, 'Readable while the change is going on.' );
			$this->assertNotSame( $before, $moved );
			$this->assertFalse( get_option( 'alastor_rekey' ) );
			$this->assertSame( 'otp seed', Crypto::decrypt( $moved ), 'Turned back.' );

			// PHP stops after the conversion: the daily task turns the values back to the salts in use.
			$this->assertNull( Crypto::rekey( 'new key', 'new salt' )['written'] );
			$this->assertSame( 'otp seed', Crypto::decrypt( $moved ) );
			Crypto::settle();
			$this->assertIsArray( get_option( 'alastor_rekey' ), 'Not before an hour has passed.' );
			update_option( 'alastor_rekey', [ 'at' => time() - 2 * HOUR_IN_SECONDS ] + get_option( 'alastor_rekey' ), false );
			Crypto::settle();
			$this->assertFalse( get_option( 'alastor_rekey' ) );
			$this->assertSame( 'otp seed', Crypto::decrypt( $moved ) );
		} finally {
			remove_action( 'alastor_rekey', $hook );
			delete_option( 'alastor_rekey' );
		}
	}

	public function test_14_critical_alerts_do_not_wait_for_the_end_of_quiet_hours(): void {
		$quiet = [ 'notifications' => [ 'enabled' => true, 'recipients' => [ 'owner@example.com' ], 'quiet_from' => wp_date( 'H:i', time() - HOUR_IN_SECONDS ), 'quiet_to' => wp_date( 'H:i', time() + 2 * HOUR_IN_SECONDS ), 'events' => [ 'plugin.deactivated' ] ] ];
		$this->with_settings( $quiet, function (): void {
			$GLOBALS['alastor_test_mail'] = [];
			try {
				wp_clear_scheduled_hook( 'alastor_notify_flush' );
				wp_schedule_single_event( time() + 5000, 'alastor_notify_flush' );
				Notifier::on_finding( $this->finding( [ 'severity' => 'critical' ] ) );
				$this->assertLessThanOrEqual( time() + 61, wp_next_scheduled( 'alastor_notify_flush' ) );
				// Switching ALASTOR off: the message goes out at once.
				Audit::log( 'plugin.deactivated', 'reviewtest', 'success', [], 'warning' );
				Notifier::flush( true );
				$this->assertGreaterThanOrEqual( 1, count( $GLOBALS['alastor_test_mail'] ) );
			} finally {
				wp_clear_scheduled_hook( 'alastor_notify_flush' );
			}
		} );
		$text = (string) file_get_contents( ALASTOR_DIR . 'includes/Core/Lifecycle.php' );
		$this->assertLessThan( strpos( $text, 'Cron::clear();' ), strpos( $text, 'Notifier::flush( true )' ), 'deactivate() sends before it removes the schedule.' );
	}

	public function test_15_the_lock_is_kept_during_long_work_and_its_loss_is_noticed(): void {
		global $wpdb;
		$t    = Db::table( 'jobs' );
		$late = static function (): void {
			$p = new ReflectionProperty( Jobs::class, 'working' );
			$p->setValue( null, [ 'at' => time() - 60 ] + $p->getValue() );
		};
		$seen = [];
		$this->job( [ 'step' => static function ( Job $job ) use ( $wpdb, $t, $late, &$seen ) {
			$wpdb->update( $t, [ 'lock_until' => time() + 1 ], [ 'id' => $job->id ] );
			$late();
			$seen[] = Jobs::beat();
			$seen[] = (int) $wpdb->get_var( "SELECT lock_until FROM $t WHERE id = $job->id" ) > time() + 200;
			$wpdb->update( $t, [ 'lock_token' => 'other' ], [ 'id' => $job->id ] );
			$late();
			$seen[] = Jobs::beat();
			return null;
		} ] );
		Jobs::run( Jobs::dispatch( 'reviewtest.job' ) );
		$this->assertSame( [ true, true, false ], $seen );
		$this->assertTrue( Jobs::beat(), 'Outside a job there is nothing to keep.' );

		$h = $this->job( [ 'start' => static function ( Job $job ) use ( $wpdb, $t ) {
			$wpdb->update( $t, [ 'lock_token' => 'other' ], [ 'id' => $job->id ] );
			return null;
		} ], 'reviewtest.lost' );
		Jobs::run( Jobs::dispatch( 'reviewtest.lost' ) );
		$this->assertSame( 0, $h->calls['step'], 'A process that lost the lock in start() stops.' );
	}

	public function test_16_old_events_are_removed_and_the_limit_is_known(): void {
		global $wpdb;
		self::own_tables_on(); // Entries dated 1970 and 2036 have no place in the log of the site.
		try {
			$t = Db::table( 'events' );
			foreach ( [ 1, 2, 3 ] as $n ) {
				$wpdb->insert( $t, [ 'created_at' => $n, 'action' => 'test.old', 'object' => 'reviewtest.old' ] );
			}
			$this->assertGreaterThanOrEqual( 3, Audit::prune() );
			$this->assertSame( 0, Audit::query( [ 'object' => 'reviewtest.old' ] )['total'] );
			$far = time() + 10 * YEAR_IN_SECONDS;
			foreach ( [ 1, 2, 3 ] as $n ) {
				$wpdb->insert( $t, [ 'created_at' => $far + $n, 'action' => 'test.new', 'object' => 'reviewtest.new' ] );
			}
			$this->assertSame( $far + 2, Audit::cap_time( 1 ) );
			$this->assertSame( 0, Audit::cap_time( 100000000 ) );
		} finally {
			self::own_tables_off();
		}
	}

	public function test_17_dispatch_holds_a_database_lock(): void {
		global $wpdb;
		$this->job();
		$other = new wpdb( DB_USER, DB_PASSWORD, DB_NAME, DB_HOST );
		$name  = 'alastor_' . md5( DB_NAME . '|' . $wpdb->prefix . '|job|reviewtest.job' );
		$held  = null;
		$watch = static function ( $sql ) use ( $other, $name, &$held ) {
			if ( str_contains( $sql, 'INSERT INTO ' . Db::table( 'jobs' ) ) ) {
				$held = null !== $other->get_var( $other->prepare( 'SELECT IS_USED_LOCK(%s)', $name ) );
			}
			return $sql;
		};
		add_filter( 'query', $watch );
		$id = Jobs::dispatch( 'reviewtest.job' );
		remove_filter( 'query', $watch );
		$this->assertIsInt( $id );
		$this->assertTrue( $held );
		$this->assertNull( $other->get_var( $other->prepare( 'SELECT IS_USED_LOCK(%s)', $name ) ), 'Released afterwards.' );
		$other->close();
	}

	public function test_19_old_temporary_files_go_and_everything_else_stays(): void {
		$dir = Alastor\Core\Paths::root() . 'wp-content/uploads/alastor-leftovers-test';
		wp_mkdir_p( $dir . '/deep/er' );
		$name = str_repeat( 'ab', 8 );
		$old  = [ "/.alastor-$name.tmp", "/deep/er/.alastor-$name.tmp.php", "/deep/alastor-$name.tmp.php" ];
		$keep = [ '/notes.tmp', "/.alastor-$name.tmp.txt", '/.alastor-abc.tmp', "/x.alastor-$name.tmp", '/index.php' ];
		foreach ( [ ...$old, ...$keep ] as $f ) {
			file_put_contents( $dir . $f, 'x' );
		}
		touch( $dir . $old[0], time() - WEEK_IN_SECONDS ); // Carries the time of its original.
		$state = get_option( 'alastor_leftovers', null );
		delete_option( 'alastor_leftovers' );
		try {
			$sweep = static fn( int $now, float $seconds = 5 ) => Alastor\Core\Leftovers::sweep( new Budget( $seconds ), [ $dir . '/' ], $now );
			$this->assertSame( 0, $sweep( time() + 60 ), 'Somebody may be writing these now.' );
			$this->assertSame( 1, $sweep( time() + 2 * DAY_IN_SECONDS, 0 ), 'Without time only the top folder is read.' );
			$this->assertIsArray( get_option( 'alastor_leftovers' ), 'The next day goes on from here.' );
			$this->assertSame( 2, $sweep( time() + 2 * DAY_IN_SECONDS ) );
			$this->assertFalse( get_option( 'alastor_leftovers' ) );
			foreach ( $keep as $f ) {
				$this->assertFileExists( $dir . $f );
			}
			$this->assertMatchesRegularExpression( ( new ReflectionClassConstant( Alastor\Core\Leftovers::class, 'NAME' ) )->getValue(), basename( Alastor\Core\Paths::temp( $dir . '/wp-config.php' ) ) );
		} finally {
			foreach ( [ ...$old, ...$keep ] as $f ) {
				is_file( $dir . $f ) && unlink( $dir . $f );
			}
			array_map( 'rmdir', [ $dir . '/deep/er', $dir . '/deep', $dir ] );
			null === $state ? delete_option( 'alastor_leftovers' ) : update_option( 'alastor_leftovers', $state, false );
		}
	}

	public function test_18_a_site_filter_cannot_switch_off_the_certificate_check(): void {
		Http::allow( 'allowed.example.org', 'test', 'reviewtest' );
		Http::$resolver = static fn() => [ '93.184.216.34' ];
		$url  = 'https://allowed.example.org/tls';
		$seen = null;
		$mock = static function ( $pre, $args, $requested ) use ( &$seen, $url ) {
			$seen = [ apply_filters( 'https_ssl_verify', true, $requested ), apply_filters( 'https_ssl_verify', true, $url . '-other' ) ]; // phpcs:ignore -- as WordPress does.
			return [ 'response' => [ 'code' => 200, 'message' => '' ], 'body' => '', 'headers' => [], 'cookies' => [], 'filename' => null ];
		};
		add_filter( 'https_ssl_verify', '__return_false' );
		add_filter( 'pre_http_request', $mock, 10, 3 );
		Http::get( $url );
		remove_filter( 'pre_http_request', $mock );
		$this->assertSame( [ true, false ], $seen, 'Only the request of ALASTOR is changed.' );
		$this->assertFalse( apply_filters( 'https_ssl_verify', true, $url ) ); // phpcs:ignore
		remove_filter( 'https_ssl_verify', '__return_false' );
	}

	public function test_19_uninstall_knows_its_own_tables(): void {
		global $wpdb;
		$foreign = $wpdb->prefix . 'alastor_reviewtest_posts';
		$wpdb->query( "CREATE TABLE `$foreign` (id int)" ); // phpcs:ignore
		try {
			$this->assertContains( $foreign, Db::tables() );
			$this->assertNotContains( $foreign, Db::own_tables() );
			$this->assertContains( Db::table( 'findings' ), Db::own_tables() );
		} finally {
			$wpdb->query( "DROP TABLE `$foreign`" ); // phpcs:ignore
		}
	}

	public function test_20_a_folder_that_looks_public_is_not_called_outside(): void {
		$look = fn( $dir ) => self::call( Vault::class, 'looks_public', $dir );
		$this->assertTrue( $look( '/home/me/public_html' ) );
		$this->assertTrue( $look( '/var/www' ) );
		$this->assertFalse( $look( $this->dir ) );
		touch( $this->dir . '/.htaccess' );
		$this->assertTrue( $look( $this->dir ) );
	}

	public function test_21_keys_are_not_sent_to_another_address(): void {
		Http::allow( 'allowed.example.org', 'test', 'reviewtest' );
		Http::allow( 'second.example.org', 'test', 'reviewtest' );
		Http::$resolver = static fn() => [ '93.184.216.34' ];
		$sent   = [];
		$status = 302;
		$mock   = static function ( $pre, $args, $url ) use ( &$sent, &$status ) {
			$sent[] = array_change_key_case( $args['headers'] );
			$first  = str_contains( $url, 'allowed.' );
			return [ 'response' => [ 'code' => $first ? $status : 200, 'message' => '' ], 'body' => '', 'headers' => $first ? [ 'location' => 'https://second.example.org/' ] : [], 'cookies' => [], 'filename' => null ];
		};
		add_filter( 'pre_http_request', $mock, 10, 3 );
		$opts = [ 'headers' => [ 'authorization' => 'a', 'X-Api-Key' => 'b', 'Cookie' => 'c', 'Accept' => 'text/plain' ] ];
		$this->assertSame( 200, Http::get( 'https://allowed.example.org/', $opts )['status'] );
		$this->assertSame( 'b', $sent[0]['x-api-key'] );
		$this->assertSame( [ 'accept' => 'text/plain' ], $sent[1] );
		$sent   = [];
		$status = 307;
		$this->assertInstanceOf( WP_Error::class, Http::post( 'https://allowed.example.org/', [ 'key' => 'x' ], $opts ) );
		$this->assertCount( 1, $sent, 'The data does not go to the second address.' );
		remove_filter( 'pre_http_request', $mock );
	}
}
