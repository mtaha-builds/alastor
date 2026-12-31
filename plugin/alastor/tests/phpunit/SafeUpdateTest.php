<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Backup\{Store as Copies, UpdateGuard};
use Alastor\Core\{Audit, Db, Findings, Jobs, Settings};
use Alastor\Hardening\Probe;
use Alastor\SafeUpdate\{Api, BackJob, Errors, Module, Pages, Records, Signs, UpdateJob, Updater, Watcher};
use Alastor\Vulnerability\Sources;
use PHPUnit\Framework\TestCase;

/** The sample plugin does nothing. Its new version comes from a ZIP made here, and the pages answer as each test wants. */
final class SafeUpdateTest extends TestCase {

	private const SLUG = 'alastor-sample-safe';
	private const FILE = self::SLUG . '/' . self::SLUG . '.php';
	private const ID   = 'plugin:' . self::FILE;

	private static array $keep = [];
	private static int $from_event = 0;
	private static int $from_copy = 0;
	/** @var string[] */
	private static array $asked = [];
	/** Answer of the pages while the new version is installed: [ status, text ], or null for no answer. */
	private static ?array $new = [ 200, '' ];
	private static bool $deaf = false;

	public static function setUpBeforeClass(): void {
		require_once ABSPATH . 'wp-admin/includes/admin.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
		foreach ( [ 'alastor_settings', Sources::KEV, 'alastor_safe_updates', Errors::WATCH, 'alastor_safe_update_errors', 'active_plugins' ] as $o ) {
			self::$keep[ $o ] = get_option( $o );
		}
		self::$keep['t'] = get_site_transient( 'update_plugins' );
		self::$from_event = (int) max( array_column( Audit::query( [ 'per_page' => 1 ] )['items'], 'id' ) ?: [ 0 ] );
		self::$from_copy  = (int) max( array_column( Copies::all( 1 ), 'id' ) ?: [ 0 ] );
		add_filter( 'pre_http_request', [ self::class, 'answer' ], 1, 3 );
		add_filter( 'site_transient_update_plugins', [ self::class, 'offers' ], 99 );
	}

	public static function tearDownAfterClass(): void {
		global $wpdb;
		remove_filter( 'pre_http_request', [ self::class, 'answer' ], 1 );
		remove_filter( 'site_transient_update_plugins', [ self::class, 'offers' ], 99 );
		foreach ( array_diff_key( self::$keep, [ 't' => 1 ] ) as $o => $v ) {
			false === $v ? delete_option( $o ) : update_option( $o, $v );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) . " WHERE module = 'safe_update'" );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'events' ) . ' WHERE id > %d', self::$from_event ) );
		foreach ( Copies::all() as $r ) {
			$r['id'] > self::$from_copy && Copies::delete( $r['id'], false );
		}
		wp_unschedule_hook( 'alastor_safe_update_tidy' );
		wp_unschedule_hook( 'alastor_safe_update_later' );
	}

	protected function setUp(): void {
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		self::$asked = [];
		self::$new   = [ 200, '' ];
		self::$deaf  = false;
		delete_option( 'alastor_safe_updates' );
		Watcher::forget();
		Signs::forget();
		update_option( Sources::KEV, [ 'at' => time(), 'version' => 'x', 'ids' => [] ], false );
		$this->set( [] );
		$this->install( '1.0' );
		self::package( '1.1' );
		activate_plugin( self::FILE );
	}

	protected function tearDown(): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'vulns' ) . ' WHERE slug = %s', self::SLUG ) );
		foreach ( Jobs::active() as $j ) {
			str_starts_with( $j->type, 'backup.' ) && Jobs::cancel( $j->id );
		}
		deactivate_plugins( self::FILE, true );
		self::remove( WP_PLUGIN_DIR . '/' . self::SLUG );
		@unlink( self::zip() ); // phpcs:ignore
		@unlink( ABSPATH . '.maintenance' ); // phpcs:ignore
		wp_clean_plugins_cache( false );
	}

	private static function remove( string $dir ): void {
		foreach ( is_dir( $dir ) ? array_diff( scandir( $dir ), [ '.', '..' ] ) : [] as $n ) {
			is_dir( "$dir/$n" ) ? self::remove( "$dir/$n" ) : unlink( "$dir/$n" );
		}
		is_dir( $dir ) && rmdir( $dir );
	}

	private function set( array $safe, array $backup = [] ): void {
		$all                = (array) self::$keep['alastor_settings'];
		$all['safe_update'] = $safe + ( new Module() )->defaults();
		$all['backup']      = $backup + [ 'before_update' => 'off', 'reserve_mb' => 200 ] + ( $all['backup'] ?? [] );
		$all['vulnerability'] = [ 'enabled' => true ] + ( $all['vulnerability'] ?? [] );
		update_option( 'alastor_settings', $all );
	}

	/** Nothing leaves the test. */
	public static function answer( $pre, array $args, string $url ) {
		self::$asked[] = $url;
		if ( str_contains( $url, 'api.wordpress.org' ) ) {
			return [ 'response' => [ 'code' => 500, 'message' => '' ], 'headers' => [], 'body' => '', 'cookies' => [], 'filename' => null ];
		}
		if ( self::$deaf || ! str_contains( $url, 'alastor_check' ) ) {
			return new WP_Error( 'http_request_failed', 'cURL error 7' );
		}
		[ $code, $text ] = '1.0' === Updater::installed( 'plugin', self::FILE ) ? [ 200, '' ] : ( self::$new ?? [ 0, '' ] );
		return $code ? [ 'response' => [ 'code' => $code, 'message' => '' ], 'headers' => [], 'body' => '<html><body>' . str_repeat( 'A page of the site. ', 9 ) . $text . '</body></html>', 'cookies' => [], 'filename' => null ] : new WP_Error( 'http_request_failed', 'timeout' );
	}

	private static array $offer = [];

	public static function offers( $t ) {
		$t = is_object( $t ) ? clone $t : (object) [ 'last_checked' => time(), 'response' => [], 'no_update' => [], 'checked' => [] ];
		$t->response[ self::FILE ] = (object) ( self::$offer + [ 'id' => 'x', 'slug' => self::SLUG, 'plugin' => self::FILE, 'new_version' => '1.1', 'package' => self::zip(), 'tested' => '99.0', 'requires' => '', 'requires_php' => '' ] );
		return $t;
	}

	private static function zip(): string {
		return str_replace( '\\', '/', get_temp_dir() ) . self::SLUG . '.zip';
	}

	private static function code( string $version ): string {
		return "<?php\n/*\nPlugin Name: Alastor sample part\nVersion: $version\n*/\n";
	}

	private function install( string $version ): void {
		$dir = WP_PLUGIN_DIR . '/' . self::SLUG;
		self::remove( $dir );
		wp_mkdir_p( "$dir/old" );
		file_put_contents( WP_PLUGIN_DIR . '/' . self::FILE, self::code( $version ) );
		file_put_contents( "$dir/old/gone.txt", "only in the old version\n" );
		file_put_contents( "$dir/both.txt", "changed by hand\n" );
		self::$offer = [];
		wp_clean_plugins_cache( false );
	}

	private static function package( string $version ): void {
		$zip = new ZipArchive();
		$zip->open( self::zip(), ZipArchive::CREATE | ZipArchive::OVERWRITE );
		$zip->addFromString( self::FILE, self::code( $version ) );
		$zip->addFromString( self::SLUG . '/both.txt', "from the author\n" );
		$zip->addFromString( self::SLUG . '/new/deep/added.txt', "only in the new version\n" );
		$zip->close();
	}

	/** @return array<string,string> */
	private static function files(): array {
		$out = [];
		$dir = WP_PLUGIN_DIR . '/' . self::SLUG;
		foreach ( is_dir( $dir ) ? new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::SELF_FIRST ) : [] as $f ) {
			$out[ str_replace( '\\', '/', substr( $f->getPathname(), strlen( $dir ) ) ) ] = $f->isDir() ? 'dir' : md5_file( $f->getPathname() );
		}
		ksort( $out );
		return $out;
	}

	private function update( bool $database = false ): array {
		$id = Api::run( self::ID, $database );
		$this->assertIsInt( $id, is_wp_error( $id ) ? $id->get_error_message() : '' );
		$job = Jobs::run_to_end( $id, 240 );
		$this->assertSame( 'completed', $job->state, $job->error );
		return $job->summary;
	}

	private function back( string $key ): array {
		$id = Api::undo( $key );
		$this->assertIsInt( $id, is_wp_error( $id ) ? $id->get_error_message() : '' );
		$job = Jobs::run_to_end( $id, 240 );
		$this->assertSame( 'completed', $job->state, $job->error );
		return $job->summary;
	}

	private function events( string $action ): array {
		return array_values( array_filter( Audit::query( [ 'actions' => [ $action ], 'per_page' => 50 ] )['items'], static fn( $e ) => $e['id'] > self::$from_event ) );
	}

	private function know( string $id, string $severity, string $before ): void {
		global $wpdb;
		$hole = [ 'id' => $id, 'cves' => [ $id ], 'ranges' => [ [ 'min' => '', 'min_op' => '', 'max' => $before, 'max_op' => 'lt' ] ], 'unfixed' => false, 'severity' => $severity, 'score' => null, 'cwe' => '', 'cwe_name' => '', 'epss' => null, 'access' => '', 'published' => '', 'links' => [], 'sources' => [ 'wpv', 'osv' ] ];
		$wpdb->replace( Db::table( 'vulns' ), [ 'kind' => 'plugin', 'slug' => self::SLUG, 'records' => wp_json_encode( [ $hole ] ), 'raw' => '[]', 'wpv_at' => time(), 'osv_at' => time() ] );
	}

	private function rest( string $method, string $path, array $body = [], bool $nonce = true ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		$nonce && $q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		$q->set_body_params( $body );
		return rest_get_server()->dispatch( $q );
	}

	public function test_nothing_is_switched_on_at_the_start(): void {
		$this->assertFalse( ( new Module() )->defaults()['check_after'] );
		$this->assertSame( [ 'check_after' => false, 'keep_days' => 1, 'max_mb' => 50 ], ( new Module() )->sanitize( [ 'keep_days' => -4, 'max_mb' => 0 ], [] ) );
	}

	public function test_rest_needs_permission_nonce_and_confirmation(): void {
		$args = [ 'component' => self::ID, 'database' => false ];
		$this->assertSame( 403, $this->rest( 'GET', '/safe-update', [], false )->get_status() );
		$this->assertSame( 400, $this->rest( 'POST', '/safe-update/run', $args )->get_status() );
		$this->assertSame( 409, $this->rest( 'POST', '/safe-update/run', $args + [ 'token' => 'x' ] )->get_status() );
		$shown = $this->rest( 'POST', '/safe-update/run/preview', $args )->get_data();
		$this->assertSame( 409, $this->rest( 'POST', '/safe-update/run', [ 'database' => true, 'token' => $shown['token'] ] + $args )->get_status(), 'the token is for this choice only' );
		$this->assertNotSame( 200, $this->rest( 'POST', '/jobs', [ 'type' => UpdateJob::TYPE, 'scope' => [] ] )->get_status() );
		$this->assertNotSame( 200, $this->rest( 'POST', '/jobs', [ 'type' => BackJob::TYPE, 'scope' => [] ] )->get_status() );
		// Someone who manages ALASTOR but may not update plugins in WordPress.
		$no = static fn( $all ) => array_diff_key( $all, [ 'update_plugins' => 1 ] );
		add_filter( 'user_has_cap', $no );
		$this->assertSame( 409, $this->rest( 'POST', '/safe-update/run/preview', $args )->get_status() );
		$this->assertWPError( Api::run( self::ID, false ) );
		remove_filter( 'user_has_cap', $no );
		wp_set_current_user( 0 );
		$this->assertSame( 401, $this->rest( 'GET', '/safe-update' )->get_status() );
		$this->assertSame( 401, $this->rest( 'POST', '/safe-update/run/preview', $args )->get_status() );
		$this->assertSame( '1.0', Updater::installed( 'plugin', self::FILE ) );
	}

	private function assertWPError( mixed $v ): void {
		$this->assertInstanceOf( WP_Error::class, $v );
	}

	public function test_update_with_a_copy_and_an_exact_way_back(): void {
		$old = self::files();
		$sum = $this->update();
		$this->assertSame( [ true, 'ok' ], [ $sum['ok'], $sum['state'] ] );
		$this->assertStringNotContainsStringIgnoringCase( 'safe', $sum['text'] );
		$e = Records::get( $sum['key'] );
		$this->assertSame( [ '1.0', '1.1' ], [ $e['from'], $e['to'] ] );
		$this->assertTrue( is_plugin_active( self::FILE ) );
		$this->assertArrayNotHasKey( '/old/gone.txt', self::files() );
		$this->assertArrayHasKey( '/new/deep/added.txt', self::files() );
		$this->assertCount( 1, $this->events( 'component.updated' ) );
		$row = Copies::get( $e['backup_id'] );
		$this->assertSame( [ 'update', 'ready', 'files' ], [ $row['kind'], $row['state'], $row['what'] ] );

		$shown = $this->rest( 'POST', "/safe-update/{$e['key']}/undo/preview" )->get_data()['preview'];
		$this->assertStringContainsString( 'from version 1.1 to 1.0', $shown['summary'] );
		$this->assertStringContainsString( 'The database is not put back', implode( ' ', $shown['warnings'] ) );
		$this->assertTrue( $this->back( $e['key'] )['ok'] );
		$this->assertSame( $old, self::files(), 'also the change made by hand, and without files of the newer version' );
		$this->assertTrue( is_plugin_active( self::FILE ) );
		$this->assertSame( 'undone', Records::get( $e['key'] )['state'] );
		$this->assertCount( 1, $this->events( 'component.update_back' ) );
		$this->assertWPError( Api::undo_preview( $e['key'] ) );

		// WordPress does not bring this version back by itself, but it may bring the next one.
		$offer = static fn( $v ) => (object) [ 'plugin' => self::FILE, 'new_version' => $v ];
		$this->assertFalse( apply_filters( 'auto_update_plugin', true, $offer( '1.1' ) ) );
		$this->assertTrue( apply_filters( 'auto_update_plugin', true, $offer( '1.2' ) ) );
	}

	public function test_a_broken_page_is_told_and_the_finding_has_the_button(): void {
		// The admin area answers, so nothing happens without the owner.
		$only = static fn( $r, $a, $url ) => is_array( $r ) && 500 === $r['response']['code'] && ( str_contains( $url, 'wp-login' ) || str_contains( $url, 'wp-admin' ) ) ? [ 'response' => [ 'code' => 200, 'message' => '' ], 'body' => '<html><body>' . str_repeat( 'Fields to log in. ', 9 ) . '</body></html>' ] + $r : $r;
		add_filter( 'pre_http_request', $only, 2, 3 );
		self::$new = [ 500, '<p>There has been a critical error on this website.</p>' ];
		$sum = $this->update();
		$this->assertSame( [ false, 'broken' ], [ $sum['ok'], $sum['state'] ] );
		$e = Records::get( $sum['key'] );
		$this->assertContains( 'front', array_column( $e['compared']['problems'], 'page' ) );
		$f = Findings::get( $e['finding_id'] );
		$this->assertSame( [ 'critical', 'AL-UPD-001' ], [ $f['severity'], $f['rule_id'] ] );
		$this->assertSame( [ 'safe_update.undo' ], $f['actions'] );
		$this->assertCount( 1, ( new Module() )->overview()['next'] );
		$this->assertSame( '1.1', Updater::installed( 'plugin', self::FILE ) );
		$this->back( $sum['key'] );
		$this->assertSame( '1.0', Updater::installed( 'plugin', self::FILE ) );
		$this->assertSame( 'resolved', Findings::get( $e['finding_id'] )['status'] );
		$this->assertSame( [], ( new Module() )->overview() );
		remove_filter( 'pre_http_request', $only, 2 );
	}

	public function test_an_old_problem_ends_when_another_version_is_installed(): void {
		$only = static fn( $r, $a, $url ) => is_array( $r ) && str_contains( $url, 'wp-' ) ? [ 'response' => [ 'code' => 200, 'message' => '' ] ] + $r : $r;
		add_filter( 'pre_http_request', $only, 2, 3 );
		self::$new = [ 500, '' ];
		$e         = Records::get( $this->update()['key'] );
		remove_filter( 'pre_http_request', $only, 2 );
		$this->assertSame( [ 'broken', [ $e['key'] ] ], [ $e['state'], array_column( Records::open(), 'key' ) ] );
		Records::close_old();
		$this->assertNotSame( 'resolved', Findings::get( $e['finding_id'] )['status'] );
		file_put_contents( WP_PLUGIN_DIR . '/' . self::FILE, self::code( '1.2' ) ); // Repaired by its author, installed in the usual way.
		$this->assertSame( [], Records::open() );
		Records::close_old();
		$this->assertSame( 'resolved', Findings::get( $e['finding_id'] )['status'] );
	}

	public function test_it_goes_back_alone_when_nobody_can_log_in(): void {
		$old       = self::files();
		self::$new = [ 500, '<b>Fatal error</b>: Uncaught Error: Call to undefined function x()' ];
		$sum       = $this->update();
		$this->assertSame( 'undone', $sum['state'] );
		$this->assertFalse( $sum['ok'], 'the update is not installed' );
		$e = Records::get( $sum['key'] );
		$this->assertSame( [ 'auto', 'same' ], [ $e['undo']['how'], $e['undo']['compared']['state'] ] );
		$this->assertSame( $old, self::files() );
	}

	public function test_a_site_that_cannot_ask_itself_is_never_called_working(): void {
		self::$deaf = true;
		$sum        = $this->update();
		$this->assertSame( 'unknown', $sum['state'] );
		$this->assertStringContainsString( 'could not be checked', $sum['text'] );
		$this->assertSame( [], Records::get( $sum['key'] )['compared']['checked'] );
		$this->assertStringContainsString( 'could not be checked', $this->back( $sum['key'] )['text'] );
	}

	public function test_no_room_for_a_copy_means_no_update(): void {
		$this->set( [], [ 'reserve_mb' => 102400 * 1000 ] );
		$old = self::files();
		$sum = $this->update();
		$this->assertFalse( $sum['ok'] );
		$this->assertStringContainsString( 'was not started', $sum['text'] );
		$this->assertSame( $old, self::files() );
		$this->assertSame( [], Records::all() );
		$this->assertContains( 'space', array_column( Signs::one( self::ID, true )['signs'], 'id' ) );
	}

	public function test_an_update_that_was_stopped_is_put_back(): void {
		$old = self::files();
		$id  = Api::run( self::ID, false );
		for ( $i = 0; $i < 60 && ! Records::all(); $i++ ) {
			$job = Jobs::run( $id, new Alastor\Core\Budget( 0.0 ) );
			if ( 'update' === ( $job->checkpoint['phase'] ?? '' ) ) {
				break;
			}
		}
		$this->assertSame( 'update', $job->checkpoint['phase'] );
		// What a server leaves that stopped in the middle: an entry, half a folder and the maintenance page.
		Records::save( [ 'key' => $job->checkpoint['key'], 'at' => time(), 'backup_id' => $job->checkpoint['backup'], 'before' => $job->checkpoint['before'] ] + $job->scope );
		unlink( WP_PLUGIN_DIR . '/' . self::SLUG . '/both.txt' );
		file_put_contents( WP_PLUGIN_DIR . '/' . self::FILE, self::code( '1.1' ) );
		file_put_contents( ABSPATH . '.maintenance', '<?php $upgrading = ' . time() . '; ?>' );
		$sum = Jobs::run_to_end( $id, 240 )->summary;
		$this->assertSame( 'undone', $sum['state'] );
		$this->assertStringContainsString( 'stopped in the middle', $sum['text'] );
		$this->assertSame( $old, self::files() );
		$this->assertFileDoesNotExist( ABSPATH . '.maintenance' );
	}

	public function test_an_update_that_wordpress_refuses_changes_nothing(): void {
		file_put_contents( self::zip(), 'this is no archive' );
		$old = self::files();
		$sum = $this->update();
		$this->assertSame( 'failed', $sum['state'] );
		$this->assertSame( $old, self::files() );
		$this->assertStringNotContainsString( 'secret', Updater::clean( 'Download failed https://example.org/x.zip?licence=secret' ) );
	}

	public function test_signs_before_an_update(): void {
		$ids = static fn() => array_column( Signs::one( self::ID )['signs'], 'level', 'id' );
		$this->assertArrayNotHasKey( 'big', $ids() );
		$this->assertArrayNotHasKey( 'tested', $ids() );
		self::$offer = [ 'new_version' => '2.0', 'tested' => '5.0', 'requires_php' => '99.0', 'requires' => '99.0' ];
		$got         = $ids();
		$this->assertSame( [ 'stop', 'stop', 'look', 'look' ], [ $got['php'], $got['wp'], $got['big'], $got['tested'] ] );
		$u = Signs::one( self::ID );
		$this->assertSame( [ 'look', true ], [ $u['verdict'], $u['stopped'] ] );
		$this->assertSame( 'alastor_update_needs', Api::preview( self::ID, false )->get_error_code() );
		$this->assertSame( 'alastor_update_needs', Api::run( self::ID, false )->get_error_code() );
	}

	public function test_a_known_hole_is_a_reason_to_update_soon(): void {
		$this->know( 'CVE-2025-88001', 'high', '1.1' );
		self::$offer = [ 'tested' => '5.0' ];
		$u           = Signs::one( self::ID );
		$this->assertSame( [ 'soon', 'CVE-2025-88001', 'high' ], [ $u['verdict'], $u['holes'][0]['id'], $u['holes'][0]['severity'] ] );
		$this->assertStringStartsWith( 'Update soon: this closes a known hole (high)', Signs::line( $u ) );
		$this->assertStringContainsString( 'closes a known hole', Api::preview( self::ID, false )['summary'] );
		$sum  = $this->update();
		$warn = implode( ' ', Api::undo_preview( $sum['key'] )['warnings'] );
		$this->assertStringContainsString( 'Version 1.0 has a known hole: CVE-2025-88001', $warn );
		// A hole that the new version has too is named, and does not count as closed.
		$this->install( '1.0' );
		$this->know( 'CVE-2025-88002', 'high', '3.0' );
		$u = Signs::one( self::ID );
		$this->assertSame( [ [], [ 'CVE-2025-88002' ] ], [ $u['holes'], $u['left'] ] );
	}

	/** @return array<string,array> */
	public static function differences(): array {
		$ok = [ 's' => 200, 'f' => '', 'e' => false, 'z' => true, 'to' => '', 'x' => '' ];
		return [
			'the same'               => [ [], [], '' ],
			'no answer after'        => [ [], [ 's' => 0 ], 'silent' ],
			'error text'             => [ [], [ 'f' => 'Uncaught' ], 'fatal' ],
			'server error'           => [ [], [ 's' => 500 ], 'error' ],
			'not found'              => [ [], [ 's' => 404 ], 'gone' ],
			'empty'                  => [ [], [ 'e' => true ], 'empty' ],
			'ends in the middle'     => [ [], [ 'z' => false ], 'cut' ],
			'goes somewhere else'    => [ [], [ 'to' => '/cart/' ], 'moved' ],
			'form is gone'           => [ [ 'form' => true ], [ 'form' => false ], 'form' ],
			'had an error before'    => [ [ 's' => 500 ], [ 's' => 500 ], '' ],
			'closed before'          => [ [ 's' => 401 ], [ 's' => 500 ], '' ],
			'no answer before'       => [ [ 's' => 0 ], [ 's' => 500 ], '' ],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider( 'differences' )]
	public function test_what_counts_as_broken( array $before, array $after, string $code ): void {
		$ok  = [ 's' => 200, 'f' => '', 'e' => false, 'z' => true, 'to' => '', 'x' => '' ];
		$all = static fn( $p ) => [ 'pages' => [ 'checkout' => $p + $ok ], 'methods' => null, 'items' => null ];
		$c   = Pages::compare( $all( $before ), $all( $after ) );
		$this->assertSame( '' === $code ? [] : [ $code ], array_column( $c['problems'], 'code' ) );
		foreach ( $c['problems'] as $p ) {
			$this->assertNotSame( '', Pages::text( $p ) );
		}
	}

	public function test_payment_methods_and_the_cart(): void {
		$look = static fn( ?array $m, ?int $items = 1 ) => [ 'pages' => [ 'checkout' => [ 's' => 200, 'f' => '', 'e' => false, 'z' => true, 'to' => '', 'x' => '', 'form' => true ] ], 'methods' => $m, 'items' => $items ];
		$code = static fn( $b, $a ) => array_column( Pages::compare( $b, $a )['problems'], 'code' );
		$this->assertSame( [], $code( $look( [ 'cod' ] ), $look( [ 'cod', 'card' ] ) ) );
		$this->assertSame( [ 'methods' ], $code( $look( [ 'card', 'cod' ] ), $look( [ 'cod' ] ) ) );
		$this->assertSame( [ 'no_methods' ], $code( $look( [ 'cod' ] ), $look( [] ) ) );
		$this->assertSame( [ 'cart' ], $code( $look( [ 'cod' ] ), $look( [], 0 ) ) );
		$c = Pages::compare( $look( [ 'cod' ] ), $look( null, null ) );
		$this->assertSame( [ 'unread' ], array_column( $c['problems'], 'code' ), 'they could be read before, so this is news' );
	}

	public function test_old_and_large_copies_go(): void {
		global $wpdb;
		$make = function ( int $days, int $size ): array {
			$id = Copies::insert( [ 'uid' => 'alastor-' . gmdate( 'Ymd-His' ) . '-' . bin2hex( random_bytes( 4 ) ), 'kind' => 'update', 'what' => 'files', 'state' => 'ready', 'size' => $size, 'local' => 1, 'created_at' => time() - $days * DAY_IN_SECONDS ] );
			return Records::save( [ 'key' => Records::key(), 'at' => time() - $days * DAY_IN_SECONDS, 'kind' => 'plugin', 'file' => self::FILE, 'name' => 'x', 'from' => '0.9', 'to' => '1.0', 'state' => 'ok', 'backup_id' => $id ] );
		};
		$this->set( [ 'keep_days' => 10, 'max_mb' => 50 ] );
		$new   = $make( 1, 60 * MB_IN_BYTES );
		$large = $make( 2, 10 * MB_IN_BYTES );
		$old   = $make( 11, 1 );
		$this->assertNotNull( Records::copy( $new ), (string) $wpdb->last_error );
		$this->assertSame( 2, Records::prune() );
		$this->assertNotNull( Records::copy( $new ), 'the newest one may be larger' );
		$this->assertNull( Records::copy( $large ) );
		$this->assertNull( Records::copy( $old ) );
		$this->assertStringContainsString( 'limited time', Records::no_way_back( $old ) );
	}

	public function test_an_update_in_the_usual_way_is_checked_when_switched_on(): void {
		$go = static function (): void {
			( new Plugin_Upgrader( new WP_Ajax_Upgrader_Skin() ) )->bulk_upgrade( [ self::FILE ] );
			Watcher::finish();
			remove_action( 'shutdown', [ Watcher::class, 'finish' ], 20 );
		};
		$go();
		$this->assertSame( [], Records::all(), 'off at the start' );
		$this->install( '1.0' );
		$this->set( [ 'check_after' => true ], [ 'before_update' => 'files' ] );
		$keep = array_map( static fn( $h ) => clone $h, $GLOBALS['wp_filter'] );
		Watcher::hooks();
		has_filter( 'upgrader_pre_download', [ UpdateGuard::class, 'before' ] ) || UpdateGuard::hooks();
		$old       = self::files();
		self::$new = [ 200, '<b>Fatal error</b>: Uncaught Error in checkout' ];
		$go();
		$GLOBALS['wp_filter'] = $keep; // phpcs:ignore
		$e = Records::all()[0];
		$this->assertSame( [ 'undone', 'auto', '1.0', '1.1' ], [ $e['state'], $e['undo']['how'] ?? $e['error'], $e['from'], $e['to'] ] );
		$this->assertSame( $old, self::files() );
	}

	public function test_nothing_is_sent_out_from_a_page_that_a_check_opened(): void {
		$keep = array_map( static fn( $h ) => clone $h, $GLOBALS['wp_filter'] );
		$_SERVER['HTTP_X_ALASTOR_LOOK'] = '1';
		Pages::hold_back();
		$this->assertSame( count( $keep['pre_http_request']->callbacks ), count( $GLOBALS['wp_filter']['pre_http_request']->callbacks ), 'the header alone does nothing' );
		$was = $_SERVER;
		$_SERVER['REQUEST_METHOD']     = 'GET';
		$_SERVER['REQUEST_URI']        = '/checkout/?alastor_check=1';
		$_SERVER['HTTP_X_ALASTOR_CHECK'] = ( new ReflectionMethod( Probe::class, 'mark' ) )->invoke( null, 'http://localhost/checkout/?alastor_check=1' );
		try {
			remove_filter( 'pre_http_request', [ self::class, 'answer' ], 1 );
			Pages::hold_back();
			$ask = static fn( $method, $url ) => apply_filters( 'pre_http_request', false, [ 'method' => $method ], $url );
			$this->assertWPError( $ask( 'POST', 'https://api.example.org/v1/payment_intents' ) );
			$this->assertFalse( $ask( 'GET', 'https://api.example.org/v1/account' ) );
			$this->assertFalse( $ask( 'POST', home_url( '/wp-cron.php' ) ) );
		} finally {
			$_SERVER = $was; // phpcs:ignore
			unset( $_SERVER['HTTP_X_ALASTOR_LOOK'] );
			$GLOBALS['wp_filter'] = $keep; // phpcs:ignore
		}
	}

	public function test_errors_are_noted_only_for_some_days(): void {
		delete_option( 'alastor_safe_update_errors' );
		Errors::watch();
		$e = [ 'type' => E_ERROR, 'message' => "Uncaught Error: broken\nStack trace", 'file' => WP_PLUGIN_DIR . '/' . self::FILE, 'line' => 7 ];
		Errors::seen( $e );
		Errors::seen( $e );
		Errors::seen( [ 'type' => E_WARNING ] + $e );
		$got = Errors::since( time() - 5 );
		$this->assertCount( 1, $got );
		$this->assertSame( [ 'Uncaught Error: broken', 7, 1 ], [ $got[0]['text'], $got[0]['line'], $got[0]['n'] ] );
		$this->assertStringNotContainsString( str_replace( '\\', '/', ABSPATH ), $got[0]['file'] );
		$this->assertSame( [], Errors::since( time() + 5 ) );
		update_option( Errors::WATCH, time() - 1 );
		Errors::stop();
		$this->assertFalse( get_option( Errors::WATCH ) );
		$this->assertSame( [], Errors::since( 0 ) );
	}
}
