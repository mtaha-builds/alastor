<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Audit, Db, Settings};
use Alastor\Vulnerability\{AutoUpdate, Inventory, Module, Sources};
use PHPUnit\Framework\TestCase;

/** The sample plugin does nothing. Its new version comes from a ZIP made here. */
final class AutoUpdateTest extends TestCase {

	private const SLUG = 'alastor-sample-update';
	private const FILE = self::SLUG . '/' . self::SLUG . '.php';

	private static array $keep = [];
	private static array $sent = [];
	private static string $home = '200';
	private static int $from_event = 0;
	/** Which request gets no answer, counted from 1. */
	private static int $slow = 0;

	public static function setUpBeforeClass(): void {
		require_once ABSPATH . 'wp-admin/includes/admin.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
		foreach ( [ 'alastor_settings', Sources::KEV, AutoUpdate::LOG ] as $o ) {
			self::$keep[ $o ] = get_option( $o );
		}
		foreach ( [ 'update_plugins', 'update_themes' ] as $t ) {
			self::$keep[ "t:$t" ] = get_site_transient( $t );
		}
		self::$from_event = (int) max( array_column( Audit::query( [ 'per_page' => 1 ] )['items'], 'id' ) ?: [ 0 ] );
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		add_filter( 'pre_http_request', [ self::class, 'answer' ], 1, 3 );
	}

	public static function tearDownAfterClass(): void {
		global $wpdb;
		remove_filter( 'pre_http_request', [ self::class, 'answer' ], 1 );
		foreach ( self::$keep as $o => $v ) {
			if ( str_starts_with( $o, 't:' ) ) {
				false === $v ? delete_site_transient( substr( $o, 2 ) ) : set_site_transient( substr( $o, 2 ), $v );
			} else {
				false === $v ? delete_option( $o ) : update_option( $o, $v );
			}
		}
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'findings' ) . ' WHERE object = %s', self::SLUG ) );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE id > %d AND action LIKE %s", self::$from_event, 'component.%' ) );
	}

	protected function setUp(): void {
		self::$sent = [];
		self::$home = '200';
		self::$slow = 0;
		delete_option( AutoUpdate::LOG );
		wp_clear_scheduled_hook( 'wp_maybe_auto_update' );
		( new ReflectionProperty( AutoUpdate::class, 'chosen' ) )->setValue( null, [] );
		( new ReflectionProperty( AutoUpdate::class, 'home' ) )->setValue( null, null );
		update_option( Sources::KEV, [ 'at' => time(), 'version' => 'x', 'ids' => [ 'CVE-2025-77001' => '2026-01-02' ] ], false );
		$this->install( '1.0' );
		$this->mode( 'high' );
		$this->know( [ $this->hole( 'CVE-2025-77002', 'high', '1.1' ) ] );
	}

	protected function tearDown(): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'vulns' ) . ' WHERE slug = %s', self::SLUG ) );
		foreach ( [ WP_PLUGIN_DIR . '/' . self::SLUG, get_theme_root() . '/' . self::SLUG ] as $dir ) {
			array_map( 'unlink', glob( "$dir/*" ) ?: [] );
			is_dir( $dir ) && rmdir( $dir );
		}
		@unlink( self::zip() ); // phpcs:ignore
		@unlink( ABSPATH . '.maintenance' ); // phpcs:ignore
		wp_clean_plugins_cache( false );
		wp_clean_themes_cache( false );
		wp_clear_scheduled_hook( 'wp_maybe_auto_update' );
	}

	/** Nothing leaves the test. The home page answers as the test wants. */
	public static function answer( $pre, array $args, string $url ) {
		self::$sent[] = $url;
		if ( count( self::$sent ) === self::$slow ) {
			return new WP_Error( 'http_request_failed', 'timeout' );
		}
		return str_contains( $url, 'alastor_check' ) ? [ 'response' => [ 'code' => (int) self::$home, 'message' => '' ], 'headers' => [], 'body' => '', 'cookies' => [], 'filename' => null ] : new WP_Error( 'test', 'offline' );
	}

	private static function zip(): string {
		return str_replace( '\\', '/', get_temp_dir() ) . self::SLUG . '.zip';
	}

	private static function code( string $version ): string {
		return "<?php\n/*\nPlugin Name: Alastor sample update\nVersion: $version\n*/\n";
	}

	private function install( string $version ): void {
		$dir = WP_PLUGIN_DIR . '/' . self::SLUG;
		wp_mkdir_p( $dir );
		file_put_contents( $dir . '/' . self::SLUG . '.php', self::code( $version ) );
		wp_clean_plugins_cache( false );
	}

	private function package( string $version ): string {
		$zip = new ZipArchive();
		$zip->open( self::zip(), ZipArchive::CREATE | ZipArchive::OVERWRITE );
		$zip->addFromString( self::FILE, self::code( $version ) );
		$zip->close();
		return self::zip();
	}

	private function mode( string $mode, array $more = [] ): void {
		$all                  = (array) get_option( 'alastor_settings', [] );
		$all['vulnerability'] = $more + [ 'enabled' => true, 'private' => [], 'auto_update' => $mode ];
		$all['backup']        = [ 'before_update' => 'off' ] + ( $all['backup'] ?? [] );
		update_option( 'alastor_settings', $all );
	}

	private function hole( string $id, string $severity, string $before, string $from = '' ): array {
		return [ 'id' => $id, 'cves' => [ $id ], 'ranges' => [ [ 'min' => $from, 'min_op' => $from ? 'ge' : '', 'max' => $before, 'max_op' => 'lt' ] ], 'unfixed' => false, 'severity' => $severity, 'score' => null, 'cwe' => '', 'cwe_name' => '', 'epss' => null, 'access' => '', 'published' => '', 'links' => [], 'sources' => [ 'wpv', 'osv' ] ];
	}

	private function know( array $records, int $age = 0, string $kind = 'plugin' ): void {
		global $wpdb;
		$wpdb->replace( Db::table( 'vulns' ), [ 'kind' => $kind, 'slug' => self::SLUG, 'records' => wp_json_encode( $records ), 'raw' => '[]', 'wpv_at' => time() - $age, 'osv_at' => time() - $age ] );
	}

	private function offer( string $version = '1.1', array $more = [] ): object {
		return (object) ( $more + [ 'id' => 'w.org/plugins/' . self::SLUG, 'slug' => self::SLUG, 'plugin' => self::FILE, 'new_version' => $version, 'package' => 'https://downloads.wordpress.org/plugin/x.zip' ] );
	}

	private function ask( $update, object $item, string $kind = 'plugin' ) {
		return apply_filters( "auto_update_$kind", $update, $item );
	}

	private function events( string $action ): array {
		return array_values( array_filter( Audit::query( [ 'actions' => [ $action ], 'per_page' => 50 ] )['items'], static fn( $e ) => $e['id'] > self::$from_event ) );
	}

	public function test_it_is_off_at_the_start(): void {
		$this->assertSame( 'off', ( new Module() )->defaults()['auto_update'] );
		$this->assertSame( 'off', ( new Module() )->sanitize( [ 'auto_update' => 'always' ], [] )['auto_update'] );
		$this->mode( 'off' );
		$this->assertFalse( $this->ask( false, $this->offer() ) );
		$this->mode( 'high', [ 'enabled' => false ] );
		$this->assertFalse( $this->ask( false, $this->offer() ), 'without checks there is no fresh knowledge' );
	}

	public function test_a_fixing_update_gets_a_yes_and_nothing_else_changes(): void {
		$this->assertTrue( $this->ask( false, $this->offer() ) );
		$this->assertTrue( $this->ask( null, $this->offer() ) );
		$this->know( [] );
		foreach ( [ null, false, true ] as $was ) {
			$this->assertSame( $was, $this->ask( $was, $this->offer() ), 'the answer of WordPress stays' );
		}
		$this->assertFalse( $this->ask( false, (object) [] ) );
		$this->assertSame( [], self::$sent, 'the question itself asks no server' );
	}

	public function test_the_rules_of_the_site_have_the_last_word(): void {
		add_filter( 'auto_update_plugin', '__return_false' );
		$this->assertFalse( $this->ask( false, $this->offer() ) );
		remove_filter( 'auto_update_plugin', '__return_false' );
		add_filter( 'plugins_auto_update_enabled', '__return_false' );
		$this->assertFalse( $this->ask( false, $this->offer() ) );
		remove_filter( 'plugins_auto_update_enabled', '__return_false' );
		$this->assertTrue( $this->ask( false, $this->offer() ) );
	}

	public function test_offers_that_do_not_help(): void {
		$this->assertFalse( $this->ask( false, $this->offer( '1.0.5' ) ), 'still affected' );
		$this->assertFalse( $this->ask( false, $this->offer( '1.0' ) ), 'same version' );
		$this->assertFalse( $this->ask( false, $this->offer( '0.9' ) ), 'older version' );
		$this->assertFalse( $this->ask( false, $this->offer( '1.1', [ 'package' => '' ] ) ), 'paid plugin without a licence' );
		$this->assertFalse( $this->ask( false, $this->offer( '1.1', [ 'disable_autoupdate' => true ] ) ), 'stopped by WordPress.org' );
		$this->assertFalse( $this->ask( false, $this->offer( '1.1', [ 'requires_php' => '99.0' ] ) ) );
		$this->assertFalse( $this->ask( false, $this->offer( '1.1', [ 'requires' => '99.0' ] ) ), 'needs a newer WordPress' );
		$this->assertFalse( $this->ask( false, $this->offer( '1.1', [ 'plugin' => '../x.php' ] ) ) );
		$this->assertFalse( $this->ask( false, $this->offer( '99.0', [ 'plugin' => plugin_basename( ALASTOR_FILE ) ] ) ), 'never about itself' );
		$this->know( [ $this->hole( 'CVE-2025-77002', 'high', '1.1' ), $this->hole( 'CVE-2025-77003', 'low', '1.2', '1.1' ) ] );
		$this->assertFalse( $this->ask( false, $this->offer() ), 'the new version brings another hole' );
		$this->know( [ $this->hole( 'CVE-2025-77002', 'high', '1.1' ), $this->hole( 'CVE-2025-77003', 'low', '1.2' ) ] );
		$this->assertTrue( $this->ask( false, $this->offer() ), 'a low one that stays is no reason to keep the high one' );
	}

	public function test_a_paid_plugin_with_its_own_server_works_the_same(): void {
		$this->assertTrue( $this->ask( false, $this->offer( '1.1', [ 'id' => 'vendor.example/x', 'package' => 'https://vendor.example/x.zip?key=1' ] ) ) );
	}

	public function test_levels(): void {
		$cases = [ [ 'CVE-2025-77001', 'medium', true, true ], [ 'CVE-2025-77002', 'critical', false, true ], [ 'CVE-2025-77003', 'medium', false, false ], [ 'CVE-2025-77004', '', false, false ] ];
		$this->assertSame( [ 'off', 'exploited', 'high' ], AutoUpdate::MODES, 'holes of lower severity are no reason for an update without a person' );
		foreach ( $cases as [ $id, $severity, $exploited, $high ] ) {
			$this->know( [ $this->hole( $id, $severity, '1.1' ) ] );
			foreach ( [ 'exploited' => $exploited, 'high' => $high ] as $mode => $want ) {
				$this->mode( $mode );
				$this->assertSame( $want, $this->ask( false, $this->offer() ), "$id $mode" );
			}
		}
	}

	public function test_old_or_private_knowledge_does_not_count(): void {
		$this->know( [ $this->hole( 'CVE-2025-77002', 'high', '1.1' ) ], Inventory::STALE + 60 );
		$this->assertFalse( $this->ask( false, $this->offer() ) );
		$this->know( [ $this->hole( 'CVE-2025-77002', 'high', '1.1' ) ] );
		$this->mode( 'high', [ 'private' => [ self::SLUG ] ] );
		$this->assertFalse( $this->ask( false, $this->offer() ) );
	}

	public function test_themes(): void {
		$dir = get_theme_root() . '/' . self::SLUG;
		wp_mkdir_p( $dir );
		file_put_contents( "$dir/style.css", "/*\nTheme Name: Alastor sample update\nVersion: 1.0\n*/" );
		file_put_contents( "$dir/index.php", "<?php\n" );
		wp_clean_themes_cache( false );
		$this->know( [ $this->hole( 'CVE-2025-77002', 'high', '1.1' ) ], 0, 'theme' );
		$offer = (object) [ 'theme' => self::SLUG, 'new_version' => '1.1', 'package' => 'https://downloads.wordpress.org/theme/x.zip' ];
		$this->assertTrue( $this->ask( false, $offer, 'theme' ) );
		$offer->new_version = '1.0.9';
		$this->assertFalse( $this->ask( false, $offer, 'theme' ) );
	}

	/** The updater of WordPress does the work, with a package made here. */
	public function test_wordpress_installs_it_and_the_result_is_kept(): void {
		$item    = $this->offer( '1.1', [ 'package' => $this->package( '1.1' ) ] );
		$updates = (object) [ 'last_checked' => time(), 'checked' => [], 'response' => [ self::FILE => $item ], 'no_update' => [], 'translations' => [] ];
		set_site_transient( 'update_plugins', $updates );
		$up = new WP_Automatic_Updater();
		if ( ! $up->should_update( 'plugin', $item, WP_PLUGIN_DIR ) ) {
			$this->markTestSkipped( 'WordPress installs no automatic updates on this test site.' );
		}
		$asks = [ 'wp_version_check', 'wp_update_plugins', 'wp_update_themes' ]; // The updater leaves them out during a run.
		array_map( static fn( $f ) => remove_action( 'upgrader_process_complete', $f ), $asks );
		$done = $up->update( 'plugin', $item );
		array_map( static fn( $f ) => add_action( 'upgrader_process_complete', $f, 10, 0 ), $asks );
		$this->assertTrue( $done );
		$this->assertSame( '1.1', get_plugin_data( WP_PLUGIN_DIR . '/' . self::FILE, false, false )['Version'] );
		$this->assertSame( 'started', get_option( AutoUpdate::LOG )[0]['result'] );
		self::$home = '500';
		do_action( 'automatic_updates_complete', ( new ReflectionProperty( $up, 'update_results' ) )->getValue( $up ) );
		$log = get_option( AutoUpdate::LOG );
		$this->assertCount( 1, $log );
		$this->assertSame( [ 'done', '1.0', '1.1', [ 'CVE-2025-77002' ] ], [ $log[0]['result'], $log[0]['from'], $log[0]['to'], $log[0]['holes'] ] );
		$this->assertCount( 1, $this->events( 'component.auto_updated' ) );
		$bad = $this->events( 'component.home_error' );
		$this->assertSame( 'critical', $bad[0]['level'], 'the home page worked before and does not now' );
		$state = AutoUpdate::state();
		$this->assertArrayNotHasKey( 'file', $state['log'][0] );

		// Somebody puts the old version back: it is not taken away again.
		$this->install( '1.0' );
		$this->assertFalse( $this->ask( false, $item ) );
		$this->assertTrue( $this->ask( false, $this->offer( '1.2' ) ), 'a newer one is a new decision' );
	}

	public function test_failures_are_told_and_end_after_three(): void {
		$this->assertTrue( $this->ask( false, $this->offer() ) );
		for ( $i = 1; $i <= 3; $i++ ) {
			$this->assertTrue( $this->ask( false, $this->offer() ), "try $i" );
			do_action( 'pre_auto_update', 'plugin', $this->offer(), WP_PLUGIN_DIR );
			do_action( 'automatic_updates_complete', [ 'plugin' => [ (object) [ 'item' => $this->offer(), 'result' => new WP_Error( 'download_failed', 'No <b>answer</b>' ), 'name' => 'Sample', 'messages' => [] ] ] ] );
		}
		$this->assertFalse( $this->ask( false, $this->offer() ) );
		$e = $this->events( 'component.auto_update_failed' );
		$this->assertCount( 3, $e );
		$this->assertSame( 'No answer', ( (array) $e[0]['context'] )['error'] );
	}

	public function test_a_version_that_stopped_the_site_is_not_tried_again(): void {
		$this->ask( false, $this->offer() );
		do_action( 'pre_auto_update', 'plugin', $this->offer(), WP_PLUGIN_DIR );
		do_action( 'automatic_updates_complete', [ 'plugin' => [ (object) [ 'item' => $this->offer(), 'result' => new WP_Error( 'plugin_update_fatal_error_rollback_successful', 'back' ), 'name' => 'Sample', 'messages' => [] ] ] ] );
		$this->assertSame( 'undone', get_option( AutoUpdate::LOG )[0]['result'] );
		$this->assertFalse( $this->ask( false, $this->offer() ) );
	}

	public function test_a_plugin_that_could_not_be_put_back_is_critical(): void {
		$this->ask( false, $this->offer() );
		do_action( 'pre_auto_update', 'plugin', $this->offer(), WP_PLUGIN_DIR );
		do_action( 'automatic_updates_complete', [ 'plugin' => [ (object) [ 'item' => $this->offer(), 'result' => new WP_Error( 'plugin_update_fatal_error_rollback_failed', 'stuck' ), 'name' => 'Sample', 'messages' => [] ] ] ] );
		$this->assertSame( 'broken', get_option( AutoUpdate::LOG )[0]['result'] );
		$this->assertSame( 'critical', $this->events( 'component.auto_update_failed' )[0]['level'] );
		$this->assertFalse( $this->ask( false, $this->offer() ) );
	}

	/** Says yes, begins, and ends with what WordPress would report. */
	private function finish( $result, array $messages = [] ): void {
		$this->ask( false, $this->offer() );
		do_action( 'pre_auto_update', 'plugin', $this->offer(), WP_PLUGIN_DIR );
		do_action( 'automatic_updates_complete', [ 'plugin' => [ (object) [ 'item' => $this->offer(), 'result' => $result, 'name' => 'Sample', 'messages' => $messages ] ] ] );
	}

	public function test_the_licence_key_of_a_download_address_is_not_kept(): void {
		$this->finish( null, [ 'Downloading update from https://vendor.example/x.zip?licence=abc123' ] );
		$log = get_option( AutoUpdate::LOG );
		$this->assertSame( 'Downloading update from https://vendor.example/x.zip', $log[0]['error'] );
		$this->assertStringNotContainsString( 'abc123', wp_json_encode( $this->events( 'component.auto_update_failed' ) ) );
	}

	public function test_success_without_a_newer_version_is_told_as_such(): void {
		$this->finish( true, [ 'Plugin updated successfully.' ] );
		$log = get_option( AutoUpdate::LOG );
		$this->assertSame( 'failed', $log[0]['result'] );
		$this->assertStringContainsString( 'no newer version was found', $log[0]['error'] );
	}

	public function test_one_slow_answer_of_the_home_page_is_no_alarm(): void {
		$was        = count( $this->events( 'component.home_error' ) );
		self::$slow = 2; // The first answer after the update.
		$this->finish( null, [ 'x' ] );
		$this->assertCount( 3, self::$sent );
		$this->assertCount( $was, $this->events( 'component.home_error' ) );
	}

	public function test_an_error_in_here_does_not_stop_the_updater_or_the_check(): void {
		$boom = static fn() => throw new RuntimeException( 'sample' );
		add_action( 'alastor_event', $boom );
		try {
			$this->finish( null, [ 'x' ] );
		} finally {
			remove_action( 'alastor_event', $boom );
		}
		$this->assertSame( [], ( new ReflectionProperty( AutoUpdate::class, 'chosen' ) )->getValue() );
		add_filter( 'automatic_updater_disabled', $boom );
		$job     = new \Alastor\Core\Job();
		$job->id = 0;
		try {
			$sum = ( new \Alastor\Vulnerability\CheckJob() )->finish( $job, [ 'list' => [], 'errors' => 0 ] );
		} finally {
			remove_filter( 'automatic_updater_disabled', $boom );
		}
		$this->assertSame( 0, $sum['errors'] );
	}

	public function test_other_updates_are_not_claimed(): void {
		$this->mode( 'off' );
		$this->assertTrue( $this->ask( true, $this->offer() ) );
		do_action( 'pre_auto_update', 'plugin', $this->offer(), WP_PLUGIN_DIR );
		do_action( 'automatic_updates_complete', [ 'plugin' => [ (object) [ 'item' => $this->offer(), 'result' => true, 'name' => 'Sample', 'messages' => [] ] ] ] );
		$this->assertFalse( get_option( AutoUpdate::LOG ) );
		$this->assertSame( [], self::$sent, 'the home page is not opened for updates of others' );
	}

	public function test_planning_happens_once_and_only_with_a_reason(): void {
		if ( '' !== AutoUpdate::obstacle() ) {
			$this->markTestSkipped( AutoUpdate::obstacle() );
		}
		$list = static fn( array $r ) => (object) [ 'last_checked' => time(), 'checked' => [], 'response' => $r, 'no_update' => [], 'translations' => [] ];
		set_site_transient( 'update_themes', $list( [] ) );
		set_site_transient( 'update_plugins', $list( [] ) );
		$this->assertFalse( AutoUpdate::plan() );
		set_site_transient( 'update_plugins', $list( [ self::FILE => $this->offer() ] ) );
		$this->assertTrue( AutoUpdate::plan() );
		$at = wp_next_scheduled( 'wp_maybe_auto_update' );
		$this->assertGreaterThan( time(), $at );
		$this->assertTrue( AutoUpdate::plan( 5000 ) );
		$this->assertSame( $at, wp_next_scheduled( 'wp_maybe_auto_update' ) );
		wp_clear_scheduled_hook( 'wp_maybe_auto_update' );
		$this->mode( 'off' );
		$this->assertFalse( AutoUpdate::plan() );
	}

	public function test_updates_forbidden_by_the_host_are_named(): void {
		add_filter( 'automatic_updater_disabled', '__return_true' );
		$this->assertNotSame( '', AutoUpdate::obstacle() );
		$this->assertFalse( AutoUpdate::plan() );
		$this->assertFalse( ( new WP_Automatic_Updater() )->should_update( 'plugin', $this->offer(), WP_PLUGIN_DIR ) );
		remove_filter( 'automatic_updater_disabled', '__return_true' );
	}
}
