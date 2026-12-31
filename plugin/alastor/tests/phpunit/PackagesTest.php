<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Db, Findings, Paths, Settings};
use Alastor\Scanner\{Module, Packages, ScanJob};
use PHPUnit\Framework\TestCase;

/**
 * Real installations through the upgrader of WordPress, with small packages made here. Nothing in them does
 * anything: a "bad" file is either a plain text that a filter calls known malware, or code behind "return;".
 */
final class PackagesTest extends TestCase {

	private static string $tmp;
	private static array $settings;
	private static mixed $list;
	private const MARK = 'alastor-package-test';
	/** @var string[] SHA-256 of files that count as known malware in a test. */
	private array $known = [];

	public static function setUpBeforeClass(): void {
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
		require_once ABSPATH . 'wp-admin/includes/file.php';
		require_once ABSPATH . 'wp-admin/includes/misc.php';
		self::$settings = Settings::section( 'scanner' );
		self::$list     = get_option( 'alastor_packages' );
		self::$tmp      = Paths::root() . 'wp-content/uploads/' . self::MARK;
		wp_mkdir_p( self::$tmp );
	}

	public static function tearDownAfterClass(): void {
		self::clear();
		rmdir( self::$tmp );
		Settings::update( 'scanner', self::$settings );
		false === self::$list ? delete_option( 'alastor_packages' ) : update_option( 'alastor_packages', self::$list, false );
	}

	private static function remove( string $dir ): void {
		if ( ! is_dir( $dir ) ) {
			return;
		}
		foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::CHILD_FIRST ) as $f ) {
			$f->isDir() ? rmdir( $f->getPathname() ) : unlink( $f->getPathname() );
		}
		rmdir( $dir );
	}

	private static function clear(): void {
		array_map( 'unlink', glob( self::$tmp . '/*.zip' ) );
		foreach ( [ WP_PLUGIN_DIR, get_theme_root(), WP_CONTENT_DIR . '/upgrade', WP_CONTENT_DIR . '/upgrade-temp-backup/plugins', WP_CONTENT_DIR . '/upgrade-temp-backup/themes' ] as $dir ) {
			array_map( [ self::class, 'remove' ], glob( $dir . '/' . self::MARK . '*', GLOB_ONLYDIR ) );
		}
		wp_clean_plugins_cache();
	}

	protected function setUp(): void {
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		Settings::update( 'scanner', [ 'packages' => 'report', 'exclude' => [], 'disabled_rules' => [], 'max_mb' => 5 ] );
		delete_option( 'alastor_packages' );
		$this->time( 0.0 );
		$this->known = [];
		add_filter( 'alastor_scanner_known_hash', [ $this, 'known' ], 10, 2 );
		self::clear();
	}

	protected function tearDown(): void {
		global $wpdb;
		remove_filter( 'alastor_scanner_known_hash', [ $this, 'known' ] );
		self::clear();
		$this->time( 0.0 );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) . " WHERE module = 'scanner' AND object LIKE '%" . self::MARK . "%'" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE action LIKE 'package.%' AND object LIKE 'Alastor package test%'" );
	}

	public function known( $found, $sha ) {
		return in_array( $sha, $this->known, true ) ? [ 'rule_id' => 'AL-TEST-1', 'title' => 'Test sign', 'source' => 'test' ] : $found;
	}

	private function time( float $spent ): void {
		( new ReflectionProperty( Packages::class, 'spent' ) )->setValue( null, $spent );
	}

	/** A plugin ZIP. @param array<string,string> $files */
	private function zip( array $files = [], string $version = '1.0', string $slug = self::MARK, string $kind = 'plugin' ): string {
		$path = self::$tmp . '/' . $slug . '-' . $version . '.zip';
		$head = 'theme' === $kind ? [ 'style.css' => "/*\nTheme Name: Alastor package test\nVersion: $version\n*/", 'index.php' => '<?php // empty' ] : [ 'main.php' => "<?php\n/*\nPlugin Name: Alastor package test $slug\nVersion: $version\n*/\n" ];
		$zip  = new ZipArchive();
		$zip->open( $path, ZipArchive::CREATE | ZipArchive::OVERWRITE );
		foreach ( $files + $head as $name => $text ) {
			$zip->addFromString( $slug . '/' . $name, $text );
		}
		$zip->close();
		return $path;
	}

	/** @return array{0:mixed,1:string} Result and messages. */
	private function install( string $zip, bool $over = false, string $class = 'Plugin_Upgrader' ): array {
		$deep = ob_get_level();
		$skin = new Automatic_Upgrader_Skin();
		$up   = new $class( $skin );
		$got  = $up->install( $zip, [ 'overwrite_package' => $over ] );
		self::close( $deep );
		$got  = is_wp_error( $skin->result ) ? $skin->result : $got;
		return [ $got, implode( "\n", $skin->get_upgrade_messages() ) ];
	}

	/** An update as WordPress does it, from an offer that points to a local ZIP. @param array<string,string> $zips */
	private function bulk( array $zips ): array {
		$old = get_site_transient( 'update_plugins' );
		set_site_transient( 'update_plugins', (object) [ 'last_checked' => time(), 'checked' => [], 'response' => array_map( static fn( $z ) => (object) [ 'package' => $z, 'new_version' => '2.0', 'slug' => 'x' ], $zips ) ] );
		$deep = ob_get_level();
		$skin = new Automatic_Upgrader_Skin();
		$out  = ( new Plugin_Upgrader( $skin ) )->bulk_upgrade( array_keys( $zips ) );
		self::close( $deep );
		set_site_transient( 'update_plugins', $old );
		return $out;
	}

	/** The upgrader of WordPress leaves its output buffer open after an error. */
	private static function close( int $level ): void {
		while ( ob_get_level() > $level ) {
			ob_end_clean();
		}
	}

	private function findings(): array {
		return Findings::query( [ 'module' => 'scanner', 'search' => self::MARK, 'per_page' => 200 ] )['items'];
	}

	private function call( string $method, string $path, array $args = [], bool $nonce = true ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		$nonce && $q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		$q->set_body_params( $args );
		return rest_do_request( $q );
	}

	private function bad( string $text = 'an ordinary text' ): string {
		$this->known[] = hash( 'sha256', $text );
		return $text;
	}

	/** Code that a rule reports as critical. It stands behind "return;" and is never run. */
	private static function sign( string $key = 'a' ): string {
		return '<?php return; $f = $_' . 'COOKIE["' . $key . '"]; $f( 1 );';
	}

	public function test_starts_in_report_mode_and_takes_only_known_values(): void {
		$m = new Module();
		$this->assertSame( 'report', $m->defaults()['packages'] );
		$this->assertSame( 'report', $m->sanitize( [ 'packages' => 'nonsense' ], [] )['packages'] );
		$this->assertSame( 'block', $m->sanitize( [ 'packages' => 'block' ], [] )['packages'] );
	}

	public function test_a_quiet_package_is_installed_without_a_word(): void {
		[ $got, $text ] = $this->install( $this->zip( [ 'inc/a.php' => '<?php // nothing', 'read.txt' => 'hello' ] ) );
		$this->assertTrue( $got );
		$this->assertStringNotContainsString( 'ALASTOR', $text );
		$this->assertSame( [], $this->findings() );
		$x = Packages::recent()[0];
		$this->assertSame( [ 'quiet', 3, false, '1.0' ], [ $x['state'], $x['files'], $x['partial'], $x['version'] ] );
		$this->assertStringContainsString( 'Alastor package test', $x['name'] );
	}

	public function test_report_mode_installs_and_reports_the_final_place(): void {
		[ $got, $text ] = $this->install( $this->zip( [ 'inc/x.php' => self::sign() ] ) );
		$this->assertTrue( $got );
		$this->assertStringContainsString( 'ALASTOR found signs of malware in 1 file', $text );
		$this->assertFileExists( WP_PLUGIN_DIR . '/' . self::MARK . '/inc/x.php' );
		$f = $this->findings();
		$this->assertSame( [ 'AL-PHP-105' ], array_values( array_unique( array_column( $f, 'rule_id' ) ) ) );
		$this->assertSame( 'wp-content/plugins/' . self::MARK . '/inc/x.php', $f[0]['object'] );
		$this->assertSame( 'reported', Packages::recent()[0]['state'] );
	}

	public function test_block_mode_stops_it_and_leaves_no_copy(): void {
		Settings::update( 'scanner', [ 'packages' => 'block' ] );
		[ $got ] = $this->install( $this->zip( [ 'inc/x.txt' => $this->bad() ] ) );
		$this->assertWPError( $got );
		$this->assertStringContainsString( 'inc/x.txt', $got->get_error_message() );
		$this->assertDirectoryDoesNotExist( WP_PLUGIN_DIR . '/' . self::MARK );
		$this->assertSame( [], glob( WP_CONTENT_DIR . '/upgrade/' . self::MARK . '*' ), 'the unpacked copy is gone' );
		$this->assertSame( [], $this->findings(), 'no finding for a file that is not in the site' );
		$this->assertSame( 'blocked', Packages::recent()[0]['state'] );
	}

	private function assertWPError( mixed $got ): void {
		$this->assertInstanceOf( WP_Error::class, $got );
		$this->assertSame( 'alastor_package', $got->get_error_code() );
	}

	public function test_block_mode_only_reports_what_is_less_certain(): void {
		Settings::update( 'scanner', [ 'packages' => 'block' ] );
		$hits = ( new ScanJob() )->check( 'wp-content/plugins/x/.cache.php', '<?php echo 1;', '' );
		$this->assertSame( 'AL-LOC-404', $hits[0]['rule_id'] );
		$this->assertFalse( 'critical' === $hits[0]['severity'] && 'high' === $hits[0]['confidence'] );
		[ $got ] = $this->install( $this->zip( [ '.cache.php' => '<?php echo 1;' ] ) );
		$this->assertTrue( $got );
	}

	/** Plugins with links for signing in can look like this, so the rule must only report. */
	public function test_block_mode_does_not_stop_a_package_for_rule_117_alone(): void {
		Settings::update( 'scanner', [ 'packages' => 'block' ] );
		[ $got ] = $this->install( $this->zip( [ 'in.php' => '<?php return; $id = (int) $_' . 'GET["id"]; wp_set_auth_' . 'cookie( $id, true );' ] ) );
		$this->assertTrue( $got );
		$x = Packages::recent()[0];
		$this->assertSame( [ 'reported', [ 'AL-PHP-117' ] ], [ $x['state'], array_column( $x['hits'], 'rule_id' ) ] );
	}

	public function test_names_the_signs_and_also_that_only_a_part_was_checked(): void {
		Settings::update( 'scanner', [ 'max_mb' => 1 ] );
		[ $got, $text ] = $this->install( $this->zip( [ 'x.php' => self::sign(), 'big.txt' => str_repeat( 'x', MB_IN_BYTES + 1 ) ] ) );
		$this->assertTrue( $got );
		$this->assertStringContainsString( 'signs of malware in 1 file', $text );
		$this->assertStringContainsString( 'only a part', $text );
	}

	public function test_off_and_other_kinds_are_left_alone(): void {
		$this->bad();
		$dir = self::$tmp . '/none/';
		$this->assertSame( $dir, Packages::before( $dir, '', null, [ 'type' => 'translation', 'action' => 'update' ] ) );
		$this->assertSame( $dir, Packages::before( $dir, '', null, [ 'plugin' => 'a/b.php', 'language_update' => (object) [] ] ) );
		$e = new WP_Error( 'x', 'y' );
		$this->assertSame( $e, Packages::before( $e, '', null, [ 'type' => 'plugin' ] ) );
		$this->assertSame( $dir, Packages::before( $dir, '', null, [ 'type' => 'plugin' ] ), 'a folder that cannot be opened does not stop anything' );
		Settings::update( 'scanner', [ 'packages' => 'off' ] );
		$this->assertTrue( $this->install( $this->zip( [ 'x.txt' => 'an ordinary text' ] ) )[0] );
		$this->assertSame( [], Packages::recent() );
	}

	public function test_an_update_names_only_new_signs(): void {
		$this->install( $this->zip( [ 'old.php' => self::sign(), 'grown.php' => self::sign(), 'same.txt' => 'same' ] ) );
		$this->assertSame( 2, Packages::recent()[0]['total'] );
		$grown   = self::sign() . "\n" . substr( self::sign( 'b' ), 6 );
		[ $got ] = $this->install( $this->zip( [ 'old.php' => self::sign() . "\n// new comment", 'grown.php' => $grown, 'same.txt' => 'same', 'new.php' => self::sign() ], '2.0' ), true );
		$this->assertTrue( $got );
		$x = Packages::recent()[0];
		$this->assertSame( [ true, 1, 1 ], [ $x['update'], $x['same'], $x['known'] ] );
		$files = array_column( $x['hits'], 'file' );
		sort( $files );
		$this->assertSame( [ 'grown.php', 'new.php' ], $files );
	}

	public function test_block_mode_lets_an_update_through_when_the_sign_is_not_new(): void {
		$this->install( $this->zip( [ 'old.php' => self::sign() ] ) );
		Settings::update( 'scanner', [ 'packages' => 'block' ] );
		$file = self::MARK . '/main.php';
		$out  = $this->bulk( [ $file => $this->zip( [ 'old.php' => self::sign() . "\n// changed" ], '2.0' ) ] );
		$this->assertIsArray( $out[ $file ] );
		$this->assertSame( 'quiet', Packages::recent()[0]['state'] );
	}

	public function test_bulk_update_stops_only_the_bad_one_and_keeps_its_old_version(): void {
		$b = self::MARK . '-b';
		$this->install( $this->zip() );
		$this->install( $this->zip( [], '1.0', $b ) );
		Settings::update( 'scanner', [ 'packages' => 'block' ] );
		$out = $this->bulk( [
			self::MARK . '/main.php' => $this->zip( [ 'x.txt' => $this->bad() ], '2.0' ),
			$b . '/main.php'         => $this->zip( [ 'ok.txt' => 'ok' ], '2.0', $b ),
		] );
		$this->assertWPError( $out[ self::MARK . '/main.php' ] );
		$this->assertIsArray( $out[ $b . '/main.php' ] );
		$this->assertStringContainsString( 'Version: 1.0', file_get_contents( WP_PLUGIN_DIR . '/' . self::MARK . '/main.php' ) );
		$this->assertStringContainsString( 'Version: 2.0', file_get_contents( WP_PLUGIN_DIR . "/$b/main.php" ) );
	}

	public function test_themes(): void {
		$this->assertTrue( $this->install( $this->zip( [ 'x.php' => self::sign() ], '1.0', self::MARK, 'theme' ), false, 'Theme_Upgrader' )[0] );
		$this->assertSame( 'wp-content/themes/' . self::MARK . '/x.php', $this->findings()[0]['object'] );
		$this->assertSame( 'theme', Packages::recent()[0]['kind'] );
		Settings::update( 'scanner', [ 'packages' => 'block' ] );
		$this->assertWPError( $this->install( $this->zip( [ 'x.txt' => $this->bad() ], '2.0', self::MARK . '-c', 'theme' ), false, 'Theme_Upgrader' )[0] );
	}

	public function test_a_broken_zip_ends_with_the_error_of_wordpress(): void {
		$path = self::$tmp . '/' . self::MARK . '-broken.zip';
		file_put_contents( $path, substr( file_get_contents( $this->zip() ), 0, 90 ) );
		[ $got, $text ] = $this->install( $path );
		$this->assertNotTrue( $got );
		$this->assertStringNotContainsString( 'ALASTOR', $text );
		$this->assertDirectoryDoesNotExist( WP_PLUGIN_DIR . '/' . self::MARK );
		$this->assertSame( [], Packages::recent() );
	}

	public function test_says_when_time_runs_out(): void {
		$files = [];
		for ( $i = 0; $i < 60; $i++ ) {
			$files[ "a/$i.txt" ] = "text $i";
		}
		$this->time( 45.0 );
		[ $got, $text ] = $this->install( $this->zip( $files ) );
		$this->assertTrue( $got );
		$this->assertStringContainsString( 'only a part', $text );
		$x = Packages::recent()[0];
		$this->assertTrue( $x['partial'] );
		$this->assertGreaterThan( 0, $x['left']['time'] );
		$this->assertSame( 0, $x['files'] );
	}

	public function test_a_package_with_many_files(): void {
		$files = [];
		for ( $i = 0; $i < 2300; $i++ ) {
			$files[ 'd' . ( $i % 40 ) . "/$i.txt" ] = "text $i";
		}
		$files['z/last.php'] = self::sign();
		$t                   = microtime( true );
		$this->assertTrue( $this->install( $this->zip( $files ) )[0] );
		$x = Packages::recent()[0];
		$this->assertSame( [ 2302, 1, false ], [ $x['files'] + ( $x['left']['time'] ?? 0 ), $x['total'], isset( $x['left']['unreadable'] ) ] );
		$this->assertLessThan( 60, microtime( true ) - $t );
	}

	public function test_counts_what_it_leaves_out(): void {
		Settings::update( 'scanner', [ 'max_mb' => 1, 'exclude' => [ 'wp-content/plugins/' . self::MARK . '/skip' ] ] );
		$this->bad();
		$this->install( $this->zip( [ 'big.txt' => str_repeat( 'x', MB_IN_BYTES + 1 ), 'skip/x.txt' => 'an ordinary text' ] ) );
		$x = Packages::recent()[0];
		$this->assertEquals( [ 'excluded' => 1, 'too_large' => 1 ], array_intersect_key( $x['left'], [ 'excluded' => 1, 'too_large' => 1 ] ) );
		$this->assertSame( 0, $x['total'] );
		$this->assertTrue( $x['partial'] );
	}

	public function test_a_stopped_package_can_be_allowed_once(): void {
		Settings::update( 'scanner', [ 'packages' => 'block' ] );
		$zip = $this->zip( [ 'x.txt' => $this->bad() ] );
		$this->assertWPError( $this->install( $zip )[0] );
		$id   = Packages::recent()[0]['id'];
		$path = "/scanner/packages/$id/allow";
		$list = $this->call( 'GET', '/scanner' )->get_data()['installed'];
		$this->assertTrue( $list[0]['can_allow'] );
		$this->assertArrayNotHasKey( 'digest', $list[0] );

		$this->assertSame( 403, $this->call( 'POST', "$path/preview", [], false )->get_status(), 'no nonce' );
		$this->assertSame( 400, $this->call( 'POST', $path )->get_status(), 'no token' );
		$this->assertSame( 409, $this->call( 'POST', $path, [ 'token' => 'x' ] )->get_status(), 'wrong token' );
		$this->assertSame( 404, $this->call( 'POST', '/scanner/packages/nothing/allow/preview' )->get_status() );
		$token = $this->call( 'POST', "$path/preview" )->get_data()['token'];
		$this->assertWPError( $this->install( $zip )[0] );
		$this->assertSame( 404, $this->call( 'POST', $path, [ 'token' => $token ] )->get_status(), 'the entry was replaced by a newer one' );

		$path  = '/scanner/packages/' . Packages::recent()[0]['id'] . '/allow';
		$token = $this->call( 'POST', "$path/preview" )->get_data()['token'];
		$this->assertSame( 200, $this->call( 'POST', $path, [ 'token' => $token ] )->get_status() );
		$this->assertSame( 409, $this->call( 'POST', $path, [ 'token' => $token ] )->get_status(), 'used token' );

		$this->assertWPError( $this->install( $this->zip( [ 'x.txt' => 'an ordinary text', 'more.txt' => '1' ], '1.1' ) )[0] );
		$this->assertTrue( $this->install( $zip )[0], 'the same content goes through' );
		$this->assertSame( 'allowed', Packages::recent()[0]['state'] );
		$this->assertCount( 1, $this->findings() );
		self::remove( WP_PLUGIN_DIR . '/' . self::MARK );
		$this->assertWPError( $this->install( $zip )[0] ); // Only once.

		wp_set_current_user( 0 );
		$this->assertSame( 401, $this->call( 'POST', "$path/preview" )->get_status() );
	}

	/** The page of one plugin switches it off before the check, and WordPress does not switch it on again after an error. */
	public function test_a_stopped_update_leaves_the_plugin_active(): void {
		$this->install( $this->zip() );
		$file = self::MARK . '/main.php';
		$this->assertNull( activate_plugin( $file ) );
		Settings::update( 'scanner', [ 'packages' => 'block' ] );
		try {
			$this->assertWPError( $this->single( 'plugin', $file, $this->zip( [ 'x.txt' => $this->bad() ], '2.0' ) ) );
			$this->assertTrue( is_plugin_active( $file ) );
			$this->assertStringContainsString( 'Version: 1.0', file_get_contents( WP_PLUGIN_DIR . '/' . $file ) );
		} finally {
			deactivate_plugins( $file, true );
		}
	}

	public function test_a_stopped_update_of_the_active_theme_does_not_close_the_site(): void {
		$this->install( $this->zip( [], '1.0', self::MARK, 'theme' ), false, 'Theme_Upgrader' );
		$active = static fn() => self::MARK;
		add_filter( 'stylesheet', $active );
		Settings::update( 'scanner', [ 'packages' => 'block' ] );
		try {
			$this->assertWPError( $this->single( 'theme', self::MARK, $this->zip( [ 'x.txt' => $this->bad() ], '2.0', self::MARK, 'theme' ) ) );
			$this->assertFileDoesNotExist( ABSPATH . '.maintenance' );
		} finally {
			remove_filter( 'stylesheet', $active );
			is_file( ABSPATH . '.maintenance' ) && unlink( ABSPATH . '.maintenance' );
		}
	}

	/** An update of one plugin or theme on its own page. */
	private function single( string $kind, string $name, string $zip ): mixed {
		$old   = get_site_transient( "update_{$kind}s" );
		$offer = [ 'package' => $zip, 'new_version' => '2.0', 'slug' => 'x' ];
		set_site_transient( "update_{$kind}s", (object) [ 'last_checked' => time(), 'checked' => [], 'response' => [ $name => 'plugin' === $kind ? (object) $offer : $offer ] ] );
		$deep  = ob_get_level();
		$class = 'plugin' === $kind ? 'Plugin_Upgrader' : 'Theme_Upgrader';
		$skin  = new Automatic_Upgrader_Skin();
		$got   = ( new $class( $skin ) )->upgrade( $name );
		self::close( $deep );
		set_site_transient( "update_{$kind}s", $old );
		return is_wp_error( $skin->result ) ? $skin->result : $got;
	}

	public function test_only_the_temporary_folder_of_wordpress_is_deleted(): void {
		Settings::update( 'scanner', [ 'packages' => 'block' ] );
		WP_Filesystem();
		$dir = self::$tmp . '/own';
		wp_mkdir_p( $dir . '/' . self::MARK );
		file_put_contents( $dir . '/' . self::MARK . '/x.txt', $this->bad() );
		try {
			$up = new Plugin_Upgrader( new Automatic_Upgrader_Skin() );
			$this->assertWPError( Packages::before( $dir . '/' . self::MARK . '/', $dir, $up, [ 'type' => 'plugin' ] ) );
			$this->assertFileExists( $dir . '/' . self::MARK . '/x.txt' );
		} finally {
			self::remove( $dir );
		}
	}

	public function test_a_long_update_does_not_push_out_a_stopped_package(): void {
		$note = new ReflectionMethod( Packages::class, 'note' );
		$p    = [ 'kind' => 'plugin', 'version' => '', 'update' => false, 'files' => 1, 'same' => 0, 'known' => 0, 'left' => [], 'hits' => [], 'digest' => '' ];
		$note->invoke( null, $p + [ 'name' => 'stopped' ], 'blocked' );
		for ( $i = 0; $i < 30; $i++ ) {
			$note->invoke( null, $p + [ 'name' => "n$i" ], 'quiet' );
		}
		$this->assertCount( 20, Packages::recent() );
		$this->assertSame( [ 'n29', 'stopped' ], [ Packages::recent()[0]['name'], Packages::recent()[19]['name'] ] );
	}

	public function test_a_permission_ends(): void {
		Settings::update( 'scanner', [ 'packages' => 'block' ] );
		$zip = $this->zip( [ 'x.txt' => $this->bad() ] );
		$this->install( $zip );
		$list             = Packages::recent();
		$list[0]['until'] = time() - 1;
		update_option( 'alastor_packages', $list, false );
		$this->assertWPError( $this->install( $zip )[0] );
	}

	public function test_an_error_of_its_own_never_stops_an_installation(): void {
		Settings::update( 'scanner', [ 'packages' => 'block' ] );
		$throw = static function () {
			throw new RuntimeException( 'alastor package test' );
		};
		add_filter( 'alastor_scanner_known_hash', $throw, 1 );
		try {
			[ $got, $text ] = $this->install( $this->zip() );
			$this->assertTrue( $got );
			$this->assertStringContainsString( 'could not check this package', $text );
		} finally {
			remove_filter( 'alastor_scanner_known_hash', $throw, 1 );
		}
		$this->assertSame( [], Packages::recent(), 'not listed as checked' );
	}

	public function test_names_from_a_package_are_shown_as_text(): void {
		Settings::update( 'scanner', [ 'packages' => 'block' ] );
		$zip = $this->zip( [ 'main.php' => "<?php\n/*\nPlugin Name: Alastor package test <img src=x onerror=y> & Co\n*/", 'x.txt' => $this->bad() ] );
		$msg = $this->install( $zip )[0]->get_error_message();
		$this->assertStringNotContainsString( '<', $msg );
	}

	public function test_the_list_stays_short(): void {
		$note = new ReflectionMethod( Packages::class, 'note' );
		for ( $i = 0; $i < 25; $i++ ) {
			$note->invoke( null, [ 'kind' => 'plugin', 'name' => "n$i", 'version' => '', 'update' => false, 'files' => 1, 'same' => 0, 'known' => 0, 'left' => [], 'hits' => [], 'digest' => '' ], 'quiet' );
		}
		$this->assertCount( 20, Packages::recent() );
		$this->assertSame( 'n24', Packages::recent()[0]['name'] );
	}
}
