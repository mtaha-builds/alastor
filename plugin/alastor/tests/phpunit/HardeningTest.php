<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Db, Settings, Vault};
use Alastor\Hardening\{Checks, ConfigFile, Fixes, Htaccess, Probe, Runtime, SafeEdit};
use PHPUnit\Framework\TestCase;

final class HardeningTest extends TestCase {

	private const SAMPLE = "<?php\r\n// Settings\r\ndefine( 'DB_NAME', 'x' );\r\ndefine('WP_DEBUG_DISPLAY', true ); // shown\r\nif ( ! defined( 'WP_CACHE' ) ) {\r\n\tdefine( 'WP_CACHE', true );\r\n}\r\n\$table_prefix = 'wp_';\r\nrequire_once ABSPATH . 'wp-settings.php';\r\n";

	private static mixed $settings;

	public static function setUpBeforeClass(): void {
		self::$settings = get_option( 'alastor_settings' );
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
	}

	public static function tearDownAfterClass(): void {
		update_option( 'alastor_settings', self::$settings );
		SafeEdit::$health = null;
	}

	public function test_config_text_goes_back_exactly(): void {
		$new = ConfigFile::with( self::SAMPLE, [ 'WP_DEBUG_DISPLAY' => false, 'DISALLOW_FILE_EDIT' => true ], true );
		$this->assertIsString( $new );
		$this->assertNull( SafeEdit::syntax( $new ) );
		$found = [];
		foreach ( ConfigFile::defines( $new ) as $d ) {
			$found[ $d['name'] ][] = $d['value'];
		}
		$this->assertSame( [ 'false' ], $found['WP_DEBUG_DISPLAY'], 'the old line no longer counts' );
		$this->assertSame( [ 'true' ], $found['DISALLOW_FILE_EDIT'] );
		$this->assertSame( self::SAMPLE, ConfigFile::strip( $new ) );
		$this->assertSame( $new, ConfigFile::with( $new, [ 'WP_DEBUG_DISPLAY' => false, 'DISALLOW_FILE_EDIT' => true ], true ), 'applying twice changes nothing' );
	}

	public function test_config_refuses_conditions_and_odd_files(): void {
		$this->assertInstanceOf( WP_Error::class, ConfigFile::with( self::SAMPLE, [ 'WP_CACHE' => false ] ) );
		$this->assertInstanceOf( WP_Error::class, ConfigFile::with( "<?php\ndeclare(strict_types=1);\n", [ 'A' => true ] ) );
		$this->assertInstanceOf( WP_Error::class, ConfigFile::with( "#!/usr/bin/php\n<?php\n", [ 'A' => true ] ) );
	}

	public function test_salts(): void {
		$lines = '';
		foreach ( ConfigFile::SALTS as $n ) {
			$lines .= "define( '$n', 'old $n' );\n";
		}
		$salts = ConfigFile::new_salts();
		$this->assertCount( 8, array_unique( $salts ) );
		$new = ConfigFile::with_salts( "<?php\n" . $lines, $salts );
		$this->assertNull( SafeEdit::syntax( $new ) );
		foreach ( ConfigFile::defines( $new ) as $d ) {
			$this->assertSame( "'" . $salts[ $d['name'] ] . "'", $d['value'] );
		}
		$this->assertStringNotContainsString( 'old ', $new );
		$this->assertInstanceOf( WP_Error::class, ConfigFile::with_salts( "<?php\ndefine( 'AUTH_KEY', getenv( 'K' ) );\n", $salts ) );
	}

	public function test_htaccess_block(): void {
		$old = "# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n";
		$new = Htaccess::with( $old, [ 'listing', 'files' ] );
		$this->assertStringContainsString( 'Options -Indexes', $new );
		$this->assertStringEndsWith( $old, $new );
		$this->assertSame( $new, Htaccess::with( $new, [ 'listing', 'files' ] ) );
		$this->assertSame( $old, Htaccess::with( $new, [] ) );
		preg_match( '/<FilesMatch "(.+?)">/', Htaccess::rules()['files']['text'], $m );
		foreach ( [ 'debug.log' => 1, '.env' => 1, '.env.local' => 1, 'dump.sql' => 1, 'wp-config.php.bak' => 1, 'wp-config.php~' => 1, 'readme.html' => 1, 'index.php' => 0, 'style.css' => 0, 'shop.zip' => 0, 'page.html.gz' => 0, 'blog.logo.png' => 0 ] as $name => $want ) {
			$this->assertSame( $want, preg_match( "\1" . $m[1] . "\1", $name ), $name );
		}
	}

	public function test_a_broken_site_gets_its_file_back(): void {
		$path  = Htaccess::root();
		$had   = is_file( $path );
		$old   = $had ? file_get_contents( $path ) : '';
		$calls = 0;
		SafeEdit::$health = static function () use ( &$calls ) {
			return [ 'home' => $calls++ ? 500 : 200, 'login' => 200, 'file' => 200, 'rest' => 200 ];
		};
		$r = SafeEdit::write( $path, $old . "# alastor test line\n", $had ? hash( 'sha256', $old ) : '', 'test' );
		SafeEdit::$health = null;
		$this->assertInstanceOf( WP_Error::class, $r );
		$this->assertSame( 'alastor_rolled_back', $r->get_error_code() );
		$this->assertSame( $old, $had ? file_get_contents( $path ) : '' );
		$this->assertFalse( get_option( 'alastor_hardening_lock' ) );
		foreach ( Vault::list( [ 'per_page' => 5 ] ) as $v ) {
			if ( 'test' === ( $v['reason'] ?? '' ) ) {
				Vault::delete( (int) $v['id'] );
			}
		}
	}

	public function test_write_refuses_other_files_errors_and_changed_text(): void {
		$path = \Alastor\Core\Paths::config();
		$old  = file_get_contents( $path );
		$this->assertSame( 'alastor_edit_path', SafeEdit::write( ABSPATH . 'index.php', 'x', '', 't' )->get_error_code() );
		$this->assertSame( 'alastor_edit_syntax', SafeEdit::write( $path, "<?php\nif (", hash( 'sha256', $old ), 't' )->get_error_code() );
		$this->assertSame( 'alastor_changed', SafeEdit::write( $path, $old, str_repeat( '0', 64 ), 't' )->get_error_code() );
		SafeEdit::$health = static fn() => [ 'home' => 0, 'login' => 0, 'file' => 0, 'rest' => 0 ];
		$this->assertSame( 'alastor_edit_blind', SafeEdit::write( $path, $old . "\n", hash( 'sha256', $old ), 't' )->get_error_code() );
		SafeEdit::$health = null;
		$this->assertSame( $old, file_get_contents( $path ) );
	}

	public function test_probe_opens_only_this_site(): void {
		$this->assertFalse( Probe::own( 'https://example.com/' ) );
		$this->assertFalse( Probe::own( 'http://localhost:9999/' ) );
		$this->assertFalse( Probe::own( 'file:///etc/passwd' ) );
		$this->assertTrue( Probe::own( home_url( '/x' ) ) );
		$this->assertSame( 'not this site', Probe::get( 'https://example.com/' )['error'] );
		$this->assertSame( [ 'login' ], Probe::worse( [ 'home' => 200, 'login' => 200, 'rest' => 401 ], [ 'home' => 200, 'login' => 500, 'rest' => 500 ] ) );
	}

	public function test_every_check_is_complete(): void {
		$probes = [ 'reach' => true, 'headers' => [], 'uploads' => 'runs', 'listing' => true, 'xmlrpc' => 405, 'users' => 2, 'readme' => true, 'log' => true, 'version' => true ];
		foreach ( Checks::all() as $id => $c ) {
			$this->assertCount( 7, $c, $id );
			$one = Fixes::one( $id, $probes );
			$this->assertContains( $one['state'], [ 'ok', 'attention', 'problem', 'unknown', 'info' ], $id );
			$this->assertNotSame( '', $one['current'], $id );
			$this->assertTrue( '' !== $one['fix'] || '' !== $one['manual'] || 'prefix' === $id, "$id has a fix or steps by hand" );
		}
		$this->assertSame( 'unknown', Fixes::one( 'uploads_php', [] )['state'], 'not tested is not good' );
		$this->assertGreaterThanOrEqual( 30, count( Checks::all() ) );
	}

	public function test_visitors_cannot_list_users(): void {
		Settings::update( 'hardening', [ 'user_names' => true ] );
		Runtime::boot();
		$me = get_current_user_id();
		wp_set_current_user( 0 );
		$this->assertSame( 401, rest_do_request( new WP_REST_Request( 'GET', '/wp/v2/users' ) )->get_status() );
		$this->assertSame( 200, rest_do_request( new WP_REST_Request( 'GET', '/wp/v2/posts' ) )->get_status() );
		wp_set_current_user( $me );
		$this->assertSame( 200, rest_do_request( new WP_REST_Request( 'GET', '/wp/v2/users' ) )->get_status() );
	}
}
