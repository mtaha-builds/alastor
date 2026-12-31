<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Db, Rules, Settings};
use Alastor\RuleUpdates\{Pack, Packs};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';
require_once dirname( __DIR__ ) . '/fixtures/OwnSettings.php';
require_once dirname( __DIR__ ) . '/fixtures/NewKeys.php';

/** Uses keys made for each run and a sample rule file that exists only while the tests run. */
final class RuleUpdatesTest extends TestCase {

	use OwnTables;

	use OwnSettings;
	use NewKeys;

	private const SET = 'ruleupdates/sample-for-tests';
	private string $file;
	private string $secret;
	private string $public;

	public static function setUpBeforeClass(): void {
		self::own_tables_on();
	}

	public static function tearDownAfterClass(): void {
		self::own_tables_off();
	}

	protected function setUp(): void {
		$this->own_settings_on();
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		if ( Packs::history() ) {
			$this->markTestSkipped( 'Rule packs are installed on this test site.' );
		}
		$dir            = ALASTOR_DIR . 'includes/RuleUpdates/rules';
		wp_mkdir_p( $dir );
		$this->file = $dir . '/sample-for-tests.json';
		file_put_contents( $this->file, wp_json_encode( $this->rules( '1.0.0', [ 'T-1', 'T-2' ] ) ) );
		$pair         = sodium_crypto_sign_keypair();
		$this->secret = sodium_crypto_sign_secretkey( $pair );
		$this->public = sodium_crypto_sign_publickey( $pair );
	}

	protected function tearDown(): void {
		global $wpdb;
		if ( isset( $this->file ) ) {
			Settings::update( 'rule_updates', [ 'keys' => [] ] );
			$wpdb->query( 'DELETE FROM ' . Db::table( 'rule_packs' ) );
			Packs::verify_active();
			unlink( $this->file );
			$this->own_settings_off();
		}
	}

	private function rules( string $version, array $ids, string $title = 'Sample' ): array {
		return [ 'schema' => 1, 'version' => $version, 'updated' => '2026-12-28', 'rules' => array_map( static fn( $id ) => [ 'id' => $id, 'version' => '1', 'title' => $title, 'severity' => 'low', 'confidence' => 'low', 'pattern' => 'sample_[a-z]+', 'where' => 'file' ], $ids ) ];
	}

	private function pack( string $version, array $more = [], ?array $file = null ): string {
		return Pack::sign( (string) wp_json_encode( $more + [ 'schema' => 1, 'name' => 'test-rules', 'version' => $version, 'created' => '2026-12-28', 'files' => [ self::SET => $file ?? $this->rules( $version, [ 'T-2', 'T-3' ], 'New ' . $version ) ] ] ), $this->secret );
	}

	private function trust(): void {
		Settings::update( 'rule_updates', [ 'keys' => [ base64_encode( $this->public ) ] ] );
	}

	private function in_use(): string {
		return Rules::versions( self::SET )[0]['version'];
	}

	private function call( string $method, string $path, array $body = [], bool $nonce = true ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		if ( $nonce ) {
			$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		}
		$q->set_header( 'Content-Type', 'application/json' );
		$q->set_body( wp_json_encode( (object) $body ) );
		return rest_do_request( $q );
	}

	public function test_install_from_a_file_and_go_back(): void {
		$this->trust();
		$one = $this->pack( '1.1.0' );
		$p   = $this->call( 'POST', '/updates/install/preview', [ 'content' => $one ] );
		$this->assertSame( 200, $p->get_status(), (string) wp_json_encode( $p->get_data() ) );
		$this->assertStringContainsString( '1 new, 1 changed, 1 removed', (string) wp_json_encode( $p->get_data() ) );
		$this->assertSame( '1.0.0', $this->in_use(), 'The preview changes nothing.' );
		$this->assertSame( 409, $this->call( 'POST', '/updates/install', [ 'content' => $one, 'token' => 'no' ] )->get_status() );
		$this->assertSame( 200, $this->call( 'POST', '/updates/install', [ 'content' => $one, 'token' => $p->get_data()['token'] ] )->get_status() );
		$this->assertSame( '1.1.0', $this->in_use() );
		$this->assertSame( [ 'T-2', 'T-3' ], array_keys( Rules::load( self::SET ) ), 'The rule loader returns the rules of the pack.' );

		$this->assertTrue( Packs::install( $this->pack( '1.2.0' ) )['ok'] );
		$this->assertSame( '1.2.0', $this->in_use() );
		$this->assertTrue( is_wp_error( Packs::install_preview( $one ) ), 'An older pack is not installed again.' );
		$old = Packs::history()[1]['id'];
		$p   = $this->call( 'POST', '/updates/use/preview', [ 'pack' => $old ] )->get_data();
		$this->assertSame( 200, $this->call( 'POST', '/updates/use', [ 'pack' => $old, 'token' => $p['token'] ] )->get_status() );
		$this->assertSame( '1.1.0', $this->in_use() );
		Packs::activate( 0 );
		$this->assertSame( '1.0.0', $this->in_use() );
	}

	public function test_an_installed_pack_survives_new_security_keys(): void {
		$this->trust();
		$this->assertTrue( Packs::install( $this->pack( '1.1.0' ) )['ok'] );
		$name = 'alastor_rule_set_' . md5( self::SET );
		$this->assertSame( '1.1.0', $this->with_new_keys( fn() => $this->in_use() ) );
		$this->assertSame( '1.1.0', $this->in_use(), 'And after the way back.' );

		// Stored by an earlier version, with a plain hash.
		$row = get_option( $name );
		update_option( $name, [ 'h' => \Alastor\Core\Crypto::hmac( self::SET . $row['z'], 'rule-pack' ) ] + $row );
		$this->assertSame( '1.1.0', $this->with_new_keys( fn() => $this->in_use() ) );

		// Keys changed by hand: the stored rules do not count until the signed pack was checked again.
		$this->assertSame( [ '1.0.0', '1.1.0' ], $this->with_new_keys( function () {
			$before = $this->in_use();
			Packs::verify_active();
			return [ $before, $this->in_use() ];
		}, false ) );
		Packs::verify_active();
		$this->assertSame( '1.1.0', $this->in_use() );

		// Rules that somebody wrote into the database without the keys are not used.
		$row = get_option( $name );
		update_option( $name, [ 'z' => base64_encode( gzcompress( (string) wp_json_encode( $this->rules( '1.1.0', [ 'EVIL' ] ) ) ) ) ] + $row );
		$this->assertSame( '1.0.0', $this->in_use() );
		Packs::verify_active();
		$this->assertSame( [ 'T-2', 'T-3' ], array_keys( Rules::load( self::SET ) ) );
	}

	public function test_a_changed_unknown_or_unsigned_file_is_refused(): void {
		$good = $this->pack( '1.1.0' );
		$this->assertSame( 'alastor_rules_key', Packs::inspect( $good )->get_error_code(), 'No key is trusted yet.' );
		$this->trust();
		$this->assertIsArray( Packs::inspect( $good ) );
		$box         = json_decode( $good, true );
		$box['pack'] = base64_encode( str_replace( '1.1.0', '9.9.9', base64_decode( $box['pack'] ) ) );
		$this->assertStringContainsString( 'changed after it was signed', Packs::inspect( wp_json_encode( $box ) )->get_error_message() );
		$this->secret = sodium_crypto_sign_secretkey( sodium_crypto_sign_keypair() );
		$this->assertSame( 'alastor_rules_signer', Packs::inspect( $this->pack( '1.1.0' ) )->get_error_code() );
		foreach ( [ '', '{}', 'not json', '[1]', base64_decode( $box['pack'] ) ] as $bad ) {
			$this->assertTrue( is_wp_error( Packs::inspect( $bad ) ) );
		}
		$this->assertSame( '1.0.0', $this->in_use() );
	}

	public function test_signed_but_wrong_content_is_refused(): void {
		$this->trust();
		$with = function ( callable $change ): string {
			$f = $this->rules( '1.1.0', [ 'T-1' ] );
			$change( $f );
			return $this->pack( '1.1.0', [], $f );
		};
		$bad = [
			'pattern does not compile' => $with( static function ( &$f ) { $f['rules'][0]['pattern'] = '(['; } ),
			'matches everything'       => $with( static function ( &$f ) { $f['rules'][0]['pattern'] = '.*'; } ),
			'flags'                    => $with( static function ( &$f ) { $f['rules'][0]['flags'] = 'e'; } ),
			'severity'                 => $with( static function ( &$f ) { $f['rules'][0]['severity'] = 'huge'; } ),
			'twice'                    => $with( static function ( &$f ) { $f['rules'][1] = $f['rules'][0]; } ),
			'field in use is missing'  => $with( static function ( &$f ) { unset( $f['rules'][0]['where'] ); } ),
			'empty'                    => $with( static function ( &$f ) { $f['rules'] = []; } ),
			'path'                     => $this->pack( '1.1.0', [ 'files' => [ '../core/x' => $this->rules( '1.1.0', [ 'T-1' ] ) ] ] ),
			'unknown file'             => $this->pack( '1.1.0', [ 'files' => [ 'nowhere/x' => $this->rules( '1.1.0', [ 'T-1' ] ) ] ] ),
			'unknown part'             => $this->pack( '1.1.0', [ 'code' => 'x' ] ),
			'newer ALASTOR needed'       => $this->pack( '1.1.0', [ 'min_alastor' => '99.0' ] ),
			'not newer'                => $this->pack( '1.0.0' ),
		];
		foreach ( $bad as $why => $file ) {
			$this->assertTrue( is_wp_error( Packs::inspect( $file ) ), $why );
		}
	}

	public function test_built_in_rules_win_when_they_are_newer(): void {
		$this->trust();
		Packs::install( $this->pack( '1.1.0' ) );
		file_put_contents( $this->file, wp_json_encode( $this->rules( '1.3.0', [ 'T-1' ] ) ) );
		$this->assertSame( '1.3.0', $this->in_use() );
		Packs::verify_active();
		$this->assertNotNull( Packs::active() );
	}

	public function test_a_removed_key_or_changed_database_ends_the_use(): void {
		$this->trust();
		Packs::install( $this->pack( '1.1.0' ) );
		$name = 'alastor_rule_set_' . md5( self::SET );
		$row  = get_option( $name );
		update_option( $name, [ 'z' => base64_encode( gzcompress( wp_json_encode( $this->rules( '1.1.0', [ 'EVIL' ] ) ) ) ) ] + $row );
		$this->assertSame( '1.0.0', $this->in_use(), 'Rules changed in the database are not used.' );
		update_option( $name, $row );
		$this->assertSame( '1.1.0', $this->in_use() );
		Settings::update( 'rule_updates', [ 'keys' => [] ] );
		$this->assertSame( '1.0.0', $this->in_use() );
		$this->assertNull( Packs::active() );
	}

	public function test_no_download_without_the_owners_constants(): void {
		if ( defined( 'ALASTOR_RULES_URL' ) ) {
			$this->markTestSkipped( 'The constants are set.' );
		}
		$this->assertSame( '', Packs::source() );
		$this->assertSame( 404, $this->call( 'POST', '/updates/download' )->get_status() );
		$this->assertFalse( Settings::update( 'rule_updates', [ 'auto' => true ] )['auto'] );
		$this->expectException( InvalidArgumentException::class );
		Settings::update( 'rule_updates', [ 'keys' => [ 'abc' ] ] );
	}

	public function test_command_line_tool(): void {
		$dir = sys_get_temp_dir() . '/alastor-rules-' . bin2hex( random_bytes( 6 ) );
		mkdir( $dir );
		$tool = dirname( __DIR__, 4 ) . '/tools/alastor-rules.php';
		$run  = static function ( string ...$a ) use ( $tool ): array {
			exec( implode( ' ', array_map( 'escapeshellarg', [ PHP_BINARY, $tool, ...$a ] ) ) . ' 2>&1', $out, $code );
			return [ $code, implode( "\n", $out ) ];
		};
		try {
			$this->assertSame( 0, $run( 'keys', "$dir/k" )[0] );
			$this->assertSame( 1, $run( 'keys', "$dir/k" )[0], 'Keys are never overwritten.' );
			$this->assertSame( 1, $run( 'keys', dirname( $tool ) . '/k' )[0], 'No secret key inside the repository.' );
			file_put_contents( "$dir/rules.json", wp_json_encode( $this->rules( '1.1.0', [ 'T-1' ] ) ) );
			file_put_contents( "$dir/pack.json", wp_json_encode( [ 'schema' => 1, 'name' => 'tool-test', 'version' => '1.1.0', 'created' => '2026-12-28', 'files' => [ self::SET => 'rules.json' ] ] ) );
			$this->assertSame( 0, $run( 'lint', "$dir/pack.json" )[0] );
			[ $code, $text ] = $run( 'sign', "$dir/pack.json", "$dir/k/alastor-rules-secret.key", "$dir/signed.json" );
			$this->assertSame( 0, $code, $text );
			$this->assertSame( 0, $run( 'check', "$dir/signed.json", "$dir/k/alastor-rules-public.key" )[0] );
			$this->assertSame( 1, $run( 'check', "$dir/signed.json", base64_encode( $this->public ) )[0] );
			Settings::update( 'rule_updates', [ 'keys' => [ trim( file_get_contents( "$dir/k/alastor-rules-public.key" ) ) ] ] );
			$this->assertTrue( Packs::install( file_get_contents( "$dir/signed.json" ) )['ok'], 'The plugin accepts what the tool signed.' );
		} finally {
			foreach ( [ 'k/alastor-rules-secret.key', 'k/alastor-rules-public.key', 'rules.json', 'pack.json', 'signed.json' ] as $f ) {
				if ( is_file( "$dir/$f" ) ) {
					unlink( "$dir/$f" );
				}
			}
			@rmdir( "$dir/k" );
			rmdir( $dir );
		}
	}

	public function test_permission_and_nonce(): void {
		$this->assertSame( 403, $this->call( 'POST', '/updates/install/preview', [ 'content' => 'x' ], false )->get_status() );
		wp_set_current_user( 0 );
		$this->assertSame( 401, $this->call( 'GET', '/updates' )->get_status() );
		$this->assertSame( 401, $this->call( 'POST', '/updates/use/preview', [ 'pack' => 0 ] )->get_status() );
	}
}
