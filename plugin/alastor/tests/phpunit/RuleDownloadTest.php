<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Db, Http, Plugin, Rules, Settings};
use Alastor\RuleUpdates\{Pack, Packs};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnSettings.php';

/**
 * The download of rule packs against a real https server on this computer. Its names are led here by curl, so nothing
 * leaves the computer. The keys and the certificate are made for each run in the temporary folder and removed after it.
 */
final class RuleDownloadTest extends TestCase {

	use OwnSettings;

	private const SET   = 'ruleupdates/download-sample';
	private const PATH  = 'github.com/sample/rules/releases/download/threat-data/alastor-rules.signed.json';
	private const ASSET = 'release-assets.githubusercontent.com/asset?name=1';

	private static string $dir = '';
	/** @var resource */
	private static $server;
	private static array $keep = [];
	private static bool $own_folder = false;
	private string $file;
	private string $secret;

	public static function setUpBeforeClass(): void {
		if ( Packs::history() || defined( 'ALASTOR_RULES_URL' ) || defined( 'ALASTOR_RULES_PUBLIC_KEY' ) ) {
			self::markTestSkipped( 'Rule packs or a source are set on this test site.' );
		}
		self::$dir = str_replace( '\\', '/', sys_get_temp_dir() ) . '/alastor-download-' . bin2hex( random_bytes( 6 ) );
		mkdir( self::$dir, 0700 );
		file_put_contents( self::$dir . '/ssl.cnf', "[req]\ndistinguished_name=dn\n[dn]\n[ext]\nbasicConstraints=critical,CA:TRUE\nsubjectAltName=DNS:github.com,DNS:release-assets.githubusercontent.com,DNS:evil.example.org\n" );
		$conf = [ 'config' => self::$dir . '/ssl.cnf', 'x509_extensions' => 'ext', 'digest_alg' => 'sha256', 'private_key_bits' => 2048 ];
		$key  = openssl_pkey_new( $conf );
		$cert = openssl_csr_sign( openssl_csr_new( [ 'commonName' => 'Download test' ], $key, $conf ), null, $key, 2, $conf );
		openssl_x509_export( $cert, $pem );
		openssl_pkey_export( $key, $private, null, $conf );
		file_put_contents( self::$dir . '/ca.pem', $pem );
		file_put_contents( self::$dir . '/cert.pem', $pem . $private );
		file_put_contents( self::$dir . '/routes.json', '{}' );
		self::$server = proc_open( [ PHP_BINARY, dirname( __DIR__ ) . '/fixtures/pack-server.php', self::$dir ], [ [ 'pipe', 'r' ], [ 'file', self::$dir . '/out.txt', 'w' ], [ 'file', self::$dir . '/err.txt', 'w' ] ], $pipes );
		for ( $i = 0; $i < 100 && ! is_file( self::$dir . '/port.txt' ); $i++ ) {
			usleep( 50000 );
		}
		if ( ! is_file( self::$dir . '/port.txt' ) ) {
			self::markTestSkipped( 'The local https server did not start.' );
		}
		self::$keep     = [ 'alastor_http_hosts' => get_option( 'alastor_http_hosts' ), 'alastor_rule_look' => get_option( 'alastor_rule_look' ) ];
		Http::$resolver = static fn() => [ '93.184.216.34' ];
		add_action( 'http_api_curl', [ self::class, 'lead_here' ], 20 );
	}

	public static function tearDownAfterClass(): void {
		remove_action( 'http_api_curl', [ self::class, 'lead_here' ], 20 );
		Http::$resolver = null;
		if ( self::$server ) {
			proc_terminate( self::$server );
			proc_close( self::$server );
		}
		foreach ( self::$keep as $name => $value ) {
			false === $value ? delete_option( $name ) : update_option( $name, $value, false );
		}
		foreach ( self::$dir ? glob( self::$dir . '/*' ) : [] as $f ) {
			unlink( $f );
		}
		self::$dir && rmdir( self::$dir );
	}

	/** The checks of Http stay as they are: name, certificate, public address. Only the last step goes to this computer. */
	public static function lead_here( $handle ): void {
		$port = trim( file_get_contents( self::$dir . '/port.txt' ) );
		curl_setopt( $handle, CURLOPT_CONNECT_TO, [ "::127.0.0.1:$port" ] );
		curl_setopt( $handle, CURLOPT_CAINFO, self::$dir . '/ca.pem' );
	}

	protected function setUp(): void {
		$this->own_settings_on();
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		$dir              = ALASTOR_DIR . 'includes/RuleUpdates/rules';
		self::$own_folder = ! is_dir( $dir );
		wp_mkdir_p( $dir );
		$this->file = $dir . '/download-sample.json';
		file_put_contents( $this->file, wp_json_encode( $this->rules( '1.0.0' ) ) );
		$pair            = sodium_crypto_sign_keypair();
		$this->secret    = sodium_crypto_sign_secretkey( $pair );
		Packs::$release  = [ 'https://' . self::PATH, base64_encode( sodium_crypto_sign_publickey( $pair ) ) ];
		delete_option( 'alastor_rule_look' );
		file_put_contents( self::$dir . '/log.txt', '' );
		Plugin::module( 'rule_updates' )->boot();
	}

	protected function tearDown(): void {
		global $wpdb;
		$wpdb->query( 'DELETE FROM ' . Db::table( 'rule_packs' ) );
		Packs::verify_active();
		Packs::$release = null;
		unlink( $this->file );
		self::$own_folder && rmdir( dirname( $this->file ) );
		$this->own_settings_off();
		$wpdb->query( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE action LIKE 'rules.%'" );
	}

	private function rules( string $version, int $n = 5, array $first = [] ): array {
		$list    = array_map( static fn( $i ) => [ 'id' => "D-$i", 'version' => '1', 'title' => "Sample $version", 'severity' => 'low', 'confidence' => 'low', 'pattern' => 'sample_[a-z]+' ], range( 1, $n ) );
		$list[0] = $first + $list[0];
		return [ 'schema' => 1, 'version' => $version, 'updated' => '2026-12-28', 'rules' => $list ];
	}

	private function pack( string $version, ?array $file = null, string $name = 'alastor-rules' ): string {
		return Pack::sign( (string) wp_json_encode( [ 'schema' => 1, 'name' => $name, 'version' => $version, 'created' => '2026-12-28', 'files' => [ self::SET => $file ?? $this->rules( $version ) ] ] ), $this->secret );
	}

	/** Puts a file on the server the way GitHub does it: the first address sends the browser on to a second host. */
	private function offer( string $content, array $answer = [] ): void {
		file_put_contents( self::$dir . '/pack.json', $content );
		$this->routes( [ self::PATH => [ 'status' => 302, 'headers' => [ 'Location: https://' . self::ASSET ] ], self::ASSET => $answer + [ 'file' => 'pack.json' ] ] );
	}

	private function routes( array $r ): void {
		file_put_contents( self::$dir . '/routes.json', json_encode( $r ) );
	}

	private function in_use(): string {
		return Rules::versions( self::SET )[0]['version'];
	}

	private function refused( string $code, string $rules = '1.0.0' ): void {
		$r = Packs::download();
		$this->assertTrue( is_wp_error( $r ), 'It was accepted.' );
		$this->assertSame( $code, $r->get_error_code(), $r->get_error_message() );
		$this->assertSame( $rules, $this->in_use(), 'The rules in use did not change.' );
		$this->assertSame( $r->get_error_message(), Packs::look()['error'] );
	}

	/** Downloads, and says yes in place of the owner when a pack waits. */
	private function accepted( string $rules ): string {
		$before = $this->in_use();
		$r      = Packs::download();
		$this->assertIsArray( $r, is_wp_error( $r ) ? $r->get_error_message() : '' );
		$this->assertSame( $before, $this->in_use(), 'A download never changes the rules in use.' );
		foreach ( array_slice( Packs::waiting(), 0, 1 ) as $w ) {
			$this->assertSame( $rules, $w['version'] );
			$this->assertIsArray( Packs::use_preview( $w['id'] )['changes'] );
			$this->assertTrue( Packs::activate( $w['id'] )['ok'] );
			$this->assertSame( [], Packs::waiting() );
		}
		$this->assertSame( $rules, $this->in_use() );
		$this->assertSame( '', Packs::look()['error'] );
		return $r['message'];
	}

	public function test_a_good_pack_arrives_over_the_second_host(): void {
		$this->offer( $this->pack( '1.1.0' ) );
		$this->accepted( '1.1.0' );
		$this->assertSame( [ self::PATH, self::ASSET ], file( self::$dir . '/log.txt', FILE_IGNORE_NEW_LINES ) );
		$this->assertSame( [ '1.1.0', '2026-12-28' ], [ Packs::look()['version'], Packs::look()['created'] ] );
		$this->assertStringContainsString( 'No new rules', $this->accepted( '1.1.0' ) );
		$this->assertCount( 1, Packs::history(), 'The same pack is stored once.' );
	}

	public function test_the_second_host_is_open_only_for_github(): void {
		$this->assertSame( [ 'github.com', 'release-assets.githubusercontent.com' ], Packs::hosts() );
		Packs::$release[0] = 'https://rules.example.org/p.json';
		$this->assertSame( [ 'rules.example.org' ], Packs::hosts() );
		Packs::$release[0] = 'http://github.com/p.json';
		$this->assertSame( [ '', [], true ], [ Packs::source(), Packs::hosts(), Packs::half_set() ] );
		Packs::$release = [ 'https://github.com/p.json', 'not a key' ];
		$this->assertSame( [ '', true ], [ Packs::source(), Packs::half_set() ] );
	}

	public function test_a_wrong_signature_is_refused(): void {
		$good        = $this->pack( '1.1.0' );
		$box         = json_decode( $good, true );
		$box['pack'] = base64_encode( str_replace( '1.1.0', '1.9.0', base64_decode( $box['pack'] ) ) );
		$this->offer( wp_json_encode( $box ) );
		$this->refused( 'alastor_rules_pack' );

		$real         = $this->secret;
		$other        = sodium_crypto_sign_keypair();
		$this->secret = sodium_crypto_sign_secretkey( $other );
		$this->offer( $this->pack( '1.1.0' ) );
		$this->refused( 'alastor_rules_signer' );
		Settings::update( 'rule_updates', [ 'keys' => [ base64_encode( sodium_crypto_sign_publickey( $other ) ) ] ] );
		$this->refused( 'alastor_rules_signer' ); // A key that the owner trusts for files does not count for downloads.
		$this->secret = $real;
	}

	public function test_an_older_pack_is_refused_also_after_going_back(): void {
		$one = $this->pack( '1.1.0' );
		$this->offer( $one );
		$this->accepted( '1.1.0' );
		$this->offer( $this->pack( '1.2.0' ) );
		$this->accepted( '1.2.0' );
		$this->offer( $one );
		$this->refused( 'alastor_rules_rollback', '1.2.0' );

		Packs::activate( 0 );
		$this->refused( 'alastor_rules_rollback' ); // Also when the built-in rules are in use.
		$this->offer( $this->pack( '1.3.0' ) );
		$this->accepted( '1.3.0' );
	}

	public function test_a_pack_the_owner_left_does_not_come_back_by_itself(): void {
		$this->offer( $this->pack( '1.1.0' ) );
		$this->accepted( '1.1.0' );
		$this->offer( $this->pack( '1.2.0' ) );
		$this->accepted( '1.2.0' );
		$this->assertTrue( Packs::activate( Packs::history()[1]['id'] )['ok'] );
		$this->assertStringContainsString( 'no longer use', $this->accepted( '1.1.0' ) );
		$this->offer( $this->pack( '1.2.1' ) );
		$this->accepted( '1.2.1' );
	}

	public function test_broken_and_huge_files_are_refused(): void {
		$good = $this->pack( '1.1.0' );
		$this->offer( $good, [ 'cut' => 300 ] );
		$r = Packs::download();
		$this->assertTrue( is_wp_error( $r ), 'The connection ended early.' );
		$this->offer( substr( $good, 0, -200 ) );
		$this->refused( 'alastor_rules_pack' ); // Complete for the server, but the file itself was cut.
		$this->offer( '', [ 'file' => null, 'zeros' => 4 * MB_IN_BYTES ] );
		$this->refused( 'alastor_http_size' );
		$before = memory_get_peak_usage();
		$this->offer( '', [ 'file' => null, 'zeros' => 60 * MB_IN_BYTES, 'gzip' => true ] );
		$this->refused( 'alastor_http_size' ); // 60 MB packed into some 60 KB.
		$this->assertLessThan( 40 * MB_IN_BYTES, memory_get_peak_usage() - $before );
		$this->offer( '', [ 'status' => 404 ] );
		$this->refused( 'alastor_http_status' );
	}

	public function test_another_host_is_never_asked(): void {
		$this->offer( $this->pack( '1.1.0' ) );
		foreach ( [ 'https://evil.example.org/p.json' => 'alastor_http_host', 'http://release-assets.githubusercontent.com/asset?name=1' => 'alastor_http_url', 'https://127.0.0.1/p.json' => 'alastor_http_host' ] as $to => $code ) {
			$this->routes( [ self::PATH => [ 'status' => 302, 'headers' => [ "Location: $to" ] ], 'evil.example.org/p.json' => [ 'file' => 'pack.json' ] ] );
			$this->refused( $code );
		}
		$this->assertStringNotContainsString( 'evil', file_get_contents( self::$dir . '/log.txt' ) );
	}

	public function test_an_unknown_certificate_is_refused(): void {
		$this->offer( $this->pack( '1.1.0' ) );
		$real = static fn( $h ) => curl_setopt( $h, CURLOPT_CAINFO, ABSPATH . WPINC . '/certificates/ca-bundle.crt' );
		add_action( 'http_api_curl', $real, 30 );
		try {
			$this->refused( 'http_request_failed' );
		} finally {
			remove_action( 'http_api_curl', $real, 30 );
		}
	}

	public function test_slow_and_broken_patterns_are_refused(): void {
		$n = 1;
		foreach ( [ '(a+)+$', '^(\w+\s?)+$', '(x+x+)+y', '(.*?,){20}P', '\s*\n\s*\n\s*x', '(a|aa)+$', 'foo(\s*\w+)*bar', 'x=(\d+)+$', 'ev[a]l\s*\((\d+)+\)', '(?:%[0-9a-f]{2}|%[0-9a-f]+)+!', 'q[^;]{2}(?:[xy]+[yz]+)+!', '(?<=x)(a+)+$', '\s+\s+x' ] as $slow ) {
			$start = hrtime( true );
			$this->offer( $this->pack( '1.' . ++$n . '.0', $this->rules( "1.$n.0", 5, [ 'pattern' => $slow ] ) ) );
			$this->refused( 'alastor_rules_slow' );
			$this->assertLessThan( 5, ( hrtime( true ) - $start ) / 1e9, "$slow took too long to refuse" );
		}
		foreach ( [ [ 'name' => '(a+)+$' ], [ 'not' => [ '(a+)+$' ] ], [ 'when' => [ 'field' => '(a+)+$' ] ] ] as $hidden ) {
			$this->offer( $this->pack( '1.' . ++$n . '.0', $this->rules( "1.$n.0", 5, $hidden ) ) );
			$this->refused( 'alastor_rules_slow' );
		}
		$this->offer( $this->pack( '1.' . ++$n . '.0', $this->rules( "1.$n.0", 5, [ 'name' => '([' ] ) ) );
		$this->refused( 'alastor_rules_pack' );
	}

	/** Virtual patches have patterns in many places. */
	public function test_patterns_in_the_conditions_of_a_patch_are_checked_too(): void {
		$bad  = '(a+)+$';
		$n    = 1;
		$sets = [ [ 'path' => $bad ], [ 'uri' => $bad ], [ 'cookie' => [ 'name' => $bad ] ], [ 'cookie' => [ 'name' => 'a', 'value' => $bad ] ], [ 'fields' => [ [ 'name' => 'a' ], [ 'name' => 'b', 'value' => $bad ] ] ], [ 'headers' => [ [ 'name' => 'x-a', 'not' => $bad ] ] ], [ [ 'field' => 'ok' ], [ 'value' => $bad, 'field' => 'b' ] ] ];
		foreach ( $sets as $when ) {
			$this->offer( $this->pack( '1.' . ++$n . '.0', $this->rules( "1.$n.0", 5, [ 'when' => $when ] ) ) );
			$this->refused( 'alastor_rules_slow' );
		}
		$this->offer( $this->pack( '1.' . ++$n . '.0', $this->rules( "1.$n.0", 5, [ 'when' => [ [ 'fields' => [ [ 'name' => '([' ] ] ] ] ] ) ) );
		$this->refused( 'alastor_rules_pack' );
	}

	/** Otherwise a pack with a copy of our own rules would be refused. */
	public function test_no_built_in_rule_counts_as_slow_or_broken(): void {
		foreach ( Packs::built_in() as $set => $file ) {
			$json = json_decode( file_get_contents( $file ), true );
			$this->assertSame( '', Pack::file_problem( $json ), $set );
			$this->assertSame( '', Pack::slow_rule( $json['rules'] ?? [] ), $set );
		}
	}

	public function test_a_damaged_pack_gives_way_to_the_last_good_one(): void {
		global $wpdb;
		foreach ( [ '1.1.0', '1.2.0', '1.3.0' ] as $v ) {
			$this->offer( $this->pack( $v ) );
			$this->accepted( $v );
		}
		[ $three, $two ] = array_column( Packs::history(), 'id' );
		foreach ( [ $three, $two ] as $id ) {
			$wpdb->update( Db::table( 'rule_packs' ), [ 'packed' => 'damaged' ], [ 'id' => $id ] );
		}
		Packs::verify_active();
		$this->assertSame( '1.1.0', $this->in_use(), 'The newest pack that still passes.' );
		$this->accepted( '1.3.0' ); // The source may repair the damaged one.
	}

	public function test_a_pack_that_drops_rules_or_belongs_to_somebody_else_waits_for_a_person(): void {
		$this->offer( $this->pack( '1.1.0', $this->rules( '1.1.0', 2 ) ) );
		$this->refused( 'alastor_rules_less' );
		$this->offer( $this->pack( '1.2.0', null, 'shop-rules' ) );
		$this->accepted( '1.2.0' );
		$this->offer( $this->pack( '1.3.0' ) );
		$this->refused( 'alastor_rules_other', '1.2.0' );
	}

	public function test_nothing_is_asked_until_the_owner_agrees(): void {
		$this->offer( $this->pack( '1.1.0' ) );
		Plugin::module( 'rule_updates' )->daily();
		$this->assertSame( '', file_get_contents( self::$dir . '/log.txt' ) );
		$this->assertFalse( Plugin::module( 'rule_updates' )->privacy()[1]['leaves_site'] );
		$this->assertTrue( Settings::update( 'rule_updates', [ 'auto' => true ] )['auto'] );
		$this->assertTrue( Plugin::module( 'rule_updates' )->privacy()[1]['leaves_site'] );
		Plugin::module( 'rule_updates' )->daily();
		$this->assertSame( [ '1.0.0', '1.1.0' ], [ $this->in_use(), Packs::waiting()[0]['version'] ] );
	}

	/** As if the pack had come so many days earlier. */
	private function days_pass( float $days ): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'rule_packs' ) . " SET installed_at = installed_at - %d WHERE state = 'waiting'", $days * DAY_IN_SECONDS ) );
	}

	private function night(): void {
		Plugin::module( 'rule_updates' )->daily();
	}

	public function test_a_download_waits_three_days_and_the_owner_is_told(): void {
		global $wpdb;
		Settings::update( 'rule_updates', [ 'auto' => true ] );
		$this->offer( $this->pack( '1.1.0' ) );
		$this->night();
		$this->assertContains( 'rules.waiting', ( new \Alastor\Core\Notifications() )->defaults()['events'] );
		$this->assertSame( '1', $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Db::table( 'events' ) . " WHERE action = 'rules.waiting'" ) );
		$this->days_pass( 1 );
		$this->offer( $this->pack( '1.1.5' ) ); // A second one does not start the clock of the first again.
		$this->night();
		$this->days_pass( 1 );
		$this->night();
		$this->assertSame( [ '1.0.0', [ '1.1.5', '1.1.0' ] ], [ $this->in_use(), array_column( Packs::waiting(), 'version' ) ] );
		$this->days_pass( 1 );
		$this->night();
		$this->assertSame( [ '1.1.0', [ '1.1.5' ] ], [ $this->in_use(), array_column( Packs::waiting(), 'version' ) ] );
		$this->days_pass( 1 );
		$this->night();
		$this->assertSame( [ '1.1.5', [] ], [ $this->in_use(), Packs::waiting() ] );
	}

	public function test_without_the_daily_download_a_pack_waits_for_the_owner(): void {
		$this->offer( $this->pack( '1.1.0' ) );
		Packs::download();
		$this->days_pass( 30 );
		$this->night();
		$this->assertSame( '1.0.0', $this->in_use() );
		$this->assertStringContainsString( 'waits', Packs::download()['message'] );
		$this->assertCount( 1, Packs::history() );
	}

	public function test_the_owner_can_say_no(): void {
		Settings::update( 'rule_updates', [ 'auto' => true ] );
		$this->offer( $this->pack( '1.1.0' ) );
		$this->night();
		$this->assertTrue( Packs::refuse( Packs::waiting()[0]['id'] )['ok'] );
		$this->assertTrue( is_wp_error( Packs::refuse( Packs::history()[0]['id'] ) ), 'It does not wait any more.' );
		$this->days_pass( 4 );
		$this->night();
		$this->assertSame( [ '1.0.0', [] ], [ $this->in_use(), Packs::waiting() ] );
		$this->offer( $this->pack( '1.2.0' ) );
		$this->night();
		$this->assertSame( '1.2.0', Packs::waiting()[0]['version'] );
	}

	public function test_a_withdrawn_or_unreachable_pack_is_not_used(): void {
		Settings::update( 'rule_updates', [ 'auto' => true ] );
		$one = $this->pack( '1.1.0' );
		$this->offer( $one );
		$this->accepted( '1.1.0' );
		$this->offer( $this->pack( '1.2.0' ) );
		$this->night();
		$this->days_pass( 4 );
		$this->offer( '', [ 'status' => 404 ] );
		$this->night();
		$this->assertSame( '1.1.0', $this->in_use(), 'Nobody can say whether it is still offered.' );
		$this->offer( $one );
		$this->night();
		$this->assertSame( [ '1.1.0', [] ], [ $this->in_use(), Packs::waiting() ] );
	}

	public function test_a_waiting_pack_never_takes_the_place_of_a_newer_or_a_foreign_one(): void {
		Settings::update( 'rule_updates', [ 'auto' => true ] );
		$this->offer( $this->pack( '1.1.0' ) );
		$this->night();
		$this->assertTrue( Packs::install( $this->pack( '1.3.0' ) )['ok'] );
		$this->assertSame( [], Packs::waiting(), 'The owner imported a newer one by hand.' );
		$this->offer( $this->pack( '1.4.0' ) );
		$this->night();
		$this->days_pass( 4 );
		Packs::activate( 0 );
		$this->assertTrue( Packs::install( $this->pack( '1.0.5', null, 'shop-rules' ) )['ok'] );
		$this->night();
		$this->assertSame( '1.0.5', $this->in_use() );
	}

	public function test_consent_and_answers_belong_to_one_source(): void {
		$module = Plugin::module( 'rule_updates' );
		Settings::update( 'rule_updates', [ 'auto' => true ] );
		$this->offer( $this->pack( '1.1.0' ) );
		$this->accepted( '1.1.0' );
		file_put_contents( self::$dir . '/log.txt', '' );
		Packs::$release[0] = 'https://rules.example.org/p.json';
		$module->boot();
		$this->assertSame( [ '', 0 ], [ Packs::look()['version'], Packs::look()['at'] ], 'The answer of another source is not shown.' );
		$this->assertFalse( $module->show()['auto'] );
		$this->assertFalse( Settings::update( 'rule_updates', [ 'auto_for' => 'rules.example.org' ] )['auto'], 'A saved host cannot be handed in.' );
		$this->assertTrue( Settings::update( 'rule_updates', [ 'auto' => true ] )['auto'], 'The owner agrees again.' );
		Packs::$release[0] = 'https://' . self::PATH;
		$module->daily();
		$this->assertSame( '', file_get_contents( self::$dir . '/log.txt' ), 'The new source is not asked.' );
		$this->assertFalse( Settings::get( 'rule_updates.auto' ) );
	}

	public function test_nothing_is_set_in_the_code_yet(): void {
		Packs::$release = null;
		$this->assertSame( [ '', null, false, [] ], [ Packs::source(), Packs::owner_key(), Packs::half_set(), Packs::hosts() ] );
		$this->assertSame( 'alastor_rules_source', Packs::download()->get_error_code() );
		$this->assertSame( '', file_get_contents( self::$dir . '/log.txt' ) );
	}
}
