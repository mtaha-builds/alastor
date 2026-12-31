<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Db, Settings};
use Alastor\Passkeys\{Bytes, Cbor, Ceremony, CoseKey, Refused, Store, WebAuthn};
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A small authenticator in PHP: it makes real keys with OpenSSL and signs what
 * a browser would send, so each check can be tried with one wrong part.
 */
final class PasskeysTest extends TestCase {

	private const PASS = 'correct horse 42 battery';
	private static array $users = [];
	private static array $keys  = [];
	private static int $events;
	private static int $log;
	private static int $next = 10;
	private string $ip;
	private string $browser;
	private ?string $old_ip;

	public static function setUpBeforeClass(): void {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		self::$events = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'events' ) );
		self::$log    = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'login_log' ) );
		foreach ( ( new \Alastor\Passkeys\Module() )->schema( $wpdb->get_charset_collate(), $wpdb->prefix ) as $sql ) {
			dbDelta( $sql );
		}
	}

	public static function tearDownAfterClass(): void {
		remove_filter( 'option_' . Settings::OPTION, [ self::class, 'limits' ] );
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/user.php';
		foreach ( self::$users as $id ) {
			wp_delete_user( $id );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'passkey_challenges' ) . " WHERE ip LIKE '198.51.100.%'" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'login_locks' ) . " WHERE subject LIKE '198.51.100.%' OR label LIKE 'alpk%'" );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'login_log' ) . " WHERE id > %d AND (ip LIKE '198.51.100.%%' OR name LIKE 'alpk%%')", self::$log ) );
		// The entries of the activity log stay: they are sealed, and deleting one looks like tampering.
		$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) . " WHERE rule_id = 'passkeys.counter' AND object LIKE 'alpk%'" );
	}

	protected function setUp(): void {
		$this->ip               = '198.51.100.' . self::$next++;
		$this->old_ip           = $_SERVER['REMOTE_ADDR'] ?? null;
		$_SERVER['REMOTE_ADDR'] = $this->ip;
		add_filter( 'option_' . Settings::OPTION, [ self::class, 'limits' ] );
		$this->browser          = bin2hex( random_bytes( 32 ) );
		wp_set_current_user( 0 );
	}

	protected function tearDown(): void {
		if ( null === $this->old_ip ) {
			unset( $_SERVER['REMOTE_ADDR'] );
		} else {
			$_SERVER['REMOTE_ADDR'] = $this->old_ip;
		}
	}

	// The authenticator.

	/** Standard limits in this process, whatever is saved on the test site. */
	public static function limits( mixed $all ): array {
		$all = is_array( $all ) ? $all : [];
		unset( $all['login'], $all['passkeys'] );
		return $all;
	}

	private static function key( string $kind ): \OpenSSLAsymmetricKey {
		if ( ! isset( self::$keys[ $kind ] ) ) {
			$conf = array_values( array_filter( [ 'C:/xampp/apache/conf/openssl.cnf', 'C:/xampp/php/extras/ssl/openssl.cnf' ], 'is_file' ) )[0] ?? null;
			$make = str_starts_with( $kind, 'rsa' ) ? [ 'private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 'rsa-small' === $kind ? 1024 : 2048 ] : [ 'private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1' ];
			$key  = openssl_pkey_new( $make + ( $conf ? [ 'config' => $conf ] : [] ) );
			self::assertNotFalse( $key, (string) openssl_error_string() );
			self::$keys[ $kind ] = $key;
		}
		return self::$keys[ $kind ];
	}

	private static function head( int $major, int $n ): string {
		return chr( $major << 5 | min( $n, $n < 24 ? $n : ( $n < 256 ? 24 : 25 ) ) ) . ( $n < 24 ? '' : ( $n < 256 ? chr( $n ) : pack( 'n', $n ) ) );
	}

	/** Lists are not needed here, so every array becomes a map. */
	private static function cbor( mixed $v ): string {
		return match ( true ) {
			$v instanceof Bytes => self::head( 2, strlen( $v->raw ) ) . $v->raw,
			is_int( $v )        => $v < 0 ? self::head( 1, -1 - $v ) : self::head( 0, $v ),
			is_string( $v )     => self::head( 3, strlen( $v ) ) . $v,
			is_bool( $v )       => $v ? "\xf5" : "\xf4",
			default             => self::head( 5, count( $v ) ) . implode( '', array_map( static fn( $k, $x ) => self::cbor( $k ) . self::cbor( $x ), array_keys( $v ), $v ) ),
		};
	}

	private static function cose( string $kind ): array {
		$d = openssl_pkey_get_details( self::key( $kind ) );
		return str_starts_with( $kind, 'rsa' )
			? [ 1 => 3, 3 => -257, -1 => new Bytes( $d['rsa']['n'] ), -2 => new Bytes( $d['rsa']['e'] ) ]
			: [ 1 => 2, 3 => -7, -1 => 1, -2 => new Bytes( str_pad( $d['ec']['x'], 32, "\0", STR_PAD_LEFT ) ), -3 => new Bytes( str_pad( $d['ec']['y'], 32, "\0", STR_PAD_LEFT ) ) ];
	}

	private static function client( string $type, string $challenge, array $change = [] ): string {
		return (string) wp_json_encode( $change + [ 'type' => $type, 'challenge' => WebAuthn::pack( $challenge ), 'origin' => Ceremony::origin(), 'crossOrigin' => false ], JSON_UNESCAPED_SLASHES );
	}

	private static function auth( int $flags, int $count, string $rest = '', ?string $rp = null ): string {
		return hash( 'sha256', $rp ?? Ceremony::rp_id(), true ) . chr( $flags ) . pack( 'N', $count ) . $rest;
	}

	private static function attested( string $id, array $cose ): string {
		return str_repeat( "\0", 16 ) . pack( 'n', strlen( $id ) ) . $id . self::cbor( $cose );
	}

	private static function attestation( string $auth, string $fmt = 'none', array $statement = [] ): string {
		return self::cbor( [ 'fmt' => $fmt, 'attStmt' => $statement, 'authData' => new Bytes( $auth ) ] );
	}

	private static function user(): \WP_User {
		$name = 'alpk' . strtolower( wp_generate_password( 8, false ) );
		$id   = wp_insert_user( [ 'user_login' => $name, 'user_pass' => self::PASS, 'user_email' => $name . '@example.test', 'role' => 'editor' ] );
		self::assertIsInt( $id );
		self::$users[] = $id;
		return get_userdata( $id );
	}

	/** Registers a passkey the way the profile page does. Returns the credential ID. */
	private function enrol( \WP_User $user, string $kind = 'ec', int $count = 0, int $flags = 0x45 ): string {
		$options = Ceremony::register_options( $user, 'session' );
		$this->assertIsArray( $options );
		$id  = random_bytes( 32 );
		$new = Ceremony::register( $user, 'session', $this->answer( $options, $id, $kind, $count, $flags ) );
		$this->assertIsInt( $new );
		return $id;
	}

	private function answer( array $options, string $id, string $kind = 'ec', int $count = 0, int $flags = 0x45 ): array {
		return [
			'id'          => WebAuthn::pack( $id ),
			'client'      => WebAuthn::pack( self::client( 'webauthn.create', WebAuthn::unpack( $options['challenge'], 64, 'x' ) ) ),
			'attestation' => WebAuthn::pack( self::attestation( self::auth( $flags, $count, self::attested( $id, self::cose( $kind ) ) ) ) ),
			'name'        => 'Test key',
			'transports'  => [ 'internal', 'nonsense' ],
		];
	}

	/** A sign-in; $change replaces single parts. */
	private function sign( \WP_User $user, string $id, array $change = [] ): array {
		$options   = Ceremony::login_options( $this->browser );
		$this->assertIsArray( $options );
		$challenge = $change['challenge'] ?? WebAuthn::unpack( $options['challenge'], 64, 'x' );
		$client    = self::client( $change['type'] ?? 'webauthn.get', $challenge, $change['client'] ?? [] );
		$auth      = self::auth( $change['flags'] ?? 0x05, $change['count'] ?? 0, $change['rest'] ?? '', $change['rp'] ?? null );
		openssl_sign( $auth . hash( 'sha256', $client, true ), $signature, self::key( $change['kind'] ?? 'ec' ), OPENSSL_ALGO_SHA256 );
		return [
			'id'        => WebAuthn::pack( $id ),
			'client'    => WebAuthn::pack( $client ),
			'auth'      => WebAuthn::pack( $auth ),
			'signature' => WebAuthn::pack( $change['signature'] ?? $signature ),
			'handle'    => $change['handle'] ?? Store::handle( $user->ID ),
		];
	}

	private function reason(): string {
		global $wpdb;
		$row = $wpdb->get_var( $wpdb->prepare( 'SELECT context FROM ' . Db::table( 'events' ) . " WHERE id > %d AND ip = %s AND action LIKE 'passkey.%%refused' ORDER BY id DESC LIMIT 1", self::$events, $this->ip ) );
		return (string) ( json_decode( (string) $row, true )['reason'] ?? '' );
	}

	// CBOR.

	public function test_cbor_reads_what_authenticators_send(): void {
		$this->assertSame( 23, Cbor::decode( "\x17" ) );
		$this->assertSame( -257, Cbor::decode( "\x39\x01\x00" ) );
		$this->assertSame( [ 'a' => [ 1, true ], -1 => null ], Cbor::decode( "\xa2\x61a\x82\x01\xf5\x20\xf6" ) );
		$this->assertSame( "\0\xff", Cbor::decode( "\x42\0\xff" )->raw );
		$this->assertSame( [ 1, 1 ], Cbor::first( "\x01\x02" ) );
	}

	public static function bad_cbor(): array {
		return [
			'empty'             => [ '' ],
			'rest behind it'    => [ "\x01\x02" ],
			'cut short'         => [ "\x44ab" ],
			'huge length'       => [ "\x5b\x7f\xff\xff\xff\xff\xff\xff\xff" ],
			'over 63 bits'      => [ "\x1b\xff\xff\xff\xff\xff\xff\xff\xff" ],
			'open length'       => [ "\x5f\x41a\xff" ],
			'long number form'  => [ "\x18\x01" ],
			'key twice'         => [ "\xa2\x01\x01\x01\x02" ],
			'key as bytes'      => [ "\xa1\x41a\x01" ],
			'number as text'    => [ "\xa1\x611\x01" ],
			'tag'               => [ "\xc1\x01" ],
			'float'             => [ "\xf9\x3c\x00" ],
			'broken text'       => [ "\x61\xff" ],
			'too deep'          => [ str_repeat( "\x81", 20 ) . "\x01" ],
			'huge list'         => [ "\x9a\x7f\xff\xff\xff" ],
			'too many items'    => [ "\x99\x01\x2c" . str_repeat( "\x01", 300 ) ],
		];
	}

	#[DataProvider( 'bad_cbor' )]
	public function test_cbor_refuses( string $data ): void {
		$this->expectException( Refused::class );
		Cbor::decode( $data );
	}

	// Keys.

	public function test_keys_become_the_same_pem_as_openssl_makes(): void {
		foreach ( [ 'ec' => -7, 'rsa' => -257 ] as $kind => $alg ) {
			$k = CoseKey::read( self::cose( $kind ) );
			$this->assertSame( $alg, $k['alg'] );
			$this->assertSame( openssl_pkey_get_details( self::key( $kind ) )['key'], $k['pem'] );
		}
	}

	public function test_wrong_keys_are_refused(): void {
		$ec  = self::cose( 'ec' );
		$rsa = self::cose( 'rsa' );
		$bad = [
			'not a map'      => 'x',
			'algorithm'      => [ 3 => -8 ] + $ec,
			'type'           => [ 1 => 3 ] + $ec,
			'curve'          => [ -1 => 2 ] + $ec,
			'extra field'    => $ec + [ 4 => 1 ],
			'short x'        => [ -2 => new Bytes( str_repeat( 'a', 31 ) ) ] + $ec,
			'x as text'      => [ -2 => str_repeat( 'a', 32 ) ] + $ec,
			'not on curve'   => [ -2 => new Bytes( str_repeat( "\1", 32 ) ), -3 => new Bytes( str_repeat( "\2", 32 ) ) ] + $ec,
			'small RSA'      => self::cose( 'rsa-small' ),
			'even exponent'  => [ -2 => new Bytes( "\x01\x00\x00" ) ] + $rsa,
			'exponent 1'     => [ -2 => new Bytes( "\x01" ) ] + $rsa,
		];
		foreach ( $bad as $what => $key ) {
			try {
				CoseKey::read( $key );
				$this->fail( $what );
			} catch ( Refused $e ) {
				$this->assertStringStartsWith( 'key_', $e->reason, $what );
			}
		}
	}

	// Adding a passkey.

	public function test_options_ask_for_what_is_needed(): void {
		$user = self::user();
		$a    = Ceremony::register_options( $user, 'session' );
		$b    = Ceremony::register_options( $user, 'session' );
		$this->assertSame( 32, strlen( WebAuthn::unpack( $a['challenge'], 64, 'x' ) ) );
		$this->assertNotSame( $a['challenge'], $b['challenge'] );
		$this->assertSame( 'required', $a['authenticatorSelection']['userVerification'] );
		$this->assertSame( 'required', $a['authenticatorSelection']['residentKey'] );
		$this->assertSame( 'none', $a['attestation'] );
		$this->assertSame( $a['user']['id'], $b['user']['id'] );
		$id = $this->enrol( $user );
		$this->assertSame( WebAuthn::pack( $id ), Ceremony::register_options( $user, 'session' )['excludeCredentials'][0]['id'] );
	}

	public function test_registration_stores_the_key_and_nothing_secret_is_shown(): void {
		$user = self::user();
		$this->enrol( $user, 'rsa', 3, 0x5D );
		$row = Store::of( $user->ID )[0];
		$this->assertSame( [ 'Test key', -257, 3, true, true, 'internal' ], [ $row['name'], $row['alg'], $row['sign_count'], $row['eligible'], $row['synced'], $row['transports'] ] );
		$this->assertSame( [], array_intersect( [ 'public_key', 'credential_id', 'id_hash', 'sign_count' ], array_keys( Store::visible( $row ) ) ) );
	}

	public function test_the_personal_data_export_names_the_passkeys(): void {
		$user = self::user();
		$this->enrol( $user );
		$row  = Store::of( $user->ID )[0];
		$this->assertTrue( Store::used( $row['id'], $row['sign_count'] + 1, false ) );
		$row  = Store::of( $user->ID )[0];
		$this->assertNotSame( '', $row['last_ip'] );
		$out  = array_values( array_filter( \Alastor\Core\PersonalRecords::export( $user->user_email )['data'], static fn( $g ) => 'alastor-passkeys' === $g['group_id'] ) );
		$this->assertCount( 1, $out );
		$this->assertSame( [ $row['name'], gmdate( 'c', $row['created_at'] ), gmdate( 'c', $row['last_used_at'] ), $row['last_ip'] ], array_column( $out[0]['data'], 'value' ) );
		$this->assertStringNotContainsString( $row['public_key'], (string) wp_json_encode( $out ) );
	}

	public function test_the_login_page_stays_quiet_while_the_table_is_missing(): void {
		global $wpdb;
		$miss = static fn( $sql ) => str_replace( 'alastor_passkeys', 'alastor_no_such_table', $sql );
		$show = $wpdb->show_errors;
		$log  = ini_set( 'error_log', $file = (string) wp_tempnam( 'alastor' ) );
		add_filter( 'query', $miss );
		$wpdb->show_errors( true );
		ob_start();
		try {
			$this->assertFalse( Store::any() );
		} finally {
			$said = (string) ob_get_clean() . file_get_contents( $file );
			$wpdb->show_errors( $show );
			remove_filter( 'query', $miss );
			ini_set( 'error_log', (string) $log );
			unlink( $file );
		}
		$this->assertSame( '', $said );
		$this->assertFalse( $wpdb->suppress_errors, 'Other errors are shown as before.' );
	}

	public function test_registration_refuses_every_wrong_part(): void {
		$user = self::user();
		$cose = self::cose( 'ec' );
		$id   = random_bytes( 32 );
		$full = self::attested( $id, $cose );
		$bad  = [
			'type'               => [ 'client' => [ 'type' => 'webauthn.get' ] ],
			'origin'             => [ 'client' => [ 'origin' => Ceremony::origin() . '.example.org' ] ],
			'cross_origin'       => [ 'client' => [ 'crossOrigin' => true ] ],
			'challenge'          => [ 'client' => [ 'challenge' => WebAuthn::pack( random_bytes( 32 ) ) ] ],
			'rp_id'              => [ 'object' => self::attestation( self::auth( 0x45, 0, $full, 'example.org' ) ) ],
			'not_present'        => [ 'object' => self::attestation( self::auth( 0x44, 0, $full ) ) ],
			'not_verified'       => [ 'object' => self::attestation( self::auth( 0x41, 0, $full ) ) ],
			'backup_flag'        => [ 'object' => self::attestation( self::auth( 0x55, 0, $full ) ) ],
			'no_credential'      => [ 'object' => self::attestation( self::auth( 0x05, 0 ) ) ],
			'credential_id'      => [ 'object' => self::attestation( self::auth( 0x45, 0, self::attested( random_bytes( 32 ), $cose ) ) ) ],
			'key_algorithm'      => [ 'object' => self::attestation( self::auth( 0x45, 0, self::attested( $id, [ 3 => -8 ] + $cose ) ) ) ],
			'authenticator_form' => [ 'object' => self::attestation( self::auth( 0x45, 0, $full . "\0" ) ) ],
			'attestation_form'   => [ 'object' => self::attestation( self::auth( 0x45, 0, $full ), 'none', [ 'x' => 1 ] ) ],
			'attestation_size'   => [ 'object' => str_repeat( 'a', 33000 ) ],
			'cbor_rest'          => [ 'object' => self::attestation( self::auth( 0x45, 0, $full ) ) . "\0" ],
		];
		foreach ( $bad as $reason => $part ) {
			$options      = Ceremony::register_options( $user, 'session' );
			$in           = $this->answer( $options, $id );
			$in['client'] = WebAuthn::pack( self::client( 'webauthn.create', WebAuthn::unpack( $options['challenge'], 64, 'x' ), $part['client'] ?? [] ) );
			if ( isset( $part['object'] ) ) {
				$in['attestation'] = WebAuthn::pack( $part['object'] );
			}
			$this->assertInstanceOf( WP_Error::class, Ceremony::register( $user, 'session', $in ), $reason );
			$this->assertSame( $reason, $this->reason() );
		}
		$this->assertSame( [], Store::of( $user->ID ) );
	}

	public function test_a_registration_challenge_is_bound_to_user_session_and_ceremony(): void {
		$user  = self::user();
		$other = self::user();
		$id    = random_bytes( 32 );
		$in    = $this->answer( Ceremony::register_options( $user, 'session' ), $id );
		$this->assertInstanceOf( WP_Error::class, Ceremony::register( $other, 'session', $in ) );
		$this->assertInstanceOf( WP_Error::class, Ceremony::register( $user, 'another session', $in ) );
		$login = $this->answer( Ceremony::login_options( $user->ID . '|session' ), $id );
		$this->assertInstanceOf( WP_Error::class, Ceremony::register( $user, 'session', $login ) );
		$this->assertIsInt( Ceremony::register( $user, 'session', $in ) );
		$this->assertInstanceOf( WP_Error::class, Ceremony::register( $user, 'session', $in ), 'A challenge works once.' );
		// The same credential cannot be given to a second account.
		$this->assertSame( 'alastor_passkey_known', Ceremony::register( $other, 'session', $this->answer( Ceremony::register_options( $other, 'session' ), $id ) )->get_error_code() );
	}

	public function test_number_of_passkeys_is_limited(): void {
		$user = self::user();
		for ( $i = 0; $i < Store::MAX_PER_USER; $i++ ) {
			$this->enrol( $user );
		}
		$this->assertSame( 'alastor_passkey_full', Ceremony::register_options( $user, 'session' )->get_error_code() );
	}

	// Signing in.

	public function test_sign_in_with_both_kinds_of_key(): void {
		foreach ( [ 'ec', 'rsa' ] as $kind ) {
			$user = self::user();
			$id   = $this->enrol( $user, $kind, 5 );
			$in   = Ceremony::login( $this->browser, $this->sign( $user, $id, [ 'kind' => $kind, 'count' => 6 ] ) );
			$this->assertInstanceOf( WP_User::class, $in );
			$this->assertSame( $user->ID, $in->ID );
			$row = Store::of( $user->ID )[0];
			$this->assertSame( [ 6, 1, $this->ip ], [ $row['sign_count'], $row['uses'], $row['last_ip'] ] );
			$this->assertGreaterThan( time() - 60, $row['last_used_at'] );
		}
	}

	public function test_keys_without_a_counter_work_again_and_again(): void {
		$user = self::user();
		$id   = $this->enrol( $user );
		$this->assertInstanceOf( WP_User::class, Ceremony::login( $this->browser, $this->sign( $user, $id ) ) );
		$this->assertInstanceOf( WP_User::class, Ceremony::login( $this->browser, $this->sign( $user, $id ) ) );
	}

	public static function bad_sign_ins(): array {
		return [
			'type'                => [ 'type', [ 'type' => 'webauthn.create' ] ],
			'origin'              => [ 'origin', [ 'client' => [ 'origin' => 'https://example.org' ] ] ],
			'origin with a slash' => [ 'origin', [ 'client' => [ 'origin' => 'http://localhost/' ] ] ],
			'inside another site' => [ 'cross_origin', [ 'client' => [ 'crossOrigin' => true ] ] ],
			'top origin'          => [ 'cross_origin', [ 'client' => [ 'topOrigin' => 'https://example.org' ] ] ],
			'site hash'           => [ 'rp_id', [ 'rp' => 'example.org' ] ],
			'no presence'         => [ 'not_present', [ 'flags' => 0x04 ] ],
			'no verification'     => [ 'not_verified', [ 'flags' => 0x01 ] ],
			'synced, not allowed' => [ 'backup_flag', [ 'flags' => 0x15 ] ],
			'became syncable'     => [ 'backup_flag', [ 'flags' => 0x0D ] ],
			'rest'                => [ 'authenticator_form', [ 'rest' => 'x' ] ],
			'signature'           => [ 'signature', [ 'signature' => str_repeat( 'a', 70 ) ] ],
			'key of another kind' => [ 'signature', [ 'kind' => 'rsa' ] ],
			'signature size'      => [ 'signature_size', [ 'signature' => str_repeat( 'a', 1025 ) ] ],
			'user handle'         => [ 'user_handle', [ 'handle' => 'AAAA' ] ],
			'no user handle'      => [ 'user_handle', [ 'handle' => '' ] ],
		];
	}

	#[DataProvider( 'bad_sign_ins' )]
	public function test_sign_in_refuses( string $reason, array $change ): void {
		$user  = self::user();
		$id    = $this->enrol( $user );
		$error = Ceremony::login( $this->browser, $this->sign( $user, $id, $change ) );
		$this->assertInstanceOf( WP_Error::class, $error );
		$this->assertSame( $reason, $this->reason() );
		$this->assertSame( 0, Store::of( $user->ID )[0]['uses'] );
	}

	public function test_a_changed_message_breaks_the_signature(): void {
		$user = self::user();
		$id   = $this->enrol( $user, 'ec', 1 );
		$in   = $this->sign( $user, $id, [ 'count' => 2 ] );
		$in['auth'] = WebAuthn::pack( self::auth( 0x05, 900 ) );
		$this->assertInstanceOf( WP_Error::class, Ceremony::login( $this->browser, $in ) );
		$this->assertSame( 'signature', $this->reason() );
		$this->assertSame( 1, Store::of( $user->ID )[0]['sign_count'] );
	}

	public function test_challenge_is_used_once_ends_and_belongs_to_one_browser(): void {
		global $wpdb;
		$user = self::user();
		$id   = $this->enrol( $user );
		$in   = $this->sign( $user, $id );
		$this->assertSame( 'alastor_passkey_old', Ceremony::login( bin2hex( random_bytes( 32 ) ), $in )->get_error_code() );
		$this->assertInstanceOf( WP_User::class, Ceremony::login( $this->browser, $in ) );
		$this->assertSame( 'alastor_passkey_old', Ceremony::login( $this->browser, $in )->get_error_code() );

		$late = $this->sign( $user, $id );
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'passkey_challenges' ) . ' SET expires_at = %d WHERE ip = %s', time() - 1, $this->ip ) );
		$this->assertSame( 'alastor_passkey_old', Ceremony::login( $this->browser, $late )->get_error_code() );

		$options = Ceremony::register_options( $user, 'session' );
		$other   = $this->sign( $user, $id, [ 'challenge' => WebAuthn::unpack( $options['challenge'], 64, 'x' ) ] );
		$this->assertSame( 'alastor_passkey_old', Ceremony::login( $user->ID . '|session', $other )->get_error_code(), 'A challenge for adding is not one for signing in.' );
	}

	public function test_a_counter_that_goes_back_is_refused_and_reported(): void {
		global $wpdb;
		$user = self::user();
		$id   = $this->enrol( $user, 'ec', 8 );
		foreach ( [ 7, 8, 0 ] as $count ) {
			$this->assertInstanceOf( WP_Error::class, Ceremony::login( $this->browser, $this->sign( $user, $id, [ 'count' => $count ] ) ) );
			$this->assertSame( 'counter', $this->reason() );
			\Alastor\Login\Store::unlock( [ 'ip' => $this->ip ] );
		}
		$this->assertSame( 8, Store::of( $user->ID )[0]['sign_count'] );
		$this->assertSame( '1', $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Db::table( 'findings' ) . " WHERE rule_id = 'passkeys.counter' AND object = %s", $user->user_login ) ) );
		$this->assertFalse( Store::used( Store::of( $user->ID )[0]['id'], 8, false ), 'The database refuses it too when two requests come at once.' );
	}

	public function test_a_passkey_opens_only_the_account_of_its_owner(): void {
		$a  = self::user();
		$b  = self::user();
		$id = $this->enrol( $a );
		$this->enrol( $b );
		$this->assertInstanceOf( WP_Error::class, Ceremony::login( $this->browser, $this->sign( $a, $id, [ 'handle' => Store::handle( $b->ID ) ] ) ) );
		$this->assertSame( 'user_handle', $this->reason() );
	}

	public function test_unknown_and_wrong_get_the_same_answer(): void {
		$user    = self::user();
		$id      = $this->enrol( $user );
		$wrong   = Ceremony::login( $this->browser, $this->sign( $user, $id, [ 'signature' => str_repeat( 'a', 70 ) ] ) );
		$unknown = Ceremony::login( $this->browser, $this->sign( $user, random_bytes( 32 ) ) );
		$this->assertSame( 'unknown', $this->reason() );
		$this->assertEquals( $wrong, $unknown );
		$options = Ceremony::login_options( $this->browser );
		$this->assertSame( [], $options['allowCredentials'] );
	}

	public function test_base64_is_read_strictly(): void {
		foreach ( [ 'YQ==', 'YR', 'Y Q', "YQ\n", 'a', [ 'YQ' ], null ] as $bad ) {
			try {
				WebAuthn::unpack( $bad, 10, 'x' );
				$this->fail( (string) wp_json_encode( $bad ) );
			} catch ( Refused $e ) {
				$this->assertSame( 'x', $e->reason );
			}
		}
		$this->assertSame( 'a', WebAuthn::unpack( 'YQ', 10, 'x' ) );
	}

	// The rest of the site's rules.

	public function test_lockouts_of_address_and_account_hold(): void {
		$user = self::user();
		$id   = $this->enrol( $user );
		$rule = [ 'limit' => 1, 'window' => 60, 'lock' => 600 ];
		$in   = $this->sign( $user, $id );
		\Alastor\Login\Store::fail( 'ip', $this->ip, $rule );
		$this->assertSame( 'alastor_locked', Ceremony::login( $this->browser, $in )->get_error_code() );
		\Alastor\Login\Store::unlock( [ 'ip' => $this->ip ] );

		\Alastor\Login\Store::fail( 'user', 'user:' . $user->ID, $rule + [ 'user_id' => $user->ID, 'label' => $user->user_login ] );
		$this->assertSame( 'alastor_locked', Ceremony::login( $this->browser, $this->sign( $user, $id ) )->get_error_code() );
		$this->assertNull( \Alastor\Login\Store::row( 'ip', $this->ip ), 'A right passkey does not count as a failed attempt of the address.' );

		// Somebody else locked the account: at an address the owner used before, the passkey still works.
		\Alastor\Login\Store::log( $user->user_login, $user->ID, 'success', 'password', 'form' );
		$this->assertInstanceOf( WP_User::class, Ceremony::login( $this->browser, $this->sign( $user, $id ) ) );
		\Alastor\Login\Store::unlock( [ 'ip' => $this->ip, 'user_id' => $user->ID ] );
		$this->assertInstanceOf( WP_User::class, Ceremony::login( $this->browser, $this->sign( $user, $id ) ) );
	}

	public function test_failures_count_towards_the_lockout(): void {
		global $wpdb;
		$user  = self::user();
		$id    = $this->enrol( $user );
		$wrong = fn() => Ceremony::login( $this->browser, $this->sign( $user, $id, [ 'flags' => 0x01 ] ) )->get_error_code();
		$row   = fn() => \Alastor\Login\Store::row( 'ip', $this->ip );
		for ( $i = 1; $i <= 3; $i++ ) {
			$this->assertSame( 'alastor_passkey', $wrong() );
			$this->assertSame( $i, $row()['fails'] ?? 0, 'Every failure is counted.' );
		}
		$this->assertSame( $row()['last_at'] + 1, $row()['wait_until'], 'The third failure starts a delay of one second.' );
		// That second ends at the next tick of the clock, sometimes before the next attempt is signed. So it is made longer here.
		$this->assertSame( 1, $wpdb->update( Db::table( 'login_locks' ), [ 'wait_until' => time() + HOUR_IN_SECONDS ], [ 'kind' => 'ip', 'subject' => $this->ip ] ) );
		$this->assertSame( 'alastor_wait', $wrong() );
		$this->assertSame( 3, $row()['fails'], 'An attempt during the delay is refused unread and not counted.' );
	}

	public function test_disabled_accounts_and_sign_in_filters_are_respected(): void {
		$user = self::user();
		$id   = $this->enrol( $user );
		$no   = static fn( $u ) => new WP_Error( 'off', 'This account is off.' );
		foreach ( [ 'authenticate', 'wp_authenticate_user' ] as $hook ) {
			add_filter( $hook, $no, 50 );
			$this->assertSame( 'off', Ceremony::login( $this->browser, $this->sign( $user, $id ) )->get_error_code(), $hook );
			remove_filter( $hook, $no, 50 );
			\Alastor\Login\Store::unlock( [ 'ip' => $this->ip ] );
		}
		if ( class_exists( \Alastor\Accounts\Accounts::class ) ) {
			\Alastor\Accounts\Accounts::hooks();
			\Alastor\Accounts\Accounts::lock( $user->ID );
			$this->assertSame( 'alastor_locked', Ceremony::login( $this->browser, $this->sign( $user, $id ) )->get_error_code() );
			\Alastor\Accounts\Accounts::unlock( $user->ID );
			\Alastor\Login\Store::unlock( [ 'ip' => $this->ip ] );
		}
		$this->assertInstanceOf( WP_User::class, Ceremony::login( $this->browser, $this->sign( $user, $id ) ) );
	}

	public function test_two_step_login_and_password_stay_as_they_are(): void {
		$user = self::user();
		$id   = $this->enrol( $user );
		update_user_meta( $user->ID, '_alastor_2fa', 'set' );
		$this->assertInstanceOf( WP_User::class, Ceremony::login( $this->browser, $this->sign( $user, $id ) ), 'The passkey is checked with the person, so no code is asked.' );
		$this->assertSame( 'alastor_two_step', wp_authenticate( $user->user_login, self::PASS )->get_error_code() );
		delete_user_meta( $user->ID, '_alastor_2fa' );
		$this->assertInstanceOf( WP_User::class, wp_authenticate( $user->user_login, self::PASS ) );
	}

	public function test_open_challenges_of_one_address_are_limited(): void {
		$last = null;
		for ( $i = 0; $i < 61; $i++ ) {
			$last = Ceremony::login_options( $this->browser );
		}
		$this->assertSame( 'alastor_passkey_busy', $last->get_error_code() );
	}

	public function test_deleting_a_user_removes_the_passkeys(): void {
		require_once ABSPATH . 'wp-admin/includes/user.php';
		$user = self::user();
		$id   = $this->enrol( $user );
		$in   = $this->sign( $user, $id );
		wp_delete_user( $user->ID );
		$this->assertNull( Store::find( $id ) );
		$this->assertInstanceOf( WP_Error::class, Ceremony::login( $this->browser, $in ) );
	}

	// Routes.

	/** The whole way over HTTP, as a browser goes it: page, challenge, answer, session cookie. */
	public function test_sign_in_over_http_on_the_login_page(): void {
		$user = self::user();
		$id   = $this->enrol( $user );
		$url  = site_url( 'wp-login.php' );
		$page = wp_remote_get( $url );
		$this->assertStringContainsString( 'id="alastor-passkey"', wp_remote_retrieve_body( $page ) );
		$this->assertStringContainsString( 'includes/Passkeys/passkeys.js', wp_remote_retrieve_body( $page ) );
		$script = wp_remote_get( plugins_url( 'includes/Passkeys/passkeys.js', ALASTOR_FILE ) );
		$this->assertSame( 200, wp_remote_retrieve_response_code( $script ) );

		$first = wp_remote_post( $url . '?action=alastor_passkey_options' );
		$this->assertSame( 200, wp_remote_retrieve_response_code( $first ) );
		$options = json_decode( wp_remote_retrieve_body( $first ), true );
		$this->assertSame( Ceremony::rp_id(), $options['rpId'] );
		$cookie = array_values( array_filter( wp_remote_retrieve_cookies( $first ), static fn( $c ) => 'alastor_passkey' === $c->name ) );
		$this->assertCount( 1, $cookie );
		$this->assertMatchesRegularExpression( '/alastor_passkey=[^\n]*HttpOnly[^\n]*SameSite=Strict/i', implode( "\n", (array) wp_remote_retrieve_header( $first, 'set-cookie' ) ) );

		$signed = $this->sign( $user, $id, [ 'challenge' => WebAuthn::unpack( $options['challenge'], 64, 'x' ) ] );
		$body   = [ 'redirect_to' => 'https://example.org/away' ];
		foreach ( $signed as $key => $value ) {
			$body[ 'alastor_pk_' . $key ] = $value;
		}
		$post = static fn( array $cookies ) => wp_remote_post( $url . '?action=alastor_passkey', [ 'body' => $body, 'cookies' => $cookies, 'redirection' => 0 ] );
		$this->assertSame( 403, wp_remote_retrieve_response_code( $post( [] ) ), 'Another browser cannot use the answer.' );

		$done = $post( $cookie );
		$this->assertSame( 302, wp_remote_retrieve_response_code( $done ), wp_strip_all_tags( wp_remote_retrieve_body( $done ) ) );
		$this->assertStringStartsWith( admin_url(), wp_remote_retrieve_header( $done, 'location' ), 'It never leads to another site.' );
		$session = wp_remote_get( admin_url( 'profile.php' ), [ 'cookies' => wp_remote_retrieve_cookies( $done ), 'redirection' => 0 ] );
		$this->assertSame( 200, wp_remote_retrieve_response_code( $session ) );
		$this->assertStringContainsString( 'id="alastor-passkeys-app"', wp_remote_retrieve_body( $session ) );
		$this->assertSame( 403, wp_remote_retrieve_response_code( $post( $cookie ) ), 'The same answer works once.' );

		global $wpdb;
		$this->assertSame( 'passkey', $wpdb->get_var( $wpdb->prepare( 'SELECT reason FROM ' . Db::table( 'login_log' ) . " WHERE user_id = %d AND result = 'success'", $user->ID ) ) );
	}

	private function call( string $method, string $path, array $body = [] ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		$q->set_body_params( $body );
		return rest_do_request( $q );
	}

	public function test_routes_need_a_session_the_password_and_the_owner(): void {
		$user = self::user();
		$this->assertSame( 401, $this->call( 'GET', '/passkeys/mine' )->get_status() );
		wp_set_current_user( $user->ID );
		$this->assertSame( 403, $this->call( 'POST', '/passkeys/mine/options', [ 'password' => self::PASS ] )->get_status(), 'Without a browser session.' );

		$token = WP_Session_Tokens::get_instance( $user->ID )->create( time() + 600 );
		$_COOKIE[ LOGGED_IN_COOKIE ] = wp_generate_auth_cookie( $user->ID, time() + 600, 'logged_in', $token );
		try {
			$this->assertSame( 403, $this->call( 'POST', '/passkeys/mine/options', [ 'password' => 'wrong' ] )->get_status() );
			$options = $this->call( 'POST', '/passkeys/mine/options', [ 'password' => self::PASS ] );
			$this->assertSame( 200, $options->get_status() );
			$added = $this->call( 'POST', '/passkeys/mine', $this->answer( $options->get_data(), random_bytes( 32 ) ) );
			$this->assertSame( 200, $added->get_status(), (string) wp_json_encode( $added->get_data() ) );
			$this->assertSame( [ 'id', 'name', 'text' ], array_keys( $added->get_data()['items'][0] ) );
			$this->assertSame( 403, $this->call( 'GET', '/passkeys' )->get_status(), 'The list of all passkeys is for the owner of the site.' );

			$other = self::user();
			$this->enrol( $other );
			$this->assertSame( 404, $this->call( 'DELETE', '/passkeys/mine/' . Store::of( $other->ID )[0]['id'] )->get_status() );
			$this->assertSame( [], $this->call( 'DELETE', '/passkeys/mine/' . $added->get_data()['id'] )->get_data()['items'] );
			$this->assertCount( 1, Store::of( $other->ID ) );
		} finally {
			unset( $_COOKIE[ LOGGED_IN_COOKIE ] );
		}
	}

	public function test_the_owner_lists_and_removes(): void {
		$user = self::user();
		$this->enrol( $user );
		wp_set_current_user( get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		$list = $this->call( 'GET', '/passkeys' );
		$this->assertSame( 200, $list->get_status() );
		$id = Store::of( $user->ID )[0]['id'];
		$this->assertContains( $id, array_column( $list->get_data()['items'], 'id' ) );
		$this->assertSame( 409, $this->call( 'POST', "/passkeys/$id/remove", [ 'token' => 'none' ] )->get_status() );
		$token = $this->call( 'POST', "/passkeys/$id/remove/preview" )->get_data()['token'];
		$this->assertSame( 200, $this->call( 'POST', "/passkeys/$id/remove", [ 'token' => $token ] )->get_status() );
		$this->assertSame( [], Store::of( $user->ID ) );
	}

	// Attacks tried in the security review.

	/** Signs with one key and claims to be somebody else, in every combination. */
	public function test_swapped_credentials_never_open_another_account(): void {
		$victim   = self::user();
		$attacker = self::user();
		$theirs   = $this->enrol( $victim, 'ec' );
		$mine     = $this->enrol( $attacker, 'ec2' );
		$rsa      = $this->enrol( $attacker, 'rsa' );
		$handle   = Store::handle( $victim->ID );
		$tries    = [
			'own key, ID and handle of the victim'  => [ 'signature', $theirs, [ 'kind' => 'ec2', 'handle' => $handle ] ],
			'RSA key, ID and handle of the victim'  => [ 'signature', $theirs, [ 'kind' => 'rsa', 'handle' => $handle ] ],
			'own key and ID, handle of the victim'  => [ 'user_handle', $mine, [ 'kind' => 'ec2', 'handle' => $handle ] ],
			'own RSA key, handle of the victim'     => [ 'user_handle', $rsa, [ 'kind' => 'rsa', 'handle' => $handle ] ],
			'own key and handle, ID of the victim'  => [ 'user_handle', $theirs, [ 'kind' => 'ec2', 'handle' => Store::handle( $attacker->ID ) ] ],
			'number of the user as handle'          => [ 'user_handle', $theirs, [ 'kind' => 'ec2', 'handle' => WebAuthn::pack( (string) $victim->ID ) ] ],
			'name of the user as handle'            => [ 'user_handle', $theirs, [ 'kind' => 'ec2', 'handle' => WebAuthn::pack( $victim->user_login ) ] ],
		];
		foreach ( $tries as $what => [ $reason, $id, $change ] ) {
			$answer = Ceremony::login( $this->browser, $this->sign( $attacker, $id, $change ) );
			$this->assertInstanceOf( WP_Error::class, $answer, $what );
			$this->assertSame( $reason, $this->reason(), $what );
			\Alastor\Login\Store::unlock( [ 'ip' => $this->ip ] );
		}
		$this->assertSame( 0, Store::of( $victim->ID )[0]['uses'] );
		$this->assertSame( $attacker->ID, Ceremony::login( $this->browser, $this->sign( $attacker, $mine, [ 'kind' => 'ec2' ] ) )->ID, 'The own passkey opens the own account only.' );
	}

	public function test_the_algorithm_cannot_be_chosen_by_the_sender(): void {
		foreach ( [ [ 3 => -257 ] + self::cose( 'ec' ), [ 3 => -7 ] + self::cose( 'rsa' ), [ 3 => -65535 ] + self::cose( 'rsa' ), [ 3 => 5 ] + self::cose( 'ec' ), [ 3 => 0 ] + self::cose( 'ec' ), [ 3 => '-7' ] + self::cose( 'ec' ) ] as $key ) {
			try {
				CoseKey::read( $key );
				$this->fail( 'Accepted.' );
			} catch ( Refused $e ) {
				$this->assertStringStartsWith( 'key_', $e->reason );
			}
		}
		$user = self::user();
		$id   = $this->enrol( $user );
		$row  = Store::of( $user->ID )[0];
		$in   = $this->sign( $user, $id );
		$text = WebAuthn::unpack( $in['auth'], 8192, 'x' ) . hash( 'sha256', WebAuthn::unpack( $in['client'], 4096, 'x' ), true );
		$sig  = WebAuthn::unpack( $in['signature'], 1024, 'x' );
		openssl_sign( $text, $sha1, self::key( 'ec' ), OPENSSL_ALGO_SHA1 );
		openssl_sign( $text, $sha512, self::key( 'ec' ), OPENSSL_ALGO_SHA512 );
		$bad = [
			'key used as a password'  => hash_hmac( 'sha256', $text, $row['public_key'], true ),
			'SHA-1'                   => $sha1,
			'SHA-512'                 => $sha512,
			'r and s are zero'        => hex2bin( '3006020100020100' ),
			'r and s are the order'   => hex2bin( '3046022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551' ),
			'64 raw bytes'            => str_repeat( "\1", 64 ),
			'rest behind it'          => $sig . "\0",
			'one byte'                => "\0",
		];
		$key = [ 'alg' => $row['alg'], 'pem' => $row['public_key'], 'count' => 0, 'eligible' => false ];
		$raw = static fn( string $s, array $stored ) => WebAuthn::assertion( WebAuthn::unpack( $in['auth'], 8192, 'x' ), WebAuthn::unpack( $in['client'], 4096, 'x' ), $s, Ceremony::rp_id(), $stored );
		foreach ( $bad as $what => $signature ) {
			try {
				$raw( $signature, $key );
				$this->fail( $what );
			} catch ( Refused $e ) {
				$this->assertSame( 'signature', $e->reason, $what );
			}
		}
		try {
			$raw( $sig, [ 'alg' => 5 ] + $key );
			$this->fail( 'Unknown algorithm in the database.' );
		} catch ( Refused $e ) {
			$this->assertSame( 'key_algorithm', $e->reason );
		}
		$this->assertSame( 0, $raw( $sig, $key )['count'] );
		$this->assertInstanceOf( WP_Error::class, Ceremony::login( $this->browser, [ 'signature' => '' ] + $in ), 'No signature.' );
	}

	/** Every single changed byte of a sign-in is noticed, and damaged data never causes anything but a refusal. */
	public function test_changed_and_damaged_bytes_are_refused(): void {
		$auth   = self::auth( 0x05, 7 );
		$client = self::client( 'webauthn.get', str_repeat( 'c', 32 ) );
		openssl_sign( $auth . hash( 'sha256', $client, true ), $signature, self::key( 'ec' ), OPENSSL_ALGO_SHA256 );
		$stored = [ 'alg' => -7, 'pem' => openssl_pkey_get_details( self::key( 'ec' ) )['key'], 'count' => 0, 'eligible' => false ];
		$this->assertSame( 7, WebAuthn::assertion( $auth, $client, $signature, Ceremony::rp_id(), $stored )['count'] );
		$passed = 0;
		foreach ( [ 'auth', 'client', 'signature' ] as $part ) {
			for ( $i = 0, $n = strlen( $$part ); $i < $n; $i++ ) {
				$copy              = compact( 'auth', 'client', 'signature' );
				$copy[ $part ][$i] = chr( ord( $copy[ $part ][ $i ] ) ^ 1 << random_int( 0, 7 ) );
				try {
					WebAuthn::assertion( $copy['auth'], $copy['client'], $copy['signature'], Ceremony::rp_id(), $stored );
					++$passed;
				} catch ( Refused ) {
					continue;
				}
			}
		}
		$this->assertSame( 0, $passed );

		$id     = random_bytes( 32 );
		$object = self::attestation( self::auth( 0x45, 0, self::attested( $id, self::cose( 'ec' ) ) ) );
		$this->assertSame( $id, WebAuthn::registration( $object, Ceremony::rp_id(), $id )['id'] );
		for ( $i = 0; $i < 4000; $i++ ) {
			$copy = $object;
			for ( $k = random_int( 1, 3 ); $k > 0; $k-- ) {
				$copy[ random_int( 0, strlen( $copy ) - 1 ) ] = chr( random_int( 0, 255 ) );
			}
			$copy = 0 === $i % 3 ? substr( $copy, 0, random_int( 0, strlen( $copy ) ) ) : $copy;
			try {
				$this->assertSame( $id, WebAuthn::registration( $copy, Ceremony::rp_id(), $id )['id'] );
			} catch ( Refused $e ) {
				$this->assertNotSame( '', $e->reason );
			}
			try {
				Cbor::decode( random_bytes( random_int( 1, 40 ) ) );
			} catch ( Refused $e ) {
				$this->assertStringStartsWith( 'cbor_', $e->reason );
			}
		}
	}

	public function test_malformed_requests_are_refused_without_an_error(): void {
		$user = self::user();
		$id   = $this->enrol( $user );
		$good = $this->sign( $user, $id );
		$bad  = [ [] ];
		foreach ( array_keys( $good ) as $key ) {
			foreach ( [ [ 'x' ], null, 7, true, "AAAA\0", str_repeat( 'A', 70000 ), '====' ] as $value ) {
				$bad[] = [ $key => $value ] + $good;
			}
		}
		foreach ( [ '', '[]', '{}', 'null', '"x"', '{"type":["webauthn.get"]}', str_repeat( '[', 50 ), "\xff\xfe", '{"type":"webauthn.get","origin":"' . Ceremony::origin() . '","challenge":["x"]}', '{"type":"webauthn.get","origin":["' . Ceremony::origin() . '"],"challenge":"x"}' ] as $json ) {
			$bad[] = [ 'client' => WebAuthn::pack( $json ) ] + $good;
		}
		foreach ( $bad as $i => $in ) {
			$this->assertInstanceOf( WP_Error::class, Ceremony::login( $this->browser, $in ), (string) $i );
			\Alastor\Login\Store::unlock( [ 'ip' => $this->ip ] );
		}
		$this->assertInstanceOf( WP_User::class, Ceremony::login( $this->browser, $good ), 'None of them used the challenge up.' );
	}

	/** The answer to "sign in" cannot be handed in as a new passkey, and a login challenge without a browser value is worthless. */
	public function test_ceremonies_cannot_be_mixed(): void {
		$user    = self::user();
		$id      = $this->enrol( $user );
		$options = Ceremony::register_options( $user, 'session' );
		$raw     = WebAuthn::unpack( $options['challenge'], 64, 'x' );
		$new     = random_bytes( 32 );
		$in      = $this->answer( $options, $new );
		$this->assertInstanceOf( WP_Error::class, Ceremony::register( $user, 'session', [ 'client' => WebAuthn::pack( self::client( 'webauthn.get', $raw ) ) ] + $in ) );
		$this->assertSame( 'type', $this->reason() );
		foreach ( [ 'webauthn.create', 'payment.get', 'WEBAUTHN.GET', '' ] as $type ) {
			$this->assertInstanceOf( WP_Error::class, Ceremony::login( $this->browser, $this->sign( $user, $id, [ 'type' => $type ] ) ) );
			$this->assertSame( 'type', $this->reason() );
			\Alastor\Login\Store::unlock( [ 'ip' => $this->ip ] );
		}
		$this->assertInstanceOf( WP_Error::class, Ceremony::login( '', $this->sign( $user, $id ) ), 'A request without the cookie.' );
		foreach ( [ 'http://localhost.example.org', 'https://localhost', 'http://localhost:8499', 'HTTP://LOCALHOST', 'null', 'http://sub.localhost' ] as $origin ) {
			$this->assertInstanceOf( WP_Error::class, Ceremony::login( $this->browser, $this->sign( $user, $id, [ 'client' => [ 'origin' => $origin ] ] ) ) );
			$this->assertSame( 'origin', $this->reason(), $origin );
			\Alastor\Login\Store::unlock( [ 'ip' => $this->ip ] );
		}
	}

	public function test_a_password_with_quotes_can_be_confirmed(): void {
		$user = self::user();
		// The profile form of WordPress hands the password over with slashes, and the login form compares it the same way.
		wp_set_password( wp_slash( 'it\'s "quoted" 42' ), $user->ID );
		$this->as_browser( $user, function () use ( $user ): void {
			$this->assertSame( 403, $this->call( 'POST', '/passkeys/mine/options', [ 'password' => 'its quoted 42' ] )->get_status() );
			$this->assertSame( 200, $this->call( 'POST', '/passkeys/mine/options', [ 'password' => 'it\'s "quoted" 42' ] )->get_status() );
		} );
	}

	/** Runs code as a user with a real browser session. */
	private function as_browser( \WP_User $user, callable $do ): void {
		wp_set_current_user( $user->ID );
		$token                       = WP_Session_Tokens::get_instance( $user->ID )->create( time() + 600 );
		$_COOKIE[ LOGGED_IN_COOKIE ] = wp_generate_auth_cookie( $user->ID, time() + 600, 'logged_in', $token );
		try {
			$do();
		} finally {
			unset( $_COOKIE[ LOGGED_IN_COOKIE ] );
		}
	}

	public function test_every_own_route_refuses_a_missing_or_foreign_nonce(): void {
		$user  = self::user();
		$other = self::user();
		$this->enrol( $user );
		$id = Store::of( $user->ID )[0]['id'];
		wp_set_current_user( $other->ID );
		$foreign = wp_create_nonce( 'wp_rest' );
		$this->as_browser( $user, function () use ( $id, $foreign ): void {
			foreach ( [ [ 'GET', '' ], [ 'POST', '' ], [ 'POST', '/options' ], [ 'DELETE', "/$id" ] ] as [ $method, $path ] ) {
				foreach ( [ null, '', 'x', $foreign ] as $nonce ) {
					$q = new WP_REST_Request( $method, '/alastor/v1/passkeys/mine' . $path );
					$q->set_body_params( [ 'password' => self::PASS, 'id' => 'a', 'client' => 'a', 'attestation' => 'a' ] );
					if ( null !== $nonce ) {
						$q->set_header( 'X-WP-Nonce', $nonce );
					}
					$this->assertSame( 403, rest_do_request( $q )->get_status(), "$method $path" );
				}
			}
			foreach ( [ [ 'GET', '/passkeys' ], [ 'GET', '/passkeys/state' ], [ 'POST', "/passkeys/$id/remove/preview" ], [ 'POST', "/passkeys/$id/remove" ] ] as [ $method, $path ] ) {
				$this->assertSame( 403, $this->call( $method, $path, [ 'token' => 'x' ] )->get_status(), "$method $path" );
			}
		} );
		$this->assertCount( 1, Store::of( $user->ID ) );
	}

	public function test_search_and_order_of_the_list_cannot_change_the_query(): void {
		global $wpdb;
		$user = self::user();
		$this->enrol( $user );
		foreach ( [ "' OR 1=1 -- ", '%', '_', "\\' UNION SELECT user_pass FROM {$wpdb->users} -- " ] as $text ) {
			$this->assertSame( 0, Store::query( [ 'search' => $text ] )['total'], $text );
			$this->assertIsArray( Store::query( [ 'orderby' => $text, 'order' => $text, 'page' => -5, 'per_page' => 100000 ] )['items'] );
			$this->assertSame( '', $wpdb->last_error );
		}
		$this->assertSame( 1, Store::query( [ 'search' => $user->user_login ] )['total'] );
	}

	public function test_one_network_cannot_open_challenges_without_end(): void {
		$_SERVER['REMOTE_ADDR'] = '2001:db8:7:7::1';
		$last = null;
		try {
			for ( $i = 1; $i < 62; $i++ ) {
				$_SERVER['REMOTE_ADDR'] = '2001:db8:7:7::' . dechex( $i );
				$last                   = Ceremony::login_options( $this->browser );
			}
			$this->assertSame( 'alastor_passkey_busy', $last->get_error_code() );
			$_SERVER['REMOTE_ADDR'] = '2001:db8:7:8::1';
			$this->assertIsArray( Ceremony::login_options( $this->browser ) );
		} finally {
			global $wpdb;
			$wpdb->query( 'DELETE FROM ' . Db::table( 'passkey_challenges' ) . " WHERE ip LIKE '2001:db8:7:%'" );
		}
	}

	public function test_lockdown_and_country_rules_hold(): void {
		global $wpdb;
		$user = self::user();
		$id   = $this->enrol( $user );
		if ( class_exists( \Alastor\Incident\Lockdown::class ) ) {
			$on   = static fn() => [ 'on' => true, 'at' => time(), 'until' => 0, 'by' => 0, 'allowed' => [], 'signed_out' => 0, 'firewall' => '' ];
			$gate = [ \Alastor\Incident\Lockdown::class, 'authenticate' ];
			add_filter( 'pre_option_alastor_lockdown', $on );
			add_filter( 'authenticate', $gate, 9999 );
			$this->assertSame( 'alastor_lockdown', Ceremony::login( $this->browser, $this->sign( $user, $id ) )->get_error_code() );
			remove_filter( 'pre_option_alastor_lockdown', $on );
			remove_filter( 'authenticate', $gate, 9999 );
			\Alastor\Login\Store::unlock( [ 'ip' => $this->ip ] );
		}
		if ( class_exists( \Alastor\Geo\Guard::class ) ) {
			$_SERVER['REMOTE_ADDR'] = '9.9.9.77'; // Test addresses are never refused by country, so this needs a public one.
			$action = 'block';
			$rule   = static function ( array $found, string $ip, array $areas ) use ( &$action ): array {
				return in_array( 'login', $areas, true ) ? [ [ 'kind' => 'country', 'source' => 'country', 'area' => 'login', 'action' => $action, 'enforce' => true, 'country' => 'AQ', 'label' => 'Test', 'credit' => null ] ] : $found;
			};
			add_filter( 'alastor_geo_matches', $rule, 99, 3 );
			try {
				$this->assertSame( 'alastor_geo_blocked', Ceremony::login( $this->browser, $this->sign( $user, $id ) )->get_error_code() );
				\Alastor\Login\Store::unlock( [ 'ip' => '9.9.9.77' ] );
				$action = 'challenge';
				$mails  = count( $GLOBALS['alastor_test_mail'] ?? [] );
				$this->assertInstanceOf( WP_User::class, Ceremony::login( $this->browser, $this->sign( $user, $id ) ), 'The device has checked the person, so no code is sent.' );
				$this->assertCount( $mails, $GLOBALS['alastor_test_mail'] ?? [] );
				$this->assertSame( 'alastor_geo_wait', wp_authenticate( $user->user_login, self::PASS )->get_error_code(), 'The password still needs the code.' );
			} finally {
				remove_filter( 'alastor_geo_matches', $rule, 99 );
				foreach ( [ 'login_log', 'passkey_challenges' ] as $table ) {
					$wpdb->delete( Db::table( $table ), [ 'ip' => '9.9.9.77' ] );
				}
				$wpdb->delete( Db::table( 'login_locks' ), [ 'subject' => '9.9.9.77' ] );
				$_SERVER['REMOTE_ADDR'] = $this->ip;
			}
		}
	}

	public function test_a_new_account_does_not_inherit_a_passkey(): void {
		$user = self::user();
		$id   = $this->enrol( $user );
		$in   = $this->sign( $user, $id );
		// As if the account was deleted while ALASTOR was off and its number was given to somebody else.
		delete_user_meta( $user->ID, '_alastor_passkey_handle' );
		$this->assertInstanceOf( WP_Error::class, Ceremony::login( $this->browser, $in ) );
		$this->assertSame( 'user_handle', $this->reason() );
		Store::handle( $user->ID, true );
		$this->assertInstanceOf( WP_Error::class, Ceremony::login( $this->browser, $this->sign( $user, $id, [ 'handle' => $in['handle'] ] ) ) );
	}

	public function test_the_finding_action_removes_only_this_users_passkeys(): void {
		$user  = self::user();
		$other = self::user();
		$this->enrol( $user, 'ec', 9 );
		$this->enrol( $user );
		$this->enrol( $other );
		$finding = \Alastor\Core\Findings::upsert( [ 'module' => 'passkeys', 'type' => 'passkey_counter', 'rule_id' => 'passkeys.counter', 'rule_version' => '1', 'title' => 'Test', 'severity' => 'high', 'confidence' => 'medium', 'method' => 'behaviour', 'object_type' => 'user', 'object' => $user->user_login, 'evidence' => [ 'user_id' => $user->ID ] ] );
		wp_set_current_user( $other->ID );
		$this->assertSame( 403, $this->call( 'POST', "/findings/$finding/actions/passkeys_remove/preview" )->get_status() );
		wp_set_current_user( get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		$shown = $this->call( 'POST', "/findings/$finding/actions/passkeys_remove/preview" );
		$this->assertSame( 200, $shown->get_status() );
		$this->assertCount( 2, $shown->get_data()['preview']['changes'] );
		$this->assertCount( 2, Store::of( $user->ID ), 'A preview changes nothing.' );
		$this->assertSame( 200, $this->call( 'POST', "/findings/$finding/actions/passkeys_remove", [ 'token' => $shown->get_data()['token'] ] )->get_status() );
		$this->assertSame( [], Store::of( $user->ID ) );
		$this->assertCount( 1, Store::of( $other->ID ) );
	}
}
