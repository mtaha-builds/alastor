<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 *
 * The start before WordPress. The samples are those of FirewallTest, put together at run time and never sent anywhere.
 */

use Alastor\Core\Budget;
use Alastor\Core\Db;
use Alastor\Core\Plugin;
use Alastor\Core\Settings;
use Alastor\Firewall\Bans;
use Alastor\Firewall\Config;
use Alastor\Firewall\Early;
use Alastor\Firewall\EarlyCheck;
use Alastor\Firewall\Engine;
use Alastor\Firewall\Lists;
use Alastor\Firewall\Request;
use Alastor\Persistence\ServerFiles;
use Alastor\Scanner\ScanJob;
use PHPUnit\Framework\Attributes\DataProviderExternal;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/FirewallTest.php';

final class EarlyTest extends TestCase {

	private const IP      = '8.8.4.78';
	private const OPTIONS = [ 'alastor_fw_exceptions', 'alastor_fw_lists', 'alastor_fw_index', 'alastor_fw_lockdown', 'alastor_owner_ips' ];
	private const STATE   = [ 'state' => 'on', 'method' => 'value', 'scope' => 'all', 'ttl' => 0, 'until' => 0, 'dir' => 'wp-content/alastor-early-00000000000000aa', 'token' => 'token', 'root' => '' ];

	private array $saved = [];
	private array $settings;
	private array $general;
	private array $files = [];

	protected function setUp(): void {
		if ( 'off' !== Early::report()['state'] ) {
			$this->markTestSkipped( 'The start before WordPress is in use on this site.' );
		}
		foreach ( [ '.htaccess', '.user.ini', Early::FILE ] as $name ) {
			$this->files[ $name ] = is_file( ABSPATH . $name ) ? file_get_contents( ABSPATH . $name ) : null;
		}
		foreach ( self::OPTIONS as $name ) {
			$this->saved[ $name ] = get_option( $name, null );
			delete_option( $name );
		}
		$this->settings = Settings::section( 'firewall' );
		$this->general  = Settings::section( 'general' );
		Settings::reset( 'firewall' );
		Settings::update( 'firewall', [ 'mode' => 'block' ] );
	}

	protected function tearDown(): void {
		if ( ! $this->files ) {
			return;
		}
		if ( 'off' !== Early::report()['state'] ) {
			Early::stop( 'test' );
		}
		foreach ( $this->files as $name => $text ) {
			if ( null === $text ) {
				is_file( ABSPATH . $name ) && unlink( ABSPATH . $name );
			} elseif ( file_get_contents( ABSPATH . $name ) !== $text ) {
				file_put_contents( ABSPATH . $name, $text );
			}
		}
		foreach ( $this->saved as $name => $value ) {
			null === $value ? delete_option( $name ) : update_option( $name, $value );
		}
		Settings::update( 'firewall', $this->settings );
		Settings::update( 'general', $this->general );
		Bans::lift( self::IP );
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'fw_events' ) . ' WHERE ip = %s', self::IP ) );
		wp_set_current_user( 0 );
	}

	private static function data(): array {
		return [ 'home' => '' ] + Early::data( self::STATE );
	}

	/** The request of a test in the form the early check uses. */
	private static function input( array $q ): array {
		$q['uri'] = $q['uri'] ?? '/';
		if ( ! isset( $q['query'] ) ) {
			parse_str( (string) ( explode( '?', $q['uri'], 2 )[1] ?? '' ), $q['query'] );
		}
		$q['headers'] = array_change_key_case( $q['headers'] ?? [] );
		return $q + [ 'ip' => self::IP, 'method' => 'GET', 'type' => $q['headers']['content-type'] ?? '' ];
	}

	/** @return array{0:array,1:array} What the early check and what the normal firewall says. */
	private static function both( array $q, ?array $data = null ): array {
		$early  = EarlyCheck::verdict( $data ?? self::data(), self::input( $q ) );
		$normal = Engine::decide( Engine::inspect( Request::make( $q + [ 'ip' => self::IP ] ) ), Config::mode() );
		$short  = static function ( array $v ): array {
			$ids = array_values( array_filter( array_column( $v['matches'], 'id' ), static fn( $id ) => str_starts_with( $id, 'AL-FW-' ) && 'AL-FW-PART' !== $id ) );
			sort( $ids );
			return [ $v['action'], $v['score'], $ids ];
		};
		return [ $short( $early ), $short( $normal ) ];
	}

	/* --------------------------------------------- the same result as the normal firewall */

	#[DataProviderExternal( FirewallTest::class, 'attacks' )]
	public function test_attacks_are_recognised_as_by_the_normal_firewall( array $request, string $rule ): void {
		[ $early, $normal ] = self::both( $request );
		$this->assertSame( $normal, $early );
		$this->assertSame( 'blocked', $early[0] );
		unset( $rule );
	}

	#[DataProviderExternal( FirewallTest::class, 'normal' )]
	public function test_normal_requests_pass( array $request ): void {
		$this->assertSame( 'allowed', self::both( $request )[0][0] );
	}

	#[DataProviderExternal( FirewallTest::class, 'quotes' )]
	public function test_quoted_code_is_treated_the_same( array $request ): void {
		[ $early, $normal ] = self::both( $request );
		$this->assertSame( $normal, $early );
		$this->assertNotSame( 'blocked', $early[0] );
	}

	#[DataProviderExternal( FirewallTest::class, 'attacks_in_sentences' )]
	public function test_attacks_in_sentences_are_treated_the_same( array $request ): void {
		[ $early, $normal ] = self::both( $request );
		$this->assertSame( $normal, $early );
		$this->assertSame( 'blocked', $early[0] );
	}

	/** Size limits are smaller here, so it may see less than the normal firewall, but never more. */
	#[DataProviderExternal( FirewallTest::class, 'hidden' )]
	public function test_it_never_refuses_more_than_the_normal_firewall( array $request ): void {
		$start              = microtime( true );
		[ $early, $normal ] = self::both( $request );
		$this->assertSame( [], array_diff( $early[2], $normal[2] ) );
		$this->assertLessThan( 4.0, microtime( true ) - $start );
	}

	public function test_modes_exceptions_and_passwords(): void {
		$bad = [ 'uri' => '/form/?id=1+union+select+1,2' ];
		foreach ( [ [ 'mode' => 'monitor' ], [ 'mode' => 'block', 'rule_modes' => [ 'AL-FW-SQL-001' => 'monitor' ] ], [ 'rule_modes' => [ 'AL-FW-SQL-001' => 'off' ] ] ] as $settings ) {
			Settings::update( 'firewall', $settings );
			[ $early, $normal ] = self::both( $bad );
			$this->assertSame( $normal, $early );
			$this->assertNotSame( 'blocked', $early[0] );
		}
		Settings::update( 'firewall', [ 'mode' => 'block', 'rule_modes' => [ 'AL-FW-SQL-001' => 'block' ] ] );
		$this->assertSame( 'blocked', self::both( FirewallTest::quotes()['union'][0] )[0][0], 'The own choice of the owner wins over the milder treatment of quotes.' );
		Settings::update( 'firewall', [ 'rule_modes' => [] ] );
		$row  = static fn( string $path, string $field, ?int $until ) => [ [ 'id' => 1, 'rule_id' => 'AL-FW-SQL-001', 'path' => $path, 'field' => $field, 'note' => '', 'created_at' => 1, 'created_by' => 0, 'expires_at' => $until ] ];
		$want = [ [ '/form/', 'id', null, 'allowed' ], [ '/fo*', '', null, 'allowed' ], [ '/form/', 'other', null, 'blocked' ], [ '/x/', 'id', null, 'blocked' ], [ '/form/', 'id', time() - 5, 'blocked' ] ];
		foreach ( $want as [ $path, $field, $until, $action ] ) {
			Config::save_rows( 'exceptions', $row( $path, $field, $until ) );
			[ $early, $normal ] = self::both( $bad );
			$this->assertSame( $normal, $early );
			$this->assertSame( $action, $early[0] );
		}
		$odd = [ [ 'pwd' => "x' or '1'='1" ], [ 'account' => [ 'password' => '../../../etc/passwd' ] ], [ 'user' => [ 'login' => 'anna', 'pass' => "' union select 1,2--" ] ] ];
		foreach ( $odd as $body ) {
			$this->assertSame( 'allowed', self::both( [ 'method' => 'POST', 'body' => $body ] )[0][0] );
		}
	}

	public function test_address_lists_bans_and_the_address_of_the_owner(): void {
		Lists::add( 'block', '198.51.100.0/22', '', 0 );
		Lists::add( 'block', '2001:db8:1::/48', '', 0 );
		Lists::add( 'allow', '198.51.100.7', '', 1 );
		Bans::add( self::IP, 'test', 600, '', 'manual' );
		$data = self::data();
		$ask  = static function ( string $ip, string $uri = '/' ) use ( &$data ): array {
			return EarlyCheck::verdict( $data, self::input( [ 'ip' => $ip, 'uri' => $uri ] ) );
		};
		foreach ( [ '198.51.103.255', '198.51.104.0', '198.51.100.7', '2001:db8:1:ffff::1', '2001:db8:2::1', '1.2.3.4', '' ] as $ip ) {
			$this->assertSame( [ 'block' => 'blocked', 'allow' => 'allowed', '' => 'allowed' ][ Lists::find( $ip ) ], $ask( $ip )['action'], $ip );
		}
		$this->assertSame( 'AL-FW-BAN', $ask( self::IP )['matches'][0]['id'] );
		$this->assertSame( 'allowed', $ask( '198.51.100.7', '/?id=1+union+select+1,2' )['action'] );
		$data['owners'] = [ self::IP => time() + 60 ];
		$this->assertSame( 'allowed', $ask( self::IP )['action'], 'A ban does not lock the owner out.' );
		$this->assertSame( 'monitored', $ask( self::IP, '/?id=1+union+select+1,2' )['action'] );
		$data['bans'] = [ self::IP => time() - 1 ];
		$data['owners'] = [];
		$this->assertSame( 'allowed', $ask( self::IP )['action'], 'A ban ends by itself.' );
	}

	public function test_address_behind_a_proxy(): void {
		$client = new ReflectionMethod( EarlyCheck::class, 'client' );
		$old    = $_SERVER;
		Settings::update( 'general', [ 'trusted_proxies' => [ '10.0.0.0/8', '2001:db8::/32' ], 'proxy_header' => 'X-Forwarded-For' ] );
		$data = self::data();
		foreach ( [ [ '10.1.2.3', '1.1.1.1, 9.9.9.9' ], [ '10.1.2.3', '9.9.9.9, 10.4.4.4' ], [ '10.1.2.3', 'bad, 10.4.4.4' ], [ '8.8.8.8', '9.9.9.9' ], [ '2001:db8::5', '[2001:4860::1]:443' ], [ '10.1.2.3', '' ], [ '::ffff:10.1.2.3', '::ffff:9.9.9.9' ] ] as [ $remote, $header ] ) {
			$_SERVER['REMOTE_ADDR']          = $remote;
			$_SERVER['HTTP_X_FORWARDED_FOR'] = $header;
			$this->assertSame( \Alastor\Core\Ip::client(), $client->invoke( null, $data ), "$remote <- $header" );
		}
		$_SERVER = $old;
	}

	public function test_requests_that_only_wordpress_can_judge_are_left_to_it(): void {
		$this->assertFalse( EarlyCheck::wait( [], [ 's' => 'x' ], [ '_ga' => '1' ] ) );
		$this->assertTrue( EarlyCheck::wait( [ 'HTTP_AUTHORIZATION' => 'Basic x' ], [], [] ) );
		$this->assertTrue( EarlyCheck::wait( [ 'HTTP_X_ALASTOR_CHECK' => '1' ], [], [] ) );
		$this->assertTrue( EarlyCheck::wait( [], [ 'alastor_recovery' => 'x' ], [] ) );
		$this->assertTrue( EarlyCheck::wait( [], [], [ 'wordpress_logged_in_' . md5( 'x' ) => 'x' ] ) );
	}

	/** For files that are opened directly: a made-up cookie must not switch the check off. */
	public function test_only_a_real_sign_in_counts_as_one(): void {
		$user  = (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0];
		$store = WP_Session_Tokens::get_instance( $user );
		$token = $store->create( time() + 600 );
		$data  = self::data();
		$name  = LOGGED_IN_COOKIE;
		$this->assertTrue( EarlyCheck::known( $data, [ $name => "x|1|$token|y" ] ) );
		foreach ( [ [ $name => 'x' ], [ $name => 'x|1|' . hash( 'sha256', $token ) . '|y' ], [ $name => [ '', '', $token ] ], [ $name => 'x|1||y' ], [ 'alastor_recovery' => '1' ], [ 'wordpress_logged_in_' . md5( 'x' ) => "x|1|$token|y" ], [] ] as $cookies ) {
			$this->assertFalse( EarlyCheck::known( $data, $cookies ) );
		}
		$this->assertStringNotContainsString( $token, (string) wp_json_encode( $data ), 'Only the fingerprint is kept.' );
		$store->destroy( $token );
		$this->assertFalse( EarlyCheck::known( self::data(), [ $name => "x|1|$token|y" ] ) );
		$other = static fn() => 'Other_Session_Tokens';
		add_filter( 'session_token_manager', $other );
		$this->assertTrue( EarlyCheck::known( self::data(), [ $name => 'x' ] ), 'Sign-ins kept elsewhere: nobody is refused by mistake.' );
		remove_filter( 'session_token_manager', $other );
	}

	public function test_a_request_that_is_too_large_leaves_a_note(): void {
		$query = array_fill_keys( array_map( static fn( $i ) => "a$i", range( 1, 2100 ) ), 'x' );
		$out   = EarlyCheck::verdict( self::data(), self::input( [ 'query' => $query ] ) );
		$this->assertSame( [ 'noted', 0, true, 'AL-FW-PART' ], [ $out['action'], $out['score'], $out['partial'], $out['matches'][0]['id'] ] );
	}

	/* ----------------------------------------------------- files */

	/** The state lies in the database. Whoever can write there must not get code into a file or hide a program with it. */
	public function test_values_from_the_database_are_not_trusted(): void {
		$root = rtrim( str_replace( '\\', '/', realpath( ABSPATH ) ), '/' );
		$good = [ 'root' => $root, 'seen' => $root ] + self::STATE;
		$read = new ReflectionMethod( Early::class, 'saved' );
		update_option( 'alastor_fw_early', $good );
		$this->assertSame( 'on', $read->invoke( null )['state'] );
		foreach ( [ [ 'dir' => "x'; phpinfo(); '/alastor-early-00000000000000aa" ], [ 'dir' => '../alastor-early-00000000000000aa' ], [ 'dir' => "wp-content/alastor-early-00000000000000aa\n" ], [ 'dir' => [] ], [ 'seen' => "/a/*'\">\nphp_value x y" ], [ 'method' => 'other' ], [ 'state' => 'x' ], [ 'until' => 'x' ] ] as $bad ) {
			update_option( 'alastor_fw_early', $bad + $good );
			$this->assertSame( [ 'state' => 'off' ], $read->invoke( null ), (string) wp_json_encode( $bad ) );
		}
		$foreign = '<' . '?php // somebody else';
		file_put_contents( ABSPATH . Early::FILE, $foreign );
		update_option( 'alastor_fw_early', [ 'file' => hash( 'sha256', $foreign ) ] + $good );
		$this->assertFalse( Early::is_ours( ABSPATH . Early::FILE ), 'A number in the database does not hide a foreign file.' );
		unlink( ABSPATH . Early::FILE );
		delete_option( 'alastor_fw_early' );
	}

	/** PHP was killed in the middle of the test: the lock stays, but nothing may depend on it for ever. */
	public function test_a_lock_that_was_left_behind_ends(): void {
		$root = rtrim( str_replace( '\\', '/', realpath( ABSPATH ) ), '/' );
		update_option( 'alastor_fw_early', [ 'state' => 'trial', 'until' => time() - 1, 'root' => $root ] + self::STATE );
		update_option( 'alastor_fw_early_lock', (string) ( time() + 60 ), false );
		Early::tend();
		$this->assertSame( 'trial', get_option( 'alastor_fw_early' )['state'], 'A test is running.' );
		update_option( 'alastor_fw_early_lock', (string) ( time() - 1 ), false );
		Early::tend();
		$this->assertSame( 'off', Early::report()['state'] );
		wp_mkdir_p( ABSPATH . 'alastor-try-00000000000000aa/sub' );
		Early::leftover();
		$this->assertDirectoryDoesNotExist( ABSPATH . 'alastor-try-00000000000000aa' );
		delete_option( 'alastor_fw_early_lock' );
	}

	/** The host changes from plain CGI to FastCGI, which remembers the setting: the start file must stay for a while. */
	public function test_when_php_begins_to_remember_settings_the_start_goes_slowly(): void {
		$root = rtrim( str_replace( '\\', '/', realpath( ABSPATH ) ), '/' );
		$s    = [ 'method' => 'env', 'root' => $root ] + self::STATE;
		$text = ( new ReflectionMethod( Early::class, 'start_text' ) )->invoke( null, $s );
		file_put_contents( ABSPATH . Early::FILE, $text );
		update_option( 'alastor_fw_early', [ 'file' => hash( 'sha256', $text ) ] + $s );
		$_SERVER['FCGI_ROLE'] = 'RESPONDER';
		try {
			Early::tend();
		} finally {
			unset( $_SERVER['FCGI_ROLE'] );
		}
		$this->assertSame( 'leaving', Early::report()['state'] );
		$this->assertFileExists( ABSPATH . Early::FILE );
		update_option( 'alastor_fw_early', [ 'until' => time() - 1 ] + get_option( 'alastor_fw_early' ) );
		Early::tend();
		$this->assertFileDoesNotExist( ABSPATH . Early::FILE );
		$this->assertSame( 'off', Early::report()['state'] );
	}

	/** Nothing may be loaded unconditionally, in any variant. */
	public function test_the_lines_depend_on_the_start_file(): void {
		$blocks = new ReflectionMethod( Early::class, 'blocks' );
		foreach ( [ 'value', 'env', 'redirect' ] as $method ) {
			$made = $blocks->invoke( null, $method, '/srv/a' );
			$this->assertMatchesRegularExpression( '~<IfVersion >= 2\.4\.34>\n<IfFile "[^"]+/alastor-start\.php">\n<If "%\{REQUEST_FILENAME\} -strmatch \'/srv/a/\*\'">\n<IfModule [^>]+>\n(?:php_value auto_prepend_file|SetEnv ALASTOR_START) "[^"]+/alastor-start\.php"\n</IfModule>\n</If>\n</IfFile>\n</IfVersion>~', $made['.htaccess'] );
			if ( 'value' === $method ) {
				$this->assertArrayNotHasKey( '.user.ini', $made );
				continue;
			}
			$this->assertSame( [ '.user.ini', '.htaccess' ], array_keys( $made ) );
			$this->assertSame( '', self::ini( $made['.user.ini'], [] ), 'Empty without the variable.' );
			$this->assertSame( '/a/b.php', self::ini( $made['.user.ini'], [ ( 'env' === $method ? '' : 'REDIRECT_' ) . 'ALASTOR_START' => '/a/b.php' ] ) );
		}
	}

	/** What PHP makes of the lines, in a process of its own: only there the variable is part of the surroundings. */
	private static function ini( string $text, array $env ): string {
		$code = 'echo parse_ini_string( base64_decode( $argv[1] ) )["auto_prepend_file"];';
		$run  = proc_open( [ PHP_BINARY, '-n', '-r', $code, base64_encode( $text ) ], [ 1 => [ 'pipe', 'w' ] ], $pipes, null, $env + getenv() );
		$out  = (string) stream_get_contents( $pipes[1] );
		fclose( $pipes[1] );
		proc_close( $run );
		return $out;
	}

	public function test_taking_the_lines_out_leaves_every_other_byte(): void {
		$block = ( new ReflectionMethod( Early::class, 'blocks' ) )->invoke( null, 'env', '/srv/a' );
		foreach ( [ '', "# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n", "a\r\nb\r\n", 'no line end', "\n\n# x\n" ] as $text ) {
			foreach ( $block as $lines ) {
				$this->assertSame( $text, Early::without( $lines . $text ) );
				$this->assertSame( $text, Early::without( str_replace( "\n", "\r\n", $lines ) . $text ) );
			}
		}
		$half = "# BEGIN ALASTOR EARLY\nOptions -Indexes\n";
		$this->assertSame( $half, Early::without( $half ), 'Without the end line ALASTOR does not guess.' );
		$this->assertSame( $half, Early::without( $half . $block['.htaccess'] ), 'Lines after a broken block are not taken along.' );
		$long = $half . str_repeat( "RewriteRule ^a$ /b [L]\n", 40000 );
		$this->assertSame( $long, Early::without( $long ) );
	}

	public function test_only_own_lines_are_hidden_from_the_other_checks(): void {
		$block = ( new ReflectionMethod( Early::class, 'blocks' ) )->invoke( null, 'value', rtrim( str_replace( '\\', '/', realpath( ABSPATH ) ), '/' ) )['.htaccess'];
		$this->assertStringContainsString( 'auto_prepend_file', Early::hide( $block ), 'Off: nothing is hidden.' );
		update_option( 'alastor_fw_early', self::STATE );
		$hidden = Early::hide( $block . "Options -Indexes\n" );
		$this->assertStringNotContainsString( 'auto_prepend_file', $hidden );
		$this->assertStringEndsWith( "\nOptions -Indexes\n", $hidden );
		$this->assertStringContainsString( 'evil.php', Early::hide( str_replace( 'alastor-start.php"' . "\n</IfModule>", 'evil.php"' . "\n</IfModule>", $block ) ), 'A changed line stays visible.' );
		delete_option( 'alastor_fw_early' );
	}

	public function test_the_start_file_is_harmless_alone(): void {
		$file = dirname( ( new ReflectionClass( Early::class ) )->getFileName() ) . '/loader/alastor-start.php';
		$text = (string) file_get_contents( $file );
		$this->assertStringNotContainsString( 'ABSPATH\',', $text, 'It never defines ABSPATH.' );
		$this->assertStringNotContainsString( "define( 'ABSPATH'", $text . file_get_contents( dirname( $file, 2 ) . '/EarlyCheck.php' ) );
		$this->assertStringContainsString( "\$home = '';", $text );
		$before = get_defined_constants();
		ob_start();
		include $file;
		$this->assertSame( '', ob_get_clean() );
		$this->assertArrayNotHasKey( 'ALASTOR_EARLY', array_diff_key( get_defined_constants(), $before ) );
	}

	public function test_the_data_file_cannot_hold_a_program(): void {
		$dir = ABSPATH . self::STATE['dir'];
		update_option( 'alastor_fw_early', [ 'root' => rtrim( str_replace( '\\', '/', realpath( ABSPATH ) ), '/' ) ] + self::STATE );
		$this->assertTrue( Early::sync() );
		$text = (string) file_get_contents( "$dir/data.php" );
		$this->assertStringStartsWith( EarlyCheck::LINE . "\n", $text );
		$this->assertSame( 1, substr_count( $text, '<' ) );
		$this->assertTrue( Early::is_ours( "$dir/data.php" ) );
		$this->assertStringNotContainsString( DB_NAME . '"', $text );
		$scan = static fn() => array_column( ( new ScanJob() )->check( self::STATE['dir'] . '/data.php', (string) file_get_contents( "$dir/data.php" ), 'x' ), 'rule_id' );
		$this->assertSame( [], $scan(), 'The scanner does not report the rules of ALASTOR as malware.' );
		file_put_contents( "$dir/data.php", "\n<" . '?php echo 1;', FILE_APPEND );
		$this->assertFalse( Early::is_ours( "$dir/data.php" ), 'A changed file is not covered up.' );
		$this->assertNotSame( [], $scan() );
		$this->assertTrue( Early::stop( 'test' ) );
		$this->assertDirectoryDoesNotExist( $dir );
	}

	public function test_what_was_found_moves_into_the_request_list_and_counts_for_a_ban(): void {
		$dir = ABSPATH . self::STATE['dir'];
		Settings::update( 'firewall', [ 'bans' => true ] );
		$after = (int) Config::get( 'ban_after' );
		update_option( 'alastor_fw_early', [ 'root' => rtrim( str_replace( '\\', '/', realpath( ABSPATH ) ), '/' ) ] + self::STATE );
		$this->assertTrue( Early::sync() );
		$keep = new ReflectionMethod( EarlyCheck::class, 'keep' );
		$row  = new ReflectionMethod( EarlyCheck::class, 'row' );
		$in   = self::input( [ 'uri' => '/wp-content/plugins/x/open.php?id=1+union+select+1,2', 'headers' => [ 'User-Agent' => 'Test <b>' ] ] );
		$one  = $row->invoke( null, self::data(), $in, EarlyCheck::verdict( self::data(), $in ) );
		for ( $i = 0; $i < $after; $i++ ) {
			$keep->invoke( null, $dir, $one );
		}
		$this->assertTrue( Early::is_ours( "$dir/found.php" ) );
		$this->assertStringNotContainsString( 'select', (string) file_get_contents( "$dir/found.php" ), 'The suspicious text is not kept.' );
		file_put_contents( "$dir/found.php", "broken\n{\"at\":1}\n", FILE_APPEND );
		$this->assertSame( $after, Early::collect() );
		$this->assertFileDoesNotExist( "$dir/found.php" );
		global $wpdb;
		$saved = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'fw_events' ) . ' WHERE ip = %s', self::IP ), ARRAY_A );
		$this->assertSame( [ 'blocked', 'AL-FW-SQL-001', (string) $after, '/wp-content/plugins/x/open.php' ], [ $saved['action'], $saved['rule_id'], (string) $saved['hits'], $saved['path'] ] );
		$this->assertSame( $one['ref'], $saved['ref'] );
		$this->assertContains( self::IP, array_column( Bans::active( 100 ), 'ip' ) );
		$this->assertTrue( Early::stop( 'test' ) );
	}

	/* ---------------------------------------------- when it is not possible */

	public function test_clear_refusals_and_nothing_is_changed(): void {
		$root = ABSPATH;
		Settings::update( 'firewall', [ 'mode' => 'off' ] );
		$this->assertStringContainsString( 'off', Early::refusal() );
		$this->assertWPError( Early::start() );
		Settings::update( 'firewall', [ 'mode' => 'block' ] );
		if ( '' !== Early::refusal() ) {
			$this->markTestSkipped( Early::refusal() );
		}
		file_put_contents( $root . Early::FILE, '<' . '?php // somebody else' );
		$this->assertStringContainsString( 'alastor-start.php', Early::refusal() );
		$this->assertWPError( Early::start() );
		$this->assertTrue( Early::stop( 'test' ) );
		$this->assertFileExists( $root . Early::FILE, 'A foreign file is never deleted.' );
		unlink( $root . Early::FILE );
		file_put_contents( $root . '.user.ini', "; auto_prepend_file = x\n" . $this->files['.user.ini'] );
		$this->assertSame( '', Early::refusal(), 'A comment does not count.' );
		file_put_contents( $root . '.user.ini', "auto_prepend_file =\n" );
		$this->assertStringContainsString( '.user.ini', Early::refusal() );
		$this->assertSame( [], glob( $root . 'alastor-try-*' ) );
	}

	public function test_leftovers_go_but_foreign_files_stay(): void {
		$start = ( new ReflectionMethod( Early::class, 'start_text' ) )->invoke( null, [ 'dir' => 'wp-content/alastor-early-ffffffffffffffff' ] );
		$block = ( new ReflectionMethod( Early::class, 'blocks' ) )->invoke( null, 'value', '/old/place', '/old/place/alastor-start.php' )['.htaccess'];
		file_put_contents( ABSPATH . Early::FILE, $start );
		file_put_contents( ABSPATH . '.htaccess', $block . $this->files['.htaccess'] );
		Early::leftover();
		$this->assertFileDoesNotExist( ABSPATH . Early::FILE );
		$this->assertSame( (string) $this->files['.htaccess'], is_file( ABSPATH . '.htaccess' ) ? file_get_contents( ABSPATH . '.htaccess' ) : '' );
	}

	public function test_a_request_that_writes_while_it_is_switched_off_leaves_nothing(): void {
		global $wpdb;
		$dir = ABSPATH . self::STATE['dir'];
		update_option( 'alastor_fw_early', [ 'root' => rtrim( str_replace( '\\', '/', realpath( ABSPATH ) ), '/' ) ] + self::STATE );
		$wpdb->delete( $wpdb->options, [ 'option_name' => 'alastor_fw_early' ] ); // Another request; this one still has the old value.
		$this->assertFalse( Early::sync() );
		$this->assertDirectoryDoesNotExist( $dir, 'It holds addresses of administrators.' );
		wp_cache_flush();
		$this->assertSame( 'off', Early::report()['state'] );
		wp_mkdir_p( $dir );
		file_put_contents( "$dir/data.php", EarlyCheck::LINE . "\n{}" );
		Early::leftover();
		$this->assertDirectoryDoesNotExist( $dir, 'A folder from an old copy goes too.' );
	}

	/* ----------------------------------------------------- the whole way, over HTTP */

	public function test_trial_run_ends_by_itself(): void {
		$done = Early::start();
		if ( is_wp_error( $done ) ) {
			$this->assertSame( 'off', Early::report()['state'] );
			$this->assertSame( $this->files['.htaccess'], is_file( ABSPATH . '.htaccess' ) ? file_get_contents( ABSPATH . '.htaccess' ) : null );
			$this->markTestSkipped( $done->get_error_message() );
		}
		$state = Early::report();
		$this->assertSame( [ 'trial', '' ], [ $state['state'], $state['fault'] ] );
		$this->assertGreaterThan( time() + 800, $state['until'] );
		$this->assertNotFalse( wp_next_scheduled( Early::HOOK ) );
		$this->assertWPError( Early::start(), 'Not twice.' );
		$this->assertTrue( Early::is_ours( ABSPATH . Early::FILE ) );

		$items = array_filter( ( new ServerFiles() )->scan( [], new Budget( 10 ) )['items'], static fn( $i ) => str_contains( (string) wp_json_encode( $i['signals'] ?? [] ), 'prepend' ) );
		$this->assertSame( [], array_values( $items ), 'ALASTOR does not report itself.' );
		$this->assertCount( 2, array_filter( Plugin::module( 'firewall' )->privacy(), static fn( $r ) => str_contains( $r['stored'], 'wp-content' ) ) );

		$saved          = get_option( 'alastor_fw_early' );
		$saved['until'] = time() - 1;
		update_option( 'alastor_fw_early', $saved );
		Early::tend();
		$this->assertSame( 'off', Early::report()['state'] );
		$this->assertFileDoesNotExist( ABSPATH . Early::FILE );
		$this->assertDirectoryDoesNotExist( ABSPATH . $saved['dir'] );
		$this->assertSame( $this->files['.htaccess'], file_get_contents( ABSPATH . '.htaccess' ) );
		$this->assertFalse( wp_next_scheduled( Early::HOOK ) );
		$this->assertCount( 0, array_filter( Plugin::module( 'firewall' )->privacy(), static fn( $r ) => str_contains( $r['stored'], 'wp-content' ) ) );
	}

	public function test_only_an_administrator_and_only_with_a_confirmation(): void {
		$ask = static function ( string $method, string $path, array $args = [] ): WP_REST_Response {
			$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
			$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
			$q->set_body_params( $args );
			return rest_do_request( $q );
		};
		foreach ( [ [ 'GET', '/firewall/early' ], [ 'POST', '/firewall/early' ], [ 'POST', '/firewall/early/keep' ], [ 'POST', '/firewall/early/preview' ] ] as [ $method, $path ] ) {
			$this->assertContains( $ask( $method, $path, [ 'on' => true, 'token' => str_repeat( 'a', 32 ) ] )->get_status(), [ 401, 403 ], $path );
		}
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		$this->assertSame( 'off', $ask( 'GET', '/firewall/early' )->get_data()['state'] );
		$this->assertGreaterThanOrEqual( 400, $ask( 'POST', '/firewall/early', [ 'on' => true ] )->get_status(), 'Not without the preview.' );
		$this->assertSame( 409, $ask( 'POST', '/firewall/early/keep' )->get_status() );
		$this->assertSame( 'off', Early::report()['state'] );
	}

	private function assertWPError( mixed $value, string $text = '' ): void {
		$this->assertInstanceOf( WP_Error::class, $value, $text );
	}
}
