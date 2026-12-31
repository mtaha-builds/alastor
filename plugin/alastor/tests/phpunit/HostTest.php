<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 *
 * Owners and rights of files are simulated, because the test server has no such host. PHP is user 1000,
 * the host is user 0, and WordPress is a link into /wordpress, a folder PHP cannot write to.
 */

use Alastor\Core\Budget;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Host;
use Alastor\Core\Ip;
use Alastor\Core\Paths;
use Alastor\Core\Settings;
use Alastor\Core\VaultCheck;
use Alastor\Persistence\Store;
use Alastor\Persistence\Surfaces;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UndoesEverything.php';

final class HostTest extends TestCase {

	use UndoesEverything;

	private array $server;
	private array $filters = [];
	/** @var array<string,array> Path => what the disk says. */
	private array $disk = [];
	private array $files = [];

	protected function setUp(): void {
		$this->server = $_SERVER;
		$this->begin();
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
	}

	protected function tearDown(): void {
		$this->undo(); // First, so that nothing below can prevent it.
		Host::$look        = null;
		Host::$me          = null;
		VaultCheck::$fetch = null;
		$_SERVER           = $this->server;
		foreach ( $this->filters as [ $name, $call ] ) {
			remove_filter( $name, $call, 99 );
		}
		foreach ( $this->files as $f ) {
			is_file( $f ) && unlink( $f );
		}
		wp_set_current_user( 0 );
	}

	private function set( string $filter, mixed $value ): void {
		$call            = static fn() => $value;
		$this->filters[] = [ $filter, $call ];
		add_filter( $filter, $call, 99 );
	}

	/** @param array<string,array{0:string,1:int,2:bool,3?:int}> $more path => real path, owner, writable, links */
	private function host( array $more = [], array $core = [ '/wordpress/core/7.0', 0, false ] ): void {
		$content    = str_replace( '\\', '/', WP_CONTENT_DIR );
		$this->disk = [
			'/'                                    => [ '/', 0, false ],
			'/wordpress'                           => [ '/wordpress', 0, false ],
			'/wordpress/core'                      => [ '/wordpress/core', 0, false ],
			'/wordpress/core/7.0'                  => [ '/wordpress/core/7.0', 0, false ],
			'/wordpress/drop-ins'                  => [ '/wordpress/drop-ins', 0, false ],
			'/wordpress/loose'                     => [ '/wordpress/loose', 0, true ],
			'/tmp'                                 => [ '/tmp', 0, true ],
			'/scripts'                             => [ '/scripts', 0, false ],
			str_replace( '\\', '/', ABSPATH )      => $core,
			str_replace( '\\', '/', ABSPATH ) . WPINC => [ $core[0] . '/wp-includes', $core[1], $core[2] ],
			str_replace( '\\', '/', ABSPATH ) . 'wp-load.php' => [ $core[0] . '/wp-load.php', $core[1], $core[2] ],
			$content                               => [ '/srv/htdocs/wp-content', 1000, true ],
			dirname( $content )                    => [ '/srv/htdocs', 1000, true ],
		];
		$this->disk = $more + $this->disk;
		Host::$me   = 1000;
		Host::$look = function ( string $path ): ?array {
			$f = $this->disk[ str_replace( '\\', '/', $path ) ] ?? null;
			return $f ? [ 'real' => $f[0], 'owner' => $f[1], 'writable' => $f[2], 'links' => $f[3] ?? 1 ] : null;
		};
	}

	private static function dropin(): string {
		return str_replace( '\\', '/', WP_CONTENT_DIR ) . '/al-host-cache.php';
	}

	public function test_a_linked_file_from_the_closed_folder_belongs_to_the_host(): void {
		$this->host( [ self::dropin() => [ '/wordpress/drop-ins/object-cache.php', 0, false ] ] );
		self::assertTrue( Host::owns( self::dropin() ) );
		self::assertSame( 'other', Host::managed()['id'], 'WordPress from a closed folder outside the site is a sign of its own.' );
		self::assertTrue( Host::core_is_read_only() );
		self::assertNotNull( \Alastor\Incident\FileActions::refuse( self::dropin() ), 'No quarantine.' );
	}

	/** Everything somebody with write access to the site could arrange. */
	public static function strangers(): array {
		return [
			'file of PHP itself'                        => [ [ '/srv/htdocs/wp-content/al-host-cache.php', 1000, true ] ],
			'file of PHP, made read-only'               => [ [ '/srv/htdocs/wp-content/al-host-cache.php', 1000, false ] ],
			'link into a folder for temporary files'    => [ [ '/tmp/object-cache.php', 1000, false ] ],
			'link to a file of root in /tmp'            => [ [ '/tmp/object-cache.php', 0, false ] ],
			'link into a part of the tree PHP can write' => [ [ '/wordpress/loose/object-cache.php', 0, false ] ],
			'own file in the tree of the host'          => [ [ '/wordpress/drop-ins/object-cache.php', 1000, false ] ],
			'file of another customer in the tree'      => [ [ '/wordpress/drop-ins/object-cache.php', 1777, false ] ],
			'link to a file elsewhere on the server'    => [ [ '/scripts/env.php', 0, false ] ],
			'folder name that only starts the same'     => [ [ '/wordpress-evil/object-cache.php', 0, false ] ],
			'second name of a file of root'             => [ [ '/srv/htdocs/wp-content/al-host-cache.php', 0, false, 2 ] ],
			'owner cannot be read'                      => [ [ '/wordpress/drop-ins/object-cache.php', null, false ] ],
		];
	}

	#[DataProvider( 'strangers' )]
	public function test_a_strangers_file_cannot_pose_as_one_of_the_host( array $file ): void {
		$this->host( [ self::dropin() => $file ] );
		$this->set( 'alastor_host', [ 'id' => 'wpcom', 'name' => 'WordPress.com' ] );
		self::assertFalse( Host::owns( self::dropin() ) );
		self::assertNull( \Alastor\Incident\FileActions::refuse( self::dropin() ) );
	}

	public function test_php_as_root_or_an_unknown_user_trusts_nothing(): void {
		$this->host( [ self::dropin() => [ '/wordpress/drop-ins/object-cache.php', 0, false ] ] );
		Host::$me = 0;
		self::assertFalse( Host::owns( self::dropin() ) );
	}

	public function test_the_name_of_a_host_alone_gives_no_file_a_pass(): void {
		$this->host( [ self::dropin() => [ '/srv/htdocs/wp-content/al-host-cache.php', 1000, true ] ], [ '/srv/htdocs', 1000, true ] );
		$this->set( 'alastor_host', [ 'id' => 'wpcom', 'name' => 'WordPress.com' ] );
		self::assertFalse( Host::owns( self::dropin() ) );
		Host::$look = null;
		Host::$me   = null;
		self::assertFalse( Host::owns( __FILE__ ), 'The real disk of this server.' );
	}

	/** Files of root that hold text somebody else chose, or that a stolen FTP password can write. */
	public static function poisoned(): array {
		$evil = str_replace( '\\', '/', WP_CONTENT_DIR ) . '/al-host-cache.php';
		$logs = [ '/srv/htdocs/logs' => [ '/srv/htdocs/logs', 0, false ] ];
		return [
			'link to a log of root in the site'          => [ [ $evil => [ '/srv/htdocs/logs/access.log', 0, false ] ] + $logs, 0 ],
			'link to a PHP file of root in the site'     => [ [ $evil => [ '/srv/htdocs/logs/access.php', 0, false ] ] + $logs, 0 ],
			'log of root renamed in an open folder'      => [ [ $evil => [ '/srv/htdocs/wp-content/al-host-cache.php', 0, false ] ], 0 ],
			'written with the FTP account of the site'   => [ [ $evil => [ '/srv/htdocs/wp-content/al-host-cache.php', 1001, false ], '/srv/htdocs/wp-content' => [ '/srv/htdocs/wp-content', 1001, false ] ], 1001 ],
			'link to a log in the folder of the host'    => [ [ $evil => [ '/wordpress/drop-ins/access.log', 0, false ] ], -1 ],
		];
	}

	#[DataProvider( 'poisoned' )]
	public function test_a_log_or_a_stolen_ftp_password_makes_no_host_file( array $disk, int $core ): void {
		$disk += [ '/srv/htdocs/wp-content' => [ '/srv/htdocs/wp-content', 1000, true ] ];
		$core < 0 ? $this->host( $disk ) : $this->host( $disk, [ '/srv/htdocs', $core, false ] );
		$this->set( 'alastor_host', [ 'id' => 'wpcom', 'name' => 'WordPress.com' ] );
		self::assertFalse( Host::owns( self::dropin() ) );
	}

	public function test_a_customer_who_keeps_wordpress_in_an_own_folder_is_no_host(): void {
		$content = str_replace( '\\', '/', WP_CONTENT_DIR );
		$dirs    = [];
		foreach ( [ '/home', '/home/u', '/home/u/wp' ] as $dir ) {
			$dirs[ $dir ] = [ $dir, '/home' === $dir ? 0 : 1001, false ];
		}
		$this->host( [ self::dropin() => [ '/home/u/wp/evil.php', 1001, false ], $content => [ '/home/u/site/wp-content', 1001, false ], dirname( $content ) => [ '/home/u/site', 1001, false ] ] + $dirs, [ '/home/u/wp', 1001, false ] );
		self::assertNull( Host::managed() );
		self::assertFalse( Host::owns( self::dropin() ), 'The FTP password of the customer may be stolen.' );
	}

	public function test_a_file_of_the_system_in_a_closed_folder_of_the_site_belongs_to_the_host(): void {
		$path = str_replace( '\\', '/', WP_CONTENT_DIR ) . '/mu-plugins/al-host.php';
		$this->host( [ $path => [ '/srv/htdocs/wp-content/mu-plugins/al-host.php', 0, false ], '/srv/htdocs/wp-content/mu-plugins' => [ '/srv/htdocs/wp-content/mu-plugins', 0, false ] ], [ '/srv/htdocs', 0, false ] );
		self::assertFalse( Host::owns( $path ), 'Not on an unknown server.' );
		$this->set( 'alastor_host', [ 'id' => 'wpcom', 'name' => 'WordPress.com' ] );
		self::assertTrue( Host::owns( $path ) );
	}

	public function test_a_settings_file_above_the_folders_in_the_list_is_noticed(): void {
		$dir = str_replace( '\\', '/', get_temp_dir() ) . 'al-host' . wp_generate_password( 8, false );
		$ask = static fn() => ( new ReflectionMethod( \Alastor\Persistence\ServerFiles::class, 'asked_above' ) )->invoke( null, "$dir/site", '/wordpress/core/7.0' );
		mkdir( "$dir/site", 0755, true );
		try {
			self::assertFalse( $ask() );
			file_put_contents( "$dir/.user.ini", "memory_limit = 64M\n" );
			self::assertFalse( $ask() );
			file_put_contents( "$dir/.user.ini", "auto_prepend_file = /usr/share/php/pearcmd.php\n" );
			self::assertTrue( $ask() );
		} finally {
			@unlink( "$dir/.user.ini" );
			rmdir( "$dir/site" );
			rmdir( $dir );
		}
	}

	public function test_an_old_login_address_stops_where_the_host_signs_in(): void {
		$saved                  = (array) get_option( 'alastor_settings', [] );
		$saved['login']['slug'] = 'al-host-door';
		update_option( 'alastor_settings', $saved );
		update_option( 'permalink_structure', '/%postname%/' );
		self::assertSame( 'al-host-door', \Alastor\Login\Address::slug() );
		$this->set( 'alastor_host', [ 'id' => 'wpcom', 'name' => 'WordPress.com' ] );
		self::assertSame( '', \Alastor\Login\Address::slug(), 'The sign-in of the host would end at "not found".' );
	}

	public function test_a_file_php_loads_from_outside_the_site(): void {
		$this->host( [ '/scripts/env.php' => [ '/scripts/env.php', 0, false ], '/tmp/env.php' => [ '/tmp/env.php', 0, false ], '/scripts/mine.php' => [ '/scripts/mine.php', 1000, false ], '/scripts/link.php' => [ '/srv/htdocs/wp-content/x.php', 0, false ], '/scripts/access.log' => [ '/scripts/access.log', 0, false ] ] );
		self::assertTrue( Host::owns_outside( '/scripts/env.php' ) );
		foreach ( [ '/tmp/env.php', '/scripts/mine.php', '/scripts/link.php', '/scripts/none.php', '/scripts/access.log' ] as $path ) {
			self::assertFalse( Host::owns_outside( $path ), $path );
		}
		$this->host( [ '/scripts/env.php' => [ '/scripts/env.php', 0, false ] ], [ '/srv/htdocs', 1000, true ] );
		self::assertFalse( Host::owns_outside( '/scripts/env.php' ), 'On a normal server nobody vouches for it.' );
	}

	public function test_return_paths_list_a_host_file_without_alarm_and_notice_a_swap(): void {
		global $wpdb;
		$surface = Surfaces::all()['dropins'];
		$item    = static fn( string $hash ) => [
			'key' => 'al-host.php', 'label' => 'al-host.php', 'hash' => $hash, 'object_type' => 'file', 'object' => 'wp-content/al-host-cache.php', 'data' => [ 'sha256' => $hash ],
			'signals' => [], 'actions' => [ 'file_vault' ],
			'new'     => Surfaces::signal( 'new', 'New al-host', 'medium', 'medium', 'x' ),
			'changed' => Surfaces::signal( 'changed', 'Changed al-host', 'medium', 'medium', 'x' ),
		];
		$read = static fn() => $wpdb->get_row( 'SELECT * FROM ' . Db::table( 'persistence_items' ) . " WHERE label = 'al-host.php'", ARRAY_A );

		$this->host( [ self::dropin() => [ '/wordpress/drop-ins/object-cache.php', 0, false ] ] );
		foreach ( [ 'one', 'two' ] as $i => $hash ) { // The host puts a new version there.
			$got = Surfaces::hosted( $item( $hash ), self::dropin() );
			Store::record( $surface, [ $got ], 900001 + $i, false );
			$row = $read();
			self::assertSame( [ 'known', 0 ], [ $row['state'], (int) $row['finding_id'] ] );
			self::assertTrue( Db::decode( $row['data'] )['host'] );
			self::assertSame( [], $got['actions'] );
		}
		$this->host( [ self::dropin() => [ '/srv/htdocs/wp-content/al-host-cache.php', 1000, true ] ] );
		Store::record( $surface, [ Surfaces::hosted( $item( 'three' ), self::dropin() ) ], 900003, false );
		$row = $read();
		self::assertSame( 'changed', $row['state'], 'A file of the site in the place of the host file is a change.' );
		self::assertGreaterThan( 0, (int) $row['finding_id'] );
	}

	public function test_first_settings_for_a_managed_host(): void {
		delete_option( 'alastor_settings' );
		delete_option( 'alastor_host_profile' );
		Host::first_profile();
		self::assertFalse( get_option( 'alastor_host_profile' ), 'Nothing on a normal server.' );
		$this->set( 'alastor_host', [ 'id' => 'wpcom', 'name' => 'WordPress.com' ] );
		Host::first_profile();
		self::assertSame( 'monitor', Settings::get( 'firewall.mode' ) );
		self::assertSame( [ 'weekly', 'quick' ], [ Settings::get( 'scanner.schedule' ), Settings::get( 'scanner.schedule_mode' ) ] );
		self::assertFalse( Settings::get( 'firewall.bans' ) );
		self::assertFalse( Settings::get( 'tripwires.file_on' ) );
		self::assertSame( 'off', Settings::get( 'backup.schedule' ) );
		Settings::update( 'scanner', [ 'schedule' => 'daily' ] );
		Host::first_profile();
		self::assertSame( 'daily', Settings::get( 'scanner.schedule' ), 'It is applied once.' );
		delete_option( 'alastor_host_profile' );
		Host::first_profile();
		self::assertSame( 'daily', Settings::get( 'scanner.schedule' ), 'A site with settings keeps them.' );
		self::assertNotEmpty( Host::facts()['jobs'] );
	}

	public function test_every_value_of_the_profile_exists_and_is_accepted(): void {
		delete_option( 'alastor_settings' );
		foreach ( Host::profile() as $section => $values ) {
			$now = Settings::update( $section, $values );
			foreach ( $values as $key => $value ) {
				self::assertArrayHasKey( $key, Settings::defaults( $section ), "$section.$key" );
				self::assertSame( $value, $now[ $key ], "$section.$key" );
			}
		}
	}

	public function test_no_own_login_address_where_the_host_signs_in(): void {
		$this->set( 'alastor_host', [ 'id' => 'wpcom', 'name' => 'WordPress.com' ] );
		$this->expectException( InvalidArgumentException::class );
		$this->expectExceptionMessage( Host::no_slug() );
		\Alastor\Login\Address::clean( 'my-door-77', '' );
	}

	public function test_the_sign_in_with_wordpress_com_opens_from_a_locked_address(): void {
		global $wpdb;
		$ip                     = '203.0.113.88';
		$_SERVER['REMOTE_ADDR'] = $ip;
		Settings::update( 'login', [ 'limit' => true ] );
		Settings::update( 'general', [ 'trusted_proxies' => [] ] );
		delete_option( 'alastor_fw_proxy' );
		$wpdb->insert( Db::table( 'login_locks' ), [ 'kind' => 'ip', 'subject' => \Alastor\Login\Store::ip_subject( $ip ), 'label' => $ip, 'locked_until' => time() + 600 ] );
		wp_set_current_user( 0 );
		try {
			self::assertSame( 'alastor_locked', \Alastor\Login\Guard::blocked( $ip )['why'] ?? '' );
			$_REQUEST['action'] = 'jetpack-sso';
			\Alastor\Login\Guard::page(); // Any other form ends here with the page "paused".
			$no = \Alastor\Login\Guard::decide( new WP_User( 1 ), 'al-host', 'right password' );
			self::assertInstanceOf( WP_Error::class, $no, 'A password from this address is still refused.' );
		} finally {
			unset( $_REQUEST['action'] );
		}
	}

	public function test_backups_are_off_with_a_reason_where_wordpress_cannot_be_written(): void {
		Settings::update( 'backup', [ 'schedule' => 'off' ] );
		$this->set( 'alastor_core_read_only', true );
		foreach ( [ 'backup.create', 'backup.restore' ] as $type ) {
			$no = \Alastor\Backup\Module::launch( $type, [ 'what' => 'files' ] );
			self::assertInstanceOf( WP_Error::class, $no );
			self::assertSame( Host::no_backup(), $no->get_error_message() );
		}
		self::assertSame( [], ( new \Alastor\Backup\Module() )->overview()['next'] ?? [] );
		$this->expectExceptionMessage( Host::no_backup() );
		Settings::update( 'backup', [ 'schedule' => 'daily' ] );
	}

	public function test_no_plain_backup_where_rule_files_have_no_effect(): void {
		if ( \Alastor\Core\Vault::is_outside_web_root() ) {
			$this->markTestSkipped( 'The vault of this site lies outside the web folder.' );
		}
		Settings::update( 'backup', [ 'encrypt' => false, 'destination' => 'none' ] );
		$this->set( 'alastor_core_read_only', false );
		update_option( 'alastor_vault_check', [ 'result' => 'closed', 'at' => time() ] );
		$this->set( 'alastor_reads_htaccess', false );
		$no = \Alastor\Backup\Module::launch( 'backup.create', [ 'what' => 'files' ] );
		self::assertInstanceOf( WP_Error::class, $no );
		self::assertSame( 'alastor_backup_encrypt', $no->get_error_code() );
	}

	public function test_the_vault_test_finds_an_open_folder_and_closes_the_finding(): void {
		if ( \Alastor\Core\Vault::is_outside_web_root() ) {
			self::assertSame( 'outside', VaultCheck::run() );
			return;
		}
		$dir  = \Alastor\Core\Vault::dir();
		$open = static function ( string $url ) use ( $dir ): array {
			return [ 'status' => 200, 'body' => (string) file_get_contents( $dir . '/' . basename( $url ) ) ];
		};
		$count             = static fn() => (int) Findings::query( [ 'module' => 'backup', 'type' => 'vault_open', 'status' => 'open' ] )['total'];
		VaultCheck::$fetch = $open;
		$before            = count( scandir( $dir ) );
		self::assertSame( 'open', VaultCheck::run() );
		self::assertSame( 1, $count() );
		self::assertTrue( VaultCheck::needs_encryption() );
		self::assertCount( $before, scandir( $dir ), 'The test file is gone.' );
		VaultCheck::$fetch = static fn() => [ 'status' => 0, 'body' => '' ];
		self::assertSame( 'unknown', VaultCheck::run() );
		self::assertSame( 1, $count(), 'No answer proves nothing.' );
		self::assertTrue( VaultCheck::needs_encryption(), 'And it does not make an open folder safe.' );
		VaultCheck::$fetch = static fn() => [ 'status' => 200, 'body' => '<html>Are you human?</html>' ];
		self::assertSame( 'unknown', VaultCheck::run(), 'Another page says nothing about the file.' );
		VaultCheck::$fetch = static fn() => [ 'status' => 403, 'body' => 'Forbidden' ];
		self::assertSame( 'unknown', VaultCheck::run(), 'A server that refuses everything says nothing about the folder.' );
		self::assertSame( 1, $count() );
		VaultCheck::$fetch = static fn( string $url ) => str_contains( $url, '.alvault' ) ? [ 'status' => 403, 'body' => 'Forbidden' ] : [ 'status' => 200, 'body' => 'css' ];
		self::assertSame( 'closed', VaultCheck::run() );
		self::assertSame( 0, $count() );
	}

	public static function addresses(): array {
		return [
			'the same address in front'      => [ '8.8.4.9', [ 'X_FORWARDED_FOR' => '8.8.4.9, 192.0.100.1' ], true ],
			'every header agrees'            => [ '8.8.4.9', [ 'X_FORWARDED_FOR' => '8.8.4.9', 'X_REAL_IP' => '8.8.4.9' ], true ],
			'the address of a proxy'         => [ '192.0.100.1', [ 'X_FORWARDED_FOR' => '8.8.4.9, 192.0.100.1' ], false ],
			'one header disagrees'           => [ '8.8.4.9', [ 'X_FORWARDED_FOR' => '8.8.4.9', 'CF_CONNECTING_IP' => '8.8.8.8' ], false ],
			'private address'                => [ '10.0.0.5', [ 'X_FORWARDED_FOR' => '10.0.0.5' ], false ],
			'no header at all'               => [ '8.8.4.9', [], false ],
		];
	}

	#[DataProvider( 'addresses' )]
	public function test_a_proxy_is_reported_only_when_the_address_is_not_the_visitor( string $remote, array $headers, bool $same ): void {
		foreach ( Ip::HEADERS as $h ) {
			unset( $_SERVER[ 'HTTP_' . strtoupper( str_replace( '-', '_', $h ) ) ] );
		}
		$_SERVER['REMOTE_ADDR'] = $remote;
		foreach ( $headers as $name => $value ) {
			$_SERVER[ 'HTTP_' . $name ] = $value;
		}
		self::assertSame( $same, Ip::remote_is_visitor() );
		Settings::update( 'general', [ 'trusted_proxies' => [] ] );
		Settings::update( 'firewall', [ 'direct' => false ] );
		delete_option( 'alastor_fw_proxy' );
		\Alastor\Firewall\Proxy::note();
		self::assertSame( $headers && ! $same, \Alastor\Firewall\Proxy::unclear() );
		self::assertSame( $headers && ! $same, \Alastor\General\Module::address()['suspect'] );
	}

	public function test_the_loaded_wp_config_is_found_in_the_further_places_only(): void {
		$content = str_replace( '\\', '/', WP_CONTENT_DIR );
		$plant   = $content . '/uploads/wp-config.php';
		self::assertNotFalse( file_put_contents( $plant, '<?php' ) );
		$this->files[] = $plant;
		$real          = Paths::config();
		self::assertNotNull( $real );
		self::assertSame( $real, Paths::config_in_use( [ '/wordpress/core/7.0/', dirname( $real ) . '/wp-content' ], [ $plant, $real ] ) );
		self::assertNull( Paths::config_in_use( [ '/wordpress/core/7.0/', '/srv/other/wp-content' ], [ $plant, $real ] ) );
	}

	public function test_no_decoy_file_where_the_server_ignores_htaccess(): void {
		$this->set( 'alastor_reads_htaccess', false );
		$before = scandir( WP_CONTENT_DIR );
		$made   = ( new ReflectionMethod( \Alastor\Tripwires\Decoys::class, 'make_file' ) )->invoke( null );
		self::assertIsString( $made, 'A reason, no file.' );
		self::assertSame( $before, scandir( WP_CONTENT_DIR ) );
	}

	public function test_a_form_the_owner_named_is_read_and_never_stopped(): void {
		global $wpdb;
		$user = get_current_user_id();
		wp_set_current_user( 0 );
		try {
			$now = Settings::update( 'spam', [ 'mode' => 'on', 'forms' => [ ' al_host_form ', 'al_host_form', '' ] ] );
			self::assertSame( [ 'al_host_form' ], $now['forms'] );
			\Alastor\Spam\Check::hooks();
			self::assertNotFalse( has_action( 'wp_ajax_nopriv_al_host_form' ) );
			self::assertNotFalse( has_action( 'admin_post_nopriv_al_host_form' ) );
			$rows  = static fn() => (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Db::table( 'spam_log' ) );
			$start = $rows();
			$links = implode( ' ', array_map( static fn( $i ) => "https://shop$i.example.net/x", range( 1, 6 ) ) );
			$_POST = wp_slash( [ 'action' => 'al_host_form', '_wpnonce' => 'x', 'form_fields' => [ 'email' => 'a@example.org', 'message' => "Buy $links [url=https://x.example.net]x[/url]" ] ] );
			do_action( 'wp_ajax_nopriv_al_host_form' ); // Comes back: nothing was refused.
			self::assertSame( $start + 1, $rows() );
			self::assertSame( '0', (string) $wpdb->get_var( 'SELECT acted FROM ' . Db::table( 'spam_log' ) . ' ORDER BY id DESC LIMIT 1' ) );
			self::assertSame( 'pass', \Alastor\Spam\Check::named( [ 'message' => 'Good morning, do you deliver on Saturdays?', 'email' => 'b@example.org' ] ) );
			self::assertNull( \Alastor\Spam\Check::named( [ '_wpnonce' => 'x', 'user_password' => 'secret' ] ), 'Passwords and technical fields are not read.' );
			try {
				Settings::update( 'spam', [ 'forms' => [ 'a b<script>' ] ] );
				self::fail( 'A name with other signs was accepted.' );
			} catch ( InvalidArgumentException ) {
				self::assertSame( [ 'al_host_form' ], Settings::get( 'spam.forms' ) );
			}
		} finally {
			$_POST = [];
			remove_all_actions( 'wp_ajax_nopriv_al_host_form' );
			remove_all_actions( 'admin_post_nopriv_al_host_form' );
			wp_set_current_user( $user );
		}
	}

	public function test_page_caches_are_told_to_keep_nothing(): void {
		if ( ! function_exists( 'batcache_cancel' ) ) {
			eval( 'function batcache_cancel() { $GLOBALS["al_host_cancelled"] = 1 + ( $GLOBALS["al_host_cancelled"] ?? 0 ); }' ); // phpcs:ignore
		}
		Host::no_cache();
		self::assertSame( 1, $GLOBALS['al_host_cancelled'] ?? 0 );
		self::assertTrue( Host::page_cache() );
		self::assertStringContainsString( 'cache', Host::cache_note() );
	}

	public function test_text_fits_a_connection_that_counts_bytes(): void {
		global $wpdb;
		$text = str_repeat( 'é', 60 ) . '€';
		self::assertSame( 50, mb_strlen( Db::text( $text, 50 ) ) );
		$old           = $wpdb->charset;
		$wpdb->charset = 'latin1';
		try {
			$cut = Db::text( $text, 51 );
			self::assertSame( 50, strlen( $cut ), 'Never half a letter.' );
			self::assertTrue( mb_check_encoding( $cut, 'UTF-8' ) );
			$link = mysqli_init();
			mysqli_real_connect( $link, ...array_slice( explode( ':', DB_HOST . ':3306' ), 0, 1 ), ...[ DB_USER, DB_PASSWORD, DB_NAME ] );
			mysqli_set_charset( $link, 'latin1' );
			mysqli_query( $link, "SET SESSION sql_mode = 'STRICT_ALL_TABLES'" );
			mysqli_query( $link, 'CREATE TEMPORARY TABLE al_host_text ( t varchar(51) ) CHARACTER SET latin1' );
			self::assertTrue( mysqli_query( $link, "INSERT INTO al_host_text VALUES ( '" . mysqli_real_escape_string( $link, $cut ) . "' )" ) );
			self::assertSame( $cut, mysqli_fetch_row( mysqli_query( $link, 'SELECT t FROM al_host_text' ) )[0] );
			mysqli_close( $link );
		} finally {
			$wpdb->charset = $old;
		}
	}
}
