<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Db, Settings};
use Alastor\Firewall\Lists;
use Alastor\SwitchOver\{Imports, Plan, Ranges, Sources};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnSettings.php';
require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

/**
 * The settings of the other plugins are made up here and removed afterwards.
 * Lists and imports of ALASTOR are kept in memory.
 */
final class SwitchOverTest extends TestCase {

	use OwnSettings;
	use OwnTables;

	private const OPTIONS = [ 'itsec-storage', 'itsec_active_modules', 'aio_wp_security_configs', 'limit_login_allowed_retries', 'limit_login_lockout_duration', 'limit_login_valid_duration', 'limit_login_whitelist', 'limit_login_blacklist', 'limit_login_lockout_notify', 'limit_login_admin_notify_email' ];
	private const MEMORY  = [ 'alastor_fw_lists', 'alastor_fw_index', 'alastor_switch_imports', 'active_plugins' ];

	private array $memory = [];
	private array $tables = [];
	private array $files  = [];
	private string $folder;
	private string $remote;

	public static function setUpBeforeClass(): void {
		self::own_tables_on();
	}

	public static function tearDownAfterClass(): void {
		self::own_tables_off();
	}

	protected function setUp(): void {
		global $wpdb;
		foreach ( self::OPTIONS as $o ) {
			if ( null !== $wpdb->get_var( $wpdb->prepare( "SELECT option_id FROM $wpdb->options WHERE option_name = %s", $o ) ) ) {
				$this->markTestSkipped( "This site has a real option $o." );
			}
		}
		$this->remote           = (string) ( $_SERVER['REMOTE_ADDR'] ?? '' );
		$_SERVER['REMOTE_ADDR'] = '45.83.12.7';
		$this->own_settings_on();
		$this->memory = [ 'alastor_fw_lists' => [], 'alastor_fw_index' => [], 'alastor_switch_imports' => [], 'active_plugins' => (array) get_option( 'active_plugins' ) ];
		foreach ( self::MEMORY as $o ) {
			add_filter( "pre_option_$o", [ $this, 'recall' ], 10, 2 );
			add_filter( "pre_update_option_$o", [ $this, 'keep' ], 10, 3 );
		}
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		$this->folder = WP_CONTENT_DIR . '/alastor-switch-test';
		wp_mkdir_p( $this->folder );
	}

	protected function tearDown(): void {
		global $wpdb;
		foreach ( self::MEMORY as $o ) {
			remove_filter( "pre_option_$o", [ $this, 'recall' ], 10 );
			remove_filter( "pre_update_option_$o", [ $this, 'keep' ], 10 );
		}
		$this->own_settings_off();
		foreach ( self::OPTIONS as $o ) {
			delete_option( $o );
		}
		foreach ( $this->tables as $t ) {
			$wpdb->query( "DROP TABLE IF EXISTS `$t`" );
		}
		foreach ( $this->files as $f ) {
			unlink( $f );
		}
		if ( $this->files ) {
			@rmdir( WP_CONTENT_DIR . '/uploads/sucuri' );
		}
		@rmdir( $this->folder );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE action LIKE 'switch.%'" );
		$_SERVER['REMOTE_ADDR'] = $this->remote;
	}

	public function recall( $before, string $name ) {
		return $this->memory[ $name ];
	}

	public function keep( $new, $old, string $name ) {
		$this->memory[ $name ] = $new;
		return $old;
	}

	private function table( string $name, string $columns ): string {
		global $wpdb;
		$t = ( str_starts_with( $name, 'aiowps_' ) ? $wpdb->prefix : $wpdb->base_prefix ) . $name; // As in Sources: only this one has its table per site.
		$this->assertNull( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $t ) ) ), "$t exists" );
		$wpdb->query( "CREATE TABLE `$t` ($columns)" );
		return $this->tables[] = $t;
	}

	private function call( string $method, string $path, array $body = [] ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		$q->set_body_params( $body );
		return rest_do_request( $q );
	}

	/** Items of a plan as "kind value" => state. */
	private function states( string $source ): array {
		$out = [];
		foreach ( Plan::build( $source )['items'] as $i ) {
			$out[ $i['kind'] . ' ' . $i['value'] ] = $i['state'];
		}
		return $out;
	}

	private function llar(): void {
		add_option( 'limit_login_allowed_retries', 4 );
		add_option( 'limit_login_lockout_duration', 1800 );
		add_option( 'limit_login_valid_duration', 7200 );
		add_option( 'limit_login_whitelist', [ '45.83.13.0/24', '45.83.14.1-45.83.14.6' ] );
		add_option( 'limit_login_blacklist', [ '45.90.1.2' ] );
		add_option( 'limit_login_lockout_notify', 'email' );
		add_option( 'limit_login_admin_notify_email', 'alerts@alastor-check.org' );
	}

	public function test_ranges_are_read_in_every_form(): void {
		$this->assertSame( [ '45.83.14.0/24' ], Ranges::parse( '45.83.14.*' ) );
		$this->assertSame( [ '45.83.0.0/16' ], Ranges::parse( '45.83.*.*' ) );
		$this->assertSame( [ '45.83.14.1', '45.83.14.2/31', '45.83.14.4/31', '45.83.14.6' ], Ranges::parse( '45.83.14.1 - 45.83.14.6' ) );
		$this->assertSame( [ '45.83.14.0/30' ], Ranges::parse( '45.83.14.[0-3]' ) );
		$this->assertSame( [ '45.83.14.0/24' ], Ranges::parse( '45.83.14.99/24' ) );
		$this->assertSame( [ '0.0.0.0/0' ], Ranges::parse( '0.0.0.0-255.255.255.255' ) );
		$this->assertSame( [ '2a01:4f8::/32' ], Ranges::parse( '2a01:4f8:1::9/32' ) );
		foreach ( [ '', 'example.org', '45.83.14', '45.83.14.300', '45.83.14.9-45.83.14.1', '45.83.14.0/33', '*.*.*.*', "1.1.1.1' OR 1" ] as $bad ) {
			$this->assertSame( [], Ranges::parse( $bad ), $bad );
		}
	}

	public function test_dangerous_ranges_are_refused(): void {
		foreach ( [ '0.0.0.0/0', '::/0', '45.0.0.0/7', '10.0.0.5', '192.168.0.0/16', '127.0.0.1', '8.0.0.0/6', 'fd00::1', '45.83.12.7', '45.83.12.0/24' ] as $r ) {
			$this->assertNotSame( '', Ranges::problem( $r, true ), $r );
		}
		foreach ( [ '0.0.0.0/0', '45.0.0.0/8', '10.0.0.0/16', '::1', '2a00::/16' ] as $r ) {
			$this->assertNotSame( '', Ranges::problem( $r, false ), $r );
		}
		$this->assertSame( '', Ranges::problem( '45.90.0.0/16', true ) );
		$this->assertSame( '', Ranges::problem( '45.83.12.7', false ) );
	}

	public function test_login_limiter_is_taken_over_and_undone(): void {
		$this->llar();
		Settings::update( 'login', [ 'allow_ips' => [ '45.99.1.1' ] ] );
		$before = [ Settings::section( 'login' ), Settings::section( 'notifications' ) ];
		$raw    = get_option( 'limit_login_whitelist' );

		$plan = $this->call( 'GET', '/switch/llar' )->get_data();
		$this->assertArrayNotHasKey( 'do', $plan['items'][0] );
		$block = array_values( array_filter( $plan['items'], static fn( $i ) => 'block' === $i['kind'] ) )[0];
		$this->assertFalse( $block['selected'], 'A login-only block must not become a full block unasked.' );

		$ids   = array_column( array_filter( $plan['items'], static fn( $i ) => 'take' === $i['state'] ), 'id' );
		$first = $this->call( 'POST', '/switch/llar/import/preview', [ 'items' => $ids ] );
		$this->assertSame( 200, $first->get_status() );
		$this->assertSame( [], Lists::all(), 'A preview changes nothing.' );
		$run = $this->call( 'POST', '/switch/llar/import', [ 'items' => $ids, 'token' => $first->get_data()['token'] ] );
		$this->assertSame( 200, $run->get_status() );
		$this->assertSame( count( $ids ), $run->get_data()['done'] );

		$this->assertSame( 4, Settings::get( 'login.ip_fails' ) );
		$this->assertSame( 120, Settings::get( 'login.window' ) );
		$this->assertSame( 30, Settings::get( 'login.lock' ) );
		$this->assertSame( [ '45.99.1.1', '45.83.13.0/24', '45.83.14.1', '45.83.14.2/31', '45.83.14.4/31', '45.83.14.6' ], Settings::get( 'login.allow_ips' ) );
		$this->assertSame( 'block', Lists::find( '45.90.1.2' ) );
		$this->assertContains( 'alerts@alastor-check.org', Settings::get( 'notifications.recipients' ) );
		$this->assertContains( get_option( 'admin_email' ), Settings::get( 'notifications.recipients' ), 'The address used so far stays.' );
		$this->assertSame( $raw, get_option( 'limit_login_whitelist' ), 'The other plugin is not changed.' );
		$this->assertNotContains( 'take', $this->states( 'llar' ), 'A second import has nothing left.' );
		$this->assertSame( 1, Alastor\Core\Audit::query( [ 'action' => 'switch.imported' ] )['total'] );

		$undo = $this->call( 'POST', '/switch/imports/1/undo/preview' )->get_data();
		$gone = $this->call( 'POST', '/switch/imports/1/undo', [ 'token' => $undo['token'] ] );
		$this->assertSame( 200, $gone->get_status() );
		$this->assertSame( count( $ids ), $gone->get_data()['done'] );
		$this->assertSame( $before, [ Settings::section( 'login' ), Settings::section( 'notifications' ) ] );
		$this->assertSame( [], Lists::all() );
		$this->assertSame( 404, $this->call( 'POST', '/switch/imports/1/undo/preview' )->get_status() );
	}

	public function test_undo_leaves_later_changes_alone(): void {
		$this->llar();
		Imports::run( 'llar', array_filter( Plan::build( 'llar' )['items'], static fn( $i ) => 'take' === $i['state'] ) );
		Settings::update( 'login', [ 'lock' => 45 ] );
		Lists::remove( Lists::all()[0]['id'] );
		Lists::add( 'block', '45.90.1.2', 'added by hand', 0 );
		Lists::add( 'block', '45.90.9.9', 'added by hand', 0 );
		$done = Imports::undo( 1 );
		$this->assertSame( 2, $done['left'] );
		$this->assertSame( 45, Settings::get( 'login.lock' ) );
		$this->assertCount( 2, Lists::all() );
		$this->assertSame( 10, Settings::get( 'login.ip_fails' ) );
	}

	public function test_a_changed_list_stops_the_import(): void {
		$this->llar();
		$ids   = array_column( array_filter( Plan::build( 'llar' )['items'], static fn( $i ) => 'take' === $i['state'] ), 'id' );
		$token = $this->call( 'POST', '/switch/llar/import/preview', [ 'items' => $ids ] )->get_data()['token'];
		update_option( 'limit_login_allowed_retries', 6 );
		Settings::update( 'login', [ 'ip_fails' => 6 ] );
		$this->assertSame( 409, $this->call( 'POST', '/switch/llar/import', [ 'items' => $ids, 'token' => $token ] )->get_status() );
		$this->assertSame( [], Imports::all() );
		$this->assertSame( 409, $this->call( 'POST', '/switch/llar/import', [ 'items' => $ids, 'token' => 'x' ] )->get_status() );
	}

	public function test_wordfence_tables(): void {
		global $wpdb;
		$c = $this->table( 'wfConfig', "`name` varchar(100) NOT NULL, `val` longblob, `autoload` enum('no','yes') NOT NULL DEFAULT 'yes', PRIMARY KEY (`name`)" );
		$b = $this->table( 'wfBlocks7', "`id` bigint(20) unsigned NOT NULL AUTO_INCREMENT, `type` int(10) unsigned NOT NULL DEFAULT '0', `IP` binary(16) NOT NULL, `blockedTime` bigint(20) NOT NULL, `reason` varchar(255) NOT NULL, `expiration` bigint(20) unsigned NOT NULL DEFAULT '0', `parameters` text, PRIMARY KEY (`id`)" );
		foreach ( [ 'whitelisted' => '45.83.20.1,10.0.0.0/8', 'loginSecurityEnabled' => '1', 'loginSec_maxFailures' => '200', 'loginSec_countFailMins' => '240', 'loginSec_lockoutMins' => '2880', 'scan_exclude' => "wp-content/alastor-switch-test/*\n*.php\nwp-content/plugins", 'alertEmails' => 'one@alastor-check.org, two@alastor-check.org', 'firewallEnabled' => '1' ] as $k => $v ) {
			$wpdb->insert( $c, [ 'name' => $k, 'val' => $v ] );
		}
		foreach ( [ [ 1, '45.90.2.1', 0 ], [ 9, '45.90.2.2', time() + 3 * DAY_IN_SECONDS ], [ 1, '45.90.2.3', time() - 60 ], [ 8, '45.90.2.4', time() + 600 ], [ 1, '45.83.12.7', 0 ] ] as [ $type, $ip, $until ] ) {
			$wpdb->query( $wpdb->prepare( "INSERT INTO `$b` (`type`, `IP`, `blockedTime`, `reason`, `expiration`) VALUES (%d, UNHEX(%s), %d, '', %d)", $type, str_repeat( '0', 20 ) . 'ffff' . bin2hex( inet_pton( $ip ) ), time(), $until ) );
		}
		$wpdb->query( "INSERT INTO `$b` (`type`, `IP`, `blockedTime`, `reason`, `expiration`) VALUES (3, UNHEX('" . str_repeat( '0', 32 ) . "'), 1, '', 0)" );

		$s = $this->states( 'wordfence' );
		$this->assertSame( 'take', $s['block 45.90.2.1'] );
		$this->assertSame( 'take', $s['block 45.90.2.2'] );
		$this->assertArrayNotHasKey( 'block 45.90.2.3', $s );
		$this->assertArrayNotHasKey( 'block 45.90.2.4', $s );
		$this->assertSame( 'no', $s['block 45.83.12.7'], 'The administrator is never blocked.' );
		$this->assertSame( 'take', $s['allow 45.83.20.1'] );
		$this->assertSame( 'no', $s['allow 10.0.0.0/8'] );
		$this->assertSame( 'take', $s['scan wp-content/alastor-switch-test'] );
		$this->assertSame( 'no', $s['scan *.php'] );
		$this->assertSame( 'no', $s['scan wp-content/plugins'] );
		$this->assertSame( 'take', $s['mail two@alastor-check.org'] );
		$plan = Plan::build( 'wordfence' );
		$this->assertContains( '100', array_column( $plan['items'], 'to' ), 'Too large a number is brought into the range of ALASTOR.' );
		$this->assertContains( '1440', array_column( $plan['items'], 'to' ) );
		$this->assertContains( 'Blocked countries', array_column( $plan['not'], 'what' ) );

		$done = Imports::run( 'wordfence', array_filter( $plan['items'], static fn( $i ) => 'take' === $i['state'] ) );
		$this->assertSame( [], $done['failed'] );
		$rows = array_column( Lists::all( 'block' ), null, 'range' );
		$this->assertSame( 0, $rows['45.90.2.1']['expires_at'] );
		$this->assertEqualsWithDelta( time() + 3 * DAY_IN_SECONDS, $rows['45.90.2.2']['expires_at'], 10 );
		$this->assertSame( [ 'wp-content/alastor-switch-test' ], Settings::get( 'scanner.exclude' ) );
	}

	public function test_kadence_settings_and_bans(): void {
		global $wpdb;
		add_option( 'itsec-storage', [ 'global' => [ 'lockout_white_list' => [ '45.83.30.*' ], 'lockout_period' => 15 ], 'brute-force' => [ 'max_attempts_host' => 5, 'max_attempts_user' => 10, 'check_period' => 5 ], 'file-change' => [ 'file_list' => [ 'wp-content/alastor-switch-test/' ] ], 'notification-center' => [ 'notifications' => [ 'digest' => [ 'email_list' => [ 'k@alastor-check.org' ] ] ] ] ] );
		$t = $this->table( 'itsec_bans', 'id bigint(20) unsigned NOT NULL AUTO_INCREMENT, host varchar(64) NOT NULL, type varchar(20) NOT NULL default \'ip\', PRIMARY KEY (id)' );
		$wpdb->insert( $t, [ 'host' => '45.90.3.0/24' ] );
		$s = $this->states( 'kadence' );
		$this->assertSame( 'take', $s['login_allow 45.83.30.0/24'] );
		$this->assertSame( 'take', $s['block 45.90.3.0/24'] );
		$this->assertSame( 'take', $s['files wp-content/alastor-switch-test'] );
		$this->assertSame( 'take', $s['mail k@alastor-check.org'] );
		$this->assertSame( [ 'ip_fails' => 5, 'user_fails' => 10, 'window' => 5, 'lock' => 15 ], Sources::read( 'kadence' )['login'] );
		update_option( 'itsec_active_modules', [ 'brute-force' => false ] );
		$this->assertSame( [], Sources::read( 'kadence' )['login'] );
	}

	public function test_aios_lists_count_only_when_switched_on(): void {
		add_option( 'aio_wp_security_configs', [ 'aiowps_enable_login_lockdown' => '1', 'aiowps_max_login_attempts' => '3', 'aiowps_retry_time_period' => '5', 'aiowps_lockout_time_length' => '5', 'aiowps_enable_blacklisting' => '', 'aiowps_banned_ip_addresses' => "# note\n45.90.4.1", 'aiowps_lockdown_enable_whitelisting' => '1', 'aiowps_lockdown_allowed_ip_addresses' => "45.83.40.1\nnonsense" ] );
		$s = $this->states( 'aios' );
		$this->assertArrayNotHasKey( 'block 45.90.4.1', $s );
		$this->assertSame( 'take', $s['login_allow 45.83.40.1'] );
		$this->assertSame( 'no', $s['login_allow nonsense'] );
		$c = get_option( 'aio_wp_security_configs' );
		update_option( 'aio_wp_security_configs', [ 'aiowps_enable_blacklisting' => '1' ] + $c );
		$this->assertSame( 'take', $this->states( 'aios' )['block 45.90.4.1'] );
	}

	public function test_sucuri_files_are_read_not_run(): void {
		$dir = WP_CONTENT_DIR . '/uploads/sucuri';
		$this->assertDirectoryDoesNotExist( $dir );
		wp_mkdir_p( $dir );
		$this->files = [ "$dir/sucuri-settings.php", "$dir/sucuri-ignorescanning.php" ];
		file_put_contents( $this->files[0], "<?php exit(0); ?>\n" . wp_json_encode( [ 'sucuriscan_notify_to' => 's@alastor-check.org' ] ) );
		file_put_contents( $this->files[1], "<?php exit(0); ?>\n" . md5( 'x' ) . ':' . wp_json_encode( [ 'directory_path' => $this->folder ] ) . "\n" );
		$s = $this->states( 'sucuri' );
		$this->assertSame( 'take', $s['mail s@alastor-check.org'] );
		$this->assertSame( 'take', $s['scan wp-content/alastor-switch-test'] );
	}

	public function test_overlap_and_access(): void {
		$this->llar();
		$this->memory['active_plugins'][] = 'limit-login-attempts-reloaded/limit-login-attempts-reloaded.php';
		$d = $this->call( 'GET', '/switch' )->get_data();
		$this->assertSame( 'llar', $d['plugins'][0]['id'] );
		$this->assertSame( [ 'login' ], array_column( $d['overlaps'], 'job' ) );
		Settings::update( 'login', [ 'limit' => false ] );
		$this->assertSame( [], $this->call( 'GET', '/switch' )->get_data()['overlaps'] );
		$this->assertSame( 404, $this->call( 'GET', '/switch/wordfence' )->get_status() );
		$this->assertSame( 404, $this->call( 'GET', '/switch/other' )->get_status() );
		wp_set_current_user( 0 );
		$this->assertContains( $this->call( 'GET', '/switch' )->get_status(), [ 401, 403 ] );
		$this->assertContains( $this->call( 'POST', '/switch/llar/import/preview', [ 'items' => [ str_repeat( 'a', 16 ) ] ] )->get_status(), [ 401, 403 ] );
	}

	private function take( string $source ): array {
		return Imports::run( $source, array_filter( Plan::build( $source )['items'], static fn( $i ) => 'take' === $i['state'] ) );
	}

	public function test_two_imports_can_be_undone_in_any_order(): void {
		foreach ( [ [ 1, 2 ], [ 2, 1 ] ] as $order ) {
			$this->memory['alastor_switch_imports'] = [];
			$this->own_settings                   = [];
			add_option( 'limit_login_allowed_retries', 4 );
			$this->take( 'llar' );
			add_option( 'aio_wp_security_configs', [ 'aiowps_enable_login_lockdown' => '1', 'aiowps_max_login_attempts' => '7' ] );
			$this->take( 'aios' );
			$this->assertSame( 7, Settings::get( 'login.ip_fails' ) );
			foreach ( $order as $id ) {
				$this->assertIsArray( Imports::undo( $id ) );
			}
			$this->assertSame( 10, Settings::get( 'login.ip_fails' ), implode( ', ', $order ) );
			delete_option( 'limit_login_allowed_retries' );
			delete_option( 'aio_wp_security_configs' );
		}
	}

	public function test_undo_keeps_the_administrator_address_when_others_were_added(): void {
		$this->llar();
		$this->take( 'llar' );
		$admin = get_option( 'admin_email' );
		Settings::update( 'notifications', [ 'recipients' => array_merge( Settings::get( 'notifications.recipients' ), [ 'later@alastor-check.org' ] ) ] );
		$this->assertNotContains( $admin, array_column( Imports::undoable( Imports::get( 1 ) )['go'], 'value' ) );
		Imports::undo( 1 );
		$this->assertSame( [ $admin, 'later@alastor-check.org' ], Settings::get( 'notifications.recipients' ) );
	}

	public function test_a_full_settings_list_is_reported(): void {
		$full = array_map( static fn( $i ) => "wp-content/alastor-none-$i", range( 1, 100 ) );
		Settings::update( 'integrity', [ 'exclude' => $full ] );
		add_option( 'itsec-storage', [ 'file-change' => [ 'file_list' => [ 'wp-content/alastor-switch-test' ] ] ] );
		$done = $this->take( 'kadence' );
		$this->assertSame( 0, $done['done'] );
		$this->assertSame( 'wp-content/alastor-switch-test', $done['failed'][0]['value'] );
		Imports::undo( 1 );
		$this->assertSame( $full, Settings::get( 'integrity.exclude' ) );
	}

	public function test_long_lists_are_counted_and_a_full_import_works(): void {
		add_option( 'limit_login_blacklist', array_map( static fn( $i ) => '45.' . ( 100 + intdiv( $i, 250 ) ) . '.7.' . ( $i % 250 ), range( 0, 2009 ) ) );
		add_option( 'limit_login_whitelist', array_map( static fn( $i ) => '46.' . ( 100 + intdiv( $i, 250 ) ) . '.7.' . ( $i % 250 ), range( 0, 2004 ) ) );
		$plan = Plan::build( 'llar' );
		$this->assertSame( 15, $plan['more'] );
		$items = array_slice( array_filter( $plan['items'], static fn( $i ) => 'block' === $i['kind'] ), 0, Plan::MAX );
		$start = microtime( true );
		$this->assertSame( Plan::MAX, Imports::run( 'llar', $items )['done'] );
		$this->assertSame( Plan::MAX, Imports::undo( 1 )['done'] );
		$this->assertLessThan( 20, microtime( true ) - $start );
		$this->assertSame( [], Lists::all() );
	}

	public function test_a_cut_text_gives_no_half_address(): void {
		global $wpdb;
		$c    = $this->table( 'wfConfig', '`name` varchar(100) NOT NULL, `val` longblob, PRIMARY KEY (`name`)' );
		$list = str_pad( '45.83.20.1,', 199990, ' ' ) . '45.83.20.177';
		$wpdb->insert( $c, [ 'name' => 'whitelisted', 'val' => $list ] );
		$this->assertSame( [ '45.83.20.1' ], Sources::read( 'wordfence' )['allow'] );
	}

	public function test_reading_changes_nothing_of_the_other_plugin(): void {
		global $wpdb;
		$this->llar();
		$sql    = "SELECT option_name, option_value, autoload FROM $wpdb->options WHERE option_name LIKE 'limit\\_login\\_%' ORDER BY option_name";
		$before = $wpdb->get_results( $sql, ARRAY_A );
		$this->take( 'llar' );
		Imports::undo( 1 );
		$this->assertNotEmpty( $before );
		$this->assertSame( $before, $wpdb->get_results( $sql, ARRAY_A ) );
	}

	public function test_stored_objects_are_not_created(): void {
		global $wpdb;
		$wpdb->insert( $wpdb->options, [ 'option_name' => 'limit_login_whitelist', 'option_value' => 'O:8:"stdClass":1:{s:1:"a";s:1:"b";}', 'autoload' => 'no' ] );
		$this->assertSame( [], Sources::read( 'llar' )['login_allow'] );
	}

	/** Every route of this area, also ones that are added later. */
	public function test_no_route_answers_without_the_right_or_the_nonce(): void {
		$seen = 0;
		foreach ( rest_get_server()->get_routes( 'alastor/v1' ) as $route => $handlers ) {
			if ( ! preg_match( '~^/alastor/v1/switch(/|$)~', $route ) ) {
				continue;
			}
			foreach ( $handlers as $handler ) {
				foreach ( array_keys( $handler['methods'] ) as $method ) {
					++$seen;
					$q = new WP_REST_Request( $method, $route );
					wp_set_current_user( 0 );
					$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
					$this->assertTrue( is_wp_error( $handler['permission_callback']( $q ) ), "$method $route visitor" );
					$cap = static fn( $all ) => [ 'read' => true, 'edit_posts' => true, 'moderate_comments' => true ];
					wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
					add_filter( 'user_has_cap', $cap, 999 );
					$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
					$this->assertTrue( is_wp_error( $handler['permission_callback']( $q ) ), "$method $route editor" );
					remove_filter( 'user_has_cap', $cap, 999 );
					$q->set_header( 'X-WP-Nonce', 'wrong' );
					$this->assertTrue( is_wp_error( $handler['permission_callback']( $q ) ), "$method $route nonce" );
				}
			}
		}
		$this->assertGreaterThanOrEqual( 6, $seen );
	}

	public function test_a_program_file_is_never_left_out_of_a_check(): void {
		$names = [ 'a.PHP', 'b.phtml', 'c.php7', 'd.phar', '.htaccess', '.user.ini' ];
		foreach ( $names as $name ) {
			file_put_contents( $this->folder . '/' . $name, 'x' );
			$this->files[] = $this->folder . '/' . $name;
		}
		update_option( 'aio_wp_security_configs', [ 'aiowps_fcd_exclude_files' => implode( "\n", array_map( fn( $n ) => 'wp-content/alastor-switch-test/' . $n, $names ) ) . "\n../../\n/" ] );
		$this->assertSame( [ 'no' ], array_values( array_unique( array_column( Plan::build( 'aios' )['items'], 'state' ) ) ) );
	}
}
