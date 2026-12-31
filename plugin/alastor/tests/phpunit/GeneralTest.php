<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Audit, Db, Settings};
use Alastor\General\Module;
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

final class GeneralTest extends TestCase {

	use OwnTables;

	private static mixed $settings;
	private static mixed $setup;

	public static function setUpBeforeClass(): void {
		self::own_tables_on();
		self::$settings = get_option( 'alastor_settings' );
		self::$setup    = get_option( 'alastor_setup' );
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
	}

	public static function tearDownAfterClass(): void {
		update_option( 'alastor_settings', self::$settings );
		self::$setup ? update_option( 'alastor_setup', self::$setup, false ) : delete_option( 'alastor_setup' );
		self::own_tables_off();
	}

	private function call( string $method, string $path, array $args = [] ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		'GET' === $method ? $q->set_query_params( $args ) : $q->set_body_params( $args );
		return rest_do_request( $q );
	}

	private function confirmed( string $path, array $args = [] ): WP_REST_Response {
		$p = $this->call( 'POST', $path . '/preview', $args );
		return 200 === $p->get_status() ? $this->call( 'POST', $path, $args + [ 'token' => $p->get_data()['token'] ] ) : $p;
	}

	public function test_export_has_no_secret_and_import_round_trips(): void {
		Settings::update( 'channels', [ 'slack_url' => 'https://hooks.slack.com/services/T0/B0/zzsecretzz', 'log_days' => 33 ] );
		$file = wp_json_encode( Module::export_data() );
		$this->assertStringNotContainsString( 'zzsecretzz', $file );
		$this->assertStringNotContainsString( 'alenc1:', $file );
		$this->assertStringContainsString( 'channels.slack_url', $file );
		Settings::update( 'channels', [ 'log_days' => 60 ] );
		$preview = $this->call( 'POST', '/tools/import/preview', [ 'text' => $file ] )->get_data()['preview'];
		$this->assertSame( [ [ 'label' => 'channels.log_days', 'from' => '60', 'to' => '33' ] ], $preview['changes'] );
		$this->assertTrue( $this->confirmed( '/tools/import', [ 'text' => $file ] )->get_data()['ok'] );
		$this->assertSame( 33, Settings::get( 'channels.log_days' ) );
		$this->assertSame( 'https://hooks.slack.com/services/T0/B0/zzsecretzz', Settings::secret( 'channels.slack_url' ) );
	}

	public function test_import_refuses_other_files_and_ignores_strange_values(): void {
		$this->assertSame( 400, $this->call( 'POST', '/tools/import/preview', [ 'text' => '{"a":1}' ] )->get_status() );
		$bad = wp_json_encode( [ 'format' => 'alastor-settings', 'version' => 1, 'sections' => [ 'nope' => [ 'a' => 1 ], 'channels' => [ 'log_days' => 'x', 'slack_url' => 'https://hooks.slack.com/services/other', 'unknown' => true ] ] ] );
		$p   = $this->call( 'POST', '/tools/import/preview', [ 'text' => $bad ] )->get_data()['preview'];
		$this->assertSame( [], $p['changes'] );
		$this->assertStringContainsString( 'channels.slack_url', implode( ' ', $p['warnings'] ) );
	}

	public function test_reset_needs_a_token(): void {
		Settings::update( 'channels', [ 'log_days' => 44 ] );
		$this->assertSame( 400, $this->call( 'POST', '/tools/reset/channels' )->get_status() );
		$this->assertSame( 409, $this->call( 'POST', '/tools/reset/channels', [ 'token' => 'x' ] )->get_status() );
		$this->assertSame( 200, $this->confirmed( '/tools/reset/channels' )->get_status() );
		$this->assertSame( 60, Settings::get( 'channels.log_days' ) );
	}

	public function test_old_data_can_be_deleted_and_the_seal_stays_valid(): void {
		global $wpdb;
		$e = Db::table( 'events' );
		Audit::log( 'test.old', 'alastor general test', 'success' );
		$id = (int) $wpdb->get_var( "SELECT MAX(id) FROM $e WHERE object = 'alastor general test'" );
		$this->assertGreaterThan( 0, $id );
		$wpdb->query( "UPDATE $e SET created_at = 1000 WHERE object = 'alastor general test'" );
		\Alastor\Activity\Chain::restart();
		$out = $this->confirmed( '/tools/data/events', [ 'days' => 3000 ] )->get_data();
		$this->assertTrue( $out['ok'] );
		$this->assertSame( '0', $wpdb->get_var( "SELECT COUNT(*) FROM $e WHERE object = 'alastor general test'" ) );
		$s = \Alastor\Activity\Chain::begin();
		while ( empty( $s['end'] ) ) {
			$s = \Alastor\Activity\Chain::verify( $s );
		}
		$this->assertSame( [ [], [], 0 ], [ $s['missing'], $s['changed'], $s['relinked'] ] );
		$this->assertSame( 404, $this->call( 'POST', '/tools/data/users/preview' )->get_status() );
	}

	public function test_address_report_flags_an_unknown_proxy(): void {
		Settings::update( 'general', [ 'trusted_proxies' => [] ] );
		$_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.9';
		$a = Module::address();
		$this->assertTrue( $a['suspect'] );
		$this->assertSame( $a['remote'], $a['client'] );
		Settings::update( 'general', [ 'trusted_proxies' => [ '127.0.0.1' ], 'proxy_header' => 'X-Forwarded-For' ] );
		$a = Module::address();
		unset( $_SERVER['HTTP_X_FORWARDED_FOR'] );
		$this->assertFalse( $a['suspect'] );
		$this->assertSame( '203.0.113.9', $a['client'] );
	}

	public function test_setup_and_timeline(): void {
		$this->assertTrue( $this->call( 'POST', '/overview/setup', [ 'again' => true ] )->get_data()['needed'] );
		$this->assertSame( [ 'address' ], $this->call( 'POST', '/overview/setup', [ 'step' => 'address' ] )->get_data()['done'] );
		$this->assertFalse( $this->call( 'POST', '/overview/setup', [ 'finish' => true ] )->get_data()['needed'] );
		Audit::log( 'test.line', 'alastor general test', 'failed', [], 'warning' );
		foreach ( [ 'low', 'high' ] as $severity ) {
			\Alastor\Core\Findings::upsert( [ 'module' => 'generaltest', 'type' => 'sample', 'rule_id' => "GT-$severity", 'title' => 'Sample', 'severity' => $severity, 'confidence' => 'high', 'method' => 'heuristic', 'object_type' => 'file', 'object' => 'wp-content/alastor-general-test.txt' ] );
		}
		$line = $this->call( 'GET', '/overview/line' )->get_data();
		$this->assertSame( [ 'event', 'finding' ], array_values( array_intersect( [ 'event', 'finding' ], array_column( $line['back'], 'kind' ) ) ) );
		foreach ( $line['back'] as $x ) {
			$this->assertLessThanOrEqual( $line['now'], $x['time'] );
		}
		$this->assertSame( 200, $this->call( 'GET', '/overview' )->get_status() );
		$this->assertNotEmpty( $this->call( 'GET', '/tools/sections' )->get_data()['items'] );
	}

	public function test_report_days(): void {
		$zone = wp_timezone();
		$to   = time() + 14 * DAY_IN_SECONDS;
		$this->assertSame( [], Alastor\Overview\Module::report_days( 'off', $to ) );
		$weeks = Alastor\Overview\Module::report_days( 'weekly', $to );
		$this->assertCount( 2, $weeks );
		foreach ( $weeks as $t ) {
			$this->assertSame( '1 07:00', ( new DateTimeImmutable( "@$t" ) )->setTimezone( $zone )->format( 'N H:i' ) );
		}
		$month = Alastor\Overview\Module::report_days( 'monthly', time() + 31 * DAY_IN_SECONDS );
		$this->assertSame( '1 07:00', ( new DateTimeImmutable( '@' . $month[0] ) )->setTimezone( $zone )->format( 'j H:i' ) );
	}

	/** Looking at one file is not a scan of the site. */
	public function test_custom_scan_is_not_the_last_scan(): void {
		global $wpdb;
		$t   = Alastor\Core\Db::table( 'jobs' );
		$add = static function ( string $mode, int $at ) use ( $wpdb, $t ): int {
			$wpdb->insert( $t, [ 'type' => 'scanner.scan', 'state' => 'completed', 'scope' => wp_json_encode( [ 'mode' => $mode ] ), 'created_at' => $at, 'finished_at' => $at ] );
			return (int) $wpdb->insert_id;
		};
		$at  = time() + 50;
		$ids = [ $add( 'full', $at ), $add( 'custom', $at + 5 ) ];
		$got = $this->call( 'GET', '/overview/setup' )->get_data();
		$wpdb->query( "DELETE FROM $t WHERE id IN (" . implode( ',', $ids ) . ')' );
		$this->assertSame( 'scanner.scan', $got['scan_type'] );
		$this->assertSame( [ $at, 'full' ], [ $got['scanned_at'], $got['scan_mode'] ] );
	}
}
