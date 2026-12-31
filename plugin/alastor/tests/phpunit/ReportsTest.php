<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Db, Findings, Settings};
use Alastor\Reports\{Module, View};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

final class ReportsTest extends TestCase {

	use OwnTables;

	private static mixed $settings;
	private static mixed $logo;
	private static int $mark;

	public static function setUpBeforeClass(): void {
		self::own_tables_on();
		global $wpdb;
		self::$settings = get_option( 'alastor_settings' );
		self::$logo     = get_option( Module::LOGO );
		self::$mark     = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'reports' ) );
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		Findings::upsert( [ 'module' => 'reporttest', 'type' => 'sample', 'rule_id' => 'RT-1', 'title' => 'Report <script>x</script> sample', 'severity' => 'high', 'confidence' => 'medium', 'method' => 'heuristic', 'object_type' => 'file', 'object' => 'wp-content/<b>.txt', 'recommendation' => 'Look at it.' ] );
	}

	public static function tearDownAfterClass(): void {
		global $wpdb;
		update_option( 'alastor_settings', self::$settings );
		self::$logo ? update_option( Module::LOGO, self::$logo, false ) : delete_option( Module::LOGO );
		delete_option( 'alastor_report_last' );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'reports' ) . ' WHERE id > %d', self::$mark ) );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) . " WHERE module = 'reporttest'" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'deliveries' ) . " WHERE kind = 'report'" );
		self::own_tables_off();
	}

	private function call( string $method, string $path, array $args = [] ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		'GET' === $method ? $q->set_query_params( $args ) : $q->set_body_params( $args );
		return rest_do_request( $q );
	}

	public function test_create_show_export_delete(): void {
		$made = $this->call( 'POST', '/reports', [ 'days' => 7 ] )->get_data();
		$one  = $this->call( 'GET', '/reports/' . $made['id'] )->get_data();
		$this->assertGreaterThanOrEqual( 1, $one['data']['findings']['open']['high'] );
		$this->assertStringContainsString( 'Report &lt;script&gt;', $one['html'] );
		$this->assertStringNotContainsString( '<script', $one['html'] );
		foreach ( [ 'html', 'csv', 'json' ] as $f ) {
			$this->assertStringContainsString( ".$f\"", $this->call( 'GET', '/reports/' . $made['id'] . '/file/' . $f )->get_headers()['Content-Disposition'] );
		}
		$this->assertSame( 404, $this->call( 'GET', '/reports/' . $made['id'] . '/file/exe' )->get_status() );
		$this->assertSame( 200, $this->call( 'DELETE', '/reports/' . $made['id'] )->get_status() );
		$this->assertSame( 404, $this->call( 'GET', '/reports/' . $made['id'] )->get_status() );
	}

	public function test_the_event_list_names_no_person_and_no_visitor(): void {
		global $wpdb;
		$mark = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'events' ) );
		$login = wp_get_current_user()->user_login;
		foreach ( [ [ 'user.admin_created', 'alr-person' ], [ 'login.new_device', 'alr-person' ], [ 'session.ended', 'alr-person' ], [ 'firewall.ip_banned', '198.51.100.77' ], [ 'other.thing', '2001:db8::77' ], [ 'other.thing', $login ], [ 'recovery.used', 'user:77' ], [ 'other.thing', 'alr@example.org' ], [ 'plugin.deactivated', 'ALR sample plugin 1.2.3' ] ] as [ $action, $object ] ) {
			\Alastor\Core\Audit::log( $action, $object, 'success', [], 'warning' );
		}
		$data = \Alastor\Reports\Builder::build( time() - 60, time() + 60 );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'events' ) . ' WHERE id > %d', $mark ) );
		$rows = array_filter( \Alastor\Reports\View::rows( $data ), static fn( $r ) => 'event' === $r[0] );
		foreach ( [ wp_json_encode( $data['events'] ), wp_json_encode( array_values( $rows ) ) ] as $text ) {
			$this->assertStringContainsString( 'ALR sample plugin 1.2.3', (string) $text );
			foreach ( [ 'alr-person', '198.51.100.77', '2001:db8::77', 'user:77', 'alr@example.org', '"' . $login . '"' ] as $hidden ) {
				$this->assertStringNotContainsString( $hidden, (string) $text );
			}
		}
	}

	public function test_dates_are_checked(): void {
		$this->assertSame( 400, $this->call( 'POST', '/reports', [ 'from' => '2026-12-20', 'to' => '2026-12-01' ] )->get_status() );
		$this->assertSame( 400, $this->call( 'POST', '/reports', [ 'from' => '2099-01-01', 'to' => '2099-01-02' ] )->get_status() );
		$this->assertSame( 400, $this->call( 'POST', '/reports', [ 'from' => '2020-01-01', 'to' => '2026-01-01' ] )->get_status() );
		$this->assertSame( 200, $this->call( 'POST', '/reports', [ 'from' => '2026-12-01', 'to' => '2026-12-07' ] )->get_status() );
	}

	public function test_logo_accepts_pictures_only(): void {
		$png = base64_decode( 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==' );
		$this->assertStringStartsWith( 'data:image/png;base64,', Module::store_logo( $png )['logo'] );
		$this->assertInstanceOf( WP_Error::class, Module::store_logo( '<svg xmlns="http://www.w3.org/2000/svg"><script>1</script></svg>' ) );
		$this->assertInstanceOf( WP_Error::class, Module::store_logo( str_repeat( 'x', 400000 ) ) );
		$this->assertStringContainsString( 'data:image/png', View::html( Module::load( Module::make( time() - 86400, time(), '', 'manual' ) ), Module::brand() ) );
	}

	public function test_mail_has_the_report_attached_and_removes_the_file(): void {
		Settings::update( 'reports', [ 'recipients' => [ 'client@example.org' ], 'brand_name' => 'Studio & Co' ] );
		$GLOBALS['alastor_test_mail'] = [];
		$sent = Module::send( Module::load( Module::make( time() - 86400, time(), 'RT mail', 'manual' ) ), Module::recipients() );
		$this->assertTrue( $sent['ok'] );
		$mail = end( $GLOBALS['alastor_test_mail'] );
		$this->assertSame( [ 'client@example.org' ], $mail['to'] );
		$this->assertStringContainsString( 'Studio &amp; Co', $mail['message'] );
		$this->assertCount( 1, $mail['attachments'] );
		$this->assertFileDoesNotExist( $mail['attachments'][0] );
	}

	public function test_schedule_sends_only_when_due_and_once(): void {
		Settings::update( 'reports', [ 'schedule' => 'weekly' ] );
		delete_option( 'alastor_report_last' );
		$GLOBALS['alastor_test_mail'] = [];
		$m = new Module();
		$m->send_due();
		$m->send_due();
		$this->assertCount( '1' === wp_date( 'N' ) ? 1 : 0, $GLOBALS['alastor_test_mail'] );
	}
}
