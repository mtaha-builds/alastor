<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Db, Findings, SiteHealth};
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UndoesEverything.php';

final class SiteHealthTest extends TestCase {

	use UndoesEverything;

	protected function setUp(): void {
		require_once ABSPATH . 'wp-admin/includes/admin.php';
		$this->begin();
		global $wpdb;
		$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'jobs' ) );
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
	}

	protected function tearDown(): void {
		$this->undo();
	}

	private function run_test( string $id ): array {
		$r = ( WP_Site_Health::get_tests()['direct'][ "alastor_$id" ]['test'] )();
		$this->assertSame( "alastor_$id", $r['test'] );
		foreach ( [ 'label', 'status', 'badge', 'description', 'actions' ] as $k ) {
			$this->assertArrayHasKey( $k, $r );
		}
		return $r;
	}

	private function finding( string $severity, string $title ): void {
		Findings::upsert( [ 'module' => 'scanner', 'type' => 'x', 'rule_id' => 'T-' . md5( $title ), 'title' => $title, 'severity' => $severity, 'confidence' => 'high', 'method' => 'signature', 'object_type' => 'file', 'object' => $title, 'reason' => 'test' ] );
	}

	private function scan( int $age, string $state = 'completed' ): void {
		global $wpdb;
		$wpdb->insert( Db::table( 'jobs' ), [ 'type' => 'scanner.scan', 'state' => $state, 'created_at' => time() - $age, 'finished_at' => time() - $age ] );
	}

	public function test_findings_by_severity(): void {
		$this->assertSame( 'good', $this->run_test( 'findings' )['status'] );
		$this->finding( 'high', 'Sample high' );
		$this->assertSame( 'recommended', $this->run_test( 'findings' )['status'] );
		$this->finding( 'critical', 'Sample <b>critical</b>' );
		$r = $this->run_test( 'findings' );
		$this->assertSame( 'critical', $r['status'] );
		$this->assertStringContainsString( 'critical', $r['description'] );
		$this->assertStringNotContainsString( '<b>', $r['description'] );
	}

	public function test_names_are_only_for_people_who_manage_alastor(): void {
		$this->finding( 'critical', 'Sample secret name' );
		wp_set_current_user( 0 );
		$r = $this->run_test( 'findings' );
		$this->assertSame( 'critical', $r['status'] );
		$this->assertStringNotContainsString( 'secret', implode( ' ', [ $r['label'], $r['description'], $r['actions'] ] ) );
		$this->assertSame( '', $r['actions'] );
		$this->assertArrayNotHasKey( 'findings', SiteHealth::fields() );
	}

	public function test_an_unreadable_table_is_not_good_news(): void {
		global $wpdb;
		$break = static fn( $q ) => str_contains( $q, 'alastor_findings' ) ? 'SELECT nothing FROM alastor_no_such_table' : $q;
		add_filter( 'query', $break );
		$quiet = $wpdb->suppress_errors( true );
		$r     = $this->run_test( 'findings' );
		$wpdb->suppress_errors( $quiet );
		remove_filter( 'query', $break );
		$this->assertSame( 'recommended', $r['status'] );
		$this->assertStringContainsString( 'could not read', $r['label'] );
	}

	public function test_age_of_the_scan(): void {
		$this->assertSame( 'recommended', $this->run_test( 'scan' )['status'], 'never scanned is not good' );
		$this->scan( 60 * DAY_IN_SECONDS );
		$this->assertSame( 'recommended', $this->run_test( 'scan' )['status'] );
		$this->scan( HOUR_IN_SECONDS, 'completed_with_warnings' );
		$r = $this->run_test( 'scan' );
		$this->assertSame( 'good', $r['status'] );
		$this->assertStringContainsString( 'may not have been read', $r['description'] );
	}

	public function test_late_tasks(): void {
		wp_clear_scheduled_hook( 'alastor_core_daily' );
		wp_schedule_event( time() + 600, 'daily', 'alastor_core_daily' );
		foreach ( array_keys( \Alastor\Core\Cron::events() ) as $hook ) {
			$at = wp_next_scheduled( $hook );
			if ( $at && $at < time() ) {
				wp_unschedule_event( $at, $hook );
			}
		}
		$this->assertSame( 'good', $this->run_test( 'tasks' )['status'] );
		wp_clear_scheduled_hook( 'alastor_core_daily' );
		wp_schedule_event( time() - DAY_IN_SECONDS, 'daily', 'alastor_core_daily' );
		$this->assertSame( 'recommended', $this->run_test( 'tasks' )['status'] );
	}

	public function test_opening_the_page_starts_nothing_and_promises_nothing(): void {
		$sent = 0;
		$spy  = static function ( $x ) use ( &$sent ) {
			++$sent;
			return new WP_Error( 'test', 'offline' );
		};
		add_filter( 'pre_http_request', $spy, 1 );
		$text = '';
		foreach ( [ 'findings', 'scan', 'protection', 'tasks' ] as $id ) {
			$r     = $this->run_test( $id );
			$text .= ' ' . $r['label'] . ' ' . $r['description'];
		}
		SiteHealth::fields();
		remove_filter( 'pre_http_request', $spy, 1 );
		$this->assertSame( 0, $sent );
		$this->assertSame( [], \Alastor\Core\Jobs::history( '', 5 ) );
		$this->assertDoesNotMatchRegularExpression( '/site is (secure|safe|clean)|100 ?%/i', $text );
	}

	public function test_what_is_private_stays_out_of_the_copy(): void {
		require_once ABSPATH . 'wp-admin/includes/class-wp-debug-data.php';
		$this->finding( 'critical', 'Sample' );
		$all  = apply_filters( 'debug_information', [] );
		$copy = WP_Debug_Data::format( $all, 'debug' );
		$this->assertStringContainsString( ALASTOR_VERSION, $copy );
		foreach ( [ 'findings', 'updates', 'scan', 'holes', 'failed', 'disabled', 'firewall' ] as $id ) {
			$this->assertTrue( $all['alastor']['fields'][ $id ]['private'], $id );
			$this->assertDoesNotMatchRegularExpression( "/^$id:/m", $copy );
		}
		$this->assertStringNotContainsString( str_replace( '\\', '/', ABSPATH ), str_replace( '\\', '/', $copy ) );
	}
}
