<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Db, Findings, Http, Plugin, Rules, Settings};
use Alastor\Vulnerability\{Inventory, Known, Sources, Watch};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnSettings.php';

/** The list of known holes that comes 50
 *  ALASTOR, used when the outside services are refused. */
final class KnownHolesTest extends TestCase {

	use OwnSettings;

	private array $rows;
	private array $list;
	private int $asked = 0;

	protected function setUp(): void {
		global $wpdb;
		$this->own_settings_on();
		$this->rows = (array) $wpdb->get_results( 'SELECT * FROM ' . Db::table( 'vulns' ), ARRAY_A );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'vulns' ) );
		$all        = [ [ '', '', '999.2', 'lt' ] ];
		$this->list = [ 'theme' => [ 'twentytwentyfour' => [
			[ 'CVE-2025-90001', $all, 6.1, '2025-03-04', '' ],
			[ 'CVE-2025-10001', $all, 9.8, '2025-03-05', '2025-04-01' ],
			[ 'CVE-2020-00001', [ [ '', '', '0.0.1', 'lt' ] ], 9.8, '2020-01-01', '' ],
			// None of these may count or stop the page.
			[ 'CVE-2025-90002', 'text', 5, '', '' ], [ 'CVE-2025-90003', [ [ [], 1, '9', 'lt' ] ], 5, [], [] ], [ '<b>', $all, 5, '', '' ], 'x', [], null,
		] ], 'plugin' => [ 'odd' => 'text' ], 'core' => [] ];
		add_filter( 'alastor_rule_file', [ $this, 'list' ], 99, 2 );
		add_filter( 'pre_http_request', [ $this, 'ask' ], 1 );
		Known::forget();
	}

	protected function tearDown(): void {
		global $wpdb;
		remove_filter( 'alastor_rule_file', [ $this, 'list' ], 99 );
		remove_filter( 'pre_http_request', [ $this, 'ask' ], 1 );
		Known::forget();
		$wpdb->query( 'DELETE FROM ' . Db::table( 'vulns' ) );
		foreach ( $this->rows as $r ) {
			$wpdb->insert( Db::table( 'vulns' ), $r );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) . " WHERE module = 'vulnerability'" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'jobs' ) . " WHERE type = 'vulnerability.check'" ); // Switching the checks on starts one.
		$this->own_settings_off();
	}

	public function list( $json, string $file ) {
		return str_ends_with( $file, '/Vulnerability/rules/known.json' ) ? [ 'schema' => 1, 'version' => '9.0.0', 'updated' => '2026-12-28', 'data' => $this->list ] : $json;
	}

	public function ask(): WP_Error {
		++$this->asked;
		return new WP_Error( 'test', 'nothing leaves the test' );
	}

	private function theme(): array {
		return array_values( array_filter( Inventory::report(), static fn( $c ) => 'theme:twentytwentyfour' === $c['id'] ) )[0];
	}

	private function open(): array {
		return Findings::query( [ 'module' => 'vulnerability', 'type' => 'vulnerable_theme', 'status' => 'open' ] )['items'];
	}

	public function test_known_holes_are_found_without_any_outside_service(): void {
		Settings::update( 'vulnerability', [ 'enabled' => false ] );
		$t = $this->theme();
		$this->assertSame( [ 'CVE-2025-10001', 'CVE-2025-90001' ], array_column( $t['matches'], 'id' ), 'Used in attacks first; the old hole and broken rows are left out.' );
		$this->assertSame( [ 'vulnerable', true, '2025-04-01', '999.2', 'critical' ], [ $t['state'], $t['matches'][0]['exploited'], $t['matches'][0]['exploited_since'], $t['matches'][0]['fixed'], $t['matches'][0]['severity'] ] );
		$cron = Plugin::module( 'vulnerability' )->cron()['alastor_vulnerability_daily'];
		$this->assertSame( 'daily', $cron['interval'] );
		( $cron['callback'] )();
		$f = $this->open()[0];
		$this->assertStringContainsString( 'list inside ALASTOR, dated 2026-12-28', $f['limitation'] );
		$this->assertStringContainsString( 'OSV.dev (CC BY 4.0)', (string) wp_json_encode( $f, JSON_UNESCAPED_SLASHES ) );
		$this->assertStringContainsString( '1 known hole', Plugin::module( 'vulnerability' )->overview()['state']['text'] );
		$this->assertSame( 0, $this->asked, 'Nobody was asked.' );
	}

	public function test_a_part_without_a_match_is_not_called_clean(): void {
		$this->list = [ 'core' => [], 'plugin' => [], 'theme' => [] ];
		Known::forget();
		$this->assertSame( 'unchecked', $this->theme()['state'] );
		$this->assertSame( 'unknown', Plugin::module( 'vulnerability' )->overview()['state']['level'] );
	}

	public function test_a_private_name_is_compared_here(): void {
		Settings::update( 'vulnerability', [ 'enabled' => true, 'private' => [ 'twentytwentyfour' ] ] );
		$this->assertSame( 'vulnerable', $this->theme()['state'] );
	}

	public function test_a_current_answer_of_the_service_counts_more(): void {
		global $wpdb;
		Watch::settle();
		$this->assertCount( 1, $this->open() );
		$wpdb->insert( Db::table( 'vulns' ), [ 'kind' => 'theme', 'slug' => 'twentytwentyfour', 'records' => '[]', 'raw' => '[]', 'wpv_at' => time(), 'osv_at' => time() ] );
		$this->assertSame( [ 'none', [] ], [ $this->theme()['state'], $this->theme()['matches'] ] );
		Watch::settle();
		$this->assertCount( 0, $this->open() );
		$wpdb->query( 'UPDATE ' . Db::table( 'vulns' ) . ' SET osv_at = 1000000' );
		$this->assertCount( 2, $this->theme()['matches'], 'An answer that is too old counts no more.' );
		$wpdb->query( 'UPDATE ' . Db::table( 'vulns' ) . ' SET wpv_at = 0, osv_at = 0' );
		$this->assertCount( 2, $this->theme()['matches'], 'Neither does a service that never answered.' );
	}

	public function test_the_report_is_worked_out_once_until_something_changes(): void {
		global $wpdb;
		$kev = [];
		$set = static function () use ( &$kev ) {
			return $kev;
		};
		$offer = static fn() => (object) [ 'response' => [ 'twentytwentyfour' => [ 'new_version' => '998.1' ] ] ];
		add_filter( 'pre_option_' . Sources::KEV, $set );
		try {
			$first = Inventory::report();
			$made  = Inventory::$made;
			$this->assertSame( $first, Inventory::report() );
			Watch::settle();
			$this->assertSame( $made, Inventory::$made, 'The same data is compared once.' );

			$kev = [ 'ids' => [ 'CVE-2025-90001' => '2025-05-05' ] ];
			$this->assertSame( '2025-05-05', array_column( $this->theme()['matches'], 'exploited_since', 'id' )['CVE-2025-90001'], 'A new list of used holes counts.' );
			$this->assertSame( ++$made, Inventory::$made );

			$this->list['theme']['twentytwentyfour'] = [];
			Known::forget();
			$this->assertSame( [ 'unchecked', [] ], [ $this->theme()['state'], $this->theme()['matches'] ], 'So does another built-in list.' );
			$this->assertSame( ++$made, Inventory::$made );

			Settings::update( 'vulnerability', [ 'private' => [ 'twentytwentyfour' ] ] );
			$this->assertSame( 'private', $this->theme()['state'], 'So does a setting.' );
			Settings::update( 'vulnerability', [ 'private' => [] ] );

			$wpdb->insert( Db::table( 'vulns' ), [ 'kind' => 'theme', 'slug' => 'twentytwentyfour', 'records' => '[]', 'raw' => '[]', 'wpv_at' => time(), 'osv_at' => time() ] );
			$this->assertSame( 'none', $this->theme()['state'], 'So does an answer of a service.' );
			$wpdb->query( 'UPDATE ' . Db::table( 'vulns' ) . ' SET closed = 1' );
			$this->assertTrue( $this->theme()['closed'] );
			$wpdb->query( 'UPDATE ' . Db::table( 'vulns' ) . ' SET wpv_at = 1000000, osv_at = 1000000' );
			$this->assertSame( 'stale', $this->theme()['state'] );

			add_filter( 'site_transient_update_themes', $offer );
			$this->assertSame( '998.1', $this->theme()['update'], 'So does an update that is offered.' );
			remove_filter( 'site_transient_update_themes', $offer );
			$this->assertNotSame( '998.1', $this->theme()['update'] );
		} finally {
			remove_filter( 'pre_option_' . Sources::KEV, $set );
			remove_filter( 'site_transient_update_themes', $offer );
		}
	}

	public function test_the_list_that_comes_with_the_plugin(): void {
		remove_filter( 'alastor_rule_file', [ $this, 'list' ], 99 );
		Known::forget();
		$info = Known::info();
		$this->assertGreaterThan( 100, $info['holes'] );
		$this->assertMatchesRegularExpression( '/^\d{4}-\d\d-\d\d$/', $info['date'] );
		$read = 0;
		foreach ( [ 'core', 'plugin', 'theme' ] as $kind ) {
			$list = Rules::data( 'vulnerability/known' )[ $kind ];
			$this->assertIsArray( $list, 'A pack needs all three.' );
			foreach ( $list as $slug => $rows ) {
				$records = Known::records( $kind, (string) $slug );
				$this->assertCount( count( $rows ), $records, "$kind $slug" );
				foreach ( $records as $r ) {
					$this->assertNotEmpty( $r['ranges'], $r['id'] );
					$this->assertNotSame( '', $r['ranges'][0]['max'], 'A hole without an end would match every version.' );
				}
				$read += count( $records );
			}
		}
		$this->assertSame( $info['holes'], $read );
	}
}
