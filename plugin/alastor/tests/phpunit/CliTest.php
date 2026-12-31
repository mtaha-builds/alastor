<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Checkup\Stages;
use Alastor\Core\{Cli, Db, Findings, Jobs, Paths, Settings};
use Alastor\Scanner\ScanJob;
use PHPUnit\Framework\TestCase;

/** Commands that a script can rely on. */
final class CliTest extends TestCase {

	private static string $dir;
	private static mixed $settings;
	private int $job = PHP_INT_MAX;

	public static function setUpBeforeClass(): void {
		self::$dir      = Paths::root() . 'wp-content/alastor-cli-test';
		self::$settings = get_option( Settings::OPTION );
		wp_mkdir_p( self::$dir );
	}

	public static function tearDownAfterClass(): void {
		array_map( 'unlink', glob( self::$dir . '/*' ) );
		rmdir( self::$dir );
		update_option( Settings::OPTION, self::$settings );
	}

	protected function setUp(): void {
		global $wpdb;
		if ( Jobs::active( ScanJob::TYPE ) ) {
			$this->markTestSkipped( 'A scan is running on this test site.' );
		}
		$this->job = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'jobs' ) );
		array_map( 'unlink', glob( self::$dir . '/*' ) );
		Settings::update( 'scanner', [ 'exclude' => [], 'disabled_rules' => [], 'max_mb' => 5 ] );
	}

	protected function tearDown(): void {
		global $wpdb;
		foreach ( [ 'scan_hits', 'scan_skips' ] as $t ) {
			$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( $t ) . ' WHERE scan_id > %d', $this->job ) ); // phpcs:ignore
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'scan_files' ) . " WHERE path LIKE '%alastor-cli-test%'" ); // phpcs:ignore
		$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) . " WHERE object LIKE '%alastor-cli-test%'" ); // phpcs:ignore
		$wpdb->query( 'DELETE FROM ' . Db::table( 'suppressions' ) . " WHERE object LIKE '%alastor-cli-test%'" ); // phpcs:ignore
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'jobs' ) . ' WHERE id > %d AND type = %s', $this->job, ScanJob::TYPE ) ); // phpcs:ignore
	}

	private function scan( array $options = [] ): array {
		return Cli::call( 'scan', [], $options + [ 'folder' => self::$dir ] );
	}

	/** Harmless: put together here, never run, removed afterwards. */
	private function bad_file(): void {
		file_put_contents( self::$dir . '/sample.php', '<?php ' . 'ev' . 'al( $_' . 'POST["a"] );' );
	}

	public function test_scan_without_options_ends_as_before(): void {
		$this->bad_file();
		$out = $this->scan();
		$this->assertSame( [ true, 0 ], [ $out['ok'], $out['code'] ] );
		$this->assertStringContainsString( 'CRITICAL', $out['output'] );
		$this->assertMatchesRegularExpression( '/Read 1 files, 0 unchanged, 0 database entries\. Not checked: 0\.\nSuccess: 1 findings\.$/', $out['output'] );
		$this->assertSame( 0, Cli::call( 'scan', [], [ 'path' => self::$dir ] )['code'], 'The old name still works from PHP.' );
	}

	public function test_scan_numbers(): void {
		file_put_contents( self::$dir . '/fine.php', '<?php echo 1;' );
		$this->assertSame( 0, $this->scan( [ 'fail-on' => 'info' ] )['code'] );
		$this->bad_file();
		$out = $this->scan( [ 'fail-on' => 'high' ] );
		$this->assertSame( 1, $out['code'] );
		$this->assertStringNotContainsString( 'Success', $out['output'] );
		$this->assertSame( 1, $this->scan( [ 'fail-on' => 'CRITICAL' ] )['code'], 'A known file with a finding counts again.' );
		$id = (int) Findings::query( [ 'module' => 'scanner', 'search' => 'alastor-cli-test' ] )['items'][0]['id'];
		$this->assertTrue( Findings::set_status( $id, 'dismissed', 'Test' ) );
		$this->assertSame( 0, $this->scan( [ 'fail-on' => 'high' ] )['code'], 'Dismissed by a person.' );
	}

	public function test_scan_that_could_not_read_everything(): void {
		Settings::update( 'scanner', [ 'max_mb' => 1 ] );
		file_put_contents( self::$dir . '/large.php', '<?php //' . str_repeat( 'a', MB_IN_BYTES + 1 ) );
		$out = $this->scan( [ 'fail-on' => 'low' ] );
		$this->assertSame( 2, $out['code'], $out['output'] );
		$this->assertStringContainsString( 'Not everything was checked', $out['output'] );
		$this->bad_file();
		$this->assertSame( 1, $this->scan( [ 'fail-on' => 'low' ] )['code'], 'Found is the stronger answer.' );
	}

	public function test_an_error_is_never_the_number_for_found(): void {
		$this->assertSame( 2, Cli::call( 'scan', [], [ 'folder' => 'no/such/place', 'fail-on' => 'high' ] )['code'] );
		$this->assertSame( 1, Cli::call( 'scan', [], [ 'folder' => 'no/such/place' ] )['code'] );
		foreach ( [ 'scan', 'integrity', 'vulnerabilities', 'findings', 'checkup' ] as $name ) {
			foreach ( [ 'severe', true, '' ] as $level ) {
				$out = Cli::call( $name, [], [ 'fail-on' => $level ] );
				$this->assertSame( 2, $out['code'], $name );
				$this->assertStringContainsString( 'critical, high, medium, low, info', $out['output'] );
			}
		}
	}

	public function test_scan_as_json(): void {
		$this->assertSame( [], json_decode( $this->scan( [ 'format' => 'json' ] )['output'], true ) );
		$this->bad_file();
		$out  = $this->scan( [ 'format' => 'json', 'fail-on' => 'high' ] );
		$rows = json_decode( $out['output'], true );
		$this->assertSame( 1, $out['code'] );
		$this->assertSame( [ 'severity', 'confidence', 'status', 'rule_id', 'object', 'title' ], array_keys( $rows[0] ) );
		$this->assertStringEndsWith( 'alastor-cli-test/sample.php', $rows[0]['object'] );
	}

	public function test_lists_of_findings(): void {
		$this->scan();
		$add = static fn( string $module, string $severity ) => Findings::upsert( [ 'module' => $module, 'type' => 'test', 'rule_id' => 'AL-TEST-CLI', 'title' => 'Test', 'severity' => $severity, 'confidence' => 'high', 'method' => 'configuration', 'object_type' => 'file', 'object' => 'alastor-cli-test/' . $module, 'reason' => 'Test' ] );
		$add( 'clitest', 'medium' );
		$this->assertSame( 0, Cli::call( 'findings', [], [ 'module' => 'clitest', 'fail-on' => 'high' ] )['code'] );
		$this->assertSame( 1, Cli::call( 'findings', [], [ 'module' => 'clitest', 'fail-on' => 'medium' ] )['code'] );
		$this->assertSame( 0, Cli::call( 'findings', [], [ 'module' => 'clitest' ] )['code'] );
		$add( 'vulnerability', 'critical' );
		$this->assertSame( 1, Cli::call( 'vulnerabilities', [], [ 'fail-on' => 'critical' ] )['code'] );
		$add( 'integrity', 'critical' );
		$this->assertSame( 1, Cli::call( 'integrity', [], [ 'list' => true, 'fail-on' => 'critical' ] )['code'] );
		$this->assertSame( 2, Cli::call( 'integrity', [], [ 'list' => true, 'part' => 'plugin:not-there', 'fail-on' => 'critical' ] )['code'], 'A part without a result is not fine.' );
	}

	public function test_gaps_of_a_check_up(): void {
		$row = static fn( string $id, string $state ) => [ 'id' => $id, 'state' => $state, 'job_id' => 0 ];
		$this->assertTrue( Stages::has_gap( $row( 'scan', 'unknown' ) ) );
		$this->assertTrue( Stages::has_gap( $row( 'backup', 'problem' ) ) );
		$this->assertFalse( Stages::has_gap( $row( 'updates', 'attention' ) ) );
		$this->assertFalse( Stages::has_gap( $row( 'hardening', 'ok' ) ) );
	}

	public function test_settings_export_leaves_secrets_out(): void {
		Settings::update( 'channels', [ 'slack_url' => 'https://hooks.slack.com/services/T0/B0/zzsecretzz', 'log_days' => 33 ] );
		$text = Cli::call( 'settings', [ 'export' ] )['output'];
		$this->assertStringNotContainsString( 'zzsecretzz', $text );
		$this->assertStringNotContainsString( 'alenc1:', $text );
		$this->assertContains( 'channels.slack_url', json_decode( $text, true )['left_out'] );
	}

	public function test_settings_cannot_be_imported_by_command(): void {
		Settings::update( 'channels', [ 'log_days' => 60 ] );
		$file = self::$dir . '/settings.json';
		file_put_contents( $file, wp_json_encode( [ 'format' => 'alastor-settings', 'version' => 1, 'sections' => [ 'channels' => [ 'log_days' => 41 ] ] ] ) );
		foreach ( [ [], [ 'import' ], [ 'import', $file ], [ 'other' ] ] as $args ) {
			$this->assertSame( 1, Cli::call( 'settings', $args, [ 'yes' => true ] )['code'], implode( ' ', $args ) );
		}
		$this->assertSame( 60, Settings::get( 'channels.log_days' ) );
	}
}
