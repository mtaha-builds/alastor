<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Budget, Cli, Db, Findings, Jobs, Settings};
use Alastor\OutsideScan\{Import, ImportJob, Kinds, Module, Queue};
use PHPUnit\Framework\TestCase;

/**
 * Runs the command line file on small folders that look like a WordPress site. Samples are harmless, are put
 * together at run time and never run.
 */
final class OutsideScanTest extends TestCase {

	private static int $admin;
	private static mixed $saved;
	private string $dir;

	public static function setUpBeforeClass(): void {
		self::$admin = (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0];
		self::$saved = get_option( Import::OPTION, null );
		Db::install();
	}

	public static function tearDownAfterClass(): void {
		null === self::$saved ? delete_option( Import::OPTION ) : update_option( Import::OPTION, self::$saved, false );
	}

	protected function setUp(): void {
		wp_set_current_user( self::$admin );
		delete_option( Import::OPTION );
		$this->dir = str_replace( '\\', '/', realpath( sys_get_temp_dir() ) ) . '/alastor-outside-' . bin2hex( random_bytes( 4 ) );
		$this->put( 'wp-includes/version.php', "<?php\n\$wp_version = '6.9';\n" );
		$this->put( 'wp-admin/index.php', "<?php\n// admin\n" );
		$this->put( 'index.php', "<?php\n// front\n" );
		mkdir( $this->dir . '/wp-content' );
		$this->put( 'wp-config.php', "<?php\ndefine( 'DB_NAME', 'no_such_database' );\n" );
		$sums = [];
		foreach ( [ 'wp-includes/version.php', 'wp-admin/index.php', 'index.php' ] as $f ) {
			$sums[ $f ] = md5_file( "$this->dir/$f" );
		}
		file_put_contents( $this->dir . '.sums', json_encode( [ 'checksums' => $sums ] ) );
	}

	protected function tearDown(): void {
		global $wpdb;
		foreach ( Jobs::active( ImportJob::TYPE ) as $job ) {
			Jobs::cancel( $job->id );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'outside_queue' ) );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) . " WHERE module = 'outside_scan' AND object LIKE '%alastor-outside-test%'" );
		foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $this->dir, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::CHILD_FIRST ) as $f ) {
			$f->isDir() ? rmdir( $f ) : unlink( $f );
		}
		rmdir( $this->dir );
		array_map( 'unlink', glob( $this->dir . '.*' ) );
	}

	private function put( string $rel, string $text ): void {
		wp_mkdir_p( dirname( "$this->dir/$rel" ) );
		file_put_contents( "$this->dir/$rel", $text );
	}

	/** @return array{0:int,1:string,2:string} Exit code, output, errors. */
	private function cli( array $args, ?string $script = null ): array {
		$p   = proc_open( array_merge( [ PHP_BINARY, $script ?? ALASTOR_DIR . 'tools/alastor-scan.php' ], $args ), [ 1 => [ 'file', $this->dir . '.out', 'w' ], 2 => [ 'file', $this->dir . '.err', 'w' ] ], $pipes );
		$end = proc_close( $p );
		return [ $end, (string) file_get_contents( $this->dir . '.out' ), (string) file_get_contents( $this->dir . '.err' ) ];
	}

	private function scan( array $more = [] ): array {
		[ $exit, $out, $err ] = $this->cli( array_merge( [ '--path=' . $this->dir, '--checksums=' . $this->dir . '.sums', '--manifest=' . $this->manifest(), '--json' ], $more ) );
		$json                 = json_decode( $out, true );
		$this->assertIsArray( $json, $out . $err );
		$this->assertSame( $exit, $json['exit'] );
		return $json;
	}

	/** A list of the files as they are now, because the tree changes during development. */
	private function manifest(): string {
		static $text = null;
		$text      ??= $this->cli( [ '--print-manifest' ] )[1];
		file_put_contents( $this->dir . '.list', $text );
		return $this->dir . '.list';
	}

	private static function ids( array $json, string $object ): array {
		return array_column( array_filter( $json['findings'], static fn( $f ) => $f['object'] === $object ), 'rule_id' );
	}

	/** Harmless: nothing runs it. */
	private static function sample(): string {
		return '<?php ev' . 'al( $_' . 'POST["a"] );';
	}

	private function call( string $method, string $path, array $args = [] ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		$q->set_body_params( $args );
		return rest_do_request( $q );
	}

	/** Sends a result as the screen does and works the job to its end. @return array Saved result. */
	private function import( array $json ): array {
		$got = $this->call( 'POST', '/outside-scan/import', [ 'text' => json_encode( $json ), 'other_path' => true ] );
		$this->assertSame( 200, $got->get_status(), json_encode( $got->get_data() ) );
		$job = Jobs::run_to_end( $got->get_data()['job']['id'], 50 );
		$this->assertSame( 'completed', $job->state, $job->error );
		return $this->call( 'GET', '/outside-scan' )->get_data()['last'];
	}

	/** A valid result with this many findings, without running the scan. */
	private function made( int $n, array $more = [] ): array {
		$out = [];
		for ( $i = 0; $i < $n; $i++ ) {
			$out[] = [ 'rule_id' => 'OS-CORE-CHANGED', 'object' => "wp-admin/alastor-outside-test/$i.php", 'severity' => 'high', 'evidence' => [ 'line' => 1 ] ];
		}
		return $more + [
			'format' => Kinds::FORMAT, 'schema' => Kinds::SCHEMA, 'started' => time() - 60, 'finished' => time() - 30, 'path' => '/srv/other', 'wordpress' => '6.9', 'complete' => true,
			'own' => [ 'state' => 'ok' ], 'core' => [ 'state' => 'compared', 'checked' => 3 ], 'exclude' => [], 'since' => 1, 'counts' => [ 'listed' => 4, 'read' => 4, 'verified' => 3, 'excluded' => 0 ],
			'unread' => [ 'total' => 0, 'reasons' => [], 'examples' => [] ], 'warnings' => [], 'findings_total' => $n, 'findings' => $out, 'lists' => [], 'list_totals' => [],
		];
	}

	private static function mine(): int {
		return Findings::query( [ 'module' => 'outside_scan', 'search' => 'alastor-outside-test', 'per_page' => 1 ] )['total'];
	}

	public function test_what_the_owner_left_out_is_no_all_clear(): void {
		$base = [ '--path=' . $this->dir, '--manifest=' . $this->manifest(), '--quiet' ];
		$sums = '--checksums=' . $this->dir . '.sums';
		$this->put( 'wp-content/themes/a.php', "<?php\n// theme\n" );
		foreach ( [ [ $sums, '--exclude=**' ], [ $sums, '--exclude=wp-content' ], [ '--no-core' ], [ '--no-core', '--exclude=wp-content/themes/a.php' ] ] as $more ) {
			[ $exit, $out ] = $this->cli( array_merge( $base, $more ) );
			$this->assertSame( 2, $exit, implode( ' ', $more ) );
			$this->assertStringNotContainsString( 'everything was checked and', $out );
			$this->assertStringContainsString( 'This is not an all-clear', $out );
			$this->assertStringContainsString( in_array( '--no-core', $more, true ) ? 'not compared with checksums' : 'left out with --exclude', $out );
			[ , $json ] = $this->cli( array_merge( $base, $more, [ '--json' ] ) );
			$json       = json_decode( $json, true );
			$this->assertFalse( $json['complete'] );
			$this->assertSame( 2, $json['exit'] );
			$this->assertFalse( Import::read( json_encode( $json ) )['complete'] );
		}
		// A pattern that leaves out nothing changes nothing, here and in the import.
		$json = $this->scan( [ '--exclude=wp-content/cache' ] );
		$this->assertSame( 0, $json['exit'] );
		$this->assertTrue( Import::read( json_encode( $json ) )['complete'] );
		// A WordPress file that is missing and left out is counted as left out.
		unlink( $this->dir . '/index.php' );
		$json = $this->scan( [ '--exclude=index.php' ] );
		$this->assertSame( [], $json['findings'] );
		$this->assertSame( 1, $json['counts']['excluded'] );
		$this->assertSame( 2, $json['exit'] );
	}

	public function test_import_goes_on_where_it_was_stopped(): void {
		$got = $this->call( 'POST', '/outside-scan/import', [ 'text' => json_encode( $this->made( 65, [ 'complete' => false ] ) ), 'other_path' => true ] );
		$id  = $got->get_data()['job']['id'];
		$this->assertSame( 0, self::mine(), 'The request itself only checks and queues.' );
		$this->assertSame( 66, Queue::count( Jobs::get( $id )->scope['batch'] ) );
		$again = $this->call( 'POST', '/outside-scan/import', [ 'text' => json_encode( $this->made( 1 ) ), 'other_path' => true ] );
		$this->assertSame( 409, $again->get_status(), 'One import at a time.' );
		$this->assertSame( 66, Queue::count( Jobs::get( $id )->scope['batch'] ), 'The refused one does not disturb the first.' );

		$job = Jobs::run( $id, new Budget( 0 ) );
		$this->assertSame( 'running', $job->state );
		$this->assertGreaterThan( 0, self::mine() );
		$this->assertLessThan( 65, self::mine() );
		$this->assertFalse( get_option( Import::OPTION ), 'No result before the end.' );
		$this->assertNull( $this->call( 'GET', '/outside-scan' )->get_data()['last'] );
		// PHP was stopped after storing, before the position was saved: the same part comes again.
		global $wpdb;
		$c        = $job->checkpoint;
		$c['seq'] = 0;
		$c['hidden'] = $c['seen'] = 0;
		$wpdb->update( Db::table( 'jobs' ), [ 'checkpoint' => Db::encode( $c ), 'lock_token' => 'dead', 'lock_until' => 1 ], [ 'id' => $id ] );
		$job = Jobs::run_to_end( $id, 50 );
		$this->assertSame( 'completed', $job->state, $job->error );
		$last = get_option( Import::OPTION );
		$this->assertSame( [ 65, 65, 65, 0 ], [ $last['imported'], $last['added'], $last['hidden'], $last['closed'] ] );
		$this->assertSame( 65, self::mine() );
		$this->assertSame( 0, Queue::count( $job->scope['batch'] ), 'The uploaded result is deleted.' );
		$this->assertSame( [ 65, 0 ], [ $this->import( $this->made( 65, [ 'complete' => false ] ) )['imported'], get_option( Import::OPTION )['added'] ] );
	}

	public function test_a_stopped_import_leaves_no_result(): void {
		$got = $this->call( 'POST', '/outside-scan/import', [ 'text' => json_encode( $this->made( 30 ) ), 'other_path' => true ] );
		$id  = $got->get_data()['job']['id'];
		$batch = Jobs::get( $id )->scope['batch'];
		Jobs::run( $id, new Budget( 0 ) );
		Jobs::cancel( $id );
		$this->assertSame( 'cancelled', Jobs::get( $id )->state );
		$this->assertSame( 0, Queue::count( $batch ) );
		$this->assertFalse( get_option( Import::OPTION ) );

		// The uploaded result is lost: the job says so and does not report success.
		$id = Import::queue( json_encode( $this->made( 30 ) ), true );
		Queue::forget( Jobs::get( $id )->scope['batch'] );
		$job = Jobs::run_to_end( $id, 50 );
		$this->assertSame( 'failed', $job->state );
		$this->assertStringContainsString( 'Import the file again', $job->error );
		$this->assertFalse( get_option( Import::OPTION ) );
	}

	public function test_closing_goes_on_where_it_was_stopped(): void {
		if ( Findings::query( [ 'module' => 'outside_scan', 'status' => 'open', 'per_page' => 1 ] )['total'] ) {
			$this->markTestSkipped( 'This test site has open results of a person.' );
		}
		$this->import( $this->made( 50 ) );
		$id = Import::queue( json_encode( $this->made( 5 ) ), true );
		for ( $i = 0; $i < 200 && in_array( Jobs::get( $id )->state, [ 'queued', 'running' ], true ); $i++ ) {
			Jobs::run( $id, new Budget( 0 ) );
		}
		$last = get_option( Import::OPTION );
		$this->assertSame( [ 5, 0, 45 ], [ $last['imported'], $last['added'], $last['closed'] ] );
		$this->assertSame( 5, Findings::query( [ 'module' => 'outside_scan', 'status' => 'open', 'per_page' => 1 ] )['total'] );
		// Not everything checked: nothing is closed.
		$this->assertSame( 0, $this->import( $this->made( 0, [ 'counts' => [ 'listed' => 1, 'read' => 1, 'verified' => 0, 'excluded' => 1 ] ] ) )['closed'] );
		$this->assertSame( 5, Findings::query( [ 'module' => 'outside_scan', 'status' => 'open', 'per_page' => 1 ] )['total'] );
	}

	public function test_findings_of_unknown_rules_are_no_all_clear(): void {
		$json                           = $this->made( 1 );
		$json['findings'][0]['rule_id'] = 'AL-NEW-999';
		$last                           = $this->import( $json );
		$this->assertSame( [ 0, 1, 1, 0, false ], [ $last['imported'], $last['findings_total'], $last['unknown'], $last['closed'], $last['complete'] ] );
	}

	public function test_severity_comes_from_the_rules(): void {
		$json = $this->made( 0, [ 'complete' => false ] );
		$want = [];
		foreach ( [ 'AL-PHP-120', 'AL-PHP-121' ] as $rule ) {
			$own = Alastor\Core\Rules::load( 'scanner' )[ $rule ]['severity'];
			foreach ( [ 'critical' => $own, 'high' => 'high', 'medium' => 'medium', 'low' => $own, 'info' => $own ] as $said => $stored ) {
				$object             = "wp-content/alastor-outside-test/$rule-$said.php";
				$json['findings'][] = [ 'rule_id' => $rule, 'object' => $object, 'severity' => $said, 'evidence' => [] ];
				$want[ $object ]    = $stored;
			}
		}
		$json['findings'][]                                = [ 'rule_id' => 'OS-CORE-CHANGED', 'object' => 'wp-admin/alastor-outside-test/a.php', 'severity' => 'info', 'evidence' => [] ];
		$want['wp-admin/alastor-outside-test/a.php'] = 'high';
		$json['findings_total']                            = count( $json['findings'] );
		$this->import( $json );
		$got = array_column( Findings::query( [ 'module' => 'outside_scan', 'search' => 'alastor-outside-test' ] )['items'], 'severity', 'object' );
		ksort( $want );
		ksort( $got );
		$this->assertSame( $want, $got );
	}

	public function test_a_date_in_the_future_does_not_block_real_results(): void {
		$now  = time();
		$last = $this->import( $this->made( 1, [ 'finished' => $now + 20 * HOUR_IN_SECONDS, 'complete' => false ] ) );
		$this->assertLessThanOrEqual( time(), $last['finished'] );
		$this->assertStringContainsString( 'in the future', implode( ' ', $last['warnings'] ) );
		// Saved by an earlier version, which kept the date of the file.
		update_option( Import::OPTION, [ 'finished' => $now + 20 * HOUR_IN_SECONDS, 'imported_at' => $now - 10 ] + $last, false );
		$last = $this->import( $this->made( 1, [ 'finished' => time(), 'complete' => false ] ) );
		$this->assertSame( [], $last['warnings'] );
		$this->assertGreaterThanOrEqual( $now, $last['finished'] );
		$this->assertInstanceOf( WP_Error::class, Import::queue( json_encode( $this->made( 1, [ 'started' => $now - 900, 'finished' => $now - 800 ] ) ), true ), 'A really older result is still refused.' );
	}

	public function test_links_to_a_neighbour_with_another_case_lead_out(): void {
		$this->assertTrue( Kinds::inside( '/srv/site/wp-content', '/srv/site', false ) );
		$this->assertTrue( Kinds::inside( '/srv/site', '/srv/site/', false ) );
		$this->assertFalse( Kinds::inside( '/srv/Site/wp-content', '/srv/site', false ) );
		$this->assertFalse( Kinds::inside( '/srv/site-2', '/srv/site', false ) );
		$this->assertTrue( Kinds::inside( 'c:/www/Site/a', 'C:/www/site', true ) );
		$this->assertFalse( Kinds::inside( 'C:/www/site-2', 'C:/www/site', true ) );
	}

	public function test_the_command_imports(): void {
		file_put_contents( $this->dir . '.json', json_encode( $this->made( 3, [ 'complete' => false ] ) ) );
		$this->assertFalse( Cli::call( 'outside-import', [ $this->dir . '.json' ] )['ok'] );
		$got = Cli::call( 'outside-import', [ $this->dir . '.json' ], [ 'other-path' => true ] );
		$this->assertTrue( $got['ok'], $got['output'] );
		$this->assertStringContainsString( '3 findings imported, 3 of them new', $got['output'] );
		$this->assertFalse( Cli::call( 'outside-import', [ $this->dir . '.none' ] )['ok'] );
	}

	public function test_a_clean_site_ends_with_zero(): void {
		$json = $this->scan();
		$this->assertSame( [], $json['findings'] );
		$this->assertTrue( $json['complete'], json_encode( $json['unread'] + $json['own'] ) );
		$this->assertSame( 0, $json['exit'] );
		$this->assertSame( 3, $json['counts']['verified'] );
	}

	public function test_finds_a_sample_without_wordpress_and_with_the_scanner_switched_off(): void {
		// The folder has no active plugin, no database and no WordPress that could start. Inside this test site every rule is off as well.
		$before = Settings::section( 'scanner' );
		$rel    = 'wp-content/uploads/alastor-outside-test/a.php';
		$this->put( $rel, self::sample() );
		try {
			Settings::update( 'scanner', [ 'disabled_rules' => array_keys( ( new Alastor\Detection\Engine( [] ) )->rules() ) ] );
			$this->assertSame( [], ( new Alastor\Detection\Engine() )->file( $rel, self::sample() ), 'The scanner inside WordPress is switched off.' );
			$json = $this->scan();
		} finally {
			Settings::update( 'scanner', $before );
		}
		$this->assertContains( 'AL-PHP-101', self::ids( $json, $rel ) );
		$this->assertContains( 'AL-LOC-401', self::ids( $json, $rel ) );
		$this->assertSame( 1, $json['exit'] );
		$this->assertSame( $rel, $json['lists']['uploads_php'][0]['path'] );
	}

	public function test_core_files_lists_and_changes(): void {
		$this->put( 'wp-admin/index.php', "<?php\n// changed\n" );
		$this->put( 'wp-includes/extra.php', "<?php\n// not from WordPress\n" );
		unlink( $this->dir . '/index.php' );
		$this->put( 'wp-content/mu-plugins/a.php', "<?php\n// mu\n" );
		$this->put( 'wp-content/object-cache.php', "<?php\n// cache\n" );
		$json = $this->scan();
		$this->assertSame( [ 'OS-CORE-CHANGED' ], self::ids( $json, 'wp-admin/index.php' ) );
		$this->assertContains( 'OS-CORE-UNKNOWN', self::ids( $json, 'wp-includes/extra.php' ) );
		$this->assertSame( [ 'OS-CORE-MISSING' ], self::ids( $json, 'index.php' ) );
		$this->assertSame( [ 'wp-content/mu-plugins/a.php' ], array_column( $json['lists']['must_use'], 'path' ) );
		$this->assertSame( [ 'wp-content/object-cache.php' ], array_column( $json['lists']['drop_ins'], 'path' ) );
		$this->assertContains( 'wp-content/object-cache.php', array_column( $json['lists']['recent'], 'path' ) );
		$this->assertSame( 0, $this->scan( [ '--since=2099-01-01' ] )['list_totals']['recent'] );
	}

	public function test_what_was_not_checked_is_never_clean(): void {
		[ $exit, $out ] = $this->cli( [ '--path=' . $this->dir, '--manifest=' . $this->manifest(), '--quiet' ] );
		$this->assertSame( 2, $exit );
		$this->assertStringContainsString( 'NOT COMPARED', $out );
		$this->put( 'wp-content/big.php', '<?php //' . str_repeat( 'x', 1100000 ) );
		$json = $this->scan( [ '--max-size=1' ] );
		$this->assertSame( [ 'too_large' => 1 ], $json['unread']['reasons'] );
		$this->assertSame( 2, $json['exit'] );
		$json = $this->scan( [ '--max-size=1', '--exclude=wp-content/big.*' ] );
		$this->assertSame( 1, $json['counts']['excluded'] );
	}

	public function test_large_media_is_read_in_parts(): void {
		$this->put( 'wp-content/uploads/alastor-outside-test/film.jpg', str_repeat( "\0", 5 * 1048576 ) . self::sample() );
		$json = $this->scan( [ '--max-size=1' ] );
		$this->assertNotSame( [], self::ids( $json, 'wp-content/uploads/alastor-outside-test/film.jpg' ) );
		$this->assertSame( 0, $json['unread']['total'] );
	}

	public function test_wrong_use_ends_with_two(): void {
		foreach ( [ [ '--path=' . $this->dir . '/wp-content' ], [ '--delete' ], [ '--path=' . $this->dir, '--since=soon' ], [ '--path=' . $this->dir, '--online', '--no-core' ], [ '--path=' . $this->dir, '--memory=1' ] ] as $args ) {
			[ $exit, $out, $err ] = $this->cli( $args );
			$this->assertSame( 2, $exit );
			$this->assertSame( '', $out );
			$this->assertStringStartsWith( 'Error:', $err );
		}
	}

	public function test_warns_when_its_own_files_differ(): void {
		$list                                          = json_decode( file_get_contents( $this->manifest() ), true );
		$list['files']['includes/Scanner/rules/php.json'] = str_repeat( 'a', 64 );
		file_put_contents( $this->dir . '.bad', json_encode( $list ) );
		$json = $this->scan( [ '--manifest=' . $this->dir . '.bad' ] );
		$this->assertSame( 'changed', $json['own']['state'] );
		$this->assertSame( [ 'includes/Scanner/rules/php.json' ], $json['own']['files'] );
		$this->assertSame( 2, $json['exit'] );
		$this->assertStringContainsString( 'php.json', implode( ' ', $json['warnings'] ) );
	}

	public function test_finds_a_changed_alastor_inside_the_site(): void {
		$this->put( 'wp-content/plugins/alastor/alastor.php', (string) file_get_contents( ALASTOR_DIR . 'alastor.php' ) . "\n// changed\n" );
		$json = $this->scan();
		$this->assertContains( 'OS-ALASTOR-CHANGED', self::ids( $json, 'wp-content/plugins/alastor/alastor.php' ) );
	}

	public function test_reads_only(): void {
		$this->put( 'wp-content/uploads/alastor-outside-test/a.php', self::sample() );
		$state = function (): array {
			$out = [];
			foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $this->dir, FilesystemIterator::SKIP_DOTS ) ) as $f ) {
				$out[ (string) $f ] = [ md5_file( $f ), $f->getMTime() ];
			}
			ksort( $out );
			return $out;
		};
		$before = $state();
		$this->scan();
		clearstatcache();
		$this->assertSame( $before, $state() );
	}

	public function test_import_uses_own_words_and_closes_what_is_gone(): void {
		$rel = 'wp-content/uploads/alastor-outside-test/a.php';
		$this->put( $rel, self::sample() );
		$json                         = $this->scan();
		$json['findings'][0]['title'] = '<img src=x onerror=1>';
		$json['findings'][0]['severity'] = 'info';
		$json['started']             -= 100;
		$json['finished']            -= 100;
		$got                          = $this->call( 'POST', '/outside-scan/import', [ 'text' => json_encode( $json ) ] );
		$this->assertSame( 409, $got->get_status(), 'Another folder needs a clear yes.' );
		$this->assertSame( 0, Findings::query( [ 'module' => 'outside_scan', 'object' => $rel ] )['total'] );
		$last = $this->import( $json );
		$rows = Findings::query( [ 'module' => 'outside_scan', 'object' => $rel ] )['items'];
		$this->assertCount( count( $json['findings'] ), $rows );
		$this->assertStringNotContainsString( 'onerror', json_encode( $rows ) );
		$this->assertNotContains( 'info', array_column( $rows, 'severity' ) );
		$this->assertSame( count( $rows ), $last['hidden'], 'WordPress does not see the file at this place.' );

		unlink( "$this->dir/$rel" );
		$clean = $this->scan();
		$other             = Findings::query( [ 'module' => 'outside_scan', 'status' => 'open', 'per_page' => 5000 ] );
		if ( $other['total'] === count( $rows ) ) { // Leave results of a person on this test site alone.
			$this->assertSame( count( $rows ), $this->import( $clean )['closed'] );
			$got = $this->call( 'POST', '/outside-scan/import', [ 'text' => json_encode( $json ), 'other_path' => true ] );
			$this->assertSame( 409, $got->get_status(), 'An older result does not replace a newer one.' );
		}
	}

	public function test_import_refuses_bad_files(): void {
		$this->put( 'wp-content/uploads/alastor-outside-test/a.php', self::sample() );
		$good = $this->scan();
		$this->assertIsArray( Import::read( json_encode( $good ) ) );
		$bad = [ 'not json', '[]', '{"format":"x"}', str_repeat( ' ', Import::MAX + 1 ), json_encode( [ 'schema' => 9 ] + $good ), json_encode( [ 'finished' => time() + 9 * DAY_IN_SECONDS ] + $good ), json_encode( [ 'findings' => 'x' ] + $good ), json_encode( [ 'counts' => [ 'listed' => -1 ] ] + $good ) ];
		foreach ( [ '../wp-config.php', '/etc/passwd', 'C:/x.php', "a\0b", 'a\\b', '', [ 'a' ] ] as $path ) {
			$x                          = $good;
			$x['findings'][0]['object'] = $path;
			$bad[]                      = json_encode( $x );
		}
		foreach ( $bad as $i => $text ) {
			$this->assertWPError( Import::read( $text ), $i );
		}
		$lie             = $good;
		$lie['complete'] = true;
		$lie['unread']['total'] = 3;
		$this->assertFalse( Import::read( json_encode( $lie ) )['complete'] );
		$this->assertSame( 0, Findings::query( [ 'module' => 'outside_scan', 'search' => 'alastor-outside-test' ] )['total'] );
	}

	private function assertWPError( mixed $x, int $i ): void {
		$this->assertInstanceOf( WP_Error::class, $x, "Case $i was accepted." );
	}

	public function test_routes_need_the_right_user(): void {
		$got = $this->call( 'GET', '/outside-scan' );
		$this->assertSame( 200, $got->get_status() );
		$this->assertStringContainsString( 'alastor-scan.php', $got->get_data()['commands']['look'] );
		$this->assertStringContainsString( '--json', $got->get_data()['commands']['save'] );
		wp_set_current_user( 0 );
		$this->assertContains( $this->call( 'GET', '/outside-scan' )->get_status(), [ 401, 403 ] );
		$this->assertContains( $this->call( 'POST', '/outside-scan/import', [ 'text' => '{}' ] )->get_status(), [ 401, 403 ] );
	}

	public function test_refuses_to_run_over_the_web(): void {
		$got = wp_remote_get( plugins_url( 'tools/alastor-scan.php', ALASTOR_FILE ) );
		if ( is_wp_error( $got ) ) {
			$this->markTestSkipped( 'The web server does not answer.' );
		}
		$this->assertSame( 403, wp_remote_retrieve_response_code( $got ) );
		$this->assertStringNotContainsString( 'ALASTOR outside scan', wp_remote_retrieve_body( $got ) );
	}

	public function test_commands_quote_paths(): void {
		$c = Module::commands_for( '/srv/my site/alastor-scan.php', '/srv/it\'s/' );
		$this->assertStringContainsString( '\\' === DIRECTORY_SEPARATOR ? '"\\srv\\my site\\alastor-scan.php"' : "'/srv/my site/alastor-scan.php'", $c['look'] );
		$this->assertStringContainsString( '--online', $c['look'] );
	}

	public function test_parts_of_the_site_outside_the_folder_are_no_all_clear(): void {
		// WordPress also loads a wp-config.php one folder higher. The scan does not read it.
		rename( $this->dir . '/wp-config.php', $this->dir . '.moved' );
		$json = $this->scan();
		$this->assertSame( [ 'outside' => 1 ], $json['unread']['reasons'] );
		$this->assertSame( 2, $json['exit'] );
		$this->assertSame( 'wp-config.php', Import::read( json_encode( $json ) )['unread']['examples'][0]['path'] );
		foreach ( [
			"define( 'WP_CONTENT_DIR', '/srv/elsewhere/content' );"            => 1,
			'define("WPMU_PLUGIN_DIR", getenv("HOME") . "/mu");'               => 1,
			"define( 'WP_PLUGIN_DIR', dirname( __DIR__ ) . '/plugins' );"      => 1,
			"define( 'WP_CONTENT_DIR', __DIR__ . '/wp-includes' );"            => 0,
			"define( 'WP_CONTENT_DIR', dirname( __FILE__ ) . '/wp-includes' );" => 0,
			"// define( 'WP_CONTENT_DIR', '/srv/elsewhere' );"                 => 0,
		] as $line => $missed ) {
			$this->put( 'wp-config.php', "<?php\n$line\n" );
			$this->assertSame( $missed, $this->scan()['unread']['total'], $line );
		}
	}

	public function test_a_wordpress_folder_behind_a_link_is_not_taken_as_compared(): void {
		if ( '\\' !== DIRECTORY_SEPARATOR ) {
			$this->markTestSkipped( 'Uses a Windows junction.' );
		}
		rename( $this->dir . '/wp-admin', $this->dir . '/wp-content-x' );
		$link = str_replace( '/', '\\', $this->dir . '/wp-admin' );
		exec( 'mklink /J "' . $link . '" "' . str_replace( '/', '\\', $this->dir . '/wp-content-x' ) . '"' );
		try {
			$json = $this->scan();
		} finally {
			rmdir( $link ); // Only the junction.
		}
		$this->assertFileExists( $this->dir . '/wp-content-x/index.php' );
		$this->assertFalse( $json['complete'] );
		$this->assertSame( [ 'link' => 1 ], $json['unread']['reasons'] );
	}

	public function test_many_small_findings_do_not_push_out_a_grave_one(): void {
		mkdir( $this->dir . '/wp-includes/flood' ); // This folder is read before wp-content.
		for ( $i = 0; $i < 2100; $i++ ) {
			file_put_contents( "$this->dir/wp-includes/flood/$i.txt", 'x' );
		}
		$this->put( 'wp-content/uploads/alastor-outside-test/a.php', self::sample() );
		$json = $this->scan();
		$this->assertGreaterThan( 2100, $json['findings_total'] );
		$this->assertCount( Kinds::MAX, $json['findings'] );
		$this->assertNotSame( [], self::ids( $json, 'wp-content/uploads/alastor-outside-test/a.php' ) );
		$this->assertFalse( $json['complete'] );
		$this->assertLessThan( Import::MAX, strlen( json_encode( $json ) ) );
	}

	public function test_a_strange_file_name_does_not_stop_the_import(): void {
		// Such names exist only on Linux, so the function is asked directly.
		$got = $this->cli( [ $this->dir . '.names.php' ], $this->names_script() )[1];
		foreach ( json_decode( $got, true ) as $name => $shown ) {
			$this->assertTrue( Kinds::path( $shown ), $name . ' => ' . $shown );
		}
		$this->assertSame( [ 'wp-content/a.php' => 'wp-content/a.php' ], array_slice( json_decode( $got, true ), 0, 1 ) );
	}

	private function names_script(): string {
		$file  = $this->dir . '.names.php';
		$names = [ 'wp-content/a.php', "wp-content/a\nb.php", 'wp-content/a\\b.php', 'C:/x.php', 'wp-content/' . str_repeat( 'n/', 1500 ) . 'x.php' ];
		file_put_contents( $file, '<?php define( "ABSPATH", "x" ); require ' . var_export( ALASTOR_DIR . 'includes/OutsideScan/Kinds.php', true ) . '; $o = []; foreach ( ' . var_export( $names, true ) . ' as $n ) { $o[ $n ] = Alastor\OutsideScan\Kinds::name( $n ); } echo json_encode( $o );' );
		return $file;
	}

	public function test_a_damaged_row_stops_the_import(): void {
		global $wpdb;
		$id    = Import::queue( json_encode( $this->made( 3 ) ), true );
		$batch = Jobs::get( $id )->scope['batch'];
		$wpdb->update( Db::table( 'outside_queue' ), [ 'data' => '{broken' ], [ 'batch' => $batch, 'seq' => 2 ] );
		$this->assertSame( 'failed', Jobs::run_to_end( $id, 50 )->state );
		$this->assertFalse( get_option( Import::OPTION ), 'A finding that was lost is no result.' );
	}

	public function test_every_route_refuses_strangers(): void {
		require_once ABSPATH . 'wp-admin/includes/user.php';
		$user = wp_insert_user( [ 'user_login' => 'alastor-outside-sub', 'user_pass' => wp_generate_password(), 'role' => 'editor' ] );
		try {
			foreach ( [ [ 'GET', '/outside-scan' ], [ 'POST', '/outside-scan/import' ] ] as [ $m, $p ] ) {
				wp_set_current_user( $user );
				$this->assertSame( 403, $this->call( $m, $p, [ 'text' => '{}' ] )->get_status(), "$p editor" );
				wp_set_current_user( self::$admin );
				$q = new WP_REST_Request( $m, '/alastor/v1' . $p );
				$q->set_body_params( [ 'text' => '{}' ] );
				$this->assertContains( rest_do_request( $q )->get_status(), [ 401, 403 ], "$p without a nonce" );
			}
			$this->assertSame( 403, $this->call( 'POST', '/jobs', [ 'type' => ImportJob::TYPE, 'scope' => [ 'batch' => "' OR 1=1" ] ] )->get_status() );
		} finally {
			wp_delete_user( $user );
		}
	}
}
