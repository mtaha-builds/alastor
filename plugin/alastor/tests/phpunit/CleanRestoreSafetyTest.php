<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Backup\Api;
use Alastor\Backup\Clean;
use Alastor\Backup\GoBack;
use Alastor\Backup\Link;
use Alastor\Backup\Look;
use Alastor\Backup\Maker;
use Alastor\Backup\Module;
use Alastor\Backup\Reader;
use Alastor\Backup\RestoreJob;
use Alastor\Backup\Store;
use Alastor\Core\Budget;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Job;
use Alastor\Core\Jobs;
use Alastor\Core\Rules;
use Alastor\Core\Settings;
use Alastor\Detection\Engine;
use Alastor\Persistence\CheckJob as Returns;
use Alastor\Scanner\ScanJob;
use PHPUnit\Framework\TestCase;

/**
 * What must never happen on the way back: a backup nobody really knows is offered as clean, the last good one is
 * deleted, or something that came in during the restore is lost without a word. Works in one folder below uploads
 * and on the table jt2_orders, and removes what it created.
 */
final class CleanRestoreSafetyTest extends TestCase {

	private const FOLDER = 'wp-content/uploads/alastor-safety-test';

	private string $dir;
	private mixed $settings;
	private array $before = [];
	/** @var string[] */
	private array $files = [];

	protected function setUp(): void {
		$this->settings = get_option( Settings::OPTION );
		foreach ( [ 'findings', 'backups', 'jobs' ] as $t ) {
			$this->before[ $t ] = $this->max( $t );
		}
		$this->dir = str_replace( '\\', '/', ABSPATH ) . self::FOLDER;
		$this->remove();
		wp_mkdir_p( $this->dir );
		file_put_contents( $this->dir . '/note.txt', 'hello' );
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'fields' => 'ID', 'number' => 1 ] )[0] );
		set_transient( 'doing_cron', sprintf( '%.22F', microtime( true ) ) ); // WP-Cron of a visitor must not go on with a job.
	}

	protected function tearDown(): void {
		global $wpdb;
		delete_transient( 'doing_cron' );
		update_option( Settings::OPTION, $this->settings );
		foreach ( Jobs::active() as $j ) {
			Jobs::cancel( $j->id );
		}
		foreach ( Store::all() as $r ) {
			if ( $r['id'] > $this->before['backups'] ) {
				Store::delete( $r['id'], false );
			}
		}
		foreach ( [ 'findings', 'jobs' ] as $t ) {
			$wpdb->query( 'DELETE FROM ' . Db::table( $t ) . ' WHERE id > ' . $this->before[ $t ] );
		}
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'scan_files' ) . ' WHERE path LIKE %s', $wpdb->esc_like( self::FOLDER ) . '%' ) );
		$wpdb->query( 'DROP TABLE IF EXISTS jt2_orders' );
		foreach ( $this->files as $f ) {
			is_dir( $f ) ? rmdir( $f ) : ( ! is_file( $f ) || unlink( $f ) );
		}
		$this->remove();
		wp_set_current_user( 0 );
		$this->assertFileDoesNotExist( ABSPATH . '.maintenance' );
		$this->assertSame( [], $wpdb->get_col( "SHOW TABLES LIKE 'al_\\_%'" ), 'no temporary tables stay' );
	}

	private function max( string $table ): int {
		global $wpdb;
		return (int) $wpdb->get_var( 'SELECT COALESCE(MAX(id),0) FROM ' . Db::table( $table ) );
	}

	private function remove(): void {
		if ( is_dir( $this->dir ) ) {
			foreach ( glob( $this->dir . '/*' ) as $f ) {
				unlink( $f );
			}
			rmdir( $this->dir );
		}
	}

	private static function engine(): string {
		return ( new Engine() )->version();
	}

	/** A backup of the whole site in the list, without files. $clean is what is known about it; null means nothing. */
	private function row( int $ago, ?array $clean = [], array $over = [] ): int {
		$at = time() - $ago;
		if ( null !== $clean ) {
			$clean += [ 'at' => $at, 'how' => 'inside', 'engine' => self::engine(), 'files' => [ 'known' => 1, 'read' => 0 ], 'db' => [ 'how' => 'inside', 'at' => $at, 'from' => $at, 'unread' => 0 ], 'hits' => [], 'unread' => [ 'n' => 0, 'code' => 0 ], 'open' => [ 'n' => 0, 'items' => [] ] ];
		}
		return Store::insert( $over + [
			'uid' => 'alastor-20260101-000000-' . bin2hex( random_bytes( 4 ) ), 'kind' => 'scheduled', 'state' => 'ready', 'what' => 'both', 'local' => 1, 'verified_at' => $at, 'created_at' => $at,
			'meta' => Db::encode( [ 'site' => home_url() ] + ( null === $clean ? [] : [ 'clean' => $clean ] ) ),
		] );
	}

	private function look( int $id ): array {
		return Clean::review( [ Store::get( $id ) ] )[0]['clean'];
	}

	private function finding( array $f = [] ): int {
		return Findings::upsert( $f + [ 'module' => 'scanner', 'type' => 'malware.test', 'rule_id' => 'AL-TEST-2', 'title' => 'Test finding', 'severity' => 'high', 'confidence' => 'high', 'method' => 'signature', 'object_type' => 'option', 'object' => 'alastor_safety_test' ] );
	}

	private function past_job( string $type, int $ago, array $summary, array $scope = [] ): void {
		global $wpdb;
		$at = time() - $ago;
		$wpdb->insert( Db::table( 'jobs' ), [ 'type' => $type, 'state' => 'completed', 'scope' => Db::encode( $scope ), 'source' => 'test', 'created_at' => $at, 'started_at' => $at, 'finished_at' => $at + 1, 'heartbeat_at' => $at, 'summary' => Db::encode( $summary ) ] );
		$this->assertSame( '', $wpdb->last_error );
	}

	private function run_job( int|WP_Error $id ): Job {
		$this->assertIsInt( $id, is_wp_error( $id ) ? $id->get_error_message() : '' );
		$job = Jobs::run_to_end( $id, 120 );
		$this->assertStringStartsWith( 'completed', $job->state, $job->error );
		return $job;
	}

	private function backup( array $scope = [] ): array {
		return Store::get( $this->run_job( Module::launch( 'backup.create', $scope + [ 'what' => 'files', 'paths' => [ self::FOLDER ] ] ) )->summary['backup_id'] );
	}

	/** Facts that a scan of the site would have given, so that the comparison has something to start from. */
	private function facts( int $id, array $clean ): void {
		$now = time();
		Clean::save( $id, $clean + [ 'at' => $now, 'how' => 'scan', 'engine' => self::engine(), 'files' => [ 'known' => 1, 'read' => 0 ], 'db' => null, 'hits' => [], 'unread' => [ 'n' => 0, 'code' => 0 ], 'open' => [ 'n' => 0, 'items' => [] ], 'later' => [] ] );
	}

	private function orders(): void {
		$db = new Link( true );
		$db->run( 'DROP TABLE IF EXISTS jt2_orders' );
		$db->run( 'CREATE TABLE jt2_orders (id int NOT NULL AUTO_INCREMENT, t varchar(20) NOT NULL, PRIMARY KEY (id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' );
		$db->run( "INSERT INTO jt2_orders (t) VALUES ('old')" );
	}

	private function restore( array $row, bool $scan = false, ?array $paths = null ): int {
		$scope = Api::restore_scope( $row['id'], [ 'what' => 'both', 'tables' => null, 'paths' => $paths, 'config' => false ] ) + ( $scan ? [ 'scan' => true ] : [] );
		$id    = Module::launch( 'backup.restore', $scope + [ 'ticket' => RestoreJob::ticket( $scope ) ] );
		$this->assertIsInt( $id );
		return $id;
	}

	/** One step at a time until the next one belongs to this phase. */
	private function until( int $id, string $phase, ?callable $ready = null ): Job {
		for ( $i = 0; $i < 400; $i++ ) {
			$job = Jobs::run( $id, new Budget( 0 ) );
			if ( ! $job->active() || ( $phase === ( $job->checkpoint['phase'] ?? '' ) && ( ! $ready || $ready( $job->checkpoint ) ) ) ) {
				break;
			}
		}
		$this->assertSame( $phase, $job->checkpoint['phase'] ?? $job->state, $job->error );
		return $job;
	}

	/* ---------- Which backup is offered ---------- */

	public function test_a_look_into_the_backup_answers_only_what_its_rules_know(): void {
		$id = $this->row( 100, [ 'at' => time() + 5 ] );
		$this->finding();
		$this->assertSame( 'clean', $this->look( $id )['level'], 'the malware rules have read the backup and did not find it' );
		$this->finding( [ 'module' => 'persistence', 'type' => 'persistence.plugins', 'method' => 'persistence', 'object_type' => 'plugin', 'object' => 'hidden/hidden.php', 'title' => 'Hidden plugin' ] );
		$now = $this->look( $id );
		$this->assertSame( 'unknown', $now['level'] );
		$this->assertStringContainsString( 'Hidden plugin', implode( ' ', $now['reasons'] ) );
		$this->assertNull( Clean::last( [ Store::get( $id ) ] )['clean'] );
		$this->assertNull( Clean::last( [ Store::get( $id ) ] )['check'], 'reading it once more would not change the answer' );
	}

	public function test_a_database_that_was_not_read_itself_is_not_called_clean(): void {
		$id  = $this->row( 100, [ 'how' => 'scan', 'db' => [ 'how' => 'scan', 'at' => time() - 90, 'from' => time() - 95, 'unread' => 0 ] ] );
		$now = $this->look( $id );
		$this->assertSame( 'unknown', $now['level'] );
		$this->assertStringContainsString( 'was not read', implode( ' ', $now['reasons'] ) );
		$last = Clean::last( [ Store::get( $id ) ] );
		$this->assertNull( $last['clean'] );
		$this->assertSame( $id, $last['check']['id'], 'it is offered for a check' );
	}

	public function test_a_clean_answer_says_that_accounts_and_new_rules_are_left_out(): void {
		$this->assertStringContainsString( 'accounts were not checked', implode( ' ', $this->look( $this->row( 100 ) )['reasons'] ) );
		$this->assertStringContainsString( 'older rules', implode( ' ', $this->look( $this->row( 100, [ 'engine' => 'old' ] ) )['reasons'] ) );
	}

	public function test_a_scan_with_older_rules_does_not_prove_that_something_is_new(): void {
		$id = $this->row( 1000 );
		$this->finding();
		$this->past_job( ScanJob::TYPE, 500, [ 'engine' => 'old', 'tables' => ScanJob::TABLES ] );
		$this->assertSame( 'unknown', $this->look( $id )['level'] );
		$this->past_job( ScanJob::TYPE, 400, [ 'engine' => self::engine(), 'tables' => ScanJob::TABLES ] );
		$this->assertSame( 'clean', $this->look( $id )['level'] );
	}

	public function test_only_a_complete_check_of_the_return_paths_proves_that_something_is_new(): void {
		$id = $this->row( 1000 );
		$this->finding( [ 'module' => 'persistence', 'type' => 'persistence.plugins', 'method' => 'persistence', 'object_type' => 'plugin', 'object' => 'hidden/hidden.php' ] );
		$this->past_job( Returns::TYPE, 500, [ 'incomplete' => 0, 'engine' => method_exists( Returns::class, 'version' ) ? Returns::version() : '' ], [ 'quick' => true ] );
		$this->assertSame( 'unknown', $this->look( $id )['level'], 'the quick check looks at a few places only' );
		$this->past_job( Returns::TYPE, 450, [ 'incomplete' => 0 ] );
		$this->assertSame( 'unknown', $this->look( $id )['level'], 'nobody knows with which rules this one worked' );
		$this->past_job( Returns::TYPE, 400, [ 'incomplete' => 0, 'engine' => Returns::version() ] );
		$this->assertSame( 'clean', $this->look( $id )['level'] );
		$job = $this->run_job( Jobs::dispatch( Returns::TYPE, [ 'quick' => true ] ) );
		$this->assertSame( Returns::version(), $job->summary['engine'] );
	}

	public function test_the_same_content_under_another_name_is_not_new(): void {
		$row = $this->backup();
		$this->facts( $row['id'], [] );
		$this->finding( [ 'object_type' => 'file', 'object' => self::FOLDER . '/other.php', 'evidence' => [ 'sha256' => str_repeat( 'c', 64 ) ] ] );
		$this->assertSame( 'clean', $this->look( $row['id'] )['level'] );
		$this->finding( [ 'object_type' => 'file', 'object' => self::FOLDER . '/moved.php', 'evidence' => [ 'sha256' => hash( 'sha256', 'hello' ) ] ] );
		$this->assertSame( 'unknown', $this->look( $row['id'] )['level'], 'the backup holds it as note.txt' );
	}

	public function test_an_older_version_of_a_file_counts_only_when_the_rules_of_today_have_read_it(): void {
		$row = $this->backup();
		$this->finding( [ 'object_type' => 'file', 'object' => self::FOLDER . '/note.txt', 'evidence' => [ 'sha256' => str_repeat( 'b', 64 ) ] ] );
		$this->facts( $row['id'], [ 'engine' => 'old' ] );
		$this->assertSame( 'unknown', $this->look( $row['id'] )['level'] );
		$this->facts( $row['id'], [] );
		$this->assertSame( 'clean', $this->look( $row['id'] )['level'] );
	}

	public function test_what_could_not_be_read_completely_is_not_clean(): void {
		$this->assertSame( 'unknown', $this->look( $this->row( 100, [ 'files' => null, 'unread' => [ 'n' => 0, 'code' => 1 ] ], [ 'what' => 'db' ] ) )['level'], 'a backup of the database only' );

		Settings::update( 'scanner', [ 'max_mb' => 1 ] + Settings::section( 'scanner' ) );
		file_put_contents( $this->dir . '/film.bin', str_repeat( 'x', 1100000 ) );
		file_put_contents( $this->dir . '/film.jpg', str_repeat( 'x', 1100000 ) );
		$row = $this->backup();
		$this->run_job( Module::launch( 'backup.scan', [ 'backup_id' => $row['id'] ] ) );
		$now = $this->look( $row['id'] );
		$this->assertSame( 'clean', $now['level'], implode( ' ', $now['reasons'] ) );
		$this->assertStringContainsString( '2 very large', implode( ' ', $now['reasons'] ), 'it says so' );

		file_put_contents( $this->dir . '/big.js', str_repeat( 'x', 1100000 ) );
		$row = $this->backup();
		$this->run_job( Module::launch( 'backup.scan', [ 'backup_id' => $row['id'] ] ) );
		$now = $this->look( $row['id'] );
		$this->assertSame( 'unknown', $now['level'], 'a browser runs this file' );
		$this->assertStringContainsString( 'big.js', implode( ' ', $now['reasons'] ) );

		// A text of more than two megabytes. Many servers refuse to store one, so the step for one row is asked itself.
		$row = ( new ReflectionMethod( Look::class, 'row' ) )->invoke( null, Look::start( $row, true ), 'options', [ 'id' => 1, 'owner' => 0, 'name' => 'alastor_safety_large', 'value' => null, 'more' => '' ] );
		$now = $this->look( $this->row( 100, [ 'unread' => $row['unread'] ] ) );
		$this->assertSame( 'unknown', $now['level'] );
		$this->assertStringContainsString( 'options: alastor_safety_large', implode( ' ', $now['reasons'] ) );
	}

	public function test_a_rule_that_gave_up_leaves_the_backup_unchecked(): void {
		$slow = static function ( $json, $file ) {
			if ( str_ends_with( $file, '/Scanner/rules/content.json' ) ) {
				$json['rules'][] = [ 'id' => 'AL-TEST-SLOW', 'version' => '1', 'title' => 'Slow', 'severity' => 'high', 'confidence' => 'high', 'in' => [ 'any' ], 'pattern' => 'alastor-slow-(?:a+)+(?<=b)$' ];
			}
			return $json;
		};
		add_filter( 'alastor_rule_file', $slow, 10, 2 );
		Rules::forget();
		try {
			file_put_contents( $this->dir . '/page.css', 'alastor-slow-' . str_repeat( 'a', 60 ) . '!' );
			$engine = new Engine();
			$engine->text( (string) file_get_contents( $this->dir . '/page.css' ), 'text', 'page.css' );
			$this->assertContains( 'AL-TEST-SLOW', $engine->gave_up, 'the sample works' );
			$row = $this->backup();
			$this->run_job( Module::launch( 'backup.scan', [ 'backup_id' => $row['id'] ] ) );
			$now = $this->look( $row['id'] );
			$this->assertSame( 'unknown', $now['level'] );
			$this->assertStringContainsString( 'page.css', implode( ' ', $now['reasons'] ) );
		} finally {
			remove_filter( 'alastor_rule_file', $slow, 10 );
			Rules::forget();
		}
	}

	public function test_a_backup_of_another_site_or_of_a_part_is_never_offered(): void {
		$found = fn( string $site ) => Store::get( $this->row( 100, [], [ 'kind' => 'found', 'meta' => Db::encode( array_filter( [ 'site' => $site ] ) + [ 'clean' => Store::get( $this->row( 100 ) )['meta']['clean'] ] ) ] ) );
		$this->assertTrue( Clean::whole( $found( home_url() ) ) );
		$this->assertTrue( Clean::whole( $found( str_replace( 'http://', 'https://', home_url( '/' ) ) ) ), 'the same address with a certificate' );
		$other = $found( 'https://other.example.org' );
		$this->assertFalse( Clean::whole( $other ) );
		$this->assertSame( [ 'clean' => null, 'check' => null ], Clean::last( [ $other ] ) );
		$this->assertFalse( Clean::whole( $found( home_url( '/other' ) ) ) );
		$this->assertFalse( Clean::whole( $found( '' ) ), 'nobody knows where it is from' );

		$this->orders();
		$part                  = $this->backup( [ 'what' => 'both', 'tables' => [ 'jt2_orders' ] ] );
		$part['meta']['paths'] = []; // As if all files had been chosen; that would take minutes here.
		$this->assertFalse( Clean::whole( $part ), 'only one table was chosen' );
	}

	public function test_a_part_that_was_found_again_is_still_a_part(): void {
		$this->orders();
		$row = $this->backup( [ 'what' => 'both', 'tables' => [ 'jt2_orders' ] ] );
		file_put_contents( $this->dir . '/note.txt', 'changed' );
		$copy = Store::get( $this->run_job( $this->restore( $row, false, [ self::FOLDER ] ) )->summary['safety_id'] );
		$this->assertSame( 'both', $copy['what'] );
		foreach ( [ 'a safety copy' => $copy, 'chosen tables' => $row ] as $what => $b ) {
			$meta = Maker::meta( Reader::parse( (string) file_get_contents( Store::dir( $b['uid'] ) . '/manifest.json' ) ) );
			$this->assertTrue( $meta['part'], $what );
			$this->assertFalse( Clean::whole( [ 'kind' => 'found', 'meta' => [ 'paths' => [] ] + $meta ] + $b ), $what );
		}
	}

	public function test_an_open_page_does_not_replace_a_newer_answer(): void {
		$id    = $this->row( 100 );
		$stale = Store::get( $id );
		$this->finding( [ 'object_type' => 'user', 'object' => 'nobody-of-that-name' ] );
		Clean::save( $id, [ 'at' => time() + 1, 'hits' => [ [ 'title' => 'Bad code', 'object' => 'x.php', 'id' => 0 ] ] ] );
		$this->assertSame( 'problems', Clean::review( [ $stale ] )[0]['clean']['level'] );
		$this->assertCount( 1, Store::get( $id )['meta']['clean']['hits'] );
	}

	public function test_a_backup_that_cannot_be_opened_is_not_offered_again(): void {
		$id = $this->row( 10 ); // There is no folder for it.
		$this->assertSame( $id, Clean::last( [ Store::get( $id ) ] )['clean']['id'] );
		$this->assertWPError( Api::restore_scope( $id, [ 'what' => 'both', 'tables' => null, 'paths' => null, 'config' => false ] ) );
		$this->assertNotSame( '', Store::get( $id )['verify_error'] );
		$this->assertSame( [ 'clean' => null, 'check' => null ], Clean::last( [ Store::get( $id ) ] ) );

		$locked = $this->row( 10, [], [ 'encrypted' => 1 ] );
		$this->assertWPError( Api::restore_scope( $locked, [ 'what' => 'both', 'tables' => null, 'paths' => null, 'config' => false ] ) );
		$this->assertSame( '', Store::get( $locked )['verify_error'], 'a missing passphrase is no damage' );
	}

	private function assertWPError( mixed $got ): void {
		$this->assertInstanceOf( WP_Error::class, $got );
	}

	/* ---------- Which backups stay ---------- */

	public function test_backups_that_could_not_be_compared_yet_are_kept(): void {
		Settings::update( 'backup', [ 'keep_scheduled' => 1, 'keep_days' => 0 ] + Settings::section( 'backup' ) );
		$away = [ 'local' => 0 ];
		$old  = $this->row( 500, null, $away );
		$this->row( 400, null, $away );
		$good = $this->row( 300, [], $away );
		$next = $this->row( 200, [], $away );
		$this->row( 100, null, $away );
		$this->finding( [ 'object_type' => 'file', 'object' => 'wp-content/x.php', 'evidence' => [ 'sha256' => str_repeat( 'a', 64 ) ] ] );
		$this->assertNull( Clean::last()['clean'], 'their files are only in the storage' );
		$this->assertNotNull( Clean::last()['check'], 'but one of them can be brought back and checked' );
		Store::prune();
		$this->assertNotNull( Store::get( $good ), 'it may be the only clean one' );
		$this->assertNotNull( Store::get( $next ) );
		$this->assertNull( Store::get( $old ), 'nothing is known about this one' );
	}

	public function test_what_is_kept_has_an_end(): void {
		$scan = [ 'how' => 'scan', 'db' => [ 'how' => 'scan', 'at' => time() - 90, 'from' => time() - 95, 'unread' => 0 ] ];
		$bad  = $this->finding( [ 'module' => 'persistence', 'method' => 'persistence', 'type' => 'persistence.cron', 'object_type' => 'cron', 'object' => 'x' ] );
		Findings::set_status( $bad, 'resolved' );
		$one  = $this->row( 300 );
		$two  = $this->row( 200 );
		$rows = static fn( int ...$ids ) => array_map( [ Store::class, 'get' ], $ids );
		$this->assertSame( [ $two, $one ], Clean::worth_keeping( $rows( $two, $one ) ), 'both may hold it, or not' );
		$new = $this->row( -5, $scan ); // Made after the problem was solved.
		$this->assertSame( [ $new ], Clean::worth_keeping( $rows( $new, $two, $one ) ) );
	}

	/* ---------- What comes in meanwhile ---------- */

	public function test_the_site_is_closed_before_the_safety_copy(): void {
		$this->orders();
		$row = $this->backup( [ 'what' => 'both', 'tables' => [ 'jt2_orders' ] ] );
		( new Link( true ) )->run( "INSERT INTO jt2_orders (t) VALUES ('new')" );
		$id = $this->restore( $row );
		$this->until( $id, 'safety', static fn( $c ) => null !== $c['maker'] );
		$this->assertFileExists( ABSPATH . '.maintenance' );
		$this->until( $id, 'load' );
		$this->assertFileExists( ABSPATH . '.maintenance' );
		$this->assertStringContainsString( 'before the safety copy', implode( ' ', Api::plan( Api::restore_scope( $row['id'], [ 'what' => 'both', 'tables' => null, 'paths' => [ self::FOLDER ], 'config' => false ] ) )['warnings'] ) );
		Jobs::cancel( $id );
	}

	public function test_the_safety_copy_is_made_again_when_the_site_was_open_in_between(): void {
		$this->orders();
		$row = $this->backup( [ 'what' => 'both', 'tables' => [ 'jt2_orders' ] ] );
		$id  = $this->restore( $row, false, [ self::FOLDER ] );
		$old = $this->until( $id, 'load' )->checkpoint['safety'];
		unlink( ABSPATH . '.maintenance' ); // WordPress ends it by itself after ten minutes.
		( new Link( true ) )->run( "INSERT INTO jt2_orders (t) VALUES ('while open')" );
		$job  = $this->run_job( $id );
		$copy = Store::get( $job->summary['safety_id'] );
		$this->assertNotSame( $old, $copy['id'] );
		$this->assertSame( 2, Reader::of( $copy )->tables()['jt2_orders']['r'], 'the order is in the safety copy' );
		$this->assertNull( Store::get( $old ) );
	}

	public function test_nothing_is_switched_when_the_site_was_open_while_files_were_written(): void {
		$this->orders();
		$row = $this->backup( [ 'what' => 'both', 'tables' => [ 'jt2_orders' ] ] );
		file_put_contents( $this->dir . '/note.txt', 'changed' );
		$id = $this->restore( $row, false, [ self::FOLDER ] );
		$this->until( $id, 'swap' );
		$this->assertSame( 'hello', file_get_contents( $this->dir . '/note.txt' ) );
		touch( ABSPATH . '.maintenance', time() - 700 );
		( new Link( true ) )->run( "INSERT INTO jt2_orders (t) VALUES ('while open')" );
		$job = Jobs::run_to_end( $id, 60 );
		$this->assertSame( 'failed', $job->state );
		$this->assertStringContainsString( 'put back', $job->error );
		$this->assertSame( 'changed', file_get_contents( $this->dir . '/note.txt' ) );
		$this->assertSame( '2', ( new Link() )->one( 'SELECT COUNT(*) FROM jt2_orders' ) );
	}

	public function test_the_site_opens_again_when_a_step_fails_before_anything_was_changed(): void {
		$this->orders();
		$row = $this->backup( [ 'what' => 'both', 'tables' => [ 'jt2_orders' ] ] );
		$id  = $this->restore( $row, false, [ self::FOLDER ] );
		$this->until( $id, 'load' );
		$part = glob( Store::dir( $row['uid'] ) . '/database-*' )[0];
		rename( $part, $part . '.away' );
		try {
			for ( $i = 0; $i < 5 && file_exists( ABSPATH . '.maintenance' ); $i++ ) {
				$job = Jobs::run( $id, new Budget( 0 ) );
			}
			$this->assertTrue( $job->active(), 'it can still go on' );
			$this->assertFileDoesNotExist( ABSPATH . '.maintenance' );
		} finally {
			rename( $part . '.away', $part );
		}
		$this->run_job( $id );
	}

	public function test_a_table_that_never_loads_ends_the_restore(): void {
		$this->orders();
		$row = $this->backup( [ 'what' => 'both', 'tables' => [ 'jt2_orders' ] ] );
		$id  = $this->restore( $row, false, [ self::FOLDER ] );
		$this->until( $id, 'load' );
		$part = glob( Store::dir( $row['uid'] ) . '/database-*' )[0];
		rename( $part, $part . '.away' );
		try {
			$job = Jobs::run_to_end( $id, 90 );
			$this->assertSame( 'failed', $job->state, 'each new safety copy starts the count of failures again' );
			$this->assertStringContainsString( 'Nothing was changed', $job->error );
			$this->assertFileDoesNotExist( ABSPATH . '.maintenance' );
			$this->assertSame( '1', ( new Link() )->one( 'SELECT COUNT(*) FROM jt2_orders' ) );
		} finally {
			rename( $part . '.away', $part );
		}
	}

	public function test_a_server_that_goes_on_too_rarely_ends_the_restore(): void {
		$this->orders();
		$row = $this->backup( [ 'what' => 'both', 'tables' => [ 'jt2_orders' ] ] );
		$id  = $this->restore( $row, false, [ self::FOLDER ] );
		$this->until( $id, 'safety', static fn( $c ) => null !== $c['maker'] );
		$n = 0;
		do { // Every step comes more than ten minutes after the one before.
			if ( is_file( ABSPATH . '.maintenance' ) ) {
				touch( ABSPATH . '.maintenance', time() - 700 );
			}
			$job = Jobs::run( $id, new Budget( 0 ) );
		} while ( $job->active() && ++$n < 40 );
		$this->assertSame( 'failed', $job->state );
		$this->assertStringContainsString( 'page of the restore open', $job->error );
		$this->assertFileDoesNotExist( ABSPATH . '.maintenance' );
	}

	public function test_orders_that_were_changed_are_named_and_the_question_is_always_asked(): void {
		global $wpdb;
		$row = [ 'what' => 'both', 'created_at' => time() - 100 ];
		$wpdb->insert( $wpdb->posts, [ 'post_type' => 'shop_order', 'post_status' => 'wc-completed', 'post_title' => 'Order', 'post_content' => '', 'post_excerpt' => '', 'to_ping' => '', 'pinged' => '', 'post_content_filtered' => '', 'post_date' => '2026-01-01 00:00:00', 'post_date_gmt' => '2026-01-01 00:00:00', 'post_modified' => gmdate( 'Y-m-d H:i:s' ), 'post_modified_gmt' => gmdate( 'Y-m-d H:i:s' ) ] );
		$id = $wpdb->insert_id;
		try {
			$this->assertSame( 1, array_column( GoBack::newer( $row ), 'n', 'key' )['orders_changed'] ?? 0 );
		} finally {
			$wpdb->delete( $wpdb->posts, [ 'ID' => $id ] );
		}
		$js = $this->source( 'Back.js' );
		$this->assertStringContainsString( 'disabled={ ! sure }', $js );
		$this->assertStringNotContainsString( 'p.newer.length > 0 &&', $js );
		$this->assertStringContainsString( 'orders of other shop plugins are not counted', $js );
	}

	private function source( string $file ): string {
		$path = dirname( __DIR__, 2 ) . '/admin/src/screens/backups/' . $file;
		if ( ! is_file( $path ) ) {
			$this->markTestSkipped( 'This copy has no admin/src.' );
		}
		return (string) file_get_contents( $path );
	}

	/* ---------- Afterwards ---------- */

	/** @return array<string,array{string}> */
	public static function late_phases(): array {
		return [ 'while the old tables are removed' => [ 'clean' ], 'while added files are listed' => [ 'added' ] ];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider( 'late_phases' )]
	public function test_a_stop_after_the_restore_keeps_its_result( string $phase ): void {
		global $wpdb;
		$this->orders();
		$row = $this->backup( [ 'what' => 'both', 'tables' => [ 'jt2_orders' ] ] );
		( new Link( true ) )->run( "INSERT INTO jt2_orders (t) VALUES ('new')" );
		$id = $this->restore( $row, true );
		$this->until( $id, $phase );
		$this->assertTrue( Jobs::cancel( $id ) );
		$job = Jobs::get( $id );
		$this->assertSame( 'cancelled', $job->state );
		$this->assertGreaterThan( 0, $job->summary['safety_id'] ?? 0 );
		$this->assertTrue( $job->summary['unlisted'] );
		$this->assertSame( '1', ( new Link() )->one( 'SELECT COUNT(*) FROM jt2_orders' ) );
		$this->assertCount( 1, Jobs::active( 'scanner.scan' ), 'the scan that was announced' );
		$this->assertGreaterThan( 0, (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Db::table( 'events' ) . ' WHERE action = %s AND object = %s', 'backup.restored', $row['uid'] ) ) );
		$this->assertStringContainsString( 'job.summary?.safety_id !== undefined', $this->source( 'After.js' ) );
	}

	public function test_a_stop_during_the_last_step_keeps_the_result_too(): void {
		$this->orders();
		$row  = $this->backup( [ 'what' => 'both', 'tables' => [ 'jt2_orders' ] ] );
		$id   = $this->restore( $row );
		$job  = $this->until( $id, 'added' );
		$list = [ 'n' => 3, 'end' => true ] + GoBack::added_start();
		( new RestoreJob() )->cleanup( $job, [ 'phase' => 'end', 'added' => $list ] + $job->checkpoint );
		$this->assertGreaterThan( 0, $job->summary['safety_id'] ?? 0 );
		$this->assertSame( 3, $job->summary['added']['n'], 'the list was complete' );
		$this->assertFalse( $job->summary['unlisted'] );
		$this->assertDirectoryDoesNotExist( Store::base() . '/restore-' . $job->checkpoint['hex'] );
	}

	public function test_a_scan_from_before_the_restore_gives_way_to_the_new_one(): void {
		$row = $this->backup();
		$old = Jobs::dispatch( 'scanner.scan', [ 'mode' => 'quick' ] );
		Jobs::pause( $old );
		file_put_contents( $this->dir . '/note.txt', 'changed' );
		$this->run_job( $this->restore( $row, true, [ self::FOLDER ] ) );
		$this->assertSame( 'cancelled', Jobs::get( $old )->state );
		$new = Jobs::active( 'scanner.scan' );
		$this->assertCount( 1, $new );
		$this->assertSame( 'full', $new[0]->scope['mode'] );
		$this->assertStringContainsString( 'scan.job.created_at >= ended', $this->source( 'After.js' ) );
	}

	public function test_a_scan_that_is_at_work_gives_way_too(): void {
		global $wpdb;
		$row  = $this->backup();
		$jobs = Db::table( 'jobs' );
		$old  = Jobs::dispatch( 'scanner.scan', [ 'mode' => 'quick' ] );
		$wpdb->update( $jobs, [ 'state' => 'running', 'lock_token' => 'other', 'lock_until' => time() + 300 ], [ 'id' => $old ] );
		file_put_contents( $this->dir . '/note.txt', 'changed' );
		$asked = 0;
		$other = static function ( string $sql ) use ( &$asked, $jobs, $old, $wpdb ): string { // The other process sees the stop a moment later and lets go.
			if ( str_contains( $sql, "type = 'scanner.scan'" ) && str_starts_with( $sql, 'SELECT * FROM' ) && 3 === ++$asked ) {
				$wpdb->query( "UPDATE $jobs SET state = 'cancelled', lock_token = '', lock_until = 0 WHERE id = $old AND state = 'cancelling'" );
			}
			return $sql;
		};
		add_filter( 'query', $other );
		try {
			$this->run_job( $this->restore( $row, true, [ self::FOLDER ] ) );
		} finally {
			remove_filter( 'query', $other );
		}
		$new = Jobs::active( 'scanner.scan' );
		$this->assertCount( 1, $new, 'the scan that was announced' );
		$this->assertSame( 'full', $new[0]->scope['mode'] );
	}

	private function added( Reader $reader ): array {
		$a = GoBack::added_start();
		while ( ! $a['end'] ) {
			$a = GoBack::added( $reader, $a, new Budget( 20 ) );
		}
		return GoBack::added_result( $a );
	}

	public function test_the_list_of_added_files_makes_no_exception_and_says_what_it_left_out(): void {
		Settings::update( 'backup', [ 'max_file_mb' => 1, 'exclude' => [ 'wp-content/alastor-left-out' ] ] + Settings::section( 'backup' ) );
		$reader = Reader::of( $this->backup() );
		$first  = $this->added( $reader );
		array_push( $this->files, ALASTOR_DIR . 'zz-safety-test.php', WP_CONTENT_DIR . '/alastor-left-out/x.php', WP_CONTENT_DIR . '/alastor-left-out' );
		file_put_contents( ALASTOR_DIR . 'zz-safety-test.php', "<?php\n" );
		wp_mkdir_p( WP_CONTENT_DIR . '/alastor-left-out' );
		file_put_contents( WP_CONTENT_DIR . '/alastor-left-out/x.php', "<?php\n" );
		file_put_contents( $this->dir . '/large.bin', str_repeat( 'x', 1100000 ) );
		$now = $this->added( $reader );
		$this->assertSame( $first['n'] + 1, $now['n'], 'a file in the folder of ALASTOR counts like any other' );
		$this->assertContains( 'wp-content/alastor-left-out', $now['left'] );
		$this->assertSame( $first['big'] + 1, $now['big'] );
	}

	public function test_a_list_that_does_not_get_on_is_given_up(): void {
		$reader = Reader::of( $this->backup() );
		$a      = GoBack::added_start();
		$this->expectException( RuntimeException::class );
		for ( $i = 0; $i < 6; $i++ ) {
			$a = GoBack::added( $reader, $a, new Budget( 20, 1 ) ); // No memory left, whatever the time is.
		}
	}
}
