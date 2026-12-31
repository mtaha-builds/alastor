<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Backup\Api;
use Alastor\Backup\Clean;
use Alastor\Backup\GoBack;
use Alastor\Backup\Module;
use Alastor\Backup\RestoreJob;
use Alastor\Backup\Store;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Job;
use Alastor\Core\Jobs;
use Alastor\Core\Settings;
use PHPUnit\Framework\TestCase;

/**
 * What is said about a backup: nothing harmful was found, there were problems, or nobody knows. The samples end
 * before they do anything. Works in one folder below uploads and removes what it created.
 */
final class CleanBackupTest extends TestCase {

	private const FOLDER = 'wp-content/uploads/alastor-clean-test';
	private const SAMPLE = "<?php exit; file_put_contents( \$_GET['n'], \$_POST['t'] );";

	private string $dir;
	private mixed $settings;
	private array $before = [];

	protected function setUp(): void {
		$this->settings = get_option( Settings::OPTION );
		foreach ( [ 'findings', 'backups', 'jobs' ] as $t ) {
			$this->before[ $t ] = $this->max( $t );
		}
		$this->dir = str_replace( '\\', '/', ABSPATH ) . self::FOLDER;
		$this->remove();
		wp_mkdir_p( $this->dir . '/sub' );
		file_put_contents( $this->dir . '/note.txt', 'hello' );
		file_put_contents( $this->dir . '/sub/index.php', "<?php\n// Silence is golden.\n" );
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'fields' => 'ID', 'number' => 1 ] )[0] );
	}

	protected function tearDown(): void {
		global $wpdb;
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
		$wpdb->query( 'DELETE FROM ' . Db::table( 'suppressions' ) . ' WHERE finding_id > ' . $this->before['findings'] );
		$this->remove();
		$this->assertSame( [], $wpdb->get_col( "SHOW TABLES LIKE 'al_\\_%'" ), 'no temporary tables stay' );
		wp_set_current_user( 0 );
	}

	private function max( string $table ): int {
		global $wpdb;
		return (int) $wpdb->get_var( 'SELECT COALESCE(MAX(id),0) FROM ' . Db::table( $table ) );
	}

	private function remove(): void {
		if ( is_dir( $this->dir ) ) {
			foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $this->dir, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::CHILD_FIRST ) as $f ) {
				$f->isDir() ? rmdir( $f->getPathname() ) : unlink( $f->getPathname() );
			}
			rmdir( $this->dir );
		}
	}

	private function run_job( int|WP_Error $id ): Job {
		$this->assertIsInt( $id, is_wp_error( $id ) ? $id->get_error_message() : '' );
		$job = Jobs::run_to_end( $id, 120 );
		$this->assertStringStartsWith( 'completed', $job->state, $job->error );
		return $job;
	}

	/** @return array The backup with its answer. */
	private function backup( array $scope = [] ): array {
		$job = $this->run_job( Module::launch( 'backup.create', $scope + [ 'what' => 'files', 'paths' => [ self::FOLDER ] ] ) );
		return $this->look( $job->summary['backup_id'] );
	}

	private function look( int $id ): array {
		return Clean::review( [ Store::get( $id ) ] )[0];
	}

	private function scan(): Job {
		return $this->run_job( Jobs::dispatch( 'scanner.scan', [ 'mode' => 'custom', 'paths' => [ $this->dir ], 'database' => \Alastor\Scanner\ScanJob::TABLES ] ) );
	}

	private function finding( array $f = [] ): int {
		return Findings::upsert( $f + [ 'module' => 'scanner', 'type' => 'malware.test', 'rule_id' => 'AL-TEST-1', 'title' => 'Test finding', 'severity' => 'high', 'confidence' => 'high', 'method' => 'signature', 'object_type' => 'file', 'object' => self::FOLDER . '/note.txt' ] );
	}

	private function no_open(): void {
		$open = Findings::query( [ 'severity' => [ 'critical', 'high' ], 'status' => 'open' ] );
		if ( $open['total'] ) {
			$this->markTestSkipped( 'The test site has open findings.' );
		}
	}

	public function test_a_backup_nobody_checked_is_never_called_clean(): void {
		$id  = Store::insert( [ 'uid' => 'alastor-20260101-000000-' . bin2hex( random_bytes( 4 ) ), 'kind' => 'found', 'state' => 'ready', 'what' => 'both', 'local' => 1, 'verified_at' => time(), 'meta' => Db::encode( [ 'site' => home_url() ] ) ] );
		$row = $this->look( $id );
		$this->assertSame( 'unknown', $row['clean']['level'] );
		$this->assertNotSame( [], $row['clean']['reasons'] );
		$last = Clean::last( [ Store::get( $id ) ] );
		$this->assertNull( $last['clean'] );
		$this->assertSame( $id, $last['check']['id'] );
	}

	public function test_a_backup_after_a_clean_scan_says_so(): void {
		$this->no_open();
		$this->scan();
		$row = $this->backup();
		$this->assertSame( 'clean', $row['clean']['level'], implode( ' ', $row['clean']['reasons'] ) );
		$this->assertSame( 'scan', $row['clean']['how'] );
		$this->assertSame( 2, $row['meta']['clean']['files']['known'], 'both files were read by the scan' );
		$this->assertFalse( Clean::whole( $row ), 'a part of the files cannot bring the site back' );

		// A file the scan has not seen is read inside the backup.
		file_put_contents( $this->dir . '/new.txt', 'later' );
		$row = $this->backup();
		$this->assertSame( [ 'known' => 2, 'read' => 1 ], $row['meta']['clean']['files'] );
		$this->assertSame( 'clean', $row['clean']['level'] );
	}

	public function test_harmful_code_in_the_backup_is_seen(): void {
		$this->no_open();
		$this->scan();
		file_put_contents( $this->dir . '/sub/bad.php', self::SAMPLE );
		$row = $this->backup();
		$this->assertSame( 'problems', $row['clean']['level'] );
		$this->assertStringContainsString( 'sub/bad.php', implode( ' ', $row['clean']['reasons'] ) );
		$this->assertSame( 0, Findings::query( [ 'object' => self::FOLDER . '/sub/bad.php' ] )['total'], 'reading a backup reports nothing about the site' );
	}

	public function test_open_problems_at_that_moment_count_until_they_are_dismissed(): void {
		$this->no_open();
		$this->scan();
		$id  = $this->finding( [ 'object' => 'wp-content/other.php' ] );
		$row = $this->backup();
		$this->assertSame( 'problems', $row['clean']['level'] );
		$this->assertStringContainsString( 'Test finding', implode( ' ', $row['clean']['reasons'] ) );
		Findings::set_status( $id, 'resolved' );
		$this->assertSame( 'problems', $this->look( $row['id'] )['clean']['level'], 'solved later, but it was open then' );
		Findings::set_status( $id, 'dismissed', 'A false alarm' );
		$this->assertSame( 'clean', $this->look( $row['id'] )['clean']['level'] );
	}

	public function test_a_later_finding_is_compared_with_the_backup(): void {
		$this->no_open();
		$this->scan();
		$row = $this->backup();
		$this->assertSame( 'clean', $row['clean']['level'] );

		$new = $this->finding( [ 'object' => self::FOLDER . '/sub/added.php', 'evidence' => [ 'sha256' => str_repeat( 'a', 64 ) ] ] );
		$this->assertSame( 'clean', $this->look( $row['id'] )['clean']['level'], 'this file is not in the backup' );
		$changed = $this->finding( [ 'object' => self::FOLDER . '/sub/index.php', 'evidence' => [ 'sha256' => str_repeat( 'b', 64 ) ] ] );
		$this->assertSame( 'clean', $this->look( $row['id'] )['clean']['level'], 'the backup holds the file as it was before' );

		$old = $this->finding( [ 'evidence' => [ 'sha256' => hash( 'sha256', 'hello' ) ] ] );
		$now = $this->look( $row['id'] );
		$this->assertSame( 'problems', $now['clean']['level'], 'the same content is in the backup' );
		Findings::set_status( $old, 'resolved' );
		$this->assertSame( 'problems', $this->look( $row['id'] )['clean']['level'], 'it stays true after the clean-up' );
		$this->assertGreaterThan( 0, $new + $changed );
	}

	public function test_a_later_finding_in_the_database_needs_a_scan_in_between(): void {
		$this->no_open();
		$this->scan();
		$row = $this->backup( [ 'what' => 'db', 'paths' => [], 'tables' => [ $GLOBALS['wpdb']->options ] ] );
		$this->assertSame( 'unknown', $row['clean']['level'], 'only the database of the site was read, not this copy of it' );
		$this->assertTrue( $row['clean']['near'], implode( ' ', $row['clean']['reasons'] ) );
		$this->finding( [ 'object_type' => 'option', 'object' => 'alastor_clean_test' ] );
		$row = $this->look( $row['id'] );
		$this->assertSame( 'unknown', $row['clean']['level'], 'it may have been there before the backup' );

		$job = $this->run_job( Module::launch( 'backup.scan', [ 'backup_id' => $row['id'] ] ) );
		$this->assertSame( 'clean', $job->summary['level'], $job->summary['text'] );
		$this->assertSame( 'inside', $this->look( $row['id'] )['clean']['how'] );
	}

	public function test_a_check_reads_the_files_and_the_database_of_an_old_backup(): void {
		$this->no_open();
		global $wpdb;
		$row  = $this->backup( [ 'what' => 'both', 'tables' => [ $wpdb->options, $wpdb->comments ] ] );
		Store::update( $row['id'], [ 'meta' => array_diff_key( $row['meta'], [ 'clean' => 1 ] ) ] );
		$this->assertSame( 'unknown', $this->look( $row['id'] )['clean']['level'] );
		$job = $this->run_job( Module::launch( 'backup.scan', [ 'backup_id' => $row['id'] ] ) );
		$now = $this->look( $row['id'] );
		$this->assertSame( 'clean', $now['clean']['level'], $job->summary['text'] . implode( ' ', $now['clean']['reasons'] ) );
		$this->assertSame( 'inside', $now['meta']['clean']['db']['how'] );
		$this->assertStringContainsString( 'files and the database', $now['clean']['text'] );
	}

	public function test_a_damaged_backup_is_not_suggested(): void {
		$this->no_open();
		$this->scan();
		$row  = $this->backup();
		$file = Store::dir( $row['uid'] ) . '/' . $row['meta']['parts'][0]['file'];
		$h    = fopen( $file, 'r+b' );
		fseek( $h, 20 );
		fwrite( $h, 'XXXX' );
		fclose( $h );
		$scope = Api::restore_scope( $row['id'], [ 'what' => 'both', 'tables' => null, 'paths' => null, 'config' => false ] );
		$job   = Jobs::run_to_end( Module::launch( 'backup.restore', $scope + [ 'ticket' => RestoreJob::ticket( $scope ) ] ), 60 );
		$this->assertSame( 'failed', $job->state );
		$now = $this->look( $row['id'] );
		$this->assertSame( 'unknown', $now['clean']['level'] );
		$this->assertNotSame( '', $now['verify_error'] );
	}

	public function test_the_preview_names_what_is_newer_and_the_room_it_needs(): void {
		global $wpdb;
		$row  = $this->backup( [ 'what' => 'both', 'tables' => [ $wpdb->posts ] ] );
		$soon = gmdate( 'Y-m-d H:i:s', $row['created_at'] + 60 );
		$post = wp_insert_post( [ 'post_title' => 'Newer than the backup', 'post_status' => 'publish', 'post_date_gmt' => $soon, 'post_date' => get_date_from_gmt( $soon ) ] );
		$note = wp_insert_comment( [ 'comment_post_ID' => $post, 'comment_content' => 'A comment', 'comment_date_gmt' => $soon, 'comment_approved' => 1 ] );
		try {
			$scope = Api::restore_scope( $row['id'], [ 'what' => 'both', 'tables' => null, 'paths' => null, 'config' => false ] );
			$plan  = Api::plan( $scope );
			$newer = array_column( $plan['newer'], null, 'key' );
			$this->assertGreaterThanOrEqual( 1, $newer['posts']['n'] );
			$this->assertContains( 'Newer than the backup', $newer['posts']['items'] );
			$this->assertGreaterThanOrEqual( 1, $newer['comments']['n'] );
			$this->assertTrue( $plan['space']['enough'] );
			Settings::update( 'backup', [ 'reserve_mb' => 102400 ] + Settings::section( 'backup' ) );
			$this->assertFalse( Api::plan( $scope )['space']['enough'] );
			$this->assertSame( [], GoBack::newer( [ 'what' => 'files' ] + $row ) );
		} finally {
			wp_delete_comment( $note, true );
			wp_delete_post( $post, true );
		}
	}

	public function test_a_restore_lists_added_files_and_starts_the_scan_that_was_announced(): void {
		$row = $this->backup();
		file_put_contents( $this->dir . '/note.txt', 'changed' );
		file_put_contents( $this->dir . '/sub/late.php', self::SAMPLE );
		// Only the test folder is in this backup, so everything else on the site counts as added too.
		$scope = Api::restore_scope( $row['id'], [ 'what' => 'both', 'tables' => null, 'paths' => null, 'config' => false ] ) + [ 'scan' => true ];
		$job   = $this->run_job( Module::launch( 'backup.restore', $scope + [ 'ticket' => RestoreJob::ticket( $scope ) ] ) );
		$this->assertSame( 'hello', file_get_contents( $this->dir . '/note.txt' ) );
		$this->assertFileExists( $this->dir . '/sub/late.php', 'a restore removes nothing' );
		$this->assertGreaterThan( 0, $job->summary['added']['n'] );
		$this->assertCount( 100, $job->summary['added']['items'], 'the list has an end' );
		$this->assertTrue( $job->summary['scan'] );
		$scan = Jobs::active( 'scanner.scan' );
		$this->assertCount( 1, $scan );
		$this->assertSame( 'full', $scan[0]->scope['mode'] );
	}

	public function test_a_restore_without_that_choice_starts_no_scan(): void {
		$row   = $this->backup();
		$scope = Api::restore_scope( $row['id'], [ 'what' => 'both', 'tables' => null, 'paths' => [ self::FOLDER ], 'config' => false ] );
		$job   = $this->run_job( Module::launch( 'backup.restore', $scope + [ 'ticket' => RestoreJob::ticket( $scope ) ] ) );
		$this->assertNull( $job->summary['added'] );
		$this->assertSame( [], Jobs::active( 'scanner.scan' ) );
		$bad = Jobs::run_to_end( Module::launch( 'backup.restore', $scope + [ 'scan' => true, 'ticket' => RestoreJob::ticket( $scope ) ] ), 30 );
		$this->assertSame( 'failed', $bad->state, 'the confirmation holds for this choice only' );
	}

	public function test_the_last_clean_backup_is_kept(): void {
		Settings::update( 'backup', [ 'keep_scheduled' => 1 ] + Settings::section( 'backup' ) );
		$this->no_open();
		$make = static fn( int $ago, bool $clean ) => Store::insert( [
			'uid' => 'alastor-20260101-000000-' . bin2hex( random_bytes( 4 ) ), 'kind' => 'scheduled', 'state' => 'ready', 'what' => 'both', 'local' => 1, 'verified_at' => time() - $ago, 'created_at' => time() - $ago,
			'meta' => Db::encode( $clean ? [ 'clean' => [ 'at' => time() - $ago, 'how' => 'inside', 'files' => [ 'known' => 1, 'read' => 0 ], 'db' => [ 'at' => time() - $ago, 'unread' => 0 ], 'open' => [ 'n' => 0, 'items' => [] ] ] ] : [] ),
		] );
		$old  = $make( 8, false );
		$good = $make( 6, true ); // Seconds only: a finding of the site that was closed since then would count.
		$mid  = $make( 4, false );
		$top  = $make( 2, false );
		$this->assertSame( $good, Clean::last()['clean']['id'] ?? 0 );
		$this->assertSame( $top, Clean::last()['check']['id'] );
		Store::prune();
		$this->assertNotNull( Store::get( $good ) );
		$this->assertNotNull( Store::get( $top ) );
		$this->assertNotNull( Store::get( $mid ), 'the newest one does not count towards the limit' );
		$this->assertNull( Store::get( $old ) );
	}

	public function test_the_schedule_is_only_suggested(): void {
		$plan = GoBack::schedule();
		$this->assertSame( Settings::get( 'backup.schedule' ), $plan['schedule'] );
		$this->assertGreaterThan( 0, $plan['size'] );
		$this->assertContains( $plan['basis'], [ 'backup', 'files', 'part' ] );
	}
}
