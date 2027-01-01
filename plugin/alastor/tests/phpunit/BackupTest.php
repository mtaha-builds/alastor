<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Backup\Api;
use Alastor\Backup\Link;
use Alastor\Backup\Loader;
use Alastor\Backup\Maker;
use Alastor\Backup\Module;
use Alastor\Backup\Reader;
use Alastor\Backup\RestoreJob;
use Alastor\Backup\S3;
use Alastor\Backup\Sealer;
use Alastor\Backup\Store;
use Alastor\Backup\Table;
use Alastor\Core\Jobs;
use Alastor\Core\Settings;
use PHPUnit\Framework\TestCase;

/**
 * Works only on tables named jt1_* and on one folder below uploads, which the
 * test creates and removes. The content of the site is not touched.
 */
final class BackupTest extends TestCase {

	private const FOLDER = 'wp-content/uploads/alastor-backup-test';

	private string $dir;
	private Link $db;
	private mixed $settings;
	private int $before;
	private bool $held = false;

	protected function setUp(): void {
		global $wpdb;
		$this->settings = get_option( Settings::OPTION );
		$this->before   = (int) $wpdb->get_var( 'SELECT COALESCE(MAX(id),0) FROM ' . Store::table() );
		$this->dir      = str_replace( '\\', '/', ABSPATH ) . self::FOLDER;
		$this->remove( $this->dir );
		wp_mkdir_p( $this->dir . '/deep/er' );
		wp_mkdir_p( $this->dir . '/empty' );
		file_put_contents( $this->dir . '/a.txt', "first\n" );
		file_put_contents( $this->dir . '/deep/er/zero.txt', '' );
		file_put_contents( $this->dir . "/deep/na\u{00ef}ve \u{65e5}\u{672c}.txt", 'unicode name' );
		file_put_contents( $this->dir . '/deep/' . str_repeat( 'long-', 25 ) . '.txt', 'long name' );
		$big = '';
		mt_srand( 7 );
		for ( $i = 0; $i < 5 * 256; $i++ ) {
			$big .= str_repeat( pack( 'N', mt_rand() ), 1024 );
		}
		file_put_contents( $this->dir . '/big.bin', $big ); // 5 MB, so it needs two blocks.
		$this->db = new Link( true );
		$this->tables();
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'fields' => 'ID', 'number' => 1 ] )[0] );
	}

	protected function tearDown(): void {
		global $wpdb;
		if ( $this->held ) {
			delete_transient( 'doing_cron' );
		}
		update_option( Settings::OPTION, $this->settings );
		foreach ( Jobs::active() as $j ) {
			if ( str_starts_with( $j->type, 'backup.' ) ) {
				Jobs::cancel( $j->id );
			}
		}
		foreach ( Store::all() as $r ) {
			if ( $r['id'] > $this->before ) {
				Store::delete( $r['id'], false );
			}
		}
		foreach ( $wpdb->get_col( "SHOW TABLES LIKE 'jt1\\_%'" ) as $t ) {
			$this->db->run( 'DROP TABLE IF EXISTS ' . Link::id( $t ) );
		}
		$this->remove( $this->dir );
		$this->assertFileDoesNotExist( ABSPATH . '.maintenance' );
		$this->assertSame( [], $wpdb->get_col( "SHOW TABLES LIKE 'al_\\_%'" ), 'no temporary tables stay' );
		$this->assertSame( [], glob( Store::base() . '/restore-*' ), 'no work folders stay' );
		wp_set_current_user( 0 );
	}

	private function remove( string $dir ): void {
		if ( ! is_dir( $dir ) ) {
			return;
		}
		foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::CHILD_FIRST ) as $f ) {
			$f->isDir() ? rmdir( $f->getPathname() ) : unlink( $f->getPathname() );
		}
		rmdir( $dir );
	}

	private function tables(): void {
		$d = $this->db;
		$d->run( 'DROP TABLE IF EXISTS jt1_child, jt1_types, jt1_nokey, jt1_pair, jt1_big, jt1_log' );
		$d->run( "CREATE TABLE jt1_types (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT, big bigint(20) NOT NULL, price decimal(20,8) NULL, f float NULL, d double NULL,
			t longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NULL, l varchar(100) CHARACTER SET latin1 NULL, b longblob NULL, v varbinary(50) NULL, bits bit(5) NULL,
			e enum('a','b;') NULL, z datetime NOT NULL DEFAULT '0000-00-00 00:00:00', s timestamp NULL, j longtext NULL, twice bigint(21) AS (big * 2) VIRTUAL,
			PRIMARY KEY (id), KEY l (l)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='semi;colon'" );
		$d->run( "INSERT INTO jt1_types (id, big, price, f, d, t, l, b, v, bits, e, z, s, j) VALUES
			(18446744073709551614, -9223372036854775808, 12345678901.12345678, 0.1, 0.1, " . Link::text( "Emoji \u{1F600}\u{1F468}\u{200D}\u{1F469} 'quote' \"double\" back\\slash;\nnew line;\r\nINSERT INTO x;\n\0 nul \x1a end" ) . ", _latin1 0xE9E8FC80, 0x00010203FF27225C0A3B0A, 0x00, b'10101', 'b;', '0000-00-00 00:00:00', '2026-03-29 02:30:00', '{\"a\":\"\\\\u00e9\"}'),
			(1, 9223372036854775807, NULL, 3.4028235e38, 1.7976931348623157e308, NULL, NULL, NULL, NULL, NULL, NULL, '2026-12-28 20:00:00', NULL, NULL),
			(2, 0, 0, -0.33333334, 2.2250738585072014e-308, '', '', '', '', b'0', 'a', '1000-01-01 00:00:00', '1970-01-01 00:00:01', '')" );
		$d->run( 'CREATE TABLE jt1_nokey (a int NULL, b varchar(20) NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' );
		$d->run( "INSERT INTO jt1_nokey VALUES (1,'x'),(1,'x'),(NULL,NULL),(NULL,'NULL')" );
		$d->run( 'CREATE TABLE jt1_pair (a varchar(50) NOT NULL, b int NOT NULL, c text NULL, PRIMARY KEY (a,b)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' );
		$rows = [];
		for ( $i = 0; $i < 1300; $i++ ) {
			$rows[] = "('K" . ( $i % 7 ) . chr( 97 + $i % 26 ) . "', $i, " . Link::text( str_repeat( "row $i\n", 20 ) ) . ')';
		}
		foreach ( array_chunk( $rows, 500 ) as $part ) {
			$d->run( 'INSERT INTO jt1_pair VALUES ' . implode( ',', $part ) );
		}
		$d->run( 'CREATE TABLE jt1_big (id int NOT NULL AUTO_INCREMENT, body longblob, txt longtext, PRIMARY KEY (id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' );
		$raw = '';
		for ( $i = 0; $i < 10000; $i++ ) {
			$raw .= hash( 'sha256', (string) $i, true );
		}
		$half = intdiv( min( $d->packet(), 4000000 ), 2 ) - 5000;
		$d->run( 'INSERT INTO jt1_big (body) VALUES (0x' . bin2hex( substr( str_repeat( $raw, 8 ), 0, $half ) ) . ')' );
		$d->run( 'INSERT INTO jt1_big (txt) VALUES (' . Link::text( str_repeat( "\u{1F600}\u{00e9}x", intdiv( $half, 4 ) ) ) . ')' );
		$d->run( 'CREATE TABLE jt1_log (n int NOT NULL) ENGINE=InnoDB' );
		$d->run( 'CREATE TABLE jt1_child (id int NOT NULL, pair_a varchar(50) NOT NULL, pair_b int NOT NULL, PRIMARY KEY (id), KEY p (pair_a,pair_b), CONSTRAINT jt1_fk FOREIGN KEY (pair_a, pair_b) REFERENCES jt1_pair (a, b) ON DELETE CASCADE) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' );
		$d->run( "INSERT INTO jt1_child VALUES (1,'K0a',0)" );
		$d->run( 'CREATE TRIGGER jt1_trigger AFTER DELETE ON jt1_child FOR EACH ROW BEGIN INSERT INTO jt1_log VALUES (OLD.id); INSERT INTO jt1_log VALUES (OLD.id + 1); END' );
	}

	private const TABLES = [ 'jt1_types', 'jt1_nokey', 'jt1_pair', 'jt1_big', 'jt1_log', 'jt1_child' ];

	private function sums( array $names = self::TABLES ): array {
		$out  = [];
		$link = new Link();
		foreach ( $names as $t ) {
			[ , $sum, $rows ] = ( new Table( $link, $t ) )->check( null, [ 0, 0, 0, 0 ], 0, static fn() => true );
			$out[ $t ]        = $rows . ':' . Table::sum( $sum );
		}
		return $out;
	}

	private function hashes(): array {
		$out = [];
		foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $this->dir, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::SELF_FIRST ) as $f ) {
			$out[ str_replace( '\\', '/', substr( $f->getPathname(), strlen( $this->dir ) ) ) ] = $f->isDir() ? 'dir' : hash_file( 'sha256', $f->getPathname() );
		}
		ksort( $out );
		return $out;
	}

	private function finish( int|WP_Error $id ): Alastor\Core\Job {
		$this->assertIsInt( $id, is_wp_error( $id ) ? $id->get_error_message() : '' );
		return Jobs::run_to_end( $id, 120 );
	}

	private function backup( array $scope = [] ): array {
		$job = $this->finish( Module::launch( 'backup.create', $scope + [ 'what' => 'both', 'paths' => [ self::FOLDER ], 'tables' => self::TABLES ] ) );
		$this->assertSame( 'completed', $job->state, $job->error . implode( ' ', $job->warnings ) );
		return Store::get( $job->summary['backup_id'] );
	}

	private function restore( array $row, array $choice = [] ): Alastor\Core\Job {
		$scope = Api::restore_scope( $row['id'], $choice + [ 'what' => 'both', 'tables' => null, 'paths' => null, 'config' => false ] );
		$this->assertIsArray( $scope, is_wp_error( $scope ) ? $scope->get_error_message() : '' );
		return $this->finish( Module::launch( 'backup.restore', $scope + [ 'ticket' => RestoreJob::ticket( $scope ) ] ) );
	}

	private function damage(): void {
		$this->db->run( "UPDATE jt1_types SET t = 'changed', big = 5 WHERE id = 1" );
		$this->db->run( 'DELETE FROM jt1_pair WHERE b > 100' );
		$this->db->run( 'DROP TABLE jt1_nokey' );
		$this->db->run( 'TRUNCATE jt1_big' );
		file_put_contents( $this->dir . '/a.txt', "changed\n" );
		unlink( $this->dir . '/big.bin' );
		unlink( $this->dir . '/deep/er/zero.txt' );
		rmdir( $this->dir . '/deep/er' );
		file_put_contents( $this->dir . '/added.txt', 'new since the backup' );
	}

	public function test_backup_and_full_restore_give_back_the_same_content(): void {
		$tables = $this->sums();
		$files  = $this->hashes();
		$row    = $this->backup();
		$this->assertSame( 'ready', $row['state'] );
		$this->assertGreaterThan( 0, $row['verified_at'] );
		$this->assertSame( $tables, $this->sums(), 'a backup changes nothing' );
		$this->assertTrue( $row['meta']['consistent'] );

		$this->damage();
		$damaged_tables = $this->sums( [ 'jt1_types', 'jt1_pair', 'jt1_big' ] );
		$job            = $this->restore( $row );
		$this->assertStringStartsWith( 'completed', $job->state, $job->error );
		$this->assertSame( $tables, $this->sums() );
		$this->assertEquals( $files + [ '/added.txt' => hash( 'sha256', 'new since the backup' ) ], $this->hashes() );
		$this->assertSame( 4, $job->summary['files'], 'three files and one folder' );
		$create = $this->db->rows( 'SHOW CREATE TABLE jt1_child', MYSQLI_NUM )[0][1];
		$this->assertStringContainsString( 'CONSTRAINT `jt1_fk` FOREIGN KEY', $create );
		$this->assertStringContainsString( 'REFERENCES `jt1_pair`', $create );
		$this->db->run( 'DELETE FROM jt1_child' );
		$this->assertSame( '2', $this->db->one( 'SELECT COUNT(*) FROM jt1_log' ), 'the trigger works again' );

		// The way back: the safety copy holds the state before the restore.
		$safety = Store::get( $job->summary['safety_id'] );
		$this->assertSame( 'safety', $safety['kind'] );
		$again = $this->restore( $safety, [ 'tables' => [ 'jt1_types', 'jt1_big' ], 'paths' => [ self::FOLDER . '/a.txt' ] ] );
		$this->assertStringStartsWith( 'completed', $again->state, $again->error );
		$this->assertSame( $damaged_tables['jt1_types'], $this->sums()['jt1_types'] );
		$this->assertSame( $damaged_tables['jt1_big'], $this->sums()['jt1_big'] );
		$this->assertSame( "changed\n", file_get_contents( $this->dir . '/a.txt' ) );
	}

	public function test_selective_restore_touches_only_the_choice(): void {
		$row = $this->backup();
		$this->damage();
		$before = $this->sums( [ 'jt1_types', 'jt1_pair', 'jt1_big' ] );
		$job    = $this->restore( $row, [ 'what' => 'files', 'paths' => [ self::FOLDER . '/deep' ] ] );
		$this->assertStringStartsWith( 'completed', $job->state, $job->error );
		$this->assertFileExists( $this->dir . '/deep/er/zero.txt' );
		$this->assertFileDoesNotExist( $this->dir . '/big.bin' );
		$this->assertSame( "changed\n", file_get_contents( $this->dir . '/a.txt' ) );
		$this->assertSame( $before, $this->sums( [ 'jt1_types', 'jt1_pair', 'jt1_big' ] ) );
	}

	public function test_work_continues_after_every_interruption(): void {
		$files  = $this->hashes();
		$tables = $this->sums();
		$s      = Maker::start( [ 'what' => 'both', 'paths' => [ self::FOLDER ], 'tables' => self::TABLES ] );
		for ( $i = 0; $i < 500 && 'end' !== $s['phase']; $i++ ) {
			Maker::step( $s, new Alastor\Core\Budget( 0 ) ); // This slice is lost: its state was never saved.
			$s = json_decode( wp_json_encode( Maker::step( $s, new Alastor\Core\Budget( 0 ) )->s ), true );
		}
		$this->assertSame( 'end', $s['phase'] );
		$this->assertGreaterThan( 8, $i );
		$row = Store::get( $s['id'] );
		$this->assertSame( count( array_filter( $files, static fn( $h ) => 'dir' !== $h ) ), $row['files'] );
		$r = Reader::of( $row );
		$l = Loader::start( self::TABLES, 'aaaaaaaa' );
		for ( $i = 0; $i < 500 && ! $l['end']; $i++ ) {
			Loader::step( $r, $l, new Alastor\Core\Budget( 0.02 ) );
			$l = json_decode( wp_json_encode( Loader::step( $r, $l, new Alastor\Core\Budget( 0 ) ) ), true );
		}
		$this->assertTrue( $l['end'] );
		foreach ( $l['done'] as $name => $d ) {
			$this->assertSame( $tables[ $name ], $d['rows'] . ':' . $d['sum'] );
		}
		Loader::drop( $l );
	}

	/** These two tests stop between slices, so WP-Cron of a visitor must not go on with the job meanwhile. */
	private function hold_cron(): void {
		set_transient( 'doing_cron', sprintf( '%.22F', microtime( true ) ) );
		$this->held = true;
	}

	public function test_a_failed_restore_puts_everything_back(): void {
		$this->hold_cron();
		$row = $this->backup();
		$this->damage();
		$tables = $this->sums( [ 'jt1_types', 'jt1_pair', 'jt1_big' ] );
		$files  = $this->hashes();
		$scope  = Api::restore_scope( $row['id'], [ 'what' => 'both', 'tables' => null, 'paths' => null, 'config' => false ] );
		$id     = Module::launch( 'backup.restore', $scope + [ 'ticket' => RestoreJob::ticket( $scope ) ] );
		$seen   = false;
		$phases = [];
		// The budget per step is tight (0.02s), so the whole restore — scan,
		// copy and proof — can take many iterations, especially on a CI
		// runner that is busy or has more plugin files to walk. Loop until
		// the job is no longer active; the high cap only guards against an
		// infinite loop if something is actually wrong.
		for ( $i = 0; $i < 3000; $i++ ) {
			$job = Jobs::run( $id, new Alastor\Core\Budget( 0.02 ) );
			$phase = (string) ( $job->checkpoint['phase'] ?? '' );
			if ( '' !== $phase && ( empty( $phases ) || end( $phases ) !== $phase ) ) {
				$phases[] = $phase;
			}
			if ( ! $seen && 'proof' === $phase ) {
				$seen = true;
				$this->assertFileExists( ABSPATH . '.maintenance' );
				$this->db->run( 'DELETE FROM jt1_pair WHERE b = 200' ); // Somebody interferes after the switch.
			}
			if ( ! $job->active() ) {
				break;
			}
		}
		$this->assertTrue( $seen, sprintf( 'Never saw the "proof" phase in %d steps. Final state=%s, error=%s, phases seen: %s', $i + 1, $job->state, (string) $job->error, implode( ' -> ', $phases ) ) );
		$this->assertSame( 'failed', $job->state );
		$this->assertStringContainsString( 'put back', $job->error );
		$this->assertSame( $tables, $this->sums( [ 'jt1_types', 'jt1_pair', 'jt1_big' ] ) );
		$this->assertSame( $files, $this->hashes() );
		$this->assertNull( $this->db->rows( "SHOW TABLES LIKE 'jt1\\_nokey'" )[0] ?? null );
	}

	public function test_cancel_in_the_middle_puts_everything_back(): void {
		$this->hold_cron();
		$row = $this->backup();
		$this->damage();
		$files = $this->hashes();
		$scope = Api::restore_scope( $row['id'], [ 'what' => 'both', 'tables' => null, 'paths' => null, 'config' => false ] );
		$id    = Module::launch( 'backup.restore', $scope + [ 'ticket' => RestoreJob::ticket( $scope ) ] );
		do {
			$job = Jobs::run( $id, new Alastor\Core\Budget( 0.02 ) );
		} while ( $job->active() && ! ( 'write' === $job->checkpoint['phase'] && $job->checkpoint['n'] > 1 ) );
		$this->assertNotSame( $files, $this->hashes() );
		$this->assertTrue( Jobs::cancel( $id ) );
		$this->assertSame( 'cancelled', Jobs::get( $id )->state );
		$this->assertSame( $files, $this->hashes() );
	}

	/** What the maintenance file decides for a request over the web: true when the request is let through. */
	private function let_through( string $uri, array $get = [], array $post = [], string $script = '/index.php' ): bool {
		$code = (string) file_get_contents( ABSPATH . '.maintenance' );
		$code = str_replace( [ '<?php', 'PHP_SAPI', "function_exists( 'add_filter' )" ], [ '', "'web'", 'false' ], $code );
		$keep = [ $_SERVER, $_GET, $_POST ];
		[ $_SERVER['REQUEST_URI'], $_SERVER['SCRIPT_NAME'], $_GET, $_POST ] = [ $uri, $script, $get, $post ];
		try {
			$upgrading = null;
			eval( $code ); // The file that ALASTOR itself has just written.
			return 0 === $upgrading;
		} finally {
			[ $_SERVER, $_GET, $_POST ] = $keep;
		}
	}

	public function test_only_the_requests_of_the_restore_pass_the_maintenance_page(): void {
		\Alastor\Backup\Maintenance::on();
		try {
			$this->assertTrue( $this->let_through( '/site/wp-json/alastor/v1/jobs/5/tick' ) );
			$this->assertTrue( $this->let_through( '/site/index.php?rest_route=/alastor/v1/jobs/5', [ 'rest_route' => '/alastor/v1/jobs/5' ] ) );
			$this->assertTrue( $this->let_through( '/site/wp-admin/admin-ajax.php', [], [ 'action' => 'alastor_jobs' ], '/site/wp-admin/admin-ajax.php' ) );
			$this->assertFalse( $this->let_through( '/site/' ) );
			$this->assertFalse( $this->let_through( '/site/?x=/alastor/v1/', [ 'x' => '/alastor/v1/' ] ) );
			$this->assertFalse( $this->let_through( '/site/?x=/wp-json/alastor/v1/', [ 'x' => '/wp-json/alastor/v1/' ] ) );
			$this->assertFalse( $this->let_through( '/site/?rest_route=/wp/v2/posts/alastor/v1/', [ 'rest_route' => '/wp/v2/posts/alastor/v1/' ] ) );
			$this->assertFalse( $this->let_through( '/site/', [], [ 'action' => 'alastor_jobs' ] ) );
		} finally {
			\Alastor\Backup\Maintenance::off();
		}
	}

	public function test_unencrypted_backups_leave_only_with_consent(): void {
		$s3 = [ 'destination' => 's3', 'encrypt' => false, 'send_plain' => false, 's3_endpoint' => 's3.example.org', 's3_bucket' => 'jt-bucket', 's3_key' => 'JTKEY123', 's3_secret' => 'jt-hush' ];
		try {
			Settings::update( 'backup', $s3 );
			$this->fail( 'accepted without encryption' );
		} catch ( InvalidArgumentException $e ) {
			$this->assertStringContainsString( 'encryption', $e->getMessage() );
		}
		Settings::update( 'backup', [ 'send_plain' => true ] + $s3 );
		$this->assertTrue( \Alastor\Backup\Targets::may_send( [ 'encrypted' => 0 ] ) );
		$this->assertStringNotContainsString( 'JTKEY123', (string) wp_json_encode( get_option( Settings::OPTION )['backup'] ) );
		$this->assertSame( [ 'set' => true ], Settings::visible( 'backup' )['s3_key'] );
		Settings::update( 'backup', [ 'part_mb' => 50 ] );
		$this->assertSame( 'JTKEY123', Settings::secret( 'backup.s3_key' ), 'The key is not asked for again.' );
		Settings::update( 'backup', [ 'encrypt' => true, 'passphrase' => 'correct horse battery' ] );
		$this->assertFalse( Settings::get( 'backup.send_plain' ) );
		$this->assertFalse( \Alastor\Backup\Targets::may_send( [ 'encrypted' => 0 ] ), 'An older open backup stays here.' );
		$this->assertTrue( \Alastor\Backup\Targets::may_send( [ 'encrypted' => 1 ] ) );
		$this->expectException( InvalidArgumentException::class );
		Settings::update( 'backup', [ 's3_key' => [ 'clear' => true ] ] );
	}

	public function test_encrypted_backup_and_damage(): void {
		Settings::update( 'backup', [ 'encrypt' => true, 'passphrase' => 'correct horse battery' ] );
		$tables = $this->sums();
		$row    = $this->backup();
		$dir    = Store::dir( $row['uid'] );
		$this->assertSame( 1, $row['encrypted'] );
		foreach ( glob( "$dir/*" ) as $f ) {
			$text = file_get_contents( $f );
			$this->assertStringNotContainsString( 'jt1_types', $text );
			$this->assertStringNotContainsString( 'a.txt', $text );
		}
		$slot = json_decode( file_get_contents( "$dir/manifest.json" ), true )['lock'];
		$this->assertNull( Sealer::unlock( $slot, 'wrong passphrase' ) );
		$this->assertSame( Sealer::kept( $row['data_key'] ), Sealer::unlock( $slot, 'correct horse battery' ) );

		$job = $this->finish( Module::launch( 'backup.test', [ 'backup_id' => $row['id'] ] ) );
		$this->assertTrue( $job->summary['ok'], $job->summary['text'] );
		$this->assertGreaterThan( 0, Store::get( $row['id'] )['tested_at'] );
		$this->assertSame( $tables, $this->sums() );

		$file = "$dir/files-0001.tar.gz.albk";
		$text = file_get_contents( $file );
		$pos  = intdiv( strlen( $text ), 2 );
		file_put_contents( $file, substr_replace( $text, chr( ord( $text[ $pos ] ) ^ 1 ), $pos, 1 ) );
		$job = $this->finish( Module::launch( 'backup.verify', [ 'backup_id' => $row['id'] ] ) );
		$this->assertFalse( $job->summary['ok'] );
		$this->assertSame( 0, Store::get( $row['id'] )['verified_at'] );
		$this->damage();
		$files = $this->hashes();
		$job   = $this->restore( $row );
		$this->assertSame( 'failed', $job->state );
		$this->assertSame( $files, $this->hashes(), 'a damaged backup changes nothing' );
	}

	public function test_a_backup_is_found_again_and_opened_with_the_passphrase(): void {
		global $wpdb;
		Settings::update( 'backup', [ 'encrypt' => true, 'passphrase' => 'correct horse battery' ] );
		$row = $this->backup();
		$wpdb->delete( Store::table(), [ 'id' => $row['id'] ] );
		Settings::update( 'backup', [ 'encrypt' => false, 'passphrase' => [ 'clear' => true ] ] );
		$out = $this->rest( 'POST', '/backup/discover' );
		$this->assertGreaterThanOrEqual( 1, $out->get_data()['added'] );
		$new = Store::by_uid( $row['uid'] );
		$this->assertSame( 0, $new['verified_at'], 'found is not verified' );
		$this->assertSame( 400, $this->rest( 'POST', "/backup/{$new['id']}/unlock", [ 'passphrase' => 'wrong passphrase' ] )->get_status() );
		$this->assertTrue( $this->rest( 'POST', "/backup/{$new['id']}/unlock", [ 'passphrase' => 'correct horse battery' ] )->get_data()['openable'] );
		$this->damage();
		$this->assertStringStartsWith( 'completed', $this->restore( Store::by_uid( $row['uid'] ) )->state );
		$this->assertSame( "first\n", file_get_contents( $this->dir . '/a.txt' ) );
	}

	public function test_options_and_sessions_are_adjusted(): void {
		global $wpdb;
		$real = [ $wpdb->options, $wpdb->usermeta, $wpdb->users ];
		foreach ( [ 'options', 'usermeta', 'users' ] as $t ) {
			$this->db->run( "CREATE TABLE jt1_$t LIKE {$wpdb->$t}" );
			$this->db->run( "INSERT INTO jt1_$t SELECT * FROM {$wpdb->$t}" );
		}
		[ $wpdb->options, $wpdb->usermeta, $wpdb->users ] = [ 'jt1_options', 'jt1_usermeta', 'jt1_users' ];
		try {
			$uid = get_current_user_id();
			$wpdb->query( "DELETE FROM jt1_usermeta WHERE meta_key = 'session_tokens'" );
			$wpdb->insert( 'jt1_usermeta', [ 'user_id' => $uid, 'meta_key' => 'session_tokens', 'meta_value' => 'old session' ] );
			$wpdb->replace( 'jt1_options', [ 'option_name' => 'alastor_test_marker', 'option_value' => 'old', 'autoload' => 'off' ] );
			$wpdb->update( 'jt1_options', [ 'option_value' => 'https://old.example' ], [ 'option_name' => 'home' ] );
			$wpdb->update( 'jt1_options', [ 'option_value' => 'Old name' ], [ 'option_name' => 'blogname' ] );
			$row = $this->backup( [ 'what' => 'db', 'tables' => [ 'jt1_options', 'jt1_usermeta', 'jt1_users' ] ] );
			$wpdb->update( 'jt1_usermeta', [ 'meta_value' => 'current session' ], [ 'meta_key' => 'session_tokens' ] );
			$wpdb->update( 'jt1_options', [ 'option_value' => 'new' ], [ 'option_name' => 'alastor_test_marker' ] );
			$wpdb->update( 'jt1_options', [ 'option_value' => 'https://new.example' ], [ 'option_name' => 'home' ] );
			$wpdb->update( 'jt1_options', [ 'option_value' => 'New name' ], [ 'option_name' => 'blogname' ] );
			$job = $this->restore( $row );
			$this->assertStringStartsWith( 'completed', $job->state, $job->error );
			$get = fn( $n ) => $this->db->one( "SELECT option_value FROM jt1_options WHERE option_name = '$n'" );
			$this->assertSame( 'Old name', $get( 'blogname' ) );
			$this->assertSame( 'new', $get( 'alastor_test_marker' ), 'ALASTOR keeps its own records' );
			$this->assertSame( 'https://new.example', $get( 'home' ), 'the site keeps its address' );
			$this->assertStringContainsString( plugin_basename( ALASTOR_FILE ), (string) $get( 'active_plugins' ) );
			$this->assertSame( 'current session', $this->db->one( "SELECT meta_value FROM jt1_usermeta WHERE meta_key = 'session_tokens'" ) );
		} finally {
			[ $wpdb->options, $wpdb->usermeta, $wpdb->users ] = $real;
			wp_cache_flush();
		}
	}

	public function test_paths_and_statements_from_a_foreign_backup_are_refused(): void {
		foreach ( [ '../x.php', 'a/../../x', '/etc/passwd', 'C:/x', 'a\\b', "a\0b", '' ] as $bad ) {
			$this->assertNull( Store::target( $bad ), $bad );
		}
		$this->assertNotNull( Store::target( 'wp-content/new/file.txt' ) );
		$load = new ReflectionMethod( Loader::class, 'load' );
		$this->expectException( Alastor\Backup\Damaged::class );
		try {
			$load->invoke( null, $this->db, "DROP TABLE jt1_types;\n", '`jt1_types`', '`alr_x_0`' );
		} finally {
			$this->db->run( 'ROLLBACK' );
			$this->assertSame( '3', $this->db->one( 'SELECT COUNT(*) FROM jt1_types' ) );
		}
	}

	public function test_retention_keeps_pinned_manual_and_newest(): void {
		Settings::update( 'backup', [ 'keep_scheduled' => 2, 'keep_days' => 0 ] );
		$ids = [];
		for ( $i = 0; $i < 5; $i++ ) {
			$ids[] = Store::insert( [ 'uid' => 'alastor-20990101-00000' . $i . '-aaaaaaaa', 'kind' => 'scheduled', 'state' => 'ready', 'created_at' => time() + 1000 + $i, 'verified_at' => 0 === $i ? 1 : 0, 'pinned' => 1 === $i ? 1 : 0 ] );
		}
		$manual = Store::insert( [ 'uid' => 'alastor-20200101-000000-aaaaaaaa', 'kind' => 'manual', 'state' => 'ready', 'created_at' => 1 ] );
		Store::prune();
		$left = array_map( static fn( $i ) => null !== Store::get( $i ), array_merge( $ids, [ $manual ] ) );
		$this->assertSame( [ true, true, false, true, true, true ], $left );
	}

	/** Values from the examples in the Amazon S3 API reference for Signature Version 4. */
	public function test_signature_v4_matches_the_published_examples(): void {
		$sign  = static fn( $m, $uri, $q, $h, $p ) => S3::sign( $m, 'examplebucket.s3.amazonaws.com', $uri, $q, $h, $p, '20130524T000000Z', 'us-east-1', 'AKIAIOSFODNN7EXAMPLE', 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' )['signature'];
		$empty = hash( 'sha256', '' );
		$this->assertSame( 'f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41', $sign( 'GET', '/test.txt', [], [ 'Range' => 'bytes=0-9' ], $empty ) );
		$this->assertSame( '98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd', $sign( 'PUT', '/test%24file.text', [], [ 'Date' => 'Fri, 24 May 2013 00:00:00 GMT', 'x-amz-storage-class' => 'REDUCED_REDUNDANCY' ], hash( 'sha256', 'Welcome to Amazon S3.' ) ) );
		$this->assertSame( 'fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543', $sign( 'GET', '/', [ 'lifecycle' => '' ], [], $empty ) );
		$this->assertSame( '34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7', $sign( 'GET', '/', [ 'max-keys' => '2', 'prefix' => 'J' ], [], $empty ) );
	}

	private function rest( string $method, string $path, array $body = [], bool $nonce = true ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		if ( $nonce ) {
			$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		}
		$q->set_body_params( $body );
		return rest_get_server()->dispatch( $q );
	}

	public function test_rest_needs_permission_nonce_and_confirmation(): void {
		$row = $this->backup( [ 'what' => 'files' ] );
		$this->damage();
		$path = "/backup/{$row['id']}/restore";
		$args = [ 'what' => 'files', 'paths' => [ self::FOLDER . '/a.txt' ] ];
		$this->assertSame( 403, $this->rest( 'GET', '/backup', [], false )->get_status() );
		$this->assertSame( 400, $this->rest( 'POST', $path, $args )->get_status() );
		$this->assertSame( 409, $this->rest( 'POST', $path, $args + [ 'token' => 'x' ] )->get_status() );
		$shown = $this->rest( 'POST', "$path/preview", $args )->get_data();
		$this->assertContains( 'Replace ' . self::FOLDER . '/a.txt', $shown['preview']['changes'] );
		$this->assertSame( 409, $this->rest( 'POST', $path, [ 'what' => 'files', 'all_files' => true, 'token' => $shown['token'] ] )->get_status(), 'the token is for this choice only' );
		// The general job route cannot start a restore that nobody confirmed.
		$job = $this->finish( Jobs::dispatch( 'backup.restore', [ 'backup_id' => $row['id'], 'tables' => [], 'paths' => null, 'config' => false ] ) );
		$this->assertSame( 'failed', $job->state );
		$this->assertSame( "changed\n", file_get_contents( $this->dir . '/a.txt' ) );
		$shown = $this->rest( 'POST', "$path/preview", $args )->get_data();
		$done  = $this->rest( 'POST', $path, $args + [ 'token' => $shown['token'] ] );
		$this->assertSame( 200, $done->get_status() );
		$this->finish( $done->get_data()['job']['id'] );
		$this->assertSame( "first\n", file_get_contents( $this->dir . '/a.txt' ) );
		wp_set_current_user( 0 );
		$this->assertSame( 401, $this->rest( 'GET', '/backup' )->get_status() );
	}

	public function test_browse_and_compare(): void {
		$row = $this->backup();
		file_put_contents( $this->dir . '/a.txt', "second\n" );
		$out = $this->rest( 'GET', "/backup/{$row['id']}/entries" )->get_data();
		$this->assertSame( 'wp-content', $out['dirs'][0]['name'] );
		$q = new WP_REST_Request( 'GET', "/alastor/v1/backup/{$row['id']}/file" );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		$q->set_query_params( [ 'path' => self::FOLDER . '/a.txt' ] );
		$f = rest_get_server()->dispatch( $q )->get_data();
		$this->assertSame( [ "first\n", "second\n", false ], [ $f['text'], $f['text_now'], $f['same'] ] );
		$this->assertCount( 6, $this->rest( 'GET', "/backup/{$row['id']}/tables" )->get_data()['items'] );
	}
}
