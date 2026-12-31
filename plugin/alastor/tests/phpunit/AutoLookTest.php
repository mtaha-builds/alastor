<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Backup\AutoLook;
use Alastor\Backup\Clean;
use Alastor\Backup\GoBack;
use Alastor\Backup\Module;
use Alastor\Backup\Store;
use Alastor\Core\Budget;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Job;
use Alastor\Core\Jobs;
use Alastor\Core\Settings;
use PHPUnit\Framework\TestCase;

/** A new backup of the whole site is checked for harmful code by itself: when, when not, and what is said then. */
final class AutoLookTest extends TestCase {

	private const FOLDER = 'wp-content/uploads/alastor-auto-test';

	private mixed $settings;
	private mixed $state;
	private array $before = [];

	protected function setUp(): void {
		global $wpdb;
		$this->settings = get_option( Settings::OPTION );
		$this->state    = get_option( AutoLook::OPTION );
		foreach ( [ 'backups', 'jobs' ] as $t ) {
			$this->before[ $t ] = (int) $wpdb->get_var( 'SELECT COALESCE(MAX(id),0) FROM ' . Db::table( $t ) );
		}
		if ( Jobs::active() || array_filter( Store::all(), [ Clean::class, 'whole' ] ) || Findings::query( [ 'severity' => [ 'critical', 'high' ], 'status' => 'open' ] )['total'] ) {
			$this->markTestSkipped( 'The test site has jobs, backups or findings of its own.' );
		}
		delete_option( AutoLook::OPTION );
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'fields' => 'ID', 'number' => 1 ] )[0] );
		// A small backup of the "whole" site: what is left out by the settings does not make it a part.
		wp_mkdir_p( ABSPATH . self::FOLDER );
		file_put_contents( ABSPATH . self::FOLDER . '/note.txt', 'hello' );
		$out = [ 'wp-admin', 'wp-includes', 'wp-content/plugins', 'wp-content/themes', 'wp-content/languages', 'wp-content/alastor-vault', 'wp-content/debug.log' ];
		Settings::update( 'backup', [ 'exclude' => $out, 'check_new' => true ] );
	}

	protected function tearDown(): void {
		global $wpdb;
		foreach ( Jobs::active() as $j ) {
			$j->id > $this->before['jobs'] && Jobs::cancel( $j->id );
		}
		foreach ( Store::all() as $r ) {
			$r['id'] > $this->before['backups'] && Store::delete( $r['id'], false );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'jobs' ) . ' WHERE id > ' . $this->before['jobs'] );
		update_option( Settings::OPTION, $this->settings );
		false === $this->state ? delete_option( AutoLook::OPTION ) : update_option( AutoLook::OPTION, $this->state, false );
		array_map( 'unlink', glob( ABSPATH . self::FOLDER . '/*' ) ?: [] );
		is_dir( ABSPATH . self::FOLDER ) && rmdir( ABSPATH . self::FOLDER );
		$this->assertSame( [], $wpdb->get_col( "SHOW TABLES LIKE 'alr\\_%'" ), 'no temporary tables stay' );
		wp_set_current_user( 0 );
	}

	/** @return int Id of a finished backup. */
	private function backup( array $scope = [] ): int {
		$id = Module::launch( 'backup.create', $scope + [ 'what' => 'both' ] );
		$this->assertIsInt( $id, is_wp_error( $id ) ? $id->get_error_message() : '' );
		$job = Jobs::run_to_end( $id, 120 );
		$this->assertStringStartsWith( 'completed', $job->state, $job->error );
		return $job->summary['backup_id'];
	}

	private function item( int $id ): ?array {
		return get_option( AutoLook::OPTION )['items'][ $id ] ?? null;
	}

	/** The time of the next try has come. */
	private function due( int $id, array $more = [] ): void {
		$s                 = get_option( AutoLook::OPTION );
		$s['items'][ $id ] = $more + [ 'at' => time() - 1 ] + $s['items'][ $id ];
		update_option( AutoLook::OPTION, $s, false );
	}

	private function running(): ?Job {
		return Jobs::active( AutoLook::TYPE )[0] ?? null;
	}

	private function begin( int $id ): Job {
		$this->due( $id );
		AutoLook::tick();
		$job = $this->running();
		$this->assertNotNull( $job );
		$this->assertSame( $id, $job->scope['backup_id'] );
		return $job;
	}

	/** What the list shows. */
	private function shown( int $id ): array {
		return Store::visible( Clean::review( [ Store::get( $id ) ] )[0] );
	}

	private function says( string $text, int $id ): void {
		$b = $this->shown( $id );
		$this->assertSame( 'unknown', $b['clean']['level'] );
		$this->assertStringContainsString( $text, implode( ' ', $b['clean']['reasons'] ) );
	}

	/** Another job that is at work. */
	private function other( string $type = 'scanner.scan' ): int {
		$id = Jobs::dispatch( $type, 'scanner.scan' === $type ? [ 'mode' => 'quick' ] : [] );
		$this->assertIsInt( $id );
		return $id;
	}

	public function test_a_new_backup_is_checked_and_then_there_is_a_way_back(): void {
		foreach ( [ [ 'kind' => 'scheduled' ], [] ] as $scope ) {
			$id = $this->backup( $scope );
			$this->assertNull( GoBack::last()['clean'], 'nothing is known before the check' );
			$this->assertSame( 'waiting', $this->item( $id )['state'] );
			$this->says( 'by itself', $id );
			AutoLook::tick();
			$this->assertNull( $this->running(), 'not at once: the copy to the storage goes first' );
			$job = $this->begin( $id );
			sleep( 1 );
			$this->assertSame( $job->id, $this->shown( $id )['checking'] );
			AutoLook::tick();
			$this->assertCount( 1, Jobs::active( AutoLook::TYPE ) );
			$this->assertSame( 'completed', Jobs::run_to_end( $job->id, 120 )->state );
			$b = $this->shown( $id );
			$this->assertSame( [ 'clean', 'inside', 0 ], [ $b['clean']['level'], $b['clean']['how'], $b['checking'] ], implode( ' ', $b['clean']['reasons'] ) );
			$this->assertSame( $id, GoBack::last()['clean']['id'] );
			$this->assertNull( $this->item( $id ) );
			AutoLook::tick();
			$this->assertNull( $this->running(), 'once is enough' );
			Store::delete( $id, false );
		}
	}

	public function test_only_a_finished_backup_of_the_whole_site_waits(): void {
		$ids = [ $this->backup( [ 'what' => 'db' ] ), $this->backup( [ 'what' => 'files' ] ), $this->backup( [ 'paths' => [ self::FOLDER ] ] ), $this->backup( [ 'kind' => 'update', 'what' => 'both', 'paths' => [ self::FOLDER ] ] ) ];
		foreach ( $ids as $id ) {
			$this->assertNull( $this->item( $id ) );
			$this->assertStringNotContainsString( 'by itself', implode( ' ', $this->shown( $id )['clean']['reasons'] ) );
		}
		Jobs::cancel( Module::launch( 'backup.create', [ 'what' => 'both' ] ) );
		$this->assertSame( [], get_option( AutoLook::OPTION )['items'] ?? [] );
		AutoLook::tick();
		$this->assertNull( $this->running() );
	}

	public function test_one_entry_for_one_backup(): void {
		$id = $this->backup();
		AutoLook::finished( Jobs::last_completed( 'backup.create' ) );
		$this->assertSame( [ $id ], array_keys( get_option( AutoLook::OPTION )['items'] ) );
		$two = $this->backup();
		$this->due( $id );
		$this->due( $two );
		$this->assertSame( $two, $this->begin( $two )->scope['backup_id'], 'the newest first, one at a time' );
		$this->assertSame( 'waiting', $this->item( $id )['state'] );
	}

	public function test_it_can_be_switched_off(): void {
		$this->assertTrue( ( new Module() )->defaults()['check_new'] );
		$this->assertSame( 'alastor_15min', ( new Module() )->cron()['alastor_backup_look']['interval'] );
		$id = $this->backup();
		$on = $this->begin( $id );
		Settings::update( 'backup', [ 'check_new' => false ] );
		$this->assertSame( 'cancelled', Jobs::run_to_end( $on->id, 60 )->state, 'one that is at work ends too' );
		$this->assertSame( 'off', ( new Module() )->cron()['alastor_backup_look']['interval'] );
		$two = $this->backup();
		$this->assertNull( $this->item( $two ) );
		$this->due( $id );
		AutoLook::tick();
		$this->assertNull( $this->running() );
		$this->assertStringNotContainsString( 'by itself', implode( ' ', $this->shown( $id )['clean']['reasons'] ) );
	}

	public function test_it_waits_for_other_work_and_gives_up_after_some_tries(): void {
		$id    = $this->backup();
		$other = $this->other();
		$wait  = 0;
		for ( $n = 1; $n < AutoLook::TRIES; $n++ ) {
			$this->due( $id );
			AutoLook::tick();
			$this->assertNull( $this->running() );
			$this->assertSame( [ 'waiting', $n ], [ $this->item( $id )['state'], $this->item( $id )['tries'] ] );
			// One tick of the clock may lie between two readings.
			$this->assertGreaterThanOrEqual( $wait - 2, $wait = $this->item( $id )['at'] - time() );
		}
		$this->assertGreaterThan( 5 * HOUR_IN_SECONDS, $wait );
		$this->due( $id );
		AutoLook::tick();
		$this->assertSame( 'busy', $this->item( $id )['state'] );
		$this->says( 'each time', $id );
		Jobs::cancel( $other );
		AutoLook::tick();
		$this->assertNull( $this->running(), 'given up means given up' );
	}

	public function test_it_waits_for_an_update_of_wordpress(): void {
		$id = $this->backup();
		$this->due( $id );
		update_option( 'auto_updater.lock', time(), false );
		try {
			AutoLook::tick();
			$this->assertNull( $this->running() );
			$this->assertSame( 1, $this->item( $id )['tries'] );
		} finally {
			delete_option( 'auto_updater.lock' );
		}
		$this->begin( $id );
	}

	public function test_a_paused_job_of_the_owner_does_not_hold_it_up(): void {
		$id = $this->backup();
		Jobs::pause( $this->other() );
		$this->begin( $id );
	}

	/** Backups, scans and checks start as if it were not there, and it ends at its next step. */
	public function test_it_steps_aside_for_everything_else(): void {
		$id = $this->backup();
		foreach ( [ 'backup.create', 'scanner.scan', 'backup.verify', 'backup.scan' ] as $n => $type ) {
			$job   = $this->begin( $id );
			$other = str_starts_with( $type, 'backup.' ) ? Module::launch( $type, 'backup.create' === $type ? [ 'what' => 'db' ] : [ 'backup_id' => $id ] ) : $this->other( $type );
			$this->assertIsInt( $other, $type . ' is not refused' );
			$this->assertSame( 'cancelled', Jobs::run( $job->id )->state );
			$this->assertSame( 'waiting', $this->item( $id )['state'], 'it comes back later' );
			$this->assertSame( $n + 1, $this->item( $id )['tries'] );
			$this->assertGreaterThan( time() + 60, $this->item( $id )['at'] );
			$this->assertTrue( Jobs::get( $other )->active() );
			if ( 'backup.scan' === $type ) {
				Jobs::run_to_end( $other, 120 );
				$this->assertNull( $this->item( $id ), 'checked by hand: nothing is left to do' );
			} else {
				Jobs::cancel( $other );
			}
		}
	}

	public function test_a_later_try_goes_on_where_the_last_one_ended(): void {
		$id  = $this->backup();
		$job = $this->begin( $id );
		$c   = ( new AutoLook() )->start( $job );
		// As if some files had been read before something else started.
		$c['look']['read']  = 7;
		$c['look']['at']    = [ 1, 0 ];
		$this->put( $job->id, $c );
		$other = $this->other();
		Jobs::run( $job->id );
		$this->assertSame( [ 0, 7 ], [ $this->item( $id )['tries'], $this->item( $id )['look']['read'] ], 'a try that got somewhere is not counted' );
		$job = Jobs::cancel( $other ) ? $this->begin( $id ) : null;
		$this->assertSame( 7, ( new AutoLook() )->start( $job )['look']['read'] );
		$other = $this->other();
		Jobs::run( $job->id );
		$this->assertSame( 1, $this->item( $id )['tries'], 'the same place again is counted' );
		Jobs::cancel( $other );
	}

	private function put( int $job, array $c ): void {
		global $wpdb;
		$wpdb->update( Db::table( 'jobs' ), [ 'checkpoint' => Db::encode( $c ), 'state' => 'running' ], [ 'id' => $job ] );
	}

	public function test_a_person_can_stop_it_for_good(): void {
		$id  = $this->backup();
		$job = $this->begin( $id );
		Jobs::cancel( $job->id );
		$this->assertSame( 'cancelled', Jobs::get( $job->id )->state );
		$this->assertSame( 'stopped', $this->item( $id )['state'] );
		$this->says( 'was stopped', $id );
		AutoLook::tick();
		$this->assertNull( $this->running() );
		$this->assertSame( 'waiting', $this->item( $this->backup() )['state'], 'the next backup is checked again' );
	}

	/** Goes on step by step, without any time, until this part of the check is reached. */
	private function until( Job $job, string $phase ): void {
		$h = new AutoLook();
		$c = $h->start( $job );
		for ( $i = 0; $i < 5000 && $c['look']['phase'] !== $phase; $i++ ) {
			$c = $h->step( $job, $c, new Budget( 0.0 ) )->checkpoint;
		}
		$this->assertSame( $phase, $c['look']['phase'] );
		$this->put( $job->id, $c );
	}

	private function no_tables( string $why ): void {
		global $wpdb;
		$left = $wpdb->get_col( "SHOW TABLES LIKE 'alr\\_%'" );
		array_map( static fn( $t ) => $wpdb->query( "DROP TABLE $t" ), $left );
		$this->assertSame( [], $left, $why );
	}

	public function test_a_check_that_was_stopped_halfway_never_says_clean(): void {
		foreach ( [ 'files', 'tables', 'rows', 'end' ] as $phase ) {
			foreach ( [ 'stopped', 'switched off' ] as $how ) {
				$id  = $this->backup();
				$job = $this->begin( $id );
				$this->until( $job, $phase );
				'stopped' === $how ? Jobs::cancel( $job->id ) : Settings::update( 'backup', [ 'check_new' => false ] );
				$this->assertSame( 'cancelled', Jobs::run_to_end( $job->id, 30 )->state, "$how $phase" );
				$this->assertSame( 'unknown', $this->shown( $id )['clean']['level'], "$how $phase" );
				$this->assertNull( GoBack::last()['clean'] );
				$this->no_tables( "$how $phase" );
				Settings::update( 'backup', [ 'check_new' => true ] );
				Store::delete( $id, false );
			}
		}
	}

	public function test_nothing_stays_in_the_database_when_the_backup_goes_away_meanwhile(): void {
		$id  = $this->backup();
		$job = $this->begin( $id );
		$this->until( $job, 'rows' );
		Store::delete( $id, false );
		$this->assertSame( 'completed', Jobs::run_to_end( $job->id, 60 )->state );
		$this->no_tables( 'deleted' );

		$id  = $this->backup();
		$job = $this->begin( $id );
		$this->until( $job, 'rows' );
		Store::update( $id, [ 'local' => 0, 'remote' => 's3' ] );
		$this->assertSame( 'completed', Jobs::run_to_end( $job->id, 60 )->state );
		$this->no_tables( 'moved to the storage' );
		$this->assertSame( 'unknown', $this->shown( $id )['clean']['level'] );
		Store::update( $id, [ 'local' => 1, 'remote' => '' ] );
	}

	public function test_it_gets_to_the_end_with_almost_no_time(): void {
		$id  = $this->backup();
		$job = $this->begin( $id );
		for ( $n = 0; $n < 500 && Jobs::run( $job->id, new Budget( 0.0 ) )->active(); $n++ ); // phpcs:ignore
		$this->assertSame( 'completed', Jobs::get( $job->id )->state );
		$this->assertSame( 'clean', $this->shown( $id )['clean']['level'] );
	}

	public function test_a_paused_check_can_be_resumed_from_the_list(): void {
		$id  = $this->backup();
		$job = $this->begin( $id );
		Jobs::pause( $job->id );
		sleep( 1 );
		$this->assertSame( $job->id, $this->shown( $id )['checking'] );
		$this->assertIsInt( Module::launch( 'backup.create', [ 'what' => 'db' ] ), 'it holds nothing up' );
	}

	public function test_it_does_not_fill_the_disk(): void {
		$id = $this->backup();
		$this->due( $id );
		Settings::update( 'backup', [ 'reserve_mb' => 102400 ] );
		if ( Store::free() > 102400 * MB_IN_BYTES ) {
			$this->markTestSkipped( 'This disk has more room than the largest reserve.' );
		}
		AutoLook::tick();
		$this->assertNull( $this->running() );
		$this->says( 'free disk space', $id );
		Settings::update( 'backup', [ 'reserve_mb' => 20 ] );
		update_option( AutoLook::OPTION, [ 'reread' => 0 ] + get_option( AutoLook::OPTION ), false );
		AutoLook::tick();
		$this->assertNull( $this->running(), 'left to the owner' );
	}

	public function test_with_too_little_memory_it_ends_instead_of_sending_thousands_of_requests(): void {
		$id  = $this->backup();
		$job = $this->begin( $id );
		$was = ini_set( 'memory_limit', '256M' ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
		$all = str_repeat( 'x', max( 1, 165 * MB_IN_BYTES - memory_get_usage() ) );
		$end = Jobs::run( $job->id );
		unset( $all );
		ini_set( 'memory_limit', $was ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
		$this->assertSame( 'cancelled', $end->state );
		$this->says( 'too little free memory', $id );
		AutoLook::tick();
		$this->assertNull( $this->running() );
	}

	public function test_a_check_that_fails_is_not_tried_again(): void {
		global $wpdb;
		$id  = $this->backup();
		$job = $this->begin( $id );
		$c   = ( new AutoLook() )->start( $job );
		$c['look'] = [ 'phase' => 'tables', 'names' => [ [ $wpdb->posts, 'posts' ] ], 'loader' => \Alastor\Backup\Loader::start( [ $wpdb->posts ], 'abcd1234' ) ] + $c['look'];
		$wpdb->query( 'CREATE TABLE alr_abcd1234_0 (a int)' );
		$this->put( $job->id, $c );
		$wpdb->update( Db::table( 'jobs' ), [ 'attempts' => 9 ], [ 'id' => $job->id ] ); // The server stopped it again and again.
		$this->assertSame( 'failed', Jobs::run( $job->id )->state );
		$this->assertSame( 'failed', $this->item( $id )['state'] );
		$this->assertSame( [], $wpdb->get_col( "SHOW TABLES LIKE 'alr\\_%'" ) );
		$this->says( 'did not finish', $id );
		AutoLook::tick();
		$this->assertNull( $this->running() );
	}

	public function test_a_check_the_server_forgot_counts_as_a_try(): void {
		global $wpdb;
		$id  = $this->backup();
		$job = $this->begin( $id );
		$wpdb->update( Db::table( 'jobs' ), [ 'state' => 'stale' ], [ 'id' => $job->id ] );
		AutoLook::tick();
		$this->assertSame( 'cancelled', Jobs::get( $job->id )->state );
		$this->assertSame( [ 'waiting', 1 ], [ $this->item( $id )['state'], $this->item( $id )['tries'] ] );
	}

	public function test_what_cannot_be_read_here_stays_not_checked_with_the_reason(): void {
		$asked = 0;
		$watch = static function ( $x ) use ( &$asked ) {
			++$asked;
			return $x;
		};
		add_filter( 'pre_http_request', $watch );
		foreach ( [ 'storage' => [ 'local' => 0, 'remote' => 's3' ], 'passphrase' => [ 'encrypted' => 1, 'data_key' => '' ], 'could not be read' => [ 'verify_error' => 'Damaged' ] ] as $text => $data ) {
			$id = $this->backup();
			Store::update( $id, $data );
			$this->due( $id );
			$asked = 0;
			AutoLook::tick();
			$this->assertNull( $this->running() );
			$this->assertSame( 0, $asked, 'nothing is fetched' );
			$this->assertNull( $this->item( $id ) );
			$this->says( $text, $id );
			Store::update( $id, [ 'local' => 1, 'remote' => '' ] );
			Store::delete( $id, false );
		}
		remove_filter( 'pre_http_request', $watch );
	}

	public function test_a_damaged_backup_and_one_that_is_gone_end_quietly(): void {
		$id  = $this->backup();
		$dir = Store::dir( Store::get( $id )['uid'] );
		file_put_contents( $dir . '/manifest.json', '{}' );
		$job = $this->begin( $id );
		$end = Jobs::run_to_end( $job->id, 60 );
		$this->assertContains( $end->state, [ 'completed_with_warnings', 'failed' ] );
		$this->assertSame( 'unknown', $this->shown( $id )['clean']['level'] );
		AutoLook::tick();
		$this->assertNull( $this->running() );

		$id  = $this->backup();
		$job = $this->begin( $id );
		Store::delete( $id, false );
		$this->assertSame( 'completed', Jobs::run_to_end( $job->id, 60 )->state );
		$this->assertNull( $this->item( $id ) );
	}

	public function test_new_rules_read_only_the_newest_backup_again_once_a_day(): void {
		$old = $this->backup();
		$new = $this->backup();
		foreach ( [ $old, $new ] as $n => $id ) {
			Store::update( $id, [ 'created_at' => time() - 100 + $n ] );
			Clean::save( $id, [ 'how' => 'inside', 'engine' => 'olderrules00' ] );
		}
		delete_option( AutoLook::OPTION );
		AutoLook::tick();
		$this->assertSame( $new, $this->running()->scope['backup_id'] );
		Jobs::run_to_end( $this->running()->id, 120 );
		$this->assertSame( 'clean', $this->shown( $new )['clean']['level'] );
		$this->assertNull( $this->item( $old ) );
		Clean::save( $new, [ 'engine' => 'olderrules01' ] ); // Rules changed again on the same day.
		AutoLook::tick();
		$this->assertNull( $this->running() );
		update_option( AutoLook::OPTION, [ 'reread' => time() - DAY_IN_SECONDS - 1 ] + get_option( AutoLook::OPTION ), false );
		AutoLook::tick();
		$this->assertSame( $new, $this->running()->scope['backup_id'] );
		Jobs::cancel( $this->running()->id );
		update_option( AutoLook::OPTION, [ 'reread' => 0 ] + get_option( AutoLook::OPTION ), false );
		AutoLook::tick();
		$this->assertNull( $this->running(), 'stopped by a person: new rules do not bring it back' );
	}

	public function test_a_very_large_database_is_left_to_the_owner(): void {
		$id    = $this->backup();
		$large = new ReflectionMethod( AutoLook::class, 'too_large' );
		$this->assertFalse( $large->invoke( null, Store::get( $id ) ) );
		$this->assertTrue( $large->invoke( null, Store::get( $id ), 1 ) );
		$this->due( $id, [ 'state' => 'large' ] );
		AutoLook::tick();
		$this->assertNull( $this->running() );
		$this->says( 'too large', $id );
	}

	/** Some scripts of WordPress are larger than the limit of the scan. They are read all the same, others are not. */
	public function test_large_scripts_of_wordpress_do_not_keep_a_backup_from_being_clean(): void {
		Settings::update( 'scanner', [ 'max_mb' => 1 ] + Settings::section( 'scanner' ) );
		$big = [ 'wp-includes/alastor-auto-test.js' => 0, self::FOLDER . '/big.js' => 1 ];
		foreach ( $big as $file => $unread ) {
			file_put_contents( ABSPATH . $file, str_repeat( "var a = 1;\n", 110000 ) );
			try {
				Settings::update( 'backup', [ 'exclude' => [] ] );
				$id = $this->backup( [ 'what' => 'files', 'paths' => [ $file ] ] );
				$this->assertSame( 1, Store::get( $id )['files'] );
				Jobs::run_to_end( Module::launch( 'backup.scan', [ 'backup_id' => $id ] ), 60 );
				$this->assertSame( $unread, Store::get( $id )['meta']['clean']['unread']['code'], $file );
			} finally {
				unlink( ABSPATH . $file );
			}
		}
	}
}
