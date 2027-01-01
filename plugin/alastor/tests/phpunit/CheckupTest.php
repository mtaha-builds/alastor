<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Checkup\{Advice, CheckupJob, Retest, SelfTest, Stages, Together};
use Alastor\Core\{Budget, Crypto, Db, Findings, Ip, Job, Jobs, Recovery, Rest, Settings};
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class CheckupTest extends TestCase {

	private const OPTIONS = [ 'alastor_checkup_results', 'alastor_checkup_steps', 'alastor_checkup_tests' ];
	private static array $kept = [];
	private static array $jobs = [];
	private static array $made = [];

	public static function setUpBeforeClass(): void {
		foreach ( self::OPTIONS as $o ) {
			self::$kept[ $o ] = get_option( $o );
		}
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
	}

	public static function tearDownAfterClass(): void {
		global $wpdb;
		foreach ( self::$kept as $o => $v ) {
			false === $v ? delete_option( $o ) : update_option( $o, $v, false );
		}
		foreach ( self::$jobs as $id ) {
			$wpdb->delete( Db::table( 'jobs' ), [ 'id' => $id ] );
		}
		foreach ( self::$made as $id ) {
			$wpdb->delete( Db::table( 'findings' ), [ 'id' => $id ] );
		}
		// test_message_only_when_a_planned_check_up_got_worse registers a
		// 'checkup_test' channel with Notifier::register_channel(). The
		// Notifier keeps channels in a static property, so without an
		// explicit removal the test channel would keep firing and returning
		// true for every mail-sending test that runs later in the suite
		// (OwnerAlertsTruthTest, SpamTest, …) — they expect a failed send
		// to schedule a retry, but the leftover channel's truthy return
		// makes Notifier::send report success and no retry is scheduled.
		$channels = new \ReflectionProperty( \Alastor\Core\Notifier::class, 'channels' );
		$list     = $channels->getValue();
		unset( $list['checkup_test'] );
		$channels->setValue( null, $list );
	}

	private function make( string $object = 'wp-content/uploads/alastor-checkup-none.txt', array $more = [] ): int {
		$id = Findings::upsert( $more + [ 'module' => 'scanner', 'type' => 'checkup_test', 'title' => 'Check-up test', 'severity' => 'high', 'confidence' => 'high', 'method' => 'signature', 'object_type' => 'file', 'object' => $object, 'reason' => 'Because of the test', 'evidence' => [ 'sha256' => str_repeat( 'a', 64 ) ] ] );
		self::$made[] = $id;
		return $id;
	}

	private function job( string $state ): Job {
		$j = new Job();
		$j->id = 1; $j->type = 'x'; $j->state = $state; $j->source = 'manual'; $j->error = ''; $j->summary = []; $j->finished_at = time();
		return $j;
	}

	public function test_a_missing_or_unfinished_check_is_never_fine(): void {
		$this->assertSame( 'unknown', Stages::from_job( 'scan', null )['state'] );
		$this->assertSame( 'unknown', Stages::from_job( 'scan', $this->job( 'failed' ) )['state'] );
		$this->assertSame( 'unknown', Stages::from_job( 'exposure', $this->job( 'cancelled' ) )['state'] );
		$this->assertNotSame( 'ok', Stages::from_job( 'exposure', $this->job( 'completed_with_warnings' ) )['state'] );
		$this->assertSame( 'problem', Stages::from_job( 'backup', $this->job( 'completed' ) )['state'], 'a backup without a good result' );
		$on = (bool) Settings::get( 'vulnerability.enabled' );
		$this->assertSame( $on, '' === Stages::missing( 'vulnerabilities' ), 'a check that is switched off counts as missing' );
	}

	public function test_accounts_include_what_the_login_part_found(): void {
		$this->make( 'alastor-checkup-nobody', [ 'module' => 'login', 'object_type' => 'user', 'severity' => 'medium', 'evidence' => [] ] );
		$this->assertSame( 'problem', Stages::from_findings( 'accounts' )['state'] );
	}

	public function test_check_up_runs_its_stages_in_order(): void {
		$job = new CheckupJob();
		$c   = $job->start( $this->job( 'running' ) );
		// Only the stages without a job of their own run here; the others get a result by hand.
		$ids = array_keys( Stages::all() );
		foreach ( $ids as $n => $id ) {
			$c['i'] = $n;
			if ( 'hardening' === $id || 'updates' === $id ) {
				$c = $job->step( $this->job( 'running' ), $c, new Budget( 8 ) )->checkpoint;
			} else {
				$c['rows'][] = Stages::row( $id, 'ok', '' );
			}
		}
		$this->assertSame( $ids, array_column( $c['rows'], 'id' ) );
		$c['i'] = count( $ids );
		$this->assertTrue( $job->step( $this->job( 'running' ), $c, new Budget( 8 ) )->finished );
		$sum = $job->finish( $this->job( 'running' ), $c );
		$this->assertSame( count( $ids ), $sum['checked'] + $sum['not_checked'] );
		$this->assertSame( 1, CheckupJob::results()[0]['job_id'] );
	}

	public function test_comparison(): void {
		$row = static fn( $s ) => [ [ 'id' => 'scan', 'label' => 'Scan', 'state' => $s ] ];
		$old = [ 'at' => 1, 'rows' => $row( 'ok' ), 'open' => [ 1 => 'high', 2 => 'low' ] ];
		$this->assertNull( CheckupJob::compare( null, $old ) );
		$d = CheckupJob::compare( $old, [ 'rows' => $row( 'ok' ), 'open' => [ 2 => 'low' ] ] );
		$this->assertFalse( $d['worse'] );
		$this->assertSame( [ 1 ], $d['gone'] );
		$this->assertTrue( CheckupJob::compare( $old, [ 'rows' => $row( 'ok' ), 'open' => $old['open'] + [ 3 => 'medium' ] ] )['worse'] );
		$this->assertFalse( CheckupJob::compare( $old, [ 'rows' => $row( 'ok' ), 'open' => $old['open'] + [ 3 => 'info' ] ] )['worse'] );
		$this->assertTrue( CheckupJob::compare( $old, [ 'rows' => $row( 'unknown' ), 'open' => [] ] )['worse'], 'a check that stopped running is not good news' );
	}

	public function test_what_brings_the_rest_back_comes_first_everywhere(): void {
		$this->assertSame( [ 'return', 'infection', 'holes', 'settings', 'habits' ], array_keys( Advice::groups() ) );
		$plan = ( new ReflectionMethod( \Alastor\Incident\Plan::class, 'stages' ) )->invoke( null );
		$this->assertSame( [ 'return', 'malware', 'changed', 'holes', 'config' ], array_keys( $plan ), 'The clean-up plan has the same order.' );
	}

	public function test_the_privacy_screen_names_the_update_check(): void {
		$rows = array_filter( \Alastor\Core\Privacy::inventory(), static fn( $r ) => 'checkup' === $r['module'] && 'WordPress.org' === $r['stored'] );
		$this->assertCount( 1, $rows );
		$this->assertTrue( reset( $rows )['leaves_site'] );
	}

	public function test_plan_order_and_reasons(): void {
		$bad  = $this->make();
		$back = $this->make( 'wp-content/alastor-checkup-loader.txt', [ 'method' => 'persistence', 'module' => 'persistence' ] );
		$plan = Advice::make();
		$this->assertIsArray( $plan );
		$order = array_column( $plan['groups'], 'id' );
		foreach ( $plan['groups'] as $i => $g ) {
			$this->assertStringStartsWith( ( $i + 1 ) . '. ', $g['title'], 'The groups that are shown are numbered without a gap.' );
		}
		$this->assertSame( array_values( array_intersect( array_keys( Advice::groups() ), $order ) ), $order );
		$where = [];
		foreach ( $plan['groups'] as $g ) {
			foreach ( $g['items'] as $i ) {
				$where[ $i['finding_id'] ] = $g['id'];
				$this->assertNotSame( '', $i['blocks'] );
				$this->assertContains( $i['undo'], [ 'yes', 'no', 'preview', 'hand' ] );
			}
		}
		$this->assertSame( 'infection', $where[ $bad ] );
		$this->assertSame( 'return', $where[ $back ] );
		$this->assertNotEmpty( $plan['people'] );
	}

	public function test_solved_only_when_the_check_says_so(): void {
		$id   = $this->make( 'wp-content/alastor-checkup-judge.txt' );
		$step = [ 'finding_id' => $id, 'started' => time() - 5 ];
		$this->assertSame( 'still', Retest::judge( $step, $this->job( 'completed' ) )['state'], 'seen again after the start' );
		$step['started'] = time() + 60;
		$this->assertSame( 'unknown', Retest::judge( $step, $this->job( 'failed' ) )['state'] );
		$this->assertSame( 'unknown', Retest::judge( $step, $this->job( 'completed_with_warnings' ) )['state'] );
		$this->assertTrue( Findings::get( $id )['open'] );
		$this->assertSame( 'solved', Retest::judge( $step, $this->job( 'completed' ) )['state'] );
		$this->assertSame( 'resolved', Findings::get( $id )['status'] );
		$gone = Retest::finding( $this->make( 'wp-content/alastor-checkup-gone.txt' ) );
		$this->assertSame( 'solved', $gone['state'] );
	}

	public function test_only_low_risk_settings_go_together(): void {
		foreach ( [ [], [ 'salts' ], [ 'version', 'xmlrpc' ], [ 'nonsense' ] ] as $list ) {
			$this->assertInstanceOf( WP_Error::class, Together::preview( $list ) );
			$this->assertInstanceOf( WP_Error::class, Together::run( $list ) );
		}
	}

	public function test_no_request_makes_an_address_trusted(): void {
		$now  = (string) time();
		$mark = $now . ':' . Crypto::hmac( $now, 'checkup-selftest' ); // The mark that an earlier version accepted.
		$old  = $_SERVER['REMOTE_ADDR'] ?? null;
		$_SERVER['REMOTE_ADDR']           = '203.0.113.77';
		$_SERVER['HTTP_X_ALASTOR_SELFTEST'] = $mark;
		foreach ( [ 'alastor_event', 'alastor_job_finished' ] as $hook ) {
			$kept[ $hook ] = $GLOBALS['wp_filter'][ $hook ] ?? null;
			$kept[ $hook ] = $kept[ $hook ] ? clone $kept[ $hook ] : null;
		}
		( new \Alastor\Checkup\Module() )->boot();
		foreach ( $kept as $hook => $was ) {
			$GLOBALS['wp_filter'][ $hook ] = $was;
		}
		$this->assertFalse( Recovery::protects_ip( Ip::client() ) );
		$this->assertFalse( has_filter( 'option_alastor_owner_ips' ) );
		$this->assertFalse( has_filter( 'default_option_alastor_owner_ips' ) );
		unset( $_SERVER['HTTP_X_ALASTOR_SELFTEST'] );
		if ( null === $old ) {
			unset( $_SERVER['REMOTE_ADDR'] );
		} else {
			$_SERVER['REMOTE_ADDR'] = $old;
		}
	}

	public function test_what_was_not_read_is_never_fine(): void {
		$scan          = $this->job( 'completed' );
		$scan->type    = 'scanner.scan';
		$scan->summary = [ 'files' => 5, 'unchanged' => 0, 'skipped' => [ 'gone' => 2 ] ];
		$this->assertSame( 0, Stages::gaps( $scan ) );
		$scan->summary['skipped']['too_large'] = 1;
		$this->assertSame( 1, Stages::gaps( $scan ) );
		$row = Stages::from_job( 'scan', $scan );
		$this->assertNotSame( 'ok', $row['state'] );
		$this->assertStringContainsString( 'could not be checked', $row['text'] );

		// A repeated scan that skipped the file does not solve its finding.
		$object = 'wp-content/alastor-checkup-there.txt';
		file_put_contents( ABSPATH . $object, 'harmless' );
		try {
			$id   = $this->make( $object );
			$step = [ 'finding_id' => $id, 'started' => time() + 60 ];
			$this->assertSame( 'unknown', Retest::judge( $step, $scan )['state'] );
			$scan->summary = [ 'files' => 0, 'unchanged' => 0, 'skipped' => [] ];
			$this->assertSame( 'unknown', Retest::judge( $step, $scan )['state'] );
			$this->assertTrue( Findings::get( $id )['open'] );
			$scan->summary['files'] = 1;
			$this->assertSame( 'solved', Retest::judge( $step, $scan )['state'] );
		} finally {
			unlink( ABSPATH . $object );
		}
	}

	public function test_pausing_only_the_inner_check_pauses_the_check_up(): void {
		global $wpdb;
		$add = static function ( string $type, string $state ) use ( $wpdb ): int {
			$wpdb->insert( Db::table( 'jobs' ), [ 'type' => $type, 'state' => $state, 'scope' => '[]', 'source' => 'manual', 'created_at' => time(), 'heartbeat_at' => time(), 'lock_token' => 'test', 'lock_until' => time() + 60 ] );
			return self::$jobs[] = (int) $wpdb->insert_id;
		};
		$child  = $add( 'checkup.test_child', 'paused' );
		$parent = $add( 'checkup.test_parent', 'running' );
		$point  = [ 'i' => 0, 'child' => $child, 'own' => true, 'jobs' => [], 'rows' => [], 'mode' => 'quick' ];
		$step   = ( new CheckupJob() )->step( Jobs::get( $parent ), $point, new Budget( 2 ) );
		$this->assertSame( 0, $step->checkpoint['i'] );
		$this->assertSame( 'paused', Jobs::get( $parent )->state );
		// A check that somebody else started and paused is not waited for.
		$step = ( new CheckupJob() )->step( Jobs::get( $parent ), [ 'own' => false ] + $point, new Budget( 2 ) );
		$this->assertSame( 'unknown', $step->checkpoint['rows'][0]['state'] );
	}

	public function test_a_failed_question_for_updates_is_not_good_news(): void {
		$names = [ 'update_core', 'update_plugins', 'update_themes' ];
		$kept  = array_combine( $names, array_map( 'get_site_transient', $names ) );
		$fail  = static function ( $r, $args, $url ) {
			$e = new WP_Error( 'http_request_failed', 'offline' );
			do_action( 'http_api_debug', $e, 'response', 'Requests', $args, $url );
			return $e;
		};
		array_map( 'delete_site_transient', $names );
		add_filter( 'pre_http_request', $fail, 10, 3 );
		try {
			set_error_handler( static fn( $level, $text ) => str_contains( $text, 'WordPress.org' ), E_USER_WARNING | E_USER_NOTICE ); // WordPress says it too, when WP_DEBUG is on.
			$this->assertSame( 'unknown', Stages::now( 'updates' )['state'] );
		} finally {
			restore_error_handler();
			remove_filter( 'pre_http_request', $fail );
			foreach ( $kept as $k => $v ) {
				$v ? set_site_transient( $k, $v ) : delete_site_transient( $k );
			}
		}
	}

	public function test_message_only_when_a_planned_check_up_got_worse(): void {
		$sent = [];
		\Alastor\Core\Notifier::register_channel( 'checkup_test', 'Test', static function ( array $m ) use ( &$sent ): bool {
			$sent[] = $m;
			return true;
		} );
		$id   = $this->make( 'wp-content/alastor-checkup-worse.txt' );
		$kept = CheckupJob::results();
		update_option( CheckupJob::RESULTS, [ [ 'job_id' => 77, 'at' => time(), 'source' => 'schedule', 'mode' => 'quick', 'rows' => [], 'open' => [ $id => 'high' ], 'diff' => [ 'new' => [ $id ], 'gone' => [], 'worse' => true, 'at' => 1, 'before' => 0, 'after' => 1, 'rows' => [ [ 'id' => 'scan', 'label' => 'Malware scan', 'from' => 'ok', 'to' => 'unknown' ] ] ] ] ], false );
		$on = static fn( $v ) => array_replace_recursive( (array) $v, [ 'notifications' => [ 'enabled' => true ], 'checkup' => [ 'notify' => true ] ] );
		add_filter( 'option_alastor_settings', $on );
		$job          = $this->job( 'completed' );
		$job->id      = 77;
		$job->type    = CheckupJob::TYPE;
		$job->summary = [ 'worse' => true ];
		$module       = new \Alastor\Checkup\Module();
		$module->finished( $job );
		$this->assertCount( 0, $sent, 'a check-up started by hand sends nothing' );
		$job->source = 'schedule';
		$module->finished( $job );
		$job->summary = [ 'worse' => false ];
		$module->finished( $job );
		remove_filter( 'option_alastor_settings', $on );
		update_option( CheckupJob::RESULTS, $kept, false );
		if ( ! $sent && ! Settings::get( 'notifications.enabled' ) ) {
			$this->markTestSkipped( 'Notifications are switched off on this site.' );
		}
		$this->assertCount( 1, $sent );
		$this->assertSame( [ 'This check could not run: Malware scan' ], array_column( $sent[0]['items'], 'title' ), 'The finding has its own message.' );
	}

	#[DataProvider( 'self_tests' )]
	public function test_self_tests_leave_nothing_behind( string $id ): void {
		global $wpdb;
		$count = static fn() => [
			(int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Db::table( 'fw_bans' ) ),
			(int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Db::table( 'login_locks' ) ),
			(int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Db::table( 'login_log' ) . " WHERE agent LIKE 'alastor-selftest%'" ),
			(int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE 'alastor\_recovery\_%'" ),
			count( glob( wp_upload_dir()['basedir'] . '/alastor-test-*' ) ),
		];
		$before = $count();
		$r      = SelfTest::run( $id );
		fwrite( STDERR, "\n  $id: {$r['state']} - {$r['text']}" );
		$this->assertContains( $r['state'], [ 'works', 'fails', 'untested' ] );
		$this->assertNotSame( '', $r['text'] );
		$after = $count();
		$this->assertLessThanOrEqual( $before[1], $after[1], 'An empty row of an older attempt may go.' );
		$this->assertSame( [ 1 => 0 ] + $before, [ 1 => 0 ] + $after );
	}

	public static function self_tests(): array {
		return array_map( static fn( $i ) => [ $i ], [ 'firewall', 'login', 'decoy', 'uploads', 'headers', 'email', 'backup', 'recovery' ] );
	}

	public function test_missing_headers(): void {
		$this->assertCount( 3, SelfTest::headers_missing( [] ) );
		$this->assertSame( [], SelfTest::headers_missing( [ 'x-content-type-options' => 'nosniff', 'content-security-policy' => "frame-ancestors 'self'", 'referrer-policy' => 'same-origin' ] ) );
	}

	public function test_routes(): void {
		$ask = static function ( string $method, string $path, array $body = [] ) {
			$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
			$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
			$q->set_body_params( $body );
			return rest_do_request( $q );
		};
		foreach ( [ '/checkup', '/checkup/plan', '/checkup/steps', '/checkup/tests' ] as $path ) {
			$this->assertSame( 200, $ask( 'GET', $path )->get_status(), $path );
		}
		$this->assertCount( 10, $ask( 'GET', '/checkup' )->get_data()['stages'] );
		$this->assertSame( 400, $ask( 'POST', '/checkup/together/preview', [ 'checks' => [ 'salts' ] ] )->get_status() );
		$this->assertSame( 404, $ask( 'POST', '/checkup/tests/nothing' )->get_status() );
		$user = get_current_user_id();
		wp_set_current_user( 0 );
		$this->assertContains( $ask( 'GET', '/checkup' )->get_status(), [ 401, 403 ] );
		wp_set_current_user( $user );
	}

	public function test_a_dismissed_problem_that_is_still_there_is_not_solved(): void {
		$id = $this->make( 'wp-content/alastor-checkup-dismissed.txt' );
		Findings::set_status( $id, 'dismissed', 'test' );
		$step = [ 'finding_id' => $id, 'started' => time() - 5 ];
		$this->assertSame( 'still', Retest::judge( $step, $this->job( 'completed' ) )['state'] );
		$this->assertSame( 'dismissed', Findings::get( $id )['status'] );
		Findings::set_status( $id, 'new' );
		Findings::set_status( $id, 'resolved', 'by hand, after the check saw it' );
		$this->assertSame( 'unknown', Retest::judge( $step, $this->job( 'completed' ) )['state'] );
	}

	public function test_a_repeated_check_with_gaps_solves_nothing(): void {
		$id           = $this->make( 'wp-content/alastor-checkup-gaps.txt', [ 'module' => 'integrity' ] );
		$job          = $this->job( 'completed' );
		$job->type    = 'integrity.check';
		$job->summary = [ 'failed' => 0, 'unreadable' => 1 ];
		$this->assertSame( 'unknown', Retest::judge( [ 'finding_id' => $id, 'started' => time() + 60 ], $job )['state'] );
		$this->assertTrue( Findings::get( $id )['open'] );
	}

	public function test_a_smaller_check_under_way_does_not_count_as_the_larger_one(): void {
		$busy = $this->job( 'running' );
		$busy->scope = [ 'mode' => 'quick' ];
		$this->assertFalse( CheckupJob::covers( $busy, [ 'mode' => 'full' ] ) );
		$this->assertTrue( CheckupJob::covers( $busy, [ 'mode' => 'quick' ] ) );
		$busy->scope = [ 'mode' => 'full' ];
		$this->assertTrue( CheckupJob::covers( $busy, [ 'mode' => 'quick' ] ) );
		$busy->scope = [ 'mode' => 'custom', 'paths' => [ 'x' ] ];
		$this->assertFalse( CheckupJob::covers( $busy, [ 'mode' => 'quick' ] ) );
		$busy->scope = [ 'backup_id' => 3 ];
		$this->assertFalse( CheckupJob::covers( $busy, [ 'backup_id' => 4 ] ), 'another backup is read back' );
		$this->assertTrue( CheckupJob::covers( $busy, [ 'backup_id' => 3 ] ) );
	}

	public function test_an_old_backup_and_unasked_plugins_are_not_fine(): void {
		$job          = $this->job( 'completed' );
		$job->summary = [ 'ok' => true ];
		$this->assertSame( 'ok', Stages::from_job( 'backup', $job, time() - DAY_IN_SECONDS )['state'] );
		$row = Stages::from_job( 'backup', $job, time() - 60 * DAY_IN_SECONDS );
		$this->assertSame( 'attention', $row['state'] );
		$this->assertStringContainsString( 'old', $row['text'] );
		$job->type    = 'vulnerability.check';
		$job->summary = [ 'components' => 1 ];
		$were         = Settings::section( 'vulnerability' )['private'];
		try {
			Settings::update( 'vulnerability', [ 'private' => [ 'alastor' ] ] );
			$this->assertGreaterThan( 0, Stages::gaps( $job ), 'nobody was asked about this plugin' );
			$id = $this->make( 'alastor', [ 'module' => 'vulnerability', 'object_type' => 'plugin', 'method' => 'vulnerability', 'evidence' => [] ] );
			$this->assertSame( 'unknown', Retest::judge( [ 'finding_id' => $id, 'started' => time() + 60 ], $job )['state'] );
			$id = $this->make( 'alastor-checkup-removed', [ 'module' => 'vulnerability', 'object_type' => 'plugin', 'method' => 'vulnerability', 'evidence' => [] ] );
			$this->assertSame( 'solved', Retest::judge( [ 'finding_id' => $id, 'started' => time() + 60 ], $job )['state'], 'a plugin that is gone' );
		} finally {
			Settings::update( 'vulnerability', [ 'private' => $were ] );
		}
	}

	public function test_self_test_clears_files_of_a_stopped_run_and_nothing_else(): void {
		$dir   = wp_upload_dir()['basedir'];
		$left  = $dir . '/alastor-test-' . bin2hex( random_bytes( 8 ) ) . '.php';
		$other = $dir . '/alastor-test-' . bin2hex( random_bytes( 8 ) ) . '.php';
		file_put_contents( $left, "<?php echo 'alastor" . bin2hex( random_bytes( 8 ) ) . "';" );
		file_put_contents( $other, "<?php // of somebody else\n" );
		touch( $left, time() - 600 );
		touch( $other, time() - 600 );
		try {
			SelfTest::run( 'uploads' );
			$this->assertFileDoesNotExist( $left );
			$this->assertFileExists( $other );
		} finally {
			array_map( static fn( $f ) => is_file( $f ) && unlink( $f ), [ $left, $other ] );
		}
	}

	public function test_every_route_refuses_strangers(): void {
		require_once ABSPATH . 'wp-admin/includes/user.php';
		( $old = get_user_by( 'login', 'alastor-checkup-editor' ) ) && wp_delete_user( $old->ID );
		$admin = get_current_user_id();
		$user  = wp_insert_user( [ 'user_login' => 'alastor-checkup-editor', 'user_pass' => wp_generate_password(), 'role' => 'editor' ] );
		$tests = get_option( 'alastor_checkup_tests' );
		$ask   = static function ( string $method, string $path, bool $nonce ) {
			$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
			$nonce && $q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
			$q->set_body_params( [ 'checks' => [ 'version' ], 'type' => 'checkup.run' ] );
			return rest_do_request( $q )->get_status();
		};
		try {
			foreach ( [ 'GET /checkup', 'GET /checkup/plan', 'GET /checkup/steps', 'GET /checkup/tests', 'POST /checkup/tests/uploads', 'POST /checkup/retest', 'POST /checkup/together/preview', 'POST /checkup/together', 'POST /jobs' ] as $route ) {
				[ $m, $p ] = explode( ' ', $route );
				wp_set_current_user( $user );
				$this->assertContains( $ask( $m, $p, true ), '/checkup/together' === $p ? [ 400, 403 ] : [ 403 ], "$route editor" ); // 400: no confirmation token.
				wp_set_current_user( $admin );
				$this->assertContains( $ask( $m, $p, false ), '/checkup/together' === $p ? [ 400, 401, 403 ] : [ 401, 403 ], "$route without a nonce" );
			}
			$this->assertGreaterThanOrEqual( 400, $ask( 'POST', '/checkup/together', true ), 'no change without the preview' );
			$this->assertSame( $tests, get_option( 'alastor_checkup_tests' ) );
		} finally {
			wp_set_current_user( $admin );
			wp_delete_user( $user );
		}
	}
}
