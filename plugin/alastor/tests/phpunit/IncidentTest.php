<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Cli, Db, Findings, Http, Paths, Rest, Settings, Vault};
use Alastor\Incident\{Cleaner, Component, Evidence, FileActions, Incidents, Indicator, Lockdown, Plan, Related, Report, Runner, Steps, Timeline, Watch};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

final class IncidentTest extends TestCase {

	use OwnTables;

	private static int $admin;
	private static string $dir;
	/** Answers of the mocked network: address part => [ status, body ]. */
	private array $web = [];
	private int $home = 200;
	private ?\Closure $mock = null;
	private int $vault_from = 0;

	public static function setUpBeforeClass(): void {
		self::own_tables_on();
		self::$admin = (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0];
		self::$dir   = str_replace( '\\', '/', WP_CONTENT_DIR ) . '/alastor-incident-test';
	}

	public static function tearDownAfterClass(): void {
		self::own_tables_off();
	}

	protected function setUp(): void {
		global $wpdb;
		wp_set_current_user( self::$admin );
		wp_mkdir_p( self::$dir );
		$this->vault_from = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'vault' ) );
		Http::$resolver   = static fn() => [ '93.184.216.34' ];
		$this->mock       = function ( $pre, $args, $url ) {
			foreach ( $this->web as $part => $answer ) {
				if ( str_contains( $url, $part ) ) {
					return [ 'headers' => [], 'body' => $answer[1], 'response' => [ 'code' => $answer[0], 'message' => '' ], 'cookies' => [], 'filename' => null ];
				}
			}
			$own = str_starts_with( $url, home_url() );
			return [ 'headers' => [], 'body' => '', 'response' => [ 'code' => $own ? $this->home : 404, 'message' => '' ], 'cookies' => [], 'filename' => null ];
		};
		add_filter( 'pre_http_request', $this->mock, 10, 3 );
	}

	protected function tearDown(): void {
		global $wpdb;
		remove_filter( 'pre_http_request', $this->mock, 10 );
		Http::$resolver = null;
		$ids = array_map( 'intval', $wpdb->get_col( 'SELECT id FROM ' . Db::table( 'findings' ) . " WHERE module = 'inctest'" ) );
		foreach ( $ids as $id ) {
			$wpdb->delete( Db::table( 'incident_evidence' ), [ 'finding_id' => $id ] );
			$wpdb->delete( Db::table( 'events' ), [ 'object' => 'finding:' . $id ] );
			$incident = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT incident_id FROM ' . Db::table( 'incident_items' ) . ' WHERE finding_id = %d', $id ) );
			if ( $incident ) {
				foreach ( [ 'incident_items', 'incident_log', 'incident_watches' ] as $t ) {
					$wpdb->delete( Db::table( $t ), [ 'incident_id' => $incident ] );
				}
				$wpdb->delete( Db::table( 'incidents' ), [ 'id' => $incident ] );
				$wpdb->delete( Db::table( 'events' ), [ 'object' => 'incident:' . $incident ] );
			}
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'incident_watches' ) . " WHERE indicators LIKE '%alastor-incident-test%'" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'findings' ) . " WHERE module = 'inctest'" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE object LIKE '%alastor-incident-test%'" );
		foreach ( Vault::list( [ 'search' => 'alastor-incident-test', 'limit' => 200 ] ) as $v ) {
			Vault::delete( $v['id'] );
			$wpdb->delete( Db::table( 'vault' ), [ 'id' => $v['id'] ] );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE object LIKE '%alastor-incident-test%'" );
		foreach ( glob( self::$dir . '/{,.}*', GLOB_BRACE ) as $f ) {
			if ( is_file( $f ) ) {
				unlink( $f );
			}
		}
		rmdir( self::$dir );
	}

	private function file( string $name, string $text, int $mtime = 0 ): string {
		file_put_contents( self::$dir . '/' . $name, $text );
		if ( $mtime ) {
			touch( self::$dir . '/' . $name, $mtime );
		}
		return 'wp-content/alastor-incident-test/' . $name;
	}

	private function finding( string $object, array $more = [] ): array {
		$id = Findings::upsert( $more + [ 'module' => 'inctest', 'type' => 'sample', 'rule_id' => 'IT-1', 'rule_version' => '1', 'title' => 'Sample finding', 'severity' => 'high', 'confidence' => 'high', 'method' => 'signature', 'object_type' => 'file', 'object' => $object, 'reason' => 'Test.' ] );
		return Findings::get( $id );
	}

	private function call( string $method, string $path, array $body = [] ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		if ( 'GET' === $method ) {
			$q->set_query_params( $body );
		} else {
			$q->set_header( 'Content-Type', 'application/json' );
			$q->set_body( (string) wp_json_encode( $body ) );
		}
		return rest_do_request( $q );
	}

	public function test_plan_never_proposes_to_accept_a_finding(): void {
		$more = [ 'method' => 'integrity', 'type' => 'integrity.unexpected', 'actions' => [ 'integrity.accept' ] ];
		$high = $this->finding( $this->file( 'unknown.php', "<?php\nreturn 1;\n" ), $more );
		$low  = $this->finding( $this->file( 'known.txt', 'text' ), [ 'severity' => 'medium' ] + $more );
		$items = [];
		foreach ( $this->call( 'GET', '/incident/plan' )->get_data()['groups'] as $g ) {
			$items += array_column( $g['items'], null, 'id' );
		}
		$this->assertSame( 'file.quarantine', $items[ $high['id'] ]['action'] );
		$this->assertNull( $items[ $low['id'] ]['action'] );
		$this->assertFalse( $items[ $low['id'] ]['batch'] );
		foreach ( $items as $i ) {
			$this->assertStringEndsNotWith( 'accept', (string) $i['action'] );
		}
	}

	public function test_quarantine_through_rest_keeps_evidence_and_can_be_restored(): void {
		$rel  = $this->file( 'a.php', "<?php\n// harmless sample\n" );
		$f    = $this->finding( $rel );
		$path = "/incident/findings/{$f['id']}/actions/file.quarantine";
		$this->assertSame( 400, $this->call( 'POST', $path )->get_status(), 'No run without a token.' );
		$show = $this->call( 'POST', "$path/preview" )->get_data();
		$this->assertTrue( $show['preview']['reversible'] );
		$this->assertFileExists( self::$dir . '/a.php', 'A preview changes nothing.' );
		$ran = $this->call( 'POST', $path, [ 'token' => $show['token'] ] );
		$this->assertSame( 200, $ran->get_status(), wp_json_encode( $ran->get_data() ) );
		$this->assertFileDoesNotExist( self::$dir . '/a.php' );
		$this->assertSame( 'resolved', Findings::get( $f['id'] )['status'] );
		$kept = Evidence::list( [ 'finding_id' => $f['id'] ] );
		$this->assertCount( 1, $kept );
		$this->assertTrue( $kept[0]['intact'] );
		$this->assertSame( hash( 'sha256', "<?php\n// harmless sample\n" ), $kept[0]['sha256'] );

		$item = $ran->get_data()['undo_id'];
		$base = "/incident/quarantine/$item/restore";
		$show = $this->call( 'POST', "$base/preview" )->get_data();
		$this->assertNotEmpty( $show['preview']['warnings'] );
		$this->assertSame( 200, $this->call( 'POST', $base, [ 'token' => $show['token'] ] )->get_status() );
		$this->assertFileExists( self::$dir . '/a.php' );
		$this->assertSame( 'reopened', Findings::get( $f['id'] )['status'] );
	}

	public function test_delete_needs_a_quarantined_copy(): void {
		$rel = $this->file( 'd.php', "<?php\n" );
		$f   = $this->finding( $rel );
		$this->assertWPError( FileActions::preview_delete( $f ) );
		$this->assertFalse( FileActions::usable( $f, FileActions::DELETE ) );
		$out = Runner::run( $f['id'], FileActions::QUARANTINE );
		$this->assertTrue( $out['ok'] );
		$f = Findings::get( $f['id'] );
		$this->assertTrue( FileActions::usable( $f, FileActions::DELETE ) );
		$this->assertTrue( FileActions::delete( $f )['ok'] );
		$this->assertSame( 'deleted', Vault::get( $out['undo_id'] )['state'] );
	}

	public function test_a_change_that_breaks_the_site_is_taken_back(): void {
		$rel = $this->file( 'b.php', "<?php\n// needed\n" );
		$f   = $this->finding( $rel );
		$n   = 0;
		$hit = function ( $pre, $args, $url ) use ( &$n ) {
			$this->home = ++$n > 2 ? 500 : 200;
			return $pre;
		};
		add_filter( 'pre_http_request', $hit, 1, 3 );
		$out = Runner::run( $f['id'], FileActions::QUARANTINE );
		remove_filter( 'pre_http_request', $hit, 1 );
		$this->assertWPError( $out );
		$this->assertSame( 'alastor_rolled_back', $out->get_error_code() );
		$this->assertSame( "<?php\n// needed\n", file_get_contents( self::$dir . '/b.php' ) );
		$this->assertTrue( Findings::get( $f['id'] )['open'] );
	}

	public function test_protected_files_are_refused(): void {
		$this->web['core/checksums'] = [ 200, wp_json_encode( [ 'checksums' => [ 'wp-load.php' => 'x' ] ] ) ];
		$this->assertWPError( FileActions::preview_quarantine( $this->finding( 'wp-config.php' ) ) );
		$this->assertWPError( FileActions::preview_quarantine( $this->finding( 'wp-load.php' ) ) );
		$this->assertWPError( FileActions::preview_quarantine( $this->finding( '../../outside.txt' ) ) );
		$this->assertNotNull( FileActions::refuse( str_replace( '\\', '/', (string) realpath( ALASTOR_DIR . 'alastor.php' ) ) ) );
	}

	public function test_exact_block_is_removed_and_wrong_hash_is_not(): void {
		$bad  = "/* added */ \$x = 1;\n";
		$text = "<?php\n{$bad}echo 'own';\n";
		$rel  = $this->file( 'c.php', $text );
		$f    = $this->finding( $rel, [ 'evidence' => [ 'line' => 2, 'block' => [ 'offset' => 6, 'length' => strlen( $bad ), 'sha256' => hash( 'sha256', $bad ) ] ] ] );
		$show = FileActions::preview_clean( $f );
		$this->assertStringContainsString( '-/* added */ $x = 1;', $show['diff']['text'] );
		$this->assertTrue( Runner::run( $f['id'], FileActions::CLEAN )['ok'] );
		$this->assertSame( "<?php\necho 'own';\n", file_get_contents( self::$dir . '/c.php' ) );

		$rel = $this->file( 'c2.php', $text );
		$f   = $this->finding( $rel, [ 'evidence' => [ 'block' => [ 'offset' => 6, 'length' => 5, 'sha256' => str_repeat( '0', 64 ) ] ] ] );
		$this->assertWPError( Cleaner::plan( $f ) );
		$this->assertSame( $text, file_get_contents( self::$dir . '/c2.php' ) );
	}

	public function test_a_block_before_the_real_file_is_found(): void {
		$own  = "<?php\n/** Own file. */\nfunction own() { return 1; }\n";
		$rel  = $this->file( 'p.php', "<?php \$a = 'x'; \$b = \$a; ?>" . $own );
		$plan = Cleaner::plan( $this->finding( $rel, [ 'evidence' => [ 'line' => 1 ] ] ) );
		$this->assertIsArray( $plan );
		$this->assertSame( $own, $plan['after'] );
		$this->assertFalse( $plan['exact'] );

		$rel  = $this->file( 'i.php', "<?php\n@include \"\\x2ftmp/.cache.ico\";\necho 1;\n" );
		$plan = Cleaner::plan( $this->finding( $rel, [ 'evidence' => [ 'matches' => [ [ 'line' => 2 ] ] ] ] ) );
		$this->assertSame( "<?php\necho 1;\n", $plan['after'] );

		// The reported line is in the file's own code: no guess.
		$rel = $this->file( 'n.php', "<?php\necho 1;\n\$z = 2;\n" );
		$this->assertWPError( Cleaner::plan( $this->finding( $rel, [ 'evidence' => [ 'line' => 3 ] ] ) ) );
	}

	public function test_official_copy_is_used_only_with_the_right_checksum(): void {
		$clean  = "<?php\necho 'official';\n";
		$target = Paths::root() . 'wp-includes/version.php';
		$f      = $this->finding( 'wp-includes/version.php' );
		$this->web['core.svn.wordpress.org'] = [ 200, $clean ];
		$this->web['core/checksums']         = [ 200, wp_json_encode( [ 'checksums' => [ 'wp-includes/version.php' => md5( $clean ) ] ] ) ];
		$this->forget_http();
		$plan = Cleaner::plan( $f );
		$this->assertIsArray( $plan, is_wp_error( $plan ) ? $plan->get_error_message() : '' );
		$this->assertSame( 'official', $plan['how'] );
		$this->assertTrue( $plan['checked'] );
		$this->assertSame( $clean, $plan['after'] );
		$this->web['core/checksums'] = [ 200, wp_json_encode( [ 'checksums' => [ 'wp-includes/version.php' => md5( 'other' ) ] ] ) ];
		$this->forget_http();
		$this->assertWPError( Cleaner::plan( $f ) );
		$this->forget_http();
		$this->assertFileExists( $target );
	}

	/** Answers are cached by the core; the mocked ones must not stay. */
	private function forget_http(): void {
		global $wpdb;
		$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '\_transient%alastor\_http%' OR option_name LIKE 'alastor\_http\_%'" );
		wp_cache_flush();
	}

	public function test_diff_is_a_valid_unified_diff_without_secrets(): void {
		$a = "one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\nnine\nten\n";
		$b = "one\n2\nthree\nfour\nfive\nsix\nseven\neight\nnine\nten\neleven\n";
		$d = Cleaner::diff( $a, $b );
		$this->assertStringContainsString( "-two\n+2", $d['text'] );
		$this->assertSame( 2, substr_count( $d['text'], '@@ -' ) );
		$this->assertStringStartsWith( '@@ -1,5 +1,5 @@', $d['text'] );
		$d = Cleaner::diff( "x\n", "define( 'DB_PASSWORD', 'hunter2-long' );\n" );
		$this->assertStringNotContainsString( 'hunter2', $d['text'] );
		$cut = Cleaner::diff( '', implode( "\n", range( 1, 3000 ) ), 100 );
		$this->assertTrue( $cut['truncated'] );
		$this->assertStringStartsWith( '@@ -0,0 +1,99 @@', $cut['text'] );
	}

	public function test_incident_from_open_to_close(): void {
		$rel = $this->file( 'x.php', "<?php\n// x\n" );
		$f   = $this->finding( $rel );
		$new = $this->call( 'POST', '/incidents', [ 'title' => 'Test incident', 'finding_ids' => [ $f['id'] ] ] );
		$this->assertSame( 200, $new->get_status() );
		$id = $new->get_data()['id'];
		$this->assertSame( 'investigating', Findings::get( $f['id'] )['status'] );
		$this->assertWPError( Incidents::open( 'Second', [ $f['id'] ] ), 'A finding is in one open incident only.' );
		$this->assertGreaterThan( 0, Evidence::list( [ 'incident_id' => $id ] )[0]['vault_id'] );

		$this->assertWPError( Incidents::close_check( $id, 'resolved' ), 'An open finding stops "resolved".' );
		Runner::run( $f['id'], FileActions::QUARANTINE );
		$this->assertWPError( Incidents::close_check( $id, 'resolved' ), 'Not checked yet.' );
		$check = $this->call( 'POST', "/incidents/$id/recheck" )->get_data();
		$this->assertSame( 0, $check['returned'] );
		$this->assertSame( 'gone', $check['items'][0]['state'] );
		$this->assertWPError( Incidents::step( $id, 'recheck', true ), 'ALASTOR checks this one itself.' );
		$this->assertTrue( Incidents::step( $id, 'passwords', true, 'all changed' ) );

		$one = $this->call( 'GET', "/incidents/$id" )->get_data();
		$this->assertStringContainsString( 'none', Watch::sentence( $check ) );
		$this->assertTrue( array_column( $one['guide'], 'done', 'id' )['passwords'] );
		$titles = array_column( $one['timeline']['items'], 'source' );
		$this->assertContains( 'finding', $titles );
		$this->assertContains( 'file', $titles );
		$this->assertContains( 'action', $titles );

		$args = [ 'outcome' => 'resolved', 'summary' => 'Removed <b>one</b> file.' ];
		$show = $this->call( 'POST', "/incidents/$id/close/preview", $args )->get_data();
		$done = $this->call( 'POST', "/incidents/$id/close", $args + [ 'token' => $show['token'] ] );
		$this->assertSame( 200, $done->get_status(), wp_json_encode( $done->get_data() ) );
		$this->assertSame( 'closed', $done->get_data()['status'] );
		$this->assertSame( 0, Incidents::of_finding( $f['id'] ) );
	}

	public function test_changed_evidence_is_noticed(): void {
		global $wpdb;
		$f  = $this->finding( $this->file( 'e.php', "<?php\n" ) );
		$id = Evidence::capture( $f, 0, 'collected' );
		$this->assertTrue( Evidence::first( $f['id'] )['intact'] );
		$wpdb->update( Db::table( 'incident_evidence' ), [ 'sha256' => str_repeat( 'a', 64 ) ], [ 'id' => $id ] );
		$this->assertFalse( Evidence::first( $f['id'] )['intact'] );
	}

	public function test_return_watch_notices_a_file_that_came_back(): void {
		global $wpdb;
		$text = "<?php\n// comes back\n";
		$f    = $this->finding( $this->file( 'r.php', $text ) );
		$id   = Incidents::open( 'Watch', [ $f['id'] ] );
		$out  = Runner::run( $f['id'], FileActions::QUARANTINE );
		$w    = Watch::get( $out['watch_id'] );
		$this->assertSame( 'hour', $w['next_stage'] );
		$this->assertEqualsWithDelta( time() + HOUR_IN_SECONDS, $w['next_at'], 5 );
		$this->assertSame( 0, self::due( $w['id'], 0 ), 'Nothing is due yet.' );

		self::due( $w['id'], HOUR_IN_SECONDS + 5 );
		$w = Watch::get( $w['id'] );
		$this->assertSame( 'day', $w['next_stage'] );
		$this->assertSame( 0, $w['checks'][0]['returned'] );

		$this->file( 'r.php', $text );
		self::due( $w['id'], DAY_IN_SECONDS + 5 );
		$w = Watch::get( $w['id'] );
		$this->assertSame( 1, $w['checks'][1]['returned'] );
		$now = Findings::get( $f['id'] );
		$this->assertSame( 'reopened', $now['status'] );
		$this->assertSame( 1, $now['times_returned'] );

		self::due( $w['id'], WEEK_IN_SECONDS + 5 );
		$w = Watch::get( $w['id'] );
		$this->assertSame( 'done', $w['state'] );
		$this->assertCount( 3, array_filter( array_column( $w['stages'], 'check' ) ) );
		$this->assertSame( 'open', Incidents::get( $id )['status'] );
	}

	/** Moves a watch into the past and runs what is due. */
	private static function due( int $id, int $age ): int {
		global $wpdb;
		$w = Watch::get( $id );
		if ( $age ) {
			$shift = time() - $age - $w['started_at'];
			$wpdb->update( Db::table( 'incident_watches' ), [ 'started_at' => $w['started_at'] + $shift, 'next_at' => $w['next_at'] + $shift ], [ 'id' => $id ] );
		}
		return Watch::run_due();
	}

	public function test_overdue_stages_are_answered_once(): void {
		$f   = $this->finding( $this->file( 'o.php', "<?php\n" ) );
		$out = Runner::run( $f['id'], FileActions::QUARANTINE );
		self::due( $out['watch_id'], 2 * DAY_IN_SECONDS );
		$w = Watch::get( $out['watch_id'] );
		$this->assertCount( 1, $w['checks'] );
		$this->assertSame( 'week', $w['next_stage'] );
		$this->assertTrue( $w['stages'][1]['skipped'] );
	}

	public function test_suggestions_and_reasons(): void {
		$t = time() - 5 * DAY_IN_SECONDS;
		$a = $this->finding( $this->file( 'one-loader.php', "<?php\n", $t ), [ 'severity' => 'critical', 'evidence' => [ 'includes' => 'wp-content/alastor-incident-test/two-payload.php' ] ] );
		$b = $this->finding( $this->file( 'two-payload.php', "<?php\n", $t + 120 ) );
		$group = null;
		foreach ( Related::suggest() as $g ) {
			$group = in_array( $a['id'], $g['finding_ids'], true ) ? $g : $group;
		}
		$this->assertNotNull( $group );
		$this->assertContains( $b['id'], $group['finding_ids'] );
		$this->assertNotEmpty( $group['why'] );
		$why = array_values( array_filter( Related::of( $a ), static fn( $r ) => $r['id'] === $b['id'] ) )[0];
		$this->assertSame( 'strong', $why['strength'] );
		$this->assertGreaterThanOrEqual( 3, count( $why['why'] ) );
		Incidents::open( 'Grouped', $group['finding_ids'] );
		$left = array_merge( [], ...array_column( Related::suggest(), 'finding_ids' ) );
		$this->assertNotContains( $a['id'], $left );
	}

	public function test_plan_order_and_batch(): void {
		$file = $this->finding( $this->file( 'm.php', "<?php\n" ) );
		$cron = $this->finding( 'inctest_unknown_hook', [ 'object_type' => 'cron', 'method' => 'persistence', 'rule_id' => 'IT-2' ] );
		$conf = $this->finding( 'debug_display', [ 'object_type' => 'setting', 'method' => 'configuration', 'severity' => 'critical', 'rule_id' => 'IT-3' ] );
		$plan = Plan::make();
		$at   = [];
		foreach ( $plan['groups'] as $n => $g ) {
			foreach ( $g['items'] as $i ) {
				$at[ $i['id'] ] = [ $n, $i ];
			}
		}
		$this->assertLessThan( $at[ $file['id'] ][0], $at[ $cron['id'] ][0] );
		$this->assertLessThan( $at[ $conf['id'] ][0], $at[ $file['id'] ][0] );
		$this->assertSame( FileActions::QUARANTINE, $at[ $file['id'] ][1]['action'] );
		$this->assertNull( $at[ $conf['id'] ][1]['action'] );
		$items = [ [ 'id' => $file['id'], 'action' => FileActions::QUARANTINE ] ];
		$show  = $this->call( 'POST', '/incident/plan/run/preview', [ 'items' => $items ] )->get_data();
		$ran   = $this->call( 'POST', '/incident/plan/run', [ 'items' => $items, 'token' => $show['token'] ] );
		$this->assertSame( [ $file['id'] ], $ran->get_data()['done'], wp_json_encode( $ran->get_data() ) );
		$this->assertFileDoesNotExist( self::$dir . '/m.php' );
		$this->assertWPError( Plan::preview( [ [ 'id' => $conf['id'], 'action' => 'anything' ] ] ) );
	}

	/** With many findings the plan must not ask the database again for each of them. */
	public function test_plan_asks_once_for_all_files(): void {
		global $wpdb;
		$count = static function () use ( $wpdb ): int {
			$from = $wpdb->num_queries;
			Plan::make();
			return $wpdb->num_queries - $from;
		};
		$ids = [ $this->finding( $this->file( 'n0.php', "<?php\n" ) )['id'] ];
		$one = $count();
		foreach ( range( 1, 6 ) as $n ) {
			$ids[] = $this->finding( $this->file( "n$n.php", "<?php\n" ) )['id'];
		}
		$this->assertLessThan( 6, $count() - $one );
		$shown = [];
		foreach ( Plan::make()['groups'] as $g ) {
			$shown += array_column( $g['items'], 'action', 'id' );
		}
		foreach ( $ids as $id ) {
			$this->assertSame( FileActions::QUARANTINE, $shown[ $id ] ?? null );
		}
	}

	public function test_lockdown_blocks_others_and_ends(): void {
		global $wpdb;
		$saved = $wpdb->get_results( "SELECT umeta_id, user_id, meta_value FROM {$wpdb->usermeta} WHERE meta_key = 'session_tokens'" );
		$other = wp_insert_user( [ 'user_login' => 'inctest_editor', 'user_pass' => wp_generate_password( 24 ), 'role' => 'editor' ] );
		\WP_Session_Tokens::get_instance( $other )->create( time() + 3600 );
		try {
			$show = Lockdown::preview( 1 );
			$this->assertTrue( $show['reversible'] );
			$on = Lockdown::on( 1 );
			$this->assertTrue( $on['on'] );
			$this->assertSame( [], \WP_Session_Tokens::get_instance( $other )->get_all() );
			$this->assertWPError( apply_filters( 'authenticate', get_user_by( 'id', $other ), 'x', 'y' ) );
			$this->assertTrue( Lockdown::may_enter( self::$admin ) );
			$this->assertFalse( apply_filters( 'send_auth_cookies', true, 0, 0, $other, 'auth', '' ) );
			$this->assertFalse( wp_is_file_mod_allowed( 'capability_edit_themes' ) );
			$this->assertSame( 0, (int) get_option( 'users_can_register' ) );
			$user = new WP_User( $other );
			$user->set_role( 'administrator' );
			clean_user_cache( $other );
			$this->assertNotContains( 'administrator', get_userdata( $other )->roles, 'Nobody becomes an administrator.' );
			$this->assertWPError( Lockdown::on( 1 ), 'It cannot start twice.' );
			// A recovery link lets that administrator in and keeps the lockdown.
			do_action( 'alastor_unlock', [ 'ip' => '', 'all' => false, 'user_id' => self::$admin, 'source' => 'recovery_link' ] );
			$this->assertTrue( Lockdown::is_on() );
			do_action( 'alastor_unlock', [ 'ip' => '', 'all' => true, 'user_id' => 0, 'source' => 'cli' ] );
			$this->assertFalse( Lockdown::is_on() );
			$this->assertTrue( Lockdown::may_enter( $other ) );
			$this->assertInstanceOf( WP_User::class, apply_filters( 'authenticate', get_user_by( 'id', $other ), 'x', 'y' ) );
		} finally {
			Lockdown::off( 'test' );
			require_once ABSPATH . 'wp-admin/includes/user.php';
			wp_delete_user( $other );
			foreach ( $saved as $row ) {
				$wpdb->replace( $wpdb->usermeta, [ 'umeta_id' => $row->umeta_id, 'user_id' => $row->user_id, 'meta_key' => 'session_tokens', 'meta_value' => $row->meta_value ] );
			}
			wp_cache_flush();
			$wpdb->query( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE action LIKE 'lockdown.%'" );
		}
	}

	public function test_report_in_all_formats(): void {
		$f  = $this->finding( $this->file( 'q.php', "<?php\n" ), [ 'title' => 'Title with <script>alert(1)</script>', 'object' => 'wp-content/alastor-incident-test/q.php' ] );
		$id = Incidents::open( '=cmd|test', [ $f['id'] ] );
		\Alastor\Core\Audit::log( 'settings.saved', 'scanner', 'success' );
		$items = Timeline::of( Incidents::get( $id ) )['items'];
		foreach ( $items as $i ) {
			$this->assertDoesNotMatchRegularExpression( '/^[a-z_]+\.[a-z_]+$/', $i['title'], 'An event has a title in plain words.' );
		}
		$this->assertContains( 'ALASTOR settings saved', array_column( $items, 'title' ) );
		Runner::run( $f['id'], FileActions::QUARANTINE );
		Watch::check_now( $id );
		$data = Report::data( $id );
		$html = Report::html( $data );
		$this->assertStringNotContainsString( '<script', $html );
		$this->assertStringContainsString( 'q.php', $html );
		foreach ( $data['limits'] as $l ) {
			$this->assertStringContainsString( esc_html( $l ), $html );
		}
		$json = json_decode( Report::json( $data ), true );
		$this->assertSame( 'alastor-incident-report', $json['format'] );
		$this->assertNotEmpty( $json['scope']['checks'] );
		$this->assertNotEmpty( $json['method'] );
		$csv = Report::csv( $data );
		$this->assertStringContainsString( "'=cmd|test", $csv );
		$this->assertStringContainsString( 'check now', $csv );
		$out = Cli::call( 'incidents', [ 'report', (string) $id ], [ 'format' => 'csv' ] );
		$this->assertTrue( $out['ok'] );
		$this->assertSame( 200, $this->call( 'GET', "/incidents/$id/report", [ 'format' => 'view' ] )->get_status() );
	}

	public function test_views_are_cleaned_and_kept_per_user(): void {
		$old = get_user_meta( self::$admin, 'alastor_finding_views', true );
		$out = $this->call( 'PUT', '/incident/views', [ 'items' => [ [ 'name' => 'Mine <b>', 'query' => [ 'severity' => [ 'high' ], 'evil' => 'x' ] ], [ 'name' => '' ] ] ] )->get_data();
		$this->assertCount( 1, $out['items'] );
		$got = $this->call( 'GET', '/incident/views' )->get_data()['items'][0];
		$this->assertSame( [ 'severity' => [ 'high' ] ], (array) $got['query'] );
		$old ? update_user_meta( self::$admin, 'alastor_finding_views', $old ) : delete_user_meta( self::$admin, 'alastor_finding_views' );
	}

	public function test_indicator_answers(): void {
		$this->assertFalse( Indicator::state( [ 'object_type' => 'file', 'object' => 'wp-content/none-here.php' ] )['exists'] );
		$this->assertFalse( Indicator::state( [ 'object_type' => 'file', 'object' => 'php://filter/x' ] )['known'] );
		$this->assertTrue( Indicator::state( [ 'object_type' => 'user', 'object' => 'user:' . self::$admin ] )['exists'] );
		$this->assertTrue( Indicator::state( [ 'object_type' => 'option', 'object' => 'siteurl' ] )['exists'] );
		$this->assertFalse( Indicator::state( [ 'object_type' => 'request', 'object' => 'x' ] )['known'] );
		$this->assertSame( 'core', Component::of( 'wp-includes/version.php' )['type'] );
		$this->assertNull( Component::of( 'wp-config.php' ) );
	}

	private function assertWPError( mixed $value, string $message = '' ): void {
		$this->assertInstanceOf( WP_Error::class, $value, $message ?: ( is_scalar( $value ) ? (string) $value : (string) wp_json_encode( $value ) ) );
	}
}
