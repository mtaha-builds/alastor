<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Crypto, Db, Findings, Http, Jobs, Settings};
use Alastor\Fleet\{Client, Code, Gate, Minimum, Module, OfficialJob, Posture, Queue, Record, RecordJob, Report, Rights, Sets, Sign, Sites, Status, Tasks, Wire};
use Alastor\RuleUpdates\{Pack, Packs};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnSettings.php';
require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

/**
 * Attacks on the connection between a site and its hub, from both ends and from
 * in between. The test site is hub and member at once.
 */
final class FleetAttackTest extends TestCase {

	use OwnSettings;
	use OwnTables;

	private const TABLES = [ 'codes', 'sites', 'nonces', 'tasks', 'sets', 'files', 'changes', 'days', 'looks' ];

	private int $events;
	private int $jobs;

	/** Runs before a message arrives at the hub. @var callable|null */
	private $before = null;

	/** Outside services: addresses that were asked. @var string[] */
	private array $asked = [];

	public static function setUpBeforeClass(): void {
		self::own_tables_on();
	}

	public static function tearDownAfterClass(): void {
		self::own_tables_off();
	}

	protected function setUp(): void {
		global $wpdb;
		if ( Client::link() || $wpdb->get_var( 'SELECT id FROM ' . Sites::t() . ' LIMIT 1' ) ) {
			$this->markTestSkipped( 'This test site is connected to a hub, or is one.' );
		}
		$this->own_settings_on();
		wp_set_current_user( $this->admin() );
		$this->events = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'events' ) );
		$this->jobs   = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'jobs' ) );
		add_filter( 'pre_http_request', [ $this, 'carry' ], 1, 3 );
		add_filter( 'pre_update_option_cron', [ $this, 'keep' ], 10, 2 );
		Http::$resolver = static fn() => [ '93.184.216.34' ];
		Settings::update( 'fleet', [ 'hub' => true ] );
		$GLOBALS['wp_rest_server'] = null;
		rest_get_server();
	}

	protected function tearDown(): void {
		global $wpdb;
		if ( ! isset( $this->events ) ) {
			return;
		}
		foreach ( self::TABLES as $t ) {
			$wpdb->query( 'DELETE FROM ' . Sites::t( $t ) );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE id > {$this->events} AND ( action LIKE 'fleet.%' OR object LIKE 'fleet.%' )" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'jobs' ) . " WHERE id > {$this->jobs} AND type LIKE 'fleet.%'" );
		$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '\\_transient%alastor\\_fleet\\_%' OR option_name LIKE 'alastor\\_fleet\\_n\\_%'" );
		foreach ( [ 'link', 'log', 'seen' ] as $o ) {
			delete_option( 'alastor_fleet_' . $o );
		}
		wp_cache_flush();
		remove_filter( 'pre_http_request', [ $this, 'carry' ], 1 );
		remove_filter( 'pre_update_option_cron', [ $this, 'keep' ], 10 );
		Http::$resolver = null;
		$this->own_settings_off();
		$GLOBALS['wp_rest_server'] = null;
	}

	private function admin(): int {
		return (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0];
	}

	public function keep( $new, $old ) {
		return $old;
	}

	/** Takes the place of the network. */
	public function carry( $done, array $args, string $url ) {
		$at = strpos( $url, Wire::NS );
		if ( false === $at ) {
			$this->asked[] = $url;
			return [ 'headers' => [], 'body' => '', 'response' => [ 'code' => 404, 'message' => '' ], 'cookies' => [], 'filename' => null ];
		}
		$q = new WP_REST_Request( 'POST', substr( $url, $at ) );
		foreach ( $args['headers'] as $k => $v ) {
			$q->set_header( $k, $v );
		}
		$q->set_body( (string) $args['body'] );
		if ( $this->before ) {
			( $this->before )( $q );
		}
		$r = $this->as_nobody( $q );
		return [ 'headers' => [], 'body' => wp_json_encode( $r->get_data() ), 'response' => [ 'code' => $r->get_status(), 'message' => '' ], 'cookies' => [], 'filename' => null ];
	}

	private function as_nobody( WP_REST_Request $q ): WP_REST_Response {
		$user = get_current_user_id();
		wp_set_current_user( 0 );
		$r = rest_do_request( $q );
		wp_set_current_user( $user );
		return $r;
	}

	/** @return array The row on the hub. */
	private function connect( array $rights = [] ): array {
		$c    = Sites::code( 'Client', $rights );
		$done = Client::pair( $c['code'], $rights );
		$this->assertIsArray( $done, is_wp_error( $done ) ? $done->get_error_message() : '' );
		return Sites::by_uid( $c['uid'] );
	}

	/** A message that a hostile member signs correctly. @return array{0:int,1:mixed} */
	private function signed( string $what, array $data, ?string $body = null ): array {
		$l     = Client::link();
		$route = Wire::NS . $what;
		$body ??= Sign::pack( $data );
		$q     = new WP_REST_Request( 'POST', $route );
		foreach ( Sign::headers( (string) Crypto::decrypt( $l['secret'] ), $l['uid'], 'POST', $route, $body ) as $k => $v ) {
			$q->set_header( $k, $v );
		}
		$q->set_body( $body );
		$r = $this->as_nobody( $q );
		return [ $r->get_status(), $r->get_data() ];
	}

	/** Changes an option as another PHP process would: this one does not hear of it. */
	private function elsewhere( string $option, callable $change ): void {
		global $wpdb;
		$old = maybe_unserialize( $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $option ) ) );
		$new = $change( $old );
		null === $new
			? $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name = %s", $option ) )
			: $wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s", maybe_serialize( $new ), $option ) );
	}

	private function files( int $n, int $length = 20, string $start = 'wp-content/f' ): array {
		$out = [];
		for ( $i = 0; $i < $n; $i++ ) {
			$out[ str_pad( $start . $i, $length, 'x' ) . '.php' ] = [ 1, hash( 'sha256', (string) $i ), md5( (string) $i ) ];
		}
		return $out;
	}

	/* ---------- A right that was taken back while a report is on its way ---------- */

	public function test_a_right_taken_back_during_a_report_stays_taken_back(): void {
		$site = $this->connect( [ 'settings' ] );
		$set  = Sets::save( 0, 'Basic', [ 'scanner.schedule' => 'daily' ] );
		Settings::update( 'scanner', [ 'schedule' => 'off' ] );
		Queue::add( (int) $site['id'], str_repeat( 'a', 16 ), 'settings', 'Basic', [ 'set' => $set['id'] ] );
		$this->before = function (): void {
			$this->before = null;
			$this->elsewhere( 'alastor_fleet_link', static fn( $l ) => [ 'rights' => [ 'status' ] ] + $l );
		};
		Client::contact();
		$this->assertSame( 'off', Settings::get( 'scanner.schedule' ), 'the task was refused' );
		wp_cache_flush();
		$this->assertSame( [ 'status' ], Client::link()['rights'], 'the report did not write the old rights back' );
	}

	public function test_a_disconnect_during_a_report_stays_a_disconnect(): void {
		$site = $this->connect( [ 'settings' ] );
		$set  = Sets::save( 0, 'Basic', [ 'scanner.schedule' => 'daily' ] );
		Settings::update( 'scanner', [ 'schedule' => 'off' ] );
		Queue::add( (int) $site['id'], str_repeat( 'a', 16 ), 'settings', 'Basic', [ 'set' => $set['id'] ] );
		$this->before = function (): void {
			$this->before = null;
			foreach ( [ 'link', 'log', 'seen' ] as $o ) {
				$this->elsewhere( 'alastor_fleet_' . $o, static fn() => null );
			}
		};
		Client::contact();
		wp_cache_flush();
		$this->assertSame( 'off', Settings::get( 'scanner.schedule' ) );
		$this->assertNull( Client::link() );
		$this->assertFalse( get_option( 'alastor_fleet_log' ), 'nothing of the connection is left' );
		$this->assertFalse( get_option( 'alastor_fleet_seen' ) );
	}

	public function test_tasks_of_an_old_hub_do_not_run_with_the_rights_of_a_new_one(): void {
		$site = $this->connect( [ 'settings' ] );
		$set  = Sets::save( 0, 'Basic', [ 'scanner.schedule' => 'daily' ] );
		Settings::update( 'scanner', [ 'schedule' => 'off' ] );
		Queue::add( (int) $site['id'], str_repeat( 'a', 16 ), 'settings', 'Basic', [ 'set' => $set['id'] ] );
		$this->before = function (): void {
			$this->before = null;
			$this->elsewhere( 'alastor_fleet_link', static fn( $l ) => [ 'uid' => str_repeat( 'e', 32 ) ] + $l );
		};
		Client::contact();
		$this->assertSame( 'off', Settings::get( 'scanner.schedule' ) );
	}

	/* ---------- Pairing ---------- */

	/** The hostile hub holds a code of another hub and gives the same number to its victim. */
	public function test_a_hub_cannot_pass_a_site_on_to_another_hub(): void {
		$real  = Sites::code( 'For the attacker', [] );
		$inner = json_decode( base64_decode( strtr( explode( '.', substr( $real['code'], strlen( 'ALASTOR-' ) ) )[0], '-_', '+/' ) ), true );
		$evil  = Sign::pair();
		$trap  = Code::write( [ 'key' => $evil['public'], 'name' => 'Friendly hub' ] + array_diff_key( $inner, [ 'v' => 1 ] ) );
		$this->assertInstanceOf( WP_Error::class, Client::pair( $trap, [] ) );
		$this->assertNull( Sites::by_uid( $real['uid'] ), 'the other hub did not take the site' );
	}

	public function test_a_code_connects_one_site_even_when_two_come_at_once(): void {
		$c   = Sites::code( '', [] );
		$row = Sites::open_code( $c['uid'] );
		$one = Sites::join( $row, Sign::pair()['public'], 'https://one.example/', [ 'status' ], [] );
		$two = Sites::join( $row, Sign::pair()['public'], 'https://two.example/', [ 'status' ], [] );
		$this->assertSame( [ true, false ], [ $one, $two ] );
		$this->assertSame( 'https://one.example/', Sites::by_uid( $c['uid'] )['url'] );
	}

	public function test_guessing_a_code_is_slowed_down_and_tells_nothing(): void {
		$c    = Sites::code( '', [] );
		$pair = Sign::pair();
		$seen = [];
		for ( $i = 0; $i < 32; $i++ ) {
			$body = Sign::pack( [ 'key' => $pair['public'], 'url' => 'https://x.example/' ] );
			$q    = new WP_REST_Request( 'POST', Wire::NS . 'pair' );
			$head = Sign::headers( $pair['secret'], $c['uid'], 'POST', Wire::NS . 'pair', $body );
			foreach ( $head + [ 'X-Alastor-Proof' => hash_hmac( 'sha256', $head['X-Alastor-Signature'], bin2hex( random_bytes( 32 ) ) ) ] as $k => $v ) {
				$q->set_header( $k, $v );
			}
			$q->set_body( $body );
			$r      = $this->as_nobody( $q );
			$seen[] = $r->get_status();
			$this->assertSame( [ 'code' => 'alastor_fleet_refused' ], $r->get_data() );
		}
		$this->assertSame( [ 401, 429 ], array_values( array_unique( $seen ) ) );
		$this->assertSame( 'waiting', Sites::code_state( $c['uid'] )['state'] );
	}

	public function test_an_expired_code_is_refused_by_the_hub_too(): void {
		global $wpdb;
		$c = Sites::code( '', [] );
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . Sites::t( 'codes' ) . ' SET until = %d', time() - 1 ) );
		$this->assertSame( 410, Client::pair( $c['code'], [] )->get_error_data()['hub_status'] );
	}

	/* ---------- A hostile member ---------- */

	public function test_html_in_a_report_reaches_neither_the_store_nor_the_page(): void {
		$site = $this->connect();
		$x    = '<svg/onload=alert(1)>';
		$this->signed( 'contact', [ 'rights' => [ 'status', $x ], 'results' => [ [ 'id' => 1, 'state' => $x, 'message' => $x ] ], 'status' => [
			'name'     => "Shop$x", 'admin' => 'http://localhost/"><script>1</script>', 'versions' => array_fill_keys( [ 'alastor', 'wordpress', 'php', 'rules' ], "1$x" ),
			'findings' => [ [ 'title' => "a$x", 'object' => "b$x", 'severity' => $x, 'confidence' => $x ] ],
			'holes'    => [ [ 'name' => "c$x", 'version' => "1$x", 'fixed' => "2$x", 'title' => "d$x", 'severity' => $x ] ],
			'software' => [ [ 'kind' => $x, 'slug' => "$x" . 'akismet', 'dir' => "p$x", 'name' => "e$x", 'version' => "{$x}1.0", 'update' => "3$x" ] ],
		] ] );
		$row = Sites::get( (int) $site['id'] );
		$this->assertStringStartsWith( 'Shop', $row['name'] );
		foreach ( [ 'svg', 'script' ] as $bad ) {
			$this->assertStringNotContainsString( "<$bad", $row['status'] . $row['facts'] . $row['name'] . $row['rights'] . Report::html( $row, 30 ) );
		}
	}

	public function test_long_values_cannot_hide_behind_a_short_look(): void {
		$c = Status::clean( [ 'software' => [ [ 'slug' => '<a ' . str_repeat( 'x', 100000 ) . '>akismet', 'version' => '<a ' . str_repeat( 'x', 100000 ) . '>1.0' ] ] ], 'https://shop.example/' );
		$this->assertLessThan( 2000, strlen( (string) wp_json_encode( $c ) ) );
	}

	public function test_a_packed_bomb_is_refused(): void {
		$this->connect();
		$bomb = (string) wp_json_encode( [ 'z' => base64_encode( (string) gzcompress( '{"status":{"name":"' . str_repeat( 'A', 60 * MB_IN_BYTES ) . '"}}', 9 ) ) ] );
		$this->assertLessThan( 200000, strlen( $bomb ) );
		$this->assertSame( 400, $this->signed( 'contact', [], $bomb )[0] );
		$this->assertSame( 413, $this->signed( 'contact', [], '{"z":"' . str_repeat( 'A', 3 * MB_IN_BYTES ) . '"}' )[0] );
	}

	public function test_a_member_cannot_flood_the_hub_with_reports(): void {
		$this->connect();
		$last = 200;
		for ( $i = 0; $i < 130 && 200 === $last; $i++ ) {
			$last = $this->signed( 'contact', [ 'status' => [], 'rights' => $i % 2 ? [ 'checks' ] : [] ] )[0];
		}
		$this->assertSame( 429, $last );
		$this->assertGreaterThan( 60, $i, 'normal use stays far below' );
		$this->assertSame( 200, $this->signed( 'leave', [] )[0], 'the way out is always open' );
	}

	public function test_long_paths_cannot_fill_the_hub(): void {
		$id = (int) $this->connect( [ 'files' ] )['id'];
		$in = [ 'record' => time(), 'part' => 1, 'files' => $this->files( 1000, 1900 ), 'last' => true ];
		$this->assertSame( 'form', Record::take( Sites::get( $id ), $in )['why'] );
		$this->assertTrue( Record::take( Sites::get( $id ), [ 'files' => $this->files( 1000, 250 ) ] + $in )['ok'] );
	}

	public function test_a_member_cannot_start_records_without_end(): void {
		$id  = (int) $this->connect( [ 'files' ] )['id'];
		$why = '';
		for ( $i = 0; $i < 40 && '' === $why; $i++ ) {
			$why = Record::take( Sites::get( $id ), [ 'record' => time() - 100 + $i, 'part' => 1, 'files' => [ "a$i.php" => [ 1, hash( 'sha256', 'a' ), md5( 'a' ) ] ], 'last' => true ] )['why'];
		}
		$this->assertSame( 'often', $why );
	}

	public function test_a_member_cannot_make_the_hub_ask_wordpress_org_without_end(): void {
		$id = (int) $this->connect( [ 'files' ] )['id'];
		foreach ( [ 0, 1 ] as $round ) {
			$files = [];
			$parts = [];
			for ( $i = 0; $i < 400; $i++ ) {
				$dir                       = "wp-content/plugins/p$round-$i";
				$files[ $dir . '/a.php' ]  = [ 1, hash( 'sha256', 'a' ), md5( 'a' ) ];
				$parts[]                   = [ 'plugin', "p$round-$i", '1.0', $dir, '' ];
			}
			$this->assertTrue( Record::take( Sites::get( $id ), [ 'record' => time() - 50 + $round, 'part' => 1, 'files' => $files, 'last' => true, 'parts' => $parts ] )['ok'] );
			$job = Jobs::active( OfficialJob::TYPE )[0];
			$end = Jobs::run_to_end( $job->id, 60 );
			$this->assertStringStartsWith( 'completed', $end->state, (string) $end->error );
		}
		$this->assertLessThanOrEqual( 500, count( $this->asked ) );
		$this->assertGreaterThan( 399, count( $this->asked ) );
	}

	public function test_a_refusal_without_consent_does_not_use_up_the_daily_number_of_lists(): void {
		$id    = (int) $this->connect( [ 'files' ] )['id'];
		$count = static fn() => (int) get_transient( 'alastor_fleet_lists_' . $id . '_' . gmdate( 'Ymd' ) );
		$files = [];
		$parts = [];
		foreach ( [ 'one', 'two', 'three' ] as $p ) {
			$slug = $p . '-' . bin2hex( random_bytes( 4 ) ); // An older answer would hide the refusal.
			$files[ "wp-content/plugins/$slug/a.php" ] = [ 1, hash( 'sha256', 'a' ), md5( 'a' ) ];
			$parts[] = [ 'plugin', $slug, '1.0', "wp-content/plugins/$slug", '' ];
		}
		$in = [ 'record' => time() - 50, 'part' => 1, 'files' => $files, 'last' => true, 'parts' => $parts ];
		Settings::update( 'general', [ 'wporg_compare' => false ] );
		remove_filter( 'alastor_may_ask_wporg', '__return_true' ); // Set by the bootstrap for all other tests.
		try {
			$this->assertTrue( Record::take( Sites::get( $id ), $in )['ok'] );
			$end = Jobs::run_to_end( Jobs::active( OfficialJob::TYPE )[0]->id, 30 );
		} finally {
			add_filter( 'alastor_may_ask_wporg', '__return_true' );
		}
		$this->assertSame( 'completed_with_warnings', $end->state, (string) $end->error );
		$this->assertSame( [], $this->asked );
		$this->assertSame( 0, $count(), 'Nothing was asked, so nothing is counted.' );
		$this->assertSame( 1, (int) Sites::get( $id )['compare_due'], 'It is tried again later.' );

		$this->assertTrue( Record::take( Sites::get( $id ), [ 'record' => time() - 40 ] + $in )['ok'] );
		Jobs::run_to_end( Jobs::active( OfficialJob::TYPE )[0]->id, 30 );
		$this->assertCount( 3, $this->asked );
		$this->assertSame( 3, $count(), 'After the owner allowed it, each request counts.' );
	}

	public function test_a_plugin_without_files_in_the_record_is_not_looked_up(): void {
		$id = (int) $this->connect( [ 'files' ] )['id'];
		Record::take( Sites::get( $id ), [ 'record' => time(), 'part' => 1, 'files' => [ 'a.php' => [ 1, hash( 'sha256', 'a' ), md5( 'a' ) ] ], 'last' => true, 'parts' => [ [ 'plugin', 'ghost', '1.0', 'wp-content/plugins/ghost', '' ] ] ] );
		Jobs::run_to_end( Jobs::active( OfficialJob::TYPE )[0]->id, 30 );
		$this->assertSame( [], $this->asked );
	}

	public function test_a_member_that_stops_its_file_record_does_not_do_so_unseen(): void {
		$id = (int) $this->connect( [ 'files' ] )['id'];
		Record::take( Sites::get( $id ), [ 'record' => time(), 'part' => 1, 'files' => $this->files( 2 ), 'last' => true ] );
		$this->signed( 'contact', [ 'status' => [], 'rights' => [ 'status' ] ] );
		$this->assertSame( 'attention', array_column( Posture::of( Sites::get( $id ) )['reasons'], 'level', 'id' )['record_off'] ?? '' );
	}

	public function test_a_member_sees_and_answers_nothing_of_another_site(): void {
		global $wpdb;
		$mine  = $this->connect();
		$other = bin2hex( random_bytes( 16 ) );
		$wpdb->insert( Sites::t(), [ 'uid' => $other, 'name' => 'Other', 'url' => 'https://other.example/', 'rights' => 'status,checks', 'site_public' => Sign::pair()['public'], 'hub_secret' => Crypto::encrypt( Sign::pair()['secret'] ), 'paired_at' => time() ] );
		$id = (int) $wpdb->insert_id;
		Queue::add( $id, str_repeat( 'a', 16 ), 'check', 'Scan', [ 'check' => 'scan_quick' ] );
		$got = $this->signed( 'contact', [ 'status' => [ 'name' => 'Mine' ], 'site_id' => $id, 'uid' => $other ] );
		$this->assertSame( [], json_decode( $got[1]['body'], true )['tasks'] );
		$this->assertSame( 'Other', Sites::get( $id )['name'] );
		$this->assertSame( 'Mine', Sites::get( (int) $mine['id'] )['name'] );
	}

	/* ---------- A stolen hub ---------- */

	public function test_a_stolen_hub_cannot_weaken_one_setting(): void {
		foreach ( Minimum::fields() as $key => $f ) {
			$list = array_column( $f['values'], 'value' );
			foreach ( $list as $have => $value ) {
				foreach ( array_slice( $list, 0, $have ) as $weaker ) {
					$this->assertSame( [], Minimum::below( [ $key => $weaker ], [ $key => $value ] ), $key );
				}
			}
		}
		Settings::update( 'firewall', [ 'mode' => 'block' ] );
		foreach ( [ 'off', 'monitor', false, 0, null, [ 'off' ], 'Off' ] as $v ) {
			Tasks::run( 'settings', [ 'values' => [ 'firewall.mode' => $v ] ], Rights::ALL );
			$this->assertSame( 'block', Settings::get( 'firewall.mode' ) );
		}
		$this->assertSame( [], Minimum::clean( [ 'general.trusted_proxies' => [ '0.0.0.0/0' ], 'rule_updates.keys' => [ 'x' ], 'fleet.hub' => true, 'notifications.enabled' => false ] ) );
	}

	/** An old signed pack with another name would take the place of the newer rules in use. */
	public function test_a_stolen_hub_cannot_swap_the_rule_pack_in_use(): void {
		global $wpdb;
		if ( Packs::history() ) {
			$this->markTestSkipped( 'Rule packs are installed on this test site.' );
		}
		$pair = sodium_crypto_sign_keypair();
		$own  = array_key_first( array_filter( Packs::built_in(), static fn( $f ) => ! empty( json_decode( (string) file_get_contents( $f ), true )['rules'] ) ) );
		$file = json_decode( (string) file_get_contents( Packs::built_in()[ $own ] ), true );
		$make = static fn( string $name, string $version ) => Pack::sign( (string) wp_json_encode( [ 'schema' => 1, 'name' => $name, 'version' => $version, 'created' => '2026-12-28', 'files' => [ $own => [ 'version' => "99.$version" ] + $file ] ] ), sodium_crypto_sign_secretkey( $pair ) );
		try {
			Settings::update( 'rule_updates', [ 'keys' => [ base64_encode( sodium_crypto_sign_publickey( $pair ) ) ] ] );
			$this->assertSame( 'done', Tasks::run( 'rules', [ 'pack' => $make( 'rules-now', '2.0' ) ], Rights::ALL )['state'] );
			$got = Tasks::run( 'rules', [ 'pack' => $make( 'rules-old', '1.0' ) ], Rights::ALL );
			$this->assertSame( 'failed', $got['state'] );
			$this->assertSame( 'rules-now', Packs::active()['name'] );
			$this->assertSame( 'done', Tasks::run( 'rules', [ 'pack' => $make( 'rules-now', '1.0' ) ], Rights::ALL )['state'], 'nothing to do' );
			$this->assertSame( '2.0', Packs::active()['version'] );
			$this->assertSame( 'done', Tasks::run( 'rules', [ 'pack' => $make( 'rules-now', '2.1' ) ], Rights::ALL )['state'] );
			$this->assertSame( '2.1', Packs::active()['version'] );
		} finally {
			Packs::activate( 0 );
			$wpdb->query( 'DELETE FROM ' . Db::table( 'rule_packs' ) );
			$wpdb->query( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE id > {$this->events} AND action LIKE 'rules.%'" );
		}
	}

	public function test_junk_in_the_answer_of_a_hub_stops_nothing(): void {
		$site = $this->connect( Rights::ALL );
		$own  = (string) Crypto::decrypt( $site['hub_secret'] );
		foreach ( [ [ 'tasks' => 'x' ], [ 'tasks' => [ 1, [ 'id' => '1', 'kind' => 'check' ], [ 'id' => 5, 'kind' => [ 'x' ] ], [ 'id' => 6, 'kind' => '../../x', 'args' => 'y', 'label' => [ 1 ] ], [ 'id' => 7, 'kind' => 'rules', 'args' => [ 'pack' => [ 1 ] ] ], [ 'id' => 8, 'kind' => 'settings', 'args' => [ 'values' => 'x' ] ] ] ] ] as $junk ) {
			$fake = static function ( $r, $args, $url ) use ( $own, $site, $junk ) {
				$h = $args['headers'];
				return [ 'headers' => [], 'body' => wp_json_encode( Sign::answer( $own, $site['uid'], $h['X-Alastor-Nonce'], [ 'state' => 'active' ] + $junk ) ), 'response' => [ 'code' => 200, 'message' => '' ], 'cookies' => [], 'filename' => null ];
			};
			add_filter( 'pre_http_request', $fake, 0, 3 );
			remove_filter( 'pre_http_request', [ $this, 'carry' ], 1 );
			$done = Client::contact();
			remove_filter( 'pre_http_request', $fake, 0 );
			add_filter( 'pre_http_request', [ $this, 'carry' ], 1, 3 );
			$this->assertIsArray( $done );
		}
		$this->assertStringNotContainsString( '..', (string) wp_json_encode( Client::visible()['log'] ) );
	}

	/* ---------- Addresses ---------- */

	public function test_a_code_cannot_send_a_public_site_to_a_private_or_plain_address(): void {
		$home = static fn() => 'https://shop.example';
		add_filter( 'pre_option_home', $home );
		try {
			foreach ( [ 'http://hub.example/', 'HTTP://hub.example/', 'https://hub.example:22/', 'http://localhost/', 'http://127.0.0.1:3306/', 'http://[::1]/', 'gopher://hub.example/', '//hub.example/', "https://hub.example/\r\nX: y", 'https://hub.example\\@evil.example/' ] as $bad ) {
				$this->assertNotSame( '', Wire::problem( $bad ), $bad );
			}
			foreach ( [ '10.0.0.5', '127.0.0.1', '169.254.169.254', '::1', 'fd00::1', '::ffff:127.0.0.1' ] as $ip ) {
				Http::$resolver = static fn() => [ $ip ];
				foreach ( [ 'https://hub.example/wp-json/', 'https://localhost./wp-json/', "https://$ip/" ] as $url ) {
					$this->assertInstanceOf( WP_Error::class, Wire::send( $url, Wire::NS . 'contact', '{}', [] ), "$url $ip" );
				}
			}
			$this->assertSame( [], $this->asked );
		} finally {
			remove_filter( 'pre_option_home', $home );
		}
	}

	/* ---------- People, access, traces ---------- */

	public function test_names_that_visitors_tried_do_not_leave_the_site(): void {
		$id = Findings::upsert( [ 'module' => 'fleettest', 'type' => 'x', 'rule_id' => 'x', 'title' => 'Sign-in with a decoy name', 'severity' => 'critical', 'confidence' => 'high', 'method' => 'behaviour', 'object_type' => 'request', 'object' => 'maria.kowalska' ] );
		try {
			$this->assertStringNotContainsString( 'maria', (string) wp_json_encode( Status::collect() ) );
		} finally {
			$GLOBALS['wpdb']->delete( Db::table( 'findings' ), [ 'id' => $id ] );
		}
	}

	public function test_every_route_needs_a_manager_and_a_nonce_or_a_signature(): void {
		$open = array_map( static fn( $r ) => Wire::NS . $r, [ 'pair', 'contact', 'files', 'leave' ] );
		$seen = 0;
		foreach ( rest_get_server()->get_routes() as $route => $ends ) {
			if ( ! str_starts_with( $route, '/alastor/v1/fleet' ) || str_starts_with( $route, Wire::NS . 'log' ) ) {
				continue;
			}
			foreach ( $ends as $e ) {
				++$seen;
				if ( in_array( $route, $open, true ) ) {
					$r = $this->as_nobody( new WP_REST_Request( 'POST', $route ) );
					$this->assertSame( 401, $r->get_status(), $route );
					continue;
				}
				$this->assertSame( [ \Alastor\Core\Rest::class, 'allowed' ], $e['permission_callback'], $route );
			}
		}
		$this->assertGreaterThan( 25, $seen );
		$sub = wp_insert_user( [ 'user_login' => 'fleet_' . bin2hex( random_bytes( 4 ) ), 'user_pass' => wp_generate_password(), 'role' => 'editor' ] );
		wp_set_current_user( $sub );
		$q = new WP_REST_Request( 'GET', '/alastor/v1/fleet/hub/sites' );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		$this->assertSame( 403, rest_do_request( $q )->get_status() );
		wp_set_current_user( $this->admin() );
		require_once ABSPATH . 'wp-admin/includes/user.php';
		wp_delete_user( $sub );
	}

	public function test_when_the_hub_is_switched_off_nothing_of_a_site_stays_behind(): void {
		global $wpdb;
		$this->connect();
		Sites::code( 'unused', [] );
		Client::leave();
		$this->assertSame( '1', $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Sites::t() ) );
		$q = new WP_REST_Request( 'POST', '/alastor/v1/fleet/hub' );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		$q->set_param( 'on', false );
		$this->assertSame( 200, rest_do_request( $q )->get_status() );
		foreach ( [ 'sites', 'codes', 'nonces', 'days', 'files', 'changes', 'tasks' ] as $t ) {
			$this->assertSame( '0', $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Sites::t( $t ) ), $t );
		}
	}

	public function test_uninstall_knows_every_table_and_option(): void {
		$own = Db::own_tables();
		foreach ( self::TABLES as $t ) {
			$this->assertContains( strtolower( Sites::t( $t ) ), array_map( 'strtolower', $own ) );
		}
		$this->connect();
		global $wpdb;
		foreach ( $wpdb->get_col( "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE '%fleet%'" ) as $name ) {
			$this->assertMatchesRegularExpression( '/^(_transient_(timeout_)?)?alastor_/', $name );
		}
	}
}
