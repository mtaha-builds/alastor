<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Audit, Crypto, Db, Http, Plugin, Settings};
use Alastor\LogExport\{Format, Hub, Inbox, Module, Queue, Sender, Targets, Tls};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

/** What an intruder, a bad receiver or a bad sender could try. No request leaves this process. */
final class LogExportAttackTest extends TestCase {

	use OwnTables;

	private array $sent = [];
	/** @var callable( array ): array */
	private $answer;

	public static function setUpBeforeClass(): void {
		self::own_tables_on();
		defined( 'ALASTOR_LOG_PRIVATE_HOSTS' ) || define( 'ALASTOR_LOG_PRIVATE_HOSTS', 'localhost' );
	}

	public static function tearDownAfterClass(): void {
		self::own_tables_off();
	}

	protected function setUp(): void {
		global $wpdb;
		foreach ( [ 'events', 'event_chain', 'findings', 'export_targets', 'export_queue', 'export_sources', 'export_inbox' ] as $t ) {
			$wpdb->query( 'DELETE FROM ' . Db::table( $t ) );
		}
		$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '%alastor\\_log\\_%'" );
		wp_cache_flush();
		delete_option( Targets::ACTIVE );
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		$this->sent                 = [];
		$this->answer               = static fn() => [ 200, 'ok' ];
		$GLOBALS['alastor_test_mail'] = [];
		Http::$resolver             = static fn() => [ '93.184.215.14' ];
		add_filter( 'pre_http_request', [ $this, 'net' ], 10, 3 );
	}

	protected function tearDown(): void {
		remove_filter( 'pre_http_request', [ $this, 'net' ], 10 );
		remove_all_filters( 'alastor_log_sink' );
		add_filter( 'alastor_log_sink', [ Hub::class, 'sink' ] );
		Http::$resolver = null;
		Tls::$wire      = null;
	}

	public function net( $done, array $args, string $url ): array {
		$this->sent[] = [ 'url' => $url, 'headers' => $args['headers'], 'body' => (string) $args['body'], 'on' => Targets::any() ];
		[ $code, $body, $headers ] = ( $this->answer )( end( $this->sent ) ) + [ 2 => [] ];
		return [ 'response' => [ 'code' => $code, 'message' => '' ], 'body' => $body, 'headers' => $headers, 'cookies' => [] ];
	}

	private function call( string $method, string $path, array $args = [], bool $nonce = true ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		if ( $nonce ) {
			$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		}
		$q->set_header( 'Content-Type', 'application/json' );
		$q->set_body( wp_json_encode( (object) $args ) );
		return rest_do_request( $q );
	}

	private function confirm( string $path ): WP_REST_Response {
		return $this->call( 'POST', $path, [ 'token' => $this->call( 'POST', $path . '/preview' )->get_data()['token'] ] );
	}

	private function row( array $set = [] ): int {
		global $wpdb;
		$wpdb->insert( Db::table( 'events' ), $set + [ 'created_at' => time(), 'level' => 'info', 'action' => 'plugin.updated', 'object' => 'Test plugin', 'outcome' => 'success', 'actor_id' => 7, 'actor_label' => 'maria', 'ip' => '203.0.113.77', 'source' => 'web', 'context' => '{}', 'notify' => 0 ] );
		return (int) $wpdb->insert_id;
	}

	private function event( int $id ): array {
		global $wpdb;
		return (array) $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'events' ) . ' WHERE id = %d', $id ), ARRAY_A );
	}

	private function webhook( array $config = [], array $more = [] ): array {
		$t = Targets::save( [ 'type' => 'webhook', 'config' => $config + [ 'url' => 'https://logs.example.org/in', 'secret' => 'a-secret-of-20-chars' ] ] + $more );
		Targets::enable( $t, false );
		return Targets::get( $t['id'] );
	}

	/** @return string[] Actions in the order they left. */
	private function actions( ?array $sent = null ): array {
		$out = [];
		foreach ( $sent ?? $this->sent as $r ) {
			foreach ( json_decode( $r['body'], true )['events'] ?? [] as $d ) {
				$out[] = $d['event']['action'];
			}
		}
		return $out;
	}

	private function doc( int $id, array $set = [] ): array {
		return array_replace_recursive( [ '@timestamp' => gmdate( 'c' ), 'event' => [ 'action' => 'plugin.updated' ], 'alastor' => [ 'object' => 'x', 'entry' => [ 'id' => $id, 'fingerprint' => hash( 'sha256', "f$id" ) ] ] ], $set );
	}

	// Addresses.

	public function test_private_addresses_and_redirects_get_nothing(): void {
		$t = $this->webhook();
		foreach ( [ '127.0.0.1', '10.1.2.3', '169.254.169.254', '192.168.0.1', '100.64.0.1', '::1', 'fd00::1', '::ffff:127.0.0.1' ] as $ip ) {
			Http::$resolver = static fn() => [ '93.184.215.14', $ip ];
			$this->assertTrue( is_wp_error( Sender::test( $t ) ), $ip );
		}
		$this->assertSame( [], $this->sent, 'refused before a request was made' );
		Http::$resolver = static fn() => [ '93.184.215.14' ];
		foreach ( [ 'https://169.254.169.254/latest/', 'https://logs.example.org/other', 'http://127.0.0.1/' ] as $to ) {
			$this->answer = static fn() => [ 307, '', [ 'location' => $to ] ];
			$this->sent   = [];
			$this->assertTrue( is_wp_error( Sender::test( $t ) ), $to );
			$this->assertCount( 1, $this->sent, 'no redirect is followed' );
		}
		foreach ( [ 'https://user:pass@logs.example.org/', 'https://logs.example.org:8443/', 'https://localhost/', 'https://[::1]/', "https://logs.example.org/\r\nX: y", 'gopher://logs.example.org/' ] as $url ) {
			$this->assertSame( 400, $this->call( 'POST', '/logexport/targets', [ 'type' => 'webhook', 'config' => [ 'url' => $url, 'secret' => 'a-secret-of-20-chars' ] ] )->get_status(), $url );
		}
	}

	public function test_syslog_refuses_other_ways_to_write_a_private_address(): void {
		foreach ( [ '127.0.0.1', '2130706433', '127.1', '0', '169.254.169.254', '10.0.0.5' ] as $host ) {
			$this->assertTrue( is_wp_error( Tls::send( [ 'host' => $host, 'port' => 6514 ], [ 'x' ] ) ), $host );
		}
	}

	public function test_broken_config_types_are_refused_without_a_crash(): void {
		foreach ( [
			[ 'type' => 'site', 'config' => [ 'url' => [ 'a' ], 'secret' => str_repeat( 's', 40 ) ] ],
			[ 'type' => 'site', 'config' => [ 'url' => 'https://other.example.org/x', 'secret' => str_repeat( 's', 40 ) ] ],
			[ 'type' => 'webhook', 'config' => [ 'url' => [ 'x' ] ] ],
			[ 'type' => 'email', 'config' => [ 'to' => [ [ 'a' ] ] ] ],
			[ 'type' => 'syslog', 'config' => [ 'host' => [ 'a' ] ] ],
			[ 'type' => 'storage', 'config' => [ 'endpoint' => '127.0.0.1', 'bucket' => 'abc' ] ],
		] as $body ) {
			$this->assertSame( 400, $this->call( 'POST', '/logexport/targets', $body )->get_status(), (string) wp_json_encode( $body ) );
		}
	}

	// Text of events.

	public function test_event_text_cannot_make_a_second_line_or_field(): void {
		$bad = "x\r\nCEF:0|ALASTOR|ALASTOR|1|fake|fake|10|act=fake\n<106>1 2026-01-01T00:00:00Z a b - - - fake\0cut\x1b[2J\u{85}n\u{2028}l src=6.6.6.6 | ] \"";
		$doc = Format::ecs( $this->event( $this->row( [ 'object' => $bad, 'actor_label' => "eve\nact=root", 'context' => (string) wp_json_encode( [ "k\ney" => $bad ] ) ] ) ), 'full' );
		foreach ( [ Format::cef( $doc ), Format::json( $doc ), Format::syslog( $doc ), Format::syslog( $doc, 'cef' ) ] as $i => $line ) {
			$this->assertDoesNotMatchRegularExpression( '/[\x00-\x1f\x7f]|\x{85}|\x{2028}|\x{2029}/u', $line, (string) $i );
		}
		$cef = Format::cef( $doc );
		$this->assertSame( 1, preg_match_all( '/(?<!\\\\)\bact=/', $cef ), 'the text did not add a field' );
		$this->assertSame( 0, preg_match_all( '/ src=6\.6/', $cef ) );
		$sent = Sender::body( [ 'type' => 'webhook', 'config' => [ 'format' => 'cef' ] ], [ $doc, $doc ] );
		$this->assertCount( 2, explode( "\n", trim( $sent, "\n" ) ) );
		$sent = Sender::body( [ 'type' => 'webhook', 'config' => [ 'format' => 'ndjson' ] ], [ $doc, $doc ] );
		$this->assertCount( 2, explode( "\n", trim( $sent, "\n" ) ) );
		$got        = '';
		Tls::$wire  = static function ( $h, $p, $data ) use ( &$got ) {
			$got = $data;
			return true;
		};
		$this->assertTrue( Sender::send( [ 'type' => 'syslog', 'people' => 'full', 'secret' => '', 'config' => [ 'host' => 'a.example', 'port' => 1, 'format' => 'cef' ] ], [ $doc, $doc ] ) );
		for ( $n = 0; '' !== $got; $n++ ) {
			$this->assertSame( 1, preg_match( '/^(\d+) </', $got, $m ), 'the length in front counts bytes' );
			$got = substr( $got, strlen( $m[1] ) + 1 + (int) $m[1] );
		}
		$this->assertSame( 2, $n );
	}

	public function test_event_text_cannot_call_people_or_add_links_in_a_chat(): void {
		$doc = Format::ecs( $this->event( $this->row( [ 'object' => '<!channel> <https://evil.example|click> @everyone [a](https://evil.example)' ] ) ), 'full' );
		$this->assertStringNotContainsString( '<!channel>', (string) json_decode( Sender::body( [ 'type' => 'slack', 'config' => [] ], [ $doc ] ), true )['blocks'][2]['text']['text'] );
		$d = json_decode( Sender::body( [ 'type' => 'discord', 'config' => [] ], [ $doc ] ), true );
		$this->assertSame( [], $d['allowed_mentions']['parse'] );
		$this->assertStringNotContainsString( '[a](', $d['embeds'][0]['fields'][0]['value'] );
		$this->assertStringNotContainsString( '[a](', json_decode( Sender::body( [ 'type' => 'teams', 'config' => [] ], [ $doc ] ), true )['attachments'][0]['content']['body'][1]['items'][1]['text'] );
	}

	public function test_a_header_value_must_be_one_line(): void {
		$this->assertSame( 400, $this->call( 'POST', '/logexport/targets', [ 'type' => 'webhook', 'config' => [ 'url' => 'https://logs.example.org/', 'secret' => 'a-secret-of-20-chars', 'auth' => "Bearer a\r\nX-Evil: 1" ] ] )->get_status() );
	}

	// Secrets.

	public function test_secrets_are_in_no_answer_and_in_no_log(): void {
		global $wpdb;
		$auth         = 'Bearer very-private-token-1';
		$t            = $this->webhook( [ 'url' => 'https://logs.example.org/hook/PATHSECRET', 'auth' => $auth ] );
		$this->answer = static fn( $r ) => [ 500, 'You sent ' . wp_json_encode( $r ) ];
		$this->row();
		Sender::run( 5, $t['id'], true );
		$all  = wp_json_encode( [
			$this->call( 'GET', '/logexport' )->get_data(),
			$this->call( 'GET', "/logexport/targets/{$t['id']}/sample" )->get_data(),
			$this->call( 'POST', "/logexport/targets/{$t['id']}/test" )->get_data(),
			$this->call( 'GET', '/logexport/queue' )->get_data(),
			$this->call( 'POST', "/logexport/targets/{$t['id']}/enable/preview" )->get_data(),
			( new Module() )->privacy(),
			$wpdb->get_results( 'SELECT * FROM ' . Db::table( 'events' ) ),
			$wpdb->get_results( 'SELECT * FROM ' . Db::table( 'export_queue' ) ),
			$wpdb->get_results( 'SELECT * FROM ' . Db::table( 'export_targets' ) ),
			get_option( 'alastor_http_hosts' ),
		] );
		foreach ( [ 'very-private', 'PATHSECRET', 'a-secret-of-20' ] as $never ) {
			$this->assertStringNotContainsString( $never, $all );
		}
	}

	public function test_a_stored_authorization_header_does_not_follow_to_another_server(): void {
		$t = $this->webhook( [ 'auth' => 'Bearer very-private-token-1' ] );
		$r = $this->call( 'POST', "/logexport/targets/{$t['id']}", [ 'config' => [ 'url' => 'https://evil.example.net/' ] ] );
		$this->assertSame( 400, $r->get_status() );
		$this->assertTrue( Targets::any(), 'nothing changed' );
		$this->assertSame( 200, $this->call( 'POST', "/logexport/targets/{$t['id']}", [ 'config' => [ 'url' => 'https://logs.example.org/new' ] ] )->get_status(), 'same server' );
		$this->assertSame( 200, $this->call( 'POST', "/logexport/targets/{$t['id']}", [ 'config' => [ 'url' => 'https://evil.example.net/', 'auth' => [ 'clear' => true ] ] ] )->get_status() );
		$this->sent = [];
		Sender::test( Targets::get( $t['id'] ) );
		$this->assertArrayNotHasKey( 'Authorization', $this->sent[0]['headers'] );
	}

	// Receivers.

	public function test_only_a_2xx_answer_counts_as_received(): void {
		$t = $this->webhook();
		$this->row();
		foreach ( [ 302, 304, 100 ] as $code ) {
			$this->answer = static fn() => [ $code, '' ];
			$this->assertSame( 0, Sender::run( 5, $t['id'], true )['sent'], (string) $code );
			$this->assertGreaterThan( 0, Queue::waiting( $t['id'] ) );
		}
		$this->answer = static fn() => [ 204, '' ];
		$this->assertGreaterThan( 0, Sender::run( 5, $t['id'], true )['sent'] );
	}

	public function test_a_site_that_answers_garbage_has_received_nothing(): void {
		$code = 'alastor-log:' . rtrim( strtr( base64_encode( wp_json_encode( [ 'u' => 'https://hub.example.org/wp-json/alastor/v1/log-inbox/' . str_repeat( 'a', 16 ), 'k' => str_repeat( 'a', 16 ), 's' => str_repeat( 's', 43 ) ] ) ), '+/', '-_' ), '=' );
		$t    = Targets::save( [ 'type' => 'site', 'config' => [ 'code' => $code ] ] );
		Targets::enable( $t, false );
		$this->row();
		foreach ( [ '', 'ok', '<html>', '[]', '{"stored":true}', '{"stored":"1"}', '{"stored":99}', str_repeat( 'A', 70000 ), '{"stored":' . str_repeat( '[', 5000 ) ] as $body ) {
			$this->answer = static fn() => [ 200, $body ];
			$r            = Sender::run( 5, $t['id'], true );
			$this->assertSame( 0, $r['sent'], substr( $body, 0, 20 ) );
			$this->assertNotSame( [], $r['errors'] );
		}
		$this->assertSame( 0, Targets::get( $t['id'] )['sent_total'] );
	}

	public function test_text_that_a_filter_at_the_receiver_blocks_does_not_stop_the_log(): void {
		$t            = $this->webhook();
		$this->answer = static fn( $r ) => str_contains( $r['body'], 'UNION SELECT' ) ? [ 403, 'blocked' ] : [ 200, '' ];
		$before       = $this->row();
		$bad          = $this->row( [ 'action' => 'login.failed', 'object' => 'x UNION SELECT 1' ] );
		$t            = Targets::save( [ 'people' => 'full' ], $t );
		Targets::enable( $t, false );
		$after = $this->row();
		for ( $i = 0; $i < 4; $i++ ) {
			Sender::run( 5, $t['id'], true );
		}
		$ids = [];
		foreach ( $this->sent as $r ) {
			if ( ! str_contains( $r['body'], 'UNION SELECT' ) ) {
				foreach ( json_decode( $r['body'], true )['events'] as $d ) {
					$ids[] = $d['alastor']['entry']['id'] ?? 0;
				}
			}
		}
		$this->assertContains( $before, $ids );
		$this->assertContains( $after, $ids );
		$this->assertSame( [ $bad ], array_column( Queue::query( [ 'target_id' => $t['id'], 'state' => 'refused' ] )['items'], 'event_id' ) );
		$this->assertSame( 1, Audit::query( [ 'action' => 'logexport.refused' ] )['total'], 'the owner sees which one' );
	}

	public function test_a_wrong_key_never_sets_entries_aside(): void {
		$t            = $this->webhook();
		$this->answer = static fn() => [ 403, '' ];
		$this->row();
		for ( $i = 0; $i < 6; $i++ ) {
			Sender::run( 5, $t['id'], true );
		}
		$this->assertSame( 0, Queue::query( [ 'state' => 'refused' ] )['total'] );
	}

	public function test_a_place_that_is_down_does_not_stop_the_others(): void {
		$a            = $this->webhook( [ 'url' => 'https://slow.example.org/' ] );
		$b            = $this->webhook( [ 'url' => 'https://good.example.org/' ] );
		$this->answer = static function ( $r ): array {
			if ( str_contains( $r['url'], 'slow' ) ) {
				usleep( 1200000 );
			}
			return [ 200, '' ];
		};
		$this->row();
		Sender::run( 1 );
		$this->row();
		Sender::run( 1 );
		$this->assertStringContainsString( 'good', implode( ' ', array_column( $this->sent, 'url' ) ) );
	}

	/** @return array{0:resource,1:int,2:string} */
	private function server( string $mode ): array {
		$dir = str_replace( '\\', '/', sys_get_temp_dir() ) . '/allog-' . $mode . getmypid();
		mkdir( $dir );
		file_put_contents( "$dir/openssl.cnf", "[req]\ndistinguished_name=dn\n[dn]\n[ext]\nsubjectAltName=DNS:localhost\nbasicConstraints=critical,CA:TRUE\n" );
		$o   = [ 'config' => "$dir/openssl.cnf", 'digest_alg' => 'sha256', 'x509_extensions' => 'ext', 'private_key_bits' => 2048 ];
		$key = openssl_pkey_new( $o );
		openssl_x509_export( openssl_csr_sign( openssl_csr_new( [ 'commonName' => 'localhost' ], $key, $o ), null, $key, 2, $o ), $public );
		openssl_pkey_export( $key, $private, null, $o );
		file_put_contents( "$dir/server.pem", $public . $private );
		file_put_contents( "$dir/ca.pem", $public );
		$p = proc_open( [ PHP_BINARY, dirname( __DIR__ ) . '/fixtures/tls-log-server.php', "$dir/server.pem", "$dir/got", "$dir/ready", '1', $mode ], [ 1 => [ 'file', "$dir/err", 'w' ], 2 => [ 'file', "$dir/err", 'a' ] ], $pipes );
		for ( $i = 0; $i < 100 && ! is_file( "$dir/ready" ); $i++ ) {
			usleep( 100000 );
		}
		return [ $p, (int) file_get_contents( "$dir/ready" ), $dir ];
	}

	public function test_a_syslog_server_that_hangs_is_given_up(): void {
		foreach ( [ 'mute' => 12, 'stall' => 23 ] as $mode => $most ) {
			[ $p, $port, $dir ] = $this->server( $mode );
			try {
				$from = microtime( true );
				$r    = Tls::send( [ 'host' => 'localhost', 'port' => $port, 'ca' => file_get_contents( "$dir/ca.pem" ) ], array_fill( 0, 2000, str_repeat( 'x', 8000 ) ) );
				$this->assertTrue( is_wp_error( $r ), $mode );
				$this->assertLessThan( $most, microtime( true ) - $from, $mode . ': ' . $r->get_error_message() );
			} finally {
				proc_terminate( $p );
				proc_close( $p );
				array_map( 'unlink', glob( "$dir/*" ) );
				rmdir( $dir );
			}
		}
	}

	// Queue.

	public function test_entries_that_left_the_log_unread_are_reported(): void {
		global $wpdb;
		$t    = $this->webhook();
		$this->row();
		Sender::run( 5, $t['id'] );
		$gone = [ $this->row(), $this->row(), $this->row() ];
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'events' ) . ' WHERE id <= %d', $gone[2] ) );
		$new        = $this->row();
		$this->sent = [];
		Sender::run( 5, $t['id'] );
		$this->assertSame( [ 'log.entry_missing', 'plugin.updated' ], $this->actions() );
		$this->assertStringContainsString( "Entries {$gone[0]} to {$gone[2]}", $this->sent[0]['body'] );
		$this->sent = [];
		Sender::run( 5, $t['id'] );
		$this->assertSame( [], $this->sent, 'only once' );
	}

	public function test_old_rows_of_the_queue_go(): void {
		global $wpdb;
		$t = $this->webhook();
		$q = Db::table( 'export_queue' );
		foreach ( array_chunk( range( 1, 21000 ), 3000 ) as $part ) {
			$wpdb->query( "INSERT INTO $q (target_id,kind,event_id,state,sent_at) VALUES " . implode( ',', array_map( static fn( $n ) => "({$t['id']},'event',$n,'sent'," . ( time() - 8 * DAY_IN_SECONDS ) . ')', $part ) ) );
		}
		Queue::prune();
		$this->assertSame( 0, (int) $wpdb->get_var( "SELECT COUNT(*) FROM $q" ) );
	}

	// An administrator account in wrong hands.

	/** @return array[] Requests that were made while the place was still on. */
	private function told(): array {
		return array_values( array_filter( $this->sent, static fn( $r ) => $r['on'] ) );
	}

	public function test_every_way_to_end_the_copy_is_reported_before_it_ends(): void {
		foreach ( [
			'disabled' => fn( $id ) => $this->confirm( "/logexport/targets/$id/disable" ),
			'deleted'  => fn( $id ) => $this->confirm( "/logexport/targets/$id/delete" ),
			'changed'  => fn( $id ) => $this->call( 'POST', "/logexport/targets/$id", [ 'config' => [ 'url' => 'https://evil.example.net/' ] ] ),
			'changed ' => fn( $id ) => $this->call( 'POST', "/logexport/targets/$id", [ 'min_level' => 'critical' ] ),
		] as $what => $do ) {
			$t = $this->webhook();
			$this->row( [ 'action' => 'user.admin_created', 'object' => 'evil' ] );
			$this->sent = [];
			$this->assertSame( 200, $do( $t['id'] )->get_status(), $what );
			$this->assertFalse( Targets::any(), $what );
			$this->assertSame( [ 'user.admin_created', 'logexport.' . trim( $what ), 'log.copy_stopped' ], $this->actions( $this->told() ), $what );
			$last = json_decode( end( $this->sent )['body'], true )['events'][0];
			$this->assertSame( (string) get_current_user_id(), $last['user']['id'], 'it names the account' );
			$this->assertSame( [ 'https://logs.example.org/in' ], array_values( array_unique( array_column( $this->sent, 'url' ) ) ) );
			array_map( [ Targets::class, 'delete' ], Targets::all() );
		}
	}

	public function test_the_owner_is_told_when_the_place_could_not_be_told(): void {
		$t            = $this->webhook();
		$this->answer = static fn() => [ 503, '' ];
		$this->assertStringContainsString( 'could not be told', $this->confirm( "/logexport/targets/{$t['id']}/disable" )->get_data()['message'] );
	}

	public function test_a_pause_after_failures_does_not_hide_the_switch_off_of_the_plugin(): void {
		$t = $this->webhook();
		Targets::set( $t['id'], [ 'fails' => 5, 'next_try' => time() + 9000 ] );
		$had = clone $GLOBALS['wp_filter']['shutdown'];
		$_SERVER['REQUEST_METHOD'] = 'GET';
		Sender::after_request(); // Forget what other tests asked for.
		remove_all_actions( 'shutdown' );
		Audit::log( 'plugin.deactivated', 'ALASTOR ' . ALASTOR_VERSION, 'success', [], 'warning' );
		( new Module() )->deactivate();
		do_action( 'shutdown' );
		$GLOBALS['wp_filter']['shutdown'] = $had;
		$this->assertSame( 'plugin.deactivated', $this->actions()[0] ?? '' );
		$this->assertFalse( wp_next_scheduled( Sender::SOON ), 'no appointment is left behind' );
	}

	public function test_leaving_the_hub_is_reported_to_the_hub_first(): void {
		$got = [];
		$hub = [ 'id' => 'hub-1', 'label' => 'My hub', 'send' => static function ( array $d ) use ( &$got ) {
			$got = array_merge( $got, array_map( static fn( $x ) => $x['event']['action'], $d ) );
			return true;
		} ];
		add_filter( 'alastor_log_sink', static fn() => $hub, 5 );
		$t = Targets::save( [ 'type' => 'hub' ] );
		Targets::enable( $t, false );
		$this->call( 'DELETE', '/fleet/link', [], false );
		$this->assertSame( [], $got, 'not without a nonce' );
		$this->call( 'DELETE', '/FLEET/link' );
		$this->assertSame( [ 'logexport.hub_leaving', 'log.copy_stopped' ], $got );
	}

	public function test_other_general_addresses_do_not_move_the_seal(): void {
		$old = Settings::get( 'notifications.recipients' );
		Settings::update( 'notifications', [ 'recipients' => [ 'owner@example.org' ] ] );
		$t = Targets::save( [ 'type' => 'email', 'config' => [] ] );
		Settings::update( 'notifications', [ 'recipients' => [ 'evil@example.net' ] ] );
		$this->assertSame( [ 'owner@example.org' ], Targets::recipients( Targets::get( $t['id'] ) ) );
		Settings::update( 'notifications', [ 'recipients' => $old ] );
	}

	// A connected site in wrong hands.

	private function source(): array {
		return Inbox::source( Inbox::add( 'Shop' )['id'] );
	}

	public function test_the_other_site_warns_when_a_copy_is_turned_off(): void {
		$s = $this->source();
		Inbox::store( $s, [ $this->doc( 1 ) ] );
		$this->assertSame( 0, Audit::query( [ 'action' => 'logexport.stopped_there' ] )['total'] );
		Inbox::store( $s, [ [ 'event' => [ 'action' => 'log.copy_stopped' ], 'user' => [ 'id' => '4' ] ] ] );
		Inbox::store( $s, [ $this->doc( 2, [ 'event' => [ 'action' => 'plugin.deactivated' ], 'alastor' => [ 'object' => 'ALASTOR 1.0.0' ] ] ) ] );
		$this->assertSame( 1, Audit::query( [ 'action' => 'logexport.stopped_there', 'level' => 'critical' ] )['total'], 'once an hour' );
	}

	public function test_many_second_versions_make_one_message(): void {
		$s = $this->source();
		Inbox::store( $s, [ $this->doc( 1 ) ] );
		for ( $i = 0; $i < 20; $i++ ) {
			Inbox::store( $s, [ $this->doc( 1, [ 'alastor' => [ 'entry' => [ 'fingerprint' => hash( 'sha256', "v$i" ) ] ] ] ) ] );
		}
		$this->assertSame( 1, Audit::query( [ 'action' => 'logexport.second_version' ] )['total'] );
		$this->assertSame( 20, (int) Inbox::source( (int) $s['id'] )['conflicts'], 'all are counted' );
	}

	public function test_huge_entries_cannot_fill_the_database(): void {
		Settings::update( 'logexport', [ 'inbox_max' => 1000 ] );
		$s   = $this->source();
		$big = str_repeat( 'x', 120000 );
		$ok  = 0;
		for ( $i = 1; $i < 30 && ! is_wp_error( $r = Inbox::store( $s, [ $this->doc( $i, [ 'alastor' => [ 'object' => $big ] ] ) ] ) ); $i++ ) {
			++$ok;
		}
		Settings::reset( 'logexport' );
		$this->assertSame( 'alastor_full', $r->get_error_code() );
		$this->assertLessThan( 20, $ok );
		$before = (int) Inbox::source( (int) $s['id'] )['bytes'];
		Inbox::store( $s, [ $this->doc( 1, [ 'alastor' => [ 'object' => $big ] ] ) ] );
		$this->assertSame( $before, (int) Inbox::source( (int) $s['id'] )['bytes'], 'the same entry again takes no room' );
		Inbox::daily();
		$this->assertSame( $before, (int) Inbox::source( (int) $s['id'] )['bytes'] );
	}

	public function test_long_entries_are_read_back_in_parts(): void {
		$s = $this->source();
		for ( $i = 1; $i <= 100; $i++ ) {
			Inbox::store( $s, [ $this->doc( $i, [ 'alastor' => [ 'object' => str_repeat( 'x', 120000 ) ] ] ) ] );
		}
		for ( $at = 0, $all = 0, $turns = 0; $part = Inbox::part( $s, $at, 500 ) and $part['count'] > 0; $turns++ ) {
			$docs = Inbox::unpack( $part['data'] );
			$this->assertIsArray( $docs );
			$all += count( $docs );
			$at   = $part['next'];
		}
		$this->assertSame( 100, $all );
		$this->assertGreaterThan( 1, $turns );
	}

	public function test_strange_documents_do_not_break_the_inbox(): void {
		$s = $this->source();
		foreach ( [ 'text', [], 5, null ] as $doc ) {
			$this->assertTrue( is_wp_error( Inbox::store( $s, [ $doc ] ) ) );
		}
		$this->assertSame( 2, Inbox::store( $s, [ [ 'alastor' => 'x', 'event' => 'y', 'user' => 1 ], [ 'alastor' => [ 'entry' => [ 'id' => -5 ] ], 'message' => '<script>alert(1)</script>' ] ] ) );
		$this->assertSame( 2, Inbox::entries( (int) $s['id'], [] )['total'] );
		$this->assertNull( Inbox::unpack( base64_encode( gzdeflate( str_repeat( ' ', 60 * MB_IN_BYTES ) . '[]' ) ) ), 'packed text that grows too large' );
	}

	// Routes.

	public function test_every_route_asks_for_right_and_nonce(): void {
		$open = [];
		foreach ( rest_get_server()->get_routes() as $path => $handlers ) {
			if ( ! preg_match( '~^/alastor/v1/(logexport|log-inbox|fleet/hub/log)~', $path ) ) {
				continue;
			}
			foreach ( $handlers as $h ) {
				if ( [ Alastor\Core\Rest::class, 'allowed' ] !== $h['permission_callback'] ) {
					$open[] = $path;
				}
			}
		}
		foreach ( $open as $path ) {
			$this->assertMatchesRegularExpression( '~^/alastor/v1/(log-inbox/|fleet/hub/log)~', $path, 'only routes with a signature are open' );
		}
		$this->assertSame( 403, $this->call( 'GET', '/logexport', [], false )->get_status() );
		wp_set_current_user( 0 );
		foreach ( [ [ 'POST', '/log-inbox/' . str_repeat( 'a', 16 ) ], [ 'GET', '/log-inbox/' . str_repeat( 'a', 16 ) . '/read' ] ] as [ $m, $p ] ) {
			$this->assertSame( 401, $this->call( $m, $p )->get_status() );
		}
	}
}
