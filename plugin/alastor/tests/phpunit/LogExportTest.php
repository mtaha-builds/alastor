<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Activity\Chain;
use Alastor\Core\{Audit, Crypto, Db, Findings, Http, Jobs, Settings};
use Alastor\LogExport\{Compare, CompareJob, Format, Inbox, Module, Queue, Seal, Sender, Targets, Tls};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

/** The outside places are answered inside this process, except for syslog, which gets a real TLS server. */
final class LogExportTest extends TestCase {

	use OwnTables;

	/** @var array<int,array{url:string,method:string,headers:array,body:string}> */
	private array $sent = [];
	/** @var callable( array ): array{0:int,1:string} */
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
		foreach ( [ 'events', 'event_chain', 'findings', 'jobs', 'export_targets', 'export_queue', 'export_sources', 'export_inbox' ] as $t ) {
			$wpdb->query( 'DELETE FROM ' . Db::table( $t ) );
		}
		foreach ( [ 'alastor_chain_head', 'alastor_chain_start', Targets::ACTIVE ] as $o ) {
			delete_option( $o );
		}
		wp_clear_scheduled_hook( Sender::SOON );
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
		$this->sent             = [];
		$this->answer           = static fn() => [ 200, 'ok' ];
		$GLOBALS['alastor_test_mail'] = [];
		Http::$resolver         = static fn() => [ '93.184.215.14' ];
		add_filter( 'pre_http_request', [ $this, 'net' ], 10, 3 );
	}

	protected function tearDown(): void {
		remove_filter( 'pre_http_request', [ $this, 'net' ], 10 );
		remove_all_filters( 'alastor_log_export_max_waiting' );
		Http::$resolver = null;
		Tls::$wire      = null;
	}

	public function net( $done, array $args, string $url ): array {
		$this->sent[] = [ 'url' => $url, 'method' => $args['method'], 'headers' => $args['headers'], 'body' => (string) $args['body'] ];
		[ $code, $body, $headers ] = ( $this->answer )( end( $this->sent ) ) + [ 2 => [] ];
		return [ 'response' => [ 'code' => $code, 'message' => '' ], 'body' => $body, 'headers' => $headers, 'cookies' => [] ];
	}

	private function call( string $method, string $path, array $args = [], bool $nonce = true ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		if ( $nonce ) {
			$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		}
		if ( 'GET' === $method ) {
			$q->set_query_params( $args );
		} else {
			$q->set_header( 'Content-Type', 'application/json' );
			$q->set_body( wp_json_encode( (object) $args ) );
		}
		return rest_do_request( $q );
	}

	/** An entry straight in the table, with a time of its own. */
	private function row( array $set = [] ): int {
		global $wpdb;
		$wpdb->insert( Db::table( 'events' ), $set + [ 'created_at' => time(), 'level' => 'info', 'action' => 'plugin.updated', 'object' => 'Test plugin', 'outcome' => 'success', 'actor_id' => 7, 'actor_label' => 'maria', 'ip' => '203.0.113.77', 'source' => 'web', 'context' => '{"from":"1.0","to":"1.1"}', 'notify' => 0 ] );
		return (int) $wpdb->insert_id;
	}

	private function event( int $id ): array {
		global $wpdb;
		return (array) $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'events' ) . ' WHERE id = %d', $id ), ARRAY_A );
	}

	private function place( string $type, array $config, array $more = [], bool $on = true ): array {
		$t = Targets::save( [ 'type' => $type, 'config' => $config ] + $more );
		if ( $on ) {
			Targets::enable( $t, false );
		}
		return Targets::get( $t['id'] );
	}

	private function webhook( array $more = [], array $config = [] ): array {
		return $this->place( 'webhook', $config + [ 'url' => 'https://logs.example.org/in', 'secret' => 'a-secret-of-20-chars' ], $more );
	}

	/** @return int[] Numbers of the entries in the webhook messages, in the order they were sent. */
	private function numbers(): array {
		$out = [];
		foreach ( $this->sent as $r ) {
			foreach ( json_decode( $r['body'], true )['events'] ?? [] as $d ) {
				$out[] = $d['alastor']['entry']['id'] ?? $d['event']['action'];
			}
		}
		return $out;
	}

	/** A second site at hub.example.org, played by this one over its real routes. */
	private function second_site( array $more = [] ): array {
		$made         = Inbox::add( 'Shop' );
		$data         = json_decode( base64_decode( strtr( substr( $made['code'], strlen( 'alastor-log:' ) ), '-_', '+/' ) ), true );
		$data['u']    = 'https://hub.example.org/wp-json/alastor/v1/log-inbox/' . $data['k'];
		$this->answer = function ( array $r ): array {
			$p = wp_parse_url( $r['url'] );
			$q = new WP_REST_Request( $r['method'], substr( $p['path'], strlen( '/wp-json' ) ) );
			parse_str( $p['query'] ?? '', $query );
			$q->set_query_params( $query );
			foreach ( $r['headers'] as $k => $v ) {
				$q->set_header( $k, $v );
			}
			$q->set_body( $r['body'] );
			$a = rest_do_request( $q );
			return [ $a->get_status(), (string) wp_json_encode( $a->get_data() ) ];
		};
		return [ $made['id'], $this->place( 'site', [ 'code' => 'alastor-log:' . rtrim( strtr( base64_encode( wp_json_encode( $data ) ), '+/', '-_' ), '=' ) ], $more ) ];
	}

	private function compare( array $t ): array {
		$id = Jobs::dispatch( CompareJob::TYPE, [ 'target_id' => $t['id'] ] );
		$this->assertIsInt( $id );
		$job = Jobs::run_to_end( $id, 60 );
		$this->assertStringStartsWith( 'completed', $job->state, (string) $job->error );
		return $job->summary['results'][0];
	}

	// Text of an entry.

	public function test_document_uses_ecs_names_and_hides_people(): void {
		$row = $this->event( $this->row( [ 'object' => 'Mail to maria at maria@example.org from 203.0.113.77', 'context' => '{"user_email":"maria@example.org","api_key":"sk_live_1234567890","note":"Maria did it"}' ] ) );
		$doc = Format::ecs( $row, 'masked' );
		$this->assertSame( 'plugin.updated', $doc['event']['action'] );
		$this->assertSame( [ 'package' ], $doc['event']['category'] );
		$this->assertSame( 'success', $doc['event']['outcome'] );
		$this->assertMatchesRegularExpression( '/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', $doc['@timestamp'] );
		$this->assertSame( [ 'id' => '7' ], $doc['user'] );
		$this->assertSame( '203.0.113.0', $doc['source']['ip'] );
		$text = Format::json( $doc );
		foreach ( [ 'maria', 'example.org', '113.77', 'sk_live' ] as $never ) {
			$this->assertStringNotContainsStringIgnoringCase( $never, $text );
		}
		$full = Format::json( Format::ecs( $row, 'full' ) );
		$this->assertStringContainsString( '"name":"maria"', $full );
		$this->assertStringContainsString( '203.0.113.77', $full );
		$this->assertStringNotContainsString( 'sk_live', $full, 'secrets stay out in every mode' );
	}

	public function test_names_in_logins_helpers_and_user_findings_are_hidden(): void {
		$this->assertStringNotContainsString( 'peter', Format::json( Format::ecs( $this->event( $this->row( [ 'action' => 'login.failed', 'object' => 'peter' ] ) ) ) ) );
		$this->assertStringNotContainsString( 'peter', Format::json( Format::ecs( $this->event( $this->row( [ 'action' => 'desk.helper_invited', 'object' => 'ticket:1', 'context' => '{"name":"peter"}' ] ) ) ) ) );
		$id = Findings::upsert( [ 'module' => 'login', 'type' => 'no_second_step', 'title' => 'Administrator "peter" has no two-step login', 'severity' => 'medium', 'confidence' => 'confirmed', 'method' => 'configuration', 'object_type' => 'user', 'object' => '7' ] );
		$this->assertStringNotContainsString( 'peter', Format::json( Format::ecs( $this->event( $this->row( [ 'action' => 'finding.status', 'object' => 'finding:' . $id, 'context' => '{"title":"Administrator \"peter\" has no two-step login"}' ] ) ) ) ) );
	}

	public function test_cef_and_syslog_are_well_formed(): void {
		$doc = Format::ecs( $this->event( $id = $this->row( [ 'level' => 'critical', 'object' => "a|b=c\\d\nnext" ] ) ), 'full' );
		$cef = Format::cef( $doc );
		$this->assertStringStartsWith( 'CEF:0|ALASTOR|ALASTOR|' . ALASTOR_VERSION . '|plugin.updated|Plugin updated|10|', $cef );
		$this->assertStringContainsString( 'cs1=a|b\\=c\\\\d\\nnext cs1Label=Object', $cef );
		$this->assertStringContainsString( 'src=203.0.113.77', $cef );
		$this->assertStringNotContainsString( "\n", $cef );
		$line = Format::syslog( $doc, 'cef' );
		$this->assertMatchesRegularExpression( '/^<106>1 \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ \S+ alastor - plugin\.updated \[meta sequenceId="' . $id . '"\] CEF:0\|/', $line );
		$this->assertNotNull( json_decode( substr( Format::syslog( $doc ), strpos( Format::syslog( $doc ), '{' ) ) ) );
		$big = Format::syslog( Format::ecs( $this->event( $this->row( [ 'context' => wp_json_encode( [ 'x' => str_repeat( 'y', 15000 ) ] ) ] ) ) ) );
		$this->assertLessThan( 8300, strlen( $big ) );
		$this->assertStringContainsString( 'fingerprint', $big );
	}

	// Sending.

	public function test_webhook_is_signed_and_goes_out_in_order(): void {
		$t   = $this->webhook();
		$ids = [ $this->row(), $this->row(), $this->row() ];
		$r   = Sender::run( 10, $t['id'] );
		$this->assertSame( 3, $r['sent'] );
		$this->assertSame( $ids, $this->numbers() );
		$m = $this->sent[0];
		$this->assertSame( 'v1=' . hash_hmac( 'sha256', $m['headers']['X-Alastor-Id'] . '.' . $m['headers']['X-Alastor-Timestamp'] . '.' . $m['body'], 'a-secret-of-20-chars' ), $m['headers']['X-Alastor-Signature'] );
		$this->assertSame( 'alastor.log', json_decode( $m['body'], true )['kind'] );
		$this->assertSame( 0, Queue::waiting( $t['id'] ) );
		Sender::run( 10, $t['id'] );
		$this->assertCount( 1, $this->sent, 'nothing is sent twice' );
	}

	public function test_failure_waits_longer_each_time_and_tells_the_owner(): void {
		$t            = $this->webhook();
		$this->answer = static fn() => [ 503, 'down' ];
		$id           = $this->row();
		$waits        = [];
		for ( $i = 0; $i < 4; $i++ ) {
			Sender::run( 5, $t['id'], true );
			$waits[] = Targets::get( $t['id'] )['next_try'] - time();
		}
		$this->assertEqualsWithDelta( 60, $waits[0], 2 );
		$this->assertEqualsWithDelta( 120, $waits[1], 2 );
		$this->assertEqualsWithDelta( 900, $waits[3], 2 );
		$this->assertSame( 1, Audit::query( [ 'action' => 'logexport.failing', 'level' => 'critical' ] )['total'] );
		$n = count( $this->sent );
		Sender::run( 5, $t['id'] );
		$this->assertCount( $n, $this->sent, 'the pause is kept' );
		$this->answer = static fn() => [ 200, '' ];
		$this->sent   = [];
		Sender::run( 5, $t['id'], true );
		$this->assertSame( $id, $this->numbers()[0], 'the oldest entry goes first' );
		$this->assertSame( 0, Targets::get( $t['id'] )['fails'] );
		$this->assertSame( 1, Audit::query( [ 'action' => 'logexport.recovered' ] )['total'] );
	}

	public function test_retry_after_is_respected(): void {
		$t            = $this->webhook();
		$this->answer = static fn() => [ 429, '', [ 'retry-after' => '4000' ] ];
		$this->row();
		Sender::run( 5, $t['id'] );
		$this->assertEqualsWithDelta( 4000, Targets::get( $t['id'] )['next_try'] - time(), 2 );
	}

	public function test_one_refused_entry_does_not_hold_up_the_others(): void {
		$t            = $this->webhook();
		$ids          = [ $this->row(), $this->row( [ 'object' => 'POISON' ] ), $this->row(), $this->row() ];
		$this->answer = static fn( $r ) => str_contains( $r['body'], 'POISON' ) ? [ 400, 'no' ] : [ 200, '' ];
		for ( $i = 0; $i < 4; $i++ ) {
			Sender::run( 5, $t['id'], true );
		}
		$list = Queue::query( [ 'target_id' => $t['id'], 'state' => 'refused' ] );
		$this->assertSame( [ $ids[1] ], array_column( $list['items'], 'event_id' ) );
		$this->assertSame( 0, Queue::waiting( $t['id'] ) );
		$this->answer = static fn() => [ 200, '' ];
		$this->assertSame( 200, $this->call( 'POST', "/logexport/targets/{$t['id']}/retry" )->get_status() );
		$this->sent = [];
		Sender::run( 5, $t['id'], true );
		$this->assertSame( $ids[1], $this->numbers()[0] );
	}

	public function test_filters_choose_entries_but_never_hide_changes_of_the_copy(): void {
		$t    = $this->webhook( [ 'min_level' => 'warning', 'areas' => [ 'software' ] ] );
		$this->row();
		$want = $this->row( [ 'level' => 'warning' ] );
		$this->row( [ 'level' => 'critical', 'action' => 'content.deleted' ] );
		$own  = $this->row( [ 'action' => 'logexport.disabled' ] );
		Sender::run( 5, $t['id'] );
		$this->assertSame( [ $want, $own ], $this->numbers() );
	}

	public function test_an_entry_deleted_while_it_waited_is_reported(): void {
		global $wpdb;
		$t            = $this->webhook();
		$this->answer = static fn() => [ 503, '' ];
		$id           = $this->row();
		$this->row();
		Sender::run( 5, $t['id'] );
		$wpdb->delete( Db::table( 'events' ), [ 'id' => $id ] );
		$this->answer = static fn() => [ 200, '' ];
		$this->sent   = [];
		Sender::run( 5, $t['id'], true );
		$first = json_decode( $this->sent[0]['body'], true )['events'][0];
		$this->assertSame( 'log.entry_missing', $first['event']['action'] );
		$this->assertStringContainsString( (string) $id, $first['message'] );
	}

	public function test_an_emptied_log_is_reported_and_new_entries_still_go(): void {
		global $wpdb;
		$t = $this->webhook();
		$this->row();
		$this->row();
		Sender::run( 5, $t['id'] );
		$wpdb->query( 'TRUNCATE ' . Db::table( 'events' ) );
		$this->sent = [];
		Sender::run( 5, $t['id'] );
		$this->assertSame( [ 'log.entry_missing' ], $this->numbers() );
		$id = $this->row(); // Has a number that was used before.
		Sender::run( 5, $t['id'] );
		$this->assertSame( $id, $this->numbers()[1] );
	}

	public function test_the_queue_has_a_limit_and_the_rest_follows(): void {
		add_filter( 'alastor_log_export_max_waiting', static fn() => 100 );
		$t            = $this->webhook();
		$this->answer = static fn() => [ 503, '' ];
		for ( $i = 0; $i < 330; $i++ ) {
			$ids[] = $this->row();
		}
		Queue::fill( Targets::get( $t['id'] ), 250 );
		Queue::fill( Targets::get( $t['id'] ), 250 );
		$this->assertSame( 250, Queue::waiting( $t['id'] ) );
		$this->assertSame( 80, Queue::numbers( Targets::get( $t['id'] ) )['unread'] );
		$this->answer = static fn() => [ 200, '' ];
		Sender::run( 20, $t['id'], true );
		$this->assertSame( $ids, $this->numbers() );
	}

	public function test_a_page_view_only_makes_an_appointment(): void {
		$this->webhook();
		Audit::log( 'plugin.updated', 'Test', 'success' );
		$this->assertNotFalse( has_action( 'shutdown', [ Sender::class, 'after_request' ] ) );
		remove_action( 'shutdown', [ Sender::class, 'after_request' ], 1100 );
		$_SERVER['REQUEST_METHOD'] = 'GET';
		Sender::after_request();
		$this->assertSame( [], $this->sent );
		$this->assertNotFalse( wp_next_scheduled( Sender::SOON ) );
	}

	public function test_chat_services_get_their_own_form(): void {
		$bodies = [];
		foreach ( [ 'slack' => 'https://hooks.slack.com/services/T/B/x', 'discord' => 'https://discord.com/api/webhooks/1/x', 'teams' => 'https://x.webhook.office.com/y' ] as $type => $url ) {
			$t          = $this->place( $type, [ 'url' => $url ] );
			$this->sent = [];
			$this->row( [ 'object' => 'Thing <b>' ] );
			$this->assertSame( [], Sender::run( 5, $t['id'] )['errors'] );
			$bodies[ $type ] = $this->sent[0]['body'];
			Targets::disable( $t );
		}
		$this->assertArrayHasKey( 'blocks', json_decode( $bodies['slack'], true ) );
		$this->assertSame( [ 'parse' => [] ], json_decode( $bodies['discord'], true )['allowed_mentions'] );
		$this->assertSame( 'application/vnd.microsoft.card.adaptive', json_decode( $bodies['teams'], true )['attachments'][0]['contentType'] );
	}

	public function test_object_storage_gets_a_signed_file_with_a_checksum(): void {
		$t = $this->place( 'storage', [ 'endpoint' => 's3.eu-central-1.amazonaws.com', 'region' => 'eu-central-1', 'bucket' => 'my-log', 'prefix' => 'alastor', 'key' => 'AKIDEXAMPLE', 'secret' => 'secretsecretsecret' ] );
		$id = $this->row();
		Sender::run( 5, $t['id'] );
		$r = $this->sent[0];
		$this->assertSame( 'PUT', $r['method'] );
		$this->assertMatchesRegularExpression( "~^https://my-log\.s3\.eu-central-1\.amazonaws\.com/alastor/\d{4}/\d\d/\d\d/\d{6}-$id-$id-[0-9a-f]{8}\.ndjson$~", $r['url'] );
		$this->assertSame( base64_encode( md5( $r['body'], true ) ), $r['headers']['content-md5'] );
		$this->assertStringContainsString( 'content-md5', $r['headers']['authorization'] );
		$t = Targets::save( [ 'config' => [ 'path_style' => true ] ], $t );
		Targets::enable( $t, false );
		$this->row();
		$this->sent = [];
		Sender::run( 5, $t['id'] );
		$this->assertStringStartsWith( 'https://s3.eu-central-1.amazonaws.com/my-log/alastor/', $this->sent[0]['url'] );
	}

	// Syslog.

	/** @return array{0:string,1:string} Files with the certificate alone and with its key. */
	private function certificate( string $dir, string $name ): array {
		$conf = "$dir/openssl.cnf";
		file_put_contents( $conf, "[req]\ndistinguished_name=dn\n[dn]\n[ext]\nsubjectAltName=DNS:$name\nbasicConstraints=critical,CA:TRUE\n" );
		$o   = [ 'config' => $conf, 'digest_alg' => 'sha256', 'x509_extensions' => 'ext', 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ];
		$key = openssl_pkey_new( $o );
		if ( ! $key ) {
			$this->markTestSkipped( 'This PHP cannot make a key.' );
		}
		$x = openssl_csr_sign( openssl_csr_new( [ 'commonName' => $name ], $key, $o ), null, $key, 2, $o );
		openssl_x509_export( $x, $public );
		openssl_pkey_export( $key, $private, null, $o );
		file_put_contents( "$dir/server.pem", $public . $private );
		return [ $public, "$dir/server.pem" ];
	}

	public function test_syslog_over_tls_checks_the_certificate(): void {
		$dir = str_replace( '\\', '/', sys_get_temp_dir() ) . '/allog-' . getmypid();
		mkdir( $dir );
		[ $public, $pem ] = $this->certificate( $dir, 'localhost' );
		$server = proc_open( [ PHP_BINARY, dirname( __DIR__ ) . '/fixtures/tls-log-server.php', $pem, "$dir/got", "$dir/ready", '2' ], [ 1 => [ 'file', "$dir/err", 'w' ], 2 => [ 'file', "$dir/err", 'a' ] ], $pipes );
		try {
			for ( $i = 0; $i < 100 && ! is_file( "$dir/ready" ); $i++ ) {
				usleep( 100000 );
			}
			$port = (int) file_get_contents( "$dir/ready" );
			$this->row();
			$t = $this->place( 'syslog', [ 'host' => 'localhost', 'port' => $port ] );
			$r = Sender::test( $t );
			$this->assertTrue( is_wp_error( $r ), 'an unknown certificate is refused' );
			$this->assertStringContainsString( 'nothing was sent', $r->get_error_message() );
			$t = Targets::save( [ 'config' => [ 'ca' => $public ] ], $t );
			Targets::enable( $t, false );
			$this->row( [ 'object' => 'one' ] );
			$this->row( [ 'object' => 'two' ] );
			$out = Sender::run( 10, $t['id'] );
			$this->assertSame( [], $out['errors'] );
			for ( $i = 0; $i < 30 && ! str_contains( (string) @file_get_contents( "$dir/got" ), '"two"' ); $i++ ) {
				usleep( 100000 );
			}
			$got = (string) file_get_contents( "$dir/got" );
			foreach ( [ 'one', 'two' ] as $want ) {
				$this->assertSame( 1, preg_match( '/^(\d+) /', $got, $m ), 'each message has its length in front' );
				$line = substr( $got, strlen( $m[0] ), (int) $m[1] );
				$got  = substr( $got, strlen( $m[0] ) + (int) $m[1] );
				$this->assertSame( $want, json_decode( substr( $line, strpos( $line, '{' ) ), true )['alastor']['object'] );
			}
			$this->assertSame( '', $got );
		} finally {
			proc_terminate( $server );
			proc_close( $server );
			array_map( 'unlink', glob( "$dir/*" ) );
			rmdir( $dir );
		}
	}

	public function test_syslog_refuses_private_addresses_that_are_not_listed(): void {
		$r = Tls::send( [ 'host' => '127.0.0.1', 'port' => 6514 ], [ 'x' ] );
		$this->assertStringContainsString( 'ALASTOR_LOG_PRIVATE_HOSTS', $r->get_error_message() );
	}

	// Setting up.

	public function test_secrets_never_come_back_and_a_change_turns_the_copy_off(): void {
		$t    = $this->webhook( [ 'name' => 'My SIEM' ] );
		$show = (string) wp_json_encode( $this->call( 'GET', '/logexport' )->get_data() );
		$this->assertStringNotContainsString( 'a-secret-of', $show );
		$this->assertStringNotContainsString( 'example.org/in', $show );
		$this->assertStringContainsString( 'logs.example.org', $show );
		$this->assertStringNotContainsString( 'example.org', (string) $t['secret'] );
		$r = $this->call( 'POST', "/logexport/targets/{$t['id']}", [ 'name' => 'New name' ] )->get_data();
		$this->assertTrue( $r['enabled'], 'a new name changes nothing that is sent' );
		$r = $this->call( 'POST', "/logexport/targets/{$t['id']}", [ 'config' => [ 'url' => 'https://elsewhere.example.net/x' ] ] )->get_data();
		$this->assertFalse( $r['enabled'] );
		$last = end( $this->sent );
		$this->assertStringStartsWith( 'https://logs.example.org/in', $last['url'], 'the old place hears about it' );
		$this->assertStringContainsString( 'log.copy_stopped', $last['body'] );
	}

	public function test_wrong_input_is_refused(): void {
		foreach ( [
			[ 'type' => 'webhook', 'config' => [ 'url' => 'http://logs.example.org/' ] ],
			[ 'type' => 'webhook', 'config' => [ 'url' => 'https://127.0.0.1/' ] ],
			[ 'type' => 'webhook', 'config' => [ 'url' => 'https://logs.example.org/', 'secret' => 'short' ] ],
			[ 'type' => 'webhook', 'config' => [ 'url' => 'https://logs.example.org/' ] ],
			[ 'type' => 'slack', 'config' => [ 'url' => 'https://evil.example.org/services/x' ] ],
			[ 'type' => 'site', 'config' => [ 'code' => 'alastor-log:abc' ] ],
			[ 'type' => 'syslog', 'config' => [ 'host' => 'a b' ] ],
			[ 'type' => 'email', 'config' => [ 'to' => [ 'nobody' ] ] ],
			[ 'type' => 'hub', 'config' => [] ],
			[ 'type' => 'nothing' ],
		] as $body ) {
			$this->assertSame( 400, $this->call( 'POST', '/logexport/targets', $body )->get_status(), (string) wp_json_encode( $body ) );
		}
		$this->assertSame( [], Targets::all() );
		wp_set_current_user( 0 );
		$this->assertContains( $this->call( 'GET', '/logexport' )->get_status(), [ 401, 403 ] );
	}

	public function test_turning_on_needs_a_preview_and_shows_the_exact_text(): void {
		$id = $this->row();
		$t  = $this->place( 'webhook', [ 'url' => 'https://logs.example.org/in', 'secret' => 'a-secret-of-20-chars' ], [], false );
		$s  = $this->call( 'GET', "/logexport/targets/{$t['id']}/sample" )->get_data();
		$this->assertTrue( $s['real'] );
		$this->assertStringContainsString( '"id": ' . $id, $s['parts'][0]['text'] );
		$this->assertNotSame( 200, $this->call( 'POST', "/logexport/targets/{$t['id']}/enable", [ 'everything' => true ] )->get_status() );
		$p = $this->call( 'POST', "/logexport/targets/{$t['id']}/enable/preview", [ 'everything' => true ] )->get_data();
		$this->assertSame( 200, $this->call( 'POST', "/logexport/targets/{$t['id']}/enable", [ 'everything' => true, 'token' => $p['token'] ] )->get_status() );
		Sender::run( 5, $t['id'] );
		$this->assertSame( $id, $this->numbers()[0], 'starts with what is in the log' );
	}

	public function test_test_button_and_turning_off(): void {
		$t = $this->webhook();
		$this->assertSame( 200, $this->call( 'POST', "/logexport/targets/{$t['id']}/test" )->get_status() );
		$this->assertStringContainsString( 'log.test', $this->sent[0]['body'] );
		$this->answer = static fn() => [ 404, '' ];
		$bad          = $this->call( 'POST', "/logexport/targets/{$t['id']}/test" );
		$this->assertSame( 502, $bad->get_status() );
		$this->assertStringContainsString( 'does not exist', $bad->as_error()->get_error_message() );
		$this->answer = static fn() => [ 200, '' ];
		$this->sent   = [];
		$p = $this->call( 'POST', "/logexport/targets/{$t['id']}/disable/preview" )->get_data();
		$this->assertSame( 200, $this->call( 'POST', "/logexport/targets/{$t['id']}/disable", [ 'token' => $p['token'] ] )->get_status() );
		$this->assertStringContainsString( 'log.copy_stopped', end( $this->sent )['body'] );
		$this->assertStringContainsString( 'logexport.disabled', implode( '', array_column( $this->sent, 'body' ) ) );
		$this->assertFalse( Targets::any() );
	}

	public function test_new_wordpress_keys_keep_the_secrets_readable(): void {
		$t = $this->webhook();
		Targets::rekey( static fn( string $c ): ?string => Crypto::encrypt( strrev( (string) Crypto::decrypt( $c ) ) ) );
		$this->assertStringContainsString( strrev( 'a-secret-of-20-chars' ), (string) Crypto::decrypt( Targets::get( $t['id'] )['secret'] ) );
	}

	// Second site.

	public function test_second_site_stores_reads_back_and_finds_every_kind_of_change(): void {
		global $wpdb;
		[ $source, $t ] = $this->second_site( [ 'people' => 'full' ] );
		$ids            = [];
		for ( $i = 0; $i < 6; $i++ ) {
			$ids[] = $this->row( [ 'object' => "Plugin $i" ] );
		}
		Sender::run( 10, $t['id'] );
		$this->assertSame( [], Sender::run( 5, $t['id'] )['errors'] );
		$same = $this->compare( $t );
		$this->assertSame( 0, $same['differ'], $same['text'] );
		$this->assertGreaterThanOrEqual( 6, $same['same'] );

		$wpdb->update( Db::table( 'events' ), [ 'object' => 'Harmless', 'actor_label' => 'peter' ], [ 'id' => $ids[1] ] );
		$wpdb->delete( Db::table( 'events' ), [ 'id' => $ids[3] ] );
		$wpdb->delete( Db::table( 'export_inbox' ), [ 'event_id' => $ids[4] ] ); // The outside copy has no such entry, although it was sent.
		$r = $this->compare( $t );
		$this->assertSame( [ 1, 1, 1 ], [ $r['changed'], $r['missing'], $r['extra'] ], $r['text'] );
		$this->assertSame( $ids[1], $r['first']['id'] );
		$object = array_values( array_filter( $r['first']['fields'], static fn( $f ) => 'Object' === $f['label'] ) )[0];
		$this->assertSame( [ 'Plugin 1', 'Harmless' ], [ $object['copy'], $object['log'] ] );
		$f = Findings::query( [ 'module' => 'logexport', 'status' => 'open' ] );
		$this->assertSame( 1, $f['total'] );
		$this->assertSame( 'high', $f['items'][0]['severity'] );
	}

	public function test_a_changed_entry_that_is_sent_again_still_shows(): void {
		global $wpdb;
		[ $source, $t ] = $this->second_site();
		$id             = $this->row();
		Sender::run( 5, $t['id'] );
		$wpdb->update( Db::table( 'events' ), [ 'object' => 'Harmless' ], [ 'id' => $id ] );
		$wpdb->delete( Db::table( 'export_queue' ), [ 'event_id' => $id ] );
		$wpdb->update( Db::table( 'export_targets' ), [ 'read_to' => $id - 1, 'start_id' => $id - 1 ], [ 'id' => $t['id'] ] );
		Sender::run( 5, $t['id'] );
		$this->assertSame( 2, (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Db::table( 'export_inbox' ) . ' WHERE event_id = %d', $id ) ), 'both versions are kept' );
		$this->assertSame( 1, Audit::query( [ 'action' => 'logexport.second_version', 'level' => 'critical' ] )['total'] );
		$this->assertSame( 1, $this->compare( Targets::get( $t['id'] ) )['changed'] );
	}

	public function test_deleting_with_alastor_is_named_and_age_is_no_alarm(): void {
		[ $source, $t ] = $this->second_site();
		$this->row( [ 'created_at' => time() - 20 * DAY_IN_SECONDS ] );
		$old = $this->row( [ 'created_at' => time() - 100 * DAY_IN_SECONDS ] );
		$this->row();
		Sender::run( 5, $t['id'] );
		Alastor\General\Data::delete( 'events', 10 );
		$r = $this->compare( $t );
		$this->assertSame( [ 1, 1, 0 ], [ $r['removed'], $r['aged'], $r['differ'] ], $r['text'] );
		$this->assertSame( [ 'medium' ], array_column( Findings::query( [ 'module' => 'logexport' ] )['items'], 'severity' ) );
	}

	public function test_other_choices_do_not_make_old_entries_look_missing(): void {
		[ $source, $t ] = $this->second_site( [ 'min_level' => 'warning' ] );
		$this->row( [ 'created_at' => time() - 5000 ] );
		$this->row( [ 'created_at' => time() - 5000, 'level' => 'warning' ] );
		Sender::run( 5, $t['id'] );
		$t = Targets::save( [ 'min_level' => 'info' ], Targets::get( $t['id'] ) );
		Targets::enable( $t, false );
		$this->row();
		Sender::run( 5, $t['id'] );
		$r = $this->compare( $t );
		$this->assertSame( 0, $r['differ'], $r['text'] );
	}

	public function test_the_inbox_takes_only_signed_fresh_messages_and_never_deletes_for_room(): void {
		global $wpdb;
		[ $source, $t ] = $this->second_site();
		$key            = $t['config']['key'];
		$body           = '{"version":1,"count":0,"data":""}';
		$post           = function ( array $h ) use ( $key, $body ): int {
			$q = new WP_REST_Request( 'POST', '/alastor/v1/log-inbox/' . $key );
			array_walk( $h, static fn( $v, $k ) => $q->set_header( $k, $v ) );
			$q->set_body( $body );
			return rest_do_request( $q )->get_status();
		};
		$secret = Targets::secrets( $t )['secret'];
		$old    = (string) ( time() - 900 );
		$this->assertSame( 401, $post( [] ) );
		$this->assertSame( 401, $post( [ 'X-Alastor-Id' => 'a', 'X-Alastor-Timestamp' => $old, 'X-Alastor-Signature' => Alastor\Notifications\Channels::sign( $secret, 'a', $old, $body ) ] ) );
		Settings::update( 'logexport', [ 'inbox_max' => 1000 ] );
		$wpdb->query( 'INSERT INTO ' . Db::table( 'export_inbox' ) . " (source_id, event_id, fingerprint) VALUES " . implode( ',', array_map( static fn( $n ) => "($source," . ( 900000 + $n ) . ",$n)", range( 1, 1000 ) ) ) );
		$this->row();
		$r = Sender::run( 5, $t['id'] );
		Settings::reset( 'logexport' );
		$this->assertStringContainsString( 'no room', $r['errors'][ $t['id'] ] );
		$this->assertSame( 1, Audit::query( [ 'action' => 'logexport.full', 'level' => 'critical' ] )['total'] );
		$this->assertSame( 1000, (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Db::table( 'export_inbox' ) ) );
	}

	public function test_a_site_that_goes_quiet_is_reported_once(): void {
		global $wpdb;
		$id = Inbox::add( 'Quiet' )['id'];
		Inbox::watch();
		$this->assertSame( 0, Audit::query( [ 'action' => 'logexport.silent' ] )['total'], 'never connected is not silent' );
		$wpdb->update( Db::table( 'export_sources' ), [ 'last_at' => time() - 3 * DAY_IN_SECONDS ], [ 'id' => $id ] );
		Inbox::watch();
		Inbox::watch();
		$this->assertSame( 1, Audit::query( [ 'action' => 'logexport.silent', 'level' => 'critical' ] )['total'] );
	}

	public function test_a_hub_gets_the_copy_only_while_it_is_the_same_hub(): void {
		$got = [];
		$hub = [ 'id' => 'hub-1', 'label' => 'My hub', 'send' => static function ( array $d ) use ( &$got ) {
			$got = array_merge( $got, $d );
			return true;
		} ];
		add_filter( 'alastor_log_sink', $sink = static function () use ( &$hub ) {
			return $hub;
		} );
		$t = $this->place( 'hub', [] );
		$this->row();
		$this->assertSame( 1, Sender::run( 5, $t['id'] )['sent'] );
		$this->assertCount( 1, $got );
		$hub['id'] = 'hub-2';
		$this->row();
		$this->assertStringContainsString( 'another hub', Sender::run( 5, $t['id'] )['errors'][ $t['id'] ] );
		$this->assertCount( 1, $got );
		remove_filter( 'alastor_log_sink', $sink );
	}

	// Seal by email.

	public function test_daily_seal_by_email_proves_later_changes(): void {
		global $wpdb;
		$t    = $this->place( 'email', [ 'to' => [ 'owner@example.org' ] ] );
		$noon = ( new DateTimeImmutable( 'yesterday noon', wp_timezone() ) )->getTimestamp();
		$ids  = [ $this->row( [ 'created_at' => $noon ] ), $this->row( [ 'created_at' => $noon + 5 ] ) ];
		Chain::seal();
		$this->assertSame( 0, Sender::run( 5, $t['id'] )['sent'], 'nothing for a day before it was on' );
		Targets::set( $t['id'], [ 'started_at' => $noon ] );
		$this->assertSame( 1, Sender::run( 5, $t['id'] )['sent'] );
		$this->assertSame( 0, Sender::run( 5, $t['id'] )['sent'], 'one mail for a day' );
		$mail = end( $GLOBALS['alastor_test_mail'] );
		$this->assertSame( [ 'owner@example.org' ], $mail['to'] );
		$this->assertStringContainsString( 'ALASTOR-SEAL/1', $mail['message'] );
		$this->assertStringNotContainsString( 'maria', $mail['message'] );
		// A mail program breaks lines and quotes them.
		$quoted = '> ' . wordwrap( $mail['message'], 70, "\n> " );
		$ok     = Module::compare_text( $quoted );
		$this->assertSame( [ 'same' ], array_column( $ok['seals'], 'state' ) );
		$this->assertStringNotContainsString( 'end of the chain is another', $ok['seals'][0]['text'] );
		$file = Seal::file( Seal::days( wp_date( 'Ymd', $noon ), wp_date( 'Ymd', $noon ) ), 'list', 'masked' );
		$wpdb->update( Db::table( 'events' ), [ 'object' => 'x' ], [ 'id' => $ids[1] ] );
		$bad = Module::compare_text( $quoted );
		$this->assertSame( [ 'differs' ], array_column( $bad['seals'], 'state' ) );
		$this->assertSame( 1, $bad['differ'] );
		$this->assertSame( $ids[1], Module::compare_text( $file )['entries']['first']['id'], 'the attachment names the entry' );
	}

	public function test_missed_days_are_covered_by_one_seal(): void {
		$t = $this->webhook();
		Targets::set( $t['id'], [ 'started_at' => time() - 5 * DAY_IN_SECONDS, 'sealed_to' => (int) wp_date( 'Ymd', time() - 4 * DAY_IN_SECONDS ) ] );
		Sender::run( 5, $t['id'] );
		$d = json_decode( $this->sent[0]['body'], true )['events'][0];
		$this->assertSame( 'log.summary', $d['event']['action'] );
		$this->assertSame( wp_date( 'Y-m-d', time() - 3 * DAY_IN_SECONDS ), $d['alastor']['details']['since'] );
		$this->assertSame( wp_date( 'Y-m-d', time() - DAY_IN_SECONDS ), $d['alastor']['details']['day'] );
		$this->sent = [];
		Sender::run( 5, $t['id'] );
		$this->assertSame( [], $this->sent );
	}

	public function test_turning_the_mail_off_is_mailed(): void {
		$t = $this->place( 'email', [ 'to' => [ 'owner@example.org' ] ] );
		$p = $this->call( 'POST', "/logexport/targets/{$t['id']}/disable/preview" )->get_data();
		$this->call( 'POST', "/logexport/targets/{$t['id']}/disable", [ 'token' => $p['token'] ] );
		$this->assertStringContainsString( 'turned off', end( $GLOBALS['alastor_test_mail'] )['subject'] );
	}

	// Compare a file.

	public function test_every_format_can_be_compared(): void {
		global $wpdb;
		$ids = [ $this->row( [ 'created_at' => time() - 2000 ] ), $this->row( [ 'created_at' => time() - 1000 ] ), $this->row( [ 'created_at' => time() - 100 ] ) ];
		Chain::seal();
		$docs = array_map( fn( $id ) => Format::ecs( $this->event( $id ) ), $ids );
		$t    = fn( $type, $format ) => [ 'type' => $type, 'config' => [ 'format' => $format ] ];
		$seal = Seal::today();
		$all  = [
			'json'    => Sender::body( $t( 'webhook', 'json' ), $docs ),
			'ndjson'  => Sender::body( $t( 'webhook', 'ndjson' ), $docs ),
			'cef'     => Sender::body( $t( 'webhook', 'cef' ), $docs ),
			'syslog'  => Sender::body( $t( 'syslog', 'json' ), $docs ),
			'syscef'  => Sender::body( $t( 'syslog', 'cef' ), $docs ),
			'elastic' => (string) wp_json_encode( [ 'hits' => [ 'hits' => array_map( static fn( $d ) => [ '_source' => $d ], $docs ) ] ] ),
			'wrapped' => (string) wp_json_encode( array_map( static fn( $d ) => [ 'event' => [ 'original' => Format::syslog( $d ) ] ], $docs ) ),
			'mail'    => Seal::file( [ 'day' => 'now', 'from' => $from = time() - 3000, 'to' => $to = time() - 50 ] + Seal::between( $from, $to ), 'entries', 'masked' ),
		];
		foreach ( $all as $name => $text ) {
			$r = Module::compare_text( $text );
			$this->assertIsArray( $r, $name );
			$this->assertSame( [ 3, 0 ], [ $r['entries']['same'], $r['differ'] ], $name . ': ' . $r['entries']['text'] );
			$this->assertSame( 0, $r['entries']['resealed'], $name );
		}
		$wpdb->update( Db::table( 'events' ), [ 'level' => 'critical' ], [ 'id' => $ids[1] ] );
		foreach ( $all as $name => $text ) {
			$r = Module::compare_text( $text );
			$this->assertSame( $ids[1], $r['entries']['first']['id'], $name );
			$this->assertSame( 1, $r['entries']['changed'], $name );
		}
		$this->assertTrue( is_wp_error( Module::compare_text( 'hello' ) ) );
		$this->assertTrue( is_wp_error( Module::compare_text( str_replace( 'site=' . Format::host(), 'site=other.example', Seal::line( $seal ) ) ) ) );
	}

	public function test_seal_file_download_and_privacy_rows(): void {
		$this->row();
		$this->webhook( [ 'people' => 'full' ] );
		$file = $this->call( 'GET', '/logexport/seal' );
		$this->assertSame( 200, $file->get_status() );
		$rows = ( new Module() )->privacy();
		$this->assertSame( [ false, true ], array_column( $rows, 'leaves_site' ) );
		$this->assertStringContainsString( 'user names', $rows[1]['data'] );
		$this->assertContains( 'logs.example.org', array_column( Http::hosts(), 'host' ) );
	}

	public function test_overview_names_a_broken_copy(): void {
		$m = new Module();
		$this->assertSame( 'unknown', $m->overview()['state']['level'] );
		$t = $this->webhook();
		$this->row();
		Sender::run( 5, $t['id'] );
		$this->assertSame( 'ok', $m->overview()['state']['level'] );
		Targets::set( $t['id'], [ 'fails' => 3, 'last_error' => 'x' ] );
		$this->assertSame( 'problem', $m->overview()['state']['level'] );
	}
}
