<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Audit, Db, Http, Notifier, Settings};
use Alastor\Notifications\{Channels, Log};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

final class NotificationsTest extends TestCase {

	use OwnTables;

	private static mixed $settings;
	private array $sent = [];
	private int $status = 200;
	private string $body = 'ok';
	private $mock;

	public static function setUpBeforeClass(): void {
		self::own_tables_on();
		self::$settings = get_option( 'alastor_settings' );
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
	}

	public static function tearDownAfterClass(): void {
		update_option( 'alastor_settings', self::$settings );
		global $wpdb;
		$wpdb->query( 'DELETE FROM ' . Db::table( 'deliveries' ) . " WHERE subject LIKE 'JT %' OR subject LIKE 'Test message from ALASTOR%'" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE action LIKE 'notification.%' AND object IN ('slack','webhook','telegram','discord','teams')" );
		self::own_tables_off();
	}

	protected function setUp(): void {
		Http::$resolver = static fn() => [ '93.184.216.34' ];
		$this->mock     = function ( $pre, $args, $url ) {
			$this->sent[] = [ 'url' => $url ] + $args;
			return [ 'response' => [ 'code' => $this->status, 'message' => '' ], 'body' => $this->body, 'headers' => [], 'cookies' => [], 'filename' => null ];
		};
		add_filter( 'pre_http_request', $this->mock, 10, 3 );
		$this->sent = [];
	}

	protected function tearDown(): void {
		remove_filter( 'pre_http_request', $this->mock, 10 );
		Http::$resolver = null;
		wp_clear_scheduled_hook( Log::RETRY );
	}

	private function message( array $more = [] ): array {
		return $more + [ 'kind' => 'alert', 'subject' => 'JT <!channel> & more', 'intro' => 'Intro @everyone', 'link' => 'https://example.org/a#/x', 'site' => 'example.org', 'items' => [
			[ 'title' => '<b>Bad</b> file', 'detail' => 'wp-content/x.php', 'severity' => 'high', 'time' => 1766000000, 'link' => 'https://example.org/a#/findings/1' ],
			[ 'title' => 'Small thing', 'detail' => 'y', 'severity' => 'low', 'time' => 1766000000, 'link' => 'https://example.org/a#/findings/2' ],
		] ];
	}

	public function test_addresses_are_checked_and_stored_encrypted(): void {
		foreach ( [ [ 'slack_url' => 'https://evil.example/services/x' ], [ 'webhook_url' => 'http://example.org/x' ], [ 'webhook_url' => 'https://127.0.0.1/x' ], [ 'teams_url' => 'https://api.powerplatform.com.evil.example/x' ], [ 'telegram_token' => 'abc' ], [ 'telegram_chat' => 'a b' ] ] as $bad ) {
			try {
				Settings::update( 'channels', $bad );
				$this->fail( 'accepted ' . wp_json_encode( $bad ) );
			} catch ( InvalidArgumentException $e ) {
				$this->assertNotSame( '', $e->getMessage() );
			}
		}
		Settings::update( 'channels', [ 'slack_url' => 'https://hooks.slack.com/services/T0/B0/abc', 'slack_enabled' => true ] );
		$this->assertStringNotContainsString( 'hooks.slack.com', (string) wp_json_encode( get_option( 'alastor_settings' )['channels']['slack_url'] ) );
		$this->assertSame( [ 'set' => true ], Settings::visible( 'channels' )['slack_url'] );
		$this->assertTrue( Channels::ready( 'slack' ) );
		// Saving something else keeps the secret.
		Settings::update( 'channels', [ 'slack_min' => 'high' ] );
		$this->assertSame( 'https://hooks.slack.com/services/T0/B0/abc', Settings::secret( 'channels.slack_url' ) );
		$this->assertContains( 'hooks.slack.com', array_column( Http::hosts(), 'host' ) );
	}

	public function test_the_webhook_address_is_a_secret(): void {
		$url = 'https://hooks.example.org/hooks/catch/123/abc';
		$all = (array) get_option( 'alastor_settings', [] );
		$all['channels']['webhook_url'] = $url; // As an earlier version stored it.
		update_option( 'alastor_settings', $all );
		Settings::seal( 'channels', ( new \Alastor\Notifications\Module() )->secrets() );
		$this->assertStringNotContainsString( 'hooks.example.org', (string) wp_json_encode( get_option( 'alastor_settings' )['channels'], JSON_UNESCAPED_SLASHES ) );
		$this->assertSame( $url, Settings::secret( 'channels.webhook_url' ) );
		$this->assertSame( [ 'set' => true ], Settings::visible( 'channels' )['webhook_url'] );
		$this->assertSame( $url, Channels::request( 'webhook', $this->message() )['url'] );
		Settings::update( 'channels', [ 'webhook_min' => 'high' ] );
		$this->assertSame( $url, Settings::secret( 'channels.webhook_url' ), 'Saving something else keeps it.' );
		$file = \Alastor\General\Module::export_data();
		$this->assertContains( 'channels.webhook_url', $file['left_out'] );
		$this->assertStringNotContainsString( 'hooks.example.org', (string) wp_json_encode( $file, JSON_UNESCAPED_SLASHES ) );
		Channels::allow_hosts();
		$this->assertContains( 'hooks.example.org', array_column( Http::hosts(), 'host' ) );
	}

	public function test_bodies_are_escaped(): void {
		$slack = wp_json_encode( Channels::slack_body( $this->message() )['blocks'][1] ) . Channels::slack_body( $this->message() )['text'];
		$this->assertStringNotContainsString( '<!channel>', $slack );
		$this->assertSame( [ 'parse' => [] ], Channels::discord_body( $this->message() )['allowed_mentions'] );
		$this->assertStringContainsString( '&lt;b&gt;Bad', Channels::telegram_body( $this->message(), '1' )['text'] );
		$this->assertSame( 'AdaptiveCard', Channels::teams_body( $this->message() )['attachments'][0]['content']['type'] );
		$many          = $this->message();
		$many['items'] = array_fill( 0, 400, [ 'title' => str_repeat( 't', 300 ), 'detail' => str_repeat( 'd', 900 ), 'severity' => 'high', 'time' => 1, 'link' => 'https://example.org' ] );
		$this->assertLessThan( 4096, mb_strlen( Channels::telegram_body( $many, '1' )['text'] ) );
		$this->assertLessThanOrEqual( 50, count( Channels::slack_body( $many )['blocks'] ) );
		$d = Channels::discord_body( $many )['embeds'][0];
		$this->assertLessThan( 6000, mb_strlen( $d['title'] . $d['description'] . implode( '', array_map( static fn( $f ) => $f['name'] . $f['value'], $d['fields'] ) ) ) );
	}

	public function test_rules_signature_and_log(): void {
		Settings::update( 'channels', [ 'webhook_url' => 'https://example.org/hook', 'webhook_enabled' => true, 'webhook_secret' => 'topsecret', 'webhook_min' => 'high' ] );
		Channels::allow_hosts();
		$this->assertTrue( Channels::deliver( 'webhook', $this->message() ) );
		$r = $this->sent[0];
		$this->assertSame( 'https://example.org/hook', $r['url'] );
		$this->assertCount( 1, json_decode( $r['body'], true )['items'], 'the low finding is below the rule' );
		$h = $r['headers'];
		$this->assertSame( 'v1=' . hash_hmac( 'sha256', $h['X-Alastor-Id'] . '.' . $h['X-Alastor-Timestamp'] . '.' . $r['body'], 'topsecret' ), $h['X-Alastor-Signature'] );

		Settings::update( 'channels', [ 'webhook_min' => 'critical' ] );
		$this->assertSame( 'skipped', Channels::deliver( 'webhook', $this->message() ) );
		$this->assertCount( 1, $this->sent, 'nothing is sent when no item passes the rule' );
		$this->assertSame( 'skipped', Log::query( [ 'channel' => 'webhook' ] )['items'][0]['state'] );
		$this->assertSame( 'skipped', Channels::deliver( 'webhook', $this->message( [ 'kind' => 'digest' ] ) ) );
		$this->assertCount( 1, $this->sent );
	}

	public function test_failure_waits_and_retries_then_drops_the_content(): void {
		global $wpdb;
		Settings::update( 'channels', [ 'slack_url' => 'https://hooks.slack.com/services/T0/B0/abc', 'slack_enabled' => true, 'slack_min' => 'info' ] );
		Channels::allow_hosts();
		$this->status = 503;
		$this->assertInstanceOf( WP_Error::class, Channels::deliver( 'slack', $this->message() ) );
		$row = Log::query( [ 'channel' => 'slack' ] )['items'][0];
		$this->assertSame( 'waiting', $row['state'] );
		$this->assertGreaterThan( time() + 200, $row['next_try'] );
		$this->assertNotFalse( wp_next_scheduled( Log::RETRY ) );
		$this->assertStringNotContainsString( 'Bad', (string) $wpdb->get_var( 'SELECT payload FROM ' . Db::table( 'deliveries' ) . ' WHERE id = ' . $row['id'] ) );
		$this->status = 200;
		$this->assertTrue( Log::retry( $row['id'] )['ok'] );
		$row = Log::query( [ 'channel' => 'slack' ] )['items'][0];
		$this->assertSame( [ 'accepted', 2, false ], [ $row['state'], $row['attempts'], $row['can_retry'] ] );

		$this->status = 404; // A dead address is not tried again by itself.
		Channels::deliver( 'slack', $this->message() );
		$row = Log::query( [ 'channel' => 'slack' ] )['items'][0];
		$this->assertSame( [ 'failed', 404, true ], [ $row['state'], $row['http_status'], $row['can_retry'] ] );
		$this->assertGreaterThan( 0, Log::failed_since( time() - 60 ) );
	}

	public function test_telegram_answer_and_test_button(): void {
		Settings::update( 'channels', [ 'telegram_token' => '123456789:' . str_repeat( 'A', 35 ), 'telegram_chat' => '-1001234', 'telegram_enabled' => true ] );
		Channels::allow_hosts();
		$this->body = '{"ok":false}';
		$this->assertInstanceOf( WP_Error::class, Notifier::test( 'telegram' ) );
		$this->body = '{"ok":true}';
		$this->assertTrue( Notifier::test( 'telegram' ) );
		$log = wp_json_encode( Audit::query( [ 'action' => 'notification.*', 'per_page' => 20 ] ) ) . wp_json_encode( Log::query( [] ) );
		$this->assertStringNotContainsString( 'AAAAAAAA', $log );
	}
}
