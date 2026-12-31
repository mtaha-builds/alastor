<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\Db;
use Alastor\Core\Settings;
use Alastor\Spam\Allowed;
use Alastor\Spam\Form;
use Alastor\Spam\Log;
use Alastor\Spam\Module;
use Alastor\Spam\Score;
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/NewKeys.php';

/** The spam check for comments and registrations. */
final class SpamTest extends TestCase {

	use NewKeys;

	private const TEXT = 'We sell many wonderful garden chairs to every happy customer in the world';

	/** Options of WordPress for one test, answered by a filter. */
	private array $options  = [];
	private array $server   = [];
	/** Settings of this area as this process saved them: other runs on the same site must not change them. */
	private ?array $own      = null;
	private int $post       = 0;
	private int $admin      = 0;

	protected function setUp(): void {
		global $wpdb;
		\Alastor\Core\Crypto::hmac( 'x', 'spam-text' ); // Creates the key of the site, if it has none, before the transaction.
		$this->options = [ 'disallowed_keys' => '', 'comment_moderation' => '0', 'comment_previously_approved' => '0' ];
		foreach ( array_keys( $this->options ) as $name ) {
			add_filter( 'pre_option_' . $name, [ $this, 'option' ], 10, 2 );
		}
		// Taken back in tearDown(): a test that is stopped half-way leaves nothing on the site.
		$wpdb->query( 'START TRANSACTION' );
		$this->server = $_SERVER;
		$_SERVER['REMOTE_ADDR'] = '203.0.113.50';
		$_POST = [];
		$this->clear();
		$this->post  = wp_insert_post( [ 'post_title' => 'Spam test', 'post_status' => 'publish', 'comment_status' => 'open' ] );
		$this->admin = wp_insert_user( [ 'user_login' => 'spam_' . wp_generate_password( 6, false ), 'user_pass' => 'pw-spam-test-1', 'user_email' => wp_generate_password( 6, false ) . '@example.org', 'role' => 'administrator' ] );
		wp_set_current_user( 0 );
		add_filter( 'wp_is_comment_flood', '__return_false', 99 );
		add_filter( 'option_' . Settings::OPTION, [ $this, 'own' ] );
		add_filter( 'default_option_' . Settings::OPTION, [ $this, 'own' ] ); // A new site has no saved settings yet.
		add_filter( 'pre_update_option_' . Settings::OPTION, [ $this, 'keep' ], 10, 2 );
		$this->mode( 'on' );
	}

	public function option( mixed $value, string $name ): mixed {
		return $this->options[ $name ];
	}

	public function own( mixed $all ): mixed {
		return null === $this->own ? $all : [ 'spam' => $this->own ] + ( is_array( $all ) ? $all : [] );
	}

	/** Keeps the new settings in this process; returning the old value stops the write. */
	public function keep( mixed $new, mixed $old ): mixed {
		$this->own = $new['spam'] ?? null;
		return $old;
	}

	protected function tearDown(): void {
		remove_filter( 'option_' . Settings::OPTION, [ $this, 'own' ] );
		remove_filter( 'default_option_' . Settings::OPTION, [ $this, 'own' ] );
		remove_filter( 'pre_update_option_' . Settings::OPTION, [ $this, 'keep' ] );
		global $wpdb;
		remove_filter( 'wp_is_comment_flood', '__return_false', 99 );
		wp_set_current_user( 0 );
		$wpdb->query( 'ROLLBACK' );
		wp_cache_flush();
		foreach ( array_keys( $this->options ) as $name ) {
			remove_filter( 'pre_option_' . $name, [ $this, 'option' ] );
		}
		$_SERVER = $this->server;
		$_POST   = [];
	}

	private function clear(): void {
		global $wpdb;
		foreach ( [ 'spam_log', 'spam_texts', 'spam_allowed' ] as $table ) {
			$wpdb->query( 'DELETE FROM ' . Db::table( $table ) ); // phpcs:ignore
		}
	}

	private function mode( string $mode ): void {
		Settings::update( 'spam', [ 'mode' => $mode ] );
	}

	/** Sends a comment like the form does. $age is the age of the page in seconds, null for no stamp. */
	private function send( string $text, ?int $age = 60, array $more = [], array $post = [] ): WP_Comment {
		$_POST = [ 'comment_post_ID' => (string) $this->post, Form::TRAP => '' ] + ( null === $age ? [] : [ Form::TIME => Form::stamp( 'comment-' . $this->post, time() - $age ) ] );
		$_POST = $post + $_POST;
		$id    = wp_new_comment( wp_slash( $more + [ 'comment_post_ID' => $this->post, 'comment_author' => 'Anna', 'comment_author_email' => 'anna@example.org', 'comment_author_url' => '', 'comment_content' => $text, 'comment_type' => 'comment', 'comment_parent' => 0, 'user_id' => 0 ] ), true );
		$this->assertIsInt( $id );
		return get_comment( $id );
	}

	private function ids( WP_Comment $c ): array {
		return array_column( Log::of_comment( (int) $c->comment_ID )['reasons'] ?? [], 'id' );
	}

	private function rest( string $method, string $path, array $body = [] ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		'GET' === $method ? $q->set_query_params( $body ) : $q->set_body_params( $body );
		return rest_ensure_response( rest_do_request( $q ) );
	}

	private function confirm( string $path ): WP_REST_Response {
		$p = $this->rest( 'POST', $path . '/preview' );
		$this->assertSame( 200, $p->get_status(), (string) wp_json_encode( $p->get_data() ) );
		return $this->rest( 'POST', $path, [ 'token' => $p->get_data()['token'] ] );
	}

	public function test_a_normal_comment_passes_and_leaves_no_entry(): void {
		$c = $this->send( 'Thank you, this helped me with https://example.net/page a lot.' );
		$this->assertSame( '1', $c->comment_approved );
		$this->assertNull( Log::of_comment( (int) $c->comment_ID ) );
	}

	public function test_a_cached_form_keeps_working(): void {
		$this->assertSame( '1', $this->send( 'A comment from a page that was cached for weeks.', 40 * DAY_IN_SECONDS )->comment_approved );
		$this->assertSame( '1', $this->send( 'Older than the limit, but alone that is no reason.', 200 * DAY_IN_SECONDS )->comment_approved );
		$this->assertSame( '1', $this->send( 'A page made before ALASTOR was installed has no stamp.', null )->comment_approved );
	}

	public function test_hidden_field_and_speed_hold_and_together_are_spam(): void {
		$trap = $this->send( 'Filled the hidden field.', 60, [], [ Form::TRAP => 'x' ] );
		$fast = $this->send( 'Sent at once.', 0 );
		$both = $this->send( 'Both of these.', 0, [], [ Form::TRAP => 'x' ] );
		$this->assertSame( [ '0', '0', 'spam' ], [ $trap->comment_approved, $fast->comment_approved, $both->comment_approved ] );
		$this->assertSame( [ 'trap', 'fast' ], $this->ids( $both ) );
		$this->assertStringContainsString( 'people cannot see', Log::of_comment( (int) $trap->comment_ID )['reasons'][0]['text'] );
	}

	public function test_a_changed_or_foreign_stamp_is_recognised(): void {
		$other = Form::stamp( 'comment-999999', time() - 60 );
		$this->assertSame( 'invalid', Form::read( [ Form::TIME => $other ], 'comment-1' )['time'] );
		$this->assertSame( 'invalid', Form::read( [ Form::TIME => [ 'x' ] ], 'comment-1' )['time'] );
		$this->assertTrue( Form::read( [ Form::TRAP => [ 'x' ] ], 'comment-1' )['trap'] );
		$this->assertSame( 'ok', Form::read( [ Form::TIME => Form::stamp( 'a', time() + 20 ) ], 'a' )['time'] );
	}

	public function test_links_are_counted_once_and_own_links_not(): void {
		$this->assertSame( 1, Score::links( '<a href="https://a.example/x">https://a.example/x</a> ' . home_url( '/page' ) )['count'] );
		$this->assertSame( 3, Score::links( 'http://a.example www.b.example //c.example/1' )['count'] );
		$this->assertTrue( Score::links( '[url=http://a.example]x[/url]' )['forum'] );
		$this->assertTrue( Score::links( 'http://198.51.100.7/x' )['number'] );
		$c = $this->send( 'http://a.example http://b.example http://c.example [url=http://d.example]x[/url]' );
		$this->assertSame( '0', $c->comment_approved );
	}

	public function test_repeated_text_is_recognised_with_other_links_and_numbers(): void {
		$this->assertSame( '1', $this->send( self::TEXT . ' http://a.example 1' )->comment_approved );
		$this->assertSame( '1', $this->send( self::TEXT . ' 2', 60, [ 'comment_author_email' => 'b@example.org' ] )->comment_approved );
		$third = $this->send( strtoupper( self::TEXT ) . ' http://z.example 3', 60, [ 'comment_author_email' => 'c@example.org' ] );
		$this->assertSame( '0', $third->comment_approved );
		$this->assertContains( 'repeated', $this->ids( $third ) );
		$this->assertSame( '', Score::plain( 'Thanks a lot!' ) );
	}

	public function test_disposable_domains_and_their_subdomains(): void {
		$this->assertSame( 'mailinator.com', Score::disposable( 'x@a.b.Mailinator.com' ) );
		$this->assertSame( '', Score::disposable( 'x@notmailinator.com' ) );
		$this->assertSame( '', Score::disposable( 'x' ) );
	}

	public function test_the_list_of_wordpress_is_respected_and_explained(): void {
		$this->options['disallowed_keys'] = 'gardenchairs';
		$c = $this->send( 'Buy gardenchairs' );
		$this->assertContains( $c->comment_approved, [ 'trash', 'spam' ] );
		$this->assertSame( 'wordpress', Log::of_comment( (int) $c->comment_ID )['verdict'] );
		$this->assertContains( 'listed', $this->ids( $c ) );
	}

	public function test_a_firewall_ban_counts(): void {
		$_SERVER['REMOTE_ADDR'] = '9.9.9.9';
		$this->assertTrue( \Alastor\Firewall\Bans::add( '9.9.9.9', 'test', 600 ) );
		try {
			$c = $this->send( 'A comment from a banned address.' );
			$this->assertSame( '0', $c->comment_approved );
			$this->assertContains( 'banned', $this->ids( $c ) );
		} finally {
			\Alastor\Firewall\Bans::lift( '9.9.9.9' );
		}
	}

	public function test_signed_in_users_and_known_people_pass(): void {
		wp_set_current_user( $this->admin );
		$this->assertSame( '1', $this->send( 'Quick.', 0, [ 'user_id' => $this->admin ] )->comment_approved );
		wp_set_current_user( 0 );
		$first = $this->send( 'My first comment here.' );
		$this->assertSame( '0', $this->send( 'A minute later, sent at once.', 0 )->comment_approved, 'A new approved comment is not enough' );
		wp_update_comment( [ 'comment_ID' => $first->comment_ID, 'comment_date' => '2020-01-01 10:00:00', 'comment_date_gmt' => '2020-01-01 10:00:00' ] );
		$this->assertSame( '1', $this->send( 'Known now, sent at once.', 0 )->comment_approved );
		$this->assertSame( '0', $this->send( 'Another name with the same address.', 0, [ 'comment_author' => 'Bob' ] )->comment_approved );
	}

	public function test_watching_records_and_changes_nothing(): void {
		$this->mode( 'watch' );
		$c = $this->send( 'Watched.', 0, [], [ Form::TRAP => 'x' ] );
		$this->assertSame( '1', $c->comment_approved );
		$entry = Log::of_comment( (int) $c->comment_ID );
		$this->assertSame( [ 'spam', false ], [ $entry['verdict'], $entry['acted'] ] );
		$this->mode( 'off' );
		$this->assertNull( Log::of_comment( (int) $this->send( 'Off.', 0 )->comment_ID ) );
		ob_start();
		do_action( 'comment_form', $this->post );
		do_action( 'register_form' );
		$this->assertStringNotContainsString( Form::TIME, (string) ob_get_clean() );
	}

	public function test_a_stricter_decision_of_wordpress_stays(): void {
		$this->assertSame( 'spam', \Alastor\Spam\Check::comment( 'spam', [ 'comment_post_ID' => $this->post, 'comment_content' => 'x' ] ) );
		$this->assertSame( 0, \Alastor\Spam\Check::comment( 0, [ 'comment_post_ID' => $this->post, 'comment_content' => 'x' ] ) );
		$error = new WP_Error( 'x', 'x' );
		$this->assertSame( $error, \Alastor\Spam\Check::comment( $error, [] ) );
	}

	public function test_reviews_and_pingbacks(): void {
		$r = $this->send( 'Good chair.', 0, [ 'comment_type' => 'review' ] );
		$this->assertSame( 'review', Log::of_comment( (int) $r->comment_ID )['kind'] );
		$_POST = [];
		$id    = wp_new_comment( [ 'comment_post_ID' => $this->post, 'comment_author' => 'Blog', 'comment_author_url' => 'https://blog.example/', 'comment_author_email' => '', 'comment_content' => 'links here https://blog.example/', 'comment_type' => 'pingback', 'comment_parent' => 0 ], true );
		$this->assertSame( '1', get_comment( $id )->comment_approved );
	}

	public function test_comments_through_the_rest_api(): void {
		add_filter( 'rest_allow_anonymous_comments', '__return_true' );
		$q = new WP_REST_Request( 'POST', '/wp/v2/comments' );
		$q->set_body_params( [ 'post' => $this->post, 'author_name' => 'http://x.example', 'author_email' => 'x@mailinator.com', 'content' => 'Look here' ] );
		$a = rest_do_request( $q );
		remove_filter( 'rest_allow_anonymous_comments', '__return_true' );
		$this->assertSame( 201, $a->get_status(), (string) wp_json_encode( $a->get_data() ) );
		$c = get_comment( $a->get_data()['id'] );
		$this->assertSame( '0', $c->comment_approved );
		$this->assertSame( [ 'name', 'disposable' ], $this->ids( $c ) );
	}

	public function test_registration(): void {
		$send = static function ( string $mail, int $age ): WP_Error {
			$_POST = [ 'user_login' => 'newperson', 'user_email' => $mail, Form::TRAP => '', Form::TIME => Form::stamp( 'register', time() - $age ) ];
			return apply_filters( 'registration_errors', new WP_Error(), 'newperson', $mail );
		};
		$this->assertFalse( $send( 'new@example.org', 20 )->has_errors() );
		$this->assertStringContainsString( 'wait a few seconds', $send( 'new@example.org', 0 )->get_error_message() );
		$this->assertStringContainsString( 'another address', $send( 'new@yopmail.com', 20 )->get_error_message() );
		$send( 'other@yopmail.com', 20 );
		$log = Log::query( [ 'kind' => [ 'register' ] ] );
		$this->assertSame( 2, $log['total'] );
		$this->assertSame( [ 2, 'yopmail.com' ], [ $log['items'][0]['hits'], $log['items'][0]['domain'] ] );
		$this->assertStringNotContainsString( 'new@', (string) wp_json_encode( $log ) );
		wp_set_current_user( $this->admin );
		$this->assertSame( 200, $this->confirm( '/spam/log/' . $log['items'][0]['id'] . '/allow' )->get_status() );
		wp_set_current_user( 0 );
		$this->assertFalse( $send( 'new@yopmail.com', 20 )->has_errors() );
		$_POST = [ 'user_login' => 'bot' ];
		$this->assertTrue( apply_filters( 'registration_errors', new WP_Error(), 'bot', 'b@example.org' )->has_errors() );
		$this->mode( 'watch' );
		$this->assertFalse( $send( 'new@example.org', 0 )->has_errors() );
	}

	public function test_not_spam_publishes_and_teaches_and_spam_takes_it_back(): void {
		$c  = $this->send( self::TEXT, 0, [], [ Form::TRAP => 'x' ] );
		$id = Log::of_comment( (int) $c->comment_ID )['id'];
		wp_set_current_user( $this->admin );
		$this->assertGreaterThanOrEqual( 400, $this->rest( 'POST', "/spam/log/$id/allow" )->get_status(), 'Needs a preview first' );
		$this->assertSame( 'spam', wp_get_comment_status( $c->comment_ID ) );
		$this->assertSame( 200, $this->confirm( "/spam/log/$id/allow" )->get_status() );
		$this->assertSame( 'approved', wp_get_comment_status( $c->comment_ID ) );
		$this->assertSame( [ 'not_spam', 'ok' ], [ Log::get( $id )['state'], Log::text( self::TEXT )['text_state'] ] );
		wp_set_current_user( 0 );
		$this->assertSame( '1', $this->send( 'Now I am allowed.', 0 )->comment_approved );
		wp_set_current_user( $this->admin );
		$this->assertSame( 200, $this->confirm( "/spam/log/$id/spam" )->get_status() );
		$this->assertSame( 'spam', wp_get_comment_status( $c->comment_ID ) );
		$this->assertFalse( Allowed::has( 'email', 'anna@example.org' ) );
		wp_set_current_user( 0 );
		$this->assertSame( '0', $this->send( self::TEXT, 60, [ 'comment_author_email' => 'd@example.org' ] )->comment_approved );
	}

	public function test_the_buttons_of_wordpress_teach_too(): void {
		$c = $this->send( 'Held because it was quick.', 0 );
		wp_set_comment_status( $c->comment_ID, 'approve' );
		$this->assertFalse( Allowed::has( 'email', 'anna@example.org' ), 'Only a moderator teaches' );
		wp_set_comment_status( $c->comment_ID, 'hold' );
		wp_set_current_user( $this->admin );
		wp_set_comment_status( $c->comment_ID, 'approve' );
		$this->assertTrue( Allowed::has( 'email', 'anna@example.org' ) );
		wp_delete_comment( $c->comment_ID, true );
		$this->assertNull( Log::of_comment( (int) $c->comment_ID ) );
	}

	public function test_allowed_list_and_rights(): void {
		$this->assertContains( $this->rest( 'GET', '/spam' )->get_status(), [ 401, 403 ] );
		wp_set_current_user( $this->admin );
		$this->assertSame( 400, $this->rest( 'POST', '/spam/allowed', [ 'value' => 'no domain' ] )->get_status() );
		$this->assertSame( 200, $this->rest( 'POST', '/spam/allowed', [ 'value' => 'Eva@Example.org' ] )->get_status() );
		$this->assertSame( 200, $this->rest( 'POST', '/spam/allowed', [ 'value' => 'yopmail.com' ] )->get_status() );
		$list = $this->rest( 'GET', '/spam/allowed' )->get_data();
		$this->assertSame( 2, $list['total'] );
		$this->assertSame( 'e...@example.org', $list['items'][1]['label'] );
		$this->assertSame( 200, $this->rest( 'DELETE', '/spam/allowed/' . $list['items'][1]['id'] )->get_status() );
		$this->assertSame( 404, $this->rest( 'DELETE', '/spam/allowed/' . $list['items'][1]['id'] )->get_status() );
		$this->mode( 'watch' );
		$this->assertSame( 200, $this->confirm( '/spam/on' )->get_status() );
		$this->assertSame( 'on', $this->rest( 'GET', '/spam' )->get_data()['settings']['mode'] );
		$this->assertSame( 400, $this->rest( 'POST', '/spam/mode', [ 'mode' => 'on' ] )->get_status(), 'On needs the preview' );
	}

	public function test_forms_of_other_plugins(): void {
		$_POST = [ Form::TIME => Form::stamp( 'form-contact', time() - 60 ), Form::TRAP => 'x' ];
		$in    = [ 'form' => 'contact', 'text' => 'Hello', 'email' => 'a@example.org' ];
		$this->assertSame( 'hold', apply_filters( 'alastor_spam_check', null, $in )['verdict'] );
		$this->mode( 'watch' );
		$answer = apply_filters( 'alastor_spam_check', null, $in );
		$this->assertSame( [ 'pass', 'hold' ], [ $answer['verdict'], $answer['found'] ] );
		$this->mode( 'off' );
		$this->assertNull( apply_filters( 'alastor_spam_check', null, $in ) );
	}

	public function test_the_allowed_list_and_marked_texts_survive_new_security_keys(): void {
		Allowed::add( 'anna@example.org' );
		Allowed::add( 'yopmail.com' );
		Log::remember( self::TEXT, 'spam' );
		$look = static fn() => [ Allowed::has( 'email', 'anna@example.org' ), Allowed::has( 'domain', 'yopmail.com' ), Allowed::has( 'email', 'eva@example.org' ), Log::text( self::TEXT )['text_state'] ];
		$this->assertSame( [ true, true, false, 'spam' ], $this->with_new_keys( $look ) );
		$this->assertSame( [ true, true, false, 'spam' ], $look(), 'And after the way back.' );
	}

	public function test_the_list_of_short_lived_services_says_where_it_comes_from(): void {
		$json = json_decode( (string) file_get_contents( ALASTOR_DIR . 'includes/Spam/rules/domains.json' ), true );
		$this->assertStringContainsString( 'GPL-2.0-or-later', $json['copyright'] );
		$list = $json['data']['disposable'];
		$this->assertSame( $list, array_values( array_unique( $list ) ) );
		foreach ( $list as $domain ) {
			$this->assertMatchesRegularExpression( '/^[a-z0-9-]+(\.[a-z0-9-]+)+$/', $domain );
		}
		// Ordinary mail services, and services that forward to a lasting address, do not belong here.
		$this->assertSame( [], array_intersect( $list, [ 'gmail.com', 'outlook.com', 'gmx.de', 'proton.me', 'simplelogin.com', '33mail.com', 'burnermail.io' ] ) );
	}

	public function test_personal_data_export_and_erase(): void {
		$c = $this->send( 'Held because it was quick.', 0 );
		Allowed::add( 'anna@example.org' );
		$this->assertCount( 2, Module::export( 'anna@example.org' )['data'] );
		$this->assertSame( 'alastor-spam', array_key_first( apply_filters( 'wp_privacy_personal_data_erasers', [ 'x' => [] ] ) ) );
		$this->assertTrue( Module::erase( 'anna@example.org' )['items_removed'] );
		$this->assertNull( Log::of_comment( (int) $c->comment_ID ) );
		$this->assertSame( [], Module::export( 'anna@example.org' )['data'] );
	}

	public function test_an_error_in_the_check_never_stops_a_comment_or_a_form(): void {
		$break = static function ( string $sql ): string {
			if ( str_contains( $sql, 'alastor_spam_' ) ) {
				throw new RuntimeException( 'test' );
			}
			return $sql;
		};
		$comment = [ 'comment_post_ID' => $this->post, 'comment_author' => 'Eva', 'comment_author_email' => 'eva@example.org', 'comment_content' => self::TEXT ];
		$errors  = new WP_Error();
		$_POST   = [ 'user_login' => 'eva' ];
		add_filter( 'query', $break );
		try {
			$this->assertSame( 1, apply_filters( 'pre_comment_approved', 1, $comment ) );
			$this->assertFalse( apply_filters( 'registration_errors', $errors, 'eva', 'eva@example.org' )->has_errors() );
			$this->assertNull( apply_filters( 'alastor_spam_check', null, [ 'form' => 'contact', 'text' => self::TEXT, 'email' => 'eva@example.org' ] ) );
		} finally {
			remove_filter( 'query', $break );
		}
	}

	public function test_a_comment_another_plugin_publishes_is_not_called_held(): void {
		$publish = static fn() => 1;
		add_filter( 'pre_comment_approved', $publish, 99 );
		$c = $this->send( 'Sent at once.', 0 );
		remove_filter( 'pre_comment_approved', $publish, 99 );
		$this->assertSame( [ '1', false ], [ $c->comment_approved, Log::of_comment( (int) $c->comment_ID )['acted'] ] );
	}

	public function test_the_fields_are_printed_for_visitors_only(): void {
		$print = function (): string {
			ob_start();
			do_action( 'comment_form', $this->post );
			return (string) ob_get_clean();
		};
		$html = $print();
		$this->assertSame( 1, preg_match( '/name="' . Form::TIME . '" value="([^"]+)"/', $html, $m ) );
		$this->assertSame( 'fast', Form::read( [ Form::TIME => $m[1], Form::TRAP => '' ], 'comment-' . $this->post )['time'] );
		$this->assertStringContainsString( 'clip-path:inset(50%)', $html );
		wp_set_current_user( $this->admin );
		$this->assertStringNotContainsString( Form::TIME, $print() );
	}

	public function test_old_entries_are_removed(): void {
		global $wpdb;
		$c = $this->send( self::TEXT, 0 );
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'spam_log' ) . ' SET at = %d', time() - 100 * DAY_IN_SECONDS ) ); // phpcs:ignore
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'spam_texts' ) . ' SET last_at = %d', time() - 100 * DAY_IN_SECONDS ) ); // phpcs:ignore
		Log::prune( 60 );
		$this->assertNull( Log::of_comment( (int) $c->comment_ID ) );
		$this->assertSame( 0, Log::text( self::TEXT )['seen'] );
	}

	/** Every route of this area, also ones that are added later. */
	public function test_no_route_answers_without_the_right_or_the_nonce(): void {
		$seen = 0;
		foreach ( rest_get_server()->get_routes( 'alastor/v1' ) as $route => $handlers ) {
			if ( ! preg_match( '~^/alastor/v1/spam(/|$)~', $route ) ) {
				continue;
			}
			foreach ( $handlers as $handler ) {
				foreach ( array_keys( $handler['methods'] ) as $method ) {
					++$seen;
					$q = new WP_REST_Request( $method, $route );
					wp_set_current_user( 0 );
					$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
					$this->assertTrue( is_wp_error( $handler['permission_callback']( $q ) ), "$method $route visitor" );
					$cap = static fn( $all ) => [ 'read' => true, 'edit_posts' => true, 'moderate_comments' => true ];
					wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] );
					add_filter( 'user_has_cap', $cap, 999 );
					$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
					$this->assertTrue( is_wp_error( $handler['permission_callback']( $q ) ), "$method $route editor" );
					remove_filter( 'user_has_cap', $cap, 999 );
					$q->set_header( 'X-WP-Nonce', 'wrong' );
					$this->assertTrue( is_wp_error( $handler['permission_callback']( $q ) ), "$method $route nonce" );
				}
			}
		}
		$this->assertGreaterThanOrEqual( 9, $seen );
	}

	public function test_an_error_while_learning_never_stops_moderation(): void {
		$c = $this->send( self::TEXT, 1 );
		$this->assertSame( '0', $c->comment_approved );
		wp_set_current_user( $this->admin );
		$bad = static fn() => throw new RuntimeException( 'ALASTOR test' );
		add_action( 'alastor_event', $bad );
		try {
			$this->assertTrue( wp_set_comment_status( (int) $c->comment_ID, 'approve' ) );
		} finally {
			remove_action( 'alastor_event', $bad );
		}
		$this->assertSame( 'approved', wp_get_comment_status( (int) $c->comment_ID ) );
	}

	public function test_the_column_prints_no_markup_of_a_visitor(): void {
		$c = $this->send( self::TEXT, 1 );
		global $wpdb;
		$wpdb->update( Db::table( 'spam_log' ), [ 'reasons' => wp_json_encode( [ [ 'id' => 'disposable', 'points' => 60, 'value' => '<script>x</script>' ] ] ) ], [ 'comment_id' => $c->comment_ID ] );
		ob_start();
		\Alastor\Spam\Check::column( 'alastor_spam', $c->comment_ID );
		$html = ob_get_clean();
		$this->assertStringContainsString( '&lt;script&gt;', $html );
		$this->assertStringNotContainsString( '<script', $html );
	}

	public function test_sorting_and_filters_cannot_carry_sql(): void {
		$this->send( self::TEXT, 1 );
		$out = Log::query( [ 'orderby' => 'at;DROP TABLE x', 'order' => 'asc,(select 1)', 'kind' => [ "comment') OR 1=1 -- " ], 'page' => -5, 'per_page' => 9999 ] );
		$this->assertSame( [ [], 0 ], [ $out['items'], $out['total'] ] );
	}
}
