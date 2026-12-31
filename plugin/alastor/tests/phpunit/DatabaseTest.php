<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\Budget;
use Alastor\Database\{Content, Module, Scripts, Snippets};
use PHPUnit\Framework\TestCase;

final class DatabaseTest extends TestCase {

	private array $posts = [];

	protected function setUp(): void {
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'orderby' => 'ID', 'fields' => 'ID' ] )[0] );
	}

	protected function tearDown(): void {
		delete_option( 'aldb_plain' );
		delete_option( 'aldb_api_key' );
		foreach ( $this->posts as $id ) {
			wp_delete_post( $id, true );
		}
	}

	private function get( string $path, array $params = [] ): \WP_REST_Response {
		$q = new \WP_REST_Request( 'GET', '/alastor/v1' . $path );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		$q->set_query_params( $params );
		return rest_do_request( $q );
	}

	public function test_summary_and_tables(): void {
		$d = $this->get( '/database' )->get_data();
		$this->assertSame( [], $d['missing'] );
		$this->assertGreaterThan( 10, $d['tables'] );
		$tables = array_column( Module::tables()['items'], 'owner', 'name' );
		$this->assertSame( 'core', $tables[ $GLOBALS['wpdb']->options ] );
		$this->assertSame( 'alastor', $tables[ $GLOBALS['wpdb']->prefix . 'alastor_findings' ] );
	}

	public function test_options_never_leak_secrets(): void {
		update_option( 'aldb_plain', [ 'colour' => 'blue', 'password' => 'hunter2secret', 'contact' => 'someone@example.org', 'id' => 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6' ], false );
		update_option( 'aldb_api_key', 'abcdef123456', false );
		$list = $this->get( '/database/options', [ 'search' => 'aldb_' ] )->get_data();
		$this->assertSame( 2, $list['total'] );
		$this->assertArrayNotHasKey( 'value', $list['items'][0] );
		$plain = $this->get( '/database/option', [ 'name' => 'aldb_plain' ] )->get_data();
		$this->assertStringContainsString( 'blue', $plain['text'] );
		foreach ( [ 'hunter2secret', 'someone@', 'a1b2c3d4e5f6a7b8' ] as $secret ) {
			$this->assertStringNotContainsString( $secret, $plain['text'] );
		}
		$key = $this->get( '/database/option', [ 'name' => 'aldb_api_key' ] )->get_data();
		$this->assertTrue( $key['hidden'] );
		$this->assertSame( '', $key['text'] );
		$this->assertSame( 404, $this->get( '/database/option', [ 'name' => 'aldb_none' ] )->get_status() );
	}

	public function test_injected_content_is_found_and_normal_content_is_not(): void {
		kses_remove_filters();
		$frame         = '<p>Text</p><ifr' . 'ame src="https://ads.example/x" style="display:none"></iframe>';
		$this->posts[] = $bad = wp_insert_post( [ 'post_title' => 'aldb bad', 'post_content' => $frame, 'post_status' => 'publish' ] );
		$this->posts[] = $good = wp_insert_post( [ 'post_title' => 'aldb good', 'post_content' => '<iframe src="https://www.youtube.com/embed/x" width="560" height="315"></iframe><script>console.log(1)</script>', 'post_status' => 'publish' ] );
		$out   = [];
		$state = [];
		do {
			$r     = ( new Content() )->scan( $state, new Budget( 5 ) );
			$out   = array_merge( $out, array_column( $r['items'], 'object' ) );
			$state = $r['state'];
		} while ( ! $r['done'] );
		$this->assertContains( (string) $bad, $out );
		$this->assertNotContains( (string) $good, $out );
	}

	public function test_addresses_of_scripts(): void {
		$s = '<scr' . 'ipt';
		foreach ( [
			'tag'                => [ $s . ' async src="https://cdn.example.org/a.js?k=1#x"></scr' . 'ipt>', [ 'cdn.example.org/a.js' ] ],
			'tag without a space'  => [ $s . '/src="https://cdn.example.org/a">', [ 'cdn.example.org/a' ] ],
			'other attribute'      => [ $s . ' data-src="https://cdn.example.org/a">', [] ],
			'no protocol'        => [ $s . " type='text/javascript' src='//www.cdn.example.org/a'>", [ 'cdn.example.org/a' ] ],
			'value of a setting' => [ (string) maybe_serialize( [ 'url' => 'https://cdn.example.org/w.js', 'x' => 1 ] ), [ 'cdn.example.org/w.js' ] ],
			'only an address'    => [ 'https://cdn.example.org/w.min.js?ver=2', [ 'cdn.example.org/w.min.js' ] ],
			'loaded by a script' => [ "var g=document.createElement('script');g.src='https://chat.example.org/load/77';", [ 'chat.example.org/load/77' ] ],
			'name and password'  => [ $s . ' src="https://me:pw@cdn.example.org/a.js">', [ 'cdn.example.org/a.js' ] ],
			'twice'              => [ str_repeat( $s . ' src="https://cdn.example.org/a.js"></scr' . 'ipt>', 2 ), [ 'cdn.example.org/a.js' ] ],
			'own site'           => [ $s . ' src="' . home_url( '/wp-includes/js/a.js' ) . '">', [] ],
			'own folder'         => [ $s . ' src="/wp-content/a.js">', [] ],
			'picture and link'   => [ '<img src="https://img.example.org/a.png"> <a href="https://example.org/js">x</a>', [] ],
			'picture by script'  => [ "document.createElement('script');i.src='https://img.example.org/a.png';", [] ],
			'text about a file'  => [ 'See https://example.org/docs/a.js.html for more.', [] ],
			'data file'          => [ (string) maybe_serialize( [ 'url' => 'https://example.org/a.json' ] ), [] ],
			'script of the page' => [ $s . '>console.log( "a//b" )</scr' . 'ipt>', [] ],
		] as $name => [ $text, $want ] ) {
			$this->assertSame( $want, Scripts::addresses( $text ), $name );
		}
		$from = microtime( true );
		foreach ( [ $s . str_repeat( ' a', 200000 ), str_repeat( $s . ' src="//', 60000 ), str_repeat( '"//a', 120000 ), '"https://' . str_repeat( 'a.js', 120000 ) ] as $long ) {
			$this->assertIsArray( Scripts::addresses( $long ) );
		}
		$this->assertLessThan( 3.0, microtime( true ) - $from );
	}

	public function test_snippets_are_read(): void {
		global $wpdb;
		$wpdb->insert( $wpdb->posts, [ 'post_title' => 'aldb snippet', 'post_type' => 'wpcode', 'post_status' => 'publish', 'post_content' => "add_filter( 'all_plugins', 'x' );", 'post_excerpt' => '', 'to_ping' => '', 'pinged' => '', 'post_content_filtered' => '' ] );
		$this->posts[] = $id = (int) $wpdb->insert_id;
		$items = array_column( ( new Snippets() )->scan( [], new Budget( 5 ) )['items'], null, 'key' );
		$this->assertSame( 'AL-RET-006', $items[ 'post:' . $id ]['signals'][0]['rule'] );
		$this->assertTrue( $items[ 'post:' . $id ]['data']['active'] );
	}
}
