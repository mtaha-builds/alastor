<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{General, Http, Settings};
use Alastor\Integrity\Reference;
use PHPUnit\Framework\TestCase;

/** Nothing goes to WordPress.org before the owner allowed it, and no names that it does not list. */
final class WporgConsentTest extends TestCase {

	private array $asked = [];
	private ?\Closure $net = null;
	private bool $was;
	private mixed $known;

	protected function setUp(): void {
		remove_filter( 'alastor_may_ask_wporg', '__return_true' ); // Set by the bootstrap for all other tests.
		$this->was      = (bool) Settings::get( 'general.wporg_compare', false );
		$this->known    = get_site_transient( 'update_plugins' );
		Http::$resolver = static fn() => [ '93.184.216.34' ];
		$this->net      = function ( $pre, $args, $url ) {
			$this->asked[] = $url;
			return [ 'headers' => [], 'body' => '', 'response' => [ 'code' => 404, 'message' => '' ], 'cookies' => [], 'filename' => null ];
		};
		add_filter( 'pre_http_request', $this->net, 10, 3 );
		delete_transient( 'alastor_integrity_no_' . md5( 'ref:plugin:alastor-consent-x:1.0' ) );
	}

	protected function tearDown(): void {
		remove_filter( 'pre_http_request', $this->net, 10 );
		Http::$resolver = null;
		Settings::update( 'general', [ 'wporg_compare' => $this->was ] );
		set_site_transient( 'update_plugins', $this->known );
		delete_transient( 'alastor_integrity_no_' . md5( 'ref:plugin:alastor-consent-x:1.0' ) );
		add_filter( 'alastor_may_ask_wporg', '__return_true' );
	}

	private function part(): array {
		return [ 'key' => 'plugin:alastor-consent-x', 'type' => 'plugin', 'slug' => 'alastor-consent-x', 'name' => 'X', 'version' => '1.0', 'main' => 'x.php', 'foreign' => false, 'base' => WP_PLUGIN_DIR . '/alastor-consent-x', 'dirs' => [ WP_PLUGIN_DIR . '/alastor-consent-x' ], 'files' => [], 'exclude' => [], 'code' => false ];
	}

	private function plugins( array $row, string $list = 'no_update' ): void {
		$t = (object) [ 'last_checked' => time(), 'checked' => [ 'alastor-consent-x/x.php' => '1.0' ], 'response' => [], 'no_update' => [] ];
		if ( $row ) {
			$t->$list = [ 'alastor-consent-x/x.php' => (object) $row ];
		}
		set_site_transient( 'update_plugins', $t );
	}

	public function test_it_is_off_at_the_start(): void {
		$this->assertFalse( Settings::defaults( 'general' )['wporg_compare'] );
	}

	public function test_no_host_of_wordpress_org_is_contacted_without_permission(): void {
		Settings::update( 'general', [ 'wporg_compare' => false ] );
		$this->assertFalse( General::may_ask_wporg() );
		foreach ( [ 'api.wordpress.org', 'downloads.wordpress.org', 'core.svn.wordpress.org', 'plugins.svn.wordpress.org', 'themes.svn.wordpress.org' ] as $host ) {
			$got = Http::get( "https://$host/anything" );
			$this->assertSame( 'alastor_http_consent', $got->get_error_code(), $host );
		}
		$this->assertSame( 'not_allowed', Reference::resolve( $this->part() )['why'] );
		$this->assertSame( 'not_allowed', Reference::resolve( $this->part(), true )['why'] );
		$this->assertSame( [], $this->asked );
	}

	public function test_a_plugin_that_wordpress_org_does_not_list_is_not_named(): void {
		Settings::update( 'general', [ 'wporg_compare' => true ] );
		foreach ( [ [], [ 'id' => 'vendor.example/x', 'slug' => 'alastor-consent-x' ] ] as $row ) {
			$this->plugins( $row );
			$ref = Reference::resolve( $this->part(), true );
			$this->assertSame( [ 'local', 'not_listed' ], [ $ref['origin'], $ref['why'] ] );
		}
		$this->assertSame( [], $this->asked );
	}

	public function test_a_filter_that_hides_updates_does_not_end_the_comparison(): void {
		Settings::update( 'general', [ 'wporg_compare' => true ] );
		$this->plugins( [ 'id' => 'w.org/plugins/alastor-consent-x', 'slug' => 'alastor-consent-x' ] );
		$hide = static fn( $t ) => (object) ( [ 'response' => [], 'no_update' => [] ] + (array) $t );
		add_filter( 'site_transient_update_plugins', $hide );
		try {
			$this->assertSame( [], get_site_transient( 'update_plugins' )->no_update );
			$this->assertSame( 'unknown', Reference::resolve( $this->part(), true )['why'] ); // Asked, and the test answers 404.
		} finally {
			remove_filter( 'site_transient_update_plugins', $hide );
		}
		$this->assertCount( 1, $this->asked );
	}

	public function test_a_listed_plugin_is_asked_about_after_permission(): void {
		Settings::update( 'general', [ 'wporg_compare' => true ] );
		foreach ( [ 'no_update', 'response' ] as $list ) {
			$this->plugins( [ 'id' => 'w.org/plugins/alastor-consent-x', 'slug' => 'alastor-consent-x' ], $list );
			$this->assertSame( 'unknown', Reference::resolve( $this->part(), true )['why'] );
		}
		$this->assertCount( 2, $this->asked );
		$this->assertStringStartsWith( 'https://downloads.wordpress.org/plugin-checksums/alastor-consent-x/1.0.json', $this->asked[0] );
	}
}
