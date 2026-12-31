<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\OnDemand;
use Alastor\Core\Plugin;
use Alastor\Core\Settings;
use PHPUnit\Framework\TestCase;

/** Pages for visitors start fewer modules. These tests keep the list of hooks that start the others complete. */
final class OnDemandTest extends TestCase {

	/** Hooks that such a page never reaches, or where the module only prepares the page of a finding. */
	private const NEVER = '/^(?:init|admin_init|admin_notices|wp_ajax_.+|admin_post_.+)$/';

	/** Added inside a callback of the module, so the module runs already. */
	private const INSIDE = [ 'shutdown', 'phpmailer_init', 'wp_mail_failed', 'http_api_debug', 'http_api_curl', 'http_response', 'pre_http_request', 'option_active_plugins', 'pre_option_stylesheet', 'pre_option_template', 'alastor_geo_skip_challenge', 'authenticate', 'login_head' ];

	/** Added only with a setting for which OnDemand::waits() says no, or in the constructor. */
	private const EAGER = [
		'Exposure'    => [ 'send_headers' ],
		'Login'       => [ 'site_url', 'network_site_url', 'wp_redirect', 'wp_loaded' ],
		'Incident'    => [ 'authenticate', 'send_auth_cookies', 'wp_authenticate_application_password_errors', 'allow_password_reset', 'option_users_can_register', 'pre_site_option_registration', 'file_mod_allowed', 'user_has_cap', 'add_user_metadata', 'update_user_metadata', 'pre_update_site_option_site_admins' ],
		'RuleUpdates' => [ 'alastor_rule_file' ],
	];

	private static function listed( string $folder ): array {
		return array_filter( explode( ' ', OnDemand::LATER[ $folder ][1] ) );
	}

	/** @return string[] Names of the hooks that this code adds. */
	private static function added( callable $code ): array {
		global $wp_filter;
		$names = static function () use ( &$wp_filter ): array {
			$out = [];
			foreach ( $wp_filter as $name => $hook ) {
				$out[ $name ] = array_sum( array_map( 'count', $hook->callbacks ) );
			}
			return $out;
		};
		$keep   = array_map( static fn( $h ) => clone $h, $wp_filter );
		$before = $names();
		try {
			$code();
			return array_keys( array_filter( $names(), static fn( $n, $name ) => $n !== ( $before[ $name ] ?? 0 ), ARRAY_FILTER_USE_BOTH ) );
		} finally {
			$wp_filter = $keep; // phpcs:ignore
		}
	}

	private static function with( array $settings, callable $code ): mixed {
		$all  = (array) get_option( Settings::OPTION, [] );
		$fake = static fn() => array_replace_recursive( $all, $settings );
		add_filter( 'pre_option_' . Settings::OPTION, $fake );
		try {
			return $code();
		} finally {
			remove_filter( 'pre_option_' . Settings::OPTION, $fake );
		}
	}

	public function test_every_module_is_known_by_its_folder(): void {
		foreach ( Plugin::modules() as $id => $module ) {
			$folder = explode( '\\', get_class( $module ) )[1];
			$this->assertContains( OnDemand::folder( $id ), isset( OnDemand::LATER[ $folder ] ) ? [ $folder ] : [ $folder, '' ], $folder );
		}
		foreach ( OnDemand::LATER as $folder => $m ) {
			$this->assertSame( "Alastor\\$folder\\Module", get_class( Plugin::module( $m[0] ) ) );
		}
		$this->assertSame( '', OnDemand::folder( 'nothing' ) );
	}

	/** @return array<string,array{0:array}> */
	public static function settings(): array {
		return [
			'as installed' => [ [] ],
			'much on'      => [ [ 'approval' => [ 'mode' => 'on' ], 'scanner' => [ 'uploads' => 'block' ], 'login' => [ 'captcha' => 'turnstile', 'captcha_key' => 'x', 'breach' => true ], 'spam' => [ 'mode' => 'block' ], 'fleet' => [ 'hub' => true ], 'geo' => [ 'mode' => 'block' ], 'networks' => [ 'enabled' => true ], 'activity' => [ 'chain' => true, 'content' => true ] ] ],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider( 'settings' )]
	public function test_hooks_added_at_the_start_are_in_the_list( array $settings ): void {
		foreach ( OnDemand::LATER as $folder => $m ) {
			$got = self::with( $settings, static fn() => self::added( static fn() => ( Plugin::module( $m[0] ) )->boot() ) );
			$got = array_filter( $got, static fn( $h ) => ! preg_match( self::NEVER, $h ) && 'pre_option_' . Settings::OPTION !== $h );
			$own = 'Activity' === $folder ? [ 'shutdown' ] : []; // Writes what user hooks noted before.
			$this->assertSame( [], array_values( array_diff( $got, self::listed( $folder ), $own ) ), "$folder adds a hook that OnDemand::LATER does not name" );
		}
		foreach ( OnDemand::CORE as $class => $hooks ) {
			$got = array_filter( self::added( [ $class, 'hooks' ] ), static fn( $h ) => ! preg_match( self::NEVER, $h ) );
			$this->assertSame( [], array_values( array_diff( $got, explode( ' ', $hooks ) ) ), $class );
		}
	}

	/** Also finds hooks behind a setting. */
	public function test_hooks_in_the_code_are_in_the_list(): void {
		$seen = 0;
		foreach ( array_keys( OnDemand::LATER ) as $folder ) {
			$names = [];
			foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( ALASTOR_DIR . 'includes/' . $folder, FilesystemIterator::SKIP_DOTS ) ) as $file ) {
				if ( 'php' === $file->getExtension() ) {
					preg_match_all( '/\badd_(?:action|filter)\(\s*\'([\w-]+)\'\s*,/', (string) file_get_contents( $file->getPathname() ), $m );
					$names = array_merge( $names, $m[1] );
				}
			}
			$seen += count( $names );
			$left  = array_filter( array_unique( $names ), static fn( $h ) => ! preg_match( self::NEVER, $h ) );
			$this->assertSame( [], array_values( array_diff( $left, self::listed( $folder ), self::INSIDE, self::EAGER[ $folder ] ?? [] ) ), "$folder uses a hook that OnDemand::LATER does not name" );
		}
		$this->assertGreaterThan( 100, $seen );
	}

	public function test_modules_with_work_on_every_page_do_not_wait(): void {
		foreach ( [ 'Firewall', 'Geo', 'Hardening', 'Tripwires', 'SomethingNew' ] as $folder ) {
			$this->assertFalse( OnDemand::waits( $folder ), $folder );
		}
		$plain = [ 'exposure' => [ 'txt_on' => false, 'csp_on' => false ], 'login' => [ 'slug' => '' ] ];
		self::with( $plain, function (): void {
			$this->assertTrue( OnDemand::waits( 'Exposure' ) );
			$this->assertTrue( OnDemand::waits( 'Login' ) );
		} );
		$this->assertFalse( self::with( [ 'exposure' => [ 'txt_on' => true ] ], static fn() => OnDemand::waits( 'Exposure' ) ) );
		$this->assertFalse( self::with( [ 'exposure' => [ 'csp_on' => true ] ], static fn() => OnDemand::waits( 'Exposure' ) ) );
		$this->assertFalse( self::with( [ 'login' => [ 'slug' => 'my-door' ] ], static fn() => OnDemand::waits( 'Login' ) ) );
		foreach ( [ 'Incident' => 'alastor_lockdown', 'Live' => 'alastor_live' ] as $folder => $option ) {
			$on = static fn() => [ 'on' => true ];
			add_filter( "pre_option_$option", $on );
			$this->assertFalse( OnDemand::waits( $folder ), $folder );
			remove_filter( "pre_option_$option", $on );
		}
		// waits() reads what is saved, so a setting that is on as installed would be missed.
		$this->assertSame( [ false, false, '' ], [ Settings::defaults( 'exposure' )['txt_on'], Settings::defaults( 'exposure' )['csp_on'], Settings::defaults( 'login' )['slug'] ] );
		$this->assertFalse( Settings::defaults( 'networks' )['enabled'] );
		$this->assertSame( [ 'off' ], array_values( array_unique( array_column( Settings::defaults( 'threatlists' )['lists'], 'state' ) ) ) );
	}

	public function test_lists_and_networks_join_the_country_rules_only_when_they_are_on(): void {
		$id = array_key_first( Settings::defaults( 'threatlists' )['lists'] );
		$this->assertStringContainsString( 'alastor_geo_matches', self::with( [ 'networks' => [ 'enabled' => true ] ], static fn() => OnDemand::hooks( 'Networks' ) ) );
		$this->assertStringNotContainsString( 'alastor_geo_matches', self::with( [ 'networks' => [ 'enabled' => false ] ], static fn() => OnDemand::hooks( 'Networks' ) ) );
		foreach ( [ 'monitor', 'block' ] as $state ) {
			$this->assertStringContainsString( 'alastor_geo_matches', self::with( [ 'threatlists' => [ 'lists' => [ $id => [ 'state' => $state ] ] ] ], static fn() => OnDemand::hooks( 'ThreatLists' ) ) );
		}
	}

	public function test_only_a_plain_page_view_is_quiet(): void {
		$this->assertFalse( Plugin::quiet() );
		$this->assertFalse( OnDemand::quiet() ); // The command line.
		$page = [ 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/about/?page=2' ];
		$this->assertTrue( OnDemand::plain( $page, [ 'page' => '2' ], false, [ 'cart' => '1', 'wordpress_test_cookie' => 'WP Cookie check', 'wp-postpass_ab' => 'x' ] ) );
		$this->assertTrue( OnDemand::plain( [ 'REQUEST_METHOD' => 'HEAD' ] + $page, [], false, [] ) );
		$this->assertFalse( OnDemand::plain( $page, [], true, [] ) );
		foreach ( [ [ 'REQUEST_METHOD' => 'POST' ], [ 'REQUEST_METHOD' => 'get' ], [ 'REQUEST_METHOD' => '' ], [ 'REQUEST_URI' => '/wp-json/wp/v2/posts' ], [ 'REQUEST_URI' => '/shop/index.php/%77p-json/' ], [ 'HTTP_AUTHORIZATION' => 'Basic eA==' ], [ 'REDIRECT_HTTP_AUTHORIZATION' => 'x' ], [ 'PHP_AUTH_USER' => 'x' ], [ 'HTTP_X_WP_NONCE' => 'x' ], [ 'HTTP_X_ALASTOR_CHECK' => 'x' ] ] as $more ) {
			$this->assertFalse( OnDemand::plain( $more + $page, [], false, [] ), wp_json_encode( $more ) );
		}
		foreach ( [ 'rest_route', 'alastor_recovery', 'alastor_helper', 'signature', 'for' ] as $name ) {
			$this->assertFalse( OnDemand::plain( $page, [ $name => '' ], false, [] ), $name );
		}
		foreach ( [ LOGGED_IN_COOKIE, AUTH_COOKIE, 'wordpress_logged_in_x', 'wordpress_sec_x', 'alastor_helper', 'alastor_browser_x' ] as $name ) {
			$this->assertFalse( OnDemand::plain( $page, [], false, [ $name => '' ] ), $name );
		}
	}

	public function test_first_use_of_a_hook_starts_in_time(): void {
		$log   = [];
		$start = static function () use ( &$log ): void {
			if ( ! $log ) {
				$log[] = 'start';
				add_filter( 'alastor_test_hook', static function ( $v ) use ( &$log ) {
					$log[] = 'module';
					return $v . '+';
				}, -5 );
			}
		};
		add_filter( 'alastor_test_hook', static function ( $v ) use ( &$log ) {
			$log[] = 'other';
			return $v;
		}, -9999 );
		OnDemand::watch( 'alastor_test_hook alastor_test_other', $start );
		$this->assertSame( 'a+', apply_filters( 'alastor_test_hook', 'a' ) );
		$this->assertSame( [ 'start', 'other', 'module' ], $log );
		$this->assertSame( 'b+', apply_filters( 'alastor_test_hook', 'b' ) );

		$n = 0;
		OnDemand::watch( 'determine_current_user', static function () use ( &$n ): void {
			$n++;
		} );
		$late = static fn( $id ) => $id ?: 7;
		add_filter( 'determine_current_user', $late, 500 );
		global $wp_filter;
		$keep = $wp_filter['determine_current_user'];
		$this->assertSame( 0, $n );
		$keep->apply_filters( false, [ false ] );
		$this->assertSame( 1, $n, 'a user that another plugin finds late' );
		remove_filter( 'determine_current_user', $late, 500 );
		$keep->apply_filters( false, [ false ] );
		$this->assertSame( 1, $n, 'a visitor starts nothing' );
		remove_all_filters( 'alastor_test_hook' );
		remove_all_filters( 'alastor_test_other' );
	}
}
