<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Budget, Db, Findings, Http, Jobs, Paths, Settings, Vault};
use Alastor\Integrity\{CheckJob, Checker, Differ, Reference, Restorer, Store, Targets};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

/**
 * Works on its own small plugins, themes and folders with a mocked network.
 */
final class IntegrityTest extends TestCase {

	use OwnTables;

	/** Its own name for each process, so two runs at the same time do not meet. */
	private static string $slug;

	private static int $admin;
	private string $plugin;
	private array $web   = [];
	private array $asked = [];
	private ?\Closure $mock = null;
	private int $vault_from = 0;
	private int $event_from = 0;
	private int $finding_from = 0;
	private array $settings;

	public static function setUpBeforeClass(): void {
		self::own_tables_on();
		self::$slug  = 'alastor-int-test-' . getmypid();
		self::$admin = (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0];
	}

	public static function tearDownAfterClass(): void {
		self::own_tables_off();
	}

	protected function setUp(): void {
		global $wpdb;
		wp_set_current_user( self::$admin );
		$this->plugin       = str_replace( '\\', '/', WP_PLUGIN_DIR ) . '/' . self::$slug;
		$this->vault_from   = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'vault' ) );
		$this->event_from   = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'events' ) );
		$this->finding_from = (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'findings' ) );
		$this->settings     = Settings::section( 'integrity' );
		Http::$resolver     = static fn() => [ '93.184.216.34' ];
		$this->mock         = function ( $pre, $args, $url ) {
			$this->asked[] = $url;
			foreach ( $this->web as $part => $answer ) {
				if ( str_contains( $url, $part ) ) {
					if ( $answer instanceof \WP_Error ) {
						return $answer;
					}
					if ( ! empty( $args['filename'] ) ) {
						file_put_contents( $args['filename'], $answer[1] );
					}
					return [ 'headers' => [], 'body' => empty( $args['filename'] ) ? $answer[1] : '', 'response' => [ 'code' => $answer[0], 'message' => '' ], 'cookies' => [], 'filename' => $args['filename'] ?? null ];
				}
			}
			return [ 'headers' => [], 'body' => '', 'response' => [ 'code' => str_starts_with( $url, home_url() ) ? 200 : 404, 'message' => '' ], 'cookies' => [], 'filename' => null ];
		};
		add_filter( 'pre_http_request', $this->mock, 10, 3 );
		foreach ( [ 'inc/a.php', 'inc/b.php' ] as $n ) { // Answers kept from an earlier test.
			delete_transient( 'alastor_http_' . md5( 'https://plugins.svn.wordpress.org/' . self::$slug . "/tags/1.0/$n" . '[]' ) );
		}
		$this->plugin_files( [ self::$slug . '.php' => $this->head(), 'inc/a.php' => "<?php\n// one\nfunction alastor_int_a() { return 1; }\n", 'inc/b.php' => "<?php\n// two\nfunction alastor_int_b() { return 2; }\n", 'readme.txt' => "=== Test ===\n" ] );
	}

	protected function tearDown(): void {
		global $wpdb;
		remove_filter( 'pre_http_request', $this->mock, 10 );
		Http::$resolver = null;
		$this->remove( $this->plugin );
		foreach ( glob( WP_CONTENT_DIR . '/uploads/' . self::$slug . '*' ) as $d ) {
			$this->remove( str_replace( '\\', '/', $d ) );
		}
		wp_cache_delete( 'plugins', 'plugins' );
		$row = Store::by_key( 'plugin:' . self::$slug );
		foreach ( array_filter( [ $row, Store::by_key( 'area:root' ) ] ) as $r ) {
			foreach ( Store::bases( $r['id'] ) as $b ) {
				Store::drop_list( 'base:' . $b['id'] );
			}
			foreach ( [ 'items', 'bases', 'history' ] as $t ) {
				$wpdb->delete( Db::table( 'integrity_' . $t ), [ 'component_id' => $r['id'] ] );
			}
			Store::drop_list( 'snap:' . $r['id'] );
			Store::drop_list( 'work:' . $r['id'] );
			$wpdb->delete( Db::table( 'integrity_components' ), [ 'id' => $r['id'] ] );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'integrity_lists' ) . " WHERE owner LIKE 'ref:%" . self::$slug . "%'" );
		foreach ( Vault::list( [ 'search' => self::$slug, 'limit' => 200 ] ) as $v ) {
			if ( $v['id'] > $this->vault_from ) {
				Vault::delete( $v['id'] );
				$wpdb->delete( Db::table( 'vault' ), [ 'id' => $v['id'] ] );
			}
		}
		$like = '%' . self::$slug . '%';
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'suppressions' ) . ' WHERE object LIKE %s', $like ) );
		$ids = $wpdb->get_col( $wpdb->prepare( 'SELECT id FROM ' . Db::table( 'findings' ) . " WHERE module = 'integrity' AND id > %d AND object LIKE %s", $this->finding_from, $like ) );
		foreach ( $ids as $id ) {
			$wpdb->delete( Db::table( 'findings' ), [ 'id' => $id ] );
			$wpdb->delete( Db::table( 'events' ), [ 'object' => 'finding:' . $id ] );
		}
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'events' ) . ' WHERE id > %d AND (object LIKE %s OR object = %s)', $this->event_from, $like, 'Integrity test' ) );
		foreach ( [ '1.0', '1.1' ] as $v ) {
			delete_transient( 'alastor_integrity_no_' . md5( 'ref:plugin:' . self::$slug . ':' . $v ) );
		}
		$own = static fn( array $list ): array => array_values( array_filter( $list, static fn( $p ) => ! str_contains( $p, 'alastor-int-test' ) ) );
		$now = Settings::section( 'integrity' );
		if ( $own( $now['watch'] ) !== $now['watch'] || $own( $now['exclude'] ) !== $now['exclude'] ) {
			Settings::update( 'integrity', [ 'watch' => $own( $now['watch'] ), 'exclude' => $own( $now['exclude'] ) ] );
		}
		Checker::reset();
	}

	private function head( string $version = '1.0', string $more = '' ): string {
		return "<?php\n/*\nPlugin Name: Integrity test\nVersion: $version\n{$more}*/\ndefined( 'ABSPATH' ) || exit;\n";
	}

	private function plugin_files( array $files ): void {
		foreach ( $files as $name => $text ) {
			$f = $this->plugin . '/' . $name;
			wp_mkdir_p( dirname( $f ) );
			file_put_contents( $f, $text );
		}
		wp_cache_delete( 'plugins', 'plugins' );
	}

	private function remove( string $dir ): void {
		if ( ! str_contains( $dir, self::$slug ) || ! is_dir( $dir ) ) {
			return;
		}
		foreach ( new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $dir, \FilesystemIterator::SKIP_DOTS ), \RecursiveIteratorIterator::CHILD_FIRST ) as $f ) {
			$f->isDir() ? rmdir( $f->getPathname() ) : unlink( $f->getPathname() );
		}
		rmdir( $dir );
	}

	/** Publishes the present files as the official release. */
	private function publish( string $version = '1.0' ): array {
		$sums = [];
		$text = [];
		foreach ( [ self::$slug . '.php', 'inc/a.php', 'inc/b.php', 'readme.txt' ] as $n ) {
			$text[ $n ] = file_get_contents( $this->plugin . '/' . $n );
			$sums[ $n ] = [ 'md5' => md5( $text[ $n ] ), 'sha256' => hash( 'sha256', $text[ $n ] ) ];
			$this->web[ 'plugins.svn.wordpress.org/' . self::$slug . "/tags/$version/$n" ] = [ 200, $text[ $n ] ];
		}
		$this->web[ 'plugin-checksums/' . self::$slug . "/$version.json" ] = [ 200, wp_json_encode( [ 'plugin' => self::$slug, 'version' => $version, 'files' => $sums ] ) ];
		return $text;
	}

	private static int $run = 900000000;

	private function check( float $seconds = 20 ): array {
		$def = Targets::get( 'plugin:' . self::$slug );
		$at  = Checker::open( $def, ++self::$run );
		$n   = 0;
		while ( ! Checker::advance( $def, $at, new Budget( $seconds ) ) ) {
			$this->assertLessThan( 100, ++$n );
		}
		Checker::close( $def, $at );
		return Store::by_key( 'plugin:' . self::$slug );
	}

	private function item( string $name ): ?array {
		return Store::item( Store::by_key( 'plugin:' . self::$slug )['id'], 'wp-content/plugins/' . self::$slug . '/' . $name );
	}

	private function rest( string $method, string $path, array $params = [] ): \WP_REST_Response {
		$q = new \WP_REST_Request( $method, '/alastor/v1' . $path );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		'GET' === $method ? $q->set_query_params( $params ) : $q->set_body_params( $params );
		return rest_do_request( $q );
	}

	public function test_official_plugin_without_changes_matches(): void {
		$this->publish();
		$row = $this->check();
		$this->assertSame( 'official', $row['origin'] );
		$this->assertSame( 'ok', $row['state'] );
		$this->assertSame( 4, $row['files'] );
		$this->assertNull( Store::base( $row['id'] ), 'Official parts have no baseline.' );
	}

	public function test_modified_missing_and_unexpected_files(): void {
		$this->publish();
		file_put_contents( $this->plugin . '/inc/a.php', "\n// added line\n", FILE_APPEND );
		file_put_contents( $this->plugin . '/readme.txt', 'other' );
		unlink( $this->plugin . '/inc/b.php' );
		file_put_contents( $this->plugin . '/inc/extra.php', "<?php\n\$alastor_int = 1;\n" );
		file_put_contents( $this->plugin . '/inc/index.php', "<?php\n// Silence is golden.\n" );
		$row = $this->check();
		$this->assertSame( 'changed', $row['state'] );
		$this->assertSame( 'modified', $this->item( 'inc/a.php' )['state'] );
		$this->assertSame( 'missing', $this->item( 'inc/b.php' )['state'] );
		$this->assertSame( 64, strlen( $this->item( 'inc/b.php' )['expected'] ) );
		$this->assertSame( 'unexpected', $this->item( 'inc/extra.php' )['state'] );
		$f = Findings::get( $this->item( 'inc/extra.php' )['finding_id'] );
		$this->assertSame( [ 'integrity.unexpected', 'high', 'confirmed', 'integrity' ], [ $f['type'], $f['severity'], $f['confidence'], $f['method'] ] );
		$this->assertSame( 1, $this->item( 'readme.txt' )['minor'] );
		$this->assertSame( 0, $this->item( 'readme.txt' )['finding_id'] );
		$this->assertSame( 1, $this->item( 'inc/index.php' )['minor'] );
	}

	public function test_a_file_with_only_comments_in_an_official_part_is_named(): void {
		$this->publish();
		$this->plugin_files( [
			'inc/note.php'        => "<?php\n// one\n/* two */\n",
			'inc/empty.php'       => '',
			'inc/index.php'       => "<?php\n// Silence is golden.\n",
			'views/index.php'     => "<?php\n// " . str_repeat( 'long ', 200 ) . "\n",
			'l/x-de_DE.l10n.php'  => "<?php\nreturn ['messages'=>['Yes'=>'Ja']];",
		] );
		$row  = $this->check();
		$this->assertSame( 'changed', $row['state'] );
		$seen = array_map( fn( $n ) => [ $this->item( $n )['minor'], $this->item( $n )['why'], Findings::get( $this->item( $n )['finding_id'] )['severity'] ?? '' ], [ 'inc/note.php', 'inc/empty.php', 'views/index.php', 'inc/index.php', 'l/x-de_DE.l10n.php' ] );
		$this->assertSame( [ [ 0, 'comments', 'low' ], [ 0, 'comments', 'low' ], [ 0, 'comments', 'low' ], [ 1, '', '' ], [ 1, '', '' ] ], $seen );
		$id = $this->item( 'inc/note.php' )['finding_id'];
		Findings::set_status( $id, 'dismissed', 'Mine' );
		$this->check();
		$this->assertSame( 'dismissed', Findings::get( $id )['status'] );
		$this->plugin_files( [ 'inc/note.php' => "<?php\n// one\n\$alastor_int = 1;\n" ] );
		$this->check();
		$this->assertSame( $id, $this->item( 'inc/note.php' )['finding_id'] );
		$this->assertSame( [ 'high', 'reopened' ], [ Findings::get( $id )['severity'], Findings::get( $id )['status'] ], 'Code that comes later is an alarm.' );
	}

	/** A small WordPress folder of its own. @param string $key area:root or core */
	private function main_folder( string $key, array $files ): array {
		$dir = str_replace( '\\', '/', WP_CONTENT_DIR ) . '/uploads/' . self::$slug . '-main';
		foreach ( $files as $name => $text ) {
			wp_mkdir_p( dirname( "$dir/$name" ) );
			file_put_contents( "$dir/$name", $text );
		}
		$core = 'core' === $key;
		return [ 'key' => $key, 'type' => $core ? 'core' : 'area', 'slug' => $core ? 'wordpress' : 'root', 'name' => 'Main', 'version' => $core ? '0.0.2-' . self::$slug : '', 'main' => '', 'foreign' => false, 'base' => $dir, 'dirs' => [ $dir ], 'files' => [], 'exclude' => [], 'code' => ! $core ];
	}

	/** Checks a part and gives state, reason, "minor" and level of each file that is listed. @return array<string,array> */
	private function listed( array $def ): array {
		Checker::reset();
		$at = Checker::open( $def, ++self::$run );
		while ( ! Checker::advance( $def, $at, new Budget( 10 ) ) ) {
			continue;
		}
		Checker::close( $def, $at );
		$out = [];
		foreach ( Store::items( [ 'component' => $at['id'], 'per_page' => 200 ] )['items'] as $i ) {
			$out[ basename( $i['path'] ) ] = [ $i['state'], $i['why'], $i['minor'], Findings::get( $i['finding_id'] )['severity'] ?? '' ];
		}
		ksort( $out );
		return $out;
	}

	public function test_first_check_names_php_files_in_the_main_folder(): void {
		$keys  = "<?php\n// Keys\ndefine('AUTH_KEY', 'a;b(');\ndefine( \"NONCE_SALT\", 'c' );\n";
		$def   = $this->main_folder( 'area:root', [
			'tool.php'          => "<?php\n\$alastor_int = 1;\n",
			'note.php'          => "<?php\n// nothing\n",
			'old.phtml'         => 'x',
			'wp-config.php'     => "<?php\n\$alastor_int = 1;\n",
			'my-salt.php'       => $keys,
			'wordfence-waf.php' => "<?php\n\$alastor_int = 1;\n",
			'page.html'         => 'x',
			'app/start.php'     => "<?php\n\$alastor_int = 1;\n",
		] );
		$waf   = is_file( WP_PLUGIN_DIR . '/wordfence/wordfence.php' ) ? [ 'unexpected', 'known', 1, 'info' ] : [ 'unexpected', 'first', 0, 'low' ];
		$first = [ 'unexpected', 'first', 0, 'low' ];
		$want  = [ 'my-salt.php' => [ 'unexpected', 'keys', 1, 'info' ], 'note.php' => $first, 'old.phtml' => $first, 'tool.php' => $first, 'wordfence-waf.php' => $waf ];
		$this->assertSame( $want, $this->listed( $def ) );
		$row   = Store::by_key( 'area:root' );
		$past  = Store::history( [ 'component' => $row['id'] ] )['total'];
		$this->assertSame( $want, $this->listed( $def ), 'They stay listed until somebody accepts them.' );
		$this->assertSame( $past, Store::history( [ 'component' => $row['id'] ] )['total'], 'A second look is no change.' );
		$path  = Paths::rel( $def['base'] ) . '/tool.php';
		$f     = Findings::get( Store::item( $row['id'], $path )['finding_id'] );
		$this->assertSame( 'tool.php does not belong to WordPress', $f['title'] );
		$this->assertArrayNotHasKey( 'expected', $f['evidence'], 'The return watch must not take the present content for the right one.' );
		$this->assertContains( Restorer::ACCEPT, $f['actions'] );

		// Later: one is changed, one is removed, two are added.
		unlink( $def['base'] . '/old.phtml' );
		$this->main_folder( 'area:root', [ 'tool.php' => "<?php\n\$alastor_int = 2;\n", 'later.php' => "<?php\n\$alastor_int = 1;\n", 'later-note.php' => "<?php\n// x\n" ] );
		$now   = $this->listed( $def );
		$this->assertSame( [ [ 'modified', '', 0, 'medium' ], [ 'unexpected', '', 0, 'medium' ], [ 'unexpected', 'comments', 0, 'low' ] ], [ $now['tool.php'], $now['later.php'], $now['later-note.php'] ] );
		$this->assertArrayNotHasKey( 'old.phtml', $now, 'Nobody misses a file that did not belong there.' );
		Checker::reset();
		$snap = Store::get_list( 'snap:' . $row['id'] );
		$this->assertCount( 1, $snap['note.php'], 'The mark is not part of the state that can be accepted.' );
	}

	public function test_many_named_files_do_not_hide_a_later_one(): void {
		$code = "<?php\n\$alastor_int = 1;\n";
		$def  = $this->main_folder( 'area:root', [ 'a.php' => $code, 'b.php' => $code ] );
		$run  = function ( int $named ) use ( $def ): array {
			Checker::reset();
			$at          = Checker::open( $def, ++self::$run );
			$at['named'] = $named;
			while ( ! Checker::advance( $def, $at, new Budget( 10 ) ) ) {
				continue;
			}
			Checker::close( $def, $at );
			return Store::by_key( $def['key'] );
		};
		$own = static fn( array $row, string $name ): string => Findings::get( Store::item( $row['id'], Paths::rel( $def['base'] ) . '/' . $name )['finding_id'] )['severity'] ?? '';
		$row = $run( 199 );
		$this->assertSame( [ 'low', '', 0, 'changed' ], [ $own( $row, 'a.php' ), $own( $row, 'b.php' ), $row['finding_id'], $row['state'] ], 'Beyond the limit a file is only listed, and that is no alarm.' );
		$this->main_folder( 'area:root', [ 'z.php' => $code ] );
		$row = $run( 200 );
		$this->assertSame( [ 'medium', 0 ], [ $own( $row, 'z.php' ), $row['finding_id'] ], 'Code that comes later has its own finding.' );
	}

	public function test_large_translation_files_of_a_new_plugin_are_not_read_for_the_order(): void {
		$big = "<?php\nreturn [" . str_repeat( '1,', 15000 ) . "];\n";
		$this->plugin_files( [ 'a/x-de_DE.l10n.php' => $big, 'a/x-fr_FR.l10n.php' => "<?php\nreturn ['a'=>'b'];\n", 'z/y/deep.php' => "<?php\n\$alastor_int = 1;\n" ] );
		$this->listed( [ 'foreign' => true ] + Targets::get( 'plugin:' . self::$slug ) );
		$names = ( new \ReflectionMethod( Checker::class, 'php_files' ) )->invoke( null, Targets::get( 'plugin:' . self::$slug ), Store::by_key( 'plugin:' . self::$slug )['id'] );
		$this->assertSame( [ 'z/y/deep.php', 'a/x-de_DE.l10n.php', 'a/x-fr_FR.l10n.php' ], array_slice( $names, -3 ) );
	}

	public function test_file_of_a_security_plugin_in_the_main_folder_is_information(): void {
		$dir = WP_PLUGIN_DIR . '/wordfence';
		if ( file_exists( $dir ) ) {
			$this->markTestSkipped( 'That plugin is installed here.' );
		}
		$note = new \ReflectionMethod( Checker::class, 'note' );
		$def  = $this->main_folder( 'area:root', [ 'wordfence-waf.php' => "<?php\n\$alastor_int = 1;\n" ] );
		$ask  = static fn( bool $first ) => $note->invoke( null, $def, 'wordfence-waf.php', $def['base'] . '/wordfence-waf.php', true, $first );
		$this->assertSame( 'first', $ask( true ) );
		mkdir( $dir );
		file_put_contents( $dir . '/wordfence.php', "<?php\n" );
		try {
			$this->assertSame( 'known', $ask( true ) );
			$this->assertSame( '', $ask( false ), 'One that comes later is an alarm.' );
		} finally {
			unlink( $dir . '/wordfence.php' );
			rmdir( $dir );
		}
	}

	public function test_unknown_php_files_of_wordpress(): void {
		$code = "<?php\n\$alastor_int = 1;\n";
		$def  = $this->main_folder( 'core', [ 'index.php' => $code, 'wp-load.php' => $code, 'wp-salt.php' => "<?php\ndefine('AUTH_KEY','x');\n", 'wp-odd.php' => $code, 'wp-includes/f0.php' => $code ] );
		// Without an official list WordPress itself is only recorded, but its main folder is known.
		$this->web['core/checksums/'] = [ 200, '{"checksums":false}' ];
		$this->assertSame( [ 'wp-odd.php' => [ 'unexpected', 'first', 0, 'low' ], 'wp-salt.php' => [ 'unexpected', 'keys', 1, 'info' ] ], $this->listed( $def ) );
		// With one.
		$sums = [];
		foreach ( [ 'index.php', 'wp-load.php', 'wp-includes/f0.php' ] as $n ) {
			$sums[ $n ] = md5( $code );
		}
		for ( $i = 1; $i < 120; $i++ ) {
			$sums[ "wp-includes/f$i.php" ] = md5( $code );
			$this->main_folder( 'core', [ "wp-includes/f$i.php" => $code ] );
		}
		$this->main_folder( 'core', [ 'wp-includes/note.php' => "<?php\n// x\n", 'wp-includes/index.php' => "<?php\n// Silence is golden.\n", 'wp-includes/odd.php' => $code ] );
		$this->web['core/checksums/'] = [ 200, wp_json_encode( [ 'checksums' => $sums ] ) ];
		delete_transient( 'alastor_integrity_no_' . md5( 'ref:core:wordpress:' . $def['version'] . ':' . Reference::locale() ) );
		$this->assertSame( [
			'index.php'   => [ 'unexpected', 'comments', 0, 'low' ],
			'note.php'    => [ 'unexpected', 'comments', 0, 'low' ],
			'odd.php'     => [ 'unexpected', '', 0, 'high' ],
			'wp-odd.php'  => [ 'unexpected', '', 0, 'high' ],
			'wp-salt.php' => [ 'unexpected', 'keys', 1, 'info' ],
		], $this->listed( $def ) );
	}

	public function test_only_a_file_that_sets_keys_and_nothing_else_counts_as_one(): void {
		$dir = $this->plugin . '/k.php';
		$ask = new \ReflectionMethod( Checker::class, 'only_keys' );
		$is  = static function ( string $text ) use ( $dir, $ask ): bool {
			file_put_contents( $dir, $text );
			return $ask->invoke( null, $dir );
		};
		$this->assertTrue( $is( "<?php\ndefine('AUTH_KEY','x');\n/* b */ define( 'AUTH_SALT', \"y\" );\n?>\n" ) );
		foreach ( [
			'nothing'         => "<?php\n",
			'another setting' => "<?php define('WP_CONTENT_DIR','/x');",
			'more code'       => "<?php define('AUTH_KEY','x'); \$alastor_int = 1;",
			'a call'          => "<?php define('AUTH_KEY', strrev('x'));",
			'a variable'      => "<?php define('AUTH_KEY', \"\$alastor_int\");",
			'another call'    => "<?php strrev('AUTH_KEY','x');",
			'a called text'   => "<?php 'define'('AUTH_KEY','x');",
			'text around it'  => "x <?php define('AUTH_KEY','x');",
			'text after it'   => "<?php define('AUTH_KEY','x'); ?> x",
		] as $what => $text ) {
			$this->assertFalse( $is( $text ), $what );
		}
	}

	public function test_a_new_plugin_without_official_data_names_its_php_files(): void {
		$this->publish();
		$this->check();
		$job = Jobs::dispatch( CheckJob::TYPE, [ 'part' => 'plugin:' . self::$slug ] );
		$this->assertSame( 'completed', is_int( $job ) ? Jobs::run_to_end( $job, 60 )->state : $job->get_error_message() );
		$new   = self::$slug . '-two';
		$dir   = str_replace( '\\', '/', WP_PLUGIN_DIR ) . '/' . $new;
		$files = [ "$new.php" => $this->head(), 'zz/deep/last.php' => "<?php\n\$alastor_int = 1;\n", 'index.php' => "<?php\n// Silence is golden.\n", 'readme.txt' => 'x' ];
		for ( $i = 1; $i < 12; $i++ ) {
			$files[ sprintf( 'inc/f%02d.php', $i ) ] = "<?php\n\$alastor_int = $i;\n";
		}
		$look = function () use ( $new ): array {
			wp_cache_delete( 'plugins', 'plugins' );
			$this->listed( Targets::get( "plugin:$new" ) );
			return Findings::get( Store::by_key( "plugin:$new" )['finding_id'] );
		};
		try {
			foreach ( $files as $name => $text ) {
				wp_mkdir_p( dirname( "$dir/$name" ) );
				file_put_contents( "$dir/$name", $text );
			}
			$f = $look();
			$this->assertSame( [ 'integrity.new_part', 'low' ], [ $f['type'], $f['severity'] ] );
			$this->assertStringEndsWith( "PHP files in it: $new.php, inc/f01.php, inc/f02.php, inc/f03.php, inc/f04.php, inc/f05.php, inc/f06.php, inc/f07.php, inc/f08.php, inc/f09.php and 4 more.", $f['reason'] );
			$this->assertCount( 14, $f['evidence']['files'] );
			$this->assertSame( [ 'zz/deep/last.php', 'index.php' ], array_slice( $f['evidence']['files'], -2 ), 'Files that do nothing come last.' );
			$this->assertSame( $f['reason'], $look()['reason'], 'The next check says the same.' );
			$this->assertSame( 1, Findings::query( [ 'object' => "$new/$new.php", 'module' => 'integrity' ] )['total'], 'One message for the whole plugin.' );
		} finally {
			$this->remove( $dir );
		}
	}

	public function test_a_changed_file_of_the_host_is_listed_without_alarm(): void {
		$this->publish();
		file_put_contents( $this->plugin . '/inc/a.php', "\n// added line\n", FILE_APPEND );
		file_put_contents( $this->plugin . '/inc/extra.php', "<?php\n\$alastor_int = 1;\n" );
		$content = str_replace( '\\', '/', WP_CONTENT_DIR );
		$look    = [
			str_replace( '\\', '/', ABSPATH ) . 'wp-load.php' => [ '/wordpress/core/wp-load.php', 0, false ],
			$content                                         => [ '/srv/htdocs/wp-content', 1000, true ],
			dirname( $content )                              => [ '/srv/htdocs', 1000, true ],
			$this->plugin . '/inc/a.php'                     => [ '/wordpress/plugins/a.php', 0, false ],
			$this->plugin . '/inc/extra.php'                 => [ '/srv/htdocs/wp-content/extra.php', 1000, false ],
		] + array_fill_keys( [ '/', '/wordpress', '/wordpress/core', '/wordpress/plugins' ], [ '', 0, false ] );
		\Alastor\Core\Host::$me   = 1000;
		\Alastor\Core\Host::$look = static function ( string $p ) use ( $look ): ?array {
			$f = $look[ str_replace( '\\', '/', $p ) ] ?? null;
			return $f ? [ 'real' => $f[0] ?: $p, 'owner' => $f[1], 'writable' => $f[2], 'links' => 1 ] : null;
		};
		try {
			$this->check();
		} finally {
			\Alastor\Core\Host::$me   = null;
			\Alastor\Core\Host::$look = null;
		}
		$own = $this->item( 'inc/a.php' );
		$this->assertSame( [ 'unchecked', 'host', 0 ], [ $own['state'], $own['why'], $own['finding_id'] ] );
		$this->assertSame( 'unexpected', $this->item( 'inc/extra.php' )['state'], 'A file PHP could have written keeps its alarm.' );
	}

	public function test_finding_closes_when_the_file_is_back(): void {
		$text = $this->publish();
		file_put_contents( $this->plugin . '/inc/a.php', 'x' );
		$this->check();
		$id = $this->item( 'inc/a.php' )['finding_id'];
		$this->assertSame( 'new', Findings::get( $id )['status'] );
		file_put_contents( $this->plugin . '/inc/a.php', $text['inc/a.php'] );
		$row = $this->check();
		$this->assertNull( $this->item( 'inc/a.php' ) );
		$this->assertSame( 'resolved', Findings::get( $id )['status'] );
		$events = array_column( Store::history( [ 'component' => $row['id'] ] )['items'], 'event' );
		$this->assertSame( [ 'back', 'modified' ], $events );
	}

	public function test_repeating_a_check_adds_no_history_and_keeps_a_dismissal(): void {
		$this->publish();
		file_put_contents( $this->plugin . '/inc/a.php', 'x' );
		$row = $this->check();
		$id  = $this->item( 'inc/a.php' )['finding_id'];
		Findings::set_status( $id, 'dismissed', 'own edit' );
		$this->check();
		$this->assertSame( 1, Store::history( [ 'component' => $row['id'] ] )['total'] );
		$this->assertSame( 'dismissed', Findings::get( $id )['status'] );
	}

	public function test_small_slices_give_the_same_result(): void {
		$this->publish();
		for ( $i = 0; $i < 60; $i++ ) {
			file_put_contents( $this->plugin . "/inc/x$i.php", "<?php\n\$a = $i;\n" );
		}
		$row = $this->check( 0.0001 );
		$this->assertSame( 64, $row['files'] );
		$this->assertSame( 60, Store::items( [ 'component' => $row['id'], 'state' => [ 'unexpected' ] ] )['total'] );
	}

	public function test_unknown_plugin_gets_a_baseline_and_is_never_called_official(): void {
		$row = $this->check();
		$this->assertSame( [ 'local', 'unknown', 'ok' ], [ $row['origin'], $row['why'], $row['state'] ] );
		$base = Store::base( $row['id'] );
		$this->assertContains( $base['source'], [ 'first_check', 'new_part' ] );
		$this->assertSame( 4, $base['files'] );
		$this->assertSame( '1.0', $base['version'] );
		file_put_contents( $this->plugin . '/inc/a.php', "<?php\n\$changed = 1;\n" );
		unlink( $this->plugin . '/inc/b.php' );
		file_put_contents( $this->plugin . '/new.php', "<?php\n\$new = 1;\n" );
		$row = $this->check();
		$this->assertSame( 'changed', $row['state'] );
		$this->assertSame( [ 'modified', 'missing', 'unexpected' ], [ $this->item( 'inc/a.php' )['state'], $this->item( 'inc/b.php' )['state'], $this->item( 'new.php' )['state'] ] );
		$f = Findings::get( $this->item( 'inc/a.php' )['finding_id'] );
		$this->assertStringContainsString( 'does not prove', $f['limitation'] );
		$this->assertFalse( Restorer::possible( $this->item( 'inc/a.php' ) ) );
	}

	public function test_accepting_one_file_and_the_whole_part(): void {
		$this->check();
		file_put_contents( $this->plugin . '/inc/a.php', "<?php\n\$changed = 1;\n" );
		file_put_contents( $this->plugin . '/new.php', "<?php\n\$new = 1;\n" );
		$row = $this->check();
		$one = $this->item( 'inc/a.php' );
		$this->assertTrue( Checker::accept( $row['id'], '', $one['path'] ) );
		$this->assertSame( 'resolved', Findings::get( $one['finding_id'] )['status'] );
		$this->assertContains( Store::base( $row['id'] )['source'], [ 'first_check', 'new_part' ], 'One accepted file is not a review of all.' );
		$this->check();
		$this->assertNull( $this->item( 'inc/a.php' ) );
		$this->assertNotNull( $this->item( 'new.php' ) );
		$this->assertTrue( Checker::accept( $row['id'], 'checked by hand' ) );
		$row  = $this->check();
		$this->assertSame( 'ok', $row['state'] );
		$bases = Store::bases( $row['id'] );
		$this->assertCount( 3, $bases );
		$this->assertSame( [ 'accepted', 'checked by hand', true, 5 ], [ $bases[0]['source'], $bases[0]['note'], $bases[0]['active'], $bases[0]['files'] ] );
		$this->assertCount( 1, array_filter( $bases, static fn( $b ) => $b['active'] ) );
	}

	public function test_accept_takes_the_reviewed_state_and_not_a_later_one(): void {
		$this->check();
		file_put_contents( $this->plugin . '/inc/a.php', "<?php\n\$changed = 1;\n" );
		$row = $this->check();
		file_put_contents( $this->plugin . '/inc/a.php', "<?php\n\$changed_again = 1;\n" );
		Checker::accept( $row['id'] );
		$this->check();
		$this->assertSame( 'modified', $this->item( 'inc/a.php' )['state'] );
	}

	public function test_new_version_of_a_private_plugin_is_one_finding(): void {
		$this->check();
		$this->plugin_files( [ self::$slug . '.php' => $this->head( '1.1' ), 'inc/a.php' => "<?php\n\$v = 2;\n" ] );
		$row = $this->check();
		$this->assertSame( 0, $this->item( 'inc/a.php' )['finding_id'] );
		$f = Findings::get( $row['finding_id'] );
		$this->assertSame( 'integrity.version', $f['type'] );
		$this->assertStringContainsString( '1.0', $f['title'] );
		$run = Findings::run_action( $f['id'], Restorer::ACCEPT );
		$this->assertTrue( $run['ok'] );
		$this->assertSame( '1.1', Store::base( $row['id'] )['version'] );
		$this->assertSame( 'ok', $this->check()['state'] );
	}

	public function test_network_failure_is_not_reported_as_tampering_or_as_clean(): void {
		$this->web['plugin-checksums'] = new \WP_Error( 'http_request_failed', 'no connection' );
		$row = $this->check();
		$this->assertSame( 'unavailable', $row['state'] );
		$this->assertStringContainsString( 'no connection', $row['error'] );
		$this->assertSame( 0, $row['checked_at'] );
		$this->assertSame( 0, Store::items( [ 'component' => $row['id'] ] )['total'] );
		$this->assertNull( Store::base( $row['id'] ) );
	}

	public function test_stored_checksums_are_used_without_the_network(): void {
		$this->publish();
		$this->check();
		$this->web   = [ 'wordpress.org' => new \WP_Error( 'http_request_failed', 'no connection' ) ];
		$this->asked = [];
		file_put_contents( $this->plugin . '/inc/a.php', 'x' );
		$this->assertSame( 'official', $this->check()['origin'] );
		$this->assertSame( 'modified', $this->item( 'inc/a.php' )['state'] );
		$this->assertSame( [], $this->asked );
	}

	public function test_what_wordpress_org_does_not_know_is_not_sent(): void {
		$file = self::$slug . '/' . self::$slug . '.php';
		$was  = get_site_transient( 'update_plugins' );
		$list = static fn( array $known ) => set_site_transient( 'update_plugins', (object) [ 'last_checked' => time(), 'checked' => [ $file => '1.0' ], 'response' => [], 'no_update' => $known ] );
		try {
			$list( [] );
			$row = $this->check();
			$this->assertSame( [ 'local', 'not_listed' ], [ $row['origin'], $row['why'] ] );
			$list( [ $file => (object) [ 'id' => 'updates.example.com/x' ] ] );
			$this->assertSame( 'not_listed', $this->check()['why'], 'another update server' );
			$this->assertSame( [], $this->asked );
			$list( [ $file => (object) [ 'id' => 'w.org/plugins/' . self::$slug ] ] );
			$this->publish();
			$this->assertSame( 'official', $this->check()['origin'] );
		} finally {
			set_site_transient( 'update_plugins', $was );
		}
	}

	public function test_the_comparison_with_wordpress_org_can_be_switched_off(): void {
		$this->publish();
		$this->asked = [];
		add_filter( 'alastor_may_ask_wporg', '__return_false', 99 );
		try {
			$this->assertSame( 'not_allowed', $this->check()['why'] );
			$this->assertSame( [], $this->asked );
		} finally {
			remove_filter( 'alastor_may_ask_wporg', '__return_false', 99 );
		}
		$this->assertSame( 'official', $this->check()['origin'] );
	}

	public function test_other_plugin_with_the_same_name_and_foreign_update_address(): void {
		$this->web[ 'plugin-checksums/' . self::$slug ] = [ 200, wp_json_encode( [ 'plugin' => self::$slug, 'version' => '1.0', 'files' => [ 'x.php' => [ 'md5' => md5( 'x' ) ], 'y.php' => [ 'md5' => md5( 'y' ) ], 'z.php' => [ 'md5' => md5( 'z' ) ] ] ] ) ];
		$row = $this->check();
		$this->assertSame( [ 'local', 'other_plugin' ], [ $row['origin'], $row['why'] ] );
		$this->asked = [];
		$this->plugin_files( [ self::$slug . '.php' => $this->head( '1.0', "Update URI: https://plugins.example.com/x\n" ) ] );
		$this->assertSame( 'foreign', $this->check()['why'] );
		$this->assertSame( [], $this->asked, 'The name of a private plugin is not sent.' );
	}

	public function test_losing_the_official_data_is_reported(): void {
		$this->publish();
		$this->check();
		$this->plugin_files( [ self::$slug . '.php' => $this->head( '9.9.9' ) ] );
		$row = $this->check();
		$this->assertSame( 'local', $row['origin'] );
		$this->assertSame( 'integrity.unverifiable', Findings::get( $row['finding_id'] )['type'] );
		$row = $this->check();
		$this->assertSame( 'integrity.unverifiable', Findings::get( $row['finding_id'] )['type'], 'It stays until somebody reviews it.' );
		Checker::accept( $row['id'] );
		$this->assertSame( 0, $this->check()['finding_id'] );
		delete_transient( 'alastor_integrity_no_' . md5( 'ref:plugin:' . self::$slug . ':9.9.9' ) );
	}

	public function test_restore_modified_file(): void {
		$text = $this->publish();
		file_put_contents( $this->plugin . '/inc/a.php', "<?php\n\$bad = 1;\n" );
		$this->check();
		$item = $this->item( 'inc/a.php' );
		$path = '/findings/' . $item['finding_id'] . '/actions/' . Restorer::ACTION;
		$show = $this->rest( 'POST', $path . '/preview' );
		$this->assertSame( 200, $show->get_status(), wp_json_encode( $show->get_data() ) );
		$this->assertStringContainsString( '+// one', $show->get_data()['preview']['diff']['text'] );
		$this->assertSame( 409, $this->rest( 'POST', $path, [ 'token' => 'wrong' ] )->get_status() );
		$done = $this->rest( 'POST', $path, [ 'token' => $show->get_data()['token'] ] );
		$this->assertSame( 200, $done->get_status(), wp_json_encode( $done->get_data() ) );
		$this->assertSame( $text['inc/a.php'], file_get_contents( $this->plugin . '/inc/a.php' ) );
		$this->assertSame( "<?php\n\$bad = 1;\n", Vault::read( $done->get_data()['undo_id'] ) );
		$this->assertSame( 'resolved', Findings::get( $item['finding_id'] )['status'] );
		$this->assertNull( $this->item( 'inc/a.php' ) );
		$this->assertSame( [], glob( $this->plugin . '/inc/.alastor-*' ) );
		$this->assertSame( 'ok', $this->check()['state'] );
	}

	public function test_restore_leaves_a_file_alone_that_already_matches(): void {
		$text = $this->publish();
		file_put_contents( $this->plugin . '/inc/a.php', 'mine' );
		$this->check();
		$item = $this->item( 'inc/a.php' );
		file_put_contents( $this->plugin . '/inc/a.php', $text['inc/a.php'] );
		clearstatcache();
		$show = Restorer::preview( $item );
		$this->assertIsArray( $show );
		$this->assertTrue( $show['nothing'] );
		$this->assertSame( '/integrity', $show['next']['link'] );
		$copies = count( Vault::list( [ 'search' => self::$slug, 'limit' => 200 ] ) );
		$done   = Restorer::run( $item );
		$this->assertInstanceOf( \WP_Error::class, $done );
		$this->assertSame( 'alastor_same', $done->get_error_code() );
		$this->assertSame( $text['inc/a.php'], file_get_contents( $this->plugin . '/inc/a.php' ) );
		$this->assertCount( $copies, Vault::list( [ 'search' => self::$slug, 'limit' => 200 ] ) );
		$this->assertSame( 'ok', $this->check()['state'], 'The next check settles the finding.' );
	}

	public function test_restore_missing_file_in_a_missing_folder(): void {
		$text = $this->publish();
		unlink( $this->plugin . '/inc/a.php' );
		unlink( $this->plugin . '/inc/b.php' );
		rmdir( $this->plugin . '/inc' );
		$this->check();
		$done = Restorer::run( $this->item( 'inc/a.php' ) );
		$this->assertIsArray( $done, is_wp_error( $done ) ? $done->get_error_message() : '' );
		$this->assertSame( $text['inc/a.php'], file_get_contents( $this->plugin . '/inc/a.php' ) );
	}

	public function test_restore_refuses_a_copy_with_a_wrong_checksum(): void {
		$this->publish();
		file_put_contents( $this->plugin . '/inc/a.php', 'mine' );
		$this->check();
		$this->web[ 'plugins.svn.wordpress.org/' . self::$slug . '/tags/1.0/inc/a.php' ] = [ 200, 'something else' ];
		$done = Restorer::run( $this->item( 'inc/a.php' ) );
		$this->assertInstanceOf( \WP_Error::class, $done );
		$this->assertSame( 'mine', file_get_contents( $this->plugin . '/inc/a.php' ) );
	}

	public function test_restore_refuses_when_the_file_changed_after_the_preview(): void {
		$this->publish();
		file_put_contents( $this->plugin . '/inc/a.php', 'mine' );
		$this->check();
		$path = '/integrity/files/' . $this->item( 'inc/a.php' )['id'] . '/restore';
		$show = $this->rest( 'POST', $path . '/preview' )->get_data();
		file_put_contents( $this->plugin . '/inc/a.php', 'mine, later' );
		$this->assertSame( 409, $this->rest( 'POST', $path, [ 'token' => $show['token'] ] )->get_status() );
		$this->assertSame( 'mine, later', file_get_contents( $this->plugin . '/inc/a.php' ) );
	}

	public function test_theme_is_compared_with_its_package(): void {
		$slug = self::$slug . '-theme';
		$zip  = get_temp_dir() . self::$slug . '.zip';
		$za   = new \ZipArchive();
		$za->open( $zip, \ZipArchive::CREATE | \ZipArchive::OVERWRITE );
		$za->addFromString( "$slug/style.css", 'official' );
		$za->addFromString( "$slug/functions.php", '<?php // official' );
		$za->addFromString( "$slug/../../out.php", 'x' );
		$za->addFromString( 'elsewhere/a.php', 'x' );
		$za->close();
		$this->web[ "downloads.wordpress.org/theme/$slug.2.0.zip" ] = [ 200, file_get_contents( $zip ) ];
		unlink( $zip );
		$dir = WP_CONTENT_DIR . '/uploads/' . self::$slug . '-x';
		wp_mkdir_p( $dir );
		file_put_contents( "$dir/style.css", 'official' );
		file_put_contents( "$dir/functions.php", '<?php // changed' );
		$def = [ 'key' => "theme:$slug", 'type' => 'theme', 'slug' => $slug, 'name' => 'T', 'version' => '2.0', 'main' => '', 'foreign' => false, 'base' => str_replace( '\\', '/', $dir ), 'dirs' => [], 'files' => [], 'exclude' => [], 'code' => false ];
		$ref = Reference::resolve( $def );
		$this->assertSame( 'package', $ref['origin'] );
		$this->assertStringContainsString( 'no checksums for themes', $ref['source'] );
		$list = Store::get_list( $ref['owner'] );
		$this->assertSame( [ 'functions.php', 'style.css' ], array_values( array_intersect( [ 'functions.php', 'style.css' ], array_keys( $list ) ) ) );
		$this->assertCount( 2, $list, 'Paths outside the theme are ignored.' );
		$this->assertSame( '<?php // official', Reference::copy( $def, 'functions.php' ), 'Without a single file on the server the package is used.' );
	}

	/** Publishes a theme whose copy inside WordPress was built differently, and puts that copy on the site. */
	private function bundled_theme( string $style_in_core = '' ): array {
		$slug  = self::$slug . '-bundled';
		$style = "/*\nVersion: 1.0\n*/";
		$zip   = get_temp_dir() . self::$slug . '-b.zip';
		$za    = new \ZipArchive();
		$za->open( $zip, \ZipArchive::CREATE | \ZipArchive::OVERWRITE );
		foreach ( [ 'style.css' => $style, 'style.min.css' => 'a{x:1;y:2}', 'functions.php' => "<?php\n\$own = 1;\n", 'package.js' => '1' ] as $n => $text ) {
			$za->addFromString( "$slug/$n", $text );
		}
		$za->close();
		$this->web[ "downloads.wordpress.org/theme/$slug.1.0.zip" ] = [ 200, file_get_contents( $zip ) ];
		unlink( $zip );
		$copy = [ 'style.css' => $style, 'style.min.css' => 'a{y:2;x:1}', 'functions.php' => "<?php\n\$own = 1;\n", '.nvmrc' => '24' ];
		$sums = [];
		for ( $i = 0; $i < 120; $i++ ) {
			$sums[ "wp-includes/f$i.php" ] = md5( (string) $i );
		}
		foreach ( $copy as $n => $text ) {
			$sums[ "wp-content/themes/$slug/$n" ] = md5( 'style.css' === $n && '' !== $style_in_core ? $style_in_core : $text );
		}
		$this->web['core/checksums/'] = [ 200, wp_json_encode( [ 'checksums' => $sums ] ) ];
		$dir = str_replace( '\\', '/', WP_CONTENT_DIR ) . '/uploads/' . $slug;
		wp_mkdir_p( $dir );
		foreach ( $copy as $n => $text ) {
			file_put_contents( "$dir/$n", $text );
		}
		$GLOBALS['wpdb']->query( 'DELETE FROM ' . Db::table( 'integrity_lists' ) . " WHERE owner LIKE 'ref:core-themes:%' OR owner LIKE 'ref:theme:$slug:%'" );
		Checker::reset();
		return [ 'key' => "theme:$slug", 'type' => 'theme', 'slug' => $slug, 'name' => 'T', 'version' => '1.0', 'main' => '', 'foreign' => false, 'base' => $dir, 'dirs' => [ $dir ], 'files' => [], 'exclude' => [], 'code' => false ];
	}

	/** @return array<string,string> State of every file that differs. */
	private function theme_differences( array $def, bool $refresh = false ): array {
		Checker::reset();
		$at = Checker::open( $def, ++self::$run, $refresh );
		while ( ! Checker::advance( $def, $at, new Budget( 10 ) ) ) {
			continue;
		}
		Checker::close( $def, $at );
		$this->assertSame( 'package', $at['origin'] );
		$out = [];
		foreach ( Store::items( [ 'component' => $at['id'] ] )['items'] as $i ) {
			$out[ basename( $i['path'] ) ] = $i['state'];
		}
		ksort( $out );
		return $out;
	}

	public function test_untouched_theme_of_wordpress_is_no_difference(): void {
		$def = $this->bundled_theme();
		$this->assertSame( [], $this->theme_differences( $def ), 'The copy inside WordPress is official.' );
		$this->assertSame( 'ok', Store::by_key( $def['key'] )['state'] );
		file_put_contents( $def['base'] . '/style.min.css', 'a{x:1;y:2}' );
		file_put_contents( $def['base'] . '/package.js', '1' );
		unlink( $def['base'] . '/.nvmrc' );
		$this->assertSame( [], $this->theme_differences( $def ), 'The package of the theme directory is official too.' );
		// A later WordPress release brings another version of the theme and leaves this one as it is.
		file_put_contents( $def['base'] . '/style.min.css', 'a{y:2;x:1}' );
		file_put_contents( $def['base'] . '/.nvmrc', '24' );
		$GLOBALS['wpdb']->query( 'DELETE FROM ' . Db::table( 'integrity_lists' ) . " WHERE owner LIKE 'ref:core-themes:%'" );
		$this->web['core/checksums/'] = [ 200, str_replace( md5( file_get_contents( $def['base'] . '/style.css' ) ), md5( 'newer' ), $this->web['core/checksums/'][1] ) ];
		$this->assertSame( [], $this->theme_differences( $def, true ) );
	}

	public function test_changed_theme_of_wordpress_is_reported(): void {
		$def = $this->bundled_theme();
		file_put_contents( $def['base'] . '/style.min.css', 'a{y:2;x:3}' );
		file_put_contents( $def['base'] . '/.nvmrc', '25' );
		file_put_contents( $def['base'] . '/extra.php', "<?php\n\$more = 1;\n" );
		unlink( $def['base'] . '/functions.php' );
		$this->assertSame( [ '.nvmrc' => 'modified', 'extra.php' => 'unexpected', 'functions.php' => 'missing', 'style.min.css' => 'modified' ], $this->theme_differences( $def ) );
		$item = Store::item( Store::by_key( $def['key'] )['id'], Paths::rel( $def['base'] . '/style.min.css' ) );
		$this->assertSame( 'integrity.modified', Findings::get( $item['finding_id'] )['type'] );
		// The copy inside WordPress has another version: its files do not count for this one.
		$def = $this->bundled_theme( 'other version' );
		unlink( $def['base'] . '/extra.php' );
		$this->assertSame( [ '.nvmrc' => 'unexpected', 'package.js' => 'missing', 'style.min.css' => 'modified' ], $this->theme_differences( $def ) );
	}

	public function test_theme_of_wordpress_that_the_directory_does_not_have(): void {
		$def = $this->bundled_theme();
		$this->web = array_filter( $this->web, static fn( $u ) => ! str_contains( $u, '.zip' ), ARRAY_FILTER_USE_KEY );
		$this->assertSame( [], $this->theme_differences( $def ) );
		$this->assertStringContainsString( 'comes with this theme', Store::by_key( $def['key'] )['source'] );
		// The list stays when style.css itself is changed later.
		file_put_contents( $def['base'] . '/style.css', "/*\nVersion: 1.0\n*/ a{}" );
		file_put_contents( $def['base'] . '/functions.php', "<?php\n\$own = 2;\n" );
		$this->assertSame( [ 'functions.php' => 'modified', 'style.css' => 'modified' ], $this->theme_differences( $def ) );
		$this->assertSame( [ 'functions.php' => 'modified', 'style.css' => 'modified' ], $this->theme_differences( $def, true ) );
		// Another version than the one inside WordPress is not compared with it.
		$def = $this->bundled_theme( 'other version' );
		$this->web = array_filter( $this->web, static fn( $u ) => ! str_contains( $u, '.zip' ), ARRAY_FILTER_USE_KEY );
		delete_transient( 'alastor_integrity_no_' . md5( 'ref:theme:' . $def['slug'] . ':1.0' ) );
		$this->assertSame( 'unknown', Reference::resolve( $def )['why'] );
	}

	public function test_core_list_uses_the_right_version_and_locale(): void {
		$sums = [];
		for ( $i = 0; $i < 120; $i++ ) {
			$sums[ "wp-includes/f$i.php" ] = md5( (string) $i );
		}
		$sums['wp-content/plugins/hello.php'] = md5( 'x' );
		$old = $GLOBALS['wp_local_package'] ?? null;
		$GLOBALS['wp_local_package'] = 'de_DE';
		$def = [ 'type' => 'core', 'slug' => 'wordpress', 'version' => '0.0.1-' . self::$slug, 'foreign' => false ];
		$this->web['locale=de_DE'] = [ 200, wp_json_encode( [ 'checksums' => $sums ] ) ];
		$ref = Reference::resolve( $def );
		$this->assertSame( 'official', $ref['origin'] );
		$this->assertStringContainsString( 'version=0.0.1-' . self::$slug . '&locale=de_DE', $this->asked[0] );
		$list = Store::get_list( $ref['owner'] );
		$this->assertCount( 120, $list, 'Bundled plugins are checked on their own.' );
		// Only the English list exists: files that differ between editions are not compared.
		$this->web = [ 'locale=de_DE' => [ 200, '{"checksums":false}' ], 'locale=en_US' => [ 200, wp_json_encode( [ 'checksums' => $sums + [ 'wp-includes/version.php' => md5( 'v' ) ] ] ) ] ];
		$ref  = Reference::resolve( $def, true );
		$this->assertSame( [ '' ], Store::get_list( $ref['owner'] )['wp-includes/version.php'] );
		$GLOBALS['wp_local_package'] = $old;
	}

	public function test_links_and_excluded_folders_are_not_called_clean(): void {
		$old = $this->settings['exclude'];
		Settings::update( 'integrity', [ 'exclude' => [ 'wp-content/plugins/' . self::$slug . '/inc' ] ] );
		$this->publish();
		unlink( $this->plugin . '/inc/a.php' );
		$row = $this->check();
		Settings::update( 'integrity', [ 'exclude' => $old ] );
		$this->assertSame( 1, $row['excluded'] );
		$this->assertSame( 2, $row['files'] );
		$this->assertNull( $this->item( 'inc/a.php' ), 'Nothing is claimed about a folder that was left out.' );
		$this->expectException( \InvalidArgumentException::class );
		Settings::update( 'integrity', [ 'exclude' => [ 'wp-content/plugins' ] ] );
	}

	public function test_harmless_files_are_read_and_not_run(): void {
		$dir = $this->plugin . '/h/';
		wp_mkdir_p( $dir );
		$is = static function ( string $name, string $text ) use ( $dir ): bool {
			file_put_contents( $dir . $name, $text );
			return Checker::harmless( $dir . $name );
		};
		$this->assertTrue( $is( 'index.php', "<?php\n// Silence is golden.\n" ) );
		$this->assertFalse( $is( 'a.php', "<?php\n\$x = 1;\n" ) );
		$this->assertFalse( $is( 'b.php', "<?php // x ?>\nprinted" ) );
		$this->assertTrue( $is( 'de_DE.l10n.php', "<?php\nreturn ['domain'=>'x','messages'=>['Yes'=>'Ja','a' . \"\\0\" . 'b'=>'c']];" ) );
		$this->assertFalse( $is( 'fr_FR.l10n.php', "<?php\nstrlen( 'x' ); return ['a'=>'b'];" ) );
		$this->assertTrue( $is( '.htaccess', "Require all denied\n" ) );
		$this->assertFalse( $is( '.htaccess', "AddHandler x .jpg\n" ) );
		$home = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$this->assertTrue( $is( '.htaccess', "RewriteEngine On\nRewriteRule ^ \"{$home}index.php\" [L]\nRewriteRule .* - [F,L]\nRequire all denied\n" ) );
		$this->assertFalse( $is( '.htaccess', "RewriteEngine On\nRewriteRule ^ https://example.org/ [L]\n" ) );
		$this->assertFalse( $is( '.htaccess', "RewriteRule ^ /other.php [L]\n" ) );
	}

	public function test_file_lists_survive_storage(): void {
		$list = [ 'a b/ü.php' => [ md5( 'a' ), md5( 'b' ) ], "odd\tname.php" => [ hash( 'sha256', 'c' ) ], 'none.php' => [ '' ] ];
		for ( $i = 0; $i < 7000; $i++ ) {
			$list[ "dir/file$i.php" ] = [ hash( 'sha256', (string) $i ) ];
		}
		Store::put_list( 'ref:' . self::$slug, $list );
		$this->assertSame( $list, Store::get_list( 'ref:' . self::$slug ) );
		Store::put_list( 'ref:' . self::$slug, [] );
		$this->assertSame( [], Store::get_list( 'ref:' . self::$slug ) );
		Store::drop_list( 'ref:' . self::$slug );
		$this->assertNull( Store::get_list( 'ref:' . self::$slug ) );
	}

	public function test_comparison_text(): void {
		$old = implode( "\n", range( 1, 40 ) ) . "\n";
		$new = str_replace( [ "\n10\n", "\n30\n" ], [ "\n10\nadded\n", "\n" ], $old );
		$d   = Differ::compare( $old, $new );
		$this->assertSame( "@@ -8,6 +8,7 @@\n 8\n 9\n 10\n+added\n 11\n 12\n 13\n@@ -27,7 +28,6 @@\n 27\n 28\n 29\n-30\n 31\n 32\n 33", $d['text'] );
		$this->assertSame( "@@ -0,0 +1,1 @@\n+a", Differ::compare( '', "a\n" )['text'] );
		$this->assertNull( Differ::compare( "a\0b", 'c' ) );
		$secret = Differ::compare( '', "define( 'DB_PASSWORD', 'hunter-two' );\ndefine('DB_USER','someone');\ndefine( 'AUTH_KEY', 'abc def' );\n" )['text'];
		foreach ( [ 'hunter-two', 'someone', 'abc def' ] as $s ) {
			$this->assertStringNotContainsString( $s, $secret );
		}
		$this->assertTrue( Differ::compare( '', str_repeat( "x\n", 50 ), 10 )['truncated'] );
	}

	public function test_comparison_rebuilds_the_new_text(): void {
		mt_srand( 7 );
		for ( $r = 0; $r < 60; $r++ ) {
			$a = array_map( static fn() => (string) mt_rand( 1, 6 ), range( 1, mt_rand( 1, 25 ) ) );
			$b = array_map( static fn() => (string) mt_rand( 1, 6 ), range( 1, mt_rand( 1, 25 ) ) );
			$d = Differ::compare( implode( "\n", $a ) . "\n", implode( "\n", $b ) . "\n", 1000, 100 );
			$left = $right = [];
			foreach ( '' === $d['text'] ? array_map( static fn( $l ) => ' ' . $l, $a ) : explode( "\n", $d['text'] ) as $l ) {
				if ( '@' !== $l[0] ) {
					'+' !== $l[0] && $left[]  = substr( $l, 1 );
					'-' !== $l[0] && $right[] = substr( $l, 1 );
				}
			}
			$this->assertSame( [ $a, $b ], [ $left, $right ] );
		}
	}

	public function test_code_in_uploads_is_reported_at_once(): void {
		$dir = WP_CONTENT_DIR . '/uploads/' . self::$slug;
		wp_mkdir_p( $dir );
		file_put_contents( "$dir/photo.php", "<?php\n\$x = 1;\n" );
		file_put_contents( "$dir/photo.jpg", 'picture' );
		$def = [ 'key' => 'area:uploads', 'type' => 'area', 'slug' => 'uploads', 'name' => 'Uploads', 'version' => '', 'main' => '', 'foreign' => false, 'base' => str_replace( '\\', '/', $dir ), 'dirs' => [ str_replace( '\\', '/', $dir ) ], 'files' => [], 'exclude' => [], 'code' => true ];
		global $wpdb;
		$t   = Db::table( 'integrity_components' );
		$old = Store::by_key( 'area:uploads' ); // The record of the site itself steps aside for a moment.
		$wpdb->update( $t, [ 'ckey' => 'area:kept' ], [ 'ckey' => 'area:uploads' ] );
		try {
			$at = Checker::open( $def, ++self::$run );
			Checker::advance( $def, $at, new Budget( 10 ) );
			Checker::close( $def, $at );
			$this->assertSame( 1, $at['other'] );
			$item = Store::item( $at['id'], 'wp-content/uploads/' . self::$slug . '/photo.php' );
			$this->assertSame( 'high', Findings::get( $item['finding_id'] )['severity'] );
			$this->assertSame( 0, Store::base( $at['id'] )['files'] );
		} finally {
			foreach ( Store::bases( $at['id'] ) as $b ) {
				Store::drop_list( 'base:' . $b['id'] );
			}
			foreach ( [ 'items', 'bases', 'history' ] as $x ) {
				$wpdb->delete( Db::table( 'integrity_' . $x ), [ 'component_id' => $at['id'] ] );
			}
			Store::drop_list( 'snap:' . $at['id'] );
			$wpdb->delete( $t, [ 'id' => $at['id'] ] );
			if ( $old ) {
				$wpdb->update( $t, [ 'ckey' => 'area:uploads' ], [ 'id' => $old['id'] ] );
			}
		}
	}

	public function test_watched_file_can_be_compared_and_put_back(): void {
		$this->assertTrue( Checker::now( 'area:watch' ), 'The first look only takes the record.' );
		$old  = $this->settings['watch'];
		$path = 'wp-content/plugins/' . self::$slug . '/inc/a.php';
		$full = $this->plugin . '/inc/a.php';
		$text = file_get_contents( $full );
		$row  = Store::by_key( 'area:watch' );
		try {
			Settings::update( 'integrity', [ 'watch' => array_merge( $old, [ $path ] ) ] );
			$this->assertTrue( Checker::now( 'area:watch' ) );
			$this->assertNull( Store::item( $row['id'], $path ), 'A file added to the list is not a change.' );
			file_put_contents( $full, "<?php\n// another\n" );
			Checker::now( 'area:watch' );
			$item = Store::item( $row['id'], $path );
			$this->assertSame( 'modified', $item['state'] );
			$this->assertStringContainsString( '+// another', Restorer::comparison( $item )['text'] );
			$done = Restorer::run( $item );
			$this->assertIsArray( $done, is_wp_error( $done ) ? $done->get_error_message() : '' );
			$this->assertSame( $text, file_get_contents( $full ) );
		} finally {
			Settings::update( 'integrity', [ 'watch' => $old ] );
			Checker::now( 'area:watch' );
			$GLOBALS['wpdb']->delete( Db::table( 'integrity_history' ), [ 'component_id' => $row['id'], 'path' => $path ] );
		}
		unlink( $full );
		$gone = [ 'watch' => [ $path ] ];
		$this->assertSame( $gone['watch'], ( new \Alastor\Integrity\Module() )->sanitize( $gone + $this->settings, $gone + $this->settings )['watch'] );
		$config = [ 'path' => 'wp-config.php' ] + $item;
		$this->assertSame( [ 'local', false ], [ $config['origin'], Restorer::possible( $config ) ], 'ALASTOR never rewrites wp-config.php.' );
	}

	public function test_site_is_divided_without_gaps(): void {
		$all = Targets::all();
		foreach ( [ 'core', 'plugin:' . self::$slug, 'area:watch', 'area:root', 'area:content', 'area:uploads', 'area:plugins' ] as $k ) {
			$this->assertArrayHasKey( $k, $all );
		}
		$this->assertContains( Paths::config(), $all['area:watch']['files'] );
		$this->assertContains( 'wp-config.php', $all['area:root']['exclude'] );
		$this->assertContains( 'wp-content/plugins/' . self::$slug, $all['area:plugins']['exclude'] );
	}

	public function test_job_checks_one_part_and_rest_shows_it(): void {
		$this->publish();
		file_put_contents( $this->plugin . '/inc/a.php', 'x' );
		$this->check();
		$row  = Store::by_key( 'plugin:' . self::$slug );
		$made = $this->rest( 'POST', '/integrity/check', [ 'part_id' => $row['id'] ] );
		if ( 409 === $made->get_status() ) {
			$this->markTestSkipped( 'Another check is running on this site.' );
		}
		$this->assertSame( 200, $made->get_status(), wp_json_encode( $made->get_data() ) );
		$job = Jobs::run_to_end( $made->get_data()['job']['id'], 60 );
		$this->assertSame( 'completed', $job->state, $job->error );
		$this->assertSame( 1, $job->summary['parts'] );
		$list = $this->rest( 'GET', '/integrity/files', [ 'component' => $row['id'], 'important' => true ] )->get_data();
		$this->assertSame( 1, $list['total'] );
		$file = $this->rest( 'GET', '/integrity/files/' . $list['items'][0]['id'] )->get_data();
		$this->assertTrue( $file['can_restore'] );
		$this->assertStringContainsString( '+x', $file['comparison']['text'] );
		$this->assertSame( 200, $this->rest( 'GET', '/integrity/parts/' . $row['id'] )->get_status() );
		$this->assertArrayHasKey( 'counts', $this->rest( 'GET', '/integrity/summary' )->get_data() );
		wp_set_current_user( 0 );
		$this->assertContains( $this->rest( 'GET', '/integrity/summary' )->get_status(), [ 401, 403 ] );
	}

	public function test_start_checks_its_input(): void {
		$job = new CheckJob();
		$this->assertSame( [ 'part' => 'core' ], $job->scope( [ 'part' => 'core', 'refresh' => 'x', 'other' => 1 ] ) );
		$this->assertSame( [], $job->scope( [] ) );
		$this->assertInstanceOf( \WP_Error::class, $job->scope( [ 'part' => '../x' ] ) );
		$this->assertInstanceOf( \WP_Error::class, $job->scope( [ 'part' => [ 'core' ] ] ) );
	}

	public function test_official_copy_filter(): void {
		$text = $this->publish();
		$this->check();
		$got = apply_filters( 'alastor_official_copy', null, $this->plugin . '/inc/a.php' );
		$this->assertSame( [ $text['inc/a.php'], true ], [ $got['text'], $got['checked'] ] );
		$this->assertNull( apply_filters( 'alastor_official_copy', null, WP_CONTENT_DIR . '/index.php' ) );
	}
}
