<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Accounts\Accounts;
use Alastor\Core\{Budget, Crypto, Db, Findings, Jobs, Vault};
use Alastor\Persistence\{Actions, CheckJob, Map, ServerFiles, Store, Surface, Surfaces};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

/** Harmless fixtures only: names and texts that match a rule, nothing that does anything. */
final class PersistenceTest extends TestCase {

	use OwnTables;

	private static int $admin;
	private static array $saved = [];
	private array $users = [];
	private array $files = [];

	public static function tearDownAfterClass(): void {
		self::own_tables_off();
	}

	public static function setUpBeforeClass(): void {
		self::own_tables_on();
		self::$admin = (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'orderby' => 'ID', 'fields' => 'ID' ] )[0];
		wp_set_current_user( self::$admin );
		require_once ABSPATH . 'wp-admin/includes/user.php';
		// A base state, so that "new" means new for the test.
		self::check();
		Store::accept( [] );
	}

	protected function setUp(): void {
		wp_set_current_user( self::$admin );
	}

	protected function tearDown(): void {
		global $wpdb;
		foreach ( $this->files as $f ) {
			if ( is_file( $f ) ) {
				unlink( $f );
			}
		}
		foreach ( $this->users as $id ) {
			wp_delete_user( $id );
			$wpdb->delete( Db::table( 'events' ), [ 'object' => 'user:' . $id ] );
		}
		wp_unschedule_hook( 'altest_task' );
		wp_clear_scheduled_hook( 'alastor_persistence_soon' );
		delete_option( 'altest_option' );
		$wpdb->query( 'DROP TRIGGER IF EXISTS altest_trigger' );
		foreach ( (array) $wpdb->get_col( 'SELECT id FROM ' . Db::table( 'findings' ) . " WHERE module = 'persistence' AND (object LIKE '%altest%' OR title LIKE '%altest%')" ) as $id ) {
			$wpdb->delete( Db::table( 'findings' ), [ 'id' => $id ] );
			$wpdb->delete( Db::table( 'suppressions' ), [ 'finding_id' => $id ] );
			$wpdb->delete( Db::table( 'events' ), [ 'object' => 'finding:' . $id ] );
		}
		$wpdb->query( 'DELETE FROM ' . Db::table( 'persistence_items' ) . " WHERE label LIKE '%altest%'" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'persistence_copies' ) . " WHERE label LIKE '%altest%'" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE object LIKE '%altest%' OR context LIKE '%altest%'" );
		foreach ( Vault::list( [ 'search' => 'altest', 'limit' => 50 ] ) as $v ) {
			Vault::delete( $v['id'] );
			$wpdb->delete( Db::table( 'vault' ), [ 'id' => $v['id'] ] );
		}
	}

	private static function check( array $surfaces = [] ): \Alastor\Core\Job {
		foreach ( Jobs::active( CheckJob::TYPE ) as $old ) {
			Jobs::run_to_end( $old->id, 60 );
		}
		$id = Jobs::dispatch( CheckJob::TYPE, $surfaces ? [ 'surfaces' => $surfaces ] : [], 'test' );
		self::assertIsInt( $id );
		$job = Jobs::run_to_end( $id, 120 );
		self::assertContains( $job->state, [ 'completed', 'completed_with_warnings' ], (string) $job->error );
		return $job;
	}

	private function item( string $surface, string $search ): ?array {
		$row = Store::query( [ 'surface' => $surface, 'search' => $search ] )['items'][0] ?? null;
		return $row ? Store::get( $row['id'] ) : null;
	}

	private function user( string $role ): int {
		$login         = 'altest_' . strtolower( wp_generate_password( 8, false ) );
		$id            = wp_insert_user( [ 'user_login' => $login, 'user_pass' => wp_generate_password(), 'user_email' => "$login@example.org", 'role' => $role ] );
		$this->users[] = $id;
		return $id;
	}

	private function call( string $method, string $path, array $body = [] ): \WP_REST_Response {
		$q = new \WP_REST_Request( $method, '/alastor/v1' . $path );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		foreach ( $body as $k => $v ) {
			$q->set_param( $k, $v );
		}
		return rest_do_request( $q );
	}

	public function test_every_surface_says_what_it_covers(): void {
		$all = Surfaces::all();
		$this->assertCount( 17, $all );
		foreach ( $all as $s ) {
			foreach ( [ 'checks', 'needs', 'limits', 'doubt', 'fix' ] as $k ) {
				$this->assertNotSame( '', $s->about()[ $k ], $s->id() . " $k" );
			}
			$this->assertArrayHasKey( $s->effect(), Map::effects(), $s->id() );
			$this->assertContains( $s->group(), [ 'files', 'schedule', 'accounts', 'database' ] );
		}
		$this->assertSame( [], \Alastor\Core\Rules::errors() );
	}

	public function test_code_rules(): void {
		$hide = Surfaces::code( "<?php\nadd_action( 'pre_user_query', 'x' );", 'file' );
		$this->assertSame( 'AL-RET-005', $hide[0]['rule'] );
		$this->assertStringContainsString( '2', $hide[0]['text'] );
		$this->assertSame( [], Surfaces::code( '<?php add_filter( "the_content", "wpautop" ); $wpdb->exec( $_GET["a"] ); curl_exec( $c );', 'file' ) );
		$frame = '<ifr' . 'ame src="https://ads.example/x" width="0" height="0"></iframe>';
		$this->assertSame( 'AL-RET-103', Surfaces::code( $frame, 'post' )[0]['rule'] );
		$this->assertSame( [], Surfaces::code( '<ifr' . 'ame src="https://www.googletagmanager.com/ns.html?id=GTM-1" height="0" width="0" style="display:none"></iframe>', 'post' ) );
		$this->assertSame( [], Surfaces::code( '<iframe src="https://www.youtube.com/embed/x" width="100%" height="400"></iframe>', 'post' ) );
		$link = '<a href="https://a.example">a</a> ';
		$this->assertSame( 'AL-RET-104', Surfaces::code( '<div style="display:none">' . $link . $link . $link . '</div>', 'post' )[0]['rule'] );
	}

	public function test_kind_of_php(): void {
		$this->assertSame( 'empty', Surfaces::kind_of_php( "<?php\n// Silence is golden.\n" ) );
		$this->assertSame( 'empty', Surfaces::kind_of_php( "<?php defined( 'ABSPATH' ) || exit;" ) );
		$this->assertSame( 'data', Surfaces::kind_of_php( "<?php return array( 'a' => 'b', 'c' => [ 1, true ] );" ) );
		$this->assertSame( 'code', Surfaces::kind_of_php( '<?php echo 1;' ) );
		$this->assertSame( 'code', Surfaces::kind_of_php( '<?php return ( "str" . "len" )( $x );' ) );
	}

	public function test_server_files(): void {
		$rules = static fn( string $t, bool $w = false ) => array_column( ServerFiles::read( $t, ABSPATH . '.htaccess', $w ), 'severity', 'rule' );
		$this->assertSame( [], $rules( "# BEGIN WordPress\nRewriteEngine On\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule . /index.php [L]\n# END WordPress" ) );
		$this->assertSame( [], $rules( 'AddHandler application/x-httpd-ea-php82 .php .php8 .phtml' ) );
		$this->assertSame( [ 'prepend' => 'high' ], $rules( 'php_value auto_prepend_file "/tmp/x.php"' ) );
		$this->assertSame( [], $rules( 'auto_prepend_file = none' ) );
		$this->assertSame( [ 'handler' => 'high' ], $rules( 'AddType application/x-httpd-php .jpg' ) );
		$this->assertSame( [ 'handler' => 'high' ], $rules( 'php_flag engine on', true ) );
		$this->assertSame( [ 'redirect' => 'high' ], $rules( "RewriteCond %{HTTP_REFERER} google\\.com [NC]\nRewriteRule .* https://other.example/ [R,L]" ) );
		$this->assertSame( [], $rules( 'RewriteRule ^old$ ' . home_url( '/new' ) . ' [R=301,L]' ) );
	}

	public function test_scheduled_task_is_found_removed_noticed_again_and_put_back(): void {
		$args = [ 'http://files.example/a' ];
		wp_schedule_event( time() + 900, 'hourly', 'altest_task', $args );
		self::check( [ 'cron' ] );
		$item = $this->item( 'cron', 'altest_task' );
		$this->assertSame( 'new', $item['state'] );
		$finding = Findings::get( $item['finding_id'] );
		$this->assertSame( 'medium', $finding['severity'] );
		$this->assertContains( 'persistence.cron_remove', array_column( Findings::actions_for( $finding ), 'id' ) );
		$this->assertContains( 'schedule', array_column( Map::build()['groups'], 'id' ) );

		$preview = Findings::preview_action( $finding['id'], 'persistence.cron_remove' );
		$this->assertTrue( $preview['reversible'] );
		$this->assertNotFalse( wp_next_scheduled( 'altest_task', $args ), 'A preview changes nothing.' );
		$done = Findings::run_action( $finding['id'], 'persistence.cron_remove' );
		$this->assertTrue( $done['ok'] );
		$this->assertFalse( wp_next_scheduled( 'altest_task', $args ) );
		$this->assertSame( 'resolved', Findings::get( $finding['id'] )['status'] );

		// Something creates it again.
		wp_schedule_event( time() + 900, 'hourly', 'altest_task', $args );
		self::check( [ 'cron' ] );
		$again = Findings::get( $this->item( 'cron', 'altest_task' )['finding_id'] );
		$this->assertSame( $finding['id'], $again['id'] );
		$this->assertSame( 'reopened', $again['status'] );
		$this->assertSame( 1, $again['times_returned'] );
		$this->assertSame( 'high', $again['severity'] );

		wp_unschedule_hook( 'altest_task' );
		$this->assertTrue( Actions::undo( $done['undo_id'] )['ok'] );
		$this->assertNotFalse( wp_next_scheduled( 'altest_task', $args ) );
		$this->assertSame( 0, Store::get( $item['id'] )['removed_at'] );
	}

	public function test_new_administrator_lock_and_demote(): void {
		$id = $this->user( 'administrator' );
		self::check( [ 'admins' ] );
		$item = $this->item( 'admins', get_userdata( $id )->user_login );
		$this->assertSame( 'new', $item['state'] );
		$this->assertSame( 'high', Findings::get( $item['finding_id'] )['severity'] );

		$lock = Actions::run( 'user_lock', $item );
		$this->assertTrue( $lock['ok'] );
		$user = get_userdata( $id );
		$this->assertInstanceOf( \WP_Error::class, apply_filters( 'authenticate', $user, $user->user_login, 'x' ) );
		$this->assertInstanceOf( \WP_Error::class, apply_filters( 'allow_password_reset', true, $id ) );
		$this->assertEmpty( apply_filters( 'determine_current_user', $id ) );
		$this->assertContains( 'user_unlock', array_column( Actions::offered( Store::get( $item['id'] ) ), 'id' ) );
		$this->assertTrue( Actions::run( 'user_unlock', $item )['ok'] );
		$this->assertFalse( Accounts::is_locked( $id ) );

		$done = Actions::run( 'user_demote', $item );
		$this->assertTrue( $done['ok'] );
		$this->assertSame( [ 'subscriber' ], get_userdata( $id )->roles );
		$this->assertTrue( Actions::undo( $done['undo_id'] )['ok'] );
		$this->assertSame( [ 'administrator' ], get_userdata( $id )->roles );
	}

	public function test_own_account_and_last_administrator_are_protected(): void {
		$this->assertNotNull( Accounts::refuse( self::$admin ) );
		$id = $this->user( 'administrator' );
		$this->assertNull( Accounts::refuse( $id ) );
		wp_set_current_user( $id );
		$others = array_diff( array_keys( Accounts::privileged() ), [ $id, self::$admin ] );
		foreach ( $others as $o ) {
			update_user_meta( $o, Accounts::LOCK, 'test' );
		}
		update_user_meta( $id, Accounts::LOCK, 'test' );
		$this->assertNotNull( Accounts::refuse( self::$admin ), 'Every other administrator is locked.' );
		foreach ( array_merge( $others, [ $id ] ) as $o ) {
			delete_user_meta( $o, Accounts::LOCK );
		}
		$this->assertNull( Accounts::refuse( self::$admin ) );
	}

	public function test_hidden_and_direct_rights(): void {
		$id = $this->user( 'subscriber' );
		get_userdata( $id )->add_cap( 'manage_options' );
		$hide = static function ( $q ) use ( $id ): void {
			$q->query_where .= " AND ID <> $id";
		};
		add_action( 'pre_user_query', $hide );
		self::check( [ 'admins' ] );
		remove_action( 'pre_user_query', $hide );
		$item = $this->item( 'admins', get_userdata( $id )->user_login );
		$this->assertEqualsCanonicalizing( [ 'hidden', 'direct', 'new' ], array_column( $item['signals'], 'rule' ) );
		$this->assertSame( 'critical', Findings::get( $item['finding_id'] )['severity'] );
	}

	public function test_application_password_revoke_and_undo(): void {
		$id = $this->user( 'administrator' );
		[ , $entry ] = \WP_Application_Passwords::create_new_application_password( $id, [ 'name' => 'altest app' ] );
		self::check( [ 'app_passwords' ] );
		$item = $this->item( 'app_passwords', 'altest app' );
		$this->assertSame( 'new', $item['state'] );
		$this->assertStringNotContainsString( $entry['password'], (string) wp_json_encode( $item ), 'The hash is never stored in readable form.' );
		$done = Actions::run( 'app_revoke', $item );
		$this->assertTrue( $done['ok'] );
		$this->assertSame( [], \WP_Application_Passwords::get_user_application_passwords( $id ) );
		$this->assertTrue( Actions::undo( $done['undo_id'] )['ok'] );
		$this->assertSame( $entry['password'], \WP_Application_Passwords::get_user_application_passwords( $id )[0]['password'] );
	}

	public function test_changed_setting_is_restored(): void {
		$old = get_option( 'default_role' );
		try {
			update_option( 'default_role', 'administrator' );
			self::check( [ 'settings' ] );
			$item = $this->item( 'settings', 'default_role' );
			$this->assertSame( 'changed', $item['state'] );
			$this->assertStringContainsString( $old, end( $item['signals'] )['text'] );
			$fid = $item['finding_id'];
			$this->assertContains( 'persistence.option_restore', Findings::get( $fid )['actions'] );
			$done = Findings::run_action( $fid, 'persistence.option_restore' );
			$this->assertIsArray( $done, is_wp_error( $done ) ? $done->get_error_message() : "" );
			$this->assertTrue( $done['ok'] );
			$this->assertSame( $old, get_option( 'default_role' ) );
			$this->assertSame( 'known', $this->item( 'settings', 'default_role' )['state'] );
			$this->assertTrue( Actions::undo( $done['undo_id'] )['ok'] );
			$this->assertSame( 'administrator', get_option( 'default_role' ) );
		} finally {
			update_option( 'default_role', $old );
			self::check( [ 'settings' ] );
			$GLOBALS['wpdb']->delete( Db::table( 'findings' ), [ 'module' => 'persistence', 'object' => 'default_role' ] );
			$GLOBALS['wpdb']->delete( Db::table( 'persistence_copies' ), [ 'object' => 'default_role' ] );
		}
	}

	public function test_role_with_new_rights_is_restored(): void {
		$role = get_role( 'subscriber' );
		try {
			$role->add_cap( 'install_plugins' );
			self::check( [ 'roles' ] );
			$item = $this->item( 'roles', 'subscriber' );
			$this->assertSame( 'changed', $item['state'] );
			$this->assertSame( 'high', Findings::get( $item['finding_id'] )['severity'] );
			$done = Actions::run( "role_restore", $item );
			$this->assertIsArray( $done, is_wp_error( $done ) ? $done->get_error_message() : "" );
			$this->assertFalse( get_role( 'subscriber' )->has_cap( 'install_plugins' ) );
		} finally {
			get_role( 'subscriber' )->remove_cap( 'install_plugins' );
			$GLOBALS['wpdb']->delete( Db::table( 'findings' ), [ 'module' => 'persistence', 'object' => 'role:subscriber' ] );
			$GLOBALS['wpdb']->delete( Db::table( 'persistence_copies' ), [ 'object' => 'role:subscriber' ] );
		}
	}

	public function test_code_in_an_option_is_found_and_removed(): void {
		$text = "add_filter( 'all_plugins', 'altest' );";
		update_option( 'altest_option', $text, false );
		self::check( [ 'options' ] );
		$item = $this->item( 'options', 'altest_option' );
		$this->assertContains( 'AL-RET-006', array_column( $item['signals'], 'rule' ) );
		$done = Actions::run( 'option_delete', $item );
		$this->assertTrue( $done['ok'] );
		$this->assertFalse( get_option( 'altest_option' ) );
		$this->assertTrue( Actions::undo( $done['undo_id'] )['ok'] );
		$this->assertSame( $text, get_option( 'altest_option' ) );
		$this->assertInstanceOf( \WP_Error::class, Actions::preview( 'option_delete', [ 'object' => 'siteurl' ] + $item ) );
		$this->assertInstanceOf( \WP_Error::class, Actions::preview( 'option_delete', [ 'object' => 'alastor_vault_key' ] + $item ) );
	}

	public function test_a_new_script_of_another_website_is_information(): void {
		$tag = static fn( string $url ) => '<scr' . 'ipt src="' . $url . '"></scr' . 'ipt>';
		update_option( 'altest_option', [ 'text' => $tag( 'https://altest.example.org/a.js?key=secret' ) ], false );
		self::check( [ 'scripts' ] );
		$item = $this->item( 'scripts', 'altest.example.org/a.js' );
		$this->assertSame( [ 'new', 'altest_option', 'option' ], [ $item['state'], $item['object'], $item['object_type'] ] );
		$f = Findings::get( $item['finding_id'] );
		$this->assertSame( [ 'info', 'persistence.scripts' ], [ $f['severity'], $f['type'] ] );
		$this->assertStringNotContainsString( 'secret', (string) wp_json_encode( [ $item, $f ] ) );
		$this->assertNotContains( $f['id'], array_column( array_merge( ...array_column( Map::build()['groups'], 'footholds' ) ?: [ [] ] ), 'id' ), 'it is no way back in' );

		Store::accept( [ $item['id'] ] );
		self::check( [ 'scripts' ] );
		$this->assertSame( [ 'known', 0 ], [ $this->item( 'scripts', 'altest.example.org/a.js' )['state'], $this->item( 'scripts', 'altest.example.org/a.js' )['finding_id'] ] );

		update_option( 'altest_option', [ 'text' => $tag( 'https://altest.example.org/a.js' ) . $tag( '//altest.example.net/b' ) ], false );
		self::check( [ 'scripts' ] );
		$b = $this->item( 'scripts', 'altest.example.net/b' );
		$this->assertSame( [ 'known', 'new' ], [ $this->item( 'scripts', 'altest.example.org/a.js' )['state'], $b['state'] ] );

		delete_option( 'altest_option' );
		self::check( [ 'scripts' ] );
		$this->assertSame( 'gone', $this->item( 'scripts', 'altest.example.net/b' )['state'] );
		$this->assertSame( 'resolved', Findings::get( $b['finding_id'] )['status'] );
	}

	public function test_php_in_uploads_and_must_use_plugin(): void {
		$up            = wp_get_upload_dir()['basedir'] . '/altest-file.php';
		$quiet         = wp_get_upload_dir()['basedir'] . '/altest-quiet.php';
		$mu            = WPMU_PLUGIN_DIR . '/altest-loader.php';
		$made          = ! is_dir( WPMU_PLUGIN_DIR ) && mkdir( WPMU_PLUGIN_DIR );
		$this->files   = [ $up, $quiet, $mu ];
		file_put_contents( $up, '<?php echo "hello";' );
		file_put_contents( $quiet, "<?php\n// Silence is golden." );
		file_put_contents( $mu, "<?php\n/* Plugin Name: altest loader */\nadd_filter( 'altest_nothing', '__return_true' );\n" );
		try {
			self::check( [ 'writable', 'mu_plugins' ] );
			$this->assertNull( $this->item( 'writable', 'altest-quiet' ) );
			$this->assertSame( 'high', Findings::get( $this->item( 'writable', 'altest-file' )['finding_id'] )['severity'] );
			$item = $this->item( 'mu_plugins', 'altest-loader' );
			$this->assertSame( [ 'new' ], array_column( $item['signals'], 'rule' ) );
			Store::accept( [ $item['id'] ] );
			$this->assertSame( 'resolved', Findings::get( $item['finding_id'] )['status'] );

			file_put_contents( $mu, "<?php\n/* Plugin Name: altest loader */\nadd_filter( 'altest_other', '__return_true' );\n" );
			self::check( [ 'mu_plugins' ] );
			$item = $this->item( 'mu_plugins', 'altest-loader' );
			$this->assertSame( 'changed', $item['state'] );
			if ( class_exists( \Alastor\Incident\FileActions::class ) ) {
				$web = static fn() => [ 'headers' => [], 'body' => '', 'response' => [ 'code' => 200, 'message' => '' ], 'cookies' => [], 'filename' => null ];
				add_filter( 'pre_http_request', $web );
				$done = Actions::run( 'file_vault', $item );
				remove_filter( 'pre_http_request', $web );
				$this->assertIsArray( $done );
				$this->assertTrue( $done['ok'] );
				$this->assertFileDoesNotExist( $mu );
				$this->assertGreaterThan( 0, Store::get( $item['id'] )['removed_at'] );
				$this->assertTrue( Vault::restore( $done['undo_id'] ) );
				$this->assertFileExists( $mu );
			}
		} finally {
			unlink( $mu );
			if ( $made ) {
				rmdir( WPMU_PLUGIN_DIR );
			}
		}
	}

	public function test_database_trigger(): void {
		global $wpdb;
		$this->assertNotFalse( $wpdb->query( "CREATE TRIGGER altest_trigger AFTER DELETE ON $wpdb->links FOR EACH ROW SET @altest = 'administrator'" ) );
		self::check( [ 'triggers' ] );
		$item = $this->item( 'triggers', 'altest_trigger' );
		$this->assertSame( 'new', $item['state'] );
		$f = Findings::get( $item['finding_id'] );
		$this->assertStringContainsString( 'DROP TRIGGER `altest_trigger`;', $f['recommendation'] );
		$wpdb->query( 'DROP TRIGGER altest_trigger' );
		self::check( [ 'triggers' ] );
		$this->assertSame( 'resolved', Findings::get( $f['id'] )['status'] );
		$this->assertSame( 'gone', Store::get( $item['id'] )['state'] );
	}

	public function test_a_surface_that_fails_is_not_shown_as_clean(): void {
		$add = static fn( array $l ) => array_merge( $l, [ new class() extends Surface {
			public function id(): string { return 'altest'; }
			public function label(): string { return 'altest place'; }
			public function group(): string { return 'files'; }
			public function effect(): string { return 'request'; }
			public function about(): array { return [ 'checks' => 'x', 'needs' => 'x', 'limits' => 'x', 'doubt' => 'x', 'fix' => 'x' ]; }
			public function scan( array $state, Budget $budget ): array { throw new \RuntimeException( 'no access' ); }
		} ] );
		add_filter( 'alastor_persistence_surfaces', $add, 99 );
		$job = self::check( [ 'altest' ] );
		$row = array_column( $this->call( 'GET', '/persistence' )->get_data()['surfaces'], null, 'id' )['altest'];
		remove_filter( 'alastor_persistence_surfaces', $add, 99 );
		$all = Store::states();
		unset( $all['altest'] );
		update_option( 'alastor_persistence_state', $all, false );
		$this->assertSame( 'completed_with_warnings', $job->state );
		$this->assertFalse( $row['complete'] );
		$this->assertStringContainsString( 'no access', $row['problem'] );
	}

	public function test_rest_action_needs_a_confirmation_and_the_right(): void {
		wp_schedule_event( time() + 900, 'hourly', 'altest_task' );
		self::check( [ 'cron' ] );
		$path = '/persistence/items/' . $this->item( 'cron', 'altest_task' )['id'] . '/cron_remove';
		$this->assertSame( 400, $this->call( 'POST', $path )->get_status() );
		$this->assertSame( 409, $this->call( 'POST', $path, [ 'token' => 'x' ] )->get_status() );
		$this->assertNotFalse( wp_next_scheduled( 'altest_task' ) );
		$token = $this->call( 'POST', $path . '/preview' )->get_data()['token'];
		$this->assertSame( 200, $this->call( 'POST', $path, [ 'token' => $token ] )->get_status() );
		$this->assertFalse( wp_next_scheduled( 'altest_task' ) );
		$other = '/persistence/items/' . $this->item( 'cron', 'altest_task' )['id'] . '/user_demote/preview';
		$this->assertSame( 400, $this->call( 'POST', $other )->get_status() );
		wp_set_current_user( $this->user( 'editor' ) );
		$this->assertSame( 403, $this->call( 'GET', '/persistence' )->get_status() );
	}

	public function test_rekey_keeps_copies_readable(): void {
		$copy = Store::copy( 'option', [ 'id' => 0, 'label' => 'altest', 'object' => 'altest', 'finding_id' => 0 ], [ 'name' => 'altest_option', 'value' => "a\xff", 'autoload' => 'no' ] );
		Store::rekey( static fn( string $c ) => null === ( $p = Crypto::decrypt( $c ) ) ? null : Crypto::encrypt( $p ) );
		$this->assertSame( "a\xff", Store::get_copy( $copy )['data']['value'] );
	}
}
