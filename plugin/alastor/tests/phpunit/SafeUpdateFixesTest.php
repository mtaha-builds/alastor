<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Backup\Maker;
use Alastor\Backup\Module as Backups;
use Alastor\Backup\Store as Copies;
use Alastor\Core\Budget;
use Alastor\Core\Cli;
use Alastor\Core\Findings;
use Alastor\Core\Job;
use Alastor\Core\JobHandler;
use Alastor\Core\Jobs;
use Alastor\Core\Settings;
use Alastor\Core\StepResult;
use Alastor\Core\Vault;
use Alastor\SafeUpdate\Api;
use Alastor\SafeUpdate\BackJob;
use Alastor\SafeUpdate\Pages;
use Alastor\SafeUpdate\Records;
use Alastor\SafeUpdate\UpdateJob;
use Alastor\SafeUpdate\Updater;
use Alastor\SafeUpdate\Watcher;
use Alastor\SessionGuard\Actions;
use PHPUnit\Framework\TestCase;

/**
 * An update with a way back must not promise more than it knows. Works on one small plugin that the test makes, and
 * answers for the pages of the site itself.
 */
final class SafeUpdateFixesTest extends TestCase {

	private const FILE = 'jt-safe-part/jt-safe-part.php';

	private string $dir;
	private int $first;
	private mixed $settings;
	private mixed $records;
	private mixed $active;
	/** @var array<string,array{0:int,1:string,2?:array}> Answers by a part of the address. */
	private array $answers = [];
	/** @var string[] */
	private array $asked = [];
	/** @var array<int,array{0:string,1:callable,2:int}> */
	private array $filters = [];

	protected function setUp(): void {
		global $wpdb;
		$this->first    = (int) $wpdb->get_var( 'SELECT COALESCE(MAX(id),0) FROM ' . Copies::table() );
		$this->settings = get_option( Settings::OPTION );
		$this->records  = get_option( 'alastor_safe_updates' );
		$this->active   = get_option( 'active_plugins' );
		$this->dir      = str_replace( '\\', '/', WP_PLUGIN_DIR ) . '/jt-safe-part';
		delete_option( 'alastor_safe_updates' );
		$this->plugin( '1.0.0', [ 'inc/old.php' => '<?php // old', 'data.txt' => 'one' ] );
		wp_set_current_user( (int) get_users( [ 'role' => 'administrator', 'fields' => 'ID', 'number' => 1 ] )[0] );
		$this->filter( 'filesystem_method', static fn() => 'direct' );
		$this->filter( 'pre_http_request', function ( $r, $a, $url ) {
			$this->asked[] = $url;
			foreach ( $this->answers as $part => $x ) {
				if ( str_contains( $url, $part ) ) {
					return [ 'headers' => $x[2] ?? [], 'body' => $x[1], 'response' => [ 'code' => $x[0], 'message' => '' ], 'cookies' => [], 'filename' => null ];
				}
			}
			return [ 'headers' => [], 'body' => self::html(), 'response' => [ 'code' => 200, 'message' => 'OK' ], 'cookies' => [], 'filename' => null ];
		}, 3 );
	}

	protected function tearDown(): void {
		foreach ( Jobs::active() as $j ) {
			Jobs::cancel( $j->id );
		}
		foreach ( Copies::all() as $r ) {
			$r['id'] > $this->first && Copies::delete( $r['id'], false );
		}
		foreach ( $this->filters as [ $name, $code, $at ] ) {
			remove_filter( $name, $code, $at );
		}
		foreach ( Findings::query( [ 'module' => 'safe_update', 'per_page' => 50 ] )['items'] as $f ) {
			'resolved' === $f['status'] || Findings::set_status( (int) $f['id'], 'resolved', 'test' );
		}
		update_option( Settings::OPTION, $this->settings );
		update_option( 'active_plugins', $this->active );
		false === $this->records ? delete_option( 'alastor_safe_updates' ) : update_option( 'alastor_safe_updates', $this->records, false );
		delete_option( 'alastor_safe_update_home' );
		wp_clear_scheduled_hook( 'alastor_safe_update_later', [ 'abc' ] );
		Watcher::forget();
		$this->remove( $this->dir );
		wp_set_current_user( 0 );
		$this->assertFileDoesNotExist( ABSPATH . '.maintenance' );
	}

	private function filter( string $name, callable $code, int $args = 1, int $at = 10 ): void {
		add_filter( $name, $code, $at, $args );
		$this->filters[] = [ $name, $code, $at ];
	}

	private static function html( string $inside = '' ): string {
		return '<!doctype html><html><body>' . str_repeat( 'A page of the shop. ', 5 ) . $inside . '</body></html>';
	}

	private function remove( string $dir ): void {
		if ( is_dir( $dir ) ) {
			foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::CHILD_FIRST ) as $f ) {
				$f->isDir() ? rmdir( $f->getPathname() ) : unlink( $f->getPathname() );
			}
			rmdir( $dir );
		}
	}

	/** The files of one version, as an update would leave them. */
	private function plugin( string $version, array $more ): void {
		$this->remove( $this->dir );
		foreach ( [ 'jt-safe-part.php' => "<?php\n/**\n * Plugin Name: JT Safe Part\n * Version: $version\n */\n" ] + $more as $name => $text ) {
			wp_mkdir_p( dirname( $this->dir . '/' . $name ) );
			file_put_contents( $this->dir . '/' . $name, $text );
			touch( $this->dir . '/' . $name, time() - 60 );
		}
		clearstatcache();
		wp_clean_plugins_cache( false );
	}

	private function copy_now(): int {
		$s = Maker::start( [ 'what' => 'files', 'paths' => Updater::paths( 'plugin', self::FILE ), 'kind' => 'update', 'note' => 'test' ] );
		do {
			$s = Maker::step( $s, new Budget( 20 ) )->s;
		} while ( 'end' !== $s['phase'] );
		return $s['id'];
	}

	private static function look( array $with = [], array $pages = [] ): array {
		$p = [ 's' => 200, 'f' => '', 'e' => false, 'z' => true, 'to' => '', 'x' => '' ];
		return $with + [ 'at' => time(), 'pages' => array_map( static fn( $x ) => $x + $p, $pages + [ 'front' => [], 'login' => [], 'checkout' => [ 'form' => true ] ] ), 'methods' => [ 'cod' ], 'shown' => [ 'cod' ], 'items' => 1, 'product' => true, 'added' => true, 'session' => '' ];
	}

	private function record( array $with = [] ): array {
		return Records::save( $with + [ 'key' => 'abc', 'at' => time(), 'kind' => 'plugin', 'file' => self::FILE, 'name' => 'JT Safe Part', 'from' => '1.0.0', 'to' => '1.1.0', 'state' => 'ok' ] );
	}

	private static function scope(): array {
		return [ 'kind' => 'plugin', 'file' => self::FILE, 'name' => 'JT Safe Part', 'from' => '1.0.0', 'to' => '1.1.0', 'database' => false, 'holes' => [] ];
	}

	/** The update job right before WordPress installs. @return array{0:UpdateJob,1:Job,2:array} */
	private function ready(): array {
		$h   = new UpdateJob();
		$job = Jobs::get( Jobs::dispatch( UpdateJob::TYPE, self::scope() ) );
		$c   = $h->start( $job );
		while ( 'update' !== $c['phase'] ) {
			$this->assertNotSame( 'end', $c['phase'], $c['stop'] );
			$c = $h->step( $job, $c, new Budget( 20 ) )->checkpoint;
		}
		return [ $h, $job, $c ];
	}

	private function undo( string $how = 'button' ): Job {
		$id = Jobs::dispatch( BackJob::TYPE, BackJob::scope( Records::get( 'abc' ), $how, [ 'urls' => [ 'front' => home_url( '/' ) ], 'add' => '', 'api' => '' ] ) );
		$this->assertIsInt( $id );
		return Jobs::run_to_end( $id, 120 );
	}

	/* ---------- What the pages say ---------- */

	public function test_payment_methods_that_can_no_longer_be_read_are_a_problem(): void {
		$c = Pages::compare( self::look( [ 'shown' => null ] ), self::look( [ 'shown' => null, 'methods' => null, 'items' => null ] ) );
		$this->assertSame( 'broken', $c['state'] );
		$this->assertSame( [ [ 'page' => 'payment', 'code' => 'unread', 'detail' => 'cod' ] ], $c['problems'] );
		$this->assertStringContainsString( 'cod', Pages::text( $c['problems'][0] ) );
		$row = array_column( Records::shown( $this->record( [ 'state' => 'broken', 'before' => self::look(), 'after' => self::look( [ 'methods' => null ] ), 'compared' => $c ] ) )['pages'], null, 'id' )['payment'];
		$this->assertSame( [ 'worse', 'no answer' ], [ $row['result'], $row['after'] ] );
		$this->assertSame( 'unknown', Pages::compare( self::look( [ 'methods' => null ] ), self::look( [ 'methods' => null ] ) )['state'] );
	}

	public function test_a_form_without_payment_is_seen_although_the_interface_names_the_methods(): void {
		$c = Pages::compare( self::look(), self::look( [ 'shown' => null ] ) );
		$this->assertSame( [ 'broken', 'no_methods', 'cod' ], [ $c['state'], $c['problems'][0]['code'] ?? '', $c['problems'][0]['detail'] ?? '' ] );
		$this->assertSame( 'same', Pages::compare( self::look(), self::look() )['state'] );
		// And the look itself keeps both.
		$form          = '<form name="checkout" class="woocommerce-checkout"><input id="payment_method_cod" type="radio" name="payment_method" value="cod"></form>';
		$this->answers = [
			'add-to-cart'   => [ 200, self::html(), [ 'set-cookie' => 'wp_woocommerce_session_x=t_0123456789ab%7C1; path=/' ] ],
			'/jt-checkout/' => [ 200, self::html( $form ) ],
			'/jt-api/'      => [ 200, '{"payment_methods":["cod"],"items":[{"id":1}]}' ],
		];
		$plan          = [ 'urls' => [ 'checkout' => home_url( '/jt-checkout/' ) ], 'add' => home_url( '/p/?add-to-cart=1' ), 'api' => home_url( '/jt-api/' ) ];
		$before        = Pages::look( $plan );
		$this->answers['/jt-checkout/'][1] = self::html( '<form name="checkout" class="woocommerce-checkout"></form>' );
		$after = Pages::look( $plan );
		$this->assertSame( [ [ 'cod' ], [ 'cod' ], null, true ], [ $after['methods'], $before['shown'] ?? 'missing', $after['shown'] ?? null, $after['added'] ?? 'missing' ] );
		$this->assertSame( 'broken', Pages::compare( $before, $after )['state'] );
	}

	public function test_a_checkout_that_was_never_opened_is_not_as_before(): void {
		$none = [ 'product' => false, 'added' => false, 'methods' => null, 'shown' => null, 'items' => null ];
		$to   = [ 'checkout' => [ 'form' => false, 'to' => '/cart/' ] ];
		$c    = Pages::compare( self::look( $none, $to ), self::look( $none, $to ) );
		$this->assertSame( [ 'unknown', [ 'checkout', 'payment' ], [ 'front', 'login' ] ], [ $c['state'], $c['open'], $c['checked'] ] );
		// The product was sold out when the pages were opened once more.
		$c = Pages::compare( self::look(), self::look( $none, $to ) );
		$this->assertSame( [ 'unknown', [] ], [ $c['state'], $c['problems'] ] );
		$this->assertStringContainsString( 'Checkout', Records::text( $this->record( [ 'state' => 'unknown', 'compared' => $c ] ) ) );
	}

	public function test_one_page_that_could_not_be_checked_is_not_good(): void {
		$c = Pages::compare( self::look( [], [ 'login' => [ 's' => 403 ] ] ), self::look( [], [ 'login' => [ 's' => 403 ] ] ) );
		$this->assertSame( 'unknown', $c['state'] );
		$this->assertSame( 'unknown', Records::settle( $this->record( [ 'before' => self::look( [], [ 'login' => [ 's' => 403 ] ] ) ] ), self::look( [], [ 'login' => [ 's' => 403 ] ] ) )['state'] );
	}

	public function test_a_page_from_a_cache_says_nothing(): void {
		$this->answers = [ '/jt-front/' => [ 200, self::html(), [ 'cf-cache-status' => 'HIT' ] ] ];
		$plan          = [ 'urls' => [ 'front' => home_url( '/jt-front/' ) ], 'add' => '', 'api' => '' ];
		$this->assertSame( 'unknown', Pages::compare( Pages::look( $plan ), Pages::look( $plan ) )['state'] );
		$this->answers['/jt-front/'][2] = [ 'cf-cache-status' => 'MISS', 'cache-control' => 'max-age=60', 'age' => '0' ];
		$before = Pages::look( $plan );
		$this->assertSame( 'same', Pages::compare( $before, Pages::look( $plan ) )['state'] );
		$this->answers['/jt-front/'] = [ 500, 'x', [ 'age' => '12' ] ];
		$this->assertSame( 'broken', Pages::compare( $before, Pages::look( $plan ) )['state'], 'an error counts wherever it comes from' );
	}

	public function test_an_error_after_the_update_counts_although_the_page_before_said_little(): void {
		$bad = static fn( array $before, array $after ) => array_column( Pages::compare( $before, $after )['problems'], 'code', 'page' );
		$old = self::look( [], [ 'front' => [ 'c' => true ] ] );
		$this->assertSame( [ 'front' => 'error' ], $bad( $old, self::look( [], [ 'front' => [ 's' => 500 ] ] ) ), 'the page before came from a cache' );
		$this->assertSame( [ 'front' => 'silent' ], $bad( $old, self::look( [], [ 'front' => [ 's' => 0 ] ] ) ) );
		$this->assertSame( [], $bad( $old, self::look() ) );
		$none = [ 'product' => false, 'added' => false, 'methods' => null, 'shown' => null, 'items' => null ];
		$old  = self::look( $none, [ 'checkout' => [ 'form' => false, 'to' => '/cart/' ] ] );
		$this->assertSame( [ 'checkout' => 'fatal' ], $bad( $old, self::look( $none, [ 'checkout' => [ 's' => 500, 'f' => 'An error.' ] ] ) ), 'the shop has no product for the check' );
	}

	public function test_the_name_says_how_far_the_admin_area_was_opened(): void {
		$this->assertStringContainsString( 'login', Pages::names()['admin'] );
	}

	public function test_a_finding_closes_when_the_broken_page_works_although_another_one_cannot_be_checked(): void {
		$shut = [ 'login' => [ 's' => 403 ] ];
		$e    = Records::settle( $this->record( [ 'before' => self::look( [], $shut ) ] ), self::look( [], $shut + [ 'front' => [ 's' => 500 ] ] ) );
		$this->assertSame( 'broken', $e['state'] );
		$e = Records::settle( $e, self::look( [], $shut ) );
		$this->assertSame( [ 'unknown', 'resolved' ], [ $e['state'], Findings::get( $e['finding_id'] )['status'] ] );
	}

	/* ---------- The update ---------- */

	public function test_a_second_request_leaves_a_slow_update_alone(): void {
		global $wpdb;
		[ $h, $job, $c ] = $this->ready();
		$this->record( [ 'key' => $c['key'], 'state' => 'updating', 'backup_id' => $c['backup'], 'at' => time() - 5 ] );
		file_put_contents( ABSPATH . '.maintenance', '<?php $upgrading = ' . time() . '; ?>' );
		$other = new mysqli( ...array_values( $wpdb->parse_db_host( DB_HOST ) ? [ $wpdb->parse_db_host( DB_HOST )[0], DB_USER, DB_PASSWORD, DB_NAME ] : [] ) );
		$lock  = 'alastor_' . md5( DB_NAME . '|' . $wpdb->prefix . '|safe_update_run' );
		$this->assertSame( '1', (string) $other->query( "SELECT GET_LOCK('$lock', 0)" )->fetch_row()[0] );
		try {
			$next = $h->step( $job, $c, new Budget( 5 ) )->checkpoint;
			$this->assertSame( [ 'update', 'updating', true ], [ $next['phase'], Records::get( $c['key'] )['state'], is_file( ABSPATH . '.maintenance' ) ] );
		} finally {
			$other->close(); // As when the process of the first request ends.
			// MariaDB releases a GET_LOCK held by a closed session asynchronously
			// on the server, so briefly wait for it to become free before the
			// next step, which asks for it with a 0-second timeout. Without
			// this, on PHP 8.5 / MariaDB 11.4, the step can see the lock still
			// held and return early, leaving the record in its 'updating' state
			// instead of moving it to 'failed'.
			global $wpdb;
			for ( $i = 0; $i < 50 && '1' !== (string) $wpdb->get_var( $wpdb->prepare( 'SELECT IS_FREE_LOCK(%s)', $lock ) ); $i++ ) {
				usleep( 20000 );
			}
			$next = $h->step( $job, $c, new Budget( 5 ) )->checkpoint;
			is_file( ABSPATH . '.maintenance' ) && unlink( ABSPATH . '.maintenance' );
		}
		$this->assertSame( [ 'end', 'failed' ], [ $next['phase'], Records::get( $c['key'] )['state'] ] );
	}

	public function test_an_update_does_not_start_when_the_files_changed_after_the_copy(): void {
		[ $h, $job, $c ] = $this->ready();
		$this->plugin( '1.1.0', [ 'inc/new.php' => '<?php // new' ] ); // Another update was faster.
		$c = $h->step( $job, $c, new Budget( 5 ) )->checkpoint;
		$this->assertNotSame( '', $c['stop'] );
		$this->assertNull( Records::get( $c['key'] ) );
		$this->assertNull( Copies::get( $c['backup'] ), 'a mix is not kept as a way back' );
		$this->assertFalse( $h->finish( $job, $c )['ok'] );
	}

	public function test_a_log_of_the_plugin_itself_does_not_stop_the_update(): void {
		[ , , $c ] = $this->ready();
		$row = Copies::get( $c['backup'] );
		$this->assertTrue( BackJob::is_same( $row, $c['paths'], $row['created_at'] ) );
		file_put_contents( $this->dir . '/data.txt', 'one, two' );
		file_put_contents( $this->dir . '/debug.log', 'a line' );
		touch( $this->dir . '/data.txt', time() + 5 );
		touch( $this->dir . '/debug.log', time() + 5 );
		$this->assertTrue( BackJob::is_same( $row, $c['paths'], $row['created_at'] ) );
		$this->assertFalse( BackJob::is_same( $row, $c['paths'] ), 'without a time every difference counts' );
		file_put_contents( $this->dir . '/more.php', '<?php // more' );
		touch( $this->dir . '/more.php', time() + 5 );
		$this->assertSame( [ 'more.php' ], array_map( 'basename', BackJob::differs( $row, $c['paths'], $row['created_at'] ) ) );
	}

	public function test_not_checked_is_no_success(): void {
		$h = new UpdateJob();
		$j = Jobs::get( Jobs::dispatch( UpdateJob::TYPE, self::scope() ) );
		$c = [ 'stop' => '', 'key' => 'abc' ];
		$this->record( [ 'state' => 'unknown' ] );
		$this->assertFalse( $h->finish( $j, $c )['ok'] );
		$this->record( [ 'state' => 'ok' ] );
		$this->assertTrue( $h->finish( $j, $c )['ok'] );
		Jobs::cancel( $j->id );
		$this->record( [ 'state' => 'unknown', 'before' => null ] );
		$this->assertSame( 1, Cli::call( 'updates', [ 'check', 'abc' ] )['code'] );
	}

	public function test_the_maintenance_page_goes_away_after_an_exception(): void {
		update_option( 'active_plugins', [ ...(array) $this->active, self::FILE ] );
		$offer = (object) [ 'last_checked' => time(), 'response' => [ self::FILE => (object) [ 'slug' => 'jt-safe-part', 'plugin' => self::FILE, 'new_version' => '1.1.0', 'package' => $this->dir . '/none.zip' ] ], 'no_update' => [] ];
		$this->filter( 'site_transient_update_plugins', static fn() => $offer );
		$seen = false;
		$this->filter( 'upgrader_pre_download', static function () use ( &$seen ) {
			$seen = is_file( ABSPATH . '.maintenance' );
			throw new RuntimeException( 'A hook of another plugin.' );
		}, 1, 1 );
		$level = ob_get_level();
		$done  = Updater::run( 'plugin', self::FILE, '1.0.0', '1.1.0' );
		while ( ob_get_level() > $level ) {
			ob_end_clean();
		}
		$left = is_file( ABSPATH . '.maintenance' );
		$left && unlink( ABSPATH . '.maintenance' );
		$this->assertTrue( is_wp_error( $done ) );
		$this->assertSame( [ true, false ], [ $seen, $left ] );
	}

	public function test_no_update_with_a_copy_where_nothing_can_be_put_back(): void {
		$ask = static fn() => ( new ReflectionMethod( Api::class, 'refuse' ) )->invoke( null, [ 'kind' => 'plugin', 'own' => false, 'signs' => [] ] );
		$this->assertNull( $ask() );
		$this->filter( 'alastor_core_read_only', '__return_true' );
		$this->assertSame( 'alastor_host_backup', $ask()?->get_error_code() );
	}

	public function test_no_copy_without_encryption_where_the_web_can_read_it(): void {
		$old = get_option( 'alastor_vault_check' );
		$this->assertFalse( Vault::is_outside_web_root(), 'the vault of this test site lies in the web folder' );
		Settings::update( 'backup', [ 'encrypt' => false ] );
		update_option( 'alastor_vault_check', [ 'result' => 'open', 'at' => time() ], false );
		try {
			$id = Backups::launch( UpdateJob::TYPE, [ 'database' => true ] + self::scope() );
			$this->assertSame( 'alastor_backup_encrypt', is_wp_error( $id ) ? $id->get_error_code() : 'started' );
		} finally {
			false === $old ? delete_option( 'alastor_vault_check' ) : update_option( 'alastor_vault_check', $old, false );
		}
	}

	public function test_the_command_line_needs_no_user(): void {
		$code = 'class WP_CLI { public static function __callStatic( $n, $a ) {} } define( "WP_CLI", true ); $_SERVER["HTTP_HOST"] = "localhost"; $_SERVER["REQUEST_URI"] = "/"; require $argv[1]; echo "[", get_current_user_id(), Alastor\SafeUpdate\Updater::may( "plugin" ) ? "yes" : "no", "]";';
		$run  = proc_open( [ PHP_BINARY, '-r', $code, '--', ABSPATH . 'wp-load.php' ], [ 1 => [ 'pipe', 'w' ], 2 => [ 'pipe', 'w' ] ], $pipes );
		$this->assertStringContainsString( '[0yes]', stream_get_contents( $pipes[1] ) );
		proc_close( $run );
		wp_set_current_user( 0 );
		$this->assertFalse( Updater::may( 'plugin' ), 'a visitor may not' );
	}

	/* ---------- The way back ---------- */

	public function test_going_back_needs_a_new_sign_in(): void {
		$of = static fn( string $path ) => Actions::of_rest( new WP_REST_Request( 'POST', '/alastor/v1/' . $path ) );
		$this->assertSame( [ 'protection', 'protection', '', '', '' ], array_map( $of, [ 'safe-update/abc/undo', 'findings/7/actions/safe_update.undo', 'safe-update/abc/undo/preview', 'safe-update/abc/check', 'safe-update/run' ] ) );
	}

	public function test_files_of_the_newer_version_go_away_even_when_only_one_safety_copy_is_kept(): void {
		Settings::update( 'backup', [ 'keep_safety' => 1 ] );
		$this->record( [ 'backup_id' => $this->copy_now() ] );
		$this->plugin( '1.1.0', [ 'inc/new.php' => '<?php // new', 'data.txt' => 'two' ] );
		$job = $this->undo();
		$e   = Records::get( 'abc' );
		$this->assertSame( [ '1.0.0', false, true, 'undone' ], [ Updater::installed( 'plugin', self::FILE ), is_file( $this->dir . '/inc/new.php' ), is_file( $this->dir . '/inc/old.php' ), $e['state'] ], $job->error );
		$kept = Copies::get( $job->summary['safety_id'] );
		$this->assertSame( [ 'ready', 0 ], [ $kept['state'] ?? 'gone', $kept['pinned'] ?? null ], 'the copy of the newer version is there, and the usual rules count for it again' );
	}

	public function test_an_undo_that_leaves_files_is_not_reported_as_complete(): void {
		$this->record( [ 'backup_id' => $this->copy_now(), 'before' => self::look() ] );
		$this->plugin( '1.1.0', [ 'inc/new.php' => '<?php // new', 'large.php' => '<?php //' . str_repeat( 'x', MB_IN_BYTES + 9 ) ] );
		Settings::update( 'backup', [ 'max_file_mb' => 1 ] ); // Not in the copy of the newer version, so it is not deleted either.
		$job = $this->undo();
		$e   = Records::get( 'abc' );
		$this->assertFileExists( $this->dir . '/large.php' );
		$this->assertSame( 'undo_failed', $e['state'] );
		$this->assertStringContainsString( 'large.php', $e['error'] );
		$this->assertFalse( $job->summary['ok'] );
		$this->assertStringContainsString( 'large.php', $job->summary['text'] );
		$this->assertTrue( Records::refused( 'plugin', self::FILE, '1.1.0' ) );
		// After the owner has removed the file, a second try is complete.
		unlink( $this->dir . '/large.php' );
		$this->undo();
		$e = Records::get( 'abc' );
		$this->assertSame( [ 'undone', '' ], [ $e['state'], $e['error'] ] );
	}

	public function test_an_incomplete_undo_with_an_older_entry_is_shown(): void {
		$this->record( [ 'key' => 'later', 'from' => '1.1.0', 'to' => '1.2.0', 'at' => time() - 60 ] );
		$old = $this->record( [ 'at' => time() - 120 ] );
		$this->assertSame( [], Records::open() );
		Records::undone( $old, null, 'button', [ 'a.php' ], '1.2.0' );
		$this->assertSame( [ 'abc' ], array_column( Records::open(), 'key' ) );
	}

	public function test_a_later_version_is_not_installed_again_after_going_back_further(): void {
		$this->record( [ 'key' => 'later', 'from' => '1.1.0', 'to' => '1.2.0', 'at' => time() - 60 ] );
		$this->record( [ 'at' => time() - 120, 'backup_id' => $this->copy_now() ] );
		$this->plugin( '1.2.0', [] );
		$this->assertFalse( Records::refused( 'plugin', self::FILE, '1.2.0' ) );
		$this->undo();
		$this->assertSame( [ true, true, false ], array_map( static fn( $v ) => Records::refused( 'plugin', self::FILE, $v ), [ '1.1.0', '1.2.0', '1.3.0' ] ) );
	}

	public function test_a_slow_check_does_not_write_over_an_undo(): void {
		$old = $this->record( [ 'before' => self::look() ] );
		Records::undone( $old, self::look(), 'button' );
		$this->assertSame( 'undone', Records::settle( $old, self::look() )['state'] );
		$this->assertSame( 'undone', Records::get( 'abc' )['state'] );
	}

	public function test_no_check_while_files_may_be_changing(): void {
		$this->record( [ 'state' => 'waiting', 'before' => self::look() ] );
		$this->filter( 'wp_doing_cron', '__return_true' );
		$id = Jobs::dispatch( BackJob::TYPE, [ 'key' => 'abc', 'how' => 'button', 'plan' => null ] );
		$this->asked = [];
		$this->assertSame( 'waiting', Watcher::later( 'abc' )['state'] );
		$this->assertSame( [], $this->asked );
		$this->assertIsInt( wp_next_scheduled( 'alastor_safe_update_later', [ 'abc' ] ), 'it comes again' );
		Jobs::cancel( $id );
	}

	public function test_a_paused_backup_does_not_hold_the_check_back(): void {
		$this->record( [ 'state' => 'waiting', 'before' => self::look( [], [ 'front' => [] ] ), 'plan' => [ 'urls' => [ 'front' => home_url( '/' ), 'login' => home_url( '/l/' ) ], 'add' => '', 'api' => '' ] ] );
		$id = Jobs::dispatch( 'backup.create', [ 'what' => 'files', 'paths' => [ 'wp-content/plugins/jt-safe-part' ] ] );
		$this->assertTrue( Watcher::busy() );
		$this->assertTrue( Jobs::pause( $id ) );
		$this->filter( 'wp_doing_cron', '__return_true' );
		$this->asked = [];
		$this->assertNotSame( 'waiting', Watcher::later( 'abc' )['state'] );
		$this->assertNotSame( [], $this->asked );
		Jobs::cancel( $id );
		$id = Jobs::dispatch( 'backup.restore', [] );
		Jobs::pause( $id );
		$this->assertTrue( Watcher::busy(), 'a paused restore may have written half of its files' );
		Jobs::cancel( $id );
	}

	public function test_an_undo_that_is_refused_ends_and_says_so(): void {
		$id = Jobs::dispatch( 'backup.restore', [] );
		Jobs::pause( $id );
		$e = $this->record( [ 'backup_id' => $this->copy_now(), 'state' => 'broken' ] );
		$this->plugin( '1.1.0', [ 'inc/new.php' => '<?php // new' ] );
		$old = (int) ini_get( 'max_execution_time' );
		BackJob::now( $e, 'auto', [ 'urls' => [ 'front' => home_url( '/' ) ], 'add' => '', 'api' => '' ] );
		set_time_limit( $old );
		$e = Records::get( 'abc' );
		$this->assertSame( [ 'undo_failed', '1.1.0', true ], [ $e['state'], Updater::installed( 'plugin', self::FILE ), '' !== $e['error'] ] );
		$this->assertSame( [], array_filter( Copies::all(), fn( $r ) => $r['id'] > $this->first && $r['pinned'] ), 'no copy stays pinned' );
		$this->assertSame( 'failed', Jobs::history( BackJob::TYPE, 1 )[0]->state );
		Jobs::cancel( $id );
	}

	public function test_a_planned_task_with_a_false_address_opens_nothing(): void {
		$this->record( [ 'state' => 'waiting', 'before' => self::look() ] );
		Watcher::remember();
		$this->filter( 'home_url', static fn( $url ) => str_replace( '//localhost', '//stranger.example', $url ), 1, 999 );
		$this->assertFalse( Watcher::foreign(), 'only planned tasks are asked for by strangers' );
		$this->filter( 'wp_doing_cron', '__return_true' );
		$this->asked = [];
		$this->assertSame( 'waiting', Watcher::later( 'abc' )['state'] );
		$this->assertSame( [], $this->asked );
	}

	public function test_going_back_by_itself_waits_for_other_work_and_takes_its_time(): void {
		$dummy = new class() implements JobHandler {
			public function type(): string {
				return 'backup.jt_wait';
			}
			public function label(): string {
				return 'Test';
			}
			public function start( Job $job ): array {
				return [];
			}
			public function step( Job $job, array $c, Budget $b ): StepResult {
				return StepResult::done( $c );
			}
			public function finish( Job $job, array $c ): array {
				return [ 'at' => count( Jobs::history( BackJob::TYPE, 500 ) ) ];
			}
		};
		Jobs::register( $dummy );
		$id = Jobs::dispatch( 'backup.jt_wait' );
		$n  = count( Jobs::history( BackJob::TYPE, 500 ) );
		$e  = $this->record( [ 'backup_id' => $this->copy_now(), 'state' => 'broken' ] );
		$this->plugin( '1.1.0', [] );
		$old = (int) ini_get( 'max_execution_time' );
		BackJob::now( $e, 'auto', [ 'urls' => [ 'front' => home_url( '/' ) ], 'add' => '', 'api' => '' ] );
		$limit = (int) ini_get( 'max_execution_time' );
		set_time_limit( $old );
		$this->assertSame( [ 'completed', $n ], [ Jobs::get( $id )->state, Jobs::get( $id )->summary['at'] ?? null ], 'the other job ended first' );
		$this->assertSame( 'undone', Records::get( 'abc' )['state'] );
		$this->assertGreaterThan( 1800, $limit );
	}

	public function test_copies_in_the_list_of_updates_stay(): void {
		Settings::update( 'backup', [ 'keep_update' => 1, 'keep_days' => 0 ] );
		$ids = [];
		foreach ( [ 'a', 'b', 'c', 'd' ] as $i => $k ) {
			$ids[ $k ] = Copies::insert( [ 'uid' => "alastor-20990101-00000$i-aaaaaaaa", 'kind' => 'update', 'state' => 'ready', 'local' => 1, 'size' => 10, 'created_at' => time() + $i ] );
		}
		$left = static fn() => array_keys( array_filter( $ids, static fn( $id ) => null !== Copies::get( $id ) ) );
		$this->record( [ 'key' => 'a', 'backup_id' => $ids['a'] ] );
		// While WordPress installs several in one request, no record names these copies yet.
		( new ReflectionProperty( Watcher::class, 'items' ) )->setValue( null, [ 'plugin:x' => [] ] );
		( new ReflectionProperty( Watcher::class, 'began' ) )->setValue( null, time() );
		Copies::prune();
		$this->assertSame( [ 'a', 'b', 'c', 'd' ], $left() );
		Watcher::forget();
		Copies::prune();
		$this->assertSame( [ 'a', 'd' ], $left(), 'a is in the list, d is the newest one' );
		Settings::update( 'safe_update', [ 'keep_days' => 1 ] );
		Copies::update( $ids['a'], [ 'created_at' => time() - 3 * DAY_IN_SECONDS ] );
		$id = Jobs::dispatch( BackJob::TYPE, [ 'key' => 'a', 'how' => 'button', 'plan' => null ] );
		Records::prune();
		$this->assertContains( 'a', $left(), 'an undo is reading it' );
		Jobs::cancel( $id );
		Records::prune();
		$this->assertSame( [ 'd' ], $left(), 'its own time has ended' );
		$this->assertNull( Records::shown( Records::get( 'a' ) )['copy'], 'and the record does not promise it any more' );
	}

	public function test_going_back_from_wordpress_leaves_files_of_the_host(): void {
		$file = ABSPATH . 'jt-host-guard.php';
		file_put_contents( $file, '<?php // of the host' );
		try {
			$paths = Updater::paths( 'core', '' );
		} finally {
			unlink( $file );
		}
		$this->assertSame( [], array_diff( [ 'wp-admin', 'wp-includes', 'index.php', 'xmlrpc.php', 'wp-login.php', 'wp-settings.php' ], $paths ) );
		$this->assertSame( [], array_intersect( [ 'jt-host-guard.php', 'wp-config.php' ], $paths ) );
		$this->assertSame( [ 'wp-admin', 'wp-load.php' ], Updater::own( 'core', [ 'wp-admin', 'wp-load.php', 'waf.php', 'wp-config.php' ] ), 'also from a copy that holds more' );
	}
}
