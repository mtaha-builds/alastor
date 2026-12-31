<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Activity\{Labels, Recorder};
use Alastor\Core\{Alerts, Audit, Db, Findings, Notifier, Settings};
use Alastor\Integrity\Store as Files;
use Alastor\Login\{Devices, Guard, Store as Logins};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

/** Warnings in plain words, once for each thing that happened, and file changes in the activity log. */
final class OwnerAlertsTest extends TestCase {

	use OwnTables;

	private static int $admin;

	public static function setUpBeforeClass(): void {
		self::own_tables_on();
		self::$admin = (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0];
		wp_set_current_user( self::$admin );
		Settings::update( 'notifications', [ 'enabled' => true, 'min_severity' => 'high', 'recipients' => [ 'owner@example.com' ], 'quiet_from' => '', 'quiet_to' => '' ] );
	}

	public static function tearDownAfterClass(): void {
		delete_user_meta( self::$admin, '_alastor_guess_told' );
		wp_clear_scheduled_hook( 'alastor_notify_flush' );
		self::own_tables_off();
	}

	protected function setUp(): void {
		global $wpdb;
		foreach ( [ 'findings', 'events', 'login_log', 'integrity_history', 'integrity_items' ] as $t ) {
			$wpdb->query( 'DELETE FROM ' . Db::table( $t ) );
		}
		$GLOBALS['alastor_test_mail'] = [];
		delete_option( 'alastor_notify_last' );
	}

	private static function hidden( string $class, string $method, mixed ...$args ): mixed {
		return ( new ReflectionMethod( $class, $method ) )->invoke( null, ...$args );
	}

	private function finding( array $more = [] ): int {
		return Findings::upsert( $more + [ 'module' => 'integrity', 'type' => 'integrity.modified', 'rule_id' => 'integrity.modified', 'title' => 'view.php differs from the official version', 'severity' => 'high', 'confidence' => 'confirmed', 'method' => 'integrity', 'object_type' => 'file', 'object' => 'wp-content/plugins/lab/inc/view.php' ] );
	}

	private function mails(): array {
		delete_option( 'alastor_notify_last' );
		Notifier::flush();
		$out                        = $GLOBALS['alastor_test_mail'];
		$GLOBALS['alastor_test_mail'] = [];
		return $out;
	}

	/** The choices on the screen, read from its source. */
	private static function screen( string $what ): array {
		$js = (string) file_get_contents( dirname( __DIR__, 2 ) . '/admin/src/screens/notifications/fields.js' );
		if ( 'events' === $what ) {
			preg_match_all( "/value: '([a-z_]+\.[a-z_]+)', label/", $js, $m );
			return $m[1];
		}
		preg_match( "/value: '$what'.*?min_severity: '([a-z]+)', events: \[(.*?)\]/", $js, $m );
		preg_match_all( "/'([^']+)'/", $m[2], $e );
		return [ $m[1], $e[1] ];
	}

	public function test_the_middle_choice_is_what_a_new_site_has(): void {
		$usual = Settings::defaults( 'notifications' );
		[ $least, $events ] = self::screen( 'important' );
		$this->assertSame( $usual['min_severity'], $least );
		$this->assertEqualsCanonicalizing( $usual['events'], $events );
		[ $least, $few ] = self::screen( 'serious' );
		$this->assertSame( 'critical', $least );
		$this->assertSame( [], array_diff( $few, $events ), 'Fewer alerts are never other alerts.' );
		$this->assertSame( [], array_diff( $events, self::screen( 'events' ) ), 'Each one can be switched off on the screen.' );
	}

	public function test_every_event_on_the_screen_has_its_own_plain_words(): void {
		$list = self::screen( 'events' );
		$this->assertGreaterThan( 15, count( $list ) );
		foreach ( $list as $action ) {
			$item = Alerts::event( [ 'id' => 7, 'action' => $action, 'object' => 'Someone', 'actor_label' => 'owner', 'context' => null, 'outcome' => 'success', 'level' => 'warning', 'created_at' => time(), 'ip' => '127.0.0.1', 'source' => 'web' ], 'FALLBACK' );
			$this->assertStringNotContainsString( 'FALLBACK', $item['title'], $action );
			$this->assertNotSame( '', $item['how'], $action );
			$this->assertGreaterThan( 0, count( $item['todo'] ), $action );
			$this->assertLessThan( 4, count( $item['todo'] ), $action );
			$this->assertStringEndsWith( '#/activity/7', $item['link'] );
			$this->assertDoesNotMatchRegularExpression( '/[a-z]_[a-z]|SHA|hash|CVE|AL-/', $item['title'] . $item['how'] . implode( ' ', $item['todo'] ), $action );
		}
	}

	public function test_a_new_administrator_is_asked_about_in_one_message(): void {
		Audit::log( 'user.role_changed', 'helper', 'success', [ 'from' => [ 'editor' ], 'to' => 'administrator' ], 'warning' );
		Settings::update( 'notifications', [ 'events' => [ 'user.admin_created', 'user.role_changed' ] ] );
		Audit::log( 'user.role_changed', 'helper', 'success', [ 'from' => [ 'editor' ], 'to' => 'administrator' ], 'warning' );
		$id   = Audit::log( 'user.admin_created', 'helper', 'success', [ 'user_id' => 99 ], 'warning' );
		$mail = $this->mails();
		$this->assertCount( 1, $mail );
		$this->assertStringEndsWith( ': There is a new administrator', $mail[0]['subject'] );
		$this->assertStringContainsString( 'There is a new administrator: helper', $mail[0]['message'], 'The name is in the message and not in the subject.' );
		foreach ( [ 'What to do now', 'Was this you', 'take the administrator role away', '#/activity/', 'It does not prove' ] as $part ) {
			$this->assertStringContainsString( $part, $mail[0]['message'] );
		}
		$this->assertStringNotContainsString( 'role of helper', $mail[0]['message'], 'The same thing is not told twice.' );
		$this->assertDoesNotMatchRegularExpression( '/\[(info|high|critical)\]/', $mail[0]['message'] );

		// The check of the return paths sees the same account later.
		$seen = $this->finding( [ 'module' => 'persistence', 'type' => 'persistence.admins', 'rule_id' => 'persistence.new', 'title' => 'New account with administrative rights: helper', 'object_type' => 'user', 'object' => 'user:99', 'method' => 'configuration', 'evidence' => [ 'state' => 'new', 'login' => 'helper' ] ] );
		$this->assertCount( 0, $this->mails() );
		$this->assertGreaterThan( 0, Findings::get( $seen )['notified_at'] ?? 1 );
		$this->assertSame( 'new', Findings::get( $seen )['status'], 'It stays open.' );

		// Another account that nobody was told about, such as one written into the database.
		$this->finding( [ 'module' => 'persistence', 'type' => 'persistence.admins', 'rule_id' => 'persistence.new', 'title' => 'New account with administrative rights: ghost', 'object_type' => 'user', 'object' => 'user:100', 'method' => 'configuration', 'evidence' => [ 'state' => 'new', 'login' => 'ghost' ] ] );
		$mail = $this->mails();
		$this->assertCount( 1, $mail );
		$this->assertStringNotContainsString( 'ghost', $mail[0]['subject'] );
		$this->assertStringContainsString( 'ghost', $mail[0]['message'] );
		Settings::update( 'notifications', [ 'events' => Settings::defaults( 'notifications' )['events'] ] );
	}

	public function test_one_file_is_told_once_and_again_only_when_it_gets_worse(): void {
		$this->finding();
		$this->finding( [ 'module' => 'scanner', 'type' => 'malware.pattern', 'rule_id' => 'x', 'title' => 'Something', 'method' => 'signature' ] );
		$mail = $this->mails();
		$this->assertCount( 1, $mail );
		$this->assertStringContainsString( 'view.php', $mail[0]['subject'] );
		$this->finding( [ 'module' => 'persistence', 'type' => 'persistence.dropins', 'rule_id' => 'y', 'title' => 'Third look', 'method' => 'configuration' ] );
		$this->assertCount( 0, $this->mails() );
		$this->finding( [ 'module' => 'scanner', 'type' => 'malware.pattern', 'rule_id' => 'z', 'title' => 'Worse', 'severity' => 'critical', 'method' => 'signature' ] );
		$mail = $this->mails();
		$this->assertCount( 1, $mail, 'A more serious finding is always told.' );
		$this->assertStringContainsString( 'Serious. Look at it now.', $mail[0]['message'] );
		$this->finding( [ 'object' => 'wp-content/plugins/lab/other.php' ] );
		$this->assertCount( 1, $this->mails(), 'Another file is news.' );
	}

	public function test_findings_say_what_happened_and_what_to_do(): void {
		$say = static function ( array $f ): array {
			return Alerts::finding( $f + [ 'id' => 5, 'title' => 'T', 'object' => 'o', 'object_type' => 'file', 'severity' => 'high', 'severity_rank' => 4, 'last_seen' => time(), 'evidence' => null, 'recommendation' => 'R' ] );
		};
		$this->assertStringContainsString( 'WordPress itself', $say( [ 'module' => 'integrity', 'type' => 'integrity.modified', 'object' => 'wp-includes/version.php' ] )['title'] );
		$this->assertStringContainsString( 'settings file', $say( [ 'module' => 'integrity', 'type' => 'integrity.modified', 'object' => 'wp-config.php' ] )['title'] );
		$this->assertStringContainsString( 'folder for your pictures', $say( [ 'module' => 'integrity', 'type' => 'integrity.unexpected', 'object' => 'wp-content/uploads/2026/a.php' ] )['title'] );
		$this->assertStringContainsString( 'hidden links', $say( [ 'module' => 'scanner', 'type' => 'malware.x', 'object_type' => 'post', 'object' => '999999' ] )['title'] );
		$hole = $say( [ 'module' => 'vulnerability', 'type' => 'vulnerable_plugin', 'object_type' => 'plugin', 'object' => 'forms', 'evidence' => Db::encode( [ 'fixed_in' => '2.4' ] ) ] );
		$this->assertStringContainsString( 'known security hole', $hole['title'] );
		$this->assertStringContainsString( '2.4', implode( ' ', $hole['todo'] ) );
		$this->assertSame( 'T', $say( [ 'module' => 'other', 'type' => 'x', 'object_type' => 'option' ] )['title'], 'Without better words the finding speaks for itself.' );
	}

	public function test_an_email_that_does_not_go_out_is_remembered_until_one_does(): void {
		$this->assertNull( Notifier::email_problem() );
		$fail = static fn() => false;
		add_filter( 'pre_wp_mail', $fail, 99 );
		Notifier::test( 'email' );
		remove_filter( 'pre_wp_mail', $fail, 99 );
		$host = '';
		$home = static function () use ( &$host ): string {
			return 'http://' . $host . '/shop';
		};
		add_filter( 'home_url', $home, 99 );
		$type = new ReflectionProperty( Notifier::class, 'environment' );
		$type->setValue( null, 'local' );
		foreach ( [ 'intranet.local', 'shop.lan', '192.168.1.5', 'myshop' ] as $host ) {
			$this->assertNull( Notifier::email_problem(), "$host: a private address, and WordPress says that this is a local site." );
		}
		foreach ( [ 'example.org', '8.8.8.8', 'local.example.org' ] as $host ) {
			$this->assertSame( 'failed', Notifier::email_problem()['why'] ?? null, "$host: moved to a real server with an old wp-config.php." );
		}
		$type->setValue( null, 'production' );
		foreach ( [ 'localhost', 'localhost:8080', 'shop.localhost', '127.0.0.1', '[::1]', 'shop.test' ] as $host ) {
			$this->assertNull( Notifier::email_problem(), "$host is the owner's own computer, which sends no email." );
		}
		foreach ( [ 'example.org', 'localhost.example.org', 'mylocalhost', '192.168.1.5', 'intranet.local', 'test', 'latest' ] as $host ) {
			$this->assertSame( 'failed', Notifier::email_problem()['why'] ?? null, "$host can be a real site, so its owner is told." );
		}
		$host = 'example.org';
		$this->assertSame( 'failed', Notifier::email_problem()['why'] );
		$setup = ( new \Alastor\Overview\Module() )->setup();
		$this->assertSame( 'failed', $setup['mail']['why'], 'The overview shows it.' );
		Notifier::test( 'email' );
		$this->assertNull( Notifier::email_problem() );
		$none = static fn() => '';
		add_filter( 'option_admin_email', $none );
		Settings::update( 'notifications', [ 'recipients' => [] ] );
		$this->assertSame( 'address', Notifier::email_problem()['why'] );
		remove_filter( 'home_url', $home, 99 );
		$type->setValue( null, null );
		remove_filter( 'option_admin_email', $none );
		Settings::update( 'notifications', [ 'recipients' => [ 'owner@example.com' ] ] );
	}

	public function test_file_changes_are_one_entry_for_each_check(): void {
		$mark = Files::mark();
		Files::tell( $mark );
		$this->assertSame( 0, Audit::query( [ 'action' => 'file.changed' ] )['total'], 'Nothing changed, nothing to say.' );
		for ( $i = 0; $i < 40; $i++ ) {
			Files::log( 1, $i % 2 ? 'modified' : 'unexpected', "wp-content/plugins/lab/f$i.php" );
		}
		Files::log( 1, 'missing', 'wp-content/plugins/lab/gone.php' );
		Files::log( 1, 'back', 'wp-content/plugins/lab/back.php' );
		Files::tell( $mark );
		$set = Audit::query( [ 'action' => 'file.changed' ] );
		$this->assertSame( 1, $set['total'] );
		$row = Labels::add( $set['items'][0] );
		$this->assertSame( 41, $row['context']->number );
		$this->assertSame( '20 changed, 20 new, 1 gone', $row['note'] );
		$this->assertSame( 'f0.php, f1.php, f2.php', $row['object_label'] );
		$this->assertSame( '/integrity/history', $row['object_link'] );
		$this->assertSame( 'files', $row['area'] );
		$this->assertLessThan( 11, count( $row['context']->changed ?? [] ) + count( $row['context']->new ?? [] ), 'The log does not hold the whole list.' );
		Files::tell( Files::mark() );
		$this->assertSame( 1, Audit::query( [ 'action' => 'file.changed' ] )['total'] );
	}

	public function test_files_of_a_new_version_are_no_alarm(): void {
		global $wpdb;
		$wpdb->insert( Db::table( 'integrity_components' ), [ 'ckey' => 'plugin:lab-test', 'type' => 'plugin', 'slug' => 'lab-test', 'name' => 'Lab Gallery' ] );
		$id   = (int) $wpdb->insert_id;
		$mark = Files::mark();
		Files::log( $id, 'modified', 'wp-content/plugins/lab-test/a.php' );
		Files::log( $id, 'version', '', '', '', 'Version 1 became 2.' );
		Files::tell( $mark );
		$row = Labels::add( Audit::query( [ 'action' => 'file.changed' ] )['items'][0] );
		$this->assertSame( 'notice', $row['level'] );
		$this->assertSame( '1 changed, new version of Lab Gallery', $row['note'] );
		$mark = Files::mark();
		foreach ( [ 'plugins/lab-test/readme.txt', 'plugins/lab-test/b.php', 'uploads/x.php' ] as $path ) {
			Files::log( $id, 'modified', 'wp-content/' . $path );
		}
		Files::tell( $mark );
		$row = Audit::query( [ 'action' => 'file.changed' ] )['items'][0];
		$this->assertSame( [ 'warning', 'x.php, b.php, readme.txt' ], [ $row['level'], $row['object'] ], 'Program files come first.' );
	}

	public function test_a_changed_file_of_wordpress_is_important_without_the_official_list_too(): void {
		$level = static fn( string $type, string $path, string $state = 'modified' ) => self::hidden( \Alastor\Integrity\Texts::class, 'severity', [ 'type' => $type, 'key' => $type ], [ 'path' => $path, 'state' => $state, 'origin' => 'local', 'why' => '' ] );
		$this->assertSame( 'high', $level( 'core', 'wp-includes/version.php' ) );
		$this->assertSame( 'medium', $level( 'plugin', 'wp-content/plugins/lab/a.php' ) );
		$this->assertSame( 'medium', $level( 'core', 'my-own-tool.php' ), 'It lies next to WordPress and is not a part of it.' );
		$this->assertSame( 'low', $level( 'core', 'wp-includes/css/a.css' ) );
	}

	public function test_a_redirect_that_was_not_there_before_is_important(): void {
		$file = ABSPATH . '.htaccess';
		$was  = is_file( $file ) ? file_get_contents( $file ) : null;
		try {
			file_put_contents( $file, $was . "\nRedirect 302 /alastor-test-old https://elsewhere.example/new\n" );
			$item = array_values( array_filter( ( new \Alastor\Persistence\ServerFiles() )->scan( [], new \Alastor\Core\Budget( 20 ) )['items'], static fn( $i ) => '.htaccess' === $i['key'] ) )[0];
		} finally {
			null === $was ? unlink( $file ) : file_put_contents( $file, $was );
		}
		$this->assertSame( 'elsewhere.example', $item['data']['sends_to'] );
		$this->assertSame( 'high', ( $item['changed'] )( [ 'sends_to' => '' ] )['severity'] );
		$this->assertSame( 'low', ( $item['changed'] )( [ 'sends_to' => 'elsewhere.example' ] )['severity'], 'It was there before.' );
		$this->assertSame( 'low', ( $item['changed'] )( [] )['severity'], 'An older snapshot does not say.' );
		$say = Alerts::finding( [ 'id' => 1, 'module' => 'persistence', 'type' => 'persistence.server_files', 'rule_id' => 'persistence.server_files.sends', 'title' => 'T', 'object' => '.htaccess', 'object_type' => 'file', 'severity' => 'high', 'severity_rank' => 4, 'last_seen' => 1, 'evidence' => Db::encode( $item['data'] ), 'recommendation' => '' ] );
		$this->assertStringContainsString( 'elsewhere.example', $say['title'] );
	}

	public function test_the_log_shows_versions_roles_and_values(): void {
		$note = static fn( string $action, array $context, string $object = 'x' ) => Labels::add( [ 'action' => $action, 'object' => $object, 'outcome' => 'success', 'context' => $context ] );
		$this->assertSame( 'from 1.2 to 1.3', $note( 'plugin.updated', [ 'from' => '1.2', 'to' => '1.3' ] )['note'] );
		$this->assertSame( 'from Editor to Author', $note( 'user.role_changed', [ 'from' => [ 'editor' ], 'to' => 'author' ] )['note'] );
		$open = $note( 'option.updated', [ 'from' => '0', 'to' => '1' ], 'users_can_register' );
		$this->assertSame( [ 'Anyone can register', 'from no to yes', 'options' ], [ $open['object_label'], $open['note'], $open['area'] ] );
		$this->assertSame( '', $note( 'option.updated', [ 'from' => '{"a":1}', 'to' => '{"a":2}' ], 'sidebars_widgets' )['note'] );
		$this->assertSame( 'options', Labels::area( 'settings.saved' ) );
	}

	public function test_a_file_uploaded_over_an_old_version_is_an_update(): void {
		wp_get_themes();
		$slug = get_stylesheet();
		$was  = (string) wp_get_theme()->get( 'Version' );
		Recorder::before_upgrade( true, [ 'type' => 'theme', 'action' => 'install' ] );
		$upgrader = (object) [ 'new_theme_data' => [ 'Name' => 'Lab theme', 'Version' => '99.1' ], 'result' => [ 'destination_name' => $slug ], 'skin' => (object) [] ];
		Recorder::upgraded( $upgrader, [ 'type' => 'theme', 'action' => 'install' ] );
		$row = Audit::query( [ 'action' => 'theme.updated' ] )['items'][0];
		$this->assertSame( [ $was, '99.1' ], [ $row['context']->from, $row['context']->to ] );
		$upgrader->result['destination_name'] = 'never-seen';
		Recorder::upgraded( $upgrader, [ 'type' => 'theme', 'action' => 'install' ] );
		$this->assertSame( 1, Audit::query( [ 'action' => 'theme.installed' ] )['total'] );
	}

	public function test_guessing_at_an_administrator_is_told_once_a_week(): void {
		delete_user_meta( self::$admin, '_alastor_guess_told' );
		$user = get_userdata( self::$admin );
		for ( $i = 0; $i < 6; $i++ ) {
			Logins::log( $user->user_login, $user->ID, 'failed', 'incorrect_password', 'form' );
		}
		self::hidden( Guard::class, 'warn', $user );
		self::hidden( Guard::class, 'warn', $user );
		self::hidden( Guard::class, 'warn', null );
		self::hidden( Guard::class, 'warn', new WP_User( (object) [ 'ID' => 987654, 'user_login' => 'reader' ] ) );
		$this->assertSame( 1, Audit::query( [ 'action' => 'login.admin_guessing' ] )['total'] );
		$mail = $this->mails();
		$this->assertCount( 1, $mail );
		$this->assertStringContainsString( 'None of these attempts worked', $mail[0]['message'] );

		$this->assertSame( 6, Logins::failures( $user->ID ) );
		$devices = get_user_meta( $user->ID, '_alastor_devices', true );
		Devices::signed_in( $user, 6 );
		$mail = $this->mails();
		$this->assertStringContainsString( 'after 6 wrong passwords', $mail[0]['subject'] );
		$this->assertStringContainsString( 'Was this you', $mail[0]['message'] );
		update_user_meta( $user->ID, '_alastor_devices', $devices );
		Logins::log( $user->user_login, $user->ID, 'success', 'password', 'form' );
		$this->assertSame( 0, Logins::failures( $user->ID ), 'A sign-in starts the count again.' );
	}

	public function test_a_channel_with_its_own_level_speaks_only_about_what_it_shows(): void {
		$item = static fn( string $title, string $severity, int $rank ) => [ 'title' => $title, 'detail' => 'Folder: x', 'severity' => $severity, 'time' => 1, 'link' => 'https://example.org/' . $rank, 'how' => 'How ' . $title, 'todo' => [ 'Step ' . $title ], 'rank' => $rank, 'object' => 'o' ];
		$sent = [];
		$mock = static function ( $pre, $args, $url ) use ( &$sent ) {
			$sent[] = json_decode( $args['body'], true );
			return [ 'response' => [ 'code' => 200, 'message' => '' ], 'body' => 'ok', 'headers' => [], 'cookies' => [], 'filename' => null ];
		};
		$was = get_option( 'alastor_settings' );
		add_filter( 'pre_http_request', $mock, 10, 3 );
		\Alastor\Core\Http::$resolver = static fn() => [ '93.184.216.34' ];
		try {
			Settings::update( 'channels', [ 'webhook_url' => 'https://example.org/hook', 'webhook_enabled' => true, 'webhook_min' => 'high' ] );
			\Alastor\Notifications\Channels::allow_hosts();
			$items = [ $item( 'Event', 'medium', 9 ), $item( 'Bad file', 'high', 4 ) ];
			$this->assertTrue( \Alastor\Notifications\Channels::deliver( 'webhook', Notifier::head( $items ) + [ 'kind' => 'alert', 'link' => 'https://example.org/a', 'site' => 'example.org' ] ) );
		} finally {
			remove_filter( 'pre_http_request', $mock, 10 );
			\Alastor\Core\Http::$resolver = null;
			update_option( 'alastor_settings', $was );
		}
		$text = (string) wp_json_encode( $sent[0] );
		$this->assertCount( 1, $sent[0]['items'] );
		$this->assertStringContainsString( 'Step Bad file', $text );
		$this->assertStringNotContainsString( 'Event', $text );
	}

	public function test_an_own_request_of_the_site_is_a_scheduled_task_in_the_log(): void {
		$source = static function (): string {
			Audit::log( 'file.changed', 'a.php', 'info', [ 'number' => 1 ] );
			return Audit::query( [ 'action' => 'file.changed' ] )['items'][0]['source'];
		};
		$this->assertNotSame( 'cron', $source() );
		Audit::$own = true;
		try {
			$this->assertSame( 'cron', $source(), 'Not a visitor who is not signed in.' );
		} finally {
			Audit::$own = false;
		}
	}

	public function test_a_file_is_described_by_its_kind_of_place(): void {
		$title = static fn( string $type, string $object ) => Alerts::finding( [ 'id' => 1, 'module' => 'persistence', 'type' => 'persistence.' . $type, 'rule_id' => 'x', 'title' => 'T', 'object' => $object, 'object_type' => 'file', 'severity' => 'high', 'severity_rank' => 4, 'last_seen' => 1, 'evidence' => '[]', 'recommendation' => '' ] )['title'];
		$this->assertSame( 'There is a program file in the folder for your pictures: photo.php', $title( 'writable', 'wp-content/uploads/2026/photo.php' ) );
		$this->assertSame( 'There is a new file that nobody expects: a.php', $title( 'writable', 'wp-content/cache/a.php' ) );
		$this->assertSame( 'A settings file of your site was changed: .htaccess', $title( 'writable', 'wp-content/uploads/.htaccess' ) );
		$this->assertSame( 'A settings file of your site was changed: wp-config.php', $title( 'config', 'wp-config.php' ) );
		$this->assertSame( 'A file that runs on every page is new or was changed: load.php', $title( 'mu_plugins', 'wp-content/mu-plugins/load.php' ) );
		// Each check that is named in the texts exists.
		$ids = [];
		foreach ( \Alastor\Persistence\Surfaces::all() as $surface ) {
			$ids[] = 'persistence.' . $surface->id();
		}
		preg_match_all( "/'(persistence\.[a-z_]+)'/", (string) file_get_contents( ALASTOR_DIR . 'includes/Core/Alerts.php' ), $used );
		$this->assertSame( [], array_values( array_diff( array_unique( $used[1] ), $ids ) ) );
	}
}
