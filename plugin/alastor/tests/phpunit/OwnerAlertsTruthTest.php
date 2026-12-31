<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Activity\Recorder;
use Alastor\Checkup\{CheckupJob, Module as Checkup};
use Alastor\Core\{Alerts, Audit, Db, Findings, Job, Jobs, Notifier, Settings};
use Alastor\Integrity\{CheckJob, Store as Files};
use Alastor\Login\{Devices, Guard, Store as Logins};
use PHPUnit\Framework\TestCase;

require_once dirname( __DIR__ ) . '/fixtures/OwnTables.php';

/** No warning gets lost without a word, and everything a warning says is true for that very case. */
final class OwnerAlertsTruthTest extends TestCase {

	use OwnTables;

	private static int $admin;

	public static function setUpBeforeClass(): void {
		self::own_tables_on();
		self::$admin = (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0];
		wp_set_current_user( self::$admin );
	}

	public static function tearDownAfterClass(): void {
		delete_user_meta( self::$admin, '_alastor_guess_told' );
		foreach ( [ 'alastor_notify_flush', 'alastor_checkup_tell' ] as $hook ) {
			wp_clear_scheduled_hook( $hook );
		}
		self::own_tables_off();
	}

	protected function setUp(): void {
		global $wpdb;
		foreach ( [ 'findings', 'events', 'login_log', 'login_locks', 'integrity_history', 'integrity_items', 'jobs' ] as $t ) {
			$wpdb->query( 'DELETE FROM ' . Db::table( $t ) );
		}
		foreach ( [ 'alastor_notify_last', 'alastor_notify_digest', 'alastor_checkup_waits', 'alastor_integrity_told', CheckupJob::RESULTS ] as $name ) {
			delete_option( $name );
		}
		wp_clear_scheduled_hook( 'alastor_notify_flush' );
		wp_clear_scheduled_hook( 'alastor_checkup_tell' );
		delete_user_meta( self::$admin, '_alastor_guess_told' );
		Settings::update( 'notifications', [ 'enabled' => true, 'min_severity' => 'high', 'recipients' => [ 'owner@example.com' ], 'quiet_from' => '', 'quiet_to' => '', 'digest' => 'off', 'events' => Settings::defaults( 'notifications' )['events'] ] );
		Settings::update( 'checkup', [ 'notify' => true ] );
		$GLOBALS['alastor_test_mail'] = [];
	}

	private function finding( array $more = [] ): int {
		return Findings::upsert( $more + [ 'module' => 'integrity', 'type' => 'integrity.modified', 'rule_id' => 'integrity.modified', 'title' => 'view.php differs from the official version', 'severity' => 'high', 'confidence' => 'confirmed', 'method' => 'integrity', 'object_type' => 'file', 'object' => 'wp-content/plugins/lab/inc/view.php' ] );
	}

	private function code( array $more = [] ): int {
		return $this->finding( $more + [ 'module' => 'scanner', 'type' => 'malware.pattern', 'rule_id' => 'AL-X', 'title' => 'Code that hides itself', 'method' => 'signature' ] );
	}

	private function sent(): array {
		$out                        = $GLOBALS['alastor_test_mail'];
		$GLOBALS['alastor_test_mail'] = [];
		return $out;
	}

	private function mails(): array {
		delete_option( 'alastor_notify_last' );
		Notifier::flush();
		return $this->sent();
	}

	private static function event( string $action, array $context = [], array $more = [] ): array {
		return Alerts::event( $more + [ 'id' => 7, 'action' => $action, 'object' => 'owner', 'actor_label' => '', 'context' => Db::encode( $context ), 'outcome' => 'success', 'level' => 'warning', 'created_at' => time(), 'ip' => '203.0.113.7', 'source' => 'web' ], 'Name of it' );
	}

	private static function say( array $f, array $evidence = [] ): array {
		return Alerts::finding( $f + [ 'id' => 5, 'module' => 'persistence', 'title' => 'T', 'object_type' => 'file', 'severity' => 'high', 'severity_rank' => 4, 'last_seen' => time(), 'evidence' => Db::encode( $evidence ), 'recommendation' => 'R' ] );
	}

	/* Findings about one file. */

	public function test_harmful_code_in_a_file_that_was_told_as_changed_is_told(): void {
		$this->finding();
		$this->assertStringContainsString( 'A file of a plugin was changed', $this->mails()[0]['subject'] );
		$this->code();
		$mail = $this->mails();
		$this->assertCount( 1, $mail );
		$this->assertStringContainsString( 'A file with suspicious code was found: view.php', $mail[0]['subject'] );
		$this->finding( [ 'type' => 'integrity.modified', 'rule_id' => 'again' ] );
		$this->code( [ 'rule_id' => 'AL-Y' ] );
		$this->assertCount( 0, $this->mails(), 'The same news is not told again.' );
	}

	public function test_in_one_message_the_code_comes_before_the_change(): void {
		$this->code();
		$this->finding(); // Newer, so it stood first.
		$mail = $this->mails();
		$this->assertCount( 1, $mail );
		$this->assertStringContainsString( 'A file with suspicious code was found: view.php', $mail[0]['subject'] );
	}

	public function test_a_redirect_in_a_file_that_was_told_as_changed_is_told(): void {
		$this->finding( [ 'object' => '.htaccess' ] );
		$this->mails();
		$this->finding( [ 'object' => '.htaccess', 'module' => 'persistence', 'type' => 'persistence.server_files', 'rule_id' => 'persistence.server_files.sends', 'method' => 'persistence', 'evidence' => [ 'state' => 'changed', 'sends_to' => 'elsewhere.example' ] ] );
		$this->assertStringContainsString( 'elsewhere.example', $this->mails()[0]['subject'] ?? '' );
		$this->finding( [ 'object' => '.htaccess', 'module' => 'exposure', 'type' => 'open_config', 'rule_id' => 'AL-EXP-CONFIG', 'title' => 'Anyone can open .htaccess', 'method' => 'configuration' ] );
		$this->assertStringContainsString( 'Anyone can open', $this->mails()[0]['subject'] ?? '', 'Another part of ALASTOR says something else.' );
	}

	public function test_a_redirect_in_a_file_with_suspicious_code_is_told(): void {
		$this->code( [ 'object' => '.htaccess', 'rule_id' => 'AL-SRV-421' ] );
		$this->mails();
		$sends = [ 'object' => '.htaccess', 'module' => 'persistence', 'type' => 'persistence.server_files', 'rule_id' => 'persistence.server_files.sends', 'method' => 'persistence', 'evidence' => [ 'state' => 'changed', 'sends_to' => 'elsewhere.example' ] ];
		$this->finding( $sends );
		$this->assertStringContainsString( 'elsewhere.example', $this->mails()[0]['subject'] ?? '' );
		$this->code( [ 'object' => '.htaccess', 'rule_id' => 'AL-SRV-423' ] ); // The scanner sees the same redirect.
		$this->finding( [ 'object' => '.htaccess' ] );
		$this->assertCount( 0, $this->mails(), 'The same news is not told again.' );
	}

	/* The planned check-up. */

	private function check_up( array $rows, array $new ): void {
		update_option( CheckupJob::RESULTS, [ [ 'job_id' => 77, 'at' => time(), 'source' => 'schedule', 'mode' => 'quick', 'rows' => array_map( static fn( $r ) => [ 'id' => $r['id'], 'state' => $r['to'] ], $rows ), 'open' => array_fill_keys( $new, 'high' ), 'diff' => [ 'new' => $new, 'gone' => [], 'worse' => true, 'at' => 1, 'before' => 0, 'after' => 1, 'rows' => $rows ] ] ], false );
		$job          = new Job();
		$job->id      = 77;
		$job->type    = CheckupJob::TYPE;
		$job->state   = 'completed';
		$job->source  = 'schedule';
		$job->summary = [ 'worse' => true ];
		( new Checkup() )->finished( $job );
	}

	private static function worse( string $id, string $label ): array {
		return [ 'id' => $id, 'label' => $label, 'from' => 'ok', 'to' => 'problem' ];
	}

	public function test_a_backup_that_cannot_be_read_is_told_beside_new_findings(): void {
		$this->check_up( [ self::worse( 'backup', 'Backups' ) ], [ $this->finding( [ 'severity' => 'low' ] ) ] );
		$this->assertStringContainsString( 'This check now shows a problem: Backups', $this->sent()[0]['subject'] ?? '' );
		$this->check_up( [ self::worse( 'backup', 'Backups' ) ], [ $this->finding( [ 'object' => 'other.php' ] ) ] );
		$this->assertStringContainsString( 'This check now shows a problem: Backups', $this->sent()[0]['subject'] ?? '', 'A message about a file says nothing about the backup.' );
	}

	public function test_a_check_that_shows_a_problem_is_told_unless_its_finding_is(): void {
		$new = [ $this->finding(), $this->finding( [ 'module' => 'hardening', 'type' => 'weak_setting', 'rule_id' => 'AL-HARD-X', 'severity' => 'medium', 'object_type' => 'setting', 'object' => 'x', 'title' => 'Weak setting' ] ) ];
		$this->check_up( [ self::worse( 'integrity', 'File integrity' ), self::worse( 'hardening', 'Hardening' ) ], $new );
		$mail = $this->sent();
		$this->assertCount( 1, $mail );
		$this->assertStringEndsWith( 'This check now shows a problem: Hardening', $mail[0]['subject'], 'The changed file has its own message.' );
	}

	public function test_a_new_finding_below_the_limit_is_told_when_no_row_tells_it(): void {
		$this->check_up( [], [ $this->finding( [ 'severity' => 'medium' ] ), $this->finding( [ 'severity' => 'low', 'object' => 'small.php' ] ) ] );
		$mail = $this->sent();
		$this->assertCount( 1, $mail );
		$this->assertStringContainsString( 'view.php', $mail[0]['subject'] );
		$this->assertStringNotContainsString( 'small.php', $mail[0]['message'] );
	}

	public function test_a_check_up_message_that_no_channel_took_is_sent_again(): void {
		$fail = static fn() => false;
		add_filter( 'pre_wp_mail', $fail, 99 );
		$this->check_up( [ self::worse( 'backup', 'Backups' ), self::worse( 'exposure', 'Outside view' ) ], [] );
		remove_filter( 'pre_wp_mail', $fail, 99 );
		$this->sent();
		$this->assertNotFalse( wp_next_scheduled( 'alastor_checkup_tell' ) );
		$list                        = CheckupJob::results();
		$list[0]['rows'][1]['state'] = 'ok'; // A newer check-up was fine there.
		update_option( CheckupJob::RESULTS, $list, false );
		do_action( 'alastor_checkup_tell' );
		$mail = $this->sent();
		$this->assertCount( 1, $mail );
		$this->assertStringContainsString( 'Backups', $mail[0]['subject'] );
		$this->assertStringNotContainsString( 'Outside view', $mail[0]['message'] );
		do_action( 'alastor_checkup_tell' );
		$this->assertCount( 0, $this->sent(), 'It is sent once.' );
	}

	public function test_a_finding_that_was_dealt_with_is_not_sent_later(): void {
		$fail = static fn() => false;
		$ids  = [ $this->finding( [ 'severity' => 'medium' ] ), $this->finding( [ 'severity' => 'medium', 'object' => 'wp-content/plugins/lab/second.php' ] ) ];
		add_filter( 'pre_wp_mail', $fail, 99 );
		$this->check_up( [], $ids );
		remove_filter( 'pre_wp_mail', $fail, 99 );
		$this->sent();
		Findings::set_status( $ids[0], 'resolved', '' );
		do_action( 'alastor_checkup_tell' );
		$mail = $this->sent();
		$this->assertCount( 1, $mail );
		$this->assertStringContainsString( 'second.php', $mail[0]['message'] );
		$this->assertStringNotContainsString( 'lab/inc/view.php', $mail[0]['message'] );
	}

	/* Facts and words. */

	public function test_the_address_is_an_address(): void {
		foreach ( [ 'user.role_changed' => [ 'from' => [ 'editor' ], 'to' => 'author' ], 'component.auto_update_failed' => [ 'from' => '2.3.1', 'to' => '2.4' ], 'theme.activated' => [ 'from' => 'Old theme' ] ] as $action => $context ) {
			$this->assertStringContainsString( 'Address: 203.0.113.7', self::event( $action, $context )['detail'], $action );
		}
		$this->assertStringNotContainsString( 'Address', self::event( 'component.auto_update_failed', [ 'from' => '2.3.1' ], [ 'source' => 'cron' ] )['detail'] );
	}

	public function test_a_server_settings_file_is_not_called_a_program(): void {
		$first = self::say( [ 'type' => 'persistence.server_files', 'rule_id' => 'persistence.server_files.redirect', 'object' => '.htaccess' ], [ 'state' => 'known', 'sends_to' => 'elsewhere.example' ] );
		$this->assertSame( 'Your site sends visitors to another site: elsewhere.example', $first['title'], 'On the first check nothing is new.' );
		$line = self::say( [ 'type' => 'persistence.writable', 'rule_id' => 'persistence.writable.handler', 'object' => 'wp-content/uploads/.htaccess' ], [ 'state' => 'known' ] );
		$this->assertSame( 'A settings file of your site has an unusual line: .htaccess', $line['title'] );
		$this->assertStringContainsString( 'A settings file of your site is new or was changed', self::say( [ 'type' => 'persistence.server_files', 'rule_id' => 'persistence.server_files.new', 'object' => '.user.ini' ], [ 'state' => 'new' ] )['title'] );
	}

	public function test_a_program_file_is_described_as_it_is(): void {
		$say = static fn( string $type, string $rule, string $object, string $state ) => self::say( [ 'type' => "persistence.$type", 'rule_id' => $rule, 'object' => $object ], [ 'state' => $state ] )['title'];
		$this->assertStringContainsString( 'in an unusual place', $say( 'writable', 'persistence.writable.place', 'wp-content/a.php', 'known' ), 'It is not new, and WordPress does not run it on every page.' );
		$this->assertStringContainsString( 'in an unusual place', $say( 'plugins', 'persistence.plugins.new', 'wp-content/plugins/a.php', 'new' ) );
		$this->assertStringContainsString( 'suspicious code', $say( 'mu_plugins', 'AL-P-1', 'wp-content/mu-plugins/a.php', 'known' ) );
		$this->assertStringContainsString( 'is new or was changed', $say( 'mu_plugins', 'persistence.mu_plugins.new', 'wp-content/mu-plugins/a.php', 'new' ) );
		$this->assertStringNotContainsString( 'is new or was changed', $say( 'config', 'persistence.config.include', 'wp-config.php', 'known' ) );
		$this->assertStringContainsString( 'is back', $say( 'mu_plugins', 'persistence.mu_plugins.back', 'wp-content/mu-plugins/a.php', 'new' ) );
	}

	public function test_the_button_has_its_real_name_in_every_profile(): void {
		$todo = implode( ' ', self::event( 'login.new_device' )['todo'] );
		$this->assertStringContainsString( 'choose "Log Out Everywhere".', $todo );
		$this->assertStringContainsString( 'In your own profile it is "Log Out Everywhere Else".', $todo );
	}

	public function test_no_login_name_is_in_a_subject(): void {
		foreach ( [ 'login.new_device', 'login.admin_guessing', 'user.admin_created', 'user.role_changed', 'user.app_password_created', 'user.waiting', 'twofactor.disabled', 'twofactor.recovery_code_used', 'user.deleted', 'lockdown.admin_refused' ] as $action ) {
			$item = self::event( $action, [ 'failed' => 'user.waiting' === $action ? 0 : 6 ], [ 'object' => 'zoe-99' ] );
			$head = Notifier::head( [ $item ] );
			$this->assertStringNotContainsString( 'zoe-99', $head['subject'], $action );
			$this->assertNotSame( '', $item['subject'], $action );
			$this->assertStringContainsString( 'zoe-99', $item['title'], $action );
		}
		Audit::log( 'login.new_device', 'zoe-99', 'success', [], 'warning' );
		$mail = $this->mails();
		$this->assertStringEndsWith( 'Somebody signed in as an administrator from a new device', $mail[0]['subject'] );
		$this->assertStringContainsString( 'Somebody signed in as zoe-99 from a new device', $mail[0]['message'] );
		$this->finding( [ 'module' => 'login', 'type' => 'single_step_admin', 'rule_id' => 'login.admin_two_step', 'title' => 'Administrator "zoe-99" has no two-step login', 'object_type' => 'user', 'object' => 'user:99', 'method' => 'configuration' ] );
		$mail = $this->mails();
		$this->assertStringNotContainsString( 'zoe-99', $mail[0]['subject'] );
		$this->assertStringContainsString( 'zoe-99', $mail[0]['message'] );
	}

	public function test_serious_events_reach_a_channel_that_takes_only_important_things(): void {
		$this->assertSame( 'high', self::event( 'user.admin_created' )['severity'] );
		$this->assertSame( 'high', self::event( 'login.new_device', [ 'failed' => 12 ] )['severity'] );
		$this->assertSame( 'info', self::event( 'login.new_device' )['severity'] );
		$this->assertSame( 'critical', self::event( 'x.y', [], [ 'level' => 'critical' ] )['severity'] );
	}

	/* Sign-in. */

	public function test_one_wrong_password_is_no_guessing(): void {
		$user = get_userdata( self::$admin );
		$was  = $_SERVER['REMOTE_ADDR'];
		$_SERVER['REMOTE_ADDR'] = '203.0.113.88';
		$told = static fn() => Audit::query( [ 'action' => 'login.admin_guessing' ] )['total'];
		try {
			for ( $i = 1; $i < (int) Settings::get( 'login.ip_fails' ); $i++ ) {
				Guard::count( "nobody$i", 'incorrect_password', 'form' );
			}
			Guard::count( $user->user_login, 'incorrect_password', 'form' );
			$this->assertSame( 1, Audit::query( [ 'action' => 'login.locked' ] )['total'], 'The address is locked.' );
			$this->assertSame( 0, $told() );
			$_SERVER['REMOTE_ADDR'] = '203.0.113.89';
			for ( $i = 0; $i < (int) Settings::get( 'login.ip_fails' ); $i++ ) {
				Guard::count( $user->user_login, 'incorrect_password', 'form' );
			}
			$this->assertSame( 1, $told(), 'Later real guessing is still told.' );
		} finally {
			$_SERVER['REMOTE_ADDR'] = $was;
		}
	}

	public function test_a_message_does_not_say_two_opposite_things(): void {
		Audit::log( 'login.admin_guessing', 'owner', 'blocked', [ 'failed' => 20 ], 'warning' );
		Audit::log( 'login.new_device', 'owner', 'success', [ 'failed' => 20 ], 'warning' );
		$mail = $this->mails();
		$this->assertCount( 1, $mail );
		$this->assertStringContainsString( 'after 20 wrong passwords', $mail[0]['subject'] );
		$this->assertStringNotContainsString( 'None of these attempts worked', $mail[0]['message'] );

		// Another account, or a sign-in that says nothing about the attempts: both are told, and both are true.
		Audit::log( 'login.admin_guessing', 'owner', 'blocked', [ 'failed' => 20 ], 'warning' );
		Audit::log( 'login.new_device', 'second', 'success', [ 'failed' => 20 ], 'warning' );
		Audit::log( 'login.new_device', 'owner', 'success', [], 'warning' );
		$this->assertStringContainsString( 'None of these attempts worked up to that moment', $this->mails()[0]['message'] );
	}

	public function test_two_step_login_is_advised_only_to_accounts_without_it(): void {
		$with = static fn( array $c ) => implode( ' ', self::event( 'login.admin_guessing', $c )['todo'] );
		$this->assertStringContainsString( 'two-step', $with( [ 'failed' => 20 ] ) );
		$this->assertStringNotContainsString( 'two-step', $with( [ 'failed' => 20, 'two_step' => true ] ) );
	}

	/* Accounts and plugins. */

	public function test_a_later_role_change_of_a_new_administrator_is_told(): void {
		Settings::update( 'notifications', [ 'events' => [ 'user.admin_created', 'user.role_changed' ] ] );
		Audit::log( 'user.role_changed', 'helper', 'success', [ 'from' => [ 'editor' ], 'to' => 'administrator' ], 'warning' );
		Audit::log( 'user.admin_created', 'helper', 'success', [ 'user_id' => 99 ], 'warning' );
		$this->assertStringNotContainsString( 'The role of helper', $this->mails()[0]['message'] );
		Audit::log( 'user.role_changed', 'helper', 'success', [ 'from' => [ 'administrator' ], 'to' => 'editor' ], 'notice' );
		$mail = $this->mails();
		$this->assertCount( 1, $mail );
		$this->assertStringContainsString( 'The role of helper was changed', $mail[0]['message'] );
	}

	public function test_a_plugin_that_replaces_an_installed_one_is_told(): void {
		Settings::update( 'notifications', [ 'events' => [ 'plugin.installed' ] ] );
		$name = 'alastor-truth-test/alastor-truth-test.php';
		$kept = new ReflectionProperty( Recorder::class, 'plugins' );
		$kept->setValue( null, [ $name => [ 'Version' => '1.0' ] ] );
		$up = new class( $name ) {
			public array $new_plugin_data = [ 'Name' => 'Lab Gallery', 'Version' => '1.0' ];
			public object $skin;
			public function __construct( private string $file ) {
				$this->skin = (object) [];
			}
			public function plugin_info(): string {
				return $this->file;
			}
		};
		Recorder::upgraded( $up, [ 'type' => 'plugin', 'action' => 'install' ] );
		$mail = $this->mails();
		$this->assertCount( 1, $mail );
		$this->assertStringContainsString( 'A plugin was replaced by another copy: Lab Gallery', $mail[0]['subject'] );
		$this->assertStringContainsString( 'switch it off', $mail[0]['message'] );
		Audit::log( 'plugin.updated', 'Lab Gallery', 'success', [ 'from' => '1.0', 'to' => '1.1' ], 'notice' );
		$this->assertCount( 0, $this->mails(), 'An ordinary update is not on the list.' );
		$kept->setValue( null, [] );
	}

	public function test_a_plugin_that_was_not_installed_is_not_called_installed(): void {
		$item = self::event( 'plugin.installed', [], [ 'object' => 'Lab Gallery', 'outcome' => 'failed' ] );
		$this->assertSame( 'A plugin could not be installed: Lab Gallery', $item['title'] );
	}

	/* The activity log. */

	public function test_changes_seen_by_a_check_that_stopped_are_in_the_next_entry(): void {
		$job = static fn() => Job::from_row( [ 'type' => CheckJob::TYPE, 'state' => 'running', 'source' => 'manual', 'phase' => '', 'error' => '', 'total' => null, 'scope' => '', 'summary' => '', 'warnings' => '', 'checkpoint' => '' ] + array_fill_keys( [ 'id', 'actor_id', 'done', 'attempts', 'created_at', 'started_at', 'finished_at', 'heartbeat_at' ], 0 ) );
		$all = static fn() => Audit::query( [ 'actions' => [ 'file.changed', 'file.differs' ] ] );
		$run = new CheckJob();
		$run->start( $job() );
		Files::log( 1, 'modified', 'wp-content/plugins/lab/one.php' ); // The check is cancelled after this file.
		$this->assertSame( 0, $all()['total'] );
		$c = $run->start( $job() );
		Files::log( 1, 'modified', 'wp-content/plugins/lab/two.php' );
		$run->finish( $job(), $c );
		$this->assertSame( 1, $all()['total'] );
		$this->assertSame( 2, $all()['items'][0]['context']->number );
		$run->finish( $job(), $c );
		$this->assertSame( 1, $all()['total'], 'An end that runs twice writes one entry.' );
		$this->assertSame( Files::mark(), Files::untold() );
	}

	/* What waits. */

	public function test_a_summary_that_no_channel_took_is_sent_again(): void {
		Settings::update( 'notifications', [ 'digest' => 'daily' ] );
		$fail = static fn() => false;
		add_filter( 'pre_wp_mail', $fail, 99 );
		Notifier::digest();
		remove_filter( 'pre_wp_mail', $fail, 99 );
		$this->sent();
		Settings::update( 'notifications', [ 'digest' => 'weekly' ] ); // Also on another day than Monday.
		$this->assertEqualsWithDelta( time() + 30 * MINUTE_IN_SECONDS, wp_next_scheduled( 'alastor_notify_flush' ), 30 );
		wp_clear_scheduled_hook( 'alastor_notify_flush' );
		add_filter( 'pre_wp_mail', $fail, 99 );
		Notifier::flush();
		remove_filter( 'pre_wp_mail', $fail, 99 );
		$this->sent();
		$this->assertEqualsWithDelta( time() + 6 * HOUR_IN_SECONDS, wp_next_scheduled( 'alastor_notify_flush' ), 30, 'It goes on, but not all the time.' );
		$this->assertStringContainsString( 'summary', $this->mails()[0]['subject'] ?? '' );
		$this->assertCount( 0, $this->mails(), 'It is sent once.' );
	}

	public function test_more_events_than_one_message_takes_follow_later(): void {
		for ( $i = 0; $i < 203; $i++ ) {
			Audit::log( 'backup.failed', "b$i", 'failed', [], 'warning' );
		}
		wp_clear_scheduled_hook( 'alastor_notify_flush' );
		$this->assertStringContainsString( '200 things', $this->mails()[0]['subject'] );
		$this->assertNotFalse( wp_next_scheduled( 'alastor_notify_flush' ), 'The rest is planned.' );
		wp_clear_scheduled_hook( 'alastor_notify_flush' );
		Notifier::flush();
		$this->assertCount( 0, $this->sent(), 'The pause between two messages stays.' );
		$this->assertStringContainsString( '3 things', $this->mails()[0]['subject'] );
	}
}
