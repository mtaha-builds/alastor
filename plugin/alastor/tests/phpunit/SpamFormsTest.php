<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\Crypto;
use Alastor\Core\Db;
use Alastor\Core\Settings;
use Alastor\Spam\Allowed;
use Alastor\Spam\Form;
use Alastor\Spam\Forms;
use Alastor\Spam\Log;
use Alastor\Spam\Module;
use PHPUnit\Framework\TestCase;

/**
 * The spam check for forms of known plugins. The tests for Contact Form 7 and WPForms use the real plugin and are
 * skipped on a test site without it.
 */
final class SpamFormsTest extends TestCase {

	private const TEXT  = 'We sell many wonderful garden chairs to every happy customer in the world';
	private const LINKS = 'http://a.example http://b.example http://c.example http://d.example http://e.example';

	/** Settings of this area as this process saved them: nothing is written to the site. */
	private ?array $own   = null;
	private array $server = [];

	protected function setUp(): void {
		global $wpdb;
		Crypto::hmac( 'x', 'spam-text' );
		$wpdb->query( 'START TRANSACTION' );
		$this->server           = $_SERVER;
		$_SERVER['REMOTE_ADDR'] = '203.0.113.50';
		$_POST                  = [];
		foreach ( [ 'spam_log', 'spam_texts', 'spam_allowed' ] as $table ) {
			$wpdb->query( 'DELETE FROM ' . Db::table( $table ) ); // phpcs:ignore
		}
		wp_set_current_user( 0 );
		add_filter( 'pre_option_disallowed_keys', '__return_empty_string' );
		add_filter( 'option_' . Settings::OPTION, [ $this, 'own' ] );
		add_filter( 'default_option_' . Settings::OPTION, [ $this, 'own' ] ); // A new site has no saved settings yet.
		add_filter( 'pre_update_option_' . Settings::OPTION, [ $this, 'keep' ], 10, 2 );
		$this->modes( 'on', 'on' );
	}

	protected function tearDown(): void {
		global $wpdb;
		remove_filter( 'option_' . Settings::OPTION, [ $this, 'own' ] );
		remove_filter( 'default_option_' . Settings::OPTION, [ $this, 'own' ] );
		remove_filter( 'pre_update_option_' . Settings::OPTION, [ $this, 'keep' ] );
		remove_filter( 'pre_option_disallowed_keys', '__return_empty_string' );
		remove_all_filters( 'wpcf7_display_message' );
		wp_set_current_user( 0 );
		$wpdb->query( 'ROLLBACK' );
		wp_cache_flush();
		$_SERVER = $this->server;
		$_POST   = [];
	}

	public function own( mixed $all ): mixed {
		return null === $this->own ? $all : [ 'spam' => $this->own ] + ( is_array( $all ) ? $all : [] );
	}

	public function keep( mixed $new, mixed $old ): mixed {
		$this->own = $new['spam'] ?? null;
		return $old;
	}

	private function modes( string $all, string $forms ): void {
		Settings::update( 'spam', [ 'mode' => $all, 'form_cf7' => $forms, 'form_wpforms' => $forms, 'form_woo' => $forms, 'min_seconds' => 3 ] );
	}

	/** The two fields as a browser sends them. $age is the age of the page in seconds, null for a script without them. */
	private function sent( string $form, ?int $age = 60, string $trap = '' ): void {
		$_POST = null === $age ? [] : [ Form::TRAP => $trap, Form::TIME => Form::stamp( 'form-' . $form, time() - $age ) ];
	}

	private function check( array $data = [], string $kind = 'cf7' ): string {
		return Forms::check( $kind, '7', $data + [ 'text' => 'When do you open?', 'name' => 'Anna', 'email' => 'anna@example.org' ] );
	}

	/** Newest entry: kind, verdict, acted, reasons. */
	private function last(): ?array {
		$r = Log::query( [] )['items'][0] ?? null;
		return $r ? [ $r['kind'], $r['verdict'], $r['acted'], array_column( $r['reasons'], 'id' ) ] : null;
	}

	public function test_everything_starts_by_watching(): void {
		$first = ( new Module() )->defaults();
		$this->assertSame( [ 'watch', 'watch', 'watch', 'watch' ], [ $first['mode'], $first['form_cf7'], $first['form_wpforms'], $first['form_woo'] ] );
		// A site whose check was on before these settings existed must not begin to refuse forms by itself.
		$this->own = [ 'mode' => 'on' ];
		$this->assertSame( 'watch', Forms::mode( 'cf7' ) );
		$this->sent( 'cf7-7', 0, 'x' );
		$this->assertSame( '', $this->check() );
		$this->assertSame( [ 'cf7', 'refuse', false, [ 'trap', 'fast' ] ], $this->last() );
	}

	public function test_the_whole_check_decides_over_a_single_form(): void {
		foreach ( [ [ 'off', 'on', 'off' ], [ 'watch', 'on', 'watch' ], [ 'watch', 'off', 'off' ], [ 'on', 'watch', 'watch' ], [ 'on', 'on', 'on' ] ] as [ $all, $own, $is ] ) {
			$this->modes( $all, $own );
			$this->assertSame( $is, Forms::mode( 'woo' ), "$all $own" );
		}
		Settings::update( 'spam', [ 'form_cf7' => 'nonsense' ] );
		$this->assertSame( 'watch', Settings::get( 'spam.form_cf7' ) );
	}

	public function test_an_ordinary_message_passes_without_an_entry(): void {
		$this->sent( 'cf7-7' );
		$this->assertSame( '', $this->check( [ 'text' => 'See https://example.net/page for the chair that I mean.' ] ) );
		$this->assertNull( $this->last() );
	}

	public function test_text_alone_never_refuses_but_is_noted(): void {
		$this->sent( 'cf7-7' );
		Log::remember( self::TEXT, 'spam' );
		$this->assertSame( '', $this->check( [ 'text' => self::TEXT . ' http://198.51.100.7/ ' . self::LINKS, 'name' => 'http://x.example', 'email' => 'x@mailinator.com' ] ) );
		[ $kind, $verdict, $acted, $why ] = $this->last();
		$this->assertSame( [ 'cf7', 'note', false ], [ $kind, $verdict, $acted ] );
		$this->assertContains( 'known', $why );
	}

	public function test_a_form_sent_at_once_is_refused_with_advice_and_works_later(): void {
		$this->sent( 'cf7-7', 0 );
		$this->assertStringContainsString( 'wait a few seconds', $this->check( [ 'text' => self::TEXT ] ) );
		$this->assertSame( [ 'cf7', 'refuse', true, [ 'fast' ] ], $this->last() );
		$this->sent( 'cf7-7', 5 );
		$this->assertSame( '', $this->check( [ 'text' => self::TEXT ] ), 'The same person sends it again.' );
	}

	public function test_a_filled_hidden_field_is_refused_with_advice(): void {
		$this->sent( 'cf7-7', 60, 'x' );
		$this->assertStringContainsString( 'load this page again', $this->check() );
	}

	public function test_cached_pages_keep_working(): void {
		$this->sent( 'cf7-7', 200 * DAY_IN_SECONDS );
		$this->assertSame( '', $this->check(), 'An old copy' );
		$this->sent( 'cf7-7', null );
		$this->assertSame( '', $this->check( [ 'text' => 'http://a.example http://b.example and http://c.example' ] ), 'A copy from before the check was on, with links' );
		$this->assertSame( [ 'cf7', 'note', false, [ 'missing', 'links' ] ], $this->last() );
	}

	public function test_a_script_that_repeats_itself_is_refused(): void {
		$this->sent( 'cf7-7', null );
		$this->assertSame( '', $this->check( [ 'text' => self::TEXT . ' ' . self::LINKS ] ) );
		$this->assertNotSame( '', $this->check( [ 'text' => self::TEXT . ' ' . self::LINKS, 'email' => 'other@example.org' ] ) );
	}

	public function test_two_forms_on_a_page_do_not_mix(): void {
		$this->sent( 'cf7-8' );
		$this->assertSame( '', $this->check() );
		$this->sent( 'cf7-8' );
		$this->check( [ 'text' => self::LINKS ] );
		$this->assertContains( 'invalid', $this->last()[3] );
		ob_start();
		Forms::fields( 'cf7', '7' );
		Forms::fields( 'cf7', '8' );
		preg_match_all( '/name="' . Form::TIME . '" value="([^"]+)"/', (string) ob_get_clean(), $m );
		$this->assertCount( 2, $m[1] );
		$this->assertSame( 'fast', Form::read( [ Form::TIME => $m[1][1] ], 'form-cf7-8' )['time'] );
		$this->assertSame( 'invalid', Form::read( [ Form::TIME => $m[1][1] ], 'form-cf7-7' )['time'] );
	}

	public function test_people_who_always_pass(): void {
		Allowed::add( 'anna@example.org' );
		$this->sent( 'cf7-7', 0, 'x' );
		$this->assertSame( '', $this->check() );
		$this->assertNull( $this->last() );
	}

	public function test_nothing_is_kept_when_the_form_asks_for_that_and_never_who_wrote(): void {
		$this->sent( 'cf7-7', 0 );
		$this->check( [ 'text' => self::TEXT, 'keep' => false ] );
		$this->assertSame( 0, Log::text( self::TEXT )['seen'] );
		$all = (string) wp_json_encode( Log::query( [] ) );
		foreach ( [ 'anna', 'garden', '203.0.113' ] as $word ) {
			$this->assertStringNotContainsStringIgnoringCase( $word, $all );
		}
	}

	public function test_switched_off_adds_and_checks_nothing(): void {
		$this->modes( 'on', 'off' );
		ob_start();
		Forms::fields( 'cf7', '7' );
		do_action( 'woocommerce_register_form' );
		$this->assertStringNotContainsString( Form::TIME, (string) ob_get_clean() );
		$this->sent( 'cf7-7', 0, 'x' );
		$this->assertSame( '', $this->check() );
		$this->assertNull( $this->last() );
	}

	public function test_registration_of_woocommerce(): void {
		$send = static fn( string $mail ): WP_Error => apply_filters( 'woocommerce_process_registration_errors', new WP_Error(), 'newperson', 'pw-not-looked-at', $mail );
		$this->sent( 'woo-' );
		$this->assertFalse( $send( 'new@example.org' )->has_errors() );
		$this->assertStringContainsString( 'another address', $send( 'new@yopmail.com' )->get_error_message() );
		$this->assertSame( [ 'woo', 'refuse', true, [ 'disposable' ] ], $this->last() );
		$this->sent( 'woo-', 0 );
		$this->assertStringContainsString( 'wait a few seconds', $send( 'new@example.org' )->get_error_message() );
		$this->sent( 'woo-', null );
		$this->assertFalse( $send( 'new@example.org' )->has_errors(), 'A theme with its own form does not print the fields.' );
		$old = new WP_Error( 'x', 'x' );
		$this->assertSame( [ 'x' ], apply_filters( 'woocommerce_process_registration_errors', $old, 'a', 'b', 'c@yopmail.com' )->get_error_codes() );
		$this->modes( 'on', 'watch' );
		$this->assertFalse( $send( 'new@yopmail.com' )->has_errors() );
	}

	public function test_the_checkout_is_left_out(): void {
		$this->sent( 'woo-', 0, 'x' );
		$errors = apply_filters( 'woocommerce_registration_errors', new WP_Error(), 'newperson', 'new@yopmail.com' );
		$this->assertFalse( $errors->has_errors() );
		$this->assertNull( $this->last() );
	}

	public function test_an_error_in_the_check_never_stops_a_form(): void {
		$break = static function ( string $sql ): string {
			if ( str_contains( $sql, 'alastor_spam_' ) ) {
				throw new RuntimeException( 'test' );
			}
			return $sql;
		};
		$this->sent( 'woo-', 0, 'x' );
		add_filter( 'query', $break );
		try {
			$this->assertFalse( apply_filters( 'woocommerce_process_registration_errors', new WP_Error(), 'a', 'b', 'c@yopmail.com' )->has_errors() );
		} finally {
			remove_filter( 'query', $break );
		}
	}

	public function test_the_question_before_switching_on_counts_only_what_it_changes(): void {
		$this->modes( 'watch', 'watch' );
		$this->sent( 'cf7-7', 0 );
		$this->check();
		$this->assertSame( 1, Log::totals( 0 )['watched'] );
		$this->assertStringNotContainsString( 'would have affected', implode( ' ', ( new Module() )->preview_on()['changes'] ) );
		$this->modes( 'watch', 'on' );
		$this->assertStringContainsString( 'would have affected 1 message', implode( ' ', ( new Module() )->preview_on()['changes'] ) );
		$this->sent( 'cf7-7' );
		$this->check( [ 'text' => self::LINKS ] );
		$this->assertStringContainsString( 'would have affected 1 message', implode( ' ', ( new Module() )->preview_on()['changes'] ), 'What is only noted does not count.' );
	}

	public function test_contact_form_7(): void {
		if ( ! class_exists( 'WPCF7_ContactForm' ) ) {
			$this->markTestSkipped( 'Contact Form 7 is not active on this test site.' );
		}
		$form = WPCF7_ContactForm::get_template( [ 'title' => 'ALASTOR test' ] );
		$form->set_properties( [ 'form' => '[text* your-name] [email* your-email] [textarea your-message]' ] );
		$id = $form->save(); // Taken back with the transaction.
		$go = function ( ?int $age, string $trap, string|array $text ) use ( $id ): WPCF7_Submission {
			$this->sent( "cf7-$id", $age, $trap );
			$_POST                     += [ 'your-name' => 'Anna', 'your-email' => 'anna@example.org', 'your-message' => $text ];
			$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 test';
			( new ReflectionProperty( WPCF7_Submission::class, 'instance' ) )->setValue( null, null );
			wpcf7_contact_form( $id )->submit();
			return WPCF7_Submission::get_instance();
		};
		$html = wpcf7_contact_form( $id )->form_html();
		$this->assertSame( 1, preg_match( '/name="' . Form::TIME . '" value="([^"]+)"/', $html, $m ) );
		$this->assertSame( 'fast', Form::read( [ Form::TIME => $m[1] ], "form-cf7-$id" )['time'] );
		$fine = $go( 60, '', 'When do you open?' );
		$this->assertSame( 'mail_sent', $fine->get_status() );
		$this->assertSame( [], array_intersect( [ Form::TRAP, Form::TIME ], array_keys( $fine->get_posted_data() ) ), 'The fields are no part of the message.' );
		$this->assertSame( 'mail_sent', $go( 60, '', self::LINKS )->get_status() );
		$this->assertSame( [ 'cf7', 'note', false, [ 'links' ] ], $this->last() );
		$go( null, '', [ 'Look', self::LINKS ] );
		$this->assertSame( [ 'missing', 'links' ], $this->last()[3], 'A list in place of a text is read as well.' );
		$bad = $go( 60, 'x', 'Hello' );
		$this->assertSame( 'spam', $bad->get_status() );
		$this->assertStringContainsString( 'load this page again', $bad->get_response() );
		$this->assertSame( 'alastor', $bad->get_spam_log()[0]['agent'] );
	}

	public function test_wpforms(): void {
		if ( ! function_exists( 'wpforms' ) ) {
			$this->markTestSkipped( 'WPForms is not active on this test site.' );
		}
		$form    = [ 'id' => 7, 'fields' => [ 1 => [ 'id' => 1, 'type' => 'email' ], 2 => [ 'id' => 2, 'type' => 'textarea' ] ] ];
		$process = wpforms()->obj( 'process' );
		$send    = function ( ?int $age, string $trap, string $text, array $with = [] ) use ( $form, $process ): string {
			$process->errors = [];
			$this->sent( 'wpforms-7', $age, $trap );
			$list = [ 1 => [ 'type' => 'email', 'value' => 'anna@example.org' ], 2 => [ 'type' => 'textarea', 'value' => $text ] ];
			do_action( 'wpforms_process', $list, [], array_replace_recursive( $form, $with ) );
			$out             = $process->errors[7]['header'] ?? '';
			$process->errors = [];
			return $out;
		};
		$this->assertSame( '', $send( 60, '', 'When do you open?' ) );
		$this->assertStringContainsString( 'load this page again', $send( 60, 'x', 'Hello' ) );
		$this->assertSame( '', $send( 60, '', self::LINKS ) );
		$this->assertSame( [ 'wpforms', 'note', false, [ 'links' ] ], $this->last() );
		$this->assertSame( '', $send( 0, 'x', 'Hello', [ 'fields' => [ 3 => [ 'id' => 3, 'type' => 'payment-single' ] ] ] ), 'A form with a payment is left out.' );
		ob_start();
		do_action( 'wpforms_display_submit_before', $form );
		$this->assertStringContainsString( Form::TIME, (string) ob_get_clean() );
	}
}
