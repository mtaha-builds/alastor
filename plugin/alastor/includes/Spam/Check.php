<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Spam;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Ip;
use Alastor\Core\Plugin;
use Alastor\Core\Recovery;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Connects the check with WordPress: comments, reviews, pingbacks, registration
 * and forms of other plugins that ask for it.
 */
final class Check {

	/** A comment that was checked and is about to be stored. */
	private static ?array $pending = null;

	/** True once the fixed (settings-independent) hooks below have been added. */
	private static bool $hooked = false;

	/** Visitors meet this code, so an error in it is written down and never stops a page or a form. */
	private static function safe( string $method ): \Closure {
		return static fn( mixed $first = null, mixed ...$more ): mixed => Plugin::guard( 'spam.' . $method, static fn() => self::$method( $first, ...$more ), $first );
	}

	public static function hooks(): void {
		// The fixed hooks are added only once per process. A second call (for
		// example after spam.forms changed) must not duplicate them: a second
		// pre_comment_approved callback would overwrite the pending verdict
		// that Check::stored needs to write the spam-log row, and tests that
		// re-read the reasons would see none.
		if ( ! self::$hooked ) {
			self::$hooked = true;
			add_action( 'comment_form', self::safe( 'comment_fields' ) );
			add_action( 'register_form', self::safe( 'register_fields' ) );
			add_action( 'alastor_spam_fields', self::safe( 'form_fields' ) );
			add_filter( 'alastor_spam_check', self::safe( 'form' ), 10, 2 );
			Forms::hooks();
			add_filter( 'pre_comment_approved', self::safe( 'comment' ), 20, 2 );
			add_action( 'wp_insert_comment', self::safe( 'stored' ), 10, 2 );
			add_filter( 'registration_errors', self::safe( 'registration' ), 99, 3 );
			add_action( 'transition_comment_status', self::safe( 'moderated' ), 10, 3 );
			add_action( 'deleted_comment', static fn( $id ) => Log::forget_comment( (int) $id ) );
			add_filter( 'manage_edit-comments_columns', static fn( $columns ) => is_array( $columns ) && 'off' !== self::mode() ? $columns + [ 'alastor_spam' => __( 'Spam check', 'alastor' ) ] : $columns );
			add_action( 'manage_comments_custom_column', [ self::class, 'column' ], 10, 2 );
		}
		// Settings-dependent: spam.forms can change at runtime, so a repeat
		// call has to (re-)register its AJAX handlers. The guard above keeps
		// the rest of the hooks from being added twice by that repeat call.
		foreach ( 'off' === self::mode() ? [] : (array) Settings::get( 'spam.forms', [] ) as $action ) {
			if ( Forms\WPForms::ACTION === $action && 'off' !== Forms::mode( 'wpforms' ) ) {
				continue; // Checked there already. Twice would count the text as repeated.
			}
			foreach ( [ 'wp_ajax_nopriv_', 'admin_post_nopriv_' ] as $hook ) {
				add_action( $hook . $action, static fn() => Plugin::guard( 'spam.named', static fn() => self::named( wp_unslash( $_POST ) ), null ), -999 ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- A form of WordPress or another plugin; it is only read to look for spam.
			}
		}
	}

	public static function mode(): string {
		$mode = Settings::get( 'spam.mode', 'watch' );
		return in_array( $mode, [ 'watch', 'on' ], true ) ? $mode : 'off';
	}

	public static function comment_fields( mixed $post ): void {
		if ( 'off' !== self::mode() && Settings::get( 'spam.comments', true ) && ! is_user_logged_in() ) {
			Form::fields( 'comment-' . (int) $post );
		}
	}

	public static function register_fields(): void {
		if ( 'off' !== self::mode() && Settings::get( 'spam.registration', true ) ) {
			Form::fields( 'register' );
		}
	}

	public static function form_fields( mixed $name ): void {
		if ( 'off' !== self::mode() && is_string( $name ) ) {
			Form::fields( 'form-' . $name );
		}
	}

	/** People whose comments are not checked. */
	public static function passes( string $name, string $email ): bool {
		global $wpdb;
		if ( is_user_logged_in() ) {
			return true;
		}
		if ( '' === $email ) {
			return false;
		}
		if ( Allowed::has( 'email', $email ) ) {
			return true;
		}
		// A day old, so that one harmless comment does not open the door for the next minute.
		return '' !== $name && (bool) $wpdb->get_var( $wpdb->prepare( "SELECT comment_ID FROM {$wpdb->comments} WHERE comment_author_email = %s AND comment_author = %s AND comment_approved = '1' AND comment_date_gmt < %s LIMIT 1", $email, $name, gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS ) ) );
	}

	private static function banned(): bool {
		$ip = Ip::client();
		if ( '' === $ip || Plugin::firewall_disabled() || Recovery::protects_ip( $ip ) ) {
			return false;
		}
		return ( class_exists( \Alastor\Firewall\Bans::class ) && null !== \Alastor\Firewall\Bans::find( $ip ) )
			|| ( class_exists( \Alastor\Firewall\Lists::class ) && 'block' === \Alastor\Firewall\Lists::find( $ip ) );
	}

	/** Adds what this site knows about the text, the address and the email domain. */
	public static function judge( array $in ): array {
		$text = (string) ( $in['text'] ?? '' );
		return Score::of( $in + Log::text( $text ) + [ 'banned' => self::banned(), 'domain_ok' => Allowed::has( 'domain', Score::domain( (string) ( $in['email'] ?? '' ) ) ) || Allowed::has( 'domain', Score::disposable( (string) ( $in['email'] ?? '' ) ) ) ] );
	}

	/** Filter pre_comment_approved. The result is never milder than what WordPress decided. */
	public static function comment( mixed $approved, mixed $data ): mixed {
		self::$pending = null;
		if ( 'off' === self::mode() || ! Settings::get( 'spam.comments', true ) || is_wp_error( $approved ) || ! is_array( $data ) ) {
			return $approved;
		}
		$data  = wp_unslash( $data );
		$name  = (string) ( $data['comment_author'] ?? '' );
		$email = (string) ( $data['comment_author_email'] ?? '' );
		$text  = (string) ( $data['comment_content'] ?? '' );
		$type  = (string) ( $data['comment_type'] ?? '' );
		$post  = (int) ( $data['comment_post_ID'] ?? 0 );
		$ping  = in_array( $type, [ 'pingback', 'trackback' ], true );
		if ( self::passes( $name, $ping ? '' : $email ) ) {
			return $approved;
		}
		$in = [ 'text' => $text, 'name' => $name, 'email' => $email, 'pingback' => $ping ];
		if ( ! $ping && isset( $_POST['comment_post_ID'] ) && ! ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- A form of WordPress or another plugin; it is only read to look for spam.
			$in['form'] = Form::read( wp_unslash( $_POST ), 'comment-' . $post ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- A form of WordPress or another plugin; it is only read to look for spam.
		}
		$settled      = in_array( $approved, [ 'spam', 'trash' ], true );
		$in['listed'] = $settled && wp_check_comment_disallowed_list( $name, $email, (string) ( $data['comment_author_url'] ?? '' ), $text, (string) ( $data['comment_author_IP'] ?? '' ), (string) ( $data['comment_agent'] ?? '' ) );
		$result       = self::judge( $in );
		$on           = 'on' === self::mode();
		$verdict      = $settled ? ( $in['listed'] ? 'wordpress' : 'pass' ) : $result['verdict'];
		self::$pending = [ 'post' => $post, 'kind' => $ping ? 'pingback' : ( 'review' === $type ? 'review' : 'comment' ), 'verdict' => $verdict, 'acted' => $on || 'wordpress' === $verdict, 'result' => $result ];
		if ( $settled || ! $on || 'pass' === $verdict ) {
			return $approved;
		}
		return 'spam' === $verdict ? 'spam' : 0;
	}

	/** The comment now has a number, so the decision can be written down. */
	public static function stored( mixed $id, mixed $comment ): void {
		$p = self::$pending;
		if ( null === $p || ! $comment instanceof \WP_Comment || (int) $comment->comment_post_ID !== $p['post'] ) {
			return;
		}
		self::$pending = null;
		Log::remember( $comment->comment_content );
		if ( 'pass' !== $p['verdict'] ) {
			// Another plugin can have published it after all: then nothing was held.
			Log::add( $p['kind'], (int) $id, $p['verdict'], $p['acted'] && '1' !== (string) $comment->comment_approved, $p['result'] );
		}
	}

	/** Filter registration_errors. Nothing is stored about a refused person. */
	public static function registration( mixed $errors, mixed $login, mixed $email ): mixed {
		if ( ! $errors instanceof \WP_Error || $errors->has_errors() || 'off' === self::mode() || ! Settings::get( 'spam.registration', true ) || is_user_logged_in() ) {
			return $errors;
		}
		$login = is_string( $login ) ? $login : '';
		$email = is_string( $email ) ? $email : '';
		$in    = [ 'name' => $login, 'email' => $email, 'register' => true ];
		if ( isset( $_POST['user_login'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- A form of WordPress or another plugin; it is only read to look for spam.
			$in['form'] = Form::read( wp_unslash( $_POST ), 'register', true ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- A form of WordPress or another plugin; it is only read to look for spam.
		}
		$in['listed'] = wp_check_comment_disallowed_list( $login, $email, '', '', Ip::client(), '' );
		$result       = self::judge( $in );
		if ( 'pass' === $result['verdict'] || Allowed::has( 'email', $email ) ) {
			return $errors;
		}
		$refuse = 'on' === self::mode() && ! Recovery::bypass();
		Log::add( 'register', 0, 'refuse', $refuse, $result );
		if ( $refuse ) {
			$errors->add( 'alastor_spam', self::message( array_column( $result['reasons'], 'id' ) ) );
		}
		return $errors;
	}

	/** Tells a person what to do. The most useful advice comes first. */
	public static function message( array $ids ): string {
		return match ( true ) {
			in_array( 'disposable', $ids, true ) => __( 'This email address belongs to a service for short-lived addresses. Please register with another address.', 'alastor' ),
			in_array( 'fast', $ids, true )       => __( 'The form was sent very quickly. Please wait a few seconds and send it again.', 'alastor' ),
			(bool) array_intersect( [ 'missing', 'invalid', 'trap' ], $ids ) => __( 'The form was not complete. Please fill it in again on this page, wait a few seconds and send it.', 'alastor' ),
			default => __( 'The registration was not accepted. Please contact the owner of this site.', 'alastor' ),
		};
	}

	/**
	 * For other form plugins: apply_filters( 'alastor_spam_check', null, [ 'form' => 'contact', 'text' => '', 'name' => '', 'email' => '' ] ).
	 * Needs do_action( 'alastor_spam_fields', 'contact' ) in the form.
	 */
	public static function form( mixed $default, mixed $in ): mixed {
		if ( 'off' === self::mode() || ! is_array( $in ) || ! is_string( $in['form'] ?? null ) ) {
			return $default;
		}
		$data = [];
		foreach ( [ 'text', 'name', 'email' ] as $key ) {
			$data[ $key ] = is_string( $in[ $key ] ?? null ) ? $in[ $key ] : '';
		}
		if ( self::passes( '', $data['email'] ) ) {
			return [ 'verdict' => 'pass', 'found' => 'pass', 'score' => 0, 'reasons' => [] ];
		}
		$data['form']   = Form::read( wp_unslash( $_POST ), 'form-' . $in['form'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- A form of WordPress or another plugin; it is only read to look for spam.
		$data['listed'] = wp_check_comment_disallowed_list( $data['name'], $data['email'], '', $data['text'], Ip::client(), '' );
		$result         = self::judge( $data );
		Log::remember( $data['text'] );
		$on = 'on' === self::mode();
		if ( 'pass' !== $result['verdict'] ) {
			Log::add( 'form', 0, $result['verdict'], $on, $result );
		}
		return [ 'verdict' => $on ? $result['verdict'] : 'pass', 'found' => $result['verdict'], 'score' => $result['score'], 'reasons' => array_map( [ Score::class, 'explain' ], $result['reasons'] ) ];
	}

	/**
	 * A form whose action the owner named. ALASTOR does not know its fields or the answer its page expects, so it reads
	 * every text and only writes down what looks like spam. The message is always passed on: a lost enquiry is worse.
	 */
	public static function named( array $post ): ?string {
		$text  = [];
		$email = '';
		$walk  = static function ( array $list, int $deep ) use ( &$walk, &$text, &$email ): void {
			foreach ( $list as $key => $value ) {
				if ( preg_match( '/^_|^action$|nonce|token|captcha|referr?er|pass(?:word|wd)?$|^pwd$/i', (string) $key ) ) {
					continue;
				}
				if ( is_array( $value ) && $deep < 4 ) {
					$walk( $value, $deep + 1 );
				} elseif ( is_string( $value ) && '' !== trim( $value ) && count( $text ) < 100 ) {
					$text[] = substr( $value, 0, 20000 );
					$email  = '' === $email && is_email( trim( $value ) ) ? trim( $value ) : $email;
				}
			}
		};
		$walk( $post, 0 );
		$text = mb_scrub( substr( implode( "\n", $text ), 0, 50000 ), 'UTF-8' );
		if ( '' === $text || self::passes( '', $email ) ) {
			return null;
		}
		$result = self::judge( [ 'text' => $text, 'name' => '', 'email' => $email, 'listed' => wp_check_comment_disallowed_list( '', $email, '', $text, Ip::client(), '' ) ] );
		Log::remember( $text );
		if ( 'pass' !== $result['verdict'] ) {
			Log::add( 'form', 0, $result['verdict'], false, $result );
		}
		return $result['verdict'];
	}

	/** A person decided in the comment list of WordPress: learn from it. */
	public static function moderated( mixed $new, mixed $old, mixed $comment ): void {
		if ( ! $comment instanceof \WP_Comment || ! current_user_can( 'moderate_comments' ) || 'off' === self::mode() ) {
			return;
		}
		if ( 'spam' === $new ) {
			self::learn( $comment, 'spam' );
		} elseif ( 'approved' === $new && in_array( $old, [ 'unapproved', 'spam' ], true ) && Log::of_comment( (int) $comment->comment_ID ) ) {
			self::learn( $comment, 'not_spam' );
		}
	}

	/** Remembers text and author for the next time. */
	public static function learn( \WP_Comment $comment, string $state ): void {
		$email = (string) $comment->comment_author_email;
		Log::remember( $comment->comment_content, 'spam' === $state ? 'spam' : 'ok' );
		if ( is_email( $email ) ) {
			'spam' === $state ? Allowed::forget( 'email', $email ) : Allowed::add( $email, 'comment' );
		}
		$entry = Log::of_comment( (int) $comment->comment_ID );
		if ( $entry && $entry['state'] !== $state ) {
			Log::decide( $entry['id'], $state );
			Audit::log( 'spam.' . $state, 'comment:' . $comment->comment_ID, 'success', [ 'score' => $entry['score'] ] );
		}
	}

	/** The reasons, next to the comment in the list of WordPress. */
	public static function column( mixed $column, mixed $id ): void {
		if ( 'alastor_spam' !== $column ) {
			return;
		}
		$entry = Log::of_comment( (int) $id );
		if ( ! $entry ) {
			return;
		}
		/* translators: %d: number of points. */
		echo '<strong>' . esc_html( sprintf( _n( '%d point', '%d points', $entry['score'], 'alastor' ), $entry['score'] ) ) . '</strong>';
		foreach ( $entry['reasons'] as $reason ) {
			echo '<br>' . esc_html( $reason['text'] );
		}
	}
}
