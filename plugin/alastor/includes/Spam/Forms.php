<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Spam;

use Alastor\Core\Ip;
use Alastor\Core\Plugin;
use Alastor\Core\Recovery;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Forms of well-known plugins. Each class in Forms/ prints the fields, says what the visitor wrote and passes the
 * answer on. The points come from Score, as for comments.
 *
 * An enquiry must not get lost without a word. So a message is refused only when the way it was sent is suspicious,
 * never because of its text alone, and the sender is told what to do. Every decision is in the log.
 */
final class Forms {

	/** Kind in the log => class. The setting is called form_<kind>. */
	public const ALL = [ 'cf7' => Forms\ContactForm7::class, 'wpforms' => Forms\WPForms::class, 'woo' => Forms\WooCommerce::class ];

	public static function hooks(): void {
		foreach ( self::ALL as $class ) {
			$class::hooks();
		}
	}

	/** Visitors meet this code, so an error in it is written down and the form goes on without it. */
	public static function safe( string $where, callable $code ): \Closure {
		return static fn( mixed $first = null, mixed ...$more ): mixed => Plugin::guard( 'spam.' . $where, static fn() => $code( $first, ...$more ), $first );
	}

	/** Name of each supported plugin that is active. @return array<string,string> */
	public static function active(): array {
		return array_filter( [
			'cf7'     => defined( 'WPCF7_VERSION' ) ? 'Contact Form 7' : '',
			'wpforms' => function_exists( 'wpforms' ) ? 'WPForms' : '',
			'woo'     => class_exists( 'WooCommerce', false ) ? 'WooCommerce' : '',
		] );
	}

	/** "off", "watch" or "on". A form is refused only while the whole check is on as well. */
	public static function mode( string $kind ): string {
		$all = Check::mode();
		$own = Settings::get( 'spam.form_' . $kind, 'watch' );
		return 'off' === $all || 'off' === $own ? 'off' : ( 'on' === $all && 'on' === $own ? 'on' : 'watch' );
	}

	/** Kinds that only write down what they find. */
	public static function watched(): array {
		return array_values( array_filter( array_keys( self::ALL ), static fn( $kind ) => 'on' !== Settings::get( 'spam.form_' . $kind, 'watch' ) ) );
	}

	/** Prints the hidden fields. */
	public static function fields( string $kind, string $id = '' ): void {
		if ( 'off' !== self::mode( $kind ) ) {
			Form::fields( "form-$kind-$id" );
		}
	}

	/**
	 * Checks what was sent.
	 *
	 * @param array $data text, name, email. "register": an account, no message. "keep": false when the form asks to store nothing.
	 * @return string What to tell the visitor when the form is refused, otherwise ''.
	 */
	public static function check( string $kind, string $id, array $data ): string {
		$mode  = self::mode( $kind );
		$email = trim( (string) ( $data['email'] ?? '' ) );
		if ( 'off' === $mode || Check::passes( '', $email ) ) {
			return '';
		}
		$text   = mb_scrub( substr( (string) ( $data['text'] ?? '' ), 0, 50000 ), 'UTF-8' );
		$name   = (string) ( $data['name'] ?? '' );
		$new    = ! empty( $data['register'] );
		$result = Check::judge( [
			'text'     => $text,
			'name'     => $name,
			'email'    => $email,
			'register' => $new,
			'form'     => Form::read( wp_unslash( $_POST ), "form-$kind-$id" ), // phpcs:ignore WordPress.Security.NonceVerification
			'listed'   => wp_check_comment_disallowed_list( $name, $email, '', $text, Ip::client(), '' ),
		] );
		if ( false !== ( $data['keep'] ?? true ) ) {
			Log::remember( $text );
		}
		if ( 'pass' === $result['verdict'] ) {
			return '';
		}
		$ids    = array_column( $result['reasons'], 'id' );
		$could  = $new || self::sent_oddly( $ids, $result['verdict'] );
		$refuse = $could && 'on' === $mode && ! Recovery::bypass();
		Log::add( $kind, 0, $could ? 'refuse' : 'note', $refuse, $result );
		return $refuse ? ( $new ? Check::message( $ids ) : self::message( $ids ) ) : '';
	}

	/**
	 * Whether the way the form was sent is a reason to refuse it. A stamp that is missing or does not fit counts only
	 * together with much else: a page cache can hold pages from before the check was switched on or the keys changed.
	 */
	private static function sent_oddly( array $ids, string $verdict ): bool {
		return array_intersect( [ 'trap', 'fast' ], $ids ) || ( 'spam' === $verdict && array_intersect( [ 'missing', 'invalid' ], $ids ) );
	}

	private static function message( array $ids ): string {
		return in_array( 'fast', $ids, true ) && ! in_array( 'trap', $ids, true )
			? __( 'Your message was not sent, because the form was sent very quickly. Please wait a few seconds and send it again.', 'alastor' )
			: __( 'Your message was not sent. Please copy your text, load this page again, wait a few seconds and send it once more. If that does not help, please contact the owner of this site in another way.', 'alastor' );
	}
}
