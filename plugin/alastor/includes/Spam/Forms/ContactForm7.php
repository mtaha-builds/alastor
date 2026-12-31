<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Spam\Forms;

use Alastor\Spam\Form;
use Alastor\Spam\Forms;

defined( 'ABSPATH' ) || exit;

/**
 * Contact Form 7. A refused message ends with its own state "spam", so a plugin that keeps messages, such as
 * Flamingo, keeps this one in its spam folder.
 */
final class ContactForm7 {

	private const TEXT = [ 'text', 'textarea', 'url' ];

	public static function hooks(): void {
		add_filter( 'wpcf7_form_elements', Forms::safe( 'cf7', [ self::class, 'fields' ] ) );
		add_filter( 'wpcf7_posted_data', Forms::safe( 'cf7', [ self::class, 'clean' ] ) );
		// After its own checks, so that a message they refuse is not counted here.
		add_filter( 'wpcf7_spam', Forms::safe( 'cf7', [ self::class, 'check' ] ), 20, 2 );
	}

	public static function fields( mixed $html ): mixed {
		$form = \WPCF7_ContactForm::get_current();
		if ( ! is_string( $html ) || ! $form ) {
			return $html;
		}
		ob_start();
		try {
			Forms::fields( 'cf7', (string) $form->id() );
		} finally {
			$add = (string) ob_get_clean();
		}
		return $html . $add;
	}

	/** The two fields are no part of the message, so nobody needs to store them. */
	public static function clean( mixed $data ): mixed {
		return is_array( $data ) ? array_diff_key( $data, [ Form::TRAP => 1, Form::TIME => 1 ] ) : $data;
	}

	public static function check( mixed $spam, mixed $sent = null ): mixed {
		if ( $spam || ! $sent instanceof \WPCF7_Submission ) {
			return $spam;
		}
		$form = $sent->get_contact_form();
		$data = [ 'text' => [], 'name' => '', 'email' => '', 'keep' => ! $sent->get_meta( 'do_not_store' ) ];
		foreach ( $form->scan_form_tags() as $tag ) {
			$value = '' === (string) $tag->name ? '' : $sent->get_posted_data( $tag->name );
			// A script can send a list where the form has a single field, and Contact Form 7 mails it all the same.
			$value = is_array( $value ) ? implode( "\n", array_filter( $value, 'is_string' ) ) : $value;
			if ( ! is_string( $value ) || '' === trim( $value ) ) {
				continue;
			}
			if ( 'email' === $tag->basetype ) {
				$data['email'] = $data['email'] ?: $value;
			} elseif ( 'text' === $tag->basetype && preg_match( '/(?:^|[-_])(?:name|author)$/i', $tag->name ) ) {
				$data['name'] = trim( $data['name'] . ' ' . $value );
			} elseif ( in_array( $tag->basetype, self::TEXT, true ) ) {
				$data['text'][] = $value;
			}
		}
		$data['text'] = implode( "\n", $data['text'] );
		$tell         = Forms::check( 'cf7', (string) $form->id(), $data );
		if ( '' === $tell ) {
			return $spam;
		}
		$sent->add_spam_log( [ 'agent' => 'alastor', 'reason' => __( 'The spam check of ALASTOR refused the way this form was sent.', 'alastor' ) ] );
		add_filter( 'wpcf7_display_message', static fn( $text, $state = '' ) => 'spam' === $state ? $tell : $text, 20, 2 );
		return true;
	}
}
