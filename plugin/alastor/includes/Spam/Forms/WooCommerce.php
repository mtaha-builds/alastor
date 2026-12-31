<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Spam\Forms;

use Alastor\Spam\Forms;

defined( 'ABSPATH' ) || exit;

/**
 * Registration on the account page of WooCommerce. The filter belongs to that form only. An account that is made
 * during checkout takes another way and is not checked: a lost order is worse than spam.
 */
final class WooCommerce {

	public static function hooks(): void {
		add_action( 'woocommerce_register_form', Forms::safe( 'woo', static fn() => Forms::fields( 'woo' ) ) );
		add_filter( 'woocommerce_process_registration_errors', Forms::safe( 'woo', [ self::class, 'check' ] ), 99, 4 );
	}

	/** The password is passed along by WooCommerce and not looked at. */
	public static function check( mixed $errors, mixed $login = '', mixed $password = '', mixed $email = '' ): mixed {
		if ( ! $errors instanceof \WP_Error || $errors->has_errors() ) {
			return $errors;
		}
		$tell = Forms::check( 'woo', '', [ 'name' => is_string( $login ) ? $login : '', 'email' => is_string( $email ) ? $email : '', 'register' => true ] );
		if ( '' !== $tell ) {
			$errors->add( 'alastor_spam', esc_html( $tell ) );
		}
		return $errors;
	}
}
