<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Spam\Forms;

use Alastor\Spam\Forms;

defined( 'ABSPATH' ) || exit;

/**
 * WPForms. Forms with a payment are left out: a lost order is worse than spam.
 */
final class WPForms {

	/** Action of its forms in admin-ajax.php. */
	public const ACTION = 'wpforms_submit';
	private const TEXT  = [ 'text', 'textarea', 'richtext', 'url' ];

	public static function hooks(): void {
		add_action( 'wpforms_display_submit_before', Forms::safe( 'wpforms', [ self::class, 'fields' ] ) );
		// All its own checks are done by now. First in the list, before anything acts on the message.
		add_action( 'wpforms_process', Forms::safe( 'wpforms', [ self::class, 'check' ] ), 1, 3 );
	}

	private static function pays( array $form ): bool {
		return ! function_exists( 'wpforms_has_payment' ) || wpforms_has_payment( 'form', $form );
	}

	public static function fields( mixed $form ): void {
		if ( is_array( $form ) && ! empty( $form['id'] ) && ! self::pays( $form ) ) {
			Forms::fields( 'wpforms', (string) (int) $form['id'] );
		}
	}

	public static function check( mixed $fields, mixed $entry = null, mixed $form = null ): void {
		$id      = is_array( $form ) ? (int) ( $form['id'] ?? 0 ) : 0;
		$process = method_exists( wpforms(), 'obj' ) ? wpforms()->obj( 'process' ) : ( wpforms()->process ?? null );
		if ( ! $id || ! is_array( $fields ) || ! is_object( $process ) || ! empty( $process->errors[ $id ] ) || ! empty( $form['spam_reason'] ) || self::pays( $form ) ) {
			return;
		}
		$data = [ 'text' => [], 'name' => '', 'email' => '' ];
		foreach ( $fields as $field ) {
			$type  = $field['type'] ?? '';
			$value = $field['value'] ?? '';
			if ( ! is_string( $value ) || '' === trim( $value ) ) {
				continue;
			}
			if ( 'email' === $type ) {
				$data['email'] = $data['email'] ?: $value;
			} elseif ( 'name' === $type ) {
				$data['name'] = trim( $data['name'] . ' ' . $value );
			} elseif ( in_array( $type, self::TEXT, true ) ) {
				$data['text'][] = $value;
			}
		}
		$data['text'] = implode( "\n", $data['text'] );
		$tell         = Forms::check( 'wpforms', (string) $id, $data );
		if ( '' !== $tell ) {
			$process->errors[ $id ]['header'] = esc_html( $tell );
		}
	}
}
