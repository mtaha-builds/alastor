<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Exposure;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Paths as Files;
use Alastor\Core\Settings;
use Alastor\Hardening\Probe;

defined( 'ABSPATH' ) || exit;

/**
 * security.txt (RFC 9116): tells people who find a hole how to reach the owner.
 */
final class SecurityTxt {

	public static function boot(): void {
		if ( ! Settings::get( 'exposure.txt_on' ) ) {
			return;
		}
		add_action( 'init', static function () {
			$path = (string) wp_parse_url( (string) ( $_SERVER['REQUEST_URI'] ?? '' ), PHP_URL_PATH ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			if ( $path !== (string) wp_parse_url( self::url(), PHP_URL_PATH ) ) {
				return;
			}
			$text = self::text( Settings::section( 'exposure' ) );
			if ( '' !== $text ) {
				status_header( 200 );
				header( 'Content-Type: text/plain; charset=utf-8' );
				header( 'X-Content-Type-Options: nosniff' );
				header( 'Cache-Control: max-age=3600' );
				echo $text; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- plain text, each line cleaned when saved.
				exit;
			}
		}, 0 );
	}

	public static function url(): string {
		return home_url( '/.well-known/security.txt' );
	}

	/** Empty without a contact or an end date, because both are required. */
	public static function text( array $s ): string {
		$end = strtotime( (string) $s['txt_expires'] . ' 23:59:59 UTC' );
		if ( ! $s['txt_contact'] || ! $end ) {
			return '';
		}
		$lines = array_map( static fn( $c ) => 'Contact: ' . ( is_email( $c ) ? 'mailto:' . $c : $c ), $s['txt_contact'] );
		$lines[] = 'Expires: ' . gmdate( 'Y-m-d\TH:i:s\Z', $end );
		foreach ( [ 'txt_encryption' => 'Encryption', 'txt_policy' => 'Policy', 'txt_thanks' => 'Acknowledgments', 'txt_languages' => 'Preferred-Languages' ] as $k => $name ) {
			if ( '' !== $s[ $k ] ) {
				$lines[] = "$name: " . $s[ $k ];
			}
		}
		$lines[] = 'Canonical: ' . self::url();
		return implode( "\n", $lines ) . "\n";
	}

	/** Cleans the fields. Throws with a message for the user. */
	public static function clean( array $s ): array {
		$s['txt_contact'] = array_slice( array_values( array_unique( array_filter( array_map( static fn( $c ) => trim( (string) $c ), $s['txt_contact'] ) ) ) ), 0, 5 );
		foreach ( $s['txt_contact'] as $c ) {
			if ( ! is_email( $c ) && ! preg_match( '~^(https://[^\s]+|tel:\+?[\d-]+)$~', $c ) ) {
				/* translators: %s: text the user entered. */
				throw new \InvalidArgumentException( sprintf( __( '"%s" is not an email address, an https address or a "tel:" number.', 'alastor' ), $c ) );
			}
		}
		foreach ( [ 'txt_encryption', 'txt_policy', 'txt_thanks' ] as $k ) {
			$s[ $k ] = trim( $s[ $k ] );
			if ( '' !== $s[ $k ] && ! preg_match( '~^https://[^\s]+$~', $s[ $k ] ) ) {
				/* translators: %s: text the user entered. */
				throw new \InvalidArgumentException( sprintf( __( '"%s" must be an https address.', 'alastor' ), $s[ $k ] ) );
			}
		}
		$s['txt_languages'] = implode( ', ', array_filter( array_map( 'trim', explode( ',', $s['txt_languages'] ) ), static fn( $l ) => (bool) preg_match( '/^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$/', $l ) ) );
		if ( '' !== $s['txt_expires'] && ( ! preg_match( '/^\d{4}-\d\d-\d\d$/', $s['txt_expires'] ) || ! strtotime( $s['txt_expires'] ) ) ) {
			throw new \InvalidArgumentException( __( 'Enter the end date as year-month-day.', 'alastor' ) );
		}
		if ( $s['txt_on'] ) {
			if ( ! $s['txt_contact'] ) {
				throw new \InvalidArgumentException( __( 'security.txt needs at least one contact.', 'alastor' ) );
			}
			if ( '' === $s['txt_expires'] ) {
				$s['txt_expires'] = gmdate( 'Y-m-d', time() + 330 * DAY_IN_SECONDS );
			}
		}
		return $s;
	}

	/** What the address answers now. */
	public static function status(): array {
		$s    = Settings::section( 'exposure' );
		$text = self::text( $s );
		$r    = Probe::get( self::url(), [ 'max' => 8192 ] );
		$end  = strtotime( (string) $s['txt_expires'] . ' 23:59:59 UTC' );
		$file = is_file( Files::root() . '.well-known/security.txt' );
		$sub  = '/.well-known/security.txt' !== (string) wp_parse_url( self::url(), PHP_URL_PATH );
		return [ 'url' => self::url(), 'text' => $text, 'live' => 200 === $r['status'] && (bool) preg_match( '/^Contact:/mi', $r['body'] ), 'same' => '' !== $text && $r['body'] === $text, 'file' => $file, 'subfolder' => $sub, 'expired' => $end && $end < time(), 'ends_soon' => $end && $end < time() + 30 * DAY_IN_SECONDS ];
	}
}
