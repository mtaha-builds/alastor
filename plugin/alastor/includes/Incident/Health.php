<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Asks the site for its own pages before and after a file changes. A change
 * that breaks the site is taken back.
 */
final class Health {

	/** HTTP status of the home page and the login page. 0 means the server could not reach itself. */
	public static function look(): array {
		if ( ! Settings::get( 'incident.health_check', true ) ) {
			return [];
		}
		$out = [];
		foreach ( [ 'home' => home_url( '/' ), 'login' => wp_login_url() ] as $name => $url ) {
			$answer = wp_remote_get( add_query_arg( 'alastor_check', wp_rand(), $url ), [
				'timeout'     => 12,
				'redirection' => 3,
				'sslverify'   => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core filter, own address.
				'headers'     => [ 'Cache-Control' => 'no-cache' ],
			] );
			$out[ $name ] = is_wp_error( $answer ) ? 0 : (int) wp_remote_retrieve_response_code( $answer );
		}
		return $out;
	}

	/** True when a page that worked before now fails. */
	public static function broke( array $before, array $after ): bool {
		foreach ( $before as $name => $status ) {
			if ( $status > 0 && $status < 500 && ( $after[ $name ] ?? 0 ) >= 500 ) {
				return true;
			}
		}
		return false;
	}

	/** True when at least one page could be checked both times. */
	public static function checked( array $before, array $after ): bool {
		foreach ( $before as $name => $status ) {
			if ( $status > 0 && ( $after[ $name ] ?? 0 ) > 0 ) {
				return true;
			}
		}
		return false;
	}
}
