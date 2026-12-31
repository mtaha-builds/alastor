<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

use Alastor\Core\Ip;
use Alastor\Core\Plugin;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Notices a proxy or CDN that is not set up. All visitors would then share its
 * address, and one ban would lock everybody out. Only the request of a signed-in
 * administrator counts as a sign, because anybody else could forge it.
 */
final class Proxy {

	private const OPTION = 'alastor_fw_proxy';

	public static function note(): void {
		if ( wp_doing_ajax() || ! current_user_can( Plugin::CAP ) ) {
			return;
		}
		$found = '';
		foreach ( [ 'HTTP_CF_CONNECTING_IP' => 'CF-Connecting-IP', 'HTTP_X_FORWARDED_FOR' => 'X-Forwarded-For', 'HTTP_X_REAL_IP' => 'X-Real-IP' ] as $key => $name ) {
			if ( ! empty( $_SERVER[ $key ] ) ) {
				$found = $name;
				break;
			}
		}
		$remote = Ip::normalize( (string) ( $_SERVER['REMOTE_ADDR'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$known  = Ip::in_any( $remote, (array) Settings::get( 'general.trusted_proxies', [] ) );
		$old    = get_option( self::OPTION, [] );
		if ( '' !== $found && ! $known && ! Ip::remote_is_visitor() ) {
			if ( ! is_array( $old ) || ( $old['ip'] ?? '' ) !== $remote ) {
				update_option( self::OPTION, [ 'ip' => $remote, 'header' => $found, 'at' => time() ], true );
			}
		} elseif ( $old ) {
			delete_option( self::OPTION );
		}
	}

	/** Address and header of a proxy that is not set up, or null. */
	public static function seen(): ?array {
		$s = get_option( self::OPTION, [] );
		return is_array( $s ) && $s && ! Config::get( 'direct' ) ? $s : null;
	}

	public static function unclear(): bool {
		return null !== self::seen();
	}
}
