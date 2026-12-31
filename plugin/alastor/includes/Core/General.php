<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

defined( 'ABSPATH' ) || exit;

/**
 * Settings section "general".
 */
final class General extends Module {

	public function id(): string {
		return 'general';
	}

	public function label(): string {
		return __( 'General', 'alastor' );
	}

	public function boot(): void {}

	/**
	 * May ALASTOR ask WordPress.org for checksums and official files? Only after the owner allowed it in the setup
	 * or under Settings. Http refuses these hosts without it, so no part of ALASTOR can forget to ask.
	 */
	public static function may_ask_wporg(): bool {
		return (bool) apply_filters( 'alastor_may_ask_wporg', (bool) Settings::get( 'general.wporg_compare', false ) );
	}

	public function defaults(): array {
		return [
			'theme'                    => 'auto',
			'job_seconds'              => 8,
			'event_retention_days'     => 90,
			'finding_retention_days'   => 180,
			'trusted_proxies'          => [],
			'proxy_header'             => 'X-Forwarded-For',
			'delete_data_on_uninstall' => false,
			'wporg_compare'            => false,
		];
	}

	public function sanitize( array $in, array $old ): array {
		$in = Settings::coerce( $in, $this->defaults() );
		$in['theme']                  = in_array( $in['theme'], [ 'auto', 'light', 'dark' ], true ) ? $in['theme'] : 'auto';
		$in['job_seconds']            = max( 2, min( 30, $in['job_seconds'] ) );
		$in['event_retention_days']   = max( 7, min( 730, $in['event_retention_days'] ) );
		$in['finding_retention_days'] = max( 30, min( 1825, $in['finding_retention_days'] ) );
		$in['proxy_header']           = in_array( $in['proxy_header'], Ip::HEADERS, true ) ? $in['proxy_header'] : 'X-Forwarded-For';
		$proxies                      = array_values( array_unique( array_filter( array_map( static fn( $p ) => trim( (string) $p ), $in['trusted_proxies'] ), 'strlen' ) ) );
		foreach ( $proxies as $p ) {
			if ( ! Ip::valid_range( $p ) ) {
				/* translators: %s: text the user entered. */
				throw new \InvalidArgumentException( sprintf( __( '"%s" is not an IP address or range.', 'alastor' ), $p ) );
			}
			if ( preg_match( '~/0$~', $p ) ) {
				throw new \InvalidArgumentException( __( 'A range that covers every address would let visitors forge their IP address.', 'alastor' ) );
			}
		}
		$in['trusted_proxies'] = $proxies;
		return $in;
	}
}
