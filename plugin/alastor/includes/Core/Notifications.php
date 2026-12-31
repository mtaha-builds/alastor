<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

defined( 'ABSPATH' ) || exit;

/**
 * Settings section "notifications".
 */
final class Notifications extends Module {

	public function id(): string {
		return 'notifications';
	}

	public function label(): string {
		return __( 'Notifications', 'alastor' );
	}

	public function boot(): void {}

	public function defaults(): array {
		return [
			'enabled'      => true,
			'recipients'   => [],
			'min_severity' => 'high',
			'events'       => [ 'login.new_device', 'login.admin_guessing', 'user.admin_created', 'plugin.deactivated', 'recovery.used', 'backup.failed', 'twofactor.disabled', 'twofactor.recovery_code_used', 'component.auto_update_failed', 'user.waiting', 'rules.waiting' ],
			'digest'       => 'weekly',
			'gap_minutes'  => 10,
			'quiet_from'   => '',
			'quiet_to'     => '',
		];
	}

	public function sanitize( array $in, array $old ): array {
		$in = Settings::coerce( $in, $this->defaults() );
		$in['min_severity'] = isset( Findings::SEVERITIES[ $in['min_severity'] ] ) ? $in['min_severity'] : 'high';
		$in['digest']       = in_array( $in['digest'], [ 'off', 'daily', 'weekly' ], true ) ? $in['digest'] : 'off';
		$in['gap_minutes']  = max( 1, min( 1440, $in['gap_minutes'] ) );
		foreach ( [ 'quiet_from', 'quiet_to' ] as $k ) {
			$in[ $k ] = preg_match( '/^([01]\d|2[0-3]):[0-5]\d$/', $in[ $k ] ) ? $in[ $k ] : '';
		}
		$in['events']     = array_values( array_filter( array_map( static fn( $e ) => preg_match( '/^[a-z0-9_]+(\.[a-z0-9_]+)*(\.\*)?$/', (string) $e ) ? (string) $e : '', $in['events'] ) ) );
		$in['recipients'] = array_values( array_unique( array_filter( array_map( static fn( $e ) => trim( (string) $e ), $in['recipients'] ), 'strlen' ) ) );
		foreach ( $in['recipients'] as $mail ) {
			if ( ! is_email( $mail ) ) {
				/* translators: %s: text the user entered. */
				throw new \InvalidArgumentException( sprintf( __( '"%s" is not an email address.', 'alastor' ), $mail ) );
			}
		}
		return $in;
	}
}
