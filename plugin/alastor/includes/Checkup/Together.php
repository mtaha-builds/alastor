<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Checkup;

use Alastor\Core\Plugin;
use Alastor\Hardening\Fixes;

defined( 'ABSPATH' ) || exit;

/**
 * A few low-risk settings with one preview. Every one runs through the hardening module and can be undone there.
 */
final class Together {

	public const MAX = 6;

	public static function preview( array $checks ): array|\WP_Error {
		$checks = self::clean( $checks );
		if ( is_wp_error( $checks ) ) {
			return $checks;
		}
		$out   = [ 'changes' => [], 'warnings' => [], 'reversible' => true, 'state' => '' ];
		$names = array_column( Fixes::report()['items'], 'title', 'id' );
		foreach ( $checks as $id ) {
			$one = Fixes::preview( $id, false );
			if ( is_wp_error( $one ) ) {
				return new \WP_Error( 'alastor_together', $names[ $id ] . ': ' . $one->get_error_message(), [ 'status' => 409 ] );
			}
			if ( ! $one['reversible'] ) {
				return new \WP_Error( 'alastor_together', __( 'One of these steps cannot be undone, so it needs its own confirmation.', 'alastor' ), [ 'status' => 409 ] );
			}
			$out['changes'][] = [ 'label' => $names[ $id ], 'detail' => $one['summary'] ];
			foreach ( $one['warnings'] as $w ) {
				$out['warnings'][] = $names[ $id ] . ': ' . $w;
			}
			$out['state'] .= $id . $one['state'];
		}
		/* translators: %d: number. */
		$out['summary'] = sprintf( _n( '%d setting is changed. It can be undone under Hardening.', '%d settings are changed one after another. Each can be undone under Hardening. It stops at the first problem.', count( $checks ), 'alastor' ), count( $checks ) );
		$out['state']   = md5( $out['state'] );
		return $out;
	}

	public static function run( array $checks ): array|\WP_Error {
		$checks = self::clean( $checks );
		if ( is_wp_error( $checks ) ) {
			return $checks;
		}
		$solved = 0;
		$done   = 0;
		$stop   = '';
		foreach ( $checks as $id ) {
			$r = Fixes::run( $id, false );
			if ( is_wp_error( $r ) ) {
				$stop = $r->get_error_message();
				break;
			}
			++$done;
			$solved += 'solved' === Retest::check( $id )['state'] ? 1 : 0;
		}
		if ( ! $done ) {
			return new \WP_Error( 'alastor_together', $stop, [ 'status' => 409 ] );
		}
		/* translators: 1: number of changes, 2: number that passed the check afterwards. */
		$text = sprintf( __( '%1$d changed, %2$d passed the check afterwards.', 'alastor' ), $done, $solved );
		return [ 'ok' => true, 'done' => $done, 'solved' => $solved, 'message' => trim( $text . ' ' . $stop ) ];
	}

	private static function clean( array $checks ): array|\WP_Error {
		$checks = array_values( array_unique( array_filter( $checks, 'is_string' ) ) );
		if ( ! Plugin::module( 'hardening' ) || ! $checks || count( $checks ) > self::MAX || array_diff( $checks, Advice::TOGETHER ) ) {
			return new \WP_Error( 'alastor_together', __( 'Only low-risk settings that can be undone may be confirmed together.', 'alastor' ), [ 'status' => 400 ] );
		}
		return $checks;
	}
}
