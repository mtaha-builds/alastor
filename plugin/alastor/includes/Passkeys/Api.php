<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Passkeys;

use Alastor\Core\Audit;
use Alastor\Core\Plugin;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/** REST routes: the user's own passkeys, and the list of all passkeys for the owner of the site. */
final class Api {

	public function routes( Rest $r ): void {
		// Users without the ALASTOR capability have passkeys too, so these four check the session of the user instead.
		$own = static fn( string $method, string $path, callable $callback, array $args = [] ) => register_rest_route( Rest::NS, '/passkeys/mine' . $path, [
			'methods'             => $method,
			'callback'            => $callback,
			'permission_callback' => [ self::class, 'own' ],
			'args'                => $args,
		] );
		$own( 'GET', '', static fn() => [ 'items' => self::shown( get_current_user_id() ) ] );
		$own( 'POST', '/options', [ self::class, 'options' ], [ 'password' => [ 'type' => 'string', 'required' => true, 'maxLength' => 4096 ] ] );
		$own( 'POST', '', [ self::class, 'add' ], [
			'id'          => [ 'type' => 'string', 'required' => true ],
			'client'      => [ 'type' => 'string', 'required' => true ],
			'attestation' => [ 'type' => 'string', 'required' => true ],
			'name'        => [ 'type' => 'string', 'default' => '' ],
			'transports'  => [ 'type' => 'array', 'items' => [ 'type' => 'string' ], 'maxItems' => 10, 'default' => [] ],
		] );
		$own( 'DELETE', '/(?P<id>\d+)', [ self::class, 'remove' ] );

		$r->get( '/passkeys', [ self::class, 'all' ], [ 'search' => 'string', 'page' => 'integer', 'per_page' => 'integer', 'orderby' => 'string', 'order' => 'string' ] );
		$r->get( '/passkeys/state', static fn() => self::state() );
		$r->confirmed( '/passkeys/{id}/remove', [ self::class, 'remove_preview' ], [ self::class, 'remove_any' ] );
	}

	/** A signed-in browser session with a valid nonce. An application password is not enough. */
	public static function own( \WP_REST_Request $q ): bool|\WP_Error {
		if ( ! is_user_logged_in() ) {
			return new \WP_Error( 'alastor_forbidden', __( 'Sign in first.', 'alastor' ), [ 'status' => 401 ] );
		}
		if ( '' === wp_get_session_token() || ! wp_verify_nonce( (string) $q->get_header( 'X-WP-Nonce' ), 'wp_rest' ) ) {
			return new \WP_Error( 'alastor_nonce', __( 'Your session has expired. Reload the page.', 'alastor' ), [ 'status' => 403 ] );
		}
		return true;
	}

	public static function options( \WP_REST_Request $q ): array|\WP_Error {
		if ( ! Ceremony::ready() ) {
			return new \WP_Error( 'alastor_passkey_off', __( 'Passkeys are switched off on this site.', 'alastor' ), [ 'status' => 403 ] );
		}
		$user  = wp_get_current_user();
		$check = self::password( $user, (string) $q['password'] );
		return is_wp_error( $check ) ? $check : Ceremony::register_options( $user, wp_get_session_token() );
	}

	public static function add( \WP_REST_Request $q ): array|\WP_Error {
		if ( ! Ceremony::ready() ) {
			return new \WP_Error( 'alastor_passkey_off', __( 'Passkeys are switched off on this site.', 'alastor' ), [ 'status' => 403 ] );
		}
		$id = Ceremony::register( wp_get_current_user(), wp_get_session_token(), $q->get_params() );
		return is_wp_error( $id ) ? $id : [ 'items' => self::shown( get_current_user_id() ), 'id' => $id ];
	}

	public static function remove( \WP_REST_Request $q ): array|\WP_Error {
		$done = self::forget( (int) $q['id'], get_current_user_id() );
		return is_wp_error( $done ) ? $done : [ 'items' => self::shown( get_current_user_id() ) ];
	}

	public static function all( \WP_REST_Request $q ): array {
		return Store::query( $q->get_params() );
	}

	public static function state(): array {
		return Store::totals() + [
			'enabled'  => (bool) Settings::get( 'passkeys.enabled', true ),
			'disabled' => Plugin::disabled(),
			'obstacle' => Ceremony::obstacle(),
			'host'     => Ceremony::rp_id(),
			'profile'  => get_edit_profile_url() . '#alastor-passkeys',
			'mine'     => count( Store::of( get_current_user_id() ) ),
		];
	}

	public static function remove_preview( \WP_REST_Request $q ): array|\WP_Error {
		$row = Store::get( (int) $q['id'] );
		if ( ! $row ) {
			return self::gone();
		}
		$user = get_userdata( $row['user_id'] )->user_login ?? (string) $row['user_id'];
		return [
			/* translators: 1: name of the passkey, 2: user name. */
			'summary'    => sprintf( __( 'The passkey "%1$s" of "%2$s" will no longer open this site.', 'alastor' ), $row['name'], $user ),
			'changes'    => [ __( 'The public key stored for it is deleted.', 'alastor' ), __( 'The user can still sign in with the password.', 'alastor' ) ],
			'reversible' => false,
			'warnings'   => [ __( 'Sessions that are open now stay open. End them under Login security if the device was lost or stolen.', 'alastor' ) ],
		];
	}

	public static function remove_any( \WP_REST_Request $q ): array|\WP_Error {
		$row  = Store::get( (int) $q['id'] );
		$done = $row ? self::forget( $row['id'], $row['user_id'] ) : self::gone();
		return is_wp_error( $done ) ? $done : [ 'ok' => true, 'message' => __( 'Passkey removed.', 'alastor' ) ];
	}

	/** What the profile page shows. Dates are ready to print. */
	public static function shown( int $user_id ): array {
		$date = static fn( int $t ) => $t ? wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $t ) : '';
		return array_map( static function ( $r ) use ( $date ) {
			/* translators: %s: date and time. */
			$text = sprintf( __( 'added %s', 'alastor' ), $date( $r['created_at'] ) ) . ', ';
			/* translators: %s: date and time. */
			$text .= $r['last_used_at'] ? sprintf( __( 'last used %s', 'alastor' ), $date( $r['last_used_at'] ) ) : __( 'not used yet', 'alastor' );
			return [ 'id' => $r['id'], 'name' => $r['name'], 'text' => $text ];
		}, Store::of( $user_id ) );
	}

	public static function forget( int $id, int $user_id ): true|\WP_Error {
		$row = Store::get( $id );
		if ( ! $row || $row['user_id'] !== $user_id || ! Store::delete( $id, $user_id ) ) {
			return self::gone();
		}
		Audit::log( 'passkey.removed', get_userdata( $user_id )->user_login ?? (string) $user_id, 'success', [ 'user_id' => $user_id, 'name' => $row['name'] ], 'notice' );
		return true;
	}

	private static function gone(): \WP_Error {
		return new \WP_Error( 'alastor_passkey_gone', __( 'This passkey does not exist any more.', 'alastor' ), [ 'status' => 404 ] );
	}

	/** The same limits as at the login page, when the login module is there. */
	private static function password( \WP_User $user, string $password ): true|\WP_Error {
		if ( class_exists( \Alastor\Login\Guard::class ) ) {
			$check = \Alastor\Login\Guard::confirm_password( $user, $password );
			if ( is_wp_error( $check ) ) {
				$check->add_data( [ 'status' => 403 ] );
			}
			return $check;
		}
		// The forms of WordPress store and compare passwords with slashes before quotes; here the text comes without them.
		return wp_check_password( $password, $user->user_pass, $user->ID ) || wp_check_password( wp_slash( $password ), $user->user_pass, $user->ID ) ? true : new \WP_Error( 'alastor_password', __( 'The password is not correct.', 'alastor' ), [ 'status' => 403 ] );
	}
}
