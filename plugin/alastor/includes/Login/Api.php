<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Login;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Ip;
use Alastor\Core\Recovery;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * REST routes of the login screen.
 */
final class Api {

	public function routes( Rest $r ): void {
		$user = [ 'user_id' => [ 'type' => 'integer', 'required' => true, 'minimum' => 1 ] ];
		$r->get( '/login/summary', [ $this, 'summary' ] );
		$r->get( '/login/log', static fn( $q ) => Store::query( $q->get_params() ), [
			'result'   => [ 'type' => 'array', 'items' => [ 'type' => 'string' ] ],
			'channel'  => [ 'type' => 'array', 'items' => [ 'type' => 'string' ] ],
			'search'   => 'string',
			'user_id'  => 'integer',
			'page'     => 'integer',
			'per_page' => 'integer',
		] );
		$r->get( '/login/locks', [ $this, 'locks' ] );
		$r->post( '/login/locks/{id}/release', static fn( $q ) => Store::release( (int) $q['id'] ) ? [ 'ok' => true, 'message' => __( 'Lockout lifted.', 'alastor' ) ] : new \WP_Error( 'alastor_gone', __( 'This lockout is already over.', 'alastor' ), [ 'status' => 404 ] ) );
		$r->get( '/login/accounts', [ $this, 'accounts' ] );
		$r->get( '/login/sessions', static fn() => [ 'supported' => Sessions::supported(), 'items' => Sessions::supported() ? Sessions::all() : [] ] );
		$r->get( '/login/app-passwords', [ $this, 'app_passwords' ] );
		$r->confirmed( '/login/accounts/{user_id}/reset', [ $this, 'reset_preview' ], [ $this, 'reset' ] );
		$r->confirmed( '/login/accounts/{user_id}/devices', [ $this, 'devices_preview' ], [ $this, 'devices' ] );
		$r->confirmed( '/login/sessions/end', [ $this, 'end_preview' ], [ $this, 'end' ], $user + [ 'session' => [ 'type' => 'string', 'default' => '', 'pattern' => '^[0-9a-f]{0,24}$' ] ] );
		$r->confirmed( '/login/sessions/end-all', [ $this, 'end_all_preview' ], [ $this, 'end_all' ] );
		$r->confirmed( '/login/app-passwords/revoke', [ $this, 'revoke_preview' ], [ $this, 'revoke' ], $user + [ 'uuid' => [ 'type' => 'string', 'required' => true, 'format' => 'uuid' ] ] );
	}

	public function summary(): array {
		$me    = wp_get_current_user();
		$roles = [];
		foreach ( wp_roles()->role_names as $id => $name ) {
			$roles[] = [ 'value' => $id, 'label' => translate_user_role( $name ) ];
		}
		return [
			'day'          => Store::totals( time() - DAY_IN_SECONDS ),
			'days'         => Store::days( 30 ),
			'locked'       => count( array_filter( Store::locks(), static fn( $l ) => $l['locked_until'] > time() ) ),
			'limit'        => (bool) Settings::get( 'login.limit' ),
			'proxy_hint'   => Module::proxy_hint(),
			'ip'           => Ip::client(),
			'me'           => TwoFactor::status( $me ),
			'setup_url'    => Screens::setup_url(),
			'roles'        => $roles,
			'login_url'    => wp_login_url(),
			'recovery_url' => Recovery::url(),
			'permalinks'   => '' !== (string) get_option( 'permalink_structure' ) && ! is_multisite(),
			'log_days'     => (int) Settings::get( 'login.log_days' ),
		];
	}

	public function locks(): array {
		return [
			'items' => array_map( static fn( $l ) => [
				'id'           => $l['id'],
				'kind'         => $l['kind'],
				'name'         => 'ip' === $l['kind'] ? $l['subject'] : $l['label'],
				'exists'       => 'ip' === $l['kind'] || $l['user_id'] > 0,
				'active'       => $l['locked_until'] > time(),
				'locked_until' => $l['locked_until'],
				'fails'        => $l['fails'],
				'last_at'      => $l['last_at'],
				'times'        => $l['times'],
				'blocked'      => $l['blocked'],
			], Store::locks() ),
		];
	}

	/** Everybody who can write on this site or has to use two-step login. */
	public function accounts(): array {
		global $wpdb;
		$users = [];
		$roles = (array) Settings::get( 'login.require_roles', [] );
		foreach ( array_filter( [ [ 'capability' => 'edit_posts' ], $roles ? [ 'role__in' => $roles ] : null ] ) as $args ) {
			foreach ( get_users( $args + [ 'number' => 500 ] ) as $user ) {
				$users[ $user->ID ] = $user;
			}
		}
		$last = array_column( $wpdb->get_results( 'SELECT user_id, MAX(created_at) t FROM ' . Db::table( 'login_log' ) . " WHERE result = 'success' GROUP BY user_id", ARRAY_A ), 't', 'user_id' ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$out  = [];
		foreach ( $users as $user ) {
			$out[] = [
				'id'         => $user->ID,
				'user'       => $user->user_login,
				'role'       => Sessions::role( $user ),
				'admin'      => $user->has_cap( 'manage_options' ),
				'me'         => get_current_user_id() === $user->ID,
				'two_step'   => TwoFactor::status( $user ),
				'last'       => (int) ( $last[ $user->ID ] ?? 0 ),
				'sessions'   => count( Sessions::of( $user->ID ) ),
				'app'        => count( \WP_Application_Passwords::get_user_application_passwords( $user->ID ) ),
				'devices'    => count( Devices::all( $user->ID ) ),
				'trusted'    => Devices::count_trusted( $user->ID ),
				'known_pass' => Settings::get( 'login.breach' ) && Passwords::known( $user->ID ),
				'edit_url'   => get_edit_user_link( $user->ID ),
			];
		}
		usort( $out, static fn( $a, $b ) => [ $b['admin'], $a['user'] ] <=> [ $a['admin'], $b['user'] ] );
		return [ 'items' => $out ];
	}

	public function reset_preview( \WP_REST_Request $q ): array|\WP_Error {
		$user = $this->user( $q );
		if ( is_wp_error( $user ) || ! TwoFactor::active( $user->ID ) ) {
			return is_wp_error( $user ) ? $user : new \WP_Error( 'alastor_off', __( 'Two-step login is not on for this account.', 'alastor' ), [ 'status' => 409 ] );
		}
		return [
			/* translators: %s: user name. */
			'summary'    => sprintf( __( 'Turn off two-step login for "%s".', 'alastor' ), $user->user_login ),
			'changes'    => [ TwoFactor::enabled( $user->ID ) ? __( 'The authenticator app and all recovery codes stop working.', 'alastor' ) : __( 'No more codes are sent by email, and all recovery codes stop working.', 'alastor' ), TwoFactor::required( $user ) ? __( 'The role needs two-step login, so the user has to set it up again.', 'alastor' ) : __( 'The password alone is enough to sign in.', 'alastor' ) ],
			'reversible' => false,
			'warnings'   => [ __( 'Make sure the request really comes from this person, for example by phone.', 'alastor' ) ],
		];
	}

	public function reset( \WP_REST_Request $q ): array|\WP_Error {
		$user = $this->user( $q );
		if ( is_wp_error( $user ) ) {
			return $user;
		}
		TwoFactor::disable( $user->ID, 'administrator' );
		return [ 'ok' => true, 'message' => __( 'Two-step login was reset.', 'alastor' ) ];
	}

	public function devices_preview( \WP_REST_Request $q ): array|\WP_Error {
		$user = $this->user( $q );
		return is_wp_error( $user ) ? $user : [
			/* translators: %s: user name. */
			'summary'    => sprintf( __( 'Forget the known devices of "%s".', 'alastor' ), $user->user_login ),
			'changes'    => [ __( 'Trusted devices have to give a code again.', 'alastor' ), __( 'Sessions stay open.', 'alastor' ) ],
			'reversible' => false,
			'warnings'   => [],
		];
	}

	public function devices( \WP_REST_Request $q ): array|\WP_Error {
		$user = $this->user( $q );
		if ( is_wp_error( $user ) ) {
			return $user;
		}
		Devices::forget( $user->ID );
		Audit::log( 'login.devices_forgotten', $user->user_login, 'success', [ 'user_id' => $user->ID ], 'notice' );
		return [ 'ok' => true, 'message' => __( 'Devices forgotten.', 'alastor' ) ];
	}

	public static function end_user_preview( \WP_User $user ): array {
		$n = count( array_filter( Sessions::of( $user->ID ), static fn( $s ) => ! $s['current'] ) );
		return [
			/* translators: %s: user name. */
			'summary'    => sprintf( __( 'Sign "%s" out everywhere.', 'alastor' ), $user->user_login ),
			/* translators: %d: number of sessions. */
			'changes'    => [ sprintf( _n( '%d session ends.', '%d sessions end.', $n, 'alastor' ), $n ), __( 'Unsaved work in those browsers may be lost.', 'alastor' ) ],
			'reversible' => false,
			'warnings'   => get_current_user_id() === $user->ID ? [ __( 'This is your account. The session you use now stays open.', 'alastor' ) ] : [],
		];
	}

	public function end_preview( \WP_REST_Request $q ): array|\WP_Error {
		$user = $this->user( $q );
		if ( is_wp_error( $user ) || '' === $q['session'] ) {
			return is_wp_error( $user ) ? $user : self::end_user_preview( $user );
		}
		foreach ( Sessions::of( $user->ID ) as $s ) {
			if ( hash_equals( $s['id'], $q['session'] ) ) {
				return [
					/* translators: 1: user name, 2: device. */
					'summary'    => sprintf( __( 'End the session of "%1$s" on %2$s.', 'alastor' ), $user->user_login, $s['device'] ),
					'changes'    => [ __( 'This browser is signed out at its next request. Unsaved work there may be lost.', 'alastor' ) ],
					'reversible' => false,
					'warnings'   => $s['current'] ? [ __( 'This is the session you use now. You will have to sign in again.', 'alastor' ) ] : [],
				];
			}
		}
		return new \WP_Error( 'alastor_gone', __( 'This session is already over.', 'alastor' ), [ 'status' => 404 ] );
	}

	public function end( \WP_REST_Request $q ): array|\WP_Error {
		$user = $this->user( $q );
		if ( is_wp_error( $user ) ) {
			return $user;
		}
		if ( '' !== $q['session'] ) {
			return Sessions::end( $user->ID, $q['session'] ) ? [ 'ok' => true, 'message' => __( 'Session ended.', 'alastor' ) ] : new \WP_Error( 'alastor_gone', __( 'This session is already over.', 'alastor' ), [ 'status' => 404 ] );
		}
		/* translators: %d: number of sessions. */
		return [ 'ok' => true, 'message' => sprintf( __( 'Sessions ended: %d.', 'alastor' ), Sessions::end_user( $user->ID ) ) ];
	}

	public function end_all_preview(): array {
		$n = count( array_filter( Sessions::all( 5000 ), static fn( $s ) => ! $s['current'] ) );
		return [
			'summary'    => __( 'Sign everybody out.', 'alastor' ),
			/* translators: %d: number of sessions. */
			'changes'    => [ sprintf( _n( '%d session ends.', '%d sessions end.', $n, 'alastor' ), $n ), __( 'The session you use now stays open.', 'alastor' ) ],
			'reversible' => false,
			'warnings'   => [ __( 'Unsaved work of other people may be lost.', 'alastor' ) ],
		];
	}

	public function end_all(): array {
		/* translators: %d: number of sessions. */
		return [ 'ok' => true, 'message' => sprintf( __( 'Sessions ended: %d.', 'alastor' ), Sessions::end_everyone() ) ];
	}

	public function app_passwords(): array {
		global $wpdb;
		$out = [];
		foreach ( $wpdb->get_col( $wpdb->prepare( "SELECT user_id FROM {$wpdb->usermeta} WHERE meta_key = %s LIMIT 1000", \WP_Application_Passwords::USERMETA_KEY_APPLICATION_PASSWORDS ) ) as $id ) {
			$user = get_userdata( (int) $id );
			foreach ( $user ? \WP_Application_Passwords::get_user_application_passwords( $user->ID ) : [] as $p ) {
				$out[] = [ 'id' => $p['uuid'], 'user_id' => $user->ID, 'user' => $user->user_login, 'role' => Sessions::role( $user ), 'name' => (string) $p['name'], 'created' => (int) $p['created'], 'last' => (int) ( $p['last_used'] ?? 0 ), 'ip' => (string) ( $p['last_ip'] ?? '' ), 'usable' => wp_is_application_passwords_available_for_user( $user ) ];
			}
		}
		usort( $out, static fn( $a, $b ) => $b['created'] <=> $a['created'] );
		return [ 'available' => wp_is_application_passwords_available(), 'items' => $out ];
	}

	public function revoke_preview( \WP_REST_Request $q ): array|\WP_Error {
		$user = $this->user( $q );
		$item = is_wp_error( $user ) ? null : \WP_Application_Passwords::get_user_application_password( $user->ID, $q['uuid'] );
		if ( ! $item ) {
			return is_wp_error( $user ) ? $user : new \WP_Error( 'alastor_gone', __( 'This application password no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		return [
			/* translators: 1: name of the application password, 2: user name. */
			'summary'    => sprintf( __( 'Remove the application password "%1$s" of "%2$s".', 'alastor' ), $item['name'], $user->user_login ),
			'changes'    => [ __( 'The program that uses it can no longer reach this site.', 'alastor' ) ],
			'reversible' => false,
			'warnings'   => ! empty( $item['last_used'] ) && $item['last_used'] > time() - WEEK_IN_SECONDS ? [ __( 'It was used within the last week.', 'alastor' ) ] : [],
		];
	}

	public function revoke( \WP_REST_Request $q ): array|\WP_Error {
		$user = $this->user( $q );
		if ( is_wp_error( $user ) ) {
			return $user;
		}
		$done = \WP_Application_Passwords::delete_application_password( $user->ID, $q['uuid'] );
		return is_wp_error( $done ) ? $done : [ 'ok' => true, 'message' => __( 'Application password removed.', 'alastor' ) ];
	}

	private function user( \WP_REST_Request $q ): \WP_User|\WP_Error {
		$user = get_userdata( (int) $q['user_id'] );
		if ( ! $user ) {
			return new \WP_Error( 'alastor_gone', __( 'This account no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		return current_user_can( 'edit_user', $user->ID ) ? $user : new \WP_Error( 'alastor_forbidden', __( 'You may not change this account.', 'alastor' ), [ 'status' => 403 ] );
	}
}
