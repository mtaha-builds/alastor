<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Accounts;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Persistence\Surfaces;

defined( 'ABSPATH' ) || exit;

/**
 * Who can take over this site, read straight from the database, and the lock.
 */
final class Accounts {

	public const LOCK = 'alastor_locked';

	/** The stored roles, past every filter. */
	public static function roles(): array {
		global $wpdb;
		$roles = Surfaces::plain( Surfaces::raw_option( $wpdb->get_blog_prefix() . 'user_roles' ) );
		return is_array( $roles ) ? array_filter( $roles, 'is_array' ) : [];
	}

	/**
	 * Accounts with administrative rights by user id: login, email, registered, roles, direct (rights outside a role), super, locked.
	 *
	 * @return array<int,array>
	 */
	public static function privileged(): array {
		global $wpdb;
		$power = [];
		foreach ( self::roles() as $slug => $role ) {
			if ( array_intersect( array_keys( array_filter( (array) ( $role['capabilities'] ?? [] ) ) ), Surfaces::POWER ) ) {
				$power[] = (string) $slug;
			}
		}
		$power[] = 'administrator';
		$like    = array_map( static fn( $w ) => '%' . $wpdb->esc_like( '"' . $w . '"' ) . '%', array_values( array_unique( array_merge( $power, Surfaces::POWER ) ) ) );
		$sql     = implode( ' OR ', array_fill( 0, count( $like ), 'm.meta_value LIKE %s' ) );
		$select  = "SELECT u.ID, u.user_login, u.user_email, u.user_registered, m.meta_value, (SELECT l.meta_value FROM $wpdb->usermeta l WHERE l.user_id = u.ID AND l.meta_key = %s LIMIT 1) AS locked FROM $wpdb->users u LEFT JOIN $wpdb->usermeta m ON m.user_id = u.ID AND m.meta_key = %s";
		$rows    = (array) $wpdb->get_results( $wpdb->prepare( "$select WHERE $sql ORDER BY u.ID LIMIT 5000", array_merge( [ self::LOCK, $wpdb->get_blog_prefix() . 'capabilities' ], $like ) ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		$super   = is_multisite() ? get_super_admins() : [];
		if ( $super ) {
			$rows = array_merge( $rows, (array) $wpdb->get_results( $wpdb->prepare( "$select WHERE u.user_login IN (" . implode( ',', array_fill( 0, count( $super ), '%s' ) ) . ')', array_merge( [ self::LOCK, $wpdb->get_blog_prefix() . 'capabilities' ], $super ) ), ARRAY_A ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
		$out = [];
		foreach ( $rows as $r ) {
			$caps   = (array) Surfaces::plain( $r['meta_value'] );
			$caps   = array_keys( array_filter( $caps ) );
			$roles  = array_values( array_intersect( $caps, array_keys( self::roles() ) ) );
			$direct = array_values( array_intersect( $caps, Surfaces::POWER ) );
			$is     = in_array( $r['user_login'], $super, true );
			if ( ! $is && ! $direct && ! array_intersect( $caps, $power ) ) {
				continue;
			}
			$out[ (int) $r['ID'] ] = [
				'login'      => $r['user_login'],
				'email'      => $r['user_email'],
				'registered' => $r['user_registered'],
				'roles'      => $roles,
				'direct'     => $direct,
				'super'      => $is,
				'locked'     => null !== $r['locked'] && '' !== $r['locked'],
			];
		}
		return $out;
	}

	/** Why this account must stay as it is, or null. */
	public static function refuse( int $id ): ?string {
		if ( $id === get_current_user_id() ) {
			return __( 'This is your own account. Another administrator has to do this.', 'alastor' );
		}
		if ( is_multisite() && in_array( get_userdata( $id )->user_login ?? '', get_super_admins(), true ) ) {
			return __( 'This is a network administrator. Change it in the network dashboard.', 'alastor' );
		}
		foreach ( self::privileged() as $other => $p ) {
			if ( $other !== $id && ! $p['locked'] && ( in_array( 'administrator', $p['roles'], true ) || $p['super'] ) ) {
				return null;
			}
		}
		return __( 'This is the last administrator who can sign in. Create another one first.', 'alastor' );
	}

	public static function is_locked( int $id ): bool {
		return $id && '' !== (string) get_user_meta( $id, self::LOCK, true );
	}

	public static function lock( int $id ): void {
		update_user_meta( $id, self::LOCK, wp_json_encode( [ 'at' => time(), 'by' => get_current_user_id() ] ) );
		\WP_Session_Tokens::get_instance( $id )->destroy_all();
		Audit::log( 'user.locked', 'user:' . $id, 'success', [ 'login' => get_userdata( $id )->user_login ?? '' ], 'warning' );
	}

	public static function unlock( int $id ): void {
		delete_user_meta( $id, self::LOCK );
		Audit::log( 'user.unlocked', 'user:' . $id, 'success', [ 'login' => get_userdata( $id )->user_login ?? '' ], 'warning' );
	}

	/** A locked account cannot sign in by any method WordPress has. */
	public static function hooks(): void {
		add_filter( 'authenticate', static function ( $user ) {
			if ( $user instanceof \WP_User && self::is_locked( $user->ID ) ) {
				Audit::log( 'login.locked_account', 'user:' . $user->ID, 'blocked', [ 'login' => $user->user_login ], 'warning' );
				return new \WP_Error( 'alastor_locked', __( 'This account is locked. Ask an administrator of this site.', 'alastor' ) );
			}
			return $user;
		}, 9999 );
		add_action( 'wp_authenticate_application_password_errors', static function ( \WP_Error $error, \WP_User $user ): void {
			if ( self::is_locked( $user->ID ) ) {
				$error->add( 'alastor_locked', __( 'This account is locked. Ask an administrator of this site.', 'alastor' ), [ 'status' => 403 ] );
			}
		}, 10, 2 );
		add_filter( 'allow_password_reset', static fn( $allow, $id ) => self::is_locked( (int) $id ) ? new \WP_Error( 'alastor_locked', __( 'This account is locked. Ask an administrator of this site.', 'alastor' ) ) : $allow, 20, 2 );
		// A sign-in made by other code does not pass "authenticate".
		add_filter( 'determine_current_user', static fn( $id ) => $id && self::is_locked( (int) $id ) ? 0 : $id, 9999 );
	}
}
