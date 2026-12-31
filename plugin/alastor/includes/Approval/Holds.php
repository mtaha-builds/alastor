<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Approval;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * New accounts that wait for the owner. An account waits only because of the mark that is set when it is
 * created, so accounts from before are never affected. Without the module nobody waits.
 */
final class Holds {

	public const META = '_alastor_approval';
	private static bool $shop = false;
	/** Test seam: treats the command line like a visit. */
	public static bool $cli   = false;

	public static function on(): bool {
		return 'on' === Settings::get( 'approval.mode', 'off' ) && ! is_multisite();
	}

	public static function hooks(): void {
		if ( ! self::on() ) {
			return;
		}
		add_filter( 'woocommerce_new_customer_data', static function ( $data ) {
			self::$shop = true;
			return $data;
		} );
		add_action( 'user_register', [ self::class, 'created' ], 5 );
		add_filter( 'woocommerce_registration_auth_new_customer', static fn( $yes, $id = 0 ) => $yes && ! self::holds( (int) $id ), 20, 2 );
		// Before the login module, so nobody is asked for a code first. After WordPress, so only the right password gets this answer.
		add_filter( 'authenticate', static fn( $user ) => $user instanceof \WP_User && self::holds( $user->ID ) ? self::error( $user->ID ) : $user, 9990 );
		add_action( 'wp_authenticate_application_password_errors', static function ( \WP_Error $error, \WP_User $user ): void {
			if ( self::holds( $user->ID ) ) {
				$error->add( 'alastor_waiting', self::text( $user->ID ), [ 'status' => 403 ] );
			}
		}, 10, 2 );
		// A sign-in made by other code, such as a passkey or a form of another plugin, does not pass "authenticate".
		add_filter( 'determine_current_user', static fn( $id ) => $id && self::holds( (int) $id ) ? 0 : $id, 9990 );
		add_filter( 'wp_login_errors', static function ( $errors ) {
			if ( $errors instanceof \WP_Error && 'registered' === ( $_GET['checkemail'] ?? '' ) ) { // phpcs:ignore
				$errors->add( 'alastor_waiting_note', esc_html__( 'You can log in after an administrator has approved your account.', 'alastor' ), 'message' );
			}
			return $errors;
		} );
		add_action( 'register_form', static function (): void {
			echo '<p style="margin-bottom:16px">' . esc_html__( 'An administrator checks new accounts before the first login.', 'alastor' ) . '</p>';
		} );
		add_filter( 'user_row_actions', static function ( $actions, $user ) {
			if ( current_user_can( \Alastor\Core\Plugin::CAP ) && '' !== self::state( $user->ID )[0] ) {
				$refused                   = 'refused' === self::state( $user->ID )[0];
				$actions['alastor_approval'] = '<a href="' . esc_url( admin_url( 'admin.php?page=alastor#/approval' . ( $refused ? '/refused' : '' ) ) ) . '">' . ( $refused ? esc_html__( 'Not approved', 'alastor' ) : esc_html__( 'Waits for approval', 'alastor' ) ) . '</a>';
			}
			return $actions;
		}, 10, 2 );
	}

	/** Marks an account that a visitor made. Accounts made by the team, on the command line or by the installer do not wait. */
	public static function created( $id ): void {
		$id   = (int) $id;
		$shop = self::$shop;
		self::$shop = false;
		if ( ! $id || ( 'cli' === PHP_SAPI && ! self::$cli ) || wp_installing() || current_user_can( 'create_users' ) ) {
			return;
		}
		// A buyer must be able to finish the order, so an account made at the checkout never waits.
		if ( $shop && ( ! Settings::get( 'approval.shop' ) || did_action( 'woocommerce_before_checkout_process' ) || defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
			return;
		}
		update_user_meta( $id, self::META, 'waiting:' . time() );
		Audit::log( 'user.waiting', get_userdata( $id )->user_login ?? (string) $id, 'success', [ 'user_id' => $id ], 'notice' );
	}

	/** @return array{0:string,1:int} waiting, refused or '', and since when. */
	public static function state( int $id ): array {
		$value = (string) get_user_meta( $id, self::META, true );
		return preg_match( '/^(waiting|refused):(\d+)$/', $value, $m ) ? [ $m[1], (int) $m[2] ] : [ '', 0 ];
	}

	/** True when this account may not log in now. The only administrator who can log in is never held back. */
	public static function holds( int $id ): bool {
		if ( $id < 1 || ! self::on() || '' === self::state( $id )[0] ) {
			return false;
		}
		return ! in_array( 'administrator', (array) ( get_userdata( $id )->roles ?? [] ), true ) || self::other_admin( $id );
	}

	/** Is there another administrator who can log in? */
	private static function other_admin( int $id ): bool {
		foreach ( get_users( [ 'role' => 'administrator', 'exclude' => [ $id ], 'number' => 200, 'fields' => 'ID' ] ) as $other ) {
			$locked = class_exists( \Alastor\Accounts\Accounts::class ) && \Alastor\Accounts\Accounts::is_locked( (int) $other );
			if ( ! $locked && '' === self::state( (int) $other )[0] ) {
				return true;
			}
		}
		return false;
	}

	public static function text( int $id ): string {
		return 'refused' === self::state( $id )[0]
			? __( 'This account was not approved. Ask an administrator of this site.', 'alastor' )
			: __( 'Your account waits for approval by an administrator. Try again later.', 'alastor' );
	}

	private static function error( int $id ): \WP_Error {
		return new \WP_Error( 'alastor_waiting', esc_html( self::text( $id ) ) );
	}

	public static function approve( \WP_User $user ): void {
		delete_user_meta( $user->ID, self::META );
		Audit::log( 'user.approved', $user->user_login, 'success', [ 'user_id' => $user->ID ], 'notice' );
		if ( Settings::get( 'approval.tell' ) ) {
			$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
			/* translators: %s: site host. */
			$subject = sprintf( __( 'Your account at %s is approved', 'alastor' ), $host );
			/* translators: 1: site address, 2: address of the login page. */
			$text = sprintf( __( "Your account at %1\$s is approved. You can log in now:\n\n%2\$s\n\nIf you did not ask for an account there, ignore this message.", 'alastor' ), home_url(), wp_login_url() );
			if ( ! wp_mail( $user->user_email, $subject, $text ) ) {
				Audit::log( 'user.approval_mail', $user->user_login, 'failed', [ 'user_id' => $user->ID ], 'notice' );
			}
		}
	}

	public static function refuse( \WP_User $user ): void {
		update_user_meta( $user->ID, self::META, 'refused:' . time() );
		\WP_Session_Tokens::get_instance( $user->ID )->destroy_all();
		Audit::log( 'user.refused', $user->user_login, 'success', [ 'user_id' => $user->ID ], 'notice' );
	}

	/** Why this account may not be deleted from the list, or ''. */
	public static function keeps( \WP_User $user ): string {
		global $wpdb;
		return match ( true ) {
			'' === self::state( $user->ID )[0]             => __( 'This account is approved already.', 'alastor' ),
			get_current_user_id() === $user->ID             => __( 'This is your own account.', 'alastor' ),
			! current_user_can( 'delete_user', $user->ID )  => __( 'You may not delete this account.', 'alastor' ),
			$user->has_cap( 'manage_options' )              => __( 'This is an administrator. Delete it under Users, if it is not needed.', 'alastor' ),
			(bool) $wpdb->get_var( $wpdb->prepare( "SELECT ID FROM {$wpdb->posts} WHERE post_author = %d LIMIT 1", $user->ID ) ) => __( 'This account has content. Delete it under Users, where you can give the content to somebody else.', 'alastor' ), // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- The query is prepared; the check reads on into the text behind it.
			default                                         => '',
		};
	}

	/** @return array{waiting:int,refused:int} */
	public static function counts(): array {
		global $wpdb;
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT SUBSTRING_INDEX(meta_value, ':', 1) s, COUNT(*) n FROM {$wpdb->usermeta} WHERE meta_key = %s GROUP BY s", self::META ), ARRAY_A );
		$n    = array_map( 'intval', array_column( (array) $rows, 'n', 's' ) );
		return [ 'waiting' => $n['waiting'] ?? 0, 'refused' => $n['refused'] ?? 0 ];
	}

	/** @return array{items:array,total:int} Newest first. */
	public static function list( string $state, int $page, int $per ): array {
		$q = new \WP_User_Query( [
			'meta_query'  => [ [ 'key' => self::META, 'value' => '^' . ( 'refused' === $state ? 'refused' : 'waiting' ) . ':', 'compare' => 'REGEXP' ] ], // phpcs:ignore
			'orderby'     => 'ID',
			'order'       => 'DESC',
			'number'      => $per,
			'paged'       => $page,
			'count_total' => true,
		] );
		$names = wp_roles()->role_names;
		return [
			'items' => array_map( static fn( \WP_User $u ) => [
				'id'    => $u->ID,
				'login' => $u->user_login,
				'email' => $u->user_email,
				'role'  => implode( ', ', array_map( static fn( $r ) => translate_user_role( $names[ $r ] ?? $r ), $u->roles ) ),
				'admin' => $u->has_cap( 'manage_options' ),
				'state' => self::state( $u->ID )[0],
				'since' => self::state( $u->ID )[1],
				'edit'  => get_edit_user_link( $u->ID ),
			], $q->get_results() ),
			'total' => (int) $q->get_total(),
		];
	}
}
