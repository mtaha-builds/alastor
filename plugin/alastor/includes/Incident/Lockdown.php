<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Findings;
use Alastor\Core\Plugin;
use Alastor\Core\Recovery;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Emergency lockdown: only the owner stays signed in, and nobody can change
 * code or become an administrator. ALASTOR_DISABLE, "wp alastor unlock" and the
 * recovery link always lift it.
 */
final class Lockdown {

	private const OPTION = 'alastor_lockdown';

	/** Adds the blocks. Costs one autoloaded option while it is off. */
	public static function hooks(): void {
		add_action( 'alastor_unlock', [ self::class, 'on_unlock' ] );
		if ( ! self::is_on() ) {
			return;
		}
		add_filter( 'authenticate', [ self::class, 'authenticate' ], 9999 );
		add_filter( 'send_auth_cookies', [ self::class, 'cookies' ], 9999, 4 );
		add_filter( 'wp_authenticate_application_password_errors', [ self::class, 'app_password' ], 10, 2 );
		add_filter( 'allow_password_reset', static fn( $ok, $user_id ) => self::may_enter( (int) $user_id ) ? $ok : false, 9999, 2 );
		add_filter( 'option_users_can_register', static fn( $v ) => self::is_on() ? 0 : $v, 9999 );
		add_filter( 'pre_site_option_registration', static fn( $v ) => self::is_on() ? 'none' : $v, 9999 );
		add_filter( 'file_mod_allowed', static fn( $ok, $context ) => 'capability_edit_themes' === $context && self::is_on() ? false : $ok, 9999, 2 );
		add_filter( 'user_has_cap', [ self::class, 'caps' ], 9999, 4 );
		add_filter( 'add_user_metadata', [ self::class, 'role_change' ], 9999, 4 );
		add_filter( 'update_user_metadata', [ self::class, 'role_change' ], 9999, 4 );
		add_filter( 'pre_update_site_option_site_admins', [ self::class, 'super_admins' ], 9999, 2 );
	}

	public static function is_on(): bool {
		$s = get_option( self::OPTION, [] );
		return is_array( $s ) && ! empty( $s['on'] ) && ( empty( $s['until'] ) || $s['until'] > time() );
	}

	public static function state(): array {
		$s  = (array) get_option( self::OPTION, [] );
		$on = self::is_on();
		return [
			'on'         => $on,
			'since'      => $on ? (int) $s['at'] : null,
			'until'      => $on && ! empty( $s['until'] ) ? (int) $s['until'] : null,
			'by'         => $on ? Findings::user_name( (int) $s['by'] ) : '',
			'allowed'    => $on ? array_values( array_filter( array_map( [ Findings::class, 'user_name' ], $s['allowed'] ) ) ) : [],
			'signed_out' => $on ? (int) $s['signed_out'] : 0,
			'firewall'   => $on ? (string) $s['firewall'] : '',
			'incident_id' => $on ? (int) ( $s['incident_id'] ?? 0 ) : 0,
		];
	}

	public static function preview( int $hours ): array|\WP_Error {
		if ( self::is_on() ) {
			return new \WP_Error( 'alastor_lockdown_on', __( 'The lockdown is already on.', 'alastor' ), [ 'status' => 409 ] );
		}
		$others   = max( 0, count( self::signed_in() ) - 1 );
		$firewall = self::has_firewall();
		$warnings = [ __( 'Customers, members and editors cannot sign in until you end the lockdown. Pages for visitors who are not signed in keep working.', 'alastor' ) ];
		if ( ! $firewall ) {
			$warnings[] = __( 'The firewall does not take part, so its mode stays as it is.', 'alastor' );
		}
		return [
			'summary'    => __( 'Closes the site for everyone but you while you clean it.', 'alastor' ),
			'changes'    => array_values( array_filter( [
				/* translators: %d: number of accounts. */
				$others ? sprintf( _n( '%d other account is signed out.', '%d other accounts are signed out.', $others, 'alastor' ), $others ) : __( 'Nobody else is signed in now.', 'alastor' ),
				__( 'Your other browsers are signed out too. This one stays.', 'alastor' ),
				__( 'New sign-ins, application passwords, password resets and registration are refused for everyone but you.', 'alastor' ),
				__( 'The plugin and theme editors are off. Only you can install or upload plugins and themes.', 'alastor' ),
				__( 'Nobody can be made an administrator through WordPress. Code that writes to the database directly is not stopped by this.', 'alastor' ),
				$firewall ? __( 'The firewall blocks instead of only recording.', 'alastor' ) : null,
				$hours
					/* translators: %d: hours. */
					? sprintf( _n( 'It ends by itself after %d hour.', 'It ends by itself after %d hours.', $hours, 'alastor' ), $hours )
					: __( 'It stays on until you end it.', 'alastor' ),
			] ) ),
			'reversible' => true,
			'undo'       => __( 'One click ends it. People who were signed out sign in again themselves.', 'alastor' ),
			'warnings'   => $warnings,
		];
	}

	public static function on( int $hours, int $incident_id = 0, ?int $owner = null ): array|\WP_Error {
		if ( self::is_on() ) {
			return new \WP_Error( 'alastor_lockdown_on', __( 'The lockdown is already on.', 'alastor' ), [ 'status' => 409 ] );
		}
		$owner ??= get_current_user_id();
		if ( ! $owner || ! user_can( $owner, Plugin::CAP ) ) {
			return new \WP_Error( 'alastor_owner', __( 'The lockdown needs an administrator who keeps access.', 'alastor' ), [ 'status' => 400 ] );
		}
		$state = [ 'on' => true, 'at' => time(), 'until' => $hours ? time() + $hours * HOUR_IN_SECONDS : 0, 'by' => $owner, 'allowed' => [ $owner ], 'signed_out' => 0, 'firewall' => '', 'incident_id' => $incident_id ];
		update_option( self::OPTION, $state, true );
		self::hooks(); // The rest of this request is covered too.
		$state['signed_out'] = self::sign_out_others( $owner );
		$state['firewall']   = self::firewall( true );
		update_option( self::OPTION, $state, true );
		do_action( 'alastor_lockdown_changed', true, $state );
		Audit::log( 'lockdown.on', 'site', 'success', [ 'signed_out' => $state['signed_out'], 'hours' => $hours, 'incident_id' => $incident_id ], 'critical' );
		if ( $incident_id ) {
			Incidents::log( $incident_id, 'action', __( 'Emergency lockdown started', 'alastor' ), '', [ 'action' => 'lockdown.on' ] );
		}
		return self::state();
	}

	public static function off( string $source = 'admin' ): array {
		$s = (array) get_option( self::OPTION, [] );
		if ( empty( $s['on'] ) ) {
			return self::state();
		}
		delete_option( self::OPTION );
		self::firewall( false );
		do_action( 'alastor_lockdown_changed', false, $s );
		Audit::log( 'lockdown.off', 'site', 'success', [ 'source' => $source, 'lasted' => time() - (int) $s['at'] ], 'warning' );
		if ( ! empty( $s['incident_id'] ) ) {
			Incidents::log( (int) $s['incident_id'], 'action', __( 'Emergency lockdown ended', 'alastor' ), '', [ 'action' => 'lockdown.off' ] );
		}
		return self::state();
	}

	/** Tidies up a lockdown whose time is over. The blocks end at that moment by themselves. */
	public static function expire(): void {
		$s = get_option( self::OPTION, [] );
		if ( is_array( $s ) && ! empty( $s['on'] ) && ! self::is_on() ) {
			self::off( 'time' );
		}
	}

	/** wp alastor unlock and the recovery page. A recovery link lets that administrator in and keeps the rest closed. */
	public static function on_unlock( array $what ): void {
		$s = get_option( self::OPTION, [] );
		if ( ! is_array( $s ) || empty( $s['on'] ) ) {
			return;
		}
		$user = (int) ( $what['user_id'] ?? 0 );
		if ( 'recovery_link' === ( $what['source'] ?? '' ) && $user && user_can( $user, Plugin::CAP ) ) {
			$s['allowed'] = array_values( array_unique( array_merge( $s['allowed'], [ $user ] ) ) );
			update_option( self::OPTION, $s, true );
		} elseif ( ! empty( $what['all'] ) ) {
			self::off( (string) ( $what['source'] ?? 'unlock' ) );
		}
	}

	public static function may_enter( int $user_id ): bool {
		$s = (array) get_option( self::OPTION, [] );
		return ! self::is_on() || in_array( $user_id, array_map( 'intval', $s['allowed'] ?? [] ), true ) || ( Recovery::bypass() && user_can( $user_id, Plugin::CAP ) );
	}

	public static function authenticate( mixed $user ): mixed {
		if ( $user instanceof \WP_User && ! self::may_enter( $user->ID ) ) {
			Audit::log( 'lockdown.sign_in_refused', $user->user_login, 'blocked', [], 'notice' );
			return new \WP_Error( 'alastor_lockdown', esc_html__( 'Signing in is paused by the owner of this site. Try again later.', 'alastor' ) );
		}
		return $user;
	}

	/** Covers sign-ins that do not go through the login form. */
	public static function cookies( bool $send, int $expire = 0, int $expiration = 0, int $user_id = 0 ): bool {
		return $user_id && ! self::may_enter( $user_id ) ? false : $send;
	}

	public static function app_password( \WP_Error $error, \WP_User $user ): void {
		if ( ! self::may_enter( $user->ID ) ) {
			$error->add( 'alastor_lockdown', __( 'Access is paused by the owner of this site.', 'alastor' ), [ 'status' => 403 ] );
		}
	}

	public static function caps( array $all, array $caps, array $args, \WP_User $user ): array {
		if ( ! self::may_enter( $user->ID ) ) {
			foreach ( [ 'install_plugins', 'upload_plugins', 'activate_plugins', 'delete_plugins', 'install_themes', 'upload_themes', 'delete_themes', 'switch_themes', 'promote_users', 'create_users', 'edit_users' ] as $cap ) {
				$all[ $cap ] = false;
			}
		}
		return $all;
	}

	/** Refuses a role with full rights for an account that does not have one yet. */
	public static function role_change( mixed $check, int $user_id, string $key, mixed $value ): mixed {
		global $wpdb;
		if ( ! self::is_on() || ! preg_match( '/^' . preg_quote( $wpdb->base_prefix, '/' ) . '(\d+_)?capabilities$/', $key ) || ! self::powerful( $value ) ) {
			return $check;
		}
		if ( self::powerful( get_user_meta( $user_id, $key, true ) ) ) {
			return $check;
		}
		Audit::log( 'lockdown.admin_refused', get_userdata( $user_id )->user_login ?? (string) $user_id, 'blocked', [ 'user_id' => $user_id ], 'critical' );
		return false;
	}

	public static function super_admins( mixed $new, mixed $old ): mixed {
		$added = self::is_on() ? array_diff( (array) $new, (array) $old ) : [];
		if ( $added ) {
			Audit::log( 'lockdown.admin_refused', implode( ', ', $added ), 'blocked', [ 'network' => true ], 'critical' );
			return array_values( array_intersect( (array) $new, (array) $old ) );
		}
		return $new;
	}

	private static function powerful( mixed $roles ): bool {
		foreach ( is_array( $roles ) ? $roles : [] as $name => $on ) {
			$role = $on ? get_role( (string) $name ) : null;
			if ( $on && ( in_array( $name, [ 'administrator', 'manage_options', Plugin::CAP ], true ) || ( $role && $role->has_cap( 'manage_options' ) ) ) ) {
				return true;
			}
		}
		return false;
	}

	/** Ids of accounts with a session that has not expired. */
	private static function signed_in(): array {
		global $wpdb;
		$out  = [];
		$last = 0;
		do {
			$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT umeta_id, user_id, meta_value FROM {$wpdb->usermeta} WHERE meta_key = 'session_tokens' AND umeta_id > %d ORDER BY umeta_id ASC LIMIT 1000", $last ) );
			foreach ( $rows as $row ) {
				$last = (int) $row->umeta_id;
				$list = is_serialized( $row->meta_value ) ? unserialize( $row->meta_value, [ 'allowed_classes' => false ] ) : []; // phpcs:ignore -- WordPress' own session list, no objects.
				foreach ( is_array( $list ) ? $list : [] as $one ) {
					if ( ( is_array( $one ) ? ( $one['expiration'] ?? 0 ) : $one ) > time() ) {
						$out[] = (int) $row->user_id;
						break;
					}
				}
			}
		} while ( count( $rows ) === 1000 );
		return $out;
	}

	private static function sign_out_others( int $owner ): int {
		$live = array_diff( self::signed_in(), [ $owner ] );
		$mine = \WP_Session_Tokens::get_instance( $owner );
		$here = wp_get_session_token();
		if ( '' !== $here && get_current_user_id() === $owner ) {
			$mine->destroy_others( $here );
		} elseif ( get_current_user_id() !== $owner ) {
			$mine->destroy_all(); // Started from the command line: every browser session ends.
		}
		foreach ( $live as $id ) {
			\WP_Session_Tokens::get_instance( $id )->destroy_all();
		}
		return count( $live );
	}

	private static function has_firewall(): bool {
		return null !== Plugin::module( 'firewall' ) && ! Plugin::firewall_disabled() && has_filter( 'alastor_lockdown_firewall' );
	}

	/** The firewall answers with true when it changed its mode. It keeps the old mode itself and returns to it. */
	private static function firewall( bool $on ): string {
		return self::has_firewall() && true === apply_filters( 'alastor_lockdown_firewall', false, $on ) ? ( $on ? 'block' : 'restored' ) : 'unchanged';
	}

	public static function default_hours(): int {
		return (int) Settings::get( 'incident.lockdown_hours', 24 );
	}
}
