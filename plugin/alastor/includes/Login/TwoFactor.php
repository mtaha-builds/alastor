<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Login;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Crypto;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Two-step login with an authenticator app. The secret is stored encrypted in
 * user meta, recovery codes only as hashes, one row each.
 */
final class TwoFactor {

	private const SECRET = '_alastor_2fa';
	private const STEP   = '_alastor_2fa_step';
	private const SINCE  = '_alastor_2fa_since';
	private const CODE   = '_alastor_2fa_code';
	private const FROM   = '_alastor_2fa_from';
	public const CODES   = 10;

	public static function hooks(): void {
		add_action( 'alastor_rekey', [ self::class, 'rekey' ] );
		add_action( 'admin_init', [ self::class, 'enforce' ] );
		add_action( 'admin_notices', [ self::class, 'notice' ] );
		add_action( 'alastor_settings_saved', static function ( string $id, array $new, array $old ): void {
			if ( 'login' === $id && $new['require_roles'] !== $old['require_roles'] ) {
				delete_metadata( 'user', 0, self::FROM, '', true ); // The time to set it up starts again.
			}
		}, 10, 3 );
	}

	public static function enabled( int $user_id ): bool {
		return '' !== (string) get_user_meta( $user_id, self::SECRET, true );
	}

	/** True with any second step: the app or the code by email. */
	public static function active( int $user_id ): bool {
		return self::enabled( $user_id ) || EmailStep::enabled( $user_id );
	}

	/** The step that follows the password: 'verify' with the app, 'email', or '' when none is set up. */
	public static function kind( int $user_id ): string {
		return self::enabled( $user_id ) ? 'verify' : ( EmailStep::enabled( $user_id ) ? 'email' : '' );
	}

	public static function required( \WP_User $user ): bool {
		return (bool) array_intersect( (array) $user->roles, (array) Settings::get( 'login.require_roles', [] ) );
	}

	/** End of the time to set it up. It starts when the user is first seen after the rule was made. */
	public static function due( \WP_User $user ): int {
		$from = (int) get_user_meta( $user->ID, self::FROM, true );
		if ( ! $from ) {
			$from = time();
			update_user_meta( $user->ID, self::FROM, $from );
		}
		return $from + DAY_IN_SECONDS * (int) Settings::get( 'login.grace_days', 7 );
	}

	/** What a user has to do after the password: '', 'verify', 'email' or 'enrol'. */
	public static function next_step( \WP_User $user ): string {
		if ( self::enabled( $user->ID ) ) {
			return Devices::trusted( $user ) ? '' : 'verify';
		}
		if ( EmailStep::enabled( $user->ID ) ) {
			return Devices::trusted( $user ) ? '' : 'email';
		}
		return self::required( $user ) && self::due( $user ) <= time() ? 'enrol' : '';
	}

	/** Switches it on after a correct code. Returns the recovery codes, which are shown once. */
	public static function enable( int $user_id, string $secret, string $code ): array|\WP_Error {
		$step = Totp::match( $secret, $code );
		if ( null === $step ) {
			return new \WP_Error( 'alastor_code', __( 'This code does not match. Check that the time on your phone is set automatically, then enter the newest code.', 'alastor' ) );
		}
		update_user_meta( $user_id, self::STEP, $step );
		update_user_meta( $user_id, self::SECRET, Crypto::encrypt( $secret ) );
		delete_user_meta( $user_id, EmailStep::META ); // The app takes its place.
		self::started( $user_id );
		Audit::log( 'twofactor.enabled', self::name( $user_id ), 'success', [ 'user_id' => $user_id ], 'notice' );
		return self::new_codes( $user_id, false );
	}

	/** @internal Notes the start of a second step of any kind. */
	public static function started( int $user_id ): void {
		update_user_meta( $user_id, self::SINCE, time() );
		delete_user_meta( $user_id, self::FROM );
		Devices::forget_trust( $user_id );
	}

	public static function disable( int $user_id, string $how ): void {
		foreach ( [ self::SECRET, self::STEP, self::SINCE, self::CODE, self::FROM, EmailStep::META ] as $key ) {
			delete_user_meta( $user_id, $key );
		}
		Devices::forget_trust( $user_id );
		Store::clear( 'code', 'user:' . $user_id );
		Audit::log( 'twofactor.disabled', self::name( $user_id ), 'success', [ 'user_id' => $user_id, 'how' => $how ], 'warning' );
	}

	/** @return string[] Codes of 80 random bits. */
	public static function new_codes( int $user_id, bool $log = true ): array {
		delete_user_meta( $user_id, self::CODE );
		$codes = [];
		for ( $i = 0; $i < self::CODES; $i++ ) {
			$plain   = strtolower( Totp::base32( random_bytes( 10 ) ) );
			$codes[] = implode( '-', str_split( $plain, 4 ) );
			add_user_meta( $user_id, self::CODE, self::hash( $user_id, $plain ) );
		}
		if ( $log ) {
			Audit::log( 'twofactor.codes_renewed', self::name( $user_id ), 'success', [ 'user_id' => $user_id ], 'notice' );
		}
		return $codes;
	}

	public static function codes_left( int $user_id ): int {
		return count( (array) get_user_meta( $user_id, self::CODE, false ) );
	}

	/** Checks a code from the app or a recovery code. Returns 'totp' or 'recovery_code'. */
	public static function verify( int $user_id, string $input ): string|\WP_Error {
		$input = strtolower( (string) preg_replace( '/[\s-]+/', '', $input ) );
		if ( preg_match( '/^[a-z2-7]{16}$/', $input ) ) {
			return self::use_recovery_code( $user_id, $input ) ? 'recovery_code' : new \WP_Error( 'alastor_code', __( 'This recovery code is not valid or was used already.', 'alastor' ) );
		}
		$limit = Store::row( 'code', 'user:' . $user_id );
		if ( $limit && $limit['locked_until'] > time() ) {
			return new \WP_Error( 'alastor_code', __( 'Too many wrong codes for this account. Use a recovery code, or wait 15 minutes.', 'alastor' ) );
		}
		$secret = Crypto::decrypt( (string) get_user_meta( $user_id, self::SECRET, true ) );
		if ( null === $secret ) {
			return new \WP_Error( 'alastor_code', __( 'The security keys of this site changed, so codes from the app cannot be checked. Use a recovery code, then set up two-step login again.', 'alastor' ) );
		}
		$step = Totp::match( $secret, $input, (int) get_user_meta( $user_id, self::STEP, true ) );
		if ( null !== $step && self::claim( $user_id, $step ) ) {
			return 'totp';
		}
		Store::fail( 'code', 'user:' . $user_id, [ 'limit' => 30, 'window' => HOUR_IN_SECONDS, 'lock' => 15 * MINUTE_IN_SECONDS, 'user_id' => $user_id ] );
		return new \WP_Error( 'alastor_code', null === Totp::match( $secret, $input ) ? __( 'The code is not correct. Enter the newest code from your app.', 'alastor' ) : __( 'This code was used already. Wait for the next one.', 'alastor' ) );
	}

	public static function status( \WP_User $user ): array {
		$app = self::enabled( $user->ID );
		$on  = $app || EmailStep::enabled( $user->ID );
		return [
			'enabled'    => $on,
			'method'     => $app ? 'app' : ( $on ? 'email' : '' ),
			'since'      => (int) get_user_meta( $user->ID, self::SINCE, true ),
			'codes_left' => $on ? self::codes_left( $user->ID ) : 0,
			'required'   => self::required( $user ),
			'due'        => $on || ! self::required( $user ) || ! get_user_meta( $user->ID, self::FROM, true ) ? 0 : self::due( $user ),
			'readable'   => ! $app || null !== Crypto::decrypt( (string) get_user_meta( $user->ID, self::SECRET, true ) ),
		];
	}

	/** Moves the last used time step forward in one statement, so a code works once even in two requests at the same moment. */
	private static function claim( int $user_id, int $step ): bool {
		global $wpdb;
		$done = 1 === $wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->usermeta} SET meta_value = %s WHERE user_id = %d AND meta_key = %s AND CAST(meta_value AS UNSIGNED) < %d", (string) $step, $user_id, self::STEP, $step ) );
		wp_cache_delete( $user_id, 'user_meta' );
		return $done;
	}

	private static function use_recovery_code( int $user_id, string $plain ): bool {
		global $wpdb;
		$used = 1 === $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->usermeta} WHERE user_id = %d AND meta_key = %s AND meta_value = %s", $user_id, self::CODE, self::hash( $user_id, $plain ) ) );
		wp_cache_delete( $user_id, 'user_meta' );
		if ( $used ) {
			Audit::log( 'twofactor.recovery_code_used', self::name( $user_id ), 'success', [ 'user_id' => $user_id, 'left' => self::codes_left( $user_id ) ], 'warning' );
		}
		return $used;
	}

	/** Not tied to the site's security keys on purpose: the codes must work when those changed. */
	private static function hash( int $user_id, string $plain ): string {
		return hash( 'sha256', 'alastor-recovery|' . $user_id . '|' . $plain );
	}

	/** After the time to set it up is over, the dashboard leads to the setup page. */
	public static function enforce(): void {
		$user = wp_get_current_user();
		if ( ! $user->ID || wp_doing_ajax() || 'admin-post.php' === ( $GLOBALS['pagenow'] ?? '' ) || self::active( $user->ID ) || ! self::required( $user ) || self::due( $user ) > time() ) {
			return;
		}
		wp_safe_redirect( Screens::setup_url() );
		exit;
	}

	public static function notice(): void {
		$user = wp_get_current_user();
		if ( ! $user->ID ) {
			return;
		}
		$text = '';
		$on   = self::active( $user->ID );
		if ( ! $on && self::required( $user ) ) {
			/* translators: %s: date. */
			$text = sprintf( __( 'Your role needs two-step login. Set it up by %s.', 'alastor' ), wp_date( (string) get_option( 'date_format' ), self::due( $user ) ) );
		} elseif ( $on && self::codes_left( $user->ID ) < 3 ) {
			/* translators: %d: number of codes. */
			$text = sprintf( _n( 'You have %d recovery code left for two-step login.', 'You have %d recovery codes left for two-step login.', self::codes_left( $user->ID ), 'alastor' ), self::codes_left( $user->ID ) );
		}
		if ( '' !== $text ) {
			echo '<div class="notice notice-warning"><p>' . esc_html( $text ) . ' <a href="' . esc_url( Screens::setup_url() ) . '">' . esc_html__( 'Open two-step login', 'alastor' ) . '</a></p></div>';
		}
	}

	public static function rekey( callable $convert ): void {
		global $wpdb;
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT umeta_id, user_id, meta_value FROM {$wpdb->usermeta} WHERE meta_key = %s", self::SECRET ) );
		foreach ( $rows as $row ) {
			$new = $convert( $row->meta_value );
			if ( null !== $new ) {
				$wpdb->update( $wpdb->usermeta, [ 'meta_value' => $new ], [ 'umeta_id' => $row->umeta_id ] ); // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- A value to write, found by its number.
				wp_cache_delete( (int) $row->user_id, 'user_meta' );
			}
		}
	}

	private static function name( int $user_id ): string {
		return get_userdata( $user_id )->user_login ?? (string) $user_id;
	}
}
