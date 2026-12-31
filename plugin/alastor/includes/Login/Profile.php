<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Login;

defined( 'ABSPATH' ) || exit;

/**
 * "Login security" on the profile page of a user.
 */
final class Profile {

	public static function hooks(): void {
		add_action( 'show_user_profile', [ self::class, 'show' ] );
		add_action( 'edit_user_profile', [ self::class, 'show' ] );
		// WordPress has checked the nonce of the form and the right to edit the user before these.
		add_action( 'personal_options_update', [ self::class, 'save' ] );
		add_action( 'edit_user_profile_update', [ self::class, 'save' ] );
	}

	public static function show( \WP_User $user ): void {
		$own  = get_current_user_id() === $user->ID;
		$s    = TwoFactor::status( $user );
		$date = static fn( int $t ) => $t ? wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $t ) : '–';
		echo '<h2 id="alastor-login">' . esc_html__( 'Login security', 'alastor' ) . '</h2><table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Two-step login', 'alastor' ) . '</th><td>';
		if ( $s['enabled'] ) {
			/* translators: 1: date, 2: number of codes. */
			echo '<p><strong>' . esc_html__( 'On', 'alastor' ) . '</strong> ' . esc_html( sprintf( __( 'since %1$s. Unused recovery codes: %2$d.', 'alastor' ), $date( $s['since'] ), $s['codes_left'] ) ) . '</p>';
			if ( 'email' === $s['method'] ) {
				echo '<p>' . esc_html__( 'By a code sent to the email address of this account. An authenticator app or a passkey is stronger.', 'alastor' ) . '</p>';
			}
			if ( ! $s['readable'] ) {
				echo '<p>' . esc_html__( 'The security keys of this site changed, so codes from the app no longer work. Turn it off and set it up again.', 'alastor' ) . '</p>';
			}
		} else {
			echo '<p><strong>' . esc_html__( 'Off', 'alastor' ) . '</strong> ' . esc_html( $s['required'] ? __( 'This role needs it.', 'alastor' ) : __( 'The password alone is enough to sign in.', 'alastor' ) ) . '</p>';
		}
		if ( $own ) {
			echo '<p><a class="button" href="' . esc_url( Screens::setup_url() ) . '">' . esc_html( $s['enabled'] ? __( 'Recovery codes and turning off', 'alastor' ) : __( 'Set up two-step login', 'alastor' ) ) . '</a></p>';
		} elseif ( $s['enabled'] && current_user_can( \Alastor\Core\Plugin::CAP ) ) {
			echo '<p><a href="' . esc_url( admin_url( 'admin.php?page=alastor#/login/accounts' ) ) . '">' . esc_html__( 'Reset it in ALASTOR', 'alastor' ) . '</a></p>';
		}
		echo '</td></tr><tr><th scope="row">' . esc_html__( 'Sessions', 'alastor' ) . '</th><td>';
		$sessions = Sessions::supported() ? Sessions::of( $user->ID ) : [];
		if ( ! $sessions ) {
			echo '<p>' . esc_html__( 'Not signed in anywhere.', 'alastor' ) . '</p>';
		}
		foreach ( $sessions as $x ) {
			/* translators: 1: device, 2: IP address, 3: date and time. */
			$text = sprintf( __( '%1$s, %2$s, signed in %3$s', 'alastor' ), $x['device'], $x['ip'] ?: '–', $date( $x['login'] ) );
			echo '<p>' . ( $x['current'] ? esc_html( $text ) . ' <strong>' . esc_html__( 'This session', 'alastor' ) . '</strong>' : '<label><input type="checkbox" name="alastor_end_session[]" value="' . esc_attr( $x['id'] ) . '"> ' . esc_html( $text ) . '</label>' ) . '</p>';
		}
		if ( count( $sessions ) > ( $own ? 1 : 0 ) ) {
			echo '<p class="description">' . esc_html__( 'Ticked sessions end when you save the profile.', 'alastor' ) . '</p>';
		}
		echo '</td></tr><tr><th scope="row">' . esc_html__( 'Known devices', 'alastor' ) . '</th><td>';
		$devices = Devices::all( $user->ID );
		foreach ( $devices as $d ) {
			/* translators: 1: device, 2: IP address, 3: date and time. */
			$text = sprintf( __( '%1$s, %2$s, last used %3$s', 'alastor' ), $d['name'], $d['ip'] ?: '–', $date( $d['last'] ) );
			/* translators: %s: date and time. */
			echo '<p>' . esc_html( $text . ( $s['enabled'] && $d['until'] > time() ? '. ' . sprintf( __( 'Trusted until %s.', 'alastor' ), $date( $d['until'] ) ) : '' ) ) . '</p>';
		}
		echo $devices ? '<p><label><input type="checkbox" name="alastor_forget_devices" value="1"> ' . esc_html__( 'Forget all devices when the profile is saved', 'alastor' ) . '</label></p>' : '<p>' . esc_html__( 'None yet.', 'alastor' ) . '</p>'; // phpcs:ignore
		echo '</td></tr></table>';
	}

	public static function save( $user_id ): void {
		$user_id = (int) $user_id;
		if ( ! current_user_can( 'edit_user', $user_id ) || ! check_admin_referer( 'update-user_' . $user_id ) ) {
			return;
		}
		foreach ( array_slice( (array) ( $_POST['alastor_end_session'] ?? [] ), 0, 100 ) as $id ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			if ( is_string( $id ) && preg_match( '/^[0-9a-f]{24}$/', $id ) && Sessions::supported() ) {
				Sessions::end( $user_id, $id );
			}
		}
		if ( ! empty( $_POST['alastor_forget_devices'] ) ) {
			Devices::forget( $user_id );
		}
	}
}
