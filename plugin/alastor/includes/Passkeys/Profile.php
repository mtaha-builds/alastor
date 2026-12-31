<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Passkeys;

defined( 'ABSPATH' ) || exit;

/** "Passkeys" on the profile page of a user. */
final class Profile {

	public static function hooks(): void {
		add_action( 'show_user_profile', [ self::class, 'show' ], 11 );
	}

	/** Only for the user's own profile: a passkey can be added only by the person who has the device. */
	public static function show( \WP_User $user ): void {
		if ( get_current_user_id() !== $user->ID ) {
			return;
		}
		$why = Ceremony::obstacle();
		echo '<h2 id="alastor-passkeys">' . esc_html__( 'Passkeys', 'alastor' ) . '</h2><table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Your passkeys', 'alastor' ) . '</th><td>';
		if ( '' !== $why ) {
			echo '<p>' . esc_html( $why ) . '</p></td></tr></table>';
			return;
		}
		Module::script( [
			'mine'  => esc_url_raw( rest_url( 'alastor/v1/passkeys/mine' ) ),
			'nonce' => wp_create_nonce( 'wp_rest' ),
			'items' => Api::shown( $user->ID ),
			'max'   => Store::MAX_PER_USER,
		] );
		echo '<p>' . esc_html__( 'A passkey lets you sign in with your fingerprint, your face, the PIN of your device or a security key. Your password keeps working.', 'alastor' ) . '</p>';
		echo '<noscript><p>' . esc_html__( 'Passkeys need JavaScript.', 'alastor' ) . '</p></noscript>';
		echo '<div id="alastor-passkeys-app" hidden><ul data-list></ul><p data-unsupported hidden>' . esc_html__( 'This browser does not support passkeys.', 'alastor' ) . '</p><div data-add>';
		echo '<p><label for="alastor-pk-name">' . esc_html__( 'Name for the new passkey', 'alastor' ) . '</label><br><input type="text" id="alastor-pk-name" class="regular-text" maxlength="60" autocomplete="off" aria-describedby="alastor-pk-name-help"></p>';
		echo '<p class="description" id="alastor-pk-name-help">' . esc_html__( 'For example "Work laptop". Left empty, the name of this browser is used.', 'alastor' ) . '</p>';
		echo '<p><label for="alastor-pk-pass">' . esc_html__( 'Your current password', 'alastor' ) . '</label><br><input type="password" id="alastor-pk-pass" class="regular-text" autocomplete="current-password"></p>';
		echo '<p><button type="button" class="button" data-start>' . esc_html__( 'Add a passkey', 'alastor' ) . '</button></p></div><p role="status" data-status></p></div></td></tr></table>';
	}
}
