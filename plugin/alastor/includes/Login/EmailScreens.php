<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Login;

defined( 'ABSPATH' ) || exit;

/**
 * The parts of the login pages that belong to the code by email.
 */
final class EmailScreens {

	/** Said wherever somebody chooses it. */
	public static function honest(): string {
		return __( 'This is weaker than an authenticator app or a passkey: anyone who can open your mailbox can read the code and also reset your password. It does stop people who only know your password.', 'alastor' );
	}

	/** Buttons of the second step: a new code, or another way to set two-step login up. */
	public static function change( string $do, \WP_User $user, array $data, string $bind ): array {
		if ( 'email_new' === $do && in_array( $data['step'], [ 'email', 'email_enrol' ], true ) ) {
			return EmailStep::send( $user, $data, $bind );
		}
		if ( 'email_use' === $do && 'enrol' === $data['step'] && EmailStep::offered( $user ) ) {
			return EmailStep::send( $user, [ 'step' => 'email_enrol' ] + $data, $bind );
		}
		if ( 'email_back' === $do && 'email_enrol' === $data['step'] ) {
			return [ 'step' => 'enrol' ] + $data;
		}
		return $data;
	}

	/** The form of the second step. The page is ended by the caller. */
	public static function challenge( \WP_User $user, array $data, \WP_Error $errors, string $trust ): void {
		$enrol = 'email_enrol' === $data['step'];
		$sent  = '' !== $data['code'] && $data['code_until'] > time();
		if ( ! $errors->has_errors() && '' !== $data['problem'] ) {
			$errors->add( 'alastor_mail', EmailStep::problem( $data['problem'] ) );
		}
		$url = esc_url( site_url( 'wp-login.php?action=alastor_2fa', 'login_post' ) );
		Screens::head( $enrol ? __( 'Set up two-step login', 'alastor' ) : __( 'Two-step login', 'alastor' ), $errors );
		if ( $sent || ! $enrol ) {
			echo '<form method="post" id="loginform" action="' . $url . '"><p>' . esc_html( $sent ? self::sent_text( $user ) : __( 'Enter one of your recovery codes.', 'alastor' ) ) . '</p>'; // phpcs:ignore
			Screens::code_field( $sent ? __( 'Code from the email', 'alastor' ) : __( 'Recovery code', 'alastor' ), $enrol ? '' : __( 'Or one of your recovery codes.', 'alastor' ), 25 );
			echo $trust . '<p class="submit"><button class="button button-primary button-large">' . esc_html( $enrol ? __( 'Turn on and sign in', 'alastor' ) : __( 'Sign in', 'alastor' ) ) . '</button></p></form>'; // phpcs:ignore -- built and escaped by Screens.
		}
		if ( $data['sent'] < EmailStep::SENDS ) {
			self::button( $url, 'email_new', __( 'Send a new code', 'alastor' ), __( 'The email can take a minute. Look under spam too.', 'alastor' ) );
		}
		if ( $enrol ) {
			self::button( $url, 'email_back', __( 'Use an authenticator app instead', 'alastor' ), self::honest() );
		} else {
			echo '<p id="nav">' . esc_html__( 'No access to your mailbox and no codes left? Ask another administrator to reset your two-step login.', 'alastor' ) . '</p>';
		}
	}

	/** Under the QR code at sign-in, for a role that needs two-step login. */
	public static function alternative( \WP_User $user ): void {
		if ( EmailStep::offered( $user ) ) {
			self::button( esc_url( site_url( 'wp-login.php?action=alastor_2fa', 'login_post' ) ), 'email_use', __( 'Get a code by email instead', 'alastor' ), __( 'No app at hand?', 'alastor' ) . ' ' . self::honest() );
		}
	}

	private static function sent_text( \WP_User $user ): string {
		/* translators: %s: shortened email address. */
		return sprintf( __( 'We sent a code of eight digits to %s. It works for 10 minutes.', 'alastor' ), EmailStep::mask( $user->user_email ) );
	}

	private static function button( string $url, string $do, string $label, string $text ): void {
		echo '<form method="post" class="al-form" action="' . $url . '"><input type="hidden" name="alastor_do" value="' . esc_attr( $do ) . '"><p>' . esc_html( $text ) . '</p><p class="submit"><button class="button button-large">' . esc_html( $label ) . '</button></p></form>'; // phpcs:ignore -- $url is escaped by the callers.
	}

	/* ---- For a signed-in user, on the setup page ---- */

	private static function key( int $user_id ): string {
		return 'alastor_2fa_mail_' . $user_id . '_' . substr( hash( 'sha256', wp_get_session_token() ), 0, 20 );
	}

	/** With the email address in it: a code that arrived at an earlier address says nothing about the present one. */
	private static function bind( string $key, array $state, \WP_User $user ): string {
		return $key . '|' . ( $state['id'] ?? '' ) . '|' . $user->user_email;
	}

	/**
	 * Answers the forms of this part. The nonce was checked.
	 *
	 * @param callable $confirm fn(): true|\WP_Error, compares the password.
	 * @return array|\WP_Error|null Recovery codes when it was switched on.
	 */
	public static function setup_post( string $do, \WP_User $user, callable $confirm ): array|\WP_Error|null {
		$key   = self::key( $user->ID );
		$state = get_transient( $key );
		$state = is_array( $state ) ? $state : [];
		if ( ! EmailStep::offered( $user ) || TwoFactor::active( $user->ID ) ) {
			return new \WP_Error( 'alastor_email', __( 'The code by email is not available for this account.', 'alastor' ) );
		}
		if ( 'email_send' === $do ) {
			$state = ( $state['code_until'] ?? 0 ) > time() ? $state : [];
			$right = $state ? true : $confirm(); // The password was given for the first code, some minutes ago.
			if ( is_wp_error( $right ) ) {
				return $right;
			}
			$state += [ 'id' => bin2hex( random_bytes( 8 ) ) ];
			$state  = EmailStep::send( $user, $state, self::bind( $key, $state, $user ) );
			if ( $state['sent'] ) {
				set_transient( $key, $state, 2 * EmailStep::LIFE );
			}
			return '' !== $state['problem'] ? new \WP_Error( 'alastor_mail', EmailStep::problem( $state['problem'] ) ) : null;
		}
		$result = EmailStep::enable( $user, $state + [ 'code' => '', 'code_until' => 0 ], self::bind( $key, $state, $user ), sanitize_text_field( (string) wp_unslash( $_POST['alastor_code'] ?? '' ) ) ); // phpcs:ignore
		if ( is_array( $result ) ) {
			delete_transient( $key );
		} else {
			Guard::count( $user->user_login, 'alastor_code', 'form' );
		}
		return $result;
	}

	/** Below the setup of the app. $form opens a form with the nonce in it. */
	public static function setup_form( string $form, \WP_User $user ): void {
		if ( ! EmailStep::offered( $user ) || TwoFactor::active( $user->ID ) ) {
			return;
		}
		$state = get_transient( self::key( $user->ID ) );
		$sent  = is_array( $state ) && '' !== $state['code'] && $state['code_until'] > time();
		echo $form . '<h2>' . esc_html__( 'No app? A code by email', 'alastor' ) . '</h2>'; // phpcs:ignore
		if ( $sent ) {
			echo '<input type="hidden" name="alastor_do" value="email_enable"><p>' . esc_html( self::sent_text( $user ) ) . '</p>';
			Screens::code_field( __( 'Code from the email', 'alastor' ), '', 12, 'alastor-mail-code' );
			echo '<p class="submit"><button class="button button-primary button-large">' . esc_html__( 'Turn on the code by email', 'alastor' ) . '</button></p></form>';
			if ( $state['sent'] < EmailStep::SENDS ) {
				echo $form . '<input type="hidden" name="alastor_do" value="email_send"><p>' . esc_html__( 'The email can take a minute. Look under spam too.', 'alastor' ) . '</p><p class="submit"><button class="button button-large">' . esc_html__( 'Send a new code', 'alastor' ) . '</button></p></form>'; // phpcs:ignore
			}
			return;
		}
		echo '<input type="hidden" name="alastor_do" value="email_send"><p>' . esc_html( self::honest() ) . '</p>';
		Screens::password_field( 'alastor-pass-mail' );
		echo '<p class="submit"><button class="button button-large">' . esc_html__( 'Send me a code', 'alastor' ) . '</button></p></form>';
	}
}
