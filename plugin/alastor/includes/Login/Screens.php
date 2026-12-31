<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Login;

use Alastor\Core\Crypto;
use Alastor\Core\Host;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Pages on wp-login.php: the second step, and setting up two-step login. They
 * work without JavaScript.
 */
final class Screens {

	private const COOKIE = 'alastor_second_step';
	private const TTL    = 10 * MINUTE_IN_SECONDS;

	public static function hooks(): void {
		add_action( 'login_form_alastor_2fa', [ self::class, 'challenge' ] );
		add_action( 'login_form_alastor_2fa_setup', [ self::class, 'setup' ] );
	}

	public static function setup_url(): string {
		return site_url( 'wp-login.php?action=alastor_2fa_setup', 'login' );
	}

	/** The password was right. Keeps that for ten minutes and goes to the second step; nobody is signed in yet. */
	public static function begin( \WP_User $user, string $step ): never {
		$token = bin2hex( random_bytes( 32 ) );
		$to    = (string) wp_unslash( $_REQUEST['redirect_to'] ?? '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- This is the login itself: the password and the token of this login are the proof. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$from  = (string) wp_get_referer();
		$data  = [
			'user'     => $user->ID,
			'pass'     => self::mark( $user ),
			'step'     => $step,
			'remember' => ! empty( $_POST['rememberme'] ), // phpcs:ignore WordPress.Security.NonceVerification.Missing -- This is the login itself: the password and the token of this login are the proof.
			'redirect' => '' !== $to ? $to : ( 'wp-login.php' !== ( $GLOBALS['pagenow'] ?? '' ) ? $from : '' ),
			'interim'  => isset( $_REQUEST['interim-login'] ), // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- This is the login itself: the password and the token of this login are the proof.
			'secret'   => 'enrol' === $step ? Crypto::encrypt( Totp::secret() ) : '',
			'until'    => time() + self::TTL,
		];
		$data  = 'email' === $step ? EmailStep::send( $user, $data, self::key( $token ) ) : $data;
		set_transient( self::key( $token ), $data, self::TTL );
		self::cookie( $token, time() + self::TTL );
		nocache_headers();
		Host::no_cache();
		wp_safe_redirect( site_url( 'wp-login.php?action=alastor_2fa', 'login_post' ) );
		exit;
	}

	public static function challenge(): void {
		$token = (string) ( $_COOKIE[ self::COOKIE ] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$data  = preg_match( '/^[0-9a-f]{64}$/', $token ) ? get_transient( self::key( $token ) ) : false;
		$user  = is_array( $data ) && $data['until'] > time() ? get_userdata( $data['user'] ) : false;
		if ( ! $user || ! hash_equals( $data['pass'], self::mark( $user ) ) ) {
			self::over( $token, __( 'This sign-in took too long. Enter your password again.', 'alastor' ) );
		}
		// The second step was set up, changed or reset elsewhere since the password was entered.
		if ( ( str_ends_with( $data['step'], 'enrol' ) ? '' : $data['step'] ) !== TwoFactor::kind( $user->ID ) ) {
			self::over( $token, __( 'Two-step login of this account has changed. Enter your password again.', 'alastor' ) );
		}
		$errors = new \WP_Error();
		if ( 'POST' === ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			$code = sanitize_text_field( (string) wp_unslash( $_POST['alastor_code'] ?? '' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- This is the login itself: the password and the token of this login are the proof.
			$do   = sanitize_key( (string) ( $_POST['alastor_do'] ?? '' ) ); // phpcs:ignore
			$wait = Guard::blocked( \Alastor\Core\Ip::client() );
			if ( $wait ) {
				$errors->add( 'alastor_wait', Guard::wait_text( $wait['until'] ) );
			} elseif ( '' !== $do ) {
				$last          = $data['sent_at'] ?? 0;
				$data          = EmailScreens::change( $do, $user, $data, self::key( $token ) );
				$data['until'] = ( $data['sent_at'] ?? 0 ) !== $last ? time() + self::TTL : $data['until']; // A new code gets its full time, at most three times.
				set_transient( self::key( $token ), $data, max( 1, $data['until'] - time() ) );
				self::cookie( $token, $data['until'] );
			} else {
				$result = match ( $data['step'] ) {
					'enrol'       => TwoFactor::enable( $user->ID, (string) Crypto::decrypt( $data['secret'] ), $code ),
					'email'       => EmailStep::check( $user, $data, self::key( $token ), $code ),
					'email_enrol' => EmailStep::enable( $user, $data, self::key( $token ), $code ),
					default       => TwoFactor::verify( $user->ID, $code ),
				};
				if ( ! is_wp_error( $result ) ) {
					self::finish( $token, $user, $data, $result );
				}
				$errors = $result;
				Guard::count( $user->user_login, 'alastor_code', 'form' );
				$tries = Store::fail( 'try', substr( self::key( $token ), -40 ), [ 'limit' => 6, 'window' => self::TTL, 'lock' => self::TTL ] );
				if ( $tries['new_lock'] || $tries['locked_until'] > time() ) {
					self::over( $token, __( 'Too many wrong codes. Enter your password again.', 'alastor' ) );
				}
			}
		}
		if ( 'enrol' === $data['step'] ) {
			self::head( __( 'Set up two-step login', 'alastor' ), $errors );
			echo '<form method="post" id="loginform" action="' . esc_url( site_url( 'wp-login.php?action=alastor_2fa', 'login_post' ) ) . '"><p>' . esc_html__( 'Your role on this site needs two-step login. Set it up now to continue.', 'alastor' ) . '</p>';
			self::enrol_fields( (string) Crypto::decrypt( $data['secret'] ), $user );
			echo '<p class="submit"><button class="button button-primary button-large">' . esc_html__( 'Turn on and sign in', 'alastor' ) . '</button></p></form>';
			EmailScreens::alternative( $user );
			self::foot();
		}
		$days  = (int) Settings::get( 'login.trust_days' );
		/* translators: %d: number of days. */
		$trust = $days > 0 ? '<p class="forgetmenot"><label><input type="checkbox" name="alastor_trust" value="1"> ' . esc_html( sprintf( _n( 'Do not ask on this device for %d day', 'Do not ask on this device for %d days', $days, 'alastor' ), $days ) ) . '</label></p>' : '';
		if ( 'verify' !== $data['step'] ) {
			EmailScreens::challenge( $user, $data, $errors, $trust );
			self::foot();
		}
		self::head( __( 'Two-step login', 'alastor' ), $errors );
		echo '<form method="post" id="loginform" action="' . esc_url( site_url( 'wp-login.php?action=alastor_2fa', 'login_post' ) ) . '">';
		self::code_field( __( 'Code from your authenticator app', 'alastor' ), __( 'Or one of your recovery codes.', 'alastor' ), 25 );
		echo $trust . '<p class="submit"><button class="button button-primary button-large">' . esc_html__( 'Sign in', 'alastor' ) . '</button></p></form>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $trust is escaped where it is built, a few lines above.
		echo '<p id="nav">' . esc_html__( 'Lost your phone and your codes? Ask another administrator to reset your two-step login.', 'alastor' ) . '</p>';
		self::foot();
	}

	/** Signs the user in after the second step. */
	private static function finish( string $token, \WP_User $user, array $data, string|array $result ): never {
		// Only the request that removes the row may go on.
		if ( ! delete_transient( self::key( $token ) ) ) {
			self::over( '', __( 'This sign-in was completed already.', 'alastor' ) );
		}
		self::cookie( '', time() - DAY_IN_SECONDS );
		Devices::$trust = ! empty( $_POST['alastor_trust'] ) && (int) Settings::get( 'login.trust_days' ) > 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- This is the login itself: the password and the token of this login are the proof.
		Guard::$method  = is_array( $result ) ? 'enrolled' : $result;
		wp_set_auth_cookie( $user->ID, $data['remember'] );
		wp_set_current_user( $user->ID );
		do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- A name of WordPress itself, used the way WordPress does.

		$ask = $data['redirect'];
		$to  = (string) apply_filters( 'login_redirect', '' !== $ask ? $ask : admin_url(), $ask, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- A name of WordPress itself, used the way WordPress does.
		if ( is_array( $result ) ) {
			self::codes_page( $result, $to );
		}
		if ( $data['interim'] ) {
			$GLOBALS['interim_login'] = 'success'; // phpcs:ignore -- WordPress closes its sign-in window when it sees this.
			login_header( '', '<p class="message">' . esc_html__( 'You are signed in.', 'alastor' ) . '</p>' );
			echo '</div></body></html>';
			exit;
		}
		wp_safe_redirect( '' !== $to ? $to : admin_url() );
		exit;
	}

	/** For a signed-in user: turn on, new recovery codes, turn off. */
	public static function setup(): void {
		if ( ! is_user_logged_in() ) {
			auth_redirect();
		}
		nocache_headers();
		$user   = wp_get_current_user();
		$app    = TwoFactor::enabled( $user->ID );
		$on     = TwoFactor::active( $user->ID );
		$move   = $on && ! $app && isset( $_GET['app'] ); // phpcs:ignore -- from the code by email to the app.
		$key    = 'alastor_2fa_new_' . $user->ID . '_' . substr( hash( 'sha256', wp_get_session_token() ), 0, 20 );
		$errors = new \WP_Error();
		if ( 'POST' === ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			$do = sanitize_key( (string) ( $_POST['alastor_do'] ?? '' ) ); // phpcs:ignore
			if ( ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ?? '' ) ), 'alastor_2fa_setup' ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
				$errors->add( 'nonce', __( 'This page was open too long. Try again.', 'alastor' ) );
			} elseif ( str_starts_with( $do, 'email_' ) ) {
				$result = EmailScreens::setup_post( $do, $user, static fn() => Guard::confirm_password( $user, (string) wp_unslash( $_POST['alastor_pass'] ?? '' ) ) ); // phpcs:ignore
				if ( is_array( $result ) ) {
					self::codes_page( $result, get_edit_profile_url() . '#alastor-login' );
				}
				$errors = $result ?? $errors;
			} else {
				$check = Guard::confirm_password( $user, (string) wp_unslash( $_POST['alastor_pass'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
				if ( is_wp_error( $check ) ) {
					$errors = $check;
				} elseif ( 'enable' === $do && ! $app ) {
					$secret = Crypto::decrypt( (string) get_transient( $key ) );
					$result = null === $secret ? new \WP_Error( 'alastor_code', __( 'The setup took too long. Scan the new QR code below.', 'alastor' ) ) : TwoFactor::enable( $user->ID, $secret, sanitize_text_field( (string) wp_unslash( $_POST['alastor_code'] ?? '' ) ) ); // phpcs:ignore
					if ( is_array( $result ) ) {
						delete_transient( $key );
						self::codes_page( $result, get_edit_profile_url() . '#alastor-login' );
					}
					$errors = $result;
				} elseif ( 'codes' === $do && $on ) {
					self::codes_page( TwoFactor::new_codes( $user->ID ), get_edit_profile_url() . '#alastor-login' );
				} elseif ( 'off' === $do && $on ) {
					if ( TwoFactor::required( $user ) ) {
						$errors->add( 'required', __( 'Your role needs two-step login, so it stays on. An administrator can reset it.', 'alastor' ) );
					} else {
						TwoFactor::disable( $user->ID, 'own profile' );
						wp_safe_redirect( get_edit_profile_url() . '#alastor-login' );
						exit;
					}
				}
			}
		}
		$form = '<form method="post" class="al-form" action="' . esc_url( site_url( 'wp-login.php?action=alastor_2fa_setup' . ( $move ? '&app=1' : '' ), 'login_post' ) ) . '">' . wp_nonce_field( 'alastor_2fa_setup', '_wpnonce', false, false );
		if ( ! $on || $move ) {
			$secret = Crypto::decrypt( (string) get_transient( $key ) );
			if ( null === $secret ) {
				$secret = Totp::secret();
				set_transient( $key, Crypto::encrypt( $secret ), 30 * MINUTE_IN_SECONDS );
			}
			self::head( __( 'Set up two-step login', 'alastor' ), $errors );
			echo $form . '<input type="hidden" name="alastor_do" value="enable"><p>' . esc_html__( 'After your password, the site will ask for a code that changes every 30 seconds. An authenticator app on your phone shows it.', 'alastor' ) . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $form is built above from escaped text, the rest is escaped here.
			self::enrol_fields( $secret, $user );
			self::password_field( 'alastor-pass' );
			echo '<p class="submit"><button class="button button-primary button-large">' . esc_html__( 'Turn on', 'alastor' ) . '</button></p></form>';
			EmailScreens::setup_form( $form, $user );
		} else {
			$left = TwoFactor::codes_left( $user->ID );
			self::head( __( 'Two-step login', 'alastor' ), $errors );
			if ( ! $app ) {
				echo '<div class="al-card"><h2>' . esc_html__( 'You get a code by email', 'alastor' ) . '</h2><p>' . esc_html( EmailScreens::honest() ) . '</p><p><a class="button button-primary button-large" href="' . esc_url( self::setup_url() . '&app=1' ) . '">' . esc_html__( 'Change to an authenticator app', 'alastor' ) . '</a></p></div>';
			}
			/* translators: %d: number of codes. */
			echo $form . '<input type="hidden" name="alastor_do" value="codes"><h2>' . esc_html__( 'Recovery codes', 'alastor' ) . '</h2><p>' . esc_html( sprintf( _n( 'You have %d unused code. New codes replace all earlier ones.', 'You have %d unused codes. New codes replace all earlier ones.', $left, 'alastor' ), $left ) ) . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $form is built above from escaped text, the rest is escaped here.
			self::password_field( 'alastor-pass' );
			echo '<p class="submit"><button class="button button-primary button-large">' . esc_html__( 'Create new codes', 'alastor' ) . '</button></p></form>';
			if ( ! TwoFactor::required( $user ) ) {
				echo $form . '<input type="hidden" name="alastor_do" value="off"><h2>' . esc_html__( 'Turn off', 'alastor' ) . '</h2><p>' . esc_html__( 'Your account will need only the password. Do this too before you move to a new phone, then set it up again.', 'alastor' ) . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $form is built above from escaped text, the rest is escaped here.
				self::password_field( 'alastor-pass-off' );
				echo '<p class="submit"><button class="button button-large">' . esc_html__( 'Turn off two-step login', 'alastor' ) . '</button></p></form>';
			}
		}
		echo '<p id="nav"><a href="' . esc_url( ! $on && TwoFactor::required( $user ) && TwoFactor::due( $user ) <= time() ? wp_logout_url() : get_edit_profile_url() ) . '">' . esc_html( ! $on && TwoFactor::required( $user ) && TwoFactor::due( $user ) <= time() ? __( 'Sign out', 'alastor' ) : __( 'Back to your profile', 'alastor' ) ) . '</a></p>';
		self::foot();
	}

	public static function head( string $title, ?\WP_Error $errors = null ): void {
		add_action( 'login_head', static function (): void {
			echo '<meta name="robots" content="noindex">';
		} );
		add_action( 'login_enqueue_scripts', static function (): void {
			wp_add_inline_style( 'login', '#login{width:min(360px,100% - 32px)}.login form,.al-card{margin-top:20px;padding:24px;background:#fff;border:1px solid #c3c4c7}.login form.al-form{overflow:visible}.al-card h2,.login form h2{font-size:18px;line-height:1.35;margin:0 0 8px}.al-card p,#login form.al-form p:not(.submit),.login #loginform>p{margin-bottom:14px}.al-qr{display:block;width:216px;max-width:100%;margin:4px auto 14px}.al-key{font:15px/1.6 Consolas,Menlo,monospace;overflow-wrap:anywhere;background:#f6f7f7;padding:8px 10px;margin-bottom:14px}.al-codes{list-style:none;margin:0 0 16px;padding:12px;background:#f6f7f7;font:15px/1.9 Consolas,Menlo,monospace;text-align:center}.login form .al-hint{color:#50575e;font-size:13px;margin:-8px 0 14px}.login form .submit{clear:both;margin:0}.login form .forgetmenot{float:none}.login form .submit .button{float:none;width:100%}.login form ol{margin:0 0 14px 18px}.login form li{margin-bottom:6px}' );
		} );
		login_header( $title, '', $errors && $errors->has_errors() ? $errors : null );
	}

	private static function foot(): never {
		login_footer();
		exit;
	}

	private static function enrol_fields( string $secret, \WP_User $user ): void {
		$uri = Totp::uri( $secret, wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES ), $user->user_login );
		echo '<ol><li>' . esc_html__( 'Install an authenticator app if you have none.', 'alastor' ) . '</li><li>' . esc_html__( 'Scan this QR code with it.', 'alastor' ) . '</li><li>' . esc_html__( 'Enter the six digits it shows.', 'alastor' ) . '</li></ol>';
		echo '<div class="al-qr">' . Qr::svg( $uri, __( 'QR code for your authenticator app', 'alastor' ) ) . '</div>'; // phpcs:ignore -- built from numbers; the label is escaped.
		echo '<p>' . esc_html__( 'If you cannot scan it, type this key into the app:', 'alastor' ) . '</p><div class="al-key">' . esc_html( implode( ' ', str_split( $secret, 4 ) ) ) . '</div>';
		self::code_field( __( 'Six digits from the app', 'alastor' ), '', 8 );
	}

	public static function code_field( string $label, string $hint, int $max, string $id = 'alastor-code' ): void {
		echo '<p><label for="' . esc_attr( $id ) . '">' . esc_html( $label ) . '</label><input type="text" name="alastor_code" id="' . esc_attr( $id ) . '" class="input" size="20" maxlength="' . (int) $max . '" autocomplete="one-time-code" autocapitalize="off" autocorrect="off" spellcheck="false" required autofocus' . ( '' !== $hint ? ' aria-describedby="alastor-hint"' : ' inputmode="numeric"' ) . '></p>';
		if ( '' !== $hint ) {
			echo '<p class="al-hint" id="alastor-hint">' . esc_html( $hint ) . '</p>';
		}
	}

	public static function password_field( string $id ): void {
		echo '<p><label for="' . esc_attr( $id ) . '">' . esc_html__( 'Your current password', 'alastor' ) . '</label><input type="password" name="alastor_pass" id="' . esc_attr( $id ) . '" class="input" size="20" autocomplete="current-password" required></p>';
	}

	/** Shows the recovery codes once. */
	private static function codes_page( array $codes, string $to ): never {
		nocache_headers();
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		/* translators: %s: site host. */
		$text = sprintf( __( 'Recovery codes for %s. Each one works once.', 'alastor' ), $host ) . "\r\n\r\n" . implode( "\r\n", $codes ) . "\r\n";
		self::head( __( 'Recovery codes', 'alastor' ) );
		echo '<div class="al-card"><h2>' . esc_html__( 'Save your recovery codes', 'alastor' ) . '</h2><p>' . esc_html__( 'Two-step login is on. If you lose your phone, each of these codes lets you in once. They are not shown again.', 'alastor' ) . '</p><ul class="al-codes">';
		foreach ( $codes as $code ) {
			echo '<li>' . esc_html( $code ) . '</li>';
		}
		echo '</ul><p><a class="button button-large" download="' . esc_attr( 'recovery-codes-' . sanitize_file_name( $host ) . '.txt' ) . '" href="' . esc_attr( 'data:text/plain;charset=utf-8,' . rawurlencode( $text ) ) . '">' . esc_html__( 'Download', 'alastor' ) . '</a> <a class="button button-primary button-large" href="' . esc_url( wp_validate_redirect( $to, admin_url() ) ) . '">' . esc_html__( 'I saved them', 'alastor' ) . '</a></p></div>';
		self::foot();
	}

	/** Ends an unfinished sign-in and shows why. */
	private static function over( string $token, string $why ): never {
		if ( '' !== $token ) {
			delete_transient( self::key( $token ) );
		}
		self::cookie( '', time() - DAY_IN_SECONDS );
		self::head( __( 'Two-step login', 'alastor' ), new \WP_Error( 'alastor_over', $why ) );
		echo '<div class="al-card"><a class="button button-primary button-large" href="' . esc_url( wp_login_url() ) . '">' . esc_html__( 'Back to sign-in', 'alastor' ) . '</a></div>';
		self::foot();
	}

	private static function key( string $token ): string {
		return 'alastor_2fa_' . hash( 'sha256', $token );
	}

	/** Changes with the password and the email address, so an open second step ends when one of them is changed. */
	private static function mark( \WP_User $user ): string {
		return Crypto::hmac( $user->ID . '|' . $user->user_pass . '|' . $user->user_email, 'second-step' );
	}

	private static function cookie( string $value, int $expires ): void {
		if ( ! headers_sent() ) {
			setcookie( self::COOKIE, $value, [ 'expires' => $expires, 'path' => COOKIEPATH ?: '/', 'secure' => is_ssl(), 'httponly' => true, 'samesite' => 'Lax' ] );
		}
	}
}
