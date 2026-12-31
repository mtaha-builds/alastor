<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SessionGuard;

use Alastor\Core\Audit;
use Alastor\Core\Crypto;
use Alastor\Core\Findings;
use Alastor\Core\Ip;
use Alastor\Core\Plugin;
use Alastor\Core\Recovery;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Watches every request that uses a login cookie. When a session suddenly looks
 * different it is paused until its user confirms the password or second step.
 * Requests with an application password have no session and are never touched.
 * When something goes wrong in here, the request goes on.
 */
final class Guard {

	/** Wrong answers after which the session ends and the user signs in again. */
	public const TRIES = 5;

	/** Proves that a request comes from this site itself, such as the check after editing a theme file. */
	private const OWN = 'X-Alastor-Own';

	/** The login cookie that was set in this request: user, token, ends. */
	private static ?array $fresh = null;
	/** What the next session row takes over from the one it replaces. */
	private static ?array $carry = null;
	/** WordPress is signing a user in again with nothing but the login cookie. */
	private static bool $by_cookie = false;

	public static function hooks(): void {
		add_action( 'init', [ self::class, 'on_request' ], -1000 );
		add_action( 'set_logged_in_cookie', [ self::class, 'on_cookie' ], 10, 6 );
		add_action( 'wp_login', [ self::class, 'on_sign_in' ], 20, 2 );
		add_filter( 'authenticate', [ self::class, 'on_authenticate' ], PHP_INT_MAX, 3 );
		add_action( 'clear_auth_cookie', [ self::class, 'on_sign_out' ] );
		add_filter( 'http_request_args', [ self::class, 'sign_own' ], 10, 2 );
		add_action( 'alastor_unlock', static fn( array $c ) => Store::release( (int) ( $c['user_id'] ?? 0 ), empty( $c['all'] ) ? (string) ( $c['ip'] ?? '' ) : '' ) );
		add_action( 'deleted_user', static fn( $id ) => Store::delete_user( (int) $id ) );
		add_action( 'login_form_' . Answer::ACTION, [ Answer::class, 'login_page' ] );
	}

	/** off, watch or enforce. */
	public static function mode(): string {
		return Plugin::disabled() ? 'off' : (string) Settings::get( 'session_guard.mode', 'watch' );
	}

	/** True while sessions are watched or actions need a confirmation. */
	private static function active(): bool {
		return 'off' !== self::mode() || 'off' !== Actions::mode();
	}

	/** True when the owner wants the sessions of this user to be watched. */
	public static function covers( \WP_User $user ): bool {
		return match ( Settings::get( 'session_guard.who', 'staff' ) ) {
			'all'    => true,
			'admins' => user_can( $user, 'manage_options' ) || user_can( $user, Plugin::CAP ),
			default  => user_can( $user, 'edit_posts' ) || user_can( $user, 'manage_options' ) || user_can( $user, 'manage_woocommerce' ),
		};
	}

	/**
	 * The user and session behind the login cookie of this request, or null: visitors, programs with
	 * an application password, cron and the command line.
	 *
	 * @return array{user:\WP_User,token:string,id:string,ends:int}|null
	 */
	public static function current(): ?array {
		if ( wp_doing_cron() || did_action( 'application_password_did_authenticate' ) || ! function_exists( 'wp_get_current_user' ) ) {
			return null;
		}
		$user = wp_get_current_user();
		// WordPress has two login cookies and accepts either one alone, the one of the dashboard first.
		foreach ( $user->ID ? [ '', 'logged_in' ] : [] as $scheme ) {
			$cookie = wp_parse_auth_cookie( '', $scheme );
			if ( ! $cookie || '' === $cookie['token'] || (int) wp_validate_auth_cookie( '', $scheme ) !== $user->ID ) {
				continue;
			}
			$session = \WP_Session_Tokens::get_instance( $user->ID )->get( $cookie['token'] );
			if ( is_array( $session ) ) {
				return [ 'user' => $user, 'token' => $cookie['token'], 'id' => Store::id( $user->ID, $cookie['token'] ), 'ends' => (int) $session['expiration'] ];
			}
		}
		return null;
	}

	/** Every request, before other plugins start to answer. */
	public static function on_request(): void {
		if ( ! self::active() || wp_installing() ) {
			return;
		}
		$kind = self::kind();
		// Without a nonce WordPress answers a REST request as if a visitor had sent it.
		if ( 'rest' === $kind && empty( $_SERVER['HTTP_X_WP_NONCE'] ) && empty( $_REQUEST['_wpnonce'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
			$kind = 'front';
		}
		$at = Plugin::guard( 'session guard', static fn() => self::current(), null );
		if ( ! $at || ! self::covers( $at['user'] ) || self::is_own() ) {
			return;
		}
		$paused = 'off' !== self::mode() && Plugin::guard( 'session guard', static fn() => 'ask' === self::judge( $at, Signals::now(), time() )['state'], false );
		if ( 'login' === $kind ) {
			return; // Signing in, signing out and confirming always work.
		}
		if ( $paused && ! Recovery::bypass() ) {
			Answer::paused( $kind );
			return;
		}
		if ( isset( $_POST[ Answer::FIELD ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
			Answer::take( $at );
		}
	}

	/**
	 * Compares the request with its session and records what is unusual.
	 *
	 * @return array{state:string,score:int,reasons:array} State "ask" means that the user has to confirm first.
	 */
	public static function judge( array $at, array $now, int $time ): array {
		$ok      = [ 'state' => 'ok', 'score' => 0, 'reasons' => [] ];
		$enforce = 'enforce' === self::mode();
		$row     = Store::get( $at['id'] );
		if ( ! $row ) {
			// A session from before the guard was switched on. How it looks now is the start.
			$now['mark'] = Signals::give_mark() ?: $now['mark'];
			Store::bind( $at['id'], $at['user']->ID, $now, $at['ends'] );
			return $ok;
		}
		if ( $enforce && $row['paused_at'] ) {
			return [ 'state' => 'ask', 'score' => $row['score'], 'reasons' => $row['reasons'] ];
		}
		if ( $row['print'] === $now['print'] && $row['seen_at'] > $time - MINUTE_IN_SECONDS ) {
			return $ok; // Exactly like the request before.
		}
		$state   = $enforce ? Store::without_trials( $row['state'] ) : $row['state'];
		$verdict = Score::of( $state, $now, $time );
		$limit   = Score::LIMITS[ Settings::get( 'session_guard.level', 'balanced' ) ] ?? Score::LIMITS['balanced'];
		$new     = [ 'print' => $now['print'], 'ip' => Ip::client(), 'seen_at' => $time, 'expires_at' => $at['ends'] ];
		if ( '' !== $state['mark'] && hash_equals( $state['mark'], $now['mark'] ) ) {
			$state['mark_seen'] = true;
		}
		if ( $verdict['score'] < $limit ) {
			$codes = array_column( $verdict['reasons'], 'code' );
			if ( ! array_intersect( $codes, [ 'browser', 'system', 'brand', 'hint', 'hints', 'older', 'mark' ] ) ) {
				$state = Store::browser( $state, $now['browser'] ); // An update of the browser.
			}
			$state['mark'] = $state['mark'] ?: ( Signals::give_mark() ?: $now['mark'] );
			Store::update( $at['id'], [ 'state' => Store::visit( $state, $now['place'], $time ) ] + $new );
			if ( $verdict['score'] >= 25 && $row['print'] !== $now['print'] ) {
				Store::log( $at['id'], $at['user'], 'noted', $now, $verdict['score'], $verdict['reasons'] );
			}
			return [ 'state' => 'ok' ] + $verdict;
		}
		if ( ! $enforce ) {
			// As if the user had confirmed, so that the record shows how often ALASTOR would really have asked.
			Store::update( $at['id'], [ 'state' => Store::accept( $state, $now, $time, true ) ] + $new );
			Store::log( $at['id'], $at['user'], 'would_ask', $now, $verdict['score'], $verdict['reasons'] );
			return [ 'state' => 'ok' ] + $verdict;
		}
		$state            = Store::visit( $state, $now['place'], $time );
		$state['pending'] = [ 'browser' => $now['browser'], 'place' => $now['place'], 'mark' => $now['mark'] ];
		Store::update( $at['id'], [ 'state' => $state, 'paused_at' => $time, 'score' => $verdict['score'], 'reasons' => $verdict['reasons'], 'fails' => 0 ] + $new );
		Store::log( $at['id'], $at['user'], 'asked', $now, $verdict['score'], $verdict['reasons'] );
		Audit::log( 'session.paused', $at['user']->user_login, 'blocked', [ 'user_id' => $at['user']->ID, 'score' => $verdict['score'], 'reasons' => array_column( $verdict['reasons'], 'code' ) ], 'warning' );
		self::report( $at['user'], $verdict, $now );
		return [ 'state' => 'ask' ] + $verdict;
	}

	/**
	 * The user has just confirmed. A paused session gets a new cookie, so a copy of the old one is
	 * worthless from now on. Other sessions of the user stay as they are.
	 */
	public static function confirmed( array $at, string $what = '' ): void {
		$now    = Signals::now();
		$time   = time();
		$row    = Store::get( $at['id'] ) ?? Store::bind( $at['id'], $at['user']->ID, $now, $at['ends'] );
		$paused = $row['paused_at'] > 0;
		$new    = [ 'state' => Store::accept( Store::without_trials( $row['state'] ), $now, $time ), 'print' => $now['print'], 'ip' => Ip::client(), 'paused_at' => 0, 'score' => 0, 'reasons' => [], 'fails' => 0, 'confirmed_at' => $time, 'seen_at' => $time ];
		if ( $paused ) {
			$now['mark']              = Signals::give_mark() ?: $now['mark'];
			$new['state']['mark']      = $now['mark'];
			$new['state']['mark_seen'] = false;
			$store       = \WP_Session_Tokens::get_instance( $at['user']->ID );
			$session     = (array) $store->get( $at['token'] );
			self::$carry = [ 'created_at' => $row['created_at'] ] + $new;
			try {
				// WordPress keeps a session for two days, or longer with "Remember me".
				wp_set_auth_cookie( $at['user']->ID, (int) ( $session['expiration'] ?? 0 ) - (int) ( $session['login'] ?? 0 ) > 2 * DAY_IN_SECONDS + HOUR_IN_SECONDS );
			} finally {
				self::$carry = null;
			}
			$store->destroy( $at['token'] );
			Store::delete( $at['id'] );
			self::settled( $at['user'], __( 'The user confirmed the session. It has a new cookie; the old one no longer works.', 'alastor' ) );
		} else {
			Store::update( $at['id'], $new );
		}
		Store::log( $paused && self::$fresh ? Store::id( $at['user']->ID, self::$fresh['token'] ) : $at['id'], $at['user'], 'confirmed', $now, 0, [], $what );
		Audit::log( 'session.confirmed', $at['user']->user_login, 'success', [ 'user_id' => $at['user']->ID, 'for' => '' !== $what ? $what : ( $paused ? 'pause' : 'request' ) ], 'notice' );
	}

	/** Counts a wrong answer. True when that ended the session. */
	public static function wrong( array $at, string $what = '' ): bool {
		Store::get( $at['id'] ) || Store::bind( $at['id'], $at['user']->ID, Signals::now(), $at['ends'] );
		$n = Store::fail( $at['id'] );
		Store::log( $at['id'], $at['user'], 'wrong', Signals::now(), 0, [], $what );
		if ( $n < self::TRIES ) {
			return false;
		}
		\WP_Session_Tokens::get_instance( $at['user']->ID )->destroy( $at['token'] );
		Store::delete( $at['id'] );
		Store::log( $at['id'], $at['user'], 'ended', Signals::now(), 0, [], $what );
		Audit::log( 'session.ended', $at['user']->user_login, 'blocked', [ 'user_id' => $at['user']->ID, 'why' => 'wrong answers', 'sessions' => 1 ], 'warning' );
		return true;
	}

	/** A login cookie is set: at sign-in, after a change of the own password, or for a new cookie after a confirmation. */
	public static function on_cookie( $cookie, $expire, $ends, $user_id, $scheme, $token ): void {
		self::$fresh = [ 'user' => (int) $user_id, 'token' => (string) $token, 'ends' => (int) $ends ];
		$user        = get_userdata( (int) $user_id );
		if ( ! self::active() || ! $user || ! self::covers( $user ) ) {
			return;
		}
		Plugin::guard( 'session guard', static function () use ( $user, $token, $ends ): void {
			$now  = Signals::now();
			$keep = self::$carry ?? [];
			$old  = ! $keep && get_current_user_id() === $user->ID ? self::current() : null;
			$row  = $old ? Store::get( $old['id'] ) : null;
			if ( $row ) { // The same browser goes on with another cookie, and so does a pause.
				$keep = array_diff_key( $row, [ 'id' => 1, 'user_id' => 1, 'expires_at' => 1 ] );
			}
			$now['mark'] = Signals::give_mark() ?: $now['mark'];
			Store::bind( Store::id( $user->ID, (string) $token ), $user->ID, $now, (int) $ends, $keep );
		}, null );
	}

	/**
	 * wp-login.php gives everybody with a valid cookie a new session, without a password. That must not
	 * end a pause, so a paused session gets the login form.
	 */
	public static function on_authenticate( $user, $name = '', $password = '' ) {
		self::$by_cookie = $user instanceof \WP_User && empty( $name ) && empty( $password ); // As in wp_authenticate_cookie(), where "0" is empty too.
		if ( ! self::$by_cookie || 'enforce' !== self::mode() || Recovery::bypass() ) {
			return $user;
		}
		$paused = Plugin::guard( 'session guard', static function () use ( $user ): bool {
			$at = self::current();
			return $at && $at['user']->ID === $user->ID && ( Store::get( $at['id'] )['paused_at'] ?? 0 ) > 0;
		}, false );
		return $paused ? new \WP_Error( 'alastor_session_paused', __( 'Your session is paused, because it suddenly looks different. Sign in to go on.', 'alastor' ) ) : $user;
	}

	/** Forgets a session that has just ended. */
	public static function on_sign_out(): void {
		Plugin::guard( 'session guard', static function (): void {
			$cookie = wp_parse_auth_cookie( '', 'logged_in' );
			$user   = $cookie ? get_user_by( 'login', $cookie['username'] ) : false;
			if ( $user && ! \WP_Session_Tokens::get_instance( $user->ID )->verify( $cookie['token'] ) ) {
				Store::delete( Store::id( $user->ID, $cookie['token'] ) );
			}
		}, null );
	}

	/** A complete sign-in counts as a confirmation. A paused session of the same user in this browser is over. */
	public static function on_sign_in( $login, $user = null ): void {
		$user = $user instanceof \WP_User ? $user : get_user_by( 'login', (string) $login );
		if ( ! $user || self::$by_cookie || ! self::$fresh || self::$fresh['user'] !== $user->ID || ! self::active() || ! self::covers( $user ) ) {
			return;
		}
		Plugin::guard( 'session guard', static function () use ( $user ): void {
			$now         = Signals::now();
			$now['mark'] = Signals::give_mark() ?: $now['mark'];
			Store::bind( Store::id( $user->ID, self::$fresh['token'] ), $user->ID, $now, self::$fresh['ends'], [ 'confirmed_at' => time() ] );
			$old = wp_parse_auth_cookie( '', 'logged_in' );
			if ( $old && $old['username'] === $user->user_login && $old['token'] !== self::$fresh['token'] ) {
				$id = Store::id( $user->ID, $old['token'] );
				if ( Store::get( $id )['paused_at'] ?? 0 ) {
					\WP_Session_Tokens::get_instance( $user->ID )->destroy( $old['token'] );
					Store::delete( $id );
					self::settled( $user, __( 'The user signed in again. The paused session was ended.', 'alastor' ) );
				}
			}
		}, null );
	}

	/** login, ajax, rest, admin or front. */
	public static function kind(): string {
		$path = rawurldecode( (string) wp_parse_url( 'http://x/' . ltrim( (string) ( $_SERVER['REQUEST_URI'] ?? '/' ), '/' ), PHP_URL_PATH ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		return match ( true ) {
			wp_doing_ajax()                                  => 'ajax',
			is_admin()                                       => 'admin',
			'wp-login.php' === ( $GLOBALS['pagenow'] ?? '' ) => 'login', // Also set for a login page with its own address.
			isset( $_GET['rest_route'] ) || isset( $_POST['rest_route'] ) || str_contains( $path . '/', '/' . trim( rest_get_url_prefix(), '/' ) . '/' ) => 'rest', // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
			default                                                                => 'front',
		};
	}

	/** WordPress calls its own pages with the user's cookies, for example after a theme file was edited. Such calls are signed. */
	public static function sign_own( $args, $url ) {
		if ( empty( $args['cookies'] ) || ! is_array( $args ) || ! defined( 'LOGGED_IN_COOKIE' ) || empty( $_COOKIE[ LOGGED_IN_COOKIE ] ) ) { // phpcs:ignore
			return $args;
		}
		$host = strtolower( (string) wp_parse_url( (string) $url, PHP_URL_HOST ) );
		if ( '' === $host || ! in_array( $host, [ strtolower( (string) wp_parse_url( site_url(), PHP_URL_HOST ) ), strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) ], true ) ) {
			return $args;
		}
		$headers = $args['headers'] ?? [];
		if ( is_array( $headers ) ) {
			$time                 = time();
			$headers[ self::OWN ] = $time . '-' . self::own_proof( $time, (string) wp_unslash( $_COOKIE[ LOGGED_IN_COOKIE ] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			$args['headers']      = $headers;
		}
		return $args;
	}

	public static function is_own(): bool {
		$given = explode( '-', (string) ( $_SERVER['HTTP_X_ALASTOR_OWN'] ?? '' ), 2 ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		return 2 === count( $given ) && ctype_digit( $given[0] ) && abs( time() - (int) $given[0] ) <= 2 * MINUTE_IN_SECONDS
			&& hash_equals( self::own_proof( (int) $given[0], (string) wp_unslash( $_COOKIE[ LOGGED_IN_COOKIE ] ?? '' ) ), $given[1] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
	}

	private static function own_proof( int $time, string $cookie ): string {
		return Crypto::hmac( $time . '|' . $cookie, 'own_request' );
	}

	private static function report( \WP_User $user, array $verdict, array $now ): void {
		Findings::upsert( [
			'module'         => 'session_guard',
			'type'           => 'session_changed',
			'rule_id'        => 'session_guard.changed',
			'rule_version'   => '1',
			/* translators: %s: user name. */
			'title'          => sprintf( __( 'A session of "%s" suddenly looked different', 'alastor' ), $user->user_login ),
			'severity'       => user_can( $user, 'manage_options' ) ? 'high' : 'medium',
			'confidence'     => 'low',
			'method'         => 'behaviour',
			'object_type'    => 'user',
			'object'         => $user->user_login,
			'fingerprint'    => self::fingerprint( $user ),
			'reason'         => __( 'The login cookie was used from a browser or place that does not fit the session. That happens when a cookie was stolen. The session is paused until the user confirms the password or second step.', 'alastor' ),
			'evidence'       => [ 'user_id' => $user->ID, 'score' => $verdict['score'], 'reasons' => array_column( Store::explain( $verdict['reasons'] ), 'text' ), 'browser' => Signals::name( $now['browser'] ), 'ip' => Ip::client() ],
			'recommendation' => __( 'Ask the user. If they did not change browser or place, sign them out everywhere, change the password, and check the computer for malware that steals cookies.', 'alastor' ),
			'limitation'     => __( 'A journey, a VPN or a developer tool can look the same. When the user confirms, this finding is closed by itself.', 'alastor' ),
			'actions'        => [],
		] );
	}

	/** Closes the finding about a user. */
	public static function settled( \WP_User $user, string $why ): void {
		$open = Findings::query( [ 'module' => 'session_guard', 'object' => $user->user_login, 'status' => 'open', 'per_page' => 5 ] )['items'];
		foreach ( $open as $f ) {
			Findings::set_status( (int) $f['id'], 'resolved', $why );
		}
	}

	private static function fingerprint( \WP_User $user ): string {
		return sha1( 'session_guard.changed|' . $user->ID );
	}
}
