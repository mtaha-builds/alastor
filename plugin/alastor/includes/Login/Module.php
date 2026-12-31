<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Login;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Audit;
use Alastor\Core\Cli;
use Alastor\Core\Findings;
use Alastor\Core\Jetpack;
use Alastor\Core\Plugin;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Login security: limits and lockouts, two-step login, sessions, devices,
 * application passwords, password rules, login address and CAPTCHA.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'login';
	}

	public function label(): string {
		return __( 'Login security', 'alastor' );
	}

	public function defaults(): array {
		return [
			'limit'          => true,
			'ip_fails'       => 10,
			'user_fails'     => 20,
			'window'         => 15,
			'lock'           => 20,
			'delay'          => true,
			'generic'        => true,
			'allow_ips'      => [],
			'xmlrpc'         => 'allow',
			'log_days'       => 30,
			'require_roles'  => [],
			'grace_days'     => 7,
			'trust_days'     => 30,
			'email_step'     => 'off',
			'idle_minutes'   => 0,
			'max_hours'      => 0,
			'app_passwords'  => 'all',
			'app_roles'      => [],
			'pw_roles'       => [],
			'pw_length'      => 12,
			'breach'         => false,
			'slug'           => '',
			'captcha'        => 'off',
			'captcha_key'    => '',
			'captcha_secret' => '',
		];
	}

	public function secrets(): array {
		return [ 'captcha_secret' ];
	}

	public function sanitize( array $in, array $old ): array {
		$in = Settings::coerce( $in, $this->defaults() );
		foreach ( [ 'ip_fails' => [ 3, 100 ], 'user_fails' => [ 5, 500 ], 'window' => [ 1, 1440 ], 'lock' => [ 1, 1440 ], 'log_days' => [ 1, 365 ], 'grace_days' => [ 0, 90 ], 'trust_days' => [ 0, 90 ], 'pw_length' => [ 8, 64 ] ] as $key => [ $min, $max ] ) {
			$in[ $key ] = min( $max, max( $min, $in[ $key ] ) );
		}
		$in['idle_minutes'] = $in['idle_minutes'] > 0 ? min( 43200, max( 5, $in['idle_minutes'] ) ) : 0;
		$in['max_hours']    = $in['max_hours'] > 0 ? min( 8760, $in['max_hours'] ) : 0;
		foreach ( [ 'require_roles', 'app_roles', 'pw_roles' ] as $key ) {
			$in[ $key ] = array_values( array_intersect( array_map( 'strval', $in[ $key ] ), array_keys( wp_roles()->role_names ) ) );
		}
		$in['xmlrpc']        = in_array( $in['xmlrpc'], [ 'allow', 'app_only', 'off' ], true ) ? $in['xmlrpc'] : 'allow';
		$in['app_passwords'] = in_array( $in['app_passwords'], [ 'all', 'roles', 'none' ], true ) ? $in['app_passwords'] : 'all';
		$in['email_step']    = in_array( $in['email_step'], [ 'off', 'others', 'all' ], true ) ? $in['email_step'] : 'off';
		$in['captcha']       = in_array( $in['captcha'], [ 'off', 'turnstile', 'hcaptcha' ], true ) ? $in['captcha'] : 'off';
		$in['captcha_key']   = (string) preg_replace( '/[^A-Za-z0-9_-]/', '', $in['captcha_key'] );
		if ( 'off' !== $in['captcha'] && '' === $in['captcha_key'] ) {
			throw new \InvalidArgumentException( __( 'Enter the site key and the secret key of the CAPTCHA service first.', 'alastor' ) );
		}
		$in['allow_ips'] = array_values( array_unique( array_filter( array_map( 'trim', array_map( 'strval', $in['allow_ips'] ) ), 'strlen' ) ) );
		foreach ( $in['allow_ips'] as $range ) {
			if ( ! \Alastor\Core\Ip::valid_range( $range ) || preg_match( '#/0+$#', $range ) ) {
				/* translators: %s: text the user entered. */
				throw new \InvalidArgumentException( sprintf( __( '"%s" is not a valid IP address or range.', 'alastor' ), $range ) );
			}
		}
		$in['slug'] = Address::clean( $in['slug'], (string) ( $old['slug'] ?? '' ) );
		return $in;
	}

	public function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_login_log (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  name varchar(60) NOT NULL DEFAULT '',
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  ip varchar(45) NOT NULL DEFAULT '',
  channel varchar(10) NOT NULL DEFAULT '',
  result varchar(10) NOT NULL DEFAULT '',
  reason varchar(40) NOT NULL DEFAULT '',
  agent varchar(190) NOT NULL DEFAULT '',
  PRIMARY KEY  (id),
  KEY created_at (created_at),
  KEY user_place (user_id,ip,result)
) $charset;",
			"CREATE TABLE {$prefix}alastor_login_locks (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  kind varchar(10) NOT NULL DEFAULT '',
  subject varchar(60) NOT NULL DEFAULT '',
  label varchar(60) NOT NULL DEFAULT '',
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  fails int(10) unsigned NOT NULL DEFAULT 0,
  since bigint(20) unsigned NOT NULL DEFAULT 0,
  last_at bigint(20) unsigned NOT NULL DEFAULT 0,
  wait_until bigint(20) unsigned NOT NULL DEFAULT 0,
  locked_until bigint(20) unsigned NOT NULL DEFAULT 0,
  times int(10) unsigned NOT NULL DEFAULT 0,
  blocked bigint(20) unsigned NOT NULL DEFAULT 0,
  logged_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY subject (kind,subject),
  KEY last_at (last_at)
) $charset;",
		];
	}

	public function boot(): void {
		Guard::hooks();
		TwoFactor::hooks();
		Screens::hooks();
		Devices::hooks();
		Sessions::hooks();
		Passwords::hooks();
		Captcha::hooks();
		Address::hooks();
		Profile::hooks();
		add_filter( 'wp_is_application_passwords_available_for_user', static function ( $on, $user ) {
			return $on && match ( Settings::get( 'login.app_passwords' ) ) {
				'none'  => false,
				'roles' => (bool) array_intersect( (array) $user->roles, (array) Settings::get( 'login.app_roles', [] ) ),
				default => true,
			};
		}, 10, 2 );
		add_action( 'alastor_event', static function ( array $e ): void {
			if ( in_array( $e['action'] ?? '', [ 'twofactor.enabled', 'twofactor.disabled' ], true ) ) {
				self::review();
			}
		} );
		add_action( 'init', [ self::class, 'finding_action' ] );
		PersonalData::hooks();
	}

	public function routes( Rest $r ): void {
		( new Api() )->routes( $r );
	}

	public function cron(): array {
		return [
			'alastor_login_daily' => [
				'interval' => 'daily',
				'callback' => static function (): void {
					Store::purge();
					Devices::purge();
					self::review();
				},
			],
		];
	}

	/** @return \WP_User[] */
	public static function admins(): array {
		return array_filter( get_users( [ 'role' => 'administrator', 'number' => 100 ] ), static fn( $u ) => user_can( $u, 'manage_options' ) );
	}

	/** One finding for every administrator whose account needs only a password. */
	public static function review(): void {
		$open = [];
		foreach ( self::admins() as $user ) {
			if ( TwoFactor::active( $user->ID ) || Jetpack::two_step( $user->ID ) ) {
				continue;
			}
			$open[] = $user->user_login;
			Findings::upsert( [
				'module'         => 'login',
				'type'           => 'single_step_admin',
				'rule_id'        => 'login.admin_two_step',
				'rule_version'   => '1',
				/* translators: %s: user name. */
				'title'          => sprintf( __( 'Administrator "%s" has no two-step login', 'alastor' ), $user->user_login ),
				'severity'       => 'medium',
				'confidence'     => 'confirmed',
				'method'         => 'configuration',
				'object_type'    => 'user',
				'object'         => $user->user_login,
				'reason'         => __( 'Anyone who learns this password can take over the site. Two-step login also asks for a code from the owner\'s phone.', 'alastor' ),
				'evidence'       => [ 'user_id' => $user->ID ],
				'recommendation' => __( 'Open the user\'s profile, choose "Set up two-step login", or require it for all administrators under Login security, Settings.', 'alastor' ),
				'limitation'     => __( 'ALASTOR cannot see a second step that another plugin or a sign-in service adds.', 'alastor' ),
				'actions'        => [],
			] );
		}
		foreach ( Findings::query( [ 'module' => 'login', 'type' => 'single_step_admin', 'status' => 'open', 'per_page' => 100 ] )['items'] as $f ) {
			if ( ! in_array( $f['object'], $open, true ) ) {
				Findings::set_status( (int) $f['id'], 'resolved', __( 'Two-step login is on, or the account is no longer an administrator.', 'alastor' ) );
			}
		}
	}

	public static function finding_action(): void {
		$find = static function ( array $f ): ?\WP_User {
			$name = (string) preg_replace( '/^user:/', '', (string) $f['object'] );
			$id   = (int) ( $f['evidence']['user_id'] ?? ( ctype_digit( $name ) ? $name : 0 ) );
			return ( $id ? get_userdata( $id ) : false ) ?: ( get_user_by( 'login', $name ) ?: null );
		};
		Findings::register_action( 'login_sign_out', [
			'label'       => static fn() => __( 'Sign the user out everywhere', 'alastor' ),
			'description' => static fn() => __( 'Ends all sessions of this account. The password stays the same.', 'alastor' ),
			'danger'      => false,
			'types'       => [ 'user' ],
			'preview'     => static function ( array $f ) use ( $find ): array|\WP_Error {
				$user = $find( $f );
				return $user ? Api::end_user_preview( $user ) : new \WP_Error( 'alastor_gone', __( 'This account no longer exists.', 'alastor' ) );
			},
			'run'         => static function ( array $f ) use ( $find ): array|\WP_Error {
				$user = $find( $f );
				if ( ! $user ) {
					return new \WP_Error( 'alastor_gone', __( 'This account no longer exists.', 'alastor' ) );
				}
				/* translators: %d: number of sessions. */
				return [ 'ok' => true, 'message' => sprintf( __( 'Sessions ended: %d.', 'alastor' ), Sessions::end_user( $user->ID ) ), 'status' => $f['status'] ];
			},
		] );
	}

	public function overview(): array {
		$admins = self::admins();
		$open   = count( array_filter( $admins, static fn( $u ) => ! TwoFactor::active( $u->ID ) && ! Jetpack::two_step( $u->ID ) ) );
		$there  = ! $open && array_filter( $admins, static fn( $u ) => ! TwoFactor::active( $u->ID ) );
		$week   = Store::totals( time() - WEEK_IN_SECONDS );
		$locked = count( array_filter( Store::locks(), static fn( $l ) => $l['locked_until'] > time() ) );
		$limit  = (bool) Settings::get( 'login.limit' );
		$out    = [
			'state' => [
				'level'      => ! $limit || self::proxy_hint() || $open ? 'attention' : 'ok',
				'text'       => ! $limit ? __( 'Failed sign-ins are not limited.', 'alastor' )
					: ( self::proxy_hint() ? __( 'All visitors seem to share one address. Set the trusted proxy.', 'alastor' )
					/* translators: %d: number of administrators. */
					: ( $open ? sprintf( _n( '%d administrator has no two-step login.', '%d administrators have no two-step login.', $open, 'alastor' ), $open ) : ( $there ? __( 'Limits are on. Administrators confirm their sign-in here or at WordPress.com.', 'alastor' ) : __( 'Limits are on and every administrator uses two-step login.', 'alastor' ) ) ) ),
				'checked_at' => time(),
			],
			'back'  => [ [
				'label'  => __( 'Failed sign-ins, 7 days', 'alastor' ),
				'value'  => $week['failed'],
				/* translators: %d: number of lockouts. */
				'detail' => sprintf( _n( '%d lockout active now', '%d lockouts active now', $locked, 'alastor' ), $locked ),
				'link'   => '#/login',
			] ],
			'ahead' => [ [
				'label'  => __( 'Administrators without two-step login', 'alastor' ),
				'value'  => $open,
				/* translators: %d: number of administrators. */
				'detail' => sprintf( _n( 'of %d administrator', 'of %d administrators', count( $admins ), 'alastor' ), count( $admins ) ),
				'link'   => '#/login/accounts',
				'level'  => $open ? 'attention' : 'ok',
			] ],
			'next'  => [],
		];
		$out['ahead'][] = [ 'label' => __( 'Code by email as the second step', 'alastor' ), 'value' => [ 'others' => __( 'Not for administrators', 'alastor' ), 'all' => __( 'For everybody', 'alastor' ) ][ Settings::get( 'login.email_step', 'off' ) ] ?? __( 'Off', 'alastor' ), 'detail' => '', 'link' => '#/login/settings' ];
		if ( get_current_user_id() && ! TwoFactor::active( get_current_user_id() ) ) {
			$out['next'][] = [ 'title' => __( 'Set up two-step login for your account', 'alastor' ), 'why' => __( 'A stolen or guessed password is then not enough to get in.', 'alastor' ), 'link' => '#/login/accounts', 'priority' => 2 ];
		}
		if ( ! $limit ) {
			$out['next'][] = [ 'title' => __( 'Limit failed sign-ins', 'alastor' ), 'why' => __( 'Without a limit, programs can try passwords without end.', 'alastor' ), 'link' => '#/login/settings', 'priority' => 1 ];
		}
		return $out;
	}

	/** True when a proxy hides the addresses of visitors, so one lockout would hit everybody. */
	public static function proxy_hint(): bool {
		return self::shared_address() || ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) && ! Settings::get( 'general.trusted_proxies', [] ) && ! \Alastor\Core\Ip::is_public( (string) ( $_SERVER['REMOTE_ADDR'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
	}

	/** True when the firewall saw that an administrator came through a proxy that is not set up. */
	public static function shared_address(): bool {
		return class_exists( \Alastor\Firewall\Proxy::class ) && Plugin::module( 'firewall' ) && \Alastor\Firewall\Proxy::unclear();
	}

	public function commands(): array {
		return [
			'login-status' => static function (): void {
				$rows = array_map( static fn( $u ) => [ 'user' => $u->user_login, 'two_step' => TwoFactor::status( $u )['method'] ?: 'off', 'codes_left' => TwoFactor::active( $u->ID ) ? TwoFactor::codes_left( $u->ID ) : 0, 'sessions' => count( Sessions::of( $u->ID ) ) ], self::admins() );
				Cli::table( array_values( $rows ), [ 'user', 'two_step', 'codes_left', 'sessions' ], [] );
				Cli::line( sprintf( 'Active lockouts: %d', count( array_filter( Store::locks(), static fn( $l ) => $l['locked_until'] > time() ) ) ) );
			},
			'2fa-reset'    => static function ( array $args ): void {
				$user = get_user_by( 'login', (string) ( $args[0] ?? '' ) ) ?: get_user_by( 'email', (string) ( $args[0] ?? '' ) );
				if ( ! $user ) {
					Cli::error( 'Usage: wp alastor 2fa-reset <user name or email>' );
					return;
				}
				if ( ! TwoFactor::active( $user->ID ) ) {
					Cli::error( sprintf( 'Two-step login is not on for %s.', $user->user_login ) );
					return;
				}
				TwoFactor::disable( $user->ID, 'command line' );
				Cli::success( sprintf( 'Two-step login is off for %s. The password alone is enough until it is set up again.', $user->user_login ) );
			},
		];
	}

	public function privacy(): array {
		$days = (int) Settings::get( 'login.log_days', 30 );
		/* translators: %d: number of days. */
		$keep = sprintf( _n( '%d day', '%d days', $days, 'alastor' ), $days );
		$rows = [
			[ 'data' => __( 'Sign-in log: user name, IP address, browser, time and result. Unknown names are shortened, common ones such as admin are kept whole.', 'alastor' ), 'purpose' => __( 'Shows who signed in and stops password guessing', 'alastor' ), 'stored' => __( 'Database of this site', 'alastor' ), 'retention' => $keep, 'leaves_site' => false ],
			[ 'data' => __( 'Two-step login: the encrypted secret and hashes of the recovery codes', 'alastor' ), 'purpose' => __( 'Checks the code at sign-in', 'alastor' ), 'stored' => __( 'User data of this site', 'alastor' ), 'retention' => __( 'Until it is turned off', 'alastor' ), 'leaves_site' => false ],
			[ 'data' => __( 'Known devices: a hashed cookie value, browser name and IP address, up to 20 per user', 'alastor' ), 'purpose' => __( 'Recognises new devices and trusted ones', 'alastor' ), 'stored' => __( 'User data of this site and a cookie in the browser', 'alastor' ), 'retention' => __( 'One year after the last sign-in', 'alastor' ), 'leaves_site' => false ],
		];
		if ( 'off' !== Settings::get( 'login.email_step' ) ) {
			$rows[] = [ 'data' => __( 'Code by email as second step: a mark that it is on, and a keyed hash of the code. The message holds the code, the address of this site and the IP address of the person who signs in.', 'alastor' ), 'purpose' => __( 'Second step for people without an app', 'alastor' ), 'stored' => __( 'Database of this site. The message is at your mail provider and in the mailbox.', 'alastor' ), 'retention' => __( 'The hash for up to 20 minutes, the mark until it is turned off, a count of messages for a week', 'alastor' ), 'leaves_site' => true ];
		}
		if ( Settings::get( 'login.breach' ) ) {
			$rows[] = [ 'data' => __( 'First 5 characters of the hash of a password', 'alastor' ), 'purpose' => __( 'Password check by Have I Been Pwned', 'alastor' ), 'stored' => __( 'Not stored', 'alastor' ), 'retention' => __( 'Not stored', 'alastor' ), 'leaves_site' => true ];
		}
		if ( 'off' !== Settings::get( 'login.captcha' ) ) {
			$rows[] = [ 'data' => __( 'IP address and browser details of everybody who opens the login page', 'alastor' ), 'purpose' => __( 'CAPTCHA on the login page', 'alastor' ), 'stored' => 'turnstile' === Settings::get( 'login.captcha' ) ? 'Cloudflare' : 'hCaptcha', 'retention' => __( 'Set by that company', 'alastor' ), 'leaves_site' => true ];
		}
		return $rows;
	}
}
