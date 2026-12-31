<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SessionGuard;

use Alastor\Core\Audit;
use Alastor\Core\Plugin;
use Alastor\Core\Recovery;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Changes that an intruder needs and an owner makes rarely. Each one needs a
 * confirmation from the last minutes. A complete sign-in counts as one.
 *
 * WordPress offers many ways to the same change, so most are caught where the
 * change is stored. Code that runs before anything is stored is caught earlier.
 */
final class Actions {

	/** Rights that let somebody take over a site. */
	private const POWER = [ 'manage_options', 'promote_users', 'edit_users', 'create_users', 'delete_users', 'install_plugins', 'activate_plugins', 'edit_plugins', 'upload_plugins', 'install_themes', 'edit_themes', 'edit_files', 'update_core', Plugin::CAP ];

	private const OPTIONS = [ 'admin_email', 'new_admin_email', 'users_can_register', 'default_role', 'siteurl', 'home' ];

	/** ALASTOR routes that switch protection off or open a way around it. The backup settings hold the place that copies are sent to. */
	private const WEAKEN = '~^/alastor/v1/(?:'
		. 'settings/(?:session_guard|login|firewall|general|networks|geo|passkeys|hardening|tripwires|notifications|channels|logexport|backup|approval|rule_updates)(?:/reset)?|tools/(?:import|reset/[^/]+)'
		. '|session-guard/(?:mode|release)|geo/mode|networks/(?:enabled|rules|rules/remove)|passkeys/\d+/remove|fleet/link(?:/rights)?|login/accounts/\d+/(?:reset|devices)'
		. '|approval/(?:mode|decide)|updates/(?:install|use|refuse)'
		. '|firewall/(?:mode|loader|rules/[^/]+|custom(?:/\d+)?|addresses(?:/\d+)?|exceptions/\d+|bans/\d+|events/\d+/legit)|incident/lockdown/off'
		. '|safe-update/[^/]+/undo|findings/[^/]+/actions/safe_update\.undo'
		. '|hardening/[^/]+/undo|switch/[^/]+/import|logexport/targets(?:/\d+(?:/(?:disable|delete))?)?)$~';

	/** A backup holds all accounts with their password hashes. */
	private const TAKE_AWAY = '~^/alastor/v1/backup/\d+/link$~';

	/** Remembers the active plugins that are being updated: WordPress activates them again afterwards. */
	private const UPDATED = 'alastor_session_updated_';

	/** @var array<string,true> Asked and answered in this request. */
	private static array $passed = [];

	/** @return array<string,array{0:string,1:string}> Name and explanation. */
	public static function all(): array {
		return [
			'admin'      => [ __( 'Giving somebody administrator rights', 'alastor' ), __( 'A new administrator, or a role with such rights for an existing account.', 'alastor' ) ],
			'account'    => [ __( 'Changing or deleting an account', 'alastor' ), __( 'Its email address, password or role.', 'alastor' ) ],
			'plugins'    => [ __( 'Installing or activating a plugin or theme', 'alastor' ), __( 'From the directory or from a file. Updates are not questioned.', 'alastor' ) ],
			'files'      => [ __( 'Changing code in the file editor', 'alastor' ), __( 'The plugin and theme editors of WordPress.', 'alastor' ) ],
			'app_access' => [ __( 'Creating an application password', 'alastor' ), __( 'It works without a second step, so an intruder likes to leave one behind.', 'alastor' ) ],
			'site'       => [ __( 'Changing the basic settings of the site', 'alastor' ), __( 'Its address and email address, who may register, and the role of new users.', 'alastor' ) ],
			'backup'     => [ __( 'Downloading a backup', 'alastor' ), __( 'It contains all accounts with their password hashes, and often the data of customers.', 'alastor' ) ],
			'protection' => [ __( 'Weakening ALASTOR', 'alastor' ), __( 'Deactivating it, importing or resetting settings, and changing the firewall, the sign-in, the detection rules, the approval of new accounts, the rules for countries and networks, the hardening, the tripwires, the alerts, the copies of the activity log, the backup settings, the connection to another site, or this guard. Also going back to the version before an update, because it can have a known hole.', 'alastor' ) ],
		];
	}

	public static function label( string $what ): string {
		return self::all()[ $what ][0] ?? __( 'This action', 'alastor' );
	}

	public static function minutes(): int {
		return max( 1, (int) Settings::get( 'session_guard.minutes', 15 ) );
	}

	/** off, watch or enforce. */
	public static function mode(): string {
		return Plugin::disabled() ? 'off' : (string) Settings::get( 'session_guard.actions_mode', 'watch' );
	}

	public static function hooks(): void {
		add_action( 'admin_init', [ self::class, 'on_admin' ], -1000 );
		add_filter( 'rest_dispatch_request', [ self::class, 'on_rest' ], 1, 2 );
		add_filter( 'upgrader_pre_download', [ self::class, 'on_install' ], 1, 4 );
		add_filter( 'wp_pre_insert_user_data', [ self::class, 'on_user' ], PHP_INT_MAX, 4 );
		add_filter( 'update_user_metadata', [ self::class, 'on_rights' ], 1, 4 );
		add_action( 'personal_options_update', [ self::class, 'on_profile' ], 1 );
		add_action( 'delete_user', static fn() => self::stop( 'account' ), -1000 );
		add_action( 'wpmu_delete_user', static fn() => self::stop( 'account' ), -1000 );
		add_action( 'grant_super_admin', static fn() => self::stop( 'admin' ), -1000 );
		add_action( 'deactivate_plugin', static fn( $file ) => plugin_basename( ALASTOR_FILE ) === $file && self::stop( 'protection' ), -1000 );
		add_filter( 'upgrader_pre_install', [ self::class, 'on_update' ], 1, 2 );
		add_filter( 'pre_update_option_stylesheet', [ self::class, 'on_theme' ], PHP_INT_MAX, 2 ); // Also through the Customizer.
		foreach ( self::OPTIONS as $name ) {
			add_filter( 'pre_update_option_' . $name, [ self::class, 'on_option' ], PHP_INT_MAX, 3 );
		}
	}

	/** Pages and scripts of the dashboard that run new code before anything else could notice. */
	public static function on_admin(): void {
		$what = self::of_admin( (string) ( $GLOBALS['pagenow'] ?? '' ), wp_doing_ajax() );
		'' !== $what && self::stop( $what );
		// The page of all options can write every setting, also those of ALASTOR, under spellings that no other check knows.
		$form = $_REQUEST['option_page'] ?? ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		if ( 'options.php' === ( $GLOBALS['pagenow'] ?? '' ) && 'POST' === ( $_SERVER['REQUEST_METHOD'] ?? '' ) && ( ! is_string( $form ) || in_array( sanitize_text_field( wp_unslash( $form ) ), [ '', '0', 'options' ], true ) ) && current_user_can( 'manage_options' ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			self::stop( 'site' );
			self::stop( 'protection' );
		}
	}

	/** The action a dashboard request starts, or ''. Without the right to do it, WordPress refuses it anyway. */
	public static function of_admin( string $page, bool $ajax = false ): string {
		$do = [];
		foreach ( [ $_GET, $_POST, $_REQUEST ] as $from ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- WordPress reads one or the other, and checks the nonce afterwards.
			foreach ( [ 'action', 'action2' ] as $name ) {
				$do[] = is_string( $from[ $name ] ?? null ) ? sanitize_key( $from[ $name ] ) : '';
			}
		}
		$is   = static fn( string ...$names ): bool => (bool) array_intersect( $names, $do );
		$post = 'POST' === ( $_SERVER['REQUEST_METHOD'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		return match ( true ) {
			$ajax => match ( true ) {
				$is( 'install-plugin', 'activate-plugin', 'install-theme' ) => current_user_can( 'activate_plugins' ) || current_user_can( 'install_themes' ) ? 'plugins' : '',
				$is( 'edit-theme-plugin-file' )                            => current_user_can( 'edit_plugins' ) || current_user_can( 'edit_themes' ) ? 'files' : '',
				default                                                   => '',
			},
			'update.php' === $page && $is( 'install-plugin', 'upload-plugin', 'install-theme', 'upload-theme' ) => current_user_can( 'install_plugins' ) || current_user_can( 'install_themes' ) ? 'plugins' : '',
			'update.php' === $page && $is( 'activate-plugin' )                           => current_user_can( 'update_plugins' ) && ! self::was_updated() ? 'plugins' : '',
			'plugins.php' === $page && $is( 'activate', 'activate-selected' )            => current_user_can( 'activate_plugins' ) ? 'plugins' : '',
			'themes.php' === $page && $is( 'activate' )                                  => current_user_can( 'switch_themes' ) ? 'plugins' : '',
			$post && in_array( $page, [ 'plugin-editor.php', 'theme-editor.php' ], true ) => isset( $_POST['newcontent'] ) && ( current_user_can( 'edit_plugins' ) || current_user_can( 'edit_themes' ) ) ? 'files' : '', // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
			$post && 'authorize-application.php' === $page                               => isset( $_POST['approve'] ) ? 'app_access' : '', // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
			default                                                                      => '',
		};
	}

	/** REST API. The answer is an ordinary error, so batches and the block editor can handle it. */
	public static function on_rest( $result, $request ) {
		if ( null !== $result || ! $request instanceof \WP_REST_Request ) {
			return $result;
		}
		$what = Plugin::guard( 'session guard', static fn() => self::of_rest( $request ), '' );
		return '' !== $what && ! self::may( $what ) ? Answer::rest_error( $what ) : $result;
	}

	/** The action a REST request starts, or ''. It runs after WordPress checked the rights. */
	public static function of_rest( \WP_REST_Request $q ): string {
		$route = strtolower( rtrim( $q->get_route(), "/\n" ) ); // WordPress finds a route in any spelling of its letters.
		if ( in_array( $q->get_method(), [ 'GET', 'HEAD', 'OPTIONS' ], true ) ) {
			return '';
		}
		if ( preg_match( self::WEAKEN, $route ) ) {
			return 'protection';
		}
		if ( preg_match( self::TAKE_AWAY, $route ) ) {
			return 'backup';
		}
		if ( preg_match( '~^/wp/v2/users/(?:\d+|me)/application-passwords$~', $route ) ) {
			return 'app_access';
		}
		if ( '/wp/v2/plugins' === $route || str_starts_with( $route, '/wp/v2/plugins/' ) ) {
			return 'DELETE' !== $q->get_method() && ( '/wp/v2/plugins' === $route || in_array( $q->get_param( 'status' ), [ 'active', 'network-active' ], true ) ) ? 'plugins' : '';
		}
		if ( ! preg_match( '~^/wp/v2/users(?:/(\d+|me))?$~', $route, $m ) ) {
			return '';
		}
		$user  = isset( $m[1] ) ? get_userdata( 'me' === $m[1] ? get_current_user_id() : (int) $m[1] ) : false;
		$roles = array_map( 'strval', (array) ( $q->get_param( 'roles' ) ?? [] ) );
		if ( $roles && self::gains( $user ? (array) $user->caps : [], array_fill_keys( $roles, true ) ) ) {
			return 'admin';
		}
		if ( ! $user ) {
			return '';
		}
		$email = $q->get_param( 'email' );
		return 'DELETE' === $q->get_method() || ( null !== $email && 0 !== strcasecmp( (string) $email, $user->user_email ) ) || '' !== (string) $q->get_param( 'password' )
			|| ( $roles && ( array_diff( $roles, $user->roles ) || array_diff( $user->roles, $roles ) ) ) ? 'account' : '';
	}

	/** Installations started by other plugins. Updates have another "action". */
	public static function on_install( $reply, $package = '', $upgrader = null, $extra = [] ) {
		if ( is_wp_error( $reply ) || ! is_array( $extra ) || 'install' !== ( $extra['action'] ?? '' ) || ! in_array( $extra['type'] ?? '', [ 'plugin', 'theme' ], true ) ) {
			return $reply;
		}
		return self::may( 'plugins' ) ? $reply : Answer::rest_error( 'plugins' );
	}

	/** An active plugin is updated. The dashboard switches it off for that and on again through update.php. */
	public static function on_update( $reply, $extra = [] ) {
		$file = is_array( $extra ) && is_string( $extra['plugin'] ?? null ) ? $extra['plugin'] : '';
		if ( '' !== $file && ! is_wp_error( $reply ) && get_current_user_id() && is_plugin_active( $file ) ) {
			$name = self::UPDATED . get_current_user_id();
			set_transient( $name, array_unique( [ ...(array) ( get_transient( $name ) ?: [] ), $file ] ), 5 * MINUTE_IN_SECONDS );
		}
		return $reply;
	}

	private static function was_updated(): bool {
		$file = is_string( $_REQUEST['plugin'] ?? null ) ? trim( wp_unslash( $_REQUEST['plugin'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		return '' !== $file && in_array( $file, (array) ( get_transient( self::UPDATED . get_current_user_id() ) ?: [] ), true );
	}

	/** Another theme becomes the active one. */
	public static function on_theme( $value, $old = null ) {
		$value === $old || self::stop( 'plugins' );
		return $value;
	}

	/** Before WordPress stores an account. */
	public static function on_user( $data, $update = false, $user_id = null, $given = [] ) {
		$what = Plugin::guard( 'session guard', static function () use ( $data, $update, $user_id, $given ): string {
			$old  = $update ? get_userdata( (int) $user_id ) : false;
			$role = is_array( $given ) && is_string( $given['role'] ?? null ) ? $given['role'] : '';
			if ( '' !== $role && self::gains( $old ? (array) $old->caps : [], [ $role => true ] ) ) {
				return 'admin';
			}
			return $old && is_array( $data ) && ( 0 !== strcasecmp( (string) ( $data['user_email'] ?? '' ), $old->user_email ) || ( $data['user_pass'] ?? '' ) !== $old->user_pass || ( '' !== $role && [ $role ] !== array_values( $old->roles ) ) ) ? 'account' : '';
		}, '' );
		'' !== $what && self::stop( $what );
		return $data;
	}

	/** Every change of roles and rights, and every new application password, ends here, whoever makes it. */
	public static function on_rights( $check, $user_id = 0, $key = '', $value = null ) {
		global $wpdb;
		if ( \WP_Application_Passwords::USERMETA_KEY_APPLICATION_PASSWORDS === $key && null === $check ) {
			$ids = static fn( $list ): array => array_column( array_filter( (array) $list, 'is_array' ), 'uuid' );
			array_diff( $ids( $value ), $ids( get_user_meta( (int) $user_id, $key, true ) ) ) && self::stop( 'app_access' );
			return $check;
		}
		if ( ! is_string( $key ) || ! str_ends_with( $key, 'capabilities' ) || $wpdb->get_blog_prefix() . 'capabilities' !== $key || null !== $check ) {
			return $check;
		}
		$what = Plugin::guard( 'session guard', static function () use ( $user_id, $key, $value ): string {
			$old = array_filter( (array) ( get_user_meta( (int) $user_id, $key, true ) ?: [] ) );
			$new = array_filter( (array) $value );
			if ( self::gains( $old, $new ) ) {
				return 'admin';
			}
			return $old && ( array_diff_key( $old, $new ) || array_diff_key( $new, $old ) ) ? 'account' : ''; // The first role of a new account is no change.
		}, '' );
		'' !== $what && self::stop( $what );
		return $check;
	}

	/** Own profile: WordPress first mails a link to the new address. The question comes before that. */
	public static function on_profile( $user_id ): void {
		$user  = get_userdata( (int) $user_id );
		$email = is_string( $_POST['email'] ?? null ) ? trim( (string) wp_unslash( $_POST['email'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check. Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		if ( $user && '' !== $email && 0 !== strcasecmp( $email, $user->user_email ) ) {
			self::stop( 'account' );
		}
	}

	public static function on_option( $value, $old = null, $name = '' ) {
		$same = is_scalar( $value ) && ( (string) $value === ( is_scalar( $old ) ? (string) $old : '' ) || ( 'new_admin_email' === $name && (string) get_option( 'admin_email' ) === (string) $value ) );
		$same || self::stop( 'site' );
		return $value;
	}

	/** True when $new contains a right to take over the site that $old did not have. Keys are roles and rights. */
	private static function gains( array $old, array $new ): bool {
		return (bool) array_diff_key( self::powers( $new ), self::powers( $old ) );
	}

	/** The rights of POWER that these roles and rights contain. */
	private static function powers( array $caps ): array {
		$all = [];
		foreach ( array_keys( array_filter( $caps ) ) as $name ) {
			$role = get_role( (string) $name );
			$all += $role ? array_filter( $role->capabilities ) : [ $name => true ];
		}
		return array_intersect_key( $all, array_flip( self::POWER ) );
	}

	/** Asks in place of going on. */
	private static function stop( string $what ): void {
		if ( ! self::may( $what ) ) {
			$at = Guard::current();
			$at && Answer::hold( $what, $at );
		}
	}

	/** True when the action may go on. In watch mode it always may, and the record says when ALASTOR would have asked. */
	public static function may( string $what ): bool {
		return Plugin::guard( 'session guard', static function () use ( $what ): bool {
			$mode = self::mode();
			if ( 'off' === $mode || isset( self::$passed[ $what ] ) || ! in_array( $what, (array) Settings::get( 'session_guard.actions', [] ), true ) ) {
				return true;
			}
			$at = Guard::current();
			if ( ! $at || ! Guard::covers( $at['user'] ) || Guard::is_own() ) {
				return true;
			}
			$row = Store::get( $at['id'] );
			$now = Signals::now();
			// The confirmation of one browser does not count for another one that uses a copy of the login cookie.
			$fresh = ( $row['confirmed_at'] ?? 0 ) >= time() - self::minutes() * MINUTE_IN_SECONDS && ! Score::unmarked( $row['state'], $now );
			if ( $fresh || ( 'enforce' === $mode && Recovery::bypass() ) ) {
				return true;
			}
			if ( 'enforce' !== $mode ) {
				self::$passed[ $what ] = true; // One change can pass several of these hooks.
				Store::log( $at['id'], $at['user'], 'would_confirm', $now, 0, [], $what );
				return true;
			}
			Store::log( $at['id'], $at['user'], 'held', $now, 0, [], $what );
			Audit::log( 'session.held', $at['user']->user_login, 'blocked', [ 'user_id' => $at['user']->ID, 'for' => $what ], 'notice' );
			return false;
		}, true );
	}

	/** @internal Starts a new request, for tests. */
	public static function forget(): void {
		self::$passed = [];
	}
}
