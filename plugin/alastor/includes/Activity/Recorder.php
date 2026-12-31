<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Activity;

use Alastor\Core\Audit;
use Alastor\Core\Paths;
use Alastor\Core\Redact;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Turns WordPress hooks into log entries. Another part of ALASTOR may record the
 * same moment with more detail; then this one stays silent.
 */
final class Recorder {

	/** Site settings worth a line in the log. */
	private const OPTIONS = [
		'siteurl', 'home', 'blogname', 'blogdescription', 'admin_email', 'users_can_register', 'default_role', 'permalink_structure', 'blog_public',
		'timezone_string', 'gmt_offset', 'WPLANG', 'show_on_front', 'page_on_front', 'page_for_posts', 'default_comment_status', 'comment_registration',
		'comment_moderation', 'default_ping_status', 'upload_path', 'upload_url_path', 'uploads_use_yearmonth_folders', 'mailserver_url', 'mailserver_login',
		'auto_update_core_major', 'auto_update_core_minor', 'auto_update_plugins', 'auto_update_themes', 'sidebars_widgets', 'wp_page_for_privacy_policy',
	];

	/** @var array<string,true> Entries of this request, as "action|object". */
	private static array $seen = [];
	/** @var array<string,array> */
	private static array $plugins = [];
	/** @var array<int,array> */
	private static array $roles = [];

	public static function hooks(): void {
		add_action( 'alastor_event', static function ( array $e ): void {
			self::$seen[ $e['action'] ]                      = true;
			self::$seen[ $e['action'] . '|' . $e['object'] ] = true;
		} );
		$s = Settings::section( 'activity' );
		$z = PHP_INT_MAX;
		if ( $s['logins'] ) {
			add_action( 'wp_login', [ self::class, 'login' ], $z, 2 );
			add_action( 'wp_logout', [ self::class, 'logout' ], $z );
		}
		if ( $s['failed_logins'] ) {
			add_action( 'wp_login_failed', [ self::class, 'login_failed' ], $z, 2 );
		}
		if ( $s['users'] ) {
			add_action( 'user_register', [ self::class, 'user_created' ], $z );
			add_action( 'profile_update', [ self::class, 'user_updated' ], $z, 2 );
			add_action( 'delete_user', [ self::class, 'user_deleted' ], $z, 2 );
			add_action( 'wpmu_delete_user', [ self::class, 'user_deleted' ], $z );
			add_action( 'set_user_role', [ self::class, 'role_set' ], $z, 3 );
			// set_role() fires these two as well, just before set_user_role. They count only when that one does not follow.
			add_action( 'add_user_role', static function ( $id, $role ): void {
				self::$roles[ (int) $id ][] = [ 'added', (string) $role ];
			}, $z, 2 );
			add_action( 'remove_user_role', static function ( $id, $role ): void {
				self::$roles[ (int) $id ][] = [ 'removed', (string) $role ];
			}, $z, 2 );
			add_action( 'shutdown', [ self::class, 'write_roles' ], 5 );
			add_action( 'after_password_reset', static fn( $user ) => self::log( 'user.password_reset', $user->user_login, [ 'user_id' => $user->ID ], 'notice' ), $z );
			add_action( 'wp_create_application_password', static fn( $id, $item ) => self::log( 'user.app_password_created', self::name( (int) $id ), [ 'name' => (string) ( $item['name'] ?? '' ) ], 'warning' ), $z, 2 );
			add_action( 'wp_delete_application_password', static fn( $id, $item ) => self::log( 'user.app_password_deleted', self::name( (int) $id ), [ 'name' => (string) ( $item['name'] ?? '' ) ], 'notice' ), $z, 2 );
			add_action( 'granted_super_admin', static fn( $id ) => self::log( 'user.super_admin_granted', self::name( (int) $id ), [], 'warning' ), $z );
			add_action( 'revoked_super_admin', static fn( $id ) => self::log( 'user.super_admin_revoked', self::name( (int) $id ), [], 'warning' ), $z );
		}
		if ( $s['software'] ) {
			add_action( 'activated_plugin', static fn( $f, $net = false ) => self::plugin( 'plugin.activated', (string) $f, (bool) $net ), $z, 2 );
			add_action( 'deactivated_plugin', static fn( $f, $net = false ) => self::plugin( 'plugin.deactivated', (string) $f, (bool) $net ), $z, 2 );
			add_action( 'delete_plugin', static function ( $f ): void {
				self::$plugins[ (string) $f ] = self::plugin_data( (string) $f );
			}, 1 );
			add_action( 'deleted_plugin', static function ( $f, $ok ): void {
				$d = self::$plugins[ (string) $f ] ?? [];
				self::log( 'plugin.deleted', ( $d['Name'] ?? '' ) ?: (string) $f, [ 'file' => (string) $f, 'version' => $d['Version'] ?? '' ], 'notice', $ok ? 'success' : 'failed' );
			}, $z, 2 );
			add_action( 'switch_theme', static fn( $name, $new, $old = null ) => self::log( 'theme.activated', (string) $name, [ 'from' => $old ? (string) $old->get( 'Name' ) : '' ], 'notice' ), $z, 3 );
			add_action( 'deleted_theme', static fn( $slug, $ok ) => self::log( 'theme.deleted', (string) $slug, [], 'notice', $ok ? 'success' : 'failed' ), $z, 2 );
			add_action( 'customize_save_after', static fn() => self::log( 'theme.customized', get_stylesheet() ), $z );
			add_filter( 'upgrader_pre_install', [ self::class, 'before_upgrade' ], 1, 2 );
			add_action( 'upgrader_process_complete', [ self::class, 'upgraded' ], $z, 2 );
			add_action( '_core_updated_successfully', static fn( $v ) => self::log( 'core.updated', 'WordPress', [ 'from' => $GLOBALS['wp_version'] ?? '', 'to' => (string) $v ], 'notice' ), $z );
		}
		if ( $s['options'] ) {
			add_action( 'updated_option', [ self::class, 'option' ], $z, 3 );
		}
		if ( $s['content'] ) {
			add_action( 'transition_post_status', [ self::class, 'post_status' ], $z, 3 );
			add_action( 'post_updated', [ self::class, 'post_updated' ], $z, 3 );
			add_action( 'before_delete_post', [ self::class, 'post_deleted' ], 1, 2 );
			add_action( 'add_attachment', static fn( $id ) => self::log( 'media.uploaded', (string) get_post_meta( (int) $id, '_wp_attached_file', true ) ?: get_the_title( (int) $id ), [ 'id' => (int) $id, 'type' => (string) get_post_mime_type( (int) $id ) ] ), $z );
			add_action( 'delete_attachment', static fn( $id ) => self::log( 'media.deleted', (string) get_post_meta( (int) $id, '_wp_attached_file', true ) ?: get_the_title( (int) $id ), [ 'id' => (int) $id ] ), 1 );
			add_action( 'created_term', static fn( $id, $tt, $tax ) => self::term( 'term.created', (int) $id, (string) $tax ), $z, 3 );
			add_action( 'edited_term', static fn( $id, $tt, $tax ) => self::term( 'term.updated', (int) $id, (string) $tax ), $z, 3 );
			add_action( 'pre_delete_term', static fn( $id, $tax ) => self::term( 'term.deleted', (int) $id, (string) $tax ), $z, 2 );
			add_action( 'wp_update_nav_menu', static function ( $id ): void {
				$menu = wp_get_nav_menu_object( $id );
				self::once( 'menu.updated', $menu ? $menu->name : (string) $id );
			}, $z );
			add_action( 'export_wp', static fn( $args ) => self::log( 'content.exported', (string) ( $args['content'] ?? 'all' ), [], 'warning' ), $z );
		}
		if ( $s['files'] ) {
			add_action( 'wp_ajax_edit-theme-plugin-file', [ self::class, 'file_edit' ], 0 );
		}
	}

	/** Forgets what this request logged. For tests. */
	public static function reset(): void {
		self::$seen = [];
	}

	private static function log( string $action, string $object, array $context = [], string $level = 'info', string $outcome = 'success' ): void {
		if ( isset( self::$seen[ $action . '|' . $object ] ) && str_starts_with( $action, 'login.' ) ) {
			return;
		}
		Audit::log( $action, $object, $outcome, $context, $level );
	}

	private static function once( string $action, string $object, array $context = [], string $level = 'info' ): void {
		if ( ! isset( self::$seen[ $action . '|' . $object ] ) ) {
			Audit::log( $action, $object, 'success', $context, $level );
		}
	}

	private static function name( int $id ): string {
		$user = get_userdata( $id );
		return $user ? $user->user_login : '#' . $id;
	}

	/* Sign-ins. The login part of ALASTOR may have logged these already. */

	public static function login( string $login, ?\WP_User $user = null ): void {
		if ( ! isset( self::$seen['login.success'] ) ) {
			Audit::log( 'login.success', $login, 'success', [ 'user_id' => $user->ID ?? 0, 'roles' => $user ? array_values( $user->roles ) : [] ], 'info', $user );
		}
	}

	public static function logout( int $id = 0 ): void {
		if ( ! isset( self::$seen['login.logout'] ) ) {
			Audit::log( 'login.logout', self::name( $id ), 'success', [ 'user_id' => $id ], 'info', get_userdata( $id ) ?: null );
		}
	}

	public static function login_failed( string $login, ?\WP_Error $error = null ): void {
		$code = $error ? (string) $error->get_error_code() : '';
		// Somebody who is locked out can try without end. The lock has its own entry, and the login log counts the rest.
		if ( isset( self::$seen['login.failed'] ) || in_array( $code, [ 'alastor_locked', 'alastor_wait' ], true ) ) {
			return;
		}
		$user = get_user_by( 'login', $login ) ?: ( get_user_by( 'email', $login ) ?: null );
		Audit::log( 'login.failed', self::typed_name( $login, $user ), 'failed', [ 'account_exists' => (bool) $user, 'reason' => $code ], 'notice' );
	}

	/** People sometimes type their password into the name field, so an unknown name is never stored as a whole. */
	private static function typed_name( string $login, ?\WP_User $user ): string {
		if ( class_exists( \Alastor\Login\Store::class ) ) {
			return \Alastor\Login\Store::shown_name( $login, $user );
		}
		return $user ? $user->user_login : mb_substr( sanitize_text_field( $login ), 0, 2 ) . '…';
	}

	/* Users. */

	public static function user_created( int $id ): void {
		$user  = get_userdata( $id );
		$admin = $user && in_array( 'administrator', $user->roles, true );
		self::once( $admin ? 'user.admin_created' : 'user.created', self::name( $id ), [ 'user_id' => $id, 'roles' => $user ? array_values( $user->roles ) : [] ], $admin ? 'warning' : 'notice' );
	}

	public static function user_updated( int $id, \WP_User $old ): void {
		$new = get_userdata( $id );
		if ( ! $new ) {
			return;
		}
		if ( $new->user_pass !== $old->user_pass && ! isset( self::$seen[ 'user.password_reset|' . $new->user_login ] ) ) {
			self::once( 'user.password_changed', $new->user_login, [ 'user_id' => $id ], 'notice' );
		}
		$changed = [];
		foreach ( [ 'user_email' => 'email', 'display_name' => 'display name', 'user_url' => 'website', 'user_nicename' => 'address name' ] as $field => $label ) {
			if ( $new->$field !== $old->$field ) {
				$changed[] = $label;
			}
		}
		if ( $changed ) {
			self::log( 'user.updated', $new->user_login, [ 'user_id' => $id, 'changed' => $changed ], in_array( 'email', $changed, true ) ? 'notice' : 'info' );
		}
	}

	public static function user_deleted( int $id, ?int $reassign = null ): void {
		$user = get_userdata( $id );
		self::log( 'user.deleted', self::name( $id ), [ 'user_id' => $id, 'roles' => $user ? array_values( $user->roles ) : [], 'content_moved_to' => $reassign ? self::name( $reassign ) : '' ], 'warning' );
	}

	public static function role_set( int $id, string $role, array $old ): void {
		unset( self::$roles[ $id ] );
		if ( ! $old ) {
			return; // A new account: user_register writes that line.
		}
		if ( [ $role ] === array_values( $old ) ) {
			return;
		}
		self::log( 'user.role_changed', self::name( $id ), [ 'from' => array_values( $old ), 'to' => $role ], 'administrator' === $role ? 'warning' : 'notice' );
		if ( 'administrator' === $role ) {
			self::once( 'user.admin_created', self::name( $id ), [ 'user_id' => $id, 'how' => 'role changed' ], 'warning' );
		}
	}

	/** Writes role changes made with add_role() and remove_role(). */
	public static function write_roles(): void {
		$list        = self::$roles;
		self::$roles = [];
		foreach ( $list as $id => $changes ) {
			foreach ( $changes as [ $what, $role ] ) {
				if ( 'added' === $what ) {
					self::role_added( $id, $role );
				} else {
					self::log( 'user.role_changed', self::name( $id ), [ 'removed' => $role ], 'notice' );
				}
			}
		}
	}

	private static function role_added( int $id, string $role ): void {
		$user = get_userdata( $id );
		if ( ! $user || count( $user->roles ) < 2 ) {
			return; // The first role belongs to creating the account or to set_user_role.
		}
		self::log( 'user.role_changed', $user->user_login, [ 'added' => $role ], 'administrator' === $role ? 'warning' : 'notice' );
		if ( 'administrator' === $role ) {
			self::once( 'user.admin_created', $user->user_login, [ 'user_id' => $id, 'how' => 'role added' ], 'warning' );
		}
	}

	/* Plugins, themes, WordPress. */

	private static function plugin( string $action, string $file, bool $network ): void {
		if ( plugin_basename( ALASTOR_FILE ) === $file ) {
			return; // The core logs its own.
		}
		$d = self::plugin_data( $file );
		self::log( $action, ( $d['Name'] ?? '' ) ?: $file, [ 'file' => $file, 'version' => $d['Version'] ?? '' ] + ( $network ? [ 'network' => true ] : [] ), 'notice' );
	}

	private static function plugin_data( string $file ): array {
		$path = WP_PLUGIN_DIR . '/' . $file;
		if ( 0 !== validate_file( $file ) || ! is_file( $path ) ) {
			return [];
		}
		return get_file_data( $path, [ 'Name' => 'Plugin Name', 'Version' => 'Version' ] );
	}

	/** Remembers the version that is about to be replaced. */
	public static function before_upgrade( $go, $extra ) {
		if ( is_array( $extra ) && ! empty( $extra['plugin'] ) ) {
			self::$plugins[ $extra['plugin'] ] = self::plugin_data( $extra['plugin'] );
		} elseif ( is_array( $extra ) && ! empty( $extra['theme'] ) ) {
			self::$plugins[ 'theme:' . $extra['theme'] ] = [ 'Version' => (string) wp_get_theme( $extra['theme'] )->get( 'Version' ) ];
		} elseif ( is_array( $extra ) && 'install' === ( $extra['action'] ?? '' ) ) {
			// An uploaded file can replace something that is installed. WordPress calls that an installation too.
			if ( 'plugin' === ( $extra['type'] ?? '' ) && function_exists( 'get_plugins' ) ) {
				self::$plugins += get_plugins();
			} elseif ( 'theme' === ( $extra['type'] ?? '' ) ) {
				foreach ( wp_get_themes() as $slug => $theme ) {
					self::$plugins[ 'theme:' . $slug ] = [ 'Version' => (string) $theme->get( 'Version' ) ];
				}
			}
		}
		return $go;
	}

	public static function upgraded( $upgrader, $extra ): void {
		$type   = (string) ( $extra['type'] ?? '' );
		$action = (string) ( $extra['action'] ?? '' );
		$failed = isset( $upgrader->skin->result ) && is_wp_error( $upgrader->skin->result );
		$result = $failed ? 'failed' : 'success';
		if ( 'plugin' === $type && 'install' === $action ) {
			$name = (string) ( $upgrader->new_plugin_data['Name'] ?? '' );
			if ( '' !== $name || $failed ) {
				self::installed( 'plugin', $name ?: __( 'Unknown plugin', 'alastor' ), (string) ( $upgrader->new_plugin_data['Version'] ?? '' ), ! $failed && is_callable( [ $upgrader, 'plugin_info' ] ) ? (string) $upgrader->plugin_info() : '', $result );
			}
		} elseif ( 'plugin' === $type ) {
			foreach ( array_filter( (array) ( $extra['plugins'] ?? $extra['plugin'] ?? [] ) ) as $file ) {
				$d = self::plugin_data( (string) $file );
				self::log( 'plugin.updated', ( $d['Name'] ?? '' ) ?: (string) $file, [ 'from' => self::$plugins[ $file ]['Version'] ?? '', 'to' => $d['Version'] ?? '' ], 'notice', $result );
			}
		} elseif ( 'theme' === $type && 'install' === $action ) {
			$name = (string) ( $upgrader->new_theme_data['Name'] ?? '' );
			if ( '' !== $name || $failed ) {
				self::installed( 'theme', $name ?: __( 'Unknown theme', 'alastor' ), (string) ( $upgrader->new_theme_data['Version'] ?? '' ), 'theme:' . ( is_array( $upgrader->result ?? null ) ? ( $upgrader->result['destination_name'] ?? '' ) : '' ), $result );
			}
		} elseif ( 'theme' === $type ) {
			foreach ( array_filter( (array) ( $extra['themes'] ?? $extra['theme'] ?? [] ) ) as $slug ) {
				wp_clean_themes_cache();
				$theme = wp_get_theme( (string) $slug );
				self::log( 'theme.updated', (string) ( $theme->get( 'Name' ) ?: $slug ), [ 'from' => self::$plugins[ 'theme:' . $slug ]['Version'] ?? '', 'to' => (string) $theme->get( 'Version' ) ], 'notice', $result );
			}
		} elseif ( 'translation' === $type ) {
			$n = count( (array) ( $extra['translations'] ?? [] ) );
			/* translators: %d: number of translation packages. */
			self::log( 'translation.updated', sprintf( _n( '%d package', '%d packages', $n, 'alastor' ), $n ), [], 'info', $result );
		}
	}

	/** Something new, or a file that replaced an installed version. */
	private static function installed( string $what, string $name, string $version, string $key, string $result ): void {
		$old = self::$plugins[ $key ]['Version'] ?? null;
		if ( null === $old || 'success' !== $result ) {
			self::log( $what . '.installed', $name, [ 'version' => $version ], 'notice', $result );
			return;
		}
		self::log( $what . '.updated', $name, [ 'from' => $old, 'to' => $version, 'how' => 'uploaded' ], 'notice' );
	}

	/* Settings. */

	public static function option( string $name, mixed $old, mixed $new ): void {
		if ( ! in_array( $name, self::OPTIONS, true ) && ! in_array( $name, (array) Settings::get( 'activity.extra_options', [] ), true ) ) {
			$roles = $GLOBALS['wpdb']->get_blog_prefix() . 'user_roles';
			if ( $name === $roles ) {
				self::roles( (array) $old, (array) $new );
			}
			return;
		}
		$risky = in_array( $name, [ 'siteurl', 'home', 'admin_email', 'users_can_register', 'default_role' ], true );
		$show  = static fn( $v ) => Redact::is_secret_key( $name ) ? Redact::MARK : self::short( is_array( $v ) ? Redact::data( $v ) : $v );
		self::log( 'option.updated', $name, [ 'from' => $show( $old ), 'to' => $show( $new ) ], $risky ? 'warning' : 'notice' );
	}

	private static function roles( array $old, array $new ): void {
		foreach ( $new + $old as $id => $unused ) {
			$a    = array_keys( array_filter( (array) ( $old[ $id ]['capabilities'] ?? [] ) ) );
			$b    = array_keys( array_filter( (array) ( $new[ $id ]['capabilities'] ?? [] ) ) );
			$plus = array_values( array_diff( $b, $a ) );
			$less = array_values( array_diff( $a, $b ) );
			if ( $plus || $less ) {
				self::log( 'role.changed', (string) $id, [ 'added' => array_slice( $plus, 0, 40 ), 'removed' => array_slice( $less, 0, 40 ) ], 'warning' );
			}
		}
	}

	private static function short( mixed $v ): string {
		$text = is_scalar( $v ) || null === $v ? (string) $v : (string) wp_json_encode( $v );
		return mb_strlen( $text ) > 200 ? mb_substr( $text, 0, 200 ) . '...' : $text;
	}

	/* Content. */

	private static function watched( \WP_Post $post ): bool {
		$type = get_post_type_object( $post->post_type );
		return $type && ( $type->show_ui || $type->public ) && ! in_array( $post->post_type, [ 'revision', 'attachment', 'nav_menu_item', 'customize_changeset', 'oembed_cache' ], true ) && 'auto-draft' !== $post->post_status;
	}

	private static function post( string $action, \WP_Post $post, array $more = [], string $level = 'info' ): void {
		$title = trim( wp_strip_all_tags( $post->post_title ) );
		self::once( $action, '' !== $title ? $title : '#' . $post->ID, [ 'id' => $post->ID, 'type' => $post->post_type ] + $more, $level );
	}

	public static function post_status( string $new, string $old, \WP_Post $post ): void {
		if ( $new === $old || ! self::watched( $post ) ) {
			return;
		}
		if ( 'publish' === $new ) {
			self::post( 'content.published', $post, [ 'from' => $old ] );
		} elseif ( 'trash' === $new ) {
			self::post( 'content.trashed', $post );
		} elseif ( 'trash' === $old ) {
			self::post( 'content.restored', $post, [ 'to' => $new ] );
		} elseif ( in_array( $old, [ 'new', 'auto-draft' ], true ) ) {
			self::post( 'content.created', $post, [ 'status' => $new ] );
		} else {
			self::post( 'content.status_changed', $post, [ 'from' => $old, 'to' => $new ] );
		}
	}

	public static function post_updated( int $id, \WP_Post $after, \WP_Post $before ): void {
		if ( ! self::watched( $after ) || $after->post_status !== $before->post_status || wp_is_post_autosave( $id ) ) {
			return;
		}
		$changed = [];
		foreach ( [ 'post_title' => 'title', 'post_content' => 'text', 'post_excerpt' => 'excerpt', 'post_name' => 'address', 'post_author' => 'author', 'post_parent' => 'parent', 'post_password' => 'visibility', 'post_date' => 'date' ] as $field => $label ) {
			if ( (string) $after->$field !== (string) $before->$field ) {
				$changed[] = $label;
			}
		}
		if ( $changed ) {
			self::post( 'content.updated', $after, [ 'changed' => $changed ] );
		}
	}

	public static function post_deleted( int $id, ?\WP_Post $post = null ): void {
		if ( $post && self::watched( $post ) ) {
			self::post( 'content.deleted', $post, [], 'notice' );
		}
	}

	private static function term( string $action, int $id, string $taxonomy ): void {
		$term = get_term( $id, $taxonomy );
		if ( $term instanceof \WP_Term && 'nav_menu' !== $taxonomy ) {
			self::once( $action, $term->name, [ 'id' => $id, 'taxonomy' => $taxonomy ] );
		}
	}

	/* The file editor in the dashboard. WordPress has no hook after the write, so the file is compared when the request ends. */

	public static function file_edit(): void {
		// phpcs:disable WordPress.Security.NonceVerification -- only reads names; WordPress checks the nonce before it writes.
		$plugin = isset( $_POST['plugin'] ) ? sanitize_text_field( wp_unslash( $_POST['plugin'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
		$theme  = isset( $_POST['theme'] ) ? sanitize_text_field( wp_unslash( $_POST['theme'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
		$file   = isset( $_POST['file'] ) ? sanitize_text_field( wp_unslash( $_POST['file'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
		// phpcs:enable
		if ( '' === $file || 0 !== validate_file( $file ) || ( '' !== $theme && 0 !== validate_file( $theme ) ) ) {
			return;
		}
		$path = '' !== $plugin ? WP_PLUGIN_DIR . '/' . $file : ( '' !== $theme ? get_theme_root( $theme ) . '/' . $theme . '/' . $file : '' );
		$path = '' !== $path ? Paths::safe( $path ) : null;
		if ( null === $path || ! is_file( $path ) ) {
			return;
		}
		$before = (string) hash_file( 'sha256', $path );
		register_shutdown_function( static function () use ( $path, $before ): void {
			clearstatcache( true, $path );
			$after = is_file( $path ) ? (string) hash_file( 'sha256', $path ) : '';
			$ok    = $after !== $before;
			Audit::log( $ok ? 'file.edited' : 'file.edit_failed', Paths::rel( $path ), $ok ? 'success' : 'failed', [ 'sha256_before' => $before, 'sha256_after' => $after ], $ok ? 'warning' : 'notice' );
		} );
	}
}
