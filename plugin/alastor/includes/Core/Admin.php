<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * The ALASTOR page in the dashboard.
 */
final class Admin {

	public const PAGE = 'alastor';
	private static string $hook = '';
	private static bool $buffer = false;

	public static function hooks(): void {
		add_action( 'admin_menu', [ self::class, 'menu' ] );
		add_action( 'admin_enqueue_scripts', [ self::class, 'assets' ] );
		add_action( 'admin_notices', [ self::class, 'off_notice' ] );
		add_action( 'admin_notices', [ self::class, 'welcome' ] );
		add_filter( 'plugin_action_links_' . plugin_basename( ALASTOR_FILE ), [ self::class, 'links' ] );
		add_filter( 'admin_body_class', static fn( $c ) => self::is_page() ? $c . ' alastor-page' : $c );
	}

	public static function menu(): void {
		self::$hook = (string) add_menu_page( 'ALASTOR', 'ALASTOR', Plugin::CAP, self::PAGE, [ self::class, 'render' ], self::icon(), 76 );
	}

	public static function is_page(): bool {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		return '' !== self::$hook && $screen && self::$hook === $screen->id;
	}

	public static function assets( string $hook ): void {
		if ( $hook !== self::$hook ) {
			return;
		}
		delete_option( Lifecycle::WELCOME ); // Whoever is here has found the way.
		// Notices of other plugins are collected and shown below the app.
		foreach ( [ 'network_admin_notices', 'user_admin_notices', 'admin_notices' ] as $name ) {
			add_action( $name, [ self::class, 'hold' ], PHP_INT_MIN );
		}
		add_action( 'all_admin_notices', [ self::class, 'release' ], PHP_INT_MAX );

		$build = ALASTOR_DIR . 'admin/build/';
		$ready = is_file( $build . 'index.js' ) && is_file( $build . 'index.asset.php' );
		$asset = $ready ? (array) require $build . 'index.asset.php' : [ 'dependencies' => [ 'react', 'react-dom', 'react-jsx-runtime', 'wp-api-fetch', 'wp-element', 'wp-i18n' ] ];
		$url   = plugins_url( 'admin/build/', ALASTOR_FILE );
		$ver   = $asset['version'] ?? ALASTOR_VERSION;
		// Without the build only the libraries and the data are printed, which is enough to try out a build from elsewhere.
		wp_register_script( 'alastor-admin', $ready ? $url . 'index.js' : false, $asset['dependencies'] ?? [], $ver, true );
		wp_enqueue_script( 'alastor-admin' );
		foreach ( [ 'index.css', 'style-index.css' ] as $css ) {
			if ( is_file( $build . $css ) ) {
				wp_enqueue_style( 'alastor-' . basename( $css, '.css' ), $url . $css, [], $ver . '-' . filemtime( $build . $css ) );
				if ( is_file( $build . str_replace( '.css', '-rtl.css', $css ) ) ) {
					wp_style_add_data( 'alastor-' . basename( $css, '.css' ), 'rtl', 'replace' );
				}
			}
		}
		wp_set_script_translations( 'alastor-admin', 'alastor', ALASTOR_DIR . 'languages' );
		wp_add_inline_script( 'alastor-admin', 'window.alastorBoot = ' . wp_json_encode( self::boot_data(), JSON_HEX_TAG | JSON_HEX_AMP | JSON_UNESCAPED_SLASHES ) . ';', 'before' );
	}

	/** The same data as GET /bootstrap. */
	public static function boot_data(): array {
		$user    = wp_get_current_user();
		$modules = [];
		foreach ( Plugin::modules() as $id => $module ) {
			$modules[] = [ 'id' => $id, 'label' => (string) Plugin::guard( $id . ' label', static fn() => $module->label(), $id ) ];
		}
		$settings = [];
		foreach ( Settings::sections() as $id ) {
			$settings[ $id ] = Settings::visible( $id );
		}
		return [
			'version'     => ALASTOR_VERSION,
			'site'        => [
				'name'      => html_entity_decode( get_bloginfo( 'name' ), ENT_QUOTES ),
				'url'       => home_url( '/' ),
				'host'      => (string) wp_parse_url( home_url(), PHP_URL_HOST ),
				'admin_url' => admin_url(),
				'timezone'  => wp_timezone_string(),
				'offset'    => (int) wp_date( 'Z' ),
				'locale'    => str_replace( '_', '-', get_user_locale() ),
				'multisite' => is_multisite(),
				'local'     => in_array( wp_get_environment_type(), [ 'local', 'development' ], true ),
			],
			'versions'    => [ 'alastor' => ALASTOR_VERSION, 'wordpress' => get_bloginfo( 'version' ), 'php' => PHP_VERSION ],
			'user'        => [ 'id' => $user->ID, 'name' => $user->display_name, 'login' => $user->user_login, 'email' => $user->user_email, 'ip' => Ip::client() ],
			'modules'     => $modules,
			'errors'      => Plugin::errors(),
			'disabled'    => Plugin::disabled(),
			'firewall_disabled' => Plugin::firewall_disabled(),
			'recovery_url' => Recovery::url(),
			'assets_url'  => plugins_url( 'assets/', ALASTOR_FILE ),
			'settings'    => $settings,
			'time'        => time(),
			'rest'        => [ 'root' => esc_url_raw( rest_url( Rest::NS ) ), 'nonce' => wp_create_nonce( 'wp_rest' ) ],
		];
	}

	public static function render(): void {
		echo '<div id="alastor-root" class="al">';
		if ( ! is_file( ALASTOR_DIR . 'admin/build/index.js' ) ) {
			echo '<div class="wrap"><h1>ALASTOR</h1><p>' . esc_html__( 'The interface files are missing (admin/build). Protection keeps running. Install the plugin again from its ZIP file.', 'alastor' ) . '</p></div>';
		} else {
			echo '<noscript><div class="wrap"><p>' . esc_html__( 'ALASTOR needs JavaScript for this page. Protection runs without it.', 'alastor' ) . '</p></div></noscript>';
		}
		echo '</div>';
		$notices = self::$held;
		if ( '' !== trim( wp_strip_all_tags( $notices ) ) ) {
			// WordPress moves notices behind .wp-header-end, which is why that marker is here.
			echo '<div id="alastor-other-notices" class="wrap"><h2>' . esc_html__( 'Messages from WordPress and other plugins', 'alastor' ) . '</h2><hr class="wp-header-end">' . $notices . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- output of other plugins, unchanged.
		}
	}

	private static string $held = '';

	public static function hold(): void {
		if ( ! self::$buffer ) {
			self::$buffer = ob_start();
		}
	}

	public static function release(): void {
		if ( self::$buffer ) {
			self::$held   = (string) ob_get_clean();
			self::$buffer = false;
		}
	}

	public static function off_notice(): void {
		if ( ! current_user_can( Plugin::CAP ) ) {
			return;
		}
		if ( Plugin::disabled() ) {
			echo '<div class="notice notice-error"><p>' . esc_html__( 'ALASTOR protection is off because ALASTOR_DISABLE is set in wp-config.php. Remove that line to switch it on again.', 'alastor' ) . '</p></div>';
		} elseif ( Plugin::errors() ) {
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'A part of ALASTOR did not start, so its protection is off.', 'alastor' ) . ' <a href="' . esc_url( admin_url( 'admin.php?page=alastor#/diagnostics' ) ) . '">' . esc_html__( 'See Diagnostics', 'alastor' ) . '</a></p></div>';
		}
	}

	/** One notice after the activation, for one person who may use ALASTOR. It comes once and leads nobody away by force. */
	public static function welcome(): void {
		if ( ! get_option( Lifecycle::WELCOME ) || ! current_user_can( Plugin::CAP ) || Plugin::disabled() ) {
			return;
		}
		delete_option( Lifecycle::WELCOME );
		echo '<div class="notice notice-info is-dismissible"><p>' . esc_html__( 'ALASTOR is on. The first check looks at your files, your database and your settings. It changes nothing.', 'alastor' ) . ' <a href="' . esc_url( admin_url( 'admin.php?page=' . self::PAGE ) ) . '">' . esc_html__( 'Go to the first check', 'alastor' ) . '</a></p></div>';
	}

	public static function links( array $links ): array {
		array_unshift( $links, '<a href="' . esc_url( admin_url( 'admin.php?page=alastor' ) ) . '">' . esc_html__( 'Open', 'alastor' ) . '</a>' );
		return $links;
	}

	private static function icon(): string {
		$file = ALASTOR_DIR . 'assets/brand/alastor-menu-icon.svg';
		return is_file( $file ) ? 'data:image/svg+xml;base64,' . base64_encode( (string) file_get_contents( $file ) ) : 'dashicons-shield';
	}
}
