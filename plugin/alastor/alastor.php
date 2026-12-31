<?php
/**
 * Plugin Name:       ALASTOR
 * Description:       Malware scanner, file changes, firewall, login protection, help after a hack, and backup. Runs on your own server.
 * Version:           1.0.1
 * Requires at least: 6.5
 * Requires PHP:      8.2
 * Author:            Muhammad Taha
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       alastor
 * Domain Path:       /languages
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 *
 * This file keeps to syntax that old PHP versions can parse, so an
 * unsupported server gets a message instead of a fatal error.
 */

defined( 'ABSPATH' ) || exit;

if ( defined( 'ALASTOR_VERSION' ) ) {
	return;
}

define( 'ALASTOR_VERSION', '1.0.1' );
define( 'ALASTOR_FILE', __FILE__ );
define( 'ALASTOR_DIR', str_replace( '\\', '/', __DIR__ ) . '/' );
define( 'ALASTOR_MIN_PHP', '8.2' );
define( 'ALASTOR_MIN_WP', '6.5' );

if ( version_compare( PHP_VERSION, ALASTOR_MIN_PHP, '<' ) || version_compare( get_bloginfo( 'version' ), ALASTOR_MIN_WP, '<' ) ) {
	add_action( 'admin_notices', 'alastor_requirements_notice' );
	return;
}

require_once __DIR__ . '/includes/Core/Autoload.php';
\Alastor\Core\Autoload::register( __DIR__ . '/includes/' );
\Alastor\Core\Plugin::start();

/**
 * Tells an administrator why ALASTOR did not start.
 */
function alastor_requirements_notice() {
	if ( current_user_can( 'activate_plugins' ) ) {
		/* translators: 1: WordPress version, 2: PHP version. */
		$text = sprintf( __( 'ALASTOR did not start. It needs WordPress %1$s and PHP %2$s or newer.', 'alastor' ), ALASTOR_MIN_WP, ALASTOR_MIN_PHP );
		echo '<div class="notice notice-error"><p>' . esc_html( $text ) . '</p></div>';
	}
}
