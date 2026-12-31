<?php
/**
 * Plugin Name: ALASTOR early start
 * Description: Lets the ALASTOR firewall check requests before other plugins run. Switch it on and off under ALASTOR, Firewall, Settings.
 * Version:     1.0.0
 * Author:      Muhammad Taha
 * License:     GPL-2.0-or-later
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

defined( 'ABSPATH' ) || exit;

call_user_func( static function () {
	$plugin = 'alastor/alastor.php';
	$file   = WP_PLUGIN_DIR . '/' . $plugin;
	$active = in_array( $plugin, (array) get_option( 'active_plugins', array() ), true )
		|| ( is_multisite() && array_key_exists( $plugin, (array) get_site_option( 'active_sitewide_plugins', array() ) ) );
	if ( ! $active || ! is_file( $file ) || wp_installing() || ( function_exists( 'wp_is_recovery_mode' ) && wp_is_recovery_mode() ) ) {
		return;
	}
	wp_register_plugin_realpath( $file );
	require_once $file;
	if ( class_exists( 'Alastor\Firewall\Guard' ) ) {
		\Alastor\Firewall\Guard::early();
	}
} );
