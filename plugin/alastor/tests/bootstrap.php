<?php
/**
 * Loads the WordPress install named in ALASTOR_TEST_WP. Use a test site: the
 * tests write to its database and remove what they created.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

$alastor_wp = rtrim( str_replace( '\\', '/', (string) getenv( 'ALASTOR_TEST_WP' ) ), '/' );
if ( '' === $alastor_wp || ! is_file( $alastor_wp . '/wp-load.php' ) ) {
	fwrite( STDERR, "Set ALASTOR_TEST_WP to the folder of a WordPress test site.\n" );
	exit( 1 );
}

$_SERVER['HTTP_HOST']   = $_SERVER['HTTP_HOST'] ?? ( getenv( 'ALASTOR_TEST_HOST' ) ?: 'localhost' );
$_SERVER['REQUEST_URI'] = $_SERVER['REQUEST_URI'] ?? '/';
$_SERVER['REMOTE_ADDR'] = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';

// PHPUnit includes this file inside a function, so WordPress globals need to be declared.
global $wp, $wpdb, $wp_query, $wp_the_query, $wp_rewrite, $wp_filter, $wp_actions, $wp_filters, $wp_current_filter,
	$wp_version, $wp_db_version, $table_prefix, $blog_id, $current_user, $wp_roles, $wp_object_cache, $wp_locale,
	$wp_plugin_paths, $wp_post_types, $wp_taxonomies, $shortcode_tags, $wp_widget_factory, $wp_rest_server, $pagenow;

require $alastor_wp . '/wp-load.php';

if ( ! class_exists( \Alastor\Core\Plugin::class ) ) {
	fwrite( STDERR, "Activate ALASTOR on the test site first.\n" );
	exit( 1 );
}
if ( 'production' === wp_get_environment_type() ) {
	fwrite( STDERR, "This site says it is a production site. Set WP_ENVIRONMENT_TYPE to \"local\" on a test site.\n" );
	exit( 1 );
}

// The tests answer for WordPress.org themselves. WporgConsentTest looks at the setting without this.
add_filter( 'alastor_may_ask_wporg', '__return_true' );

// No mail leaves the tests, and jobs are driven by the tests themselves.
add_filter( 'pre_wp_mail', static function ( $done, $mail ) {
	$GLOBALS['alastor_test_mail'][] = $mail;
	return true;
}, 10, 2 );
\Alastor\Core\Lifecycle::maybe_upgrade();
