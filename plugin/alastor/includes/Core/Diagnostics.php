<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

defined( 'ABSPATH' ) || exit;

/**
 * Facts about the installation for support, without secrets or server paths.
 */
final class Diagnostics {

	public static function report(): array {
		global $wpdb;
		$tables = [];
		foreach ( Db::tables() as $table ) {
			$tables[] = [ 'name' => substr( $table, strlen( $wpdb->prefix ) ), 'rows' => (int) $wpdb->get_var( 'SELECT COUNT(*) FROM `' . esc_sql( $table ) . '`' ) ]; // phpcs:ignore
		}
		$want = [];
		foreach ( Db::statements( '' ) as $sql ) {
			if ( preg_match( '/CREATE TABLE\s+`?([A-Za-z0-9_$]+)/i', $sql, $m ) ) {
				$want[] = substr( $m[1], strlen( $wpdb->prefix ) );
			}
		}
		$crons = [];
		foreach ( Cron::events() as $hook => $event ) {
			$next    = wp_next_scheduled( $hook );
			$crons[] = [ 'hook' => $hook, 'interval' => (string) ( $event['interval'] ?? '' ), 'next_at' => $next ?: null, 'overdue' => $next && $next < time() - 900 ];
		}
		$unreadable = [];
		foreach ( Settings::sections() as $id ) {
			foreach ( Settings::section( $id ) as $key => $value ) {
				if ( Crypto::is_encrypted( $value ) && null === Crypto::decrypt( $value ) ) {
					$unreadable[] = "$id.$key";
				}
			}
		}
		foreach ( Plugin::folders() as $folder ) {
			Rules::load( strtolower( $folder ) );
		}
		$faults = Plugin::errors();
		$dir    = Vault::dir( false );
		return Redact::data( [
			'generated_at' => time(),
			'versions'     => [
				'alastor'     => ALASTOR_VERSION,
				'wordpress' => get_bloginfo( 'version' ),
				'php'       => PHP_VERSION,
				'database'  => (string) $wpdb->get_var( 'SELECT VERSION()' ),
				'server'    => (string) preg_replace( '/[^A-Za-z0-9.\/ _()-].*/', '', (string) ( $_SERVER['SERVER_SOFTWARE'] ?? '' ) ), // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
				'theme'     => get_stylesheet() . ' ' . wp_get_theme()->get( 'Version' ),
			],
			'php'          => [
				'interface'          => PHP_SAPI,
				'memory_limit'       => (string) ini_get( 'memory_limit' ),
				'max_execution_time' => (int) ini_get( 'max_execution_time' ),
				'extensions'         => array_map( 'extension_loaded', array_combine( $ext = [ 'sodium', 'curl', 'openssl', 'zip', 'mbstring', 'tokenizer', 'fileinfo', 'intl', 'mysqli' ], $ext ) ),
			],
			'wordpress'    => [
				'multisite'         => is_multisite(),
				'environment'       => wp_get_environment_type(),
				'debug'             => defined( 'WP_DEBUG' ) && WP_DEBUG,
				'object_cache'      => (bool) wp_using_ext_object_cache(),
				'wp_cron_disabled'  => defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON,
				'file_edit_allowed' => ! ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ),
				'plugins_active'    => count( (array) get_option( 'active_plugins', [] ) ),
			],
			'switches'     => [ 'ALASTOR_DISABLE' => Plugin::disabled(), 'ALASTOR_FIREWALL_DISABLE' => Plugin::firewall_disabled() ],
			'modules'      => array_map( static fn( $id ) => [ 'id' => $id, 'rules' => Rules::versions( strtolower( explode( '\\', get_class( Plugin::module( $id ) ) )[1] ) ) ], array_keys( Plugin::modules() ) ),
			'module_errors' => $faults,
			'rule_errors'  => Rules::errors(),
			'tables'       => $tables,
			'tables_missing' => array_values( array_diff( $want, array_column( $tables, 'name' ) ) ),
			'cron'         => $crons,
			'jobs'         => array_map( static fn( $j ) => [ 'id' => $j->id, 'type' => $j->type, 'state' => $j->state, 'phase' => $j->phase, 'heartbeat_at' => $j->heartbeat_at, 'error' => $j->error ], Jobs::history( '', 15 ) ),
			'vault'        => [ 'ready' => null !== $dir && is_writable( $dir ), 'outside_web_root' => Vault::is_outside_web_root(), 'entries' => count( Vault::list( [ 'state' => 'stored', 'limit' => 1000 ] ) ) ],
			'unreadable_settings' => $unreadable,
			'contacts'     => Http::hosts(),
			'errors'       => array_values( array_reverse( ErrorLog::all() ) ),
		] );
	}

	/** Can the site reach itself? Background jobs use that; without it they wait for WP-Cron or the open page. */
	public static function loopback(): array {
		$start  = microtime( true );
		$answer = wp_remote_post( admin_url( 'admin-ajax.php' ), Jobs::loopback_args( 0 ) + [ 'timeout' => 8 ] );
		$ok     = ! is_wp_error( $answer ) && 'alastor-ok' === trim( wp_remote_retrieve_body( $answer ) );
		return [
			'ok'      => $ok,
			'ms'      => (int) ( ( microtime( true ) - $start ) * 1000 ),
			'message' => $ok
				? __( 'Background requests work.', 'alastor' )
				: __( 'The site cannot reach itself. Jobs still run through WP-Cron and while this page is open, but slower.', 'alastor' ) . ' ' . Redact::text( is_wp_error( $answer ) ? $answer->get_error_message() : 'HTTP ' . wp_remote_retrieve_response_code( $answer ) ),
		];
	}
}
