<?php
/**
 * Gives a test its own empty copies of the ALASTOR tables and of the options, so
 * that it sees only its own entries and tests that run at the same time do not
 * meet.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

trait OwnTables {

	private static array $own_names = [];

	private static function own_tables_on(): void {
		global $wpdb;
		self::$own_names = [ $wpdb->prefix, $wpdb->options ];
		$prefix          = 'alt' . getmypid() . '_';
		foreach ( \Alastor\Core\Db::tables() as $table ) {
			$wpdb->query( "CREATE TABLE `$prefix" . substr( $table, strlen( $wpdb->prefix ) ) . "` LIKE `$table`" );
		}
		$wpdb->query( "CREATE TABLE `{$prefix}options` LIKE `{$wpdb->options}`" );
		$wpdb->query( "INSERT INTO `{$prefix}options` SELECT * FROM `{$wpdb->options}` WHERE option_name NOT LIKE 'alastor\\_chain%' AND option_name NOT LIKE 'alastor\\_export%' AND option_name NOT LIKE 'alastor\\_fleet%'" );
		$wpdb->prefix  = $prefix;
		$wpdb->options = $prefix . 'options';
		wp_cache_flush();
	}

	private static function own_tables_off(): void {
		global $wpdb;
		if ( ! self::$own_names ) {
			return;
		}
		foreach ( \Alastor\Core\Db::tables() as $table ) {
			$wpdb->query( "DROP TABLE `$table`" );
		}
		$wpdb->query( "DROP TABLE `{$wpdb->options}`" );
		[ $wpdb->prefix, $wpdb->options ] = self::$own_names;
		self::$own_names                  = [];
		wp_cache_flush();
	}
}
