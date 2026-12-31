<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 *
 * For tests that change real settings of the test site. Everything they write lies in one transaction that is
 * never committed. The database takes it back at the end, after a failure, and even when PHP is stopped halfway.
 */

trait UndoesEverything {

	private ?WP_Hook $undo_hooks = null;

	private function begin(): void {
		global $wpdb, $wp_filter;
		$engine = $wpdb->get_var( $wpdb->prepare( 'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s', $wpdb->options ) );
		if ( 'innodb' !== strtolower( (string) $engine ) ) {
			$this->markTestSkipped( 'Needs InnoDB, so that the settings of this site can be put back.' );
		}
		// Saving settings also makes or removes files, such as the decoy file. No transaction brings those back.
		$this->undo_hooks = $wp_filter['alastor_settings_saved'] ?? null;
		unset( $wp_filter['alastor_settings_saved'] );
		$wpdb->query( 'START TRANSACTION' );
	}

	private function undo(): void {
		global $wpdb, $wp_filter;
		$wpdb->query( 'ROLLBACK' );
		wp_cache_flush();
		if ( $this->undo_hooks ) {
			$wp_filter['alastor_settings_saved'] = $this->undo_hooks;
		}
	}
}
