<?php
/**
 * Keeps the ALASTOR settings of a test in memory, so that tests that run at the
 * same time, and the settings of the test site, do not disturb each other.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

trait OwnSettings {

	private array $own_settings = [];

	private function own_settings_on(): void {
		$this->own_settings = [];
		add_filter( 'pre_option_alastor_settings', [ $this, 'own_settings_read' ] );
		add_filter( 'pre_update_option_alastor_settings', [ $this, 'own_settings_write' ], 10, 2 );
	}

	private function own_settings_off(): void {
		remove_filter( 'pre_option_alastor_settings', [ $this, 'own_settings_read' ] );
		remove_filter( 'pre_update_option_alastor_settings', [ $this, 'own_settings_write' ], 10 );
	}

	public function own_settings_read(): array {
		return $this->own_settings;
	}

	/** Returning the old value makes WordPress write nothing. */
	public function own_settings_write( $new, $old ) {
		$this->own_settings = (array) $new;
		return $old;
	}
}
