<?php
/**
 * Runs when the plugin is deleted. Data is removed only if the owner
 * chose that under Settings.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

require_once __DIR__ . '/alastor.php';

if ( class_exists( '\Alastor\Core\Lifecycle' ) ) {
	\Alastor\Core\Lifecycle::uninstall();
}
