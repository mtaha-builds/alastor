<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Base class of every module. A module is a folder in includes/ with a
 * Module.php; the core finds it by itself.
 */
abstract class Module {

	/** Lower-case id. It is also the name of the settings section. */
	abstract public function id(): string;

	abstract public function label(): string;

	/** Adds hooks. Runs at plugins_loaded, not at all when ALASTOR_DISABLE is set. */
	abstract public function boot(): void;

	/** Default settings of this section. */
	public function defaults(): array {
		return [];
	}

	/** Names of settings that are stored encrypted and never sent to the browser. */
	public function secrets(): array {
		return [];
	}

	/**
	 * Cleans the settings before they are saved. Throw \InvalidArgumentException
	 * with a message for the user to refuse the whole save.
	 */
	public function sanitize( array $in, array $old ): array {
		return Settings::coerce( $in, $this->defaults() );
	}

	/** CREATE TABLE statements in the format dbDelta() needs. */
	public function schema( string $charset, string $prefix ): array {
		return [];
	}

	public function routes( Rest $r ): void {}

	/** @return JobHandler[] */
	public function jobs(): array {
		return [];
	}

	/** hook => [ 'interval' => schedule name or 'off', 'callback' => callable, 'at' => optional 'HH:MM' site time ]. */
	public function cron(): array {
		return [];
	}

	public function overview(): array {
		return [];
	}

	/** name => callable( array $args, array $assoc ). */
	public function commands(): array {
		return [];
	}

	/** Rows for the privacy screen: data, purpose, stored, retention, leaves_site (bool). */
	public function privacy(): array {
		return [];
	}

	public function activate(): void {}

	public function deactivate(): void {}

	public function uninstall(): void {}
}
