<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Settings sections that belong to the core. They behave like modules but are
 * not listed as such.
 */
final class Core {

	/** @return array<string,Module> */
	public static function sections(): array {
		static $list = null;
		return $list ??= [
			'general'       => new General(),
			'notifications' => new Notifications(),
		];
	}
}
