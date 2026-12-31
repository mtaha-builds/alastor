<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Optional: a job that the admin app may start with POST /jobs. Use it only for
 * work that changes nothing on the site, for example a scan. Everything else is
 * started by the module from its own $r->confirmed() route.
 */
interface StartableJob extends JobHandler {

	/**
	 * Checks what the browser sent and returns the scope of the job. Take known
	 * keys only and check every value; $input can contain anything.
	 *
	 * @return array|\WP_Error
	 */
	public function scope( array $input ): array|\WP_Error;
}
