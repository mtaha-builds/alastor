<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Optional: implement it next to JobHandler when a cancelled or failed job
 * leaves temporary files or rows behind.
 */
interface JobCleanup {

	public function cleanup( Job $job, array $checkpoint ): void;
}
