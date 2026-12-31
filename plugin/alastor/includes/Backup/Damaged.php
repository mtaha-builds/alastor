<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

defined( 'ABSPATH' ) || exit;

/** A backup that does not match its own records. Trying again does not help. */
final class Damaged extends \RuntimeException {}
