<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Passkeys;

defined( 'ABSPATH' ) || exit;

/**
 * A passkey message that was not accepted. The reason goes to the log; the
 * person at the login page always sees the same sentence.
 */
final class Refused extends \RuntimeException {

	public function __construct( public readonly string $reason ) {
		parent::__construct( $reason );
	}
}
