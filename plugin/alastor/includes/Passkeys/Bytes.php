<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Passkeys;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

defined( 'ABSPATH' ) || exit;

/** A byte string from CBOR. */
final class Bytes {

	public function __construct( public readonly string $raw ) {}

	/** The content of a value that must be bytes. */
	public static function of( mixed $value, string $reason ): string {
		return $value instanceof self ? $value->raw : throw new Refused( $reason );
	}
}
