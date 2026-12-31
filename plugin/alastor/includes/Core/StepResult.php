<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * What a job step returns.
 */
final class StepResult {

	/** @var string[] */
	public array $warnings = [];

	private function __construct(
		public readonly array $checkpoint,
		public readonly bool $finished,
		public readonly ?int $done = null,
		public readonly ?int $total = null,
		public readonly ?string $phase = null
	) {}

	public static function next( array $checkpoint, int $done, ?int $total = null, string $phase = '' ): self {
		return new self( $checkpoint, false, $done, $total, $phase );
	}

	public static function done( array $checkpoint = [] ): self {
		return new self( $checkpoint, true );
	}

	/** Adds a warning. The job then ends as "completed with warnings". */
	public function warn( string $text ): self {
		$this->warnings[] = $text;
		return $this;
	}
}
