<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Long-running work, cut into steps that are safe to repeat.
 */
interface JobHandler {

	/** Unique id, for example "scanner.scan". */
	public function type(): string;

	public function label(): string;

	/** @return array First checkpoint. */
	public function start( Job $job ): array;

	public function step( Job $job, array $checkpoint, Budget $budget ): StepResult;

	/** @return array Summary, kept with the job. */
	public function finish( Job $job, array $checkpoint ): array;
}
