<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Persistence;

use Alastor\Core\Budget;

defined( 'ABSPATH' ) || exit;

/**
 * One place where code or access can stay on a site. A surface reads; it never changes anything.
 */
abstract class Surface {

	abstract public function id(): string;

	abstract public function label(): string;

	/** files, schedule, accounts or database. */
	abstract public function group(): string;

	/**
	 * What the coverage list says: checks (what is read), needs (permissions), limits (what stays unseen),
	 * doubt (when a result can be harmless), fix (what ALASTOR can change).
	 *
	 * @return array{checks:string,needs:string,limits:string,doubt:string,fix:string}
	 */
	abstract public function about(): array;

	/**
	 * Reads the next part. Called with [] first, then with the returned state until "done".
	 *
	 * Item: key, label, hash (text that identifies this state), data (shown in the interface), object_type, object;
	 * optional: signals (list of Surfaces::signal()), new and changed (a signal, null, or a closure that gets the known
	 * data), keep (value for a later restore, stored encrypted), actions, recommendation, limitation, method.
	 *
	 * @return array{items:array[],state:array,done:bool,skipped?:array[],problem?:string}
	 */
	abstract public function scan( array $state, Budget $budget ): array;

	/** Cheap enough for the hourly check. */
	public function quick(): bool {
		return true;
	}

	/** What an attacker gains here: request, visit, schedule, access or visitors. */
	abstract public function effect(): string;

	/** @param array[] $items */
	protected static function all( array $items, string $problem = '' ): array {
		return [ 'items' => $items, 'state' => [], 'done' => true, 'problem' => $problem ];
	}
}
