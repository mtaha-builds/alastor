<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

defined( 'ABSPATH' ) || exit;

/** A storage that belongs to the owner of the site. Paths look like "<backup>/<file>". */
interface Target {

	/** Names this storage in the backup list. */
	public function id(): string;

	/** Largest piece for one send() of a file with this size. */
	public function piece( int $total ): int;

	/** Sends the next piece. $state starts empty and is passed on; repeating a piece is safe. */
	public function send( string $path, string $data, int $offset, int $total, array $state ): array;

	/** Gives up a file that is only partly there. */
	public function abort( string $path, array $state ): void;

	/** Null when the file does not exist. */
	public function size( string $path ): ?int;

	public function read( string $path, int $offset, int $length ): string;

	public function delete( string $path ): void;

	public function remove_folder( string $name ): void;

	/** @return string[] Names of the backups in this storage. */
	public function folders(): array;
}
