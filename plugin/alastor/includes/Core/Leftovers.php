<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

defined( 'ABSPATH' ) || exit;

/**
 * Deletes temporary files that ALASTOR wrote next to a file and could not move into place, because the server
 * stopped PHP in between. A copy of wp-config.php can be one of them. Only names that Paths::temp() makes count.
 */
final class Leftovers {

	private const STATE = 'alastor_leftovers';
	private const NAME  = '/^\.?alastor-[0-9a-f]{16}\.tmp(?:\.php)?$/D';

	/**
	 * The folders with the most important files are read in full every day. The rest of the site is read bit
	 * by bit: a run that has no time left goes on at the same place the next day.
	 *
	 * @param string[]|null $roots Folders to read, only given by tests, like $now.
	 * @return int Number of deleted files.
	 */
	public static function sweep( ?Budget $b = null, ?array $roots = null, ?int $now = null ): int {
		$b    ??= new Budget( 10 );
		$now  ??= time();
		$gone   = 0;
		$config = null === $roots ? Paths::config() : null;
		$first  = array_merge( $roots ?? [ ...Paths::roots(), WP_CONTENT_DIR ], $config ? [ dirname( $config ) ] : [] );
		$roots ??= Paths::roots();
		foreach ( array_unique( array_map( static fn( $d ) => rtrim( $d, '/' ), $first ) ) as $dir ) {
			foreach ( @scandir( $dir ) ?: [] as $name ) { // phpcs:ignore -- a folder may be closed.
				$gone += self::remove( $dir . '/' . $name, $now );
			}
		}
		$at = get_option( self::STATE );
		$at = is_array( $at ) && isset( $roots[ $at['root'] ?? -1 ] ) ? $at : [ 'root' => 0, 'state' => [] ];
		while ( isset( $roots[ $at['root'] ] ) && $b->ok() ) {
			$part  = Paths::walk( $roots[ $at['root'] ], (array) $at['state'], $b, [ 'max' => 2000 ] );
			foreach ( $part['files'] as $path ) {
				$gone += self::remove( $path, $now );
			}
			$at    = $part['done'] ? [ 'root' => $at['root'] + 1, 'state' => [] ] : [ 'root' => $at['root'], 'state' => $part['state'] ];
		}
		isset( $roots[ $at['root'] ] ) ? update_option( self::STATE, $at, false ) : delete_option( self::STATE );
		if ( $gone ) {
			Audit::log( 'file.leftovers_removed', 'site', 'success', [ 'count' => $gone ] );
		}
		return $gone;
	}

	private static function remove( string $path, int $now ): int {
		if ( ! preg_match( self::NAME, basename( $path ) ) || is_link( $path ) || ! is_file( $path ) ) {
			return 0;
		}
		clearstatcache( true, $path );
		// The file can carry the time of its original, so the time of its creation counts too.
		$age = $now - max( (int) filemtime( $path ), (int) filectime( $path ) );
		return $age > DAY_IN_SECONDS && @unlink( $path ) ? 1 : 0; // phpcs:ignore -- tried again tomorrow.
	}
}
