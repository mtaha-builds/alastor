<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Live;

use Alastor\Core\Audit;
use Alastor\Core\Cron;
use Alastor\Core\Vault;

defined( 'ABSPATH' ) || exit;

/**
 * Whether the view is on, until when, and where the file is. It always has an end, so nobody forgets it.
 */
final class State {

	public const OPTION = 'alastor_live';
	public const HOURS  = [ 1, 8, 24, 168 ];
	public const KEEP   = [ 15, 60, 360, 1440 ];

	/** @return array{until:int,since:int,keep:int,file:string}|null */
	public static function get(): ?array {
		$s = get_option( self::OPTION, null );
		// A copy of the site brings this option along. The file of the original is not its own.
		return is_array( $s ) && isset( $s['until'], $s['since'], $s['keep'], $s['file'], $s['site'] ) && self::site() === $s['site'] ? $s : null;
	}

	public static function on(): bool {
		$s = self::get();
		return null !== $s && $s['until'] > time();
	}

	public static function file(): string {
		return (string) ( self::get()['file'] ?? '' );
	}

	/** @param int $hours How long it records. @param int $keep Minutes for which a line is kept. */
	public static function start( int $hours, int $keep ): true|\WP_Error {
		if ( ! in_array( $hours, self::HOURS, true ) || ! in_array( $keep, self::KEEP, true ) ) {
			return new \WP_Error( 'alastor_invalid', __( 'Choose one of the given times.', 'alastor' ), [ 'status' => 400 ] );
		}
		self::remove();
		$dir = Vault::dir();
		if ( null === $dir || ( ! is_dir( "$dir/live" ) && ! @mkdir( "$dir/live", 0700 ) && ! is_dir( "$dir/live" ) ) ) { // phpcs:ignore
			return new \WP_Error( 'alastor_live', __( 'ALASTOR has no folder it can write to. See Diagnostics.', 'alastor' ), [ 'status' => 500 ] );
		}
		$file = "$dir/live/" . bin2hex( random_bytes( 16 ) ) . '.jlive';
		if ( ! ( new Ring( $file ) )->create() ) {
			return new \WP_Error( 'alastor_live', __( 'The file for the live view could not be written.', 'alastor' ), [ 'status' => 500 ] );
		}
		update_option( self::OPTION, [ 'until' => time() + $hours * HOUR_IN_SECONDS, 'since' => time(), 'keep' => $keep, 'file' => $file, 'site' => self::site() ], true );
		Cron::schedule();
		Audit::log( 'live.started', 'live view', 'success', [ 'hours' => $hours, 'keep_minutes' => $keep ], 'notice' );
		return true;
	}

	/** Ends it and deletes everything it recorded. */
	public static function stop( string $how = 'admin' ): void {
		if ( null === get_option( self::OPTION, null ) ) {
			return;
		}
		if ( ! self::remove() ) {
			return; // Another request was faster.
		}
		Cron::schedule();
		Audit::log( 'live.stopped', 'live view', 'success', [ 'how' => $how ], 'info' );
	}

	/** Deletes lines that are too old, and everything once the time is over. */
	public static function tidy(): void {
		$s = self::get();
		if ( ! $s || $s['until'] <= time() ) {
			self::stop( 'time over' );
			return;
		}
		$before = ( time() - $s['keep'] * MINUTE_IN_SECONDS ) * 1000;
		( new Ring( $s['file'] ) )->wipe( static fn( string $line ) => (int) substr( $line, 5 ) < $before ); // {"t":1766...
	}

	private static function remove(): bool {
		$s    = self::get();
		$gone = delete_option( self::OPTION );
		if ( $s && preg_match( '~/live/[0-9a-f]{32}\.jlive$~', $s['file'] ) && is_file( $s['file'] ) ) {
			@unlink( $s['file'] ); // phpcs:ignore
			@rmdir( dirname( $s['file'] ) ); // phpcs:ignore -- only when it is empty.
		}
		return $gone;
	}

	private static function site(): string {
		return md5( ABSPATH . '|' . get_current_blog_id() );
	}
}
