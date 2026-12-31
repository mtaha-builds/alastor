<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Geo;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Budget;
use Alastor\Core\Http;
use Alastor\Core\Job;
use Alastor\Core\JobCleanup;
use Alastor\Core\JobHandler;
use Alastor\Core\StepResult;

defined( 'ABSPATH' ) || exit;

/**
 * Downloads the country data and turns it into a range file. The old file stays
 * in use until the new one is complete and checked.
 */
final class UpdateJob implements JobHandler, JobCleanup {

	private const MAX_GZ  = 40 * MB_IN_BYTES;
	private const MAX_CSV = 250 * MB_IN_BYTES;
	/** Fewer ranges than this means the file is broken. Tests lower it. */
	public static int $least = 50000;

	public function type(): string {
		return 'geo_update';
	}

	public function label(): string {
		return __( 'Country data update', 'alastor' );
	}

	public function start( Job $job ): array {
		if ( 'off' === \Alastor\Core\Settings::get( 'geo.mode', 'off' ) ) {
			return [ 'phase' => 'off' ];
		}
		Files::clean( 'work' );
		Data::save( [ 'tried_at' => time(), 'error' => '' ] );
		return [ 'phase' => 'download', 'work' => Files::dir() . '/work-' . bin2hex( random_bytes( 6 ) ), 'month' => gmdate( 'Y-m' ), 'at' => 0, 's4' => 0, 's6' => 0, 'open' => null, 'last' => [ '', '' ] ];
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		if ( 'off' === $c['phase'] || 'off' === \Alastor\Core\Settings::get( 'geo.mode', 'off' ) ) {
			Files::clean( 'work' );
			return StepResult::done( $c )->warn( __( 'Country rules are off, so nothing was downloaded.', 'alastor' ) );
		}
		return match ( $c['phase'] ) {
			'download' => $this->download( $c ),
			'unpack'   => $this->unpack( $c ),
			'read'     => $this->read( $c, $budget ),
			default    => $this->build( $c ),
		};
	}

	private function download( array $c ): StepResult {
		$got = Http::get( self::url( $c['month'] ), [ 'stream_to' => $c['work'] . '.gz', 'max_bytes' => self::MAX_GZ, 'timeout' => 60 ] );
		if ( is_wp_error( $got ) && 404 === ( $got->get_error_data()['http_status'] ?? 0 ) && gmdate( 'Y-m' ) === $c['month'] ) {
			$c['month'] = gmdate( 'Y-m', strtotime( gmdate( 'Y-m-01' ) . ' UTC -1 day' ) ); // This month's file is not out yet.
			return StepResult::next( $c, 0, null, __( 'Downloading', 'alastor' ) );
		}
		if ( is_wp_error( $got ) ) {
			Data::save( [ 'error' => $got->get_error_message() ] );
			throw new \RuntimeException( $got->get_error_message() );
		}
		$c['phase'] = 'unpack';
		return StepResult::next( $c, 0, null, __( 'Unpacking', 'alastor' ) );
	}

	public static function url( string $month ): string {
		return 'https://' . Data::HOST . "/free/dbip-country-lite-$month.csv.gz";
	}

	private function unpack( array $c ): StepResult {
		$in  = gzopen( $c['work'] . '.gz', 'rb' );
		$out = fopen( $c['work'] . '.csv', 'wb' );
		$n   = 0;
		while ( $in && $out && ! gzeof( $in ) ) {
			$part = gzread( $in, MB_IN_BYTES );
			$n   += strlen( (string) $part );
			if ( false === $part || '' === $part || $n > self::MAX_CSV || fwrite( $out, $part ) !== strlen( $part ) ) {
				throw new \RuntimeException( __( 'The downloaded file could not be unpacked.', 'alastor' ) );
			}
		}
		if ( ! $in || ! $out || ! fclose( $out ) ) {
			throw new \RuntimeException( __( 'The downloaded file could not be unpacked.', 'alastor' ) );
		}
		gzclose( $in );
		touch( $c['work'] . '.v4' );
		touch( $c['work'] . '.v6' );
		$c['phase'] = 'read';
		$c['size']  = $n;
		return StepResult::next( $c, 0, $n, __( 'Reading ranges', 'alastor' ) );
	}

	/** Reads "first,last,CC" lines. Files are cut back to the checkpoint first, so a repeated step gives the same result. */
	private function read( array $c, Budget $budget ): StepResult {
		$in  = fopen( $c['work'] . '.csv', 'rb' );
		$out = [ 4 => fopen( $c['work'] . '.v4', 'r+b' ), 16 => fopen( $c['work'] . '.v6', 'r+b' ) ];
		if ( ! $in || ! $out[4] || ! $out[16] ) {
			throw new \RuntimeException( __( 'The working files of the update are gone. Start it again.', 'alastor' ) );
		}
		foreach ( [ 4 => 's4', 16 => 's6' ] as $len => $key ) {
			ftruncate( $out[ $len ], $c[ $key ] );
			fseek( $out[ $len ], $c[ $key ] );
		}
		fseek( $in, $c['at'] );
		$last = [ 4 => (string) hex2bin( $c['last'][0] ), 16 => (string) hex2bin( $c['last'][1] ) ];
		$open = $c['open'] ? [ (string) hex2bin( $c['open'][0] ), (string) hex2bin( $c['open'][1] ), $c['open'][2] ] : null;
		$text = [ 4 => '', 16 => '' ];
		$rows = 0;
		$end  = false;
		while ( true ) {
			$line = fgets( $in, 256 );
			if ( false === $line ) {
				$end = true;
				break;
			}
			$p = explode( ',', trim( $line ) );
			if ( [ '' ] === $p ) {
				continue;
			}
			$a   = 3 === count( $p ) ? @inet_pton( $p[0] ) : false; // phpcs:ignore
			$b   = false !== $a ? @inet_pton( $p[1] ) : false; // phpcs:ignore
			$len = false !== $b ? strlen( $a ) : 0;
			if ( ! $len || strlen( $b ) !== $len || strcmp( $a, $b ) > 0 || strcmp( $a, $last[ $len ] ) <= 0 && '' !== $last[ $len ] || ! preg_match( '/^[A-Z]{2}$/', $p[2] ) ) {
				Data::save( [ 'error' => __( 'The downloaded data has an unexpected format.', 'alastor' ) ] );
				throw new \RuntimeException( __( 'The downloaded data has an unexpected format. The data in use was not changed.', 'alastor' ) );
			}
			$last[ $len ] = $b;
			if ( 'ZZ' !== $p[2] ) { // ZZ stands for "not assigned".
				if ( $open && $open[2] === $p[2] && strlen( $open[0] ) === $len && RangeFile::next( $open[1] ) === $a ) {
					$open[1] = $b;
				} else {
					if ( $open ) {
						$text[ strlen( $open[0] ) ] .= implode( '', $open );
					}
					$open = [ $a, $b, $p[2] ];
				}
			}
			if ( 0 === ++$rows % 2000 && ! $budget->ok() ) {
				break;
			}
		}
		if ( $end && $open ) {
			$text[ strlen( $open[0] ) ] .= implode( '', $open );
			$open = null;
		}
		foreach ( $text as $len => $part ) {
			if ( fwrite( $out[ $len ], $part ) !== strlen( $part ) || ! fclose( $out[ $len ] ) ) {
				throw new \RuntimeException( __( 'The data file could not be written. The disk may be full.', 'alastor' ) );
			}
		}
		$c['at']    = (int) ftell( $in );
		$c['s4']   += strlen( $text[4] );
		$c['s6']   += strlen( $text[16] );
		$c['last']  = [ bin2hex( $last[4] ), bin2hex( $last[16] ) ];
		$c['open']  = $open ? [ bin2hex( $open[0] ), bin2hex( $open[1] ), $open[2] ] : null;
		$c['phase'] = $end ? 'build' : 'read';
		fclose( $in );
		return StepResult::next( $c, $c['at'], $c['size'], $end ? __( 'Building the lookup file', 'alastor' ) : __( 'Reading ranges', 'alastor' ) );
	}

	private function build( array $c ): StepResult {
		$n4 = intdiv( $c['s4'], 10 );
		$n6 = intdiv( $c['s6'], 34 );
		if ( $n4 < self::$least ) {
			Data::save( [ 'error' => __( 'The downloaded data is incomplete.', 'alastor' ) ] );
			throw new \RuntimeException( __( 'The downloaded data is incomplete. The data in use was not changed.', 'alastor' ) );
		}
		$file = Files::new_name( 'country' );
		RangeFile::assemble( $c['work'] . '.v4', $c['work'] . '.v6', $file );
		Data::save( [ 'file' => $file, 'month' => $c['month'], 'built_at' => time(), 'v4' => $n4, 'v6' => $n6, 'error' => '' ] );
		Files::clean( 'country', $file );
		Files::clean( 'work' );
		return StepResult::done( [ 'month' => $c['month'], 'v4' => $n4, 'v6' => $n6 ] );
	}

	public function finish( Job $job, array $c ): array {
		return [ 'month' => $c['month'] ?? '', 'ranges4' => $c['v4'] ?? 0, 'ranges6' => $c['v6'] ?? 0 ];
	}

	public function cleanup( Job $job, array $c ): void {
		Files::clean( 'work' );
	}
}
