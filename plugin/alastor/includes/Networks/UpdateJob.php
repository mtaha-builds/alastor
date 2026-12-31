<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Networks;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Budget;
use Alastor\Core\Http;
use Alastor\Core\Job;
use Alastor\Core\JobCleanup;
use Alastor\Core\JobHandler;
use Alastor\Core\Settings;
use Alastor\Core\StepResult;
use Alastor\Geo\Files;
use Alastor\Geo\RangeFile;

defined( 'ABSPATH' ) || exit;

/**
 * Downloads the list of networks and turns it into two lookup files. The old
 * files stay in use until the new ones are complete and checked.
 */
final class UpdateJob implements JobHandler, JobCleanup {

	private const MAX_GZ  = 40 * MB_IN_BYTES;
	private const MAX_TSV = 300 * MB_IN_BYTES;
	/** Fewer ranges than this means the file is broken. Tests lower it. */
	public static int $least = 100000;

	public function type(): string {
		return 'networks_update';
	}

	public function label(): string {
		return __( 'Network data update', 'alastor' );
	}

	public function start( Job $job ): array {
		if ( ! Settings::get( 'networks.enabled', false ) ) {
			return [ 'phase' => 'off' ];
		}
		Files::clean( 'networkwork' );
		Data::save( [ 'tried_at' => time(), 'error' => '' ] );
		return [ 'phase' => 'download', 'work' => Files::dir() . '/networkwork-' . bin2hex( random_bytes( 6 ) ), 'edition' => 0, 'at' => 0, 's4' => 0, 's6' => 0, 'sn' => 0, 'open' => null, 'last' => [ '', '' ] ];
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		if ( 'off' === $c['phase'] || ! Settings::get( 'networks.enabled', false ) ) {
			Files::clean( 'networkwork' );
			return StepResult::done( [ 'phase' => 'off' ] )->warn( __( 'Network data is switched off, so nothing was downloaded.', 'alastor' ) );
		}
		return match ( $c['phase'] ) {
			'download' => $this->download( $c ),
			'read'     => $this->read( $c, $budget ),
			default    => $this->build( $c ),
		};
	}

	private function download( array $c ): StepResult {
		$got = Http::get( Data::URL, [ 'stream_to' => $c['work'] . '.gz', 'max_bytes' => self::MAX_GZ, 'timeout' => 90 ] );
		if ( is_wp_error( $got ) ) {
			$this->fail( $got->get_error_message() );
		}
		$date         = $got['headers']['last-modified'] ?? '';
		$c['edition'] = is_string( $date ) ? (int) strtotime( $date ) : 0;
		$c['phase']   = 'read';
		foreach ( [ 'v4', 'v6', 'names' ] as $part ) {
			file_put_contents( $c['work'] . '.' . $part, '' );
		}
		return StepResult::next( $c, 0, null, __( 'Reading ranges', 'alastor' ) );
	}

	/**
	 * Lines: first address, last address, number, country, name, with tabs between them. The packed file
	 * is read again up to the checkpoint, and the results are cut back to it, so a repeated step gives the same result.
	 */
	private function read( array $c, Budget $budget ): StepResult {
		$in  = @gzopen( $c['work'] . '.gz', 'rb' ); // phpcs:ignore
		$out = [];
		foreach ( [ 4 => [ 'v4', 's4' ], 16 => [ 'v6', 's6' ], 0 => [ 'names', 'sn' ] ] as $len => [ $part, $size ] ) {
			$h = @fopen( $c['work'] . '.' . $part, 'r+b' ); // phpcs:ignore
			if ( ! $h || ! $in ) {
				throw new \RuntimeException( __( 'The working files of the update are gone. Start it again.', 'alastor' ) );
			}
			ftruncate( $h, $c[ $size ] );
			fseek( $h, $c[ $size ] );
			$out[ $len ] = $h;
		}
		if ( $c['at'] > 0 ) {
			gzseek( $in, $c['at'] );
		}
		$last  = [ 4 => (string) hex2bin( $c['last'][0] ), 16 => (string) hex2bin( $c['last'][1] ) ];
		$open  = $c['open'] ? [ (string) hex2bin( $c['open'][0] ), (string) hex2bin( $c['open'][1] ), $c['open'][2] ] : null;
		$text  = [ 4 => '', 16 => '', 0 => '' ];
		$named = [];
		$rows  = 0;
		$end   = false;
		while ( true ) {
			$line = gzgets( $in, 4096 );
			if ( false === $line ) {
				$end = true;
				break;
			}
			$p = explode( "\t", rtrim( $line, "\r\n" ), 5 );
			if ( [ '' ] === $p ) {
				continue;
			}
			$a   = 5 === count( $p ) && ctype_digit( $p[2] ) && (int) $p[2] <= 0xFFFFFFFF ? @inet_pton( $p[0] ) : false; // phpcs:ignore
			$b   = false !== $a ? @inet_pton( $p[1] ) : false; // phpcs:ignore
			$len = false !== $b ? strlen( $a ) : 0;
			if ( ! $len || strlen( $b ) !== $len || strcmp( $a, $b ) > 0 || ( '' !== $last[ $len ] && strcmp( $a, $last[ $len ] ) <= 0 ) ) {
				$this->fail( __( 'The downloaded data has an unexpected format. The data in use was not changed.', 'alastor' ) );
			}
			$last[ $len ] = $b;
			$asn          = (int) $p[2];
			if ( $asn > 0 ) { // 0 stands for "not routed".
				if ( $open && $open[2] === $asn && strlen( $open[0] ) === $len && RangeFile::next( $open[1] ) === $a ) {
					$open[1] = $b;
				} else {
					$text[ $open ? strlen( $open[0] ) : 4 ] .= self::pack( $open );
					$open = [ $a, $b, $asn ];
				}
				if ( ! isset( $named[ $asn ] ) ) {
					$named[ $asn ] = true;
					$text[0]      .= $asn . "\t" . ( preg_match( '/^[A-Z]{2}$/', $p[3] ) ? $p[3] : '' ) . "\t" . self::clean_name( $p[4] ) . "\n";
				}
			}
			if ( 0 === ++$rows % 2000 && ! $budget->ok() ) {
				break;
			}
		}
		if ( $end && ! gzeof( $in ) ) {
			$this->fail( __( 'The downloaded file could not be unpacked.', 'alastor' ) );
		}
		if ( $end && $open ) {
			$text[ strlen( $open[0] ) ] .= self::pack( $open );
			$open = null;
		}
		foreach ( $text as $len => $part ) {
			if ( fwrite( $out[ $len ], $part ) !== strlen( $part ) || ! fclose( $out[ $len ] ) ) {
				throw new \RuntimeException( __( 'The data file could not be written. The disk may be full.', 'alastor' ) );
			}
		}
		$c['at'] = (int) gztell( $in );
		gzclose( $in );
		if ( $c['at'] > self::MAX_TSV ) {
			$this->fail( __( 'The downloaded file is larger than expected.', 'alastor' ) );
		}
		$c['s4']   += strlen( $text[4] );
		$c['s6']   += strlen( $text[16] );
		$c['sn']   += strlen( $text[0] );
		$c['last']  = [ bin2hex( $last[4] ), bin2hex( $last[16] ) ];
		$c['open']  = $open ? [ bin2hex( $open[0] ), bin2hex( $open[1] ), $open[2] ] : null;
		$c['phase'] = $end ? 'build' : 'read';
		return StepResult::next( $c, intdiv( $c['s4'], AsnFile::SIZE4 ) + intdiv( $c['s6'], AsnFile::SIZE6 ), null, $end ? __( 'Building the lookup files', 'alastor' ) : __( 'Reading ranges', 'alastor' ) );
	}

	private function build( array $c ): StepResult {
		$n4 = intdiv( $c['s4'], AsnFile::SIZE4 );
		$n6 = intdiv( $c['s6'], AsnFile::SIZE6 );
		if ( $n4 + $n6 < self::$least ) {
			$this->fail( __( 'The downloaded data is incomplete. The data in use was not changed.', 'alastor' ) );
		}
		$names = [];
		$h     = fopen( $c['work'] . '.names', 'rb' );
		while ( $h && false !== ( $line = fgets( $h ) ) ) { // phpcs:ignore
			[ $asn, $country, $name ] = explode( "\t", rtrim( $line, "\n" ), 3 ) + [ '0', '', '' ];
			$names[ (int) $asn ]    ??= [ $country, $name ];
		}
		$h && fclose( $h );
		$labels = Files::new_name( 'networkname' );
		$ranges = Files::new_name( 'network' );
		NameFile::write( $names, $labels );
		AsnFile::assemble( $c['work'] . '.v4', $c['work'] . '.v6', $ranges );
		Data::save( [ 'file' => $ranges, 'names' => $labels, 'edition' => $c['edition'], 'built_at' => time(), 'v4' => $n4, 'v6' => $n6, 'networks' => count( $names ), 'error' => '' ] );
		Files::clean( 'network', $ranges );
		Files::clean( 'networkname', $labels );
		Files::clean( 'networkwork' );
		return StepResult::done( [ 'phase' => 'done', 'v4' => $n4, 'v6' => $n6, 'networks' => count( $names ) ] );
	}

	public function finish( Job $job, array $c ): array {
		return [ 'ranges4' => $c['v4'] ?? 0, 'ranges6' => $c['v6'] ?? 0, 'networks' => $c['networks'] ?? 0 ];
	}

	public function cleanup( Job $job, array $c ): void {
		Files::clean( 'networkwork' );
	}

	private function fail( string $why ): never {
		Data::save( [ 'error' => $why ] );
		throw new \RuntimeException( $why );
	}

	private static function pack( ?array $open ): string {
		return $open ? $open[0] . $open[1] . pack( 'N', $open[2] ) : '';
	}

	/** "CLOUDFLARENET - Cloudflare, Inc." becomes "Cloudflare, Inc. (CLOUDFLARENET)". */
	private static function clean_name( string $name ): string {
		$name = trim( (string) preg_replace( '/[\x00-\x1f\x7f<>]+/', ' ', mb_scrub( $name, 'UTF-8' ) ) );
		return preg_match( '/^([A-Z0-9][A-Z0-9_.-]*) - (.+)$/u', $name, $m ) ? "$m[2] ($m[1])" : $name;
	}
}
