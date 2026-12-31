<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

use Alastor\Core\Db;

defined( 'ABSPATH' ) || exit;

/**
 * The state of a site as a list of reasons. There is no score: the level is the
 * one of the most serious reason, and each reason says what it rests on.
 */
final class Posture {

	/** After this time without a report, the hub no longer claims to know the state. */
	public const SILENT = 3 * DAY_IN_SECONDS;
	private const LATE  = DAY_IN_SECONDS;
	private const OLD   = 8 * DAY_IN_SECONDS;
	private const RANK  = [ 'problem' => 3, 'unknown' => 2, 'attention' => 1, 'ok' => 0 ];

	/** @return array{level:string,weight:int,reasons:array<int,array{id:string,level:string,text:string}>} */
	public static function of( array $s ): array {
		$f   = Db::decode( $s['facts'] ?? null );
		$why = [];
		$add = static function ( string $id, string $level, string $text ) use ( &$why ): void {
			$why[] = [ 'id' => $id, 'level' => $level, 'text' => $text ];
		};
		$now = time();
		$ago = static fn( int $t ) => human_time_diff( $t, $now );

		if ( 'active' !== $s['state'] ) {
			$add( 'left', 'unknown', __( 'The site has ended the connection. The data are from before that.', 'alastor' ) );
		} elseif ( ! $f || ! $s['contact_at'] ) {
			$add( 'never', 'unknown', __( 'The site has not reported yet.', 'alastor' ) );
		} elseif ( $s['contact_at'] < $now - self::SILENT ) {
			/* translators: %s: time span. */
			$add( 'silent', 'unknown', sprintf( __( 'No report for %s. The site may be down, have no visitors, or ALASTOR may have been stopped.', 'alastor' ), $ago( (int) $s['contact_at'] ) ) );
		} elseif ( $s['contact_at'] < $now - self::LATE ) {
			/* translators: %s: time span. */
			$add( 'late', 'attention', sprintf( __( 'Last report %s ago', 'alastor' ), $ago( (int) $s['contact_at'] ) ) );
		}
		Reach::judge( $s, $add, $ago );
		if ( $f && 'active' === $s['state'] ) { // After the end nobody knows whether the old reasons still hold.
			self::judge( $f, $s, $add, $ago, $now );
		}
		usort( $why, static fn( $a, $b ) => self::RANK[ $b['level'] ] <=> self::RANK[ $a['level'] ] );
		$level = $why[0]['level'] ?? 'ok';
		$open  = (array) ( $f['open'] ?? [] );
		return [
			'level'   => $level,
			// Only for the order "needs attention first"; it is not shown.
			'weight'  => self::RANK[ $level ] * 1000000 + min( 999, ( $open['critical'] ?? 0 ) * 50 + ( $open['high'] ?? 0 ) * 5 ) * 1000 + min( 999, count( $why ) * 10 ),
			'reasons' => $why,
		];
	}

	private static function judge( array $f, array $s, callable $add, callable $ago, int $now ): void {
		$n = static fn( string $k ) => (int) ( $f['open'][ $k ] ?? 0 );
		if ( $n( 'critical' ) ) {
			/* translators: %d: number of findings. */
			$add( 'critical', 'problem', sprintf( _n( '%d critical finding is open', '%d critical findings are open', $n( 'critical' ), 'alastor' ), $n( 'critical' ) ) );
		}
		if ( $n( 'high' ) ) {
			/* translators: %d: number of findings. */
			$add( 'high', 'attention', sprintf( _n( '%d high finding is open', '%d high findings are open', $n( 'high' ), 'alastor' ), $n( 'high' ) ) );
		}
		if ( $s['files_bad'] ) {
			/* translators: %d: number of files. */
			$add( 'files_bad', 'problem', sprintf( _n( '%d file differs from the official checksums, or does not belong there', '%d files differ from the official checksums, or do not belong there', (int) $s['files_bad'], 'alastor' ), $s['files_bad'] ) );
		}
		if ( $s['files_new'] ) {
			/* translators: %d: number of files. */
			$add( 'files_new', 'attention', sprintf( _n( '%d new or changed file has no official copy to compare with. Nobody looked at it yet', '%d new or changed files have no official copy to compare with. Nobody looked at them yet', (int) $s['files_new'], 'alastor' ), $s['files_new'] ) );
		}
		if ( in_array( 'files', explode( ',', $s['rights'] ), true ) && $s['record_at'] && $s['record_at'] < $now - 3 * DAY_IN_SECONDS ) {
			/* translators: %s: time span. */
			$add( 'record_old', 'attention', sprintf( __( 'The last complete file record is %s old', 'alastor' ), $ago( (int) $s['record_at'] ) ) );
		}
		if ( $s['record_at'] && ! in_array( 'files', explode( ',', $s['rights'] ), true ) ) {
			/* translators: %s: time span. */
			$add( 'record_off', 'attention', sprintf( __( 'The site no longer sends its file record. The last one is %s old. Ask the owner whether that was intended', 'alastor' ), $ago( (int) $s['record_at'] ) ) );
		}
		$h = $f['holes'] ?? null;
		if ( null === $h ) {
			$add( 'holes_off', 'attention', __( 'Known holes are not checked. The vulnerability check is switched off on the site.', 'alastor' ) );
		} else {
			if ( $h['exploited'] ) {
				/* translators: %d: number of holes. */
				$add( 'exploited', 'problem', sprintf( _n( '%d known hole in the software is used in real attacks', '%d known holes in the software are used in real attacks', $h['exploited'], 'alastor' ), $h['exploited'] ) );
			}
			if ( $h['urgent'] > $h['exploited'] ) {
				/* translators: %d: number of holes. */
				$add( 'holes', 'problem', sprintf( _n( '%d critical or high hole in the installed versions', '%d critical or high holes in the installed versions', $h['urgent'] - $h['exploited'], 'alastor' ), $h['urgent'] - $h['exploited'] ) );
			}
			if ( $h['other'] ) {
				/* translators: %d: number of holes. */
				$add( 'holes_other', 'attention', sprintf( _n( '%d less serious hole in the installed versions', '%d less serious holes in the installed versions', $h['other'], 'alastor' ), $h['other'] ) );
			}
		}
		$scan = (int) ( $f['checks']['scan'] ?? 0 );
		if ( ! $scan ) {
			$add( 'scan', 'attention', __( 'No malware scan has completed yet', 'alastor' ) );
		} elseif ( $scan < $now - self::OLD ) {
			/* translators: %s: time span. */
			$add( 'scan', 'attention', sprintf( __( 'The last malware scan was %s ago', 'alastor' ), $ago( $scan ) ) );
		}
		if ( 0 === ( $f['backup'] ?? null ) ) {
			$add( 'backup', 'attention', __( 'ALASTOR has no verified backup of the site. If another tool makes backups, this does not count them.', 'alastor' ) );
		} elseif ( ! empty( $f['backup'] ) && $f['backup'] < $now - 31 * DAY_IN_SECONDS ) {
			/* translators: %s: time span. */
			$add( 'backup', 'attention', sprintf( __( 'The last verified backup is %s old', 'alastor' ), $ago( (int) $f['backup'] ) ) );
		}
		if ( ! empty( $f['faults'] ) ) {
			$add( 'faults', 'attention', __( 'A part of ALASTOR has stopped on the site. See Diagnostics there.', 'alastor' ) );
		}
		if ( 'off' === ( $f['settings']['firewall.mode'] ?? '' ) ) {
			$add( 'firewall', 'attention', __( 'The firewall is off', 'alastor' ) );
		}
		$below = Sites::drift( $s, (array) ( $f['settings'] ?? [] ) );
		if ( $below ) {
			/* translators: %d: number of settings. */
			$add( 'drift', 'attention', sprintf( _n( '%d setting is weaker than its template', '%d settings are weaker than its template', count( $below ), 'alastor' ), count( $below ) ) );
		}
		$v = (string) ( $f['versions']['alastor'] ?? '' );
		if ( '' !== $v && version_compare( $v, ALASTOR_VERSION, '<' ) ) {
			/* translators: 1, 2: version numbers. */
			$add( 'alastor_old', 'attention', sprintf( __( 'ALASTOR %1$s is older than the %2$s of this hub', 'alastor' ), $v, ALASTOR_VERSION ) );
		}
	}
}
