<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Db;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * A page about one site for the client of an agency, with the agency's name, logo
 * and colour. It is a complete document without scripts: print it or save it as PDF.
 */
final class Report {

	private const COLORS = [ 'critical' => '#b01f18', 'high' => '#9c420c', 'medium' => '#6f5800', 'low' => '#315d80', 'info' => '#5d5a55' ];

	public static function brand(): array {
		return [
			'name'   => Sites::own_name(),
			'colour' => (string) Settings::get( 'fleet.brand_colour', '#17171a' ),
			'note'   => (string) Settings::get( 'fleet.brand_note', '' ),
			'logo'   => class_exists( \Alastor\Reports\Module::class ) ? \Alastor\Reports\Module::logo() : '',
		];
	}

	/** Contrast of a colour with white paper, by the WCAG formula. */
	public static function contrast( string $hex ): float {
		$l = 0.0;
		foreach ( [ 0.2126, 0.7152, 0.0722 ] as $i => $w ) {
			$c  = hexdec( substr( $hex, 1 + 2 * $i, 2 ) ) / 255;
			$l += $w * ( $c <= 0.04045 ? $c / 12.92 : ( ( $c + 0.055 ) / 1.055 ) ** 2.4 );
		}
		return 1.05 / ( $l + 0.05 );
	}

	/** Numbers for the period, only from what the hub has stored. */
	public static function data( array $site, int $days ): array {
		global $wpdb;
		$from  = time() - $days * DAY_IN_SECONDS;
		$id    = (int) $site['id'];
		$list  = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Sites::t( 'days' ) . ' WHERE site_id = %d AND day >= %d ORDER BY day', $id, (int) wp_date( 'Ymd', $from ) ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$kinds = array_column( (array) $wpdb->get_results( $wpdb->prepare( 'SELECT kind, COUNT(*) AS n FROM ' . Sites::t( 'changes' ) . ' WHERE site_id = %d AND at >= %d GROUP BY kind', $id, $from ), ARRAY_A ), 'n', 'kind' ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [
			'from'    => max( $from, (int) $site['paired_at'] ),
			'to'      => time(),
			'status'  => Db::decode( $site['status'] ) ?? [],
			'posture' => Posture::of( $site ),
			'days'    => $list,
			'asked'   => (int) ceil( ( time() - max( $from, (int) $site['paired_at'] ) ) / DAY_IN_SECONDS ) ?: 1,
			'changes' => array_map( 'intval', $kinds ) + [ 'added' => 0, 'changed' => 0, 'removed' => 0 ],
			'tasks'   => (array) $wpdb->get_results( $wpdb->prepare( 'SELECT label, message, done_at FROM ' . Sites::t( 'tasks' ) . " WHERE site_id = %d AND state = 'done' AND done_at >= %d ORDER BY id DESC LIMIT 30", $id, $from ), ARRAY_A ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		];
	}

	private static function severity( string $s ): string {
		$names = [ 'critical' => __( 'Critical', 'alastor' ), 'high' => __( 'High', 'alastor' ), 'medium' => __( 'Medium', 'alastor' ), 'low' => __( 'Low', 'alastor' ), 'info' => __( 'Info', 'alastor' ) ];
		return '<span class="sev" style="color:' . ( self::COLORS[ $s ] ?? '#17171a' ) . '">' . esc_html( $names[ $s ] ?? $s ) . '</span>';
	}

	/** Escaped text that may break after a slash and, in a very long name, after 24 signs. */
	private static function path( string $text ): string {
		$parts = preg_split( '~(?<=/)~u', $text ) ?: [ $text ];
		return implode( '<wbr>', array_map( static fn( $p ) => implode( '<wbr>', array_map( 'esc_html', mb_str_split( $p, 24 ) ) ), $parts ) );
	}

	private static function day( int $t ): string {
		return $t ? (string) wp_date( get_option( 'date_format' ), $t ) : __( 'never', 'alastor' );
	}

	public static function lead( array $d ): string {
		return match ( $d['posture']['level'] ) {
			'problem'   => __( 'Something on this site needs work now. The reasons are listed below.', 'alastor' ),
			'attention' => __( 'No urgent problem is known. Some points should be looked at.', 'alastor' ),
			'unknown'   => __( 'The state of this site is not known at the moment, because it does not report.', 'alastor' ),
			default     => __( 'The checks that ran found nothing that needs work.', 'alastor' ),
		};
	}

	/** Rows of escaped cells. */
	private static function table( array $head, array $rows, string $empty ): string {
		if ( ! $rows ) {
			return '<p class="dim">' . esc_html( $empty ) . '</p>';
		}
		$out = '<table><thead><tr>';
		foreach ( $head as $h ) {
			$out .= '<th scope="col">' . esc_html( $h ) . '</th>';
		}
		$out .= '</tr></thead><tbody>';
		foreach ( $rows as $r ) {
			$out .= '<tr><td>' . implode( '</td><td>', $r ) . '</td></tr>';
		}
		return $out . '</tbody></table>';
	}

	public static function html( array $site, int $days ): string {
		$d     = self::data( $site, $days );
		$b     = self::brand();
		$s     = $d['status'];
		$name  = $site['name'] ?: (string) wp_parse_url( $site['url'], PHP_URL_HOST );
		/* translators: %s: name of a site. */
		$title = sprintf( __( 'Security report for %s', 'alastor' ), $name );
		$hex   = preg_match( '/^#[0-9a-f]{6}$/i', $b['colour'] ) ? $b['colour'] : '#17171a';
		$ink   = self::contrast( $hex ) >= 4.5 ? $hex : '#17171a'; // A light colour stays in the bar, where nothing has to be read.
		$first = $d['days'][0] ?? null;
		$h2    = static fn( string $t ) => '<h2>' . esc_html( $t ) . '</h2>';
		$pair  = static fn( string $k, string $v ) => [ '<strong>' . esc_html( $k ) . '</strong>', esc_html( $v ) ];
		$words = [ 'problem' => __( 'Problem', 'alastor' ), 'attention' => __( 'To look at', 'alastor' ), 'unknown' => __( 'Not known', 'alastor' ), 'ok' => __( 'No reason to act', 'alastor' ) ];

		$body = '<p class="lead">' . esc_html( self::lead( $d ) ) . '</p>';
		$body .= self::table( [ __( 'Level', 'alastor' ), __( 'Reason', 'alastor' ) ], array_map( static fn( $r ) => [ '<span class="sev">' . esc_html( $words[ $r['level'] ] ?? '' ) . '</span>', esc_html( $r['text'] ) ], $d['posture']['reasons'] ), __( 'No reason to act is known from the checks that ran.', 'alastor' ) );

		$rows = [];
		foreach ( [ 'critical', 'high', 'medium', 'low' ] as $k ) {
			$rows[] = [ self::severity( $k ), $first ? (string) (int) $first[ $k ] : '-', '<b>' . (int) ( $s['open'][ $k ] ?? 0 ) . '</b>' ];
		}
		/* translators: %s: date. */
		$start = $first ? sprintf( __( 'Open on %s', 'alastor' ), (string) wp_date( get_option( 'date_format' ), (int) strtotime( $first['day'] . ' 12:00:00 UTC' ) ) ) : __( 'Open at the start', 'alastor' );
		$body .= $h2( __( 'Findings', 'alastor' ) ) . self::table( [ __( 'Severity', 'alastor' ), $start, __( 'Open now (last report)', 'alastor' ) ], $rows, '' );
		$open  = array_values( array_filter( (array) ( $s['findings'] ?? [] ), static fn( $f ) => in_array( $f['severity'], [ 'critical', 'high', 'medium' ], true ) ) );
		$body .= $h2( __( 'What is open', 'alastor' ) ) . self::table( [ __( 'Severity', 'alastor' ), __( 'What and where', 'alastor' ), __( 'Since', 'alastor' ) ], array_map( static fn( $f ) => [ self::severity( $f['severity'] ), '<strong>' . esc_html( $f['title'] ) . '</strong>' . ( '' !== $f['object'] ? '<br><code>' . self::path( $f['object'] ) . '</code>' : '' ), '<span class="date">' . esc_html( self::day( (int) $f['since'] ) ) . '</span>' ], array_slice( $open, 0, 30 ) ), __( 'No open finding of medium severity or higher.', 'alastor' ) );
		if ( count( $open ) > 30 ) {
			/* translators: %d: number of findings. */
			$body .= '<p class="dim">' . esc_html( sprintf( __( 'and %d more', 'alastor' ), count( $open ) - 30 ) ) . '</p>';
		}

		$holes = $s['holes'] ?? null;
		$body .= $h2( __( 'Known holes in the installed software', 'alastor' ) ) . ( null === $holes
			? '<p class="dim">' . esc_html__( 'Not checked. The vulnerability check is switched off on this site.', 'alastor' ) . '</p>'
			: self::table( [ __( 'Severity', 'alastor' ), __( 'Software', 'alastor' ), __( 'Fixed in', 'alastor' ) ], array_map( static fn( $h ) => [ self::severity( $h['severity'] ), '<strong>' . esc_html( $h['name'] . ' ' . $h['version'] ) . '</strong><br><span class="dim">' . esc_html( $h['title'] ) . '</span>', esc_html( $h['fixed'] ?: __( 'no fixed version known', 'alastor' ) ) ], array_slice( $holes, 0, 30 ) ), __( 'None in the lists that were asked.', 'alastor' ) ) );

		$c     = (array) ( $s['checks'] ?? [] );
		$facts = [
			$pair( __( 'Last malware scan', 'alastor' ), self::day( (int) ( $c['scan'] ?? 0 ) ) ),
			$pair( __( 'Last file check', 'alastor' ), self::day( (int) ( $c['integrity'] ?? 0 ) ) ),
			$pair( __( 'Last verified backup by ALASTOR', 'alastor' ), self::day( (int) ( $s['backup'] ?? 0 ) ) ),
			$pair( __( 'Updates waiting', 'alastor' ), (string) count( array_filter( (array) ( $s['software'] ?? [] ), static fn( $x ) => '' !== $x['update'] ) ) ),
			$pair( __( 'Versions', 'alastor' ), sprintf( 'WordPress %1$s, PHP %2$s, ALASTOR %3$s', $s['versions']['wordpress'] ?? '-', $s['versions']['php'] ?? '-', $s['versions']['alastor'] ?? '-' ) ),
			/* translators: 1: days with a report, 2: days in the period. */
			$pair( __( 'Days with a report', 'alastor' ), sprintf( __( '%1$d of %2$d', 'alastor' ), min( count( $d['days'] ), $d['asked'] ), $d['asked'] ) ),
		];
		$reach = Reach::of( $site, min( $days, Reach::KEEP_DAYS ) );
		if ( $reach['on'] && $reach['allowed'] && $reach['looks'] ) {
			/* translators: 1: number of answers, 2: number of looks, 3: number of days. */
			$facts[] = $pair( __( 'The site answered', 'alastor' ), sprintf( __( '%1$s of %2$s looks in the last %3$d days', 'alastor' ), number_format_i18n( $reach['up'] ), number_format_i18n( $reach['looks'] ), min( $days, Reach::KEEP_DAYS ) ) );
			if ( $reach['until'] ) {
				$facts[] = $pair( __( 'Certificate valid until', 'alastor' ), self::day( $reach['until'] ) );
			}
		}
		if ( $site['record_at'] ) {
			/* translators: 1: number of files, 2: date. */
			$facts[] = $pair( __( 'File record outside the site', 'alastor' ), sprintf( __( '%1$s code files, last on %2$s', 'alastor' ), number_format_i18n( (int) $site['record_files'] ), self::day( (int) $site['record_at'] ) ) );
			/* translators: 1, 2, 3: numbers of files. */
			$facts[] = $pair( __( 'File changes in this period', 'alastor' ), sprintf( __( '%1$d new, %2$d changed, %3$d removed. Updates cause these too.', 'alastor' ), $d['changes']['added'], $d['changes']['changed'], $d['changes']['removed'] ) );
		}
		$body .= $h2( __( 'Checks, backup and versions', 'alastor' ) ) . '<div class="facts">' . self::table( [ __( 'What', 'alastor' ), __( 'State', 'alastor' ) ], $facts, '' ) . '</div>';
		$body .= $h2( __( 'What was done from here', 'alastor' ) ) . self::table( [ __( 'Date', 'alastor' ), __( 'Task and result', 'alastor' ) ], array_map( static fn( $t ) => [ '<span class="date">' . esc_html( self::day( (int) $t['done_at'] ) ) . '</span>', '<strong>' . esc_html( $t['label'] ) . '</strong><br><span class="dim">' . esc_html( $t['message'] ) . '</span>' ], $d['tasks'] ), __( 'No task in this period.', 'alastor' ) );

		$logo = '' !== $b['logo'] ? '<img src="' . esc_attr( $b['logo'] ) . '" alt="' . esc_attr( $b['name'] ) . '">' : '<strong class="brand">' . esc_html( $b['name'] ) . '</strong>';
		return '<!DOCTYPE html>
<html lang="' . esc_attr( str_replace( '_', '-', get_locale() ) ) . '"' . ( is_rtl() ? ' dir="rtl"' : '' ) . '>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>' . esc_html( $title ) . '</title>
<style>
@page { margin: 16mm; }
* { box-sizing: border-box; }
body { margin: 0; background: #fff; color: #17171a; font: 14px/1.55 "Instrument Sans", -apple-system, "Segoe UI", Roboto, Arial, sans-serif; font-variant-numeric: tabular-nums; }
.bar { height: 8px; background: ' . $hex . '; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
main { max-width: 820px; margin: 0 auto; padding: 40px 32px 48px; }
header { display: flex; justify-content: space-between; align-items: center; gap: 24px; }
header img { max-height: 56px; max-width: 240px; }
.brand { font-size: 18px; color: ' . $ink . '; }
h1 { font-size: 28px; line-height: 1.2; margin: 36px 0 6px; font-weight: 600; color: ' . $ink . '; text-wrap: balance; }
h2 { font-size: 18px; margin: 36px 0 10px; font-weight: 600; color: ' . $ink . '; break-after: avoid; }
p { margin: 0 0 12px; }
.lead { font-size: 18px; line-height: 1.45; max-width: 60ch; margin: 24px 0 16px; }
.dim { color: #63605b; }
table { width: 100%; border-collapse: collapse; }
th { text-align: start; font-weight: 500; color: #63605b; font-size: 13px; }
th, td { padding: 9px 14px 9px 0; border-bottom: 1px solid #dcdad6; vertical-align: top; overflow-wrap: anywhere; }
.date { overflow-wrap: normal; }
th:first-child, td:first-child { width: 120px; }
.facts th:first-child, .facts td:first-child { width: 40%; }
tr { break-inside: avoid; }
code { font: 12.5px/1.5 "JetBrains Mono", Consolas, Menlo, monospace; color: #4a4843; overflow-wrap: normal; }
.sev { font-weight: 600; white-space: nowrap; }
footer { margin-top: 44px; padding-top: 16px; border-top: 1px solid #dcdad6; font-size: 12.5px; color: #63605b; }
@media (max-width: 560px) { main { padding: 24px 16px; } header { flex-direction: column; align-items: flex-start; } th:first-child, td:first-child { width: 84px; } }
@media print { main { max-width: none; padding: 20px 0 0; } }
</style>
</head>
<body>
<div class="bar"></div>
<main>
<header><div>' . $logo . '</div><div class="dim">' . esc_html( self::day( $d['to'] ) ) . '</div></header>
<h1>' . esc_html( $title ) . '</h1>
<p class="dim">' . esc_html( $site['url'] ) . '<br>' . esc_html( self::day( $d['from'] ) . ' ' . __( 'to', 'alastor' ) . ' ' . self::day( $d['to'] ) ) . '</p>
' . $body . '
<footer>' . ( '' !== $b['note'] ? '<p>' . nl2br( esc_html( $b['note'] ) ) . '</p>' : '' ) . '<p>' . esc_html__( 'This report lists what the checks found with the rules they have. A site without findings can still have a problem that no check looks for.', 'alastor' ) . ' ' .
			/* translators: %s: date and time. */
			esc_html( sprintf( __( 'State of the site as reported on %s.', 'alastor' ), $site['contact_at'] ? (string) wp_date( get_option( 'date_format' ) . ' H:i', (int) $site['contact_at'] ) : '-' ) ) . '</p></footer>
</main>
</body>
</html>';
	}
}
