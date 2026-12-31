<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Reports;

// phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- $e is esc_html(), and the tables are built from escaped cells.

defined( 'ABSPATH' ) || exit;

/**
 * Draws a report: a full document for screen and paper, a short email, and table rows.
 */
final class View {

	private const COLORS = [ 'critical' => '#b01f18', 'high' => '#9c420c', 'medium' => '#6f5800', 'low' => '#315d80', 'info' => '#5d5a55' ];

	public static function site_name(): string {
		return html_entity_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ?: (string) wp_parse_url( home_url(), PHP_URL_HOST );
	}

	private static function day( ?int $t ): string {
		return $t ? (string) wp_date( get_option( 'date_format' ), $t ) : __( 'never', 'alastor' );
	}

	private static function moment( ?int $t ): string {
		return $t ? (string) wp_date( get_option( 'date_format' ) . ' H:i', $t ) : __( 'never', 'alastor' );
	}

	private static function severity( string $s ): string {
		$names = [ 'critical' => __( 'Critical', 'alastor' ), 'high' => __( 'High', 'alastor' ), 'medium' => __( 'Medium', 'alastor' ), 'low' => __( 'Low', 'alastor' ), 'info' => __( 'Info', 'alastor' ) ];
		return $names[ $s ] ?? $s;
	}

	/** One sentence that says what the numbers mean. */
	public static function lead( array $d ): string {
		$open   = array_sum( $d['findings']['open'] );
		$urgent = $d['findings']['open']['critical'] + $d['findings']['open']['high'];
		if ( ! array_filter( $d['checks'], static fn( $c ) => $c['last_at'] > 0 ) ) {
			$start = __( 'No check completed in this period, so this report cannot say whether something is wrong.', 'alastor' );
		} else {
			$start = '';
		}
		if ( $urgent ) {
			/* translators: %d: number of findings. */
			$text = sprintf( _n( '%d open finding is critical or high and should be looked at first.', '%d open findings are critical or high and should be looked at first.', $urgent, 'alastor' ), $urgent );
		} elseif ( $open ) {
			/* translators: %d: number of findings. */
			$text = sprintf( _n( '%d finding is open. It is not critical or high.', '%d findings are open. None of them is critical or high.', $open, 'alastor' ), $open );
		} else {
			$text = __( 'There are no open findings from the checks that ran.', 'alastor' );
		}
		return trim( $start . ' ' . $text );
	}

	/** A document that needs nothing else: no scripts, no outside files. */
	public static function html( array $row, array $brand ): string {
		$d    = $row['data'];
		$e    = 'esc_html';
		$sum  = 'array_sum';
		$f    = $d['findings'];
		$a    = $d['activity'];
		$sevs = array_keys( self::COLORS );

		$table = static function ( array $head, array $rows, string $empty ) use ( $e ): string {
			if ( ! $rows ) {
				return '<p class="dim">' . $e( $empty ) . '</p>';
			}
			$out = '<table><thead><tr>';
			foreach ( $head as $h ) {
				$out .= '<th scope="col">' . $e( $h ) . '</th>';
			}
			$out .= '</tr></thead><tbody>';
			foreach ( $rows as $r ) {
				$out .= '<tr><td>' . implode( '</td><td>', $r ) . '</td></tr>'; // Cells are escaped by the caller.
			}
			return $out . '</tbody></table>';
		};
		$sev      = static fn( string $s ) => '<span class="sev" style="color:' . ( self::COLORS[ $s ] ?? '#17171a' ) . '">' . $e( self::severity( $s ) ) . '</span>';
		$findings = static fn( array $list, bool $done ) => array_map( static fn( $x ) => [
			$sev( $x['severity'] ),
			'<strong>' . $e( $x['title'] ) . '</strong><br><code>' . $e( $x['object'] ) . '</code>' . ( ! $done && '' !== $x['recommendation'] ? '<br><span class="dim">' . $e( $x['recommendation'] ) . '</span>' : '' ),
			$e( self::day( $done ? $x['resolved_at'] : $x['first_seen'] ) ),
		], $list );

		$matrix = [];
		foreach ( $sevs as $s ) {
			$matrix[] = [ $sev( $s ), '<b>' . (int) $f['open'][ $s ] . '</b>', (string) (int) $f['new'][ $s ], (string) (int) $f['resolved'][ $s ] ];
		}
		$matrix[] = [ '<strong>' . $e( __( 'All', 'alastor' ) ) . '</strong>', '<b>' . $sum( $f['open'] ) . '</b>', '<b>' . $sum( $f['new'] ) . '</b>', '<b>' . $sum( $f['resolved'] ) . '</b>' ];

		$facts = [
			[ __( 'Sign-ins', 'alastor' ), $a['signins'] ],
			[ __( 'Failed sign-ins', 'alastor' ), $a['failed_signins'] ],
			[ __( 'Blocked events in the log', 'alastor' ), $a['blocked'] ],
			[ __( 'Changes to users', 'alastor' ), $a['users'] ],
			[ __( 'Changes to plugins, themes and WordPress', 'alastor' ), $a['software'] ],
			[ __( 'Changes to site settings', 'alastor' ), $a['settings'] ],
			[ __( 'Changes to content', 'alastor' ), $a['content'] ],
		];
		$levels = [ 'ok' => __( 'OK', 'alastor' ), 'attention' => __( 'Needs attention', 'alastor' ), 'problem' => __( 'Problem', 'alastor' ), 'unknown' => __( 'Not checked', 'alastor' ), 'off' => __( 'Off', 'alastor' ) ];
		$more   = static fn( int $total, int $shown ) => $total > $shown ? '<p class="dim">' . $e( sprintf( /* translators: %d: number of further entries. */ __( 'and %d more, listed in ALASTOR', 'alastor' ), $total - $shown ) ) . '</p>' : '';
		$gap    = $a['log_since'] && $a['log_since'] > $d['from'] + DAY_IN_SECONDS
			/* translators: %s: date. */
			? '<p class="dim">' . $e( sprintf( __( 'The activity log starts on %s, so the numbers above do not cover the whole period.', 'alastor' ), self::day( $a['log_since'] ) ) ) . '</p>' : '';

		ob_start();
		?>
<!DOCTYPE html>
<html lang="<?php echo esc_attr( str_replace( '_', '-', get_locale() ) ); ?>">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title><?php echo $e( $row['title'] ); ?></title>
<style>
@page { margin: 18mm 16mm; }
* { box-sizing: border-box; }
body { margin: 0; background: #fff; color: #17171a; font: 14px/1.55 "Instrument Sans", -apple-system, "Segoe UI", Roboto, Arial, sans-serif; font-variant-numeric: tabular-nums; }
main { max-width: 820px; margin: 0 auto; padding: 48px 32px; }
header { display: flex; justify-content: space-between; align-items: flex-start; gap: 24px; padding-bottom: 28px; border-bottom: 1px solid #17171a; }
header img { max-height: 56px; max-width: 220px; }
h1 { font-size: 28px; line-height: 1.2; margin: 32px 0 8px; font-weight: 600; text-wrap: balance; }
h2 { font-size: 18px; margin: 40px 0 12px; font-weight: 600; break-after: avoid; }
p { margin: 0 0 12px; }
.lead { font-size: 18px; line-height: 1.45; max-width: 60ch; }
.dim { color: #63605b; }
.right { text-align: right; }
table { width: 100%; border-collapse: collapse; }
th { text-align: left; font-weight: 500; color: #63605b; font-size: 13px; }
th, td { padding: 9px 14px 9px 0; border-bottom: 1px solid #dcdad6; vertical-align: top; overflow-wrap: anywhere; }
th:first-child, td:first-child { width: 130px; }
tr { break-inside: avoid; }
code { font: 12.5px/1.5 "JetBrains Mono", Consolas, Menlo, monospace; font-variant-ligatures: no-contextual; color: #4a4843; }
.sev { font-weight: 600; white-space: nowrap; }
.wide td:first-child, .wide th:first-child { width: auto; }
.wide td:last-child { text-align: right; font-weight: 600; width: 90px; padding-right: 0; }
footer { margin-top: 48px; padding-top: 16px; border-top: 1px solid #dcdad6; font-size: 12.5px; color: #63605b; }
@media (max-width: 560px) { main { padding: 28px 16px; } header { flex-direction: column; } .right { text-align: left; } th:first-child, td:first-child { width: 84px; } }
@media print { main { max-width: none; padding: 0; } }
</style>
</head>
<body>
<main>
<header>
	<div><?php echo '' !== $brand['logo'] ? '<img src="' . esc_attr( $brand['logo'] ) . '" alt="' . esc_attr( $brand['name'] ) . '">' : '<strong>' . $e( $brand['name'] ?: $d['name'] ) . '</strong>'; ?></div>
	<div class="right"><?php echo '' !== $brand['name'] && '' !== $brand['logo'] ? '<strong>' . $e( $brand['name'] ) . '</strong><br>' : ''; ?><span class="dim"><?php echo $e( sprintf( /* translators: %s: date. */ __( 'Created on %s', 'alastor' ), self::moment( (int) $row['created_at'] ) ) ); ?></span></div>
</header>
<h1><?php echo $e( $row['title'] ); ?></h1>
<p class="dim"><?php echo $e( $d['name'] . ', ' . $d['site'] ); ?><br><?php echo $e( self::day( $d['from'] ) . ' ' . __( 'to', 'alastor' ) . ' ' . self::day( $d['to'] ) ); ?></p>
<p class="lead"><?php echo $e( self::lead( $d ) ); ?></p>

<h2><?php echo $e( __( 'Findings', 'alastor' ) ); ?></h2>
<?php echo $table( [ __( 'Severity', 'alastor' ), __( 'Open when this was created', 'alastor' ), __( 'First seen in the period', 'alastor' ), __( 'Resolved in the period', 'alastor' ) ], $matrix, '' ); ?>

<h2><?php echo $e( __( 'Open findings', 'alastor' ) ); ?></h2>
<?php echo $table( [ __( 'Severity', 'alastor' ), __( 'What and where', 'alastor' ), __( 'Since', 'alastor' ) ], $findings( $f['open_list'], false ), __( 'None from the checks that ran.', 'alastor' ) ) . $more( $sum( $f['open'] ), count( $f['open_list'] ) ); ?>

<h2><?php echo $e( __( 'Resolved in this period', 'alastor' ) ); ?></h2>
<?php echo $table( [ __( 'Severity', 'alastor' ), __( 'What and where', 'alastor' ), __( 'Resolved', 'alastor' ) ], $findings( $f['resolved_list'], true ), __( 'None.', 'alastor' ) ) . $more( $sum( $f['resolved'] ), count( $f['resolved_list'] ) ); ?>

<h2><?php echo $e( __( 'Checks that ran', 'alastor' ) ); ?></h2>
<?php
echo $table( [ __( 'Check', 'alastor' ), __( 'Completed', 'alastor' ), __( 'With warnings', 'alastor' ), __( 'Not finished', 'alastor' ), __( 'Last completed', 'alastor' ) ], array_map( static fn( $c ) => [ $e( $c['label'] ), (string) (int) $c['completed'], (string) (int) $c['with_warnings'], (string) (int) $c['not_finished'], $e( self::moment( $c['last_at'] ) ) ], $d['checks'] ), __( 'No check finished in this period.', 'alastor' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $e is esc_html(), and the tables are built from escaped cells.
?>

<h2><?php echo $e( __( 'State of each part when this was created', 'alastor' ) ); ?></h2>
<?php echo $table( [ __( 'State', 'alastor' ), __( 'Part', 'alastor' ), __( 'Checked', 'alastor' ) ], array_map( static fn( $p ) => [ $e( $levels[ $p['level'] ] ?? $levels['unknown'] ), '<strong>' . $e( $p['label'] ) . '</strong><br>' . $e( $p['text'] ), $e( self::moment( $p['checked_at'] ) ) ], $d['parts'] ), __( 'No part has reported yet.', 'alastor' ) ); ?>

<h2><?php echo $e( __( 'Activity', 'alastor' ) ); ?></h2>
<div class="wide"><?php echo $table( [ __( 'Kind', 'alastor' ), __( 'Number', 'alastor' ) ], array_map( static fn( $x ) => [ $e( $x[0] ), $e( number_format_i18n( $x[1] ) ) ], $facts ), '' ) . $gap; ?></div>

<h2><?php echo $e( __( 'Important events', 'alastor' ) ); ?></h2>
<?php echo $table( [ __( 'Time', 'alastor' ), __( 'Event', 'alastor' ), __( 'Result', 'alastor' ) ], array_map( static fn( $x ) => [ $e( self::moment( $x['time'] ) ), '<strong>' . $e( $x['title'] ) . '</strong>' . ( '' !== $x['object'] ? '<br><code>' . $e( $x['object'] ) . '</code>' : '' ), $e( $x['outcome'] ) ], $d['events'] ), __( 'No warnings in the activity log.', 'alastor' ) ) . $more( $d['events_total'], count( $d['events'] ) ); ?>

<footer>
<?php echo '' !== $brand['note'] ? '<p>' . nl2br( $e( $brand['note'] ) ) . '</p>' : ''; ?>
<p><?php echo $e( __( 'This report lists what the checks found with the rules they have. A site without findings can still have a problem that no check looks for. A finding is something to look at and does not prove an attack.', 'alastor' ) ); ?></p>
<p><?php echo $e( sprintf( 'ALASTOR %1$s, WordPress %2$s, PHP %3$s', $d['versions']['alastor'], $d['versions']['wordpress'], $d['versions']['php'] ) ); ?></p>
</footer>
</main>
</body>
</html>
		<?php
		return trim( (string) ob_get_clean() );
	}

	public static function mail( array $row, array $brand ): string {
		$d    = $row['data'];
		$list = '';
		foreach ( array_slice( $d['findings']['open_list'], 0, 10 ) as $f ) {
			$list .= '<tr><td style="padding:10px 0;border-top:1px solid #dcdad6"><strong style="color:' . ( self::COLORS[ $f['severity'] ] ?? '#17171a' ) . '">' . esc_html( self::severity( $f['severity'] ) ) . '</strong> ' . esc_html( $f['title'] ) . '<br><span style="font-family:Consolas,Menlo,monospace;font-size:13px;color:#4a4843;word-break:break-all">' . esc_html( $f['object'] ) . '</span></td></tr>';
		}
		$nums = sprintf(
			/* translators: 1: open findings, 2: new findings, 3: resolved findings, 4: failed sign-ins. */
			__( 'Open findings: %1$d. New in this period: %2$d. Resolved: %3$d. Failed sign-ins: %4$d.', 'alastor' ),
			array_sum( $d['findings']['open'] ), array_sum( $d['findings']['new'] ), array_sum( $d['findings']['resolved'] ), $d['activity']['failed_signins']
		);
		return '<div style="background:#f3f2f0;padding:24px 12px;font:15px/1.5 -apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#17171a"><table role="presentation" width="100%" style="max-width:600px;margin:0 auto;background:#fff;border:1px solid #dcdad6;border-radius:10px"><tr><td style="padding:28px"><p style="margin:0 0 20px;font-size:13px;color:#63605b">' . esc_html( $brand['name'] ?: 'ALASTOR' ) . ' / ' . esc_html( self::site_name() ) . '</p><h1 style="margin:0 0 12px;font-size:20px;line-height:1.3">' . esc_html( $row['title'] ) . '</h1><p style="margin:0 0 12px">' . esc_html( self::lead( $d ) ) . '</p><p style="margin:0 0 20px">' . esc_html( $nums ) . '</p><table role="presentation" width="100%" cellspacing="0">' . $list . '</table><p style="margin:20px 0 0;color:#63605b;font-size:13px">' . esc_html__( 'The full report is attached. Open it in a browser and print it or save it as PDF.', 'alastor' ) . '</p></td></tr></table></div>';
	}

	/** One flat table with a "section" column, so it opens in any spreadsheet. */
	public static function rows( array $d ): array {
		$rows = [ [ 'section', 'item', 'severity_or_level', 'value', 'object', 'time' ] ];
		$iso  = static fn( $t ) => $t ? gmdate( 'c', (int) $t ) : '';
		$rows[] = [ 'report', 'site', '', $d['site'], '', '' ];
		$rows[] = [ 'report', 'from', '', '', '', $iso( $d['from'] ) ];
		$rows[] = [ 'report', 'to', '', '', '', $iso( $d['to'] ) ];
		foreach ( [ 'open', 'new', 'resolved' ] as $k ) {
			foreach ( $d['findings'][ $k ] as $s => $n ) {
				$rows[] = [ 'findings_' . $k, 'count', $s, $n, '', '' ];
			}
		}
		foreach ( $d['findings']['open_list'] as $f ) {
			$rows[] = [ 'open_finding', $f['title'], $f['severity'], $f['status'], $f['object'], $iso( $f['first_seen'] ) ];
		}
		foreach ( $d['findings']['resolved_list'] as $f ) {
			$rows[] = [ 'resolved_finding', $f['title'], $f['severity'], $f['status'], $f['object'], $iso( $f['resolved_at'] ) ];
		}
		foreach ( $d['activity'] as $k => $n ) {
			$rows[] = [ 'activity', $k, '', 'log_since' === $k ? '' : $n, '', 'log_since' === $k ? $iso( $n ) : '' ];
		}
		foreach ( $d['checks'] as $c ) {
			$rows[] = [ 'check', $c['label'], '', $c['completed'] + $c['with_warnings'], '', $iso( $c['last_at'] ) ];
		}
		foreach ( $d['parts'] as $p ) {
			$rows[] = [ 'part', $p['label'], $p['level'], $p['text'], '', $iso( $p['checked_at'] ) ];
		}
		foreach ( $d['events'] as $x ) {
			$rows[] = [ 'event', $x['title'], $x['level'], $x['outcome'], $x['object'], $iso( $x['time'] ) ];
		}
		return $rows;
	}
}
