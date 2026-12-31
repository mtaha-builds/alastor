<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

use Alastor\Core\Findings;
use Alastor\Core\Jobs;
use Alastor\Core\Plugin;
use Alastor\Core\Redact;
use Alastor\Core\Rest;

defined( 'ABSPATH' ) || exit;

/**
 * Report of one incident as data, table or printable page. All three hold the same facts.
 */
final class Report {

	public static function data( int $id ): array|\WP_Error {
		$incident = Incidents::get( $id );
		if ( ! $incident ) {
			return new \WP_Error( 'alastor_not_found', __( 'This incident does not exist.', 'alastor' ), [ 'status' => 404 ] );
		}
		$timeline = Timeline::of( $incident );
		$watch    = Watch::for_incident( $id );
		$modules  = array_unique( array_column( $incident['findings'], 'module' ) );
		$scans    = [];
		foreach ( array_unique( array_filter( array_column( $incident['findings'], 'scan_id' ) ) ) as $scan ) {
			$job = Jobs::get( (int) $scan );
			if ( $job ) {
				$scans[] = [ 'id' => $job->id, 'name' => Jobs::label( $job->type ), 'state' => $job->state, 'finished_at' => $job->finished_at ?: null, 'warnings' => $job->warnings ];
			}
		}
		$counts = array_count_values( array_column( $incident['findings'], 'severity' ) );
		return [
			'format'       => 'alastor-incident-report',
			'version'      => 1,
			'generated_at' => time(),
			'generated_by' => Findings::user_name( get_current_user_id() ),
			'alastor'        => ALASTOR_VERSION,
			'site'         => [ 'name' => html_entity_decode( get_bloginfo( 'name' ), ENT_QUOTES ), 'url' => home_url( '/' ), 'wordpress' => Component::wp_version(), 'php' => PHP_VERSION ],
			'incident'     => array_diff_key( $incident, [ 'findings' => 1, 'steps' => 1 ] ),
			'scope'        => [
				'from'     => $timeline['from'],
				'to'       => $timeline['to'],
				'findings' => count( $incident['findings'] ),
				'severity' => $counts,
				'checks'   => array_values( array_map( static fn( $m ) => Plugin::module( $m )?->label() ?? $m, $modules ) ),
				'scans'    => $scans,
			],
			'method'       => self::method(),
			'findings'     => array_map( static fn( $f ) => array_intersect_key( $f, array_flip( [ 'id', 'title', 'severity', 'confidence', 'method', 'module', 'rule_id', 'rule_version', 'object_type', 'object', 'reason', 'limitation', 'recommendation', 'status', 'status_reason', 'first_seen', 'last_seen', 'resolved_at', 'times_returned', 'evidence' ] ) ), $incident['findings'] ),
			'evidence'     => array_map( static fn( $e ) => array_diff_key( $e, [ 'finding' => 1, 'fingerprint' => 1 ] ), Evidence::list( [ 'incident_id' => $id ] ) ),
			'steps'        => array_map( static fn( $s ) => array_intersect_key( $s, array_flip( [ 'id', 'phase', 'title', 'text', 'done', 'manual', 'optional', 'done_at', 'done_by', 'note' ] ) ), Steps::for_incident( $incident ) ),
			'verification' => $watch ? [ 'state' => $watch['state'], 'started_at' => $watch['started_at'], 'next_at' => $watch['next_at'] ?: null, 'checks' => $watch['checks'] ] : null,
			'timeline'     => array_reverse( $timeline['items'] ),
			'timeline_cut' => $timeline['cut'],
			'limits'       => self::limits( $timeline['cut'] ),
		];
	}

	public static function json( array $d ): string {
		return (string) wp_json_encode( $d, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE );
	}

	/** One row per finding, evidence record, step, check and timeline entry. */
	public static function csv( array $d ): string {
		$i    = $d['incident'];
		$rows = [ [ 'section', 'time', 'title', 'object', 'severity', 'confidence', 'status', 'detail', 'person', 'sha256' ] ];
		$at   = static fn( $t ) => $t ? gmdate( 'c', (int) $t ) : '';
		$rows[] = [ 'incident', $at( $i['created_at'] ), $i['title'], $d['site']['url'], '', '', $i['status'] . ( $i['outcome'] ? ' (' . $i['outcome'] . ')' : '' ), $i['summary'], $i['created_by'], '' ];
		foreach ( $d['findings'] as $f ) {
			$rows[] = [ 'finding', $at( $f['first_seen'] ), $f['title'], $f['object'], $f['severity'], $f['confidence'], $f['status'], $f['reason'], '', '' ];
		}
		foreach ( $d['evidence'] as $e ) {
			$rows[] = [ 'evidence', $at( $e['created_at'] ), $e['why'], $e['object'], '', '', $e['intact'] ? 'intact' : 'changed after it was kept', $e['note'], $e['actor'], $e['sha256'] ];
		}
		foreach ( $d['steps'] as $s ) {
			$rows[] = [ 'step', $at( $s['done_at'] ), $s['title'], '', '', '', $s['done'] ? 'done' : 'not done', $s['note'] ?: $s['text'], $s['done_by'], '' ];
		}
		foreach ( $d['verification']['checks'] ?? [] as $c ) {
			foreach ( $c['items'] as $x ) {
				$rows[] = [ 'check ' . $c['stage'], $at( $c['checked_at'] ), $x['title'], $x['object'], '', '', $x['state'], $x['detail'], '', '' ];
			}
		}
		foreach ( $d['timeline'] as $t ) {
			$rows[] = [ 'timeline ' . $t['source'], $at( $t['time'] ), $t['title'], $t['detail'], '', '', $t['outcome'] ?? '', ( $t['count'] ?? 1 ) > 1 ? $t['count'] . ' times in this hour' : '', $t['actor'], '' ];
		}
		foreach ( $d['limits'] as $l ) {
			$rows[] = [ 'limit', '', $l, '', '', '', '', '', '', '' ];
		}
		return Rest::csv( $rows );
	}

	/** A complete page without scripts, for screen and paper. */
	public static function html( array $d ): string {
		$e     = static fn( $v ) => esc_html( (string) $v );
		$when  = static fn( $t ) => $t ? '<time datetime="' . esc_attr( gmdate( 'c', (int) $t ) ) . '">' . esc_html( wp_date( 'Y-m-d H:i', (int) $t ) ) . '</time>' : '&ndash;';
		$i     = $d['incident'];
		$sev   = [ 'critical' => __( 'Critical', 'alastor' ), 'high' => __( 'High', 'alastor' ), 'medium' => __( 'Medium', 'alastor' ), 'low' => __( 'Low', 'alastor' ), 'info' => __( 'Info', 'alastor' ) ];
		$conf  = [ 'confirmed' => __( 'Confirmed', 'alastor' ), 'high' => __( 'High', 'alastor' ), 'medium' => __( 'Medium', 'alastor' ), 'low' => __( 'Low', 'alastor' ) ];
		$stat  = [ 'new' => __( 'New', 'alastor' ), 'acknowledged' => __( 'Acknowledged', 'alastor' ), 'investigating' => __( 'Investigating', 'alastor' ), 'resolved' => __( 'Resolved', 'alastor' ), 'dismissed' => __( 'Dismissed', 'alastor' ), 'reopened' => __( 'Came back', 'alastor' ) ];
		$kept  = [ 'collected' => __( 'When added to the incident', 'alastor' ), 'before_change' => __( 'Before a change', 'alastor' ), 'after' => __( 'After the clean-up', 'alastor' ) ];
		$found = [ 'gone' => __( 'Not there', 'alastor' ), 'clean' => __( 'Unchanged since clean-up', 'alastor' ), 'returned' => __( 'Came back', 'alastor' ), 'present' => __( 'Still there', 'alastor' ), 'changed' => __( 'Changed', 'alastor' ), 'unknown' => __( 'Could not be checked', 'alastor' ) ];
		$facts = [
			[ __( 'Site', 'alastor' ), $e( $d['site']['name'] . ', ' . $d['site']['url'] ) ],
			[ __( 'Status', 'alastor' ), 'closed' === $i['status'] ? $e( __( 'Closed', 'alastor' ) . ': ' . $i['outcome_label'] ) : $e( __( 'Open. This report shows an unfinished investigation.', 'alastor' ) ) ],
			[ __( 'Opened', 'alastor' ), $when( $i['created_at'] ) . ' ' . $e( $i['created_by'] ) ],
			[ __( 'Closed', 'alastor' ), $i['closed_at'] ? $when( $i['closed_at'] ) . ' ' . $e( $i['closed_by'] ) : '&ndash;' ],
			[ __( 'Report made', 'alastor' ), $when( $d['generated_at'] ) . ' ' . $e( $d['generated_by'] ) ],
			[ __( 'Times', 'alastor' ), $e( wp_timezone_string() ) ],
			[ __( 'Software', 'alastor' ), $e( "ALASTOR {$d['alastor']}, WordPress {$d['site']['wordpress']}, PHP {$d['site']['php']}" ) ],
		];
		$out = '';
		foreach ( $facts as [ $k, $v ] ) {
			$out .= '<div><dt>' . $e( $k ) . '</dt><dd>' . $v . '</dd></div>';
		}
		$out = '<header><p class="mark">ALASTOR</p><h1>' . $e( $i['title'] ) . '</h1><dl class="facts">' . $out . '</dl></header>';

		$out .= '<section><h2>' . $e( __( 'Summary', 'alastor' ) ) . '</h2>' . ( '' !== $i['summary'] ? wpautop( $e( $i['summary'] ) ) : '<p>' . $e( __( 'No closing summary was written yet.', 'alastor' ) ) . '</p>' ) . '</section>';

		$parts = [];
		foreach ( $sev as $k => $name ) {
			if ( ! empty( $d['scope']['severity'][ $k ] ) ) {
				$parts[] = $d['scope']['severity'][ $k ] . ' ' . mb_strtolower( $name );
			}
		}
		$out .= '<section><h2>' . $e( __( 'Scope', 'alastor' ) ) . '</h2><p>'
			/* translators: 1: number of findings, 2: numbers by severity. */
			. $e( sprintf( __( '%1$d findings: %2$s.', 'alastor' ), $d['scope']['findings'], implode( ', ', $parts ) ?: __( 'none', 'alastor' ) ) ) . ' '
			/* translators: %s: names of checks. */
			. $e( sprintf( __( 'Reported by: %s.', 'alastor' ), implode( ', ', $d['scope']['checks'] ) ?: __( 'none', 'alastor' ) ) ) . '</p><p>'
			. $e( __( 'Log entries from', 'alastor' ) ) . ' ' . $when( $d['scope']['from'] ) . ' ' . $e( __( 'to', 'alastor' ) ) . ' ' . $when( $d['scope']['to'] ) . '.</p>';
		if ( $d['scope']['scans'] ) {
			$out .= '<ul>';
			foreach ( $d['scope']['scans'] as $s ) {
				$out .= '<li>' . $e( $s['name'] ) . ', ' . ( $s['finished_at'] ? $when( $s['finished_at'] ) : $e( __( 'not finished', 'alastor' ) ) ) . ( $s['warnings'] ? '. ' . $e( __( 'Warnings:', 'alastor' ) . ' ' . implode( ' ', array_slice( $s['warnings'], 0, 5 ) ) ) : '' ) . '</li>';
			}
			$out .= '</ul>';
		}
		$out .= '</section><section><h2>' . $e( __( 'Method', 'alastor' ) ) . '</h2><ul>' . self::items( $d['method'] ) . '</ul></section>';

		$out .= '<section><h2>' . $e( __( 'Findings', 'alastor' ) ) . '</h2>';
		foreach ( $d['findings'] as $f ) {
			$out .= '<article><h3>' . $e( $f['title'] ) . '</h3><p class="meta"><b class="' . esc_attr( $f['severity'] ) . '">' . $e( $sev[ $f['severity'] ] ?? $f['severity'] ) . '</b> &middot; '
				/* translators: %s: confidence level. */
				. $e( sprintf( __( 'Confidence: %s', 'alastor' ), $conf[ $f['confidence'] ] ?? $f['confidence'] ) ) . ' &middot; ' . $e( $stat[ $f['status'] ] ?? $f['status'] ) . '</p><p class="mono">' . $e( $f['object'] ) . '</p><p>' . $e( $f['reason'] ) . '</p>'
				. ( '' !== (string) $f['limitation'] ? '<p class="dim">' . $e( $f['limitation'] ) . '</p>' : '' )
				. '<p class="dim">' . $e( __( 'First seen', 'alastor' ) ) . ' ' . $when( $f['first_seen'] ) . ', ' . $e( __( 'last seen', 'alastor' ) ) . ' ' . $when( $f['last_seen'] ) . '. ' . $e( trim( __( 'Rule', 'alastor' ) . ' ' . $f['rule_id'] . ' ' . $f['rule_version'] ) ) . '. ' . $e( $f['status_reason'] ) . '</p></article>';
		}
		$out .= '</section>';

		$rows = '';
		foreach ( $d['evidence'] as $x ) {
			$rows .= '<tr><td>' . $when( $x['created_at'] ) . '</td><td><span class="mono">' . $e( $x['object'] ) . '</span>' . ( $x['sha256'] ? '<br><span class="mono dim">SHA-256 ' . $e( $x['sha256'] ) . '</span>' : '' ) . ( $x['note'] ? '<br>' . $e( $x['note'] ) : '' ) . '</td><td>' . $e( $kept[ $x['why'] ] ?? $x['why'] ) . '</td><td>' . $e( $x['intact'] ? __( 'Unchanged since', 'alastor' ) : __( 'Changed after it was kept', 'alastor' ) ) . '</td></tr>';
		}
		$out .= self::table( __( 'Evidence kept', 'alastor' ), [ __( 'Time', 'alastor' ), __( 'Object', 'alastor' ), __( 'Kept', 'alastor' ), __( 'Record', 'alastor' ) ], $rows, __( 'No evidence was kept.', 'alastor' ) );

		$rows = '';
		foreach ( $d['steps'] as $s ) {
			$rows .= '<tr><td>' . $e( $s['done'] ? __( 'Done', 'alastor' ) : ( $s['optional'] ? __( 'Not used', 'alastor' ) : __( 'Not done', 'alastor' ) ) ) . '</td><td>' . $e( $s['title'] ) . '</td><td>' . $e( $s['manual'] ? ( $s['done'] ? trim( $s['note'] . ' ' . $s['done_by'] ) : '' ) : $s['text'] ) . '</td></tr>';
		}
		$out .= self::table( __( 'Steps', 'alastor' ), [ __( 'State', 'alastor' ), __( 'Step', 'alastor' ), __( 'Note', 'alastor' ) ], $rows, '' );

		$rows = '';
		foreach ( $d['verification']['checks'] ?? [] as $c ) {
			$rows .= '<tr><td>' . $when( $c['checked_at'] ) . '</td><td colspan="2"><b>' . $e( Watch::sentence( $c ) ) . '</b></td></tr>';
			foreach ( $c['items'] as $x ) {
				$rows .= '<tr><td></td><td class="mono">' . $e( $x['object'] ) . '</td><td>' . $e( ( $found[ $x['state'] ] ?? $x['state'] ) . '. ' . $x['detail'] ) . '</td></tr>';
			}
		}
		$out .= self::table( __( 'Checks after the clean-up', 'alastor' ), [ __( 'Time', 'alastor' ), __( 'Object', 'alastor' ), __( 'Result', 'alastor' ) ], $rows, __( 'No check was made after the clean-up, so its result is not verified.', 'alastor' ) );

		$rows = '';
		foreach ( $d['timeline'] as $t ) {
			$rows .= '<tr><td>' . $when( $t['time'] ) . '</td><td>' . $e( $t['title'] ) . ( ( $t['count'] ?? 1 ) > 1 ? ' ' . $e( sprintf( /* translators: %d: number. */ __( '(%d times in this hour)', 'alastor' ), $t['count'] ) ) : '' ) . ( empty( $t['certain'] ) ? ' <i>' . $e( __( '(date can be forged)', 'alastor' ) ) . '</i>' : '' ) . '<br><span class="dim wrap">' . $e( $t['detail'] ) . '</span></td><td>' . $e( $t['actor'] ) . '</td></tr>';
		}
		$out .= self::table( __( 'Timeline', 'alastor' ), [ __( 'Time', 'alastor' ), __( 'What', 'alastor' ), __( 'Who', 'alastor' ) ], $rows, __( 'Nothing was recorded.', 'alastor' ) );

		$out .= '<section><h2>' . $e( __( 'Limits of this report', 'alastor' ) ) . '</h2><ul>' . self::items( $d['limits'] ) . '</ul></section>';
		$css  = 'body{font:14px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#17171a;background:#fff;max-width:900px;margin:0 auto;padding:40px 32px}h1{font-size:28px;line-height:1.2;margin:0 0 20px;font-weight:600}h2{font-size:18px;margin:36px 0 10px;border-top:1px solid #dcdad6;padding-top:16px;font-weight:600}h3{font-size:15px;margin:0 0 2px;font-weight:600}p{margin:0 0 8px;overflow-wrap:anywhere}ul{margin:0 0 8px;padding-left:20px}.mark{font-weight:600;letter-spacing:.14em;margin-bottom:24px}.facts{margin:0}.facts div{display:grid;grid-template-columns:130px 1fr;padding:3px 0}.facts dt,.dim{color:#63605b}.facts dd{margin:0;overflow-wrap:anywhere}article{padding:12px 0;border-bottom:1px solid #eceae7;break-inside:avoid}.meta{margin:0 0 6px}.mono{font-family:ui-monospace,Consolas,monospace;font-size:12.5px;overflow-wrap:anywhere}.wrap{overflow-wrap:anywhere;white-space:pre-line}.critical{color:#b01f18}.high{color:#9c420c}.medium{color:#6f5800}.low{color:#315d80}.info{color:#5d5a55}table{width:100%;border-collapse:collapse;table-layout:fixed}th,td{text-align:left;vertical-align:top;padding:7px 12px 7px 0;border-bottom:1px solid #eceae7;overflow-wrap:anywhere}th{font-weight:600}th:first-child{width:128px}@media(max-width:600px){body{padding:24px 16px}th:first-child{width:92px}.facts div{grid-template-columns:96px 1fr}}@media print{body{padding:0;max-width:none;font-size:11pt}tr{break-inside:avoid}h2{break-after:avoid}thead{display:table-header-group}@page{margin:16mm}}';
		return '<!doctype html><html lang="' . esc_attr( str_replace( '_', '-', get_user_locale() ) ) . '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'"><meta name="robots" content="noindex"><title>' . $e( $i['title'] ) . '</title><style>' . $css . '</style></head><body>' . $out . '</body></html>';
	}

	private static function table( string $title, array $heads, string $rows, string $empty ): string {
		$out = '<section><h2>' . esc_html( $title ) . '</h2>';
		if ( '' === $rows ) {
			return $out . '<p>' . esc_html( $empty ) . '</p></section>';
		}
		return $out . '<table><thead><tr><th>' . implode( '</th><th>', array_map( 'esc_html', $heads ) ) . '</th></tr></thead><tbody>' . $rows . '</tbody></table></section>';
	}

	private static function items( array $list ): string {
		return implode( '', array_map( static fn( $l ) => '<li>' . esc_html( $l ) . '</li>', $list ) );
	}

	private static function method(): array {
		return [
			__( 'ALASTOR compared files, accounts, scheduled tasks and settings of this WordPress site with rules, published checksums and its own earlier records.', 'alastor' ),
			__( 'Before an object was changed, ALASTOR stored the finding, the details of the object and, for files up to the size limit, an encrypted copy.', 'alastor' ),
			__( 'Each evidence record carries a keyed checksum. "Unchanged since" means that the record still matches it.', 'alastor' ),
			__( 'After the clean-up, ALASTOR looked at the same objects again. The results are listed under "Checks after the clean-up".', 'alastor' ),
		];
	}

	private static function limits( bool $cut ): array {
		$out = [
			__( 'ALASTOR runs inside WordPress. It cannot see other programs on the server, the hosting account, other sites on it or server logs.', 'alastor' ),
			__( 'It detects supported indicators. Harmful code that matches none of them is not listed.', 'alastor' ),
			__( 'File dates can be forged. Things reported close together in time may still have different causes.', 'alastor' ),
			__( 'The checksum key is stored on the same site, so the evidence is not suited as legal proof on its own.', 'alastor' ),
			__( 'Passwords, keys and similar values were removed from the evidence.', 'alastor' ),
		];
		if ( $cut ) {
			$out[] = __( 'There were more log entries in this period than the report can hold. The oldest of them are left out.', 'alastor' );
		}
		return $out;
	}
}
