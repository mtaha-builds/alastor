<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\IncidentDesk;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Redact;
use Alastor\ExpertHelp\Facts;

defined( 'ABSPATH' ) || exit;

/**
 * A dated statement: what was checked, what was not, and what is still open. It never says that a site is clean.
 */
final class Statements {

	/** @return int|\WP_Error Its number. */
	public static function make( int $ticket, string $note = '' ): int|\WP_Error {
		global $wpdb;
		$t = Tickets::row( $ticket );
		if ( ! $t || 'closed' === $t['status'] ) {
			return $t ? Tickets::closed() : Tickets::missing();
		}
		$c = Checks::of( $ticket );
		if ( is_wp_error( $c ) ) {
			return $c;
		}
		$c = self::with_seals( $t, $c );
		$data = [
			'format'      => 'alastor-statement',
			'version'     => 1,
			'site'        => home_url( '/' ),
			'made_at'     => time(),
			'made_by'     => Findings::user_name( get_current_user_id() ),
			'alastor'       => ALASTOR_VERSION,
			'wordpress'   => get_bloginfo( 'version' ),
			'php'         => PHP_VERSION,
			'ticket'      => [ 'id' => $ticket, 'title' => $t['title'] ],
			'since'       => $c['since'],
			'outcome'     => $c['ok'] ? 'passed' : 'open',
			'needed'      => $c['needed'],
			'passed'      => $c['passed'],
			'checks'      => array_map( static fn( $i ) => array_intersect_key( $i, array_flip( [ 'id', 'label', 'state', 'required', 'proof', 'text', 'at' ] ) ), $c['items'] ),
			'not_checked' => self::not_checked( $t, $c ),
			'open'        => self::open( $t, $c ),
			'records'     => array_values( array_map( static fn( $r ) => [ 'kind' => $r['kind'], 'finished_at' => $r['finished_at'], 'files' => $r['files'], 'sha256' => $r['fingerprint'] ], array_filter( [ Records::ready( $ticket, 'before' ), Records::ready( $ticket, 'after' ) ] ) ) ),
			'note'        => Db::text( trim( Redact::text( sanitize_textarea_field( $note ) ) ), 2000 ),
		];
		$text = Db::encode( $data );
		$ok   = $wpdb->insert( Db::table( 'desk_statements' ), [ 'ticket_id' => $ticket, 'outcome' => $data['outcome'], 'data' => $text, 'sha256' => hash( 'sha256', $text ), 'seal' => History::mac( 'statement|' . $text ), 'created_by' => get_current_user_id(), 'created_at' => $data['made_at'] ] );
		if ( ! $ok ) {
			return new \WP_Error( 'alastor_statement_store', __( 'The statement could not be saved in the database.', 'alastor' ), [ 'status' => 500 ] );
		}
		$id = (int) $wpdb->insert_id;
		History::add( $ticket, 'statement', self::title( $data ), 'SHA-256 ' . hash( 'sha256', $text ), [ 'statement_id' => $id ] );
		Audit::log( 'desk.statement_made', 'ticket:' . $ticket, 'success', [ 'statement_id' => $id, 'outcome' => $data['outcome'], 'passed' => $data['passed'], 'needed' => $data['needed'] ], 'notice' );
		return $id;
	}

	/** The seals of both records are read again now. A broken one is a failed check. */
	private static function with_seals( array $t, array $c ): array {
		foreach ( [ 'before', 'after' ] as $kind ) {
			$r = Records::ready( $t['id'], $kind );
			if ( ! $r ) {
				continue;
			}
			$v          = Records::verify( $r['id'] );
			$ok         = ! is_wp_error( $v ) && $v['ok'];
			$c['items'][] = [
				'id'       => 'seal_' . $kind,
				'label'    => 'before' === $kind ? __( 'Seal of the record before the clean-up', 'alastor' ) : __( 'Seal of the record after the clean-up', 'alastor' ),
				'state'    => $ok ? 'pass' : 'fail',
				'required' => true,
				'proof'    => 'alastor',
				'text'     => $ok ? __( 'The record is unchanged since it was sealed.', 'alastor' ) : __( 'The record was changed after it was sealed.', 'alastor' ),
				'at'       => time(),
				'gaps'     => [],
				'start'    => '',
			];
			++$c['needed'];
			$c['passed'] += (int) $ok;
		}
		$c['ok'] = $c['needed'] === $c['passed'];
		return $c;
	}

	private static function not_checked( array $t, array $c ): array {
		$out = [
			__( 'The server outside this WordPress installation: other sites in the account, server tasks, FTP and SSH accounts, mail and the database server.', 'alastor' ),
			__( 'Whether somebody read or copied data while the site was open to them.', 'alastor' ),
			__( 'Harmful code that no rule of ALASTOR knows, or that shows itself only at certain times or to certain visitors.', 'alastor' ),
		];
		foreach ( $c['items'] as $i ) {
			if ( 'pass' !== $i['state'] && ! $i['required'] && 'fail' !== $i['state'] ) {
				$out[] = $i['label'] . ': ' . $i['text'];
			}
			foreach ( $i['gaps'] as $g ) {
				$out[] = $i['label'] . ': ' . $g;
			}
		}
		foreach ( [ 'Scanner' => __( 'Malware scan', 'alastor' ), 'Integrity' => __( 'Comparison of program files with the originals', 'alastor' ), 'Persistence' => __( 'Places where code or accounts can hide', 'alastor' ) ] as $part => $name ) {
			if ( ! Facts::part( $part ) ) {
				/* translators: %s: name of a check. */
				$out[] = sprintf( __( '%s: this part of ALASTOR is not available on the site.', 'alastor' ), $name );
			}
		}
		if ( ! array_filter( $c['items'], static fn( $i ) => 'holes' === $i['id'] ) ) {
			$out[] = __( 'Known holes in WordPress, plugins and themes: this check is switched off.', 'alastor' );
		}
		if ( ! Records::ready( $t['id'], 'before' ) ) {
			$out[] = __( 'Comparison with the state before the clean-up: there is no record from before.', 'alastor' ) . ( $t['waived'] ? ' ' . __( 'Reason given:', 'alastor' ) . ' ' . $t['waived']['why'] : '' );
		}
		return array_values( array_unique( $out ) );
	}

	private static function open( array $t, array $c ): array {
		$out = [];
		foreach ( $c['items'] as $i ) {
			if ( 'pass' !== $i['state'] && ( $i['required'] || 'fail' === $i['state'] ) ) {
				$out[] = $i['label'] . ': ' . $i['text'];
			}
		}
		$all = array_sum( Findings::counts( 'severity', [ 'status' => 'open' ] ) );
		if ( $all ) {
			/* translators: %d: number of findings. */
			$out[] = sprintf( _n( '%d finding of any kind is open in ALASTOR, settings and advice included.', '%d findings of any kind are open in ALASTOR, settings and advice included.', $all, 'alastor' ), $all );
		}
		$gone = array_sum( Findings::counts( 'severity', [ 'status' => 'dismissed' ] ) );
		if ( $gone ) {
			/* translators: %d: number of findings. */
			$out[] = sprintf( _n( '%d finding was dismissed by a person. ALASTOR did not check the reason.', '%d findings were dismissed by a person. ALASTOR did not check the reasons.', $gone, 'alastor' ), $gone );
		}
		$tasks = count( array_filter( Tickets::tasks( $t['id'] ), static fn( $x ) => ! $x['done_at'] ) );
		if ( $tasks ) {
			/* translators: %d: number of tasks. */
			$out[] = sprintf( _n( '%d task of the ticket is not done.', '%d tasks of the ticket are not done.', $tasks, 'alastor' ), $tasks );
		}
		$watch = $t['incident_id'] && Facts::part( 'Incident' ) ? \Alastor\Incident\Watch::for_incident( $t['incident_id'] ) : null;
		if ( $watch && 'active' === $watch['state'] ) {
			/* translators: %s: date and time. */
			$out[] = sprintf( __( 'The return watch is still running. Its next look is on %s.', 'alastor' ), History::when( (int) $watch['next_at'] ) );
		}
		return $out;
	}

	public static function title( array $d ): string {
		return 'passed' === $d['outcome']
			/* translators: 1: date and time, 2: number of checks. */
			? sprintf( _n( '%1$s: %2$d needed check passed', '%1$s: all %2$d needed checks passed', $d['needed'], 'alastor' ), History::when( $d['made_at'] ), $d['needed'] )
			/* translators: 1: date and time, 2: number passed, 3: number needed. */
			: sprintf( __( '%1$s: %2$d of %3$d needed checks passed', 'alastor' ), History::when( $d['made_at'] ), $d['passed'], $d['needed'] );
	}

	/** Newest first, without the details. */
	public static function of( int $ticket ): array {
		global $wpdb;
		return array_map( [ self::class, 'shape' ], (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'desk_statements' ) . ' WHERE ticket_id = %d ORDER BY id DESC', $ticket ), ARRAY_A ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	private static function shape( array $r ): array {
		$d = Db::decode( $r['data'] ) ?? [];
		return [
			'id'         => (int) $r['id'],
			'ticket_id'  => (int) $r['ticket_id'],
			'outcome'    => (string) ( $d['outcome'] ?? 'open' ), // From the sealed text, not from the column.
			'title'      => $d ? self::title( $d ) : '',
			'needed'     => (int) ( $d['needed'] ?? 0 ),
			'passed'     => (int) ( $d['passed'] ?? 0 ),
			'open'       => count( $d['open'] ?? [] ),
			'sha256'     => $r['sha256'],
			'intact'     => hash_equals( $r['seal'], History::mac( 'statement|' . $r['data'] ) ) && hash_equals( $r['sha256'], hash( 'sha256', (string) $r['data'] ) ),
			'by'         => Findings::user_name( (int) $r['created_by'] ),
			'created_at' => (int) $r['created_at'],
		];
	}

	/** @return array|\WP_Error data, html, sha256 and intact. */
	public static function view( int $id ): array|\WP_Error {
		global $wpdb;
		$r = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'desk_statements' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$d = $r ? Db::decode( $r['data'] ) : null;
		if ( ! $d ) {
			return Tickets::missing();
		}
		$s = self::shape( $r );
		return $s + [ 'data' => $d, 'html' => self::html( $d, $s ), 'text' => (string) $r['data'] ];
	}

	/** One printable page without scripts and without outside files. */
	private static function html( array $d, array $s ): string {
		$e     = static fn( $v ) => esc_html( (string) $v );
		$when  = static fn( $t ) => $t ? esc_html( (string) wp_date( 'Y-m-d H:i T', (int) $t ) ) : '&ndash;';
		$state = [ 'pass' => __( 'Passed', 'alastor' ), 'fail' => __( 'Not passed', 'alastor' ), 'todo' => __( 'Not done', 'alastor' ), 'unknown' => __( 'Not known', 'alastor' ) ];
		$list  = static fn( array $rows ) => $rows ? '<ul><li>' . implode( '</li><li>', array_map( $e, $rows ) ) . '</li></ul>' : '<p>' . esc_html__( 'Nothing that ALASTOR knows of.', 'alastor' ) . '</p>';
		$table = static function ( bool $needed ) use ( $d, $e, $when, $state ): string {
			$out = '';
			foreach ( $d['checks'] as $c ) {
				if ( $c['required'] === $needed ) {
					$out .= '<tr><td><b>' . $e( $c['label'] ) . '</b><br>' . $e( $c['text'] ) . '</td><td>' . $e( $state[ $c['state'] ] ) . '</td><td>' . ( 'owner' === $c['proof'] ? esc_html__( 'A person', 'alastor' ) : 'ALASTOR' ) . '</td><td>' . $when( $c['at'] ) . '</td></tr>';
				}
			}
			return '<table><thead><tr><th scope="col">' . esc_html__( 'Check', 'alastor' ) . '</th><th scope="col">' . esc_html__( 'Result', 'alastor' ) . '</th><th scope="col">' . esc_html__( 'Checked by', 'alastor' ) . '</th><th scope="col">' . esc_html__( 'Time', 'alastor' ) . '</th></tr></thead><tbody>' . $out . '</tbody></table>';
		};
		$records = '';
		foreach ( $d['records'] as $r ) {
			/* translators: 1: date and time, 2: number of files. */
			$records .= '<li>' . $e( 'after' === $r['kind'] ? __( 'After the clean-up', 'alastor' ) : __( 'Before the clean-up', 'alastor' ) ) . ': ' . $e( sprintf( _n( '%1$s, %2$d file', '%1$s, %2$d files', $r['files'], 'alastor' ), wp_date( 'Y-m-d H:i T', (int) $r['finished_at'] ), $r['files'] ) ) . '<br><code>SHA-256 ' . $e( $r['sha256'] ) . '</code></li>';
		}
		return '<!doctype html><html lang="' . esc_attr( str_replace( '_', '-', get_locale() ) ) . '"' . ( is_rtl() ? ' dir="rtl"' : '' ) . '><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'"><meta name="viewport" content="width=device-width, initial-scale=1"><title>' . $e( self::title( $d ) ) . '</title><style>'
			. '*{box-sizing:border-box}body{margin:0;background:#fff;color:#17171a;font:14px/1.55 system-ui,"Segoe UI",sans-serif;font-variant-numeric:tabular-nums}main{max-width:860px;margin:0 auto;padding:36px 28px}h1{font-size:24px;line-height:1.25;margin:0 0 12px;font-weight:600}h2{font-size:17px;margin:30px 0 10px;font-weight:600;break-after:avoid}p{margin:0 0 12px;max-width:75ch}.box{padding:14px 16px;border:1px solid #8b8780;border-radius:6px}ul{margin:0;padding-inline-start:20px}li{margin:0 0 6px;overflow-wrap:anywhere}table{width:100%;border-collapse:collapse}th{text-align:start;font-weight:500;color:#63605b;font-size:13px}th,td{padding:8px 12px 8px 0;border-bottom:1px solid #dcdad6;vertical-align:top;overflow-wrap:anywhere}td:nth-child(n+2){width:112px}tr{break-inside:avoid}code{font:12px Consolas,Menlo,monospace;overflow-wrap:anywhere}.dim{color:#63605b}'
			. '@media(max-width:600px){main{padding:24px 16px}table,tbody,tr,td{display:block;width:auto!important}thead{display:none}td{border:0;padding:2px 0}tr{padding:10px 0;border-bottom:1px solid #dcdad6}}@media print{main{max-width:none;padding:0}}'
			. '</style></head><body><main><p class="dim">' . $e( $d['site'] ) . '</p><h1>' . $e( self::title( $d ) ) . '</h1>'
			. '<p class="box">' . esc_html__( 'This page says what was checked at that moment and what the checks saw. It is no guarantee that the site is clean, and it says nothing about the time after it.', 'alastor' ) . '</p>'
			. ( $s['intact'] ? '' : '<p class="box"><b>' . esc_html__( 'This statement was changed after it was made. Do not rely on it.', 'alastor' ) . '</b></p>' )
			/* translators: 1: person, 2: ticket number, 3: ticket title, 4: date and time. */
			. '<p>' . $e( sprintf( __( 'Made by %1$s for ticket %2$d, %3$s. Checks count only if they began after %4$s, the time of the last repair or of the opening of the ticket.', 'alastor' ), $d['made_by'] ?: __( 'a person without a name', 'alastor' ), $d['ticket']['id'], $d['ticket']['title'], wp_date( 'Y-m-d H:i T', (int) $d['since'] ) ) ) . '</p>'
			. '<h2>' . esc_html__( 'Needed checks', 'alastor' ) . '</h2>' . $table( true )
			. '<h2>' . esc_html__( 'Other checks', 'alastor' ) . '</h2>' . $table( false )
			. '<h2>' . esc_html__( 'What was not checked', 'alastor' ) . '</h2>' . $list( $d['not_checked'] )
			. '<h2>' . esc_html__( 'What is still open', 'alastor' ) . '</h2>' . $list( $d['open'] )
			. ( $records ? '<h2>' . esc_html__( 'Records of the site', 'alastor' ) . '</h2><ul>' . $records . '</ul>' : '' )
			. ( '' !== $d['note'] ? '<h2>' . esc_html__( 'Note', 'alastor' ) . '</h2><p>' . nl2br( $e( $d['note'] ) ) . '</p>' : '' )
			. '<p class="dim" style="margin-top:30px">' . $e( 'WordPress ' . $d['wordpress'] . ', PHP ' . $d['php'] . ', ALASTOR ' . $d['alastor'] ) . '<br><code>SHA-256 ' . $e( $s['sha256'] ) . '</code></p></main></body></html>';
	}
}
