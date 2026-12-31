<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\ExpertHelp;

defined( 'ABSPATH' ) || exit;

/**
 * Draws a case as one page that needs nothing else: no scripts, no outside
 * files. It prints exactly the sections of the JSON file, in the same order.
 */
final class CaseView {

	private const LONG = [ 'text', 'evidence' ];

	public static function html( array $d ): string {
		$name = html_entity_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ?: (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$body = '';
		foreach ( $d['sections'] as $s ) {
			$body .= '<section><h2>' . esc_html( $s['title'] ) . '</h2>' . self::facts( $s['facts'] ?? [] ) . ( isset( $s['columns'] ) ? self::rows( $s ) : '' ) . '</section>';
		}
		$items = static fn( array $list ) => '<ul><li>' . implode( '</li><li>', array_map( 'esc_html', $list ) ) . '</li></ul>';
		return '<!DOCTYPE html>
<html lang="' . esc_attr( str_replace( '_', '-', get_locale() ) ) . '"' . ( is_rtl() ? ' dir="rtl"' : '' ) . '>
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>' . esc_html( __( 'Case file', 'alastor' ) . ': ' . $name ) . '</title>
<style>' . self::CSS . '</style>
</head>
<body><main>
<p class="dim">' . esc_html( $d['created_at'] . ' / ALASTOR ' . $d['alastor'] ) . '</p>
<h1>' . esc_html( __( 'Case file', 'alastor' ) . ': ' . $name ) . '</h1>
<p>' . esc_html( $d['about'] ) . '</p>
<div class="two"><div><h3>' . esc_html__( 'In this file', 'alastor' ) . '</h3>' . $items( array_column( $d['sections'], 'title' ) ) . '</div><div><h3>' . esc_html__( 'Left out', 'alastor' ) . '</h3>' . $items( $d['left_out'] ) . '</div></div>
' . $body . '
</main></body>
</html>';
	}

	private static function facts( array $facts ): string {
		$out = '';
		foreach ( $facts as $f ) {
			$out .= '<div><dt>' . esc_html( $f['label'] ) . '</dt><dd>' . nl2br( esc_html( (string) $f['value'] ) ) . '</dd></div>';
		}
		return $out ? '<dl>' . $out . '</dl>' : '';
	}

	private static function rows( array $s ): string {
		if ( ! $s['rows'] ) {
			return '<p class="dim">' . esc_html( $s['empty'] ) . '</p>';
		}
		// Wide rows read better as cards than as eleven narrow columns.
		$out = '';
		if ( count( $s['columns'] ) > 6 || array_intersect( self::LONG, array_keys( $s['columns'] ) ) ) {
			foreach ( $s['rows'] as $row ) {
				$out .= '<dl class="card">';
				foreach ( $s['columns'] as $key => $label ) {
					$value = (string) ( $row[ $key ] ?? '' );
					if ( '' !== $value ) {
						$out .= '<div><dt>' . esc_html( $label ) . '</dt><dd>' . ( in_array( $key, self::LONG, true ) ? '<pre>' . esc_html( $value ) . '</pre>' : nl2br( esc_html( $value ) ) ) . '</dd></div>';
					}
				}
				$out .= '</dl>';
			}
		} else {
			$out = '<div class="scroll"><table><thead><tr>';
			foreach ( $s['columns'] as $label ) {
				$out .= '<th scope="col">' . esc_html( $label ) . '</th>';
			}
			$out .= '</tr></thead><tbody>';
			foreach ( $s['rows'] as $row ) {
				$out .= '<tr>';
				foreach ( $s['columns'] as $key => $label ) {
					$out .= '<td>' . nl2br( esc_html( (string) ( $row[ $key ] ?? '' ) ) ) . '</td>';
				}
				$out .= '</tr>';
			}
			$out .= '</tbody></table></div>';
		}
		if ( $s['total'] > count( $s['rows'] ) ) {
			/* translators: 1: number shown, 2: total. */
			$out .= '<p class="dim">' . esc_html( sprintf( __( 'Only %1$d of %2$d entries are in this file.', 'alastor' ), count( $s['rows'] ), $s['total'] ) ) . '</p>';
		}
		return $out;
	}

	private const CSS = '
*{box-sizing:border-box}
body{margin:0;background:#fff;color:#17171a;font:14px/1.55 -apple-system,"Segoe UI",Roboto,Arial,sans-serif;font-variant-numeric:tabular-nums}
main{max-width:960px;margin:0 auto;padding:40px 28px}
h1{font-size:26px;line-height:1.2;margin:4px 0 12px;font-weight:600}
h2{font-size:18px;margin:36px 0 12px;font-weight:600;break-after:avoid}
h3{font-size:14px;margin:0 0 6px;font-weight:600}
p{margin:0 0 12px;max-width:75ch}
ul{margin:0;padding-inline-start:18px}
.dim,dt,th{color:#63605b}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,280px),1fr));gap:24px;margin-top:20px;padding:20px 0;border-block:1px solid #dcdad6}
dl{margin:0 0 16px}
dl div{display:grid;grid-template-columns:170px minmax(0,1fr);gap:4px 16px;padding:5px 0}
dd{margin:0;overflow-wrap:anywhere}
.card{border-top:1px solid #dcdad6;padding:10px 0;break-inside:avoid-page}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse}
th{text-align:start;font-weight:500;font-size:13px}
th,td{padding:8px 0;padding-inline-end:14px;border-bottom:1px solid #dcdad6;vertical-align:top;overflow-wrap:anywhere;min-width:84px}
pre{margin:0;padding:12px;background:#f3f2f0;font:12px/1.5 Consolas,Menlo,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
@media(max-width:560px){main{padding:24px 16px}dl div{grid-template-columns:1fr}}
@media print{main{max-width:none;padding:0}}
';
}
