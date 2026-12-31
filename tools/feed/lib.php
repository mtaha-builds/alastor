<?php
/**
 * The parts of the threat-data feed that need no network, so that they can be
 * tested alone. Uses the plugin's own classes for the pack format, the version
 * ranges and the OSV records. Needs no WordPress.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Feed;

use Alastor\RuleUpdates\Pack;
use Alastor\Vulnerability\Sources;
use Alastor\Vulnerability\Versions;

defined( 'ABSPATH' ) || define( 'ABSPATH', __DIR__ . '/' );
const PLUGIN = __DIR__ . '/../../plugin/alastor/includes';
const SET    = 'vulnerability/known';
require_once PLUGIN . '/RuleUpdates/Pack.php';
require_once PLUGIN . '/Vulnerability/Versions.php';
require_once PLUGIN . '/Vulnerability/Sources.php';

final class Problem extends \RuntimeException {}

function read_json( string $path ): array {
	$json = json_decode( (string) @file_get_contents( $path ), true, 64 );
	return is_array( $json ) ? $json : throw new Problem( "$path is missing or is not valid JSON" );
}

function to_json( array $data, int $more = 0 ): string {
	return json_encode( $data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR | $more );
}

function is_cve( mixed $s ): bool {
	return is_string( $s ) && 1 === preg_match( '/^CVE-\d{4}-\d{4,19}$/D', $s );
}

function is_slug( mixed $s ): bool {
	return is_string( $s ) && 1 === preg_match( '/^[a-z0-9][a-z0-9_-]{0,99}$/D', $s );
}

/* ---------- Vulnerability facts ---------- */

/** One OSV record as facts, one per plugin, theme or core. No text written by others is kept. */
function facts( array $osv ): array {
	$out = [];
	foreach ( (array) ( $osv['affected'] ?? [] ) as $a ) {
		$system = (string) ( $a['package']['ecosystem'] ?? '' );
		$name   = (string) ( $a['package']['name'] ?? '' );
		$kind   = [ 'WordPress:Plugin' => 'plugin', 'WordPress:Theme' => 'theme', 'WordPress:Core' => 'core' ][ $system ] ?? '';
		$slug   = 'core' === $kind ? 'wordpress' : strtolower( $name );
		if ( '' === $kind || ! is_slug( $slug ) || isset( $out[ "$kind:$slug" ] ) ) {
			continue;
		}
		$r = Sources::from_osv( [ $osv ], $name, $system )[0] ?? null;
		if ( ! $r || ! is_cve( $r['id'] ) ) {
			continue;
		}
		$urls = [];
		foreach ( (array) ( $osv['references'] ?? [] ) as $ref ) {
			$urls[] = (string) ( $ref['url'] ?? '' );
		}
		$out[ "$kind:$slug" ] = [
			'cve'       => $r['id'],
			'kind'      => $kind,
			'slug'      => $slug,
			'ranges'    => array_map( static fn( $x ) => array_filter( $x, static fn( $v ) => '' !== $v ), $r['ranges'] ),
			'score'     => $r['score'],
			'published' => $r['published'],
			'named'     => named_in( $urls, $kind, $slug ),
			'tags'      => tags_in( $urls, $kind, $slug ),
		];
	}
	return array_values( $out );
}

/** Versions whose code a link of the record points to in the wordpress.org repository of this slug. */
function tags_in( array $urls, string $kind, string $slug ): array {
	$out = [];
	foreach ( 'plugin' === $kind ? $urls : [] as $url ) {
		if ( preg_match( '~^https?://plugins\.(?:trac|svn)\.wordpress\.org/(?:browser/)?' . preg_quote( $slug, '~' ) . '/tags/(\d[\w.\-]{0,60})(?:[/?#]|$)~i', $url, $m ) ) {
			$out[ $m[1] ] = true;
		}
	}
	return array_map( 'strval', array_keys( $out ) );
}

/** What the links of a record say about the slug: same, other or none. */
function named_in( array $urls, string $kind, string $slug ): string {
	$other = false;
	foreach ( $urls as $url ) {
		if ( 'core' === $kind ) {
			if ( preg_match( '~^https://(?:(?:[a-z]+\.)?wordpress\.org/(?:news|support|documentation|changeset)/|github\.com/WordPress/)~', $url ) ) {
				return 'same';
			}
			continue;
		}
		$form = 'plugin' === $kind
			? '~^https?://(?:plugins\.(?:trac|svn)\.wordpress\.org/(?:browser/|changeset/[^/?#]+/)?|(?:[a-z-]+\.)?wordpress\.org/plugins/)([a-z0-9][a-z0-9_-]*)(?:[/?#]|$)~i'
			: '~^https?://(?:themes\.(?:trac|svn)\.wordpress\.org/(?:browser/|changeset/[^/?#]+/)?|(?:[a-z-]+\.)?wordpress\.org/themes/)([a-z0-9][a-z0-9_-]*)(?:[/?#]|$)~i';
		if ( preg_match( $form, $url, $m ) && ! in_array( strtolower( $m[1] ), [ 'changeset', 'browser', 'log', 'export' ], true ) ) {
			if ( strtolower( $m[1] ) === $slug ) {
				return 'same';
			}
			$other = true;
		}
	}
	return $other ? 'other' : 'none';
}

/**
 * How sure the match is. Only "high" is ever published.
 *
 * @param array $org wordpress.org answer: { state: found|closed|missing, versions: string[] }.
 * @return array{level:string,why:string[]}
 */
function confidence( array $fact, array $org ): array {
	$why = [];
	$low = false;
	if ( 'found' !== $org['state'] ) {
		$why[] = 'closed' === $org['state'] ? 'closed on wordpress.org, so its versions cannot be compared' : 'not found on wordpress.org';
		$low   = 'closed' !== $org['state'];
	}
	if ( 'other' === $fact['named'] ) {
		$why[] = 'the links in the record name a different slug';
		$low   = true;
	} elseif ( 'none' === $fact['named'] ) {
		$why[] = 'no link to wordpress.org in the record names this slug';
	}
	foreach ( $fact['ranges'] as $r ) {
		if ( ! isset( $r['max'] ) ) {
			$why[] = 'the record names no last affected version';
		} elseif ( 'found' === $org['state'] ) {
			$known = array_filter( array_merge( $org['versions'], $fact['tags'] ), static fn( $v ) => Versions::compare( (string) $v, $r['max'], '==' ) );
			if ( ! $known ) {
				$why[] = "version {$r['max']} is not in the version list of wordpress.org";
			}
		}
	}
	return [ 'level' => $low ? 'low' : ( $why ? 'medium' : 'high' ), 'why' => array_values( array_unique( $why ) ) ];
}

/** True when the NVD ranges for WordPress parts contradict the ranges here. */
function nvd_disagrees( array $cve, array $ranges ): bool {
	$seen = false;
	foreach ( (array) ( $cve['configurations'] ?? [] ) as $c ) {
		foreach ( (array) ( $c['nodes'] ?? [] ) as $n ) {
			foreach ( (array) ( $n['cpeMatch'] ?? [] ) as $m ) {
				$cpe = explode( ':', (string) ( $m['criteria'] ?? '' ) );
				if ( empty( $m['vulnerable'] ) || ( 'wordpress' !== ( $cpe[10] ?? '' ) && 'wordpress' !== ( $cpe[4] ?? '' ) ) ) {
					continue;
				}
				$end = (string) ( $m['versionEndExcluding'] ?? '' );
				$inc = (string) ( $m['versionEndIncluding'] ?? '' );
				if ( '' === $end . $inc ) {
					continue;
				}
				$seen = true;
				if ( '' !== $end ? ! Versions::affected( $end, $ranges ) : Versions::affected( $inc, $ranges ) ) {
					return false; // One matching range is enough: free and paid editions have different ones.
				}
			}
		}
	}
	return $seen;
}

/** Decisions made by a person. Checked strictly, because they are published as facts. */
function decisions( array $file ): array {
	if ( 1 !== ( $file['schema'] ?? null ) || ! is_array( $file['decisions'] ?? null ) ) {
		throw new Problem( 'reviewed.json needs "schema": 1 and "decisions"' );
	}
	$out = [];
	foreach ( $file['decisions'] as $n => $d ) {
		$at = 'reviewed.json, entry ' . ( $n + 1 );
		if ( ! is_array( $d ) || ! is_cve( $d['cve'] ?? null ) || ! in_array( $d['kind'] ?? '', [ 'plugin', 'theme', 'core' ], true ) || ! is_slug( $d['slug'] ?? null ) ) {
			throw new Problem( "$at: needs cve, kind (plugin, theme or core) and slug" );
		}
		if ( ! in_array( $d['decision'] ?? '', [ 'approve', 'reject' ], true ) || ! is_string( $d['by'] ?? null ) || '' === trim( $d['by'] ) || ! preg_match( '/^\d{4}-\d\d-\d\d$/D', (string) ( $d['date'] ?? '' ) ) || ! preg_match( '~^https://[^\s"<>]+$~D', (string) ( $d['evidence'] ?? '' ) ) ) {
			throw new Problem( "$at: needs decision (approve or reject), by, date and an https link as evidence" );
		}
		if ( 'approve' === $d['decision'] ) {
			check_ranges( $d['ranges'] ?? null, $at );
			if ( isset( $d['score'] ) && ( ! is_numeric( $d['score'] ) || $d['score'] < 0 || $d['score'] > 10 ) ) {
				throw new Problem( "$at: score is a number from 0 to 10" );
			}
		}
		$key = "{$d['cve']}|{$d['kind']}|{$d['slug']}";
		if ( isset( $out[ $key ] ) ) {
			throw new Problem( "$at: decided twice" );
		}
		$out[ $key ] = $d;
	}
	return $out;
}

function check_ranges( mixed $ranges, string $at ): void {
	if ( ! is_array( $ranges ) || ! $ranges || ! array_is_list( $ranges ) || count( $ranges ) > 50 ) {
		throw new Problem( "$at: needs a list of ranges" );
	}
	foreach ( $ranges as $r ) {
		$bad = ! is_array( $r ) || array_diff( array_keys( $r ), [ 'min', 'min_op', 'max', 'max_op' ] ) || ! isset( $r['max'], $r['max_op'] );
		foreach ( [ 'min' => [ 'ge', 'gt' ], 'max' => [ 'lt', 'le', 'eq' ] ] as $k => $ops ) {
			$bad = $bad || ( isset( $r[ $k ] ) !== isset( $r[ $k . '_op' ] ) ) || ( isset( $r[ $k ] ) && ( ! is_string( $r[ $k ] ) || ! preg_match( '/^\d[\w.+\-]{0,60}$/D', $r[ $k ] ) || ! in_array( $r[ $k . '_op' ], $ops, true ) ) );
		}
		if ( $bad ) {
			throw new Problem( "$at: a range needs max and max_op (lt, le or eq), and may have min and min_op (ge or gt)" );
		}
	}
}

/** The rule file with the facts: data.<kind>.<slug> = [ [ cve, ranges, score, published, exploited since ] ]. */
function data_file( array $facts, string $version, string $day, int $max_bytes = 2000000 ): array {
	usort( $facts, static fn( $a, $b ) => [ '' !== $b['kev'], $b['published'], $b['cve'], $b['slug'] ] <=> [ '' !== $a['kev'], $a['published'], $a['cve'], $a['slug'] ] );
	$data = [ 'core' => [], 'plugin' => [], 'theme' => [] ];
	$size = 2000;
	$left = 0;
	foreach ( $facts as $f ) {
		$ranges = array_map( static fn( $r ) => [ $r['min'] ?? '', $r['min_op'] ?? '', $r['max'] ?? '', $r['max_op'] ?? '' ], $f['ranges'] );
		$row    = [ $f['cve'], $ranges, $f['score'], $f['published'], $f['kev'] ];
		$size  += strlen( to_json( $row ) ) + 1 + ( isset( $data[ $f['kind'] ][ $f['slug'] ] ) ? 0 : strlen( $f['slug'] ) + 6 );
		if ( $size > $max_bytes ) {
			++$left;
			continue;
		}
		$data[ $f['kind'] ][ $f['slug'] ][] = $row;
	}
	array_walk( $data, static fn( &$list ) => ksort( $list, SORT_STRING ) );
	$file = [
		'schema'  => 1,
		'version' => $version,
		'updated' => $day,
		'data'    => $data + [ // Always all three lists: the plugin refuses a pack that lacks one of them.
			'fields'  => [ 'cve', 'ranges: from, comparison, to, comparison', 'cvss score', 'published', 'used in attacks since (CISA)' ],
			'credits' => credits(),
			'left_out' => $left,
		],
	];
	return $file;
}

function credits(): array {
	return [
		'Vulnerability data from OSV.dev (CC BY 4.0, https://creativecommons.org/licenses/by/4.0/), changed: shortened, compared with wordpress.org and converted to a common form by ALASTOR',
		'CVE © The MITRE Corporation, https://www.cve.org/Legal/TermsOfUse',
		'Source: CISA Known Exploited Vulnerabilities catalog (CC0 1.0)',
		'This product uses the NVD API but is not endorsed or certified by the NVD.',
	];
}

/* ---------- Rule additions ---------- */

/** Reads tools/feed/rules/*.json. @return array<string,array{rules:array,files:string[]}> Ready additions by set. */
function additions( string $dir ): array {
	$out = [];
	foreach ( glob( "$dir/*.json" ) ?: [] as $path ) {
		$at = basename( $path );
		$a  = read_json( $path );
		if ( 1 !== ( $a['schema'] ?? null ) || ! preg_match( '~^[a-z0-9]+/[a-z0-9-]+$~D', (string) ( $a['set'] ?? '' ) ) || ! in_array( $a['status'] ?? '', [ 'draft', 'ready' ], true ) ) {
			throw new Problem( "$at: needs \"schema\": 1, a set such as scanner/php, and the status draft or ready" );
		}
		if ( array_diff( array_keys( $a ), [ 'schema', 'set', 'status', 'source', 'note', 'rules', 'tests' ] ) ) {
			throw new Problem( "$at: has unknown parts" );
		}
		if ( ! preg_match( '~^https://[^\s"<>]+$~D', (string) ( $a['source'] ?? '' ) ) || ! is_array( $a['rules'] ?? null ) || ! $a['rules'] || ! array_is_list( $a['rules'] ) ) {
			throw new Problem( "$at: needs an https source and a list of rules" );
		}
		foreach ( $a['rules'] as $rule ) {
			test_rule( $rule, (array) ( $a['tests'][ $rule['id'] ?? '' ] ?? [] ), $at );
			if ( 'ready' === $a['status'] ) {
				if ( isset( $out[ $a['set'] ]['rules'][ $rule['id'] ] ) ) {
					throw new Problem( "$at: {$rule['id']} is in two files" );
				}
				$out[ $a['set'] ]['rules'][ $rule['id'] ] = $rule;
			}
		}
		if ( 'ready' === $a['status'] ) {
			$out[ $a['set'] ]['files'][] = $at;
		}
		// Drafts are checked against the plugin too, so a mistake shows before the day it is needed.
		merged( $a['set'], array_column( $a['rules'], null, 'id' ), '1.0.0.1', '2026-01-01', $at );
	}
	return $out;
}

/** A rule with patterns must find each "match" text and none of the "clean" texts, quickly. */
function test_rule( mixed $rule, array $tests, string $at ): void {
	$problem = Pack::file_problem( [ 'schema' => 1, 'version' => '1.0.0', 'rules' => [ $rule ] ] );
	if ( '' !== $problem ) {
		throw new Problem( "$at: $problem" );
	}
	if ( '' !== Pack::slow_rule( [ $rule ] ) ) {
		throw new Problem( "$at: {$rule['id']} is too slow on an awkward text" );
	}
	$patterns = array_merge( isset( $rule['pattern'] ) ? [ $rule['pattern'] ] : [], $rule['patterns'] ?? [] );
	if ( ! $patterns ) {
		return;
	}
	if ( empty( $tests['match'] ) || count( (array) ( $tests['clean'] ?? [] ) ) < 2 ) {
		throw new Problem( "$at: {$rule['id']} needs tests: at least one \"match\" text and two \"clean\" texts" );
	}
	$tests['clean'][] = str_repeat( 'a1 (', 25000 );
	$tests['clean'][] = str_repeat( "<?php \$a = 'b'; ", 6000 );
	foreach ( [ 'match', 'clean' ] as $want ) {
		foreach ( (array) $tests[ $want ] as $text ) {
			$start = hrtime( true );
			$hits  = array_map( static fn( $p ) => @preg_match( '~' . str_replace( '~', '\~', $p ) . '~' . ( $rule['flags'] ?? '' ), (string) $text ), $patterns ); // phpcs:ignore
			if ( in_array( false, $hits, true ) || hrtime( true ) - $start > 500_000_000 ) {
				throw new Problem( "$at: {$rule['id']} is too slow on a long text" );
			}
			if ( ( 'match' === $want ) !== in_array( 1, $hits, true ) ) {
				throw new Problem( "$at: {$rule['id']} " . ( 'match' === $want ? 'does not find a "match" text' : 'finds a "clean" text' ) . ': ' . substr( (string) $text, 0, 60 ) );
			}
		}
	}
}

/** The built-in file of the plugin. */
function built_in( string $set ): ?array {
	[ $folder, $file ] = explode( '/', $set );
	foreach ( glob( PLUGIN . '/*/rules/' . $file . '.json' ) ?: [] as $path ) {
		if ( strtolower( basename( dirname( $path, 2 ) ) ) === $folder ) {
			return read_json( $path );
		}
	}
	return null;
}

/** The built-in rule file with the additions. An addition with a known id takes its place; nothing is removed. */
function merged( string $set, array $rules, string $version, string $day, string $at ): array {
	$old = built_in( $set ) ?? throw new Problem( "$at: the plugin has no rule file $set" );
	$new = $old;
	$by  = array_column( $old['rules'] ?? [], null, 'id' );
	foreach ( $rules as $id => $rule ) {
		if ( isset( $by[ $id ] ) && ! version_compare( $rule['version'], $by[ $id ]['version'], '>' ) ) {
			throw new Problem( "$at: $id exists already. Use a new id, or a higher rule version to replace it" );
		}
		$by[ $id ] = $rule;
	}
	$new['rules']   = array_values( $by );
	$new['version'] = $version;
	$new['updated'] = $day;
	$problem        = Pack::file_problem( $new ) ?: Pack::compare( $old, $new )['problem'];
	if ( '' !== $problem ) {
		throw new Problem( "$at: $problem" );
	}
	return $new;
}

/** Built-in version plus the hours since 2026, so that a pack is always newer than the file it was made from. */
function file_version( string $built_in, int $now ): string {
	$parts = array_slice( explode( '.', $built_in ), 0, 3 );
	return implode( '.', array_pad( $parts, 3, '0' ) ) . '.' . intdiv( $now - 1767225600, 3600 );
}

function pack( string $name, array $files, string $notes, int $now ): array {
	$pack = [
		'schema'    => 1,
		'name'      => $name,
		'version'   => gmdate( 'Y.n.j.', $now ) . ( (int) gmdate( 'G', $now ) * 60 + (int) gmdate( 'i', $now ) ),
		'created'   => gmdate( 'Y-m-d', $now ),
		'notes'     => $notes,
		'min_alastor' => '1.0.0',
		'files'     => $files,
	];
	Pack::check( $pack );
	if ( strlen( to_json( $pack ) ) * 4 / 3 + 500 > Pack::MAX_BYTES ) {
		throw new Problem( "$name is too large for one pack" );
	}
	return $pack;
}
