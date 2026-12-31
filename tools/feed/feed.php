<?php
/**
 * Collects vulnerability facts and rule additions and writes unsigned packs.
 * It never sees a signing key; tools/alastor-rules.php signs.
 *
 *   php tools/feed/feed.php check
 *   php tools/feed/feed.php build --out=<new folder> [--slugs=a,b] [--osv-zip=<file>] [--state=<file>] [--lookups=800] [--nvd=30] [--known=<file>]
 *
 * --slugs    asks OSV for these plugins only. Good for a try-out.
 * --osv-zip  a downloaded copy of the WordPress file of OSV. Without it and without --slugs, it is downloaded (31 MB).
 * --state    state.json of the last run, so that finished comparisons are not repeated.
 * --known    also write the list that comes with the plugin: plugin/alastor/includes/Vulnerability/rules/known.json. For a release.
 * --lookups  most questions to wordpress.org in one run. The rest waits for the next run.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Feed;

if ( 'cli' !== PHP_SAPI ) {
	exit( 1 );
}
require __DIR__ . '/lib.php';
ini_set( 'memory_limit', '768M' );

const OSV_ZIP = 'https://osv-vulnerabilities.storage.googleapis.com/WordPress/all.zip';
const KEV     = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const HOSTS   = [ 'osv-vulnerabilities.storage.googleapis.com', 'api.osv.dev', 'www.cisa.gov', 'services.nvd.nist.gov', 'api.wordpress.org' ];

/** @return array{status:int,body:string} Status 0 means no answer. */
function fetch( string $url, ?string $post = null, int $max = 16777216, ?string $to = null ): array {
	if ( 'https' !== parse_url( $url, PHP_URL_SCHEME ) || ! in_array( parse_url( $url, PHP_URL_HOST ), HOSTS, true ) ) {
		throw new Problem( "Not an allowed address: $url" );
	}
	$body = '';
	$size = 0;
	$file = $to ? fopen( $to, 'xb' ) : null;
	$c    = curl_init( $url );
	curl_setopt_array( $c, [
		CURLOPT_PROTOCOLS     => CURLPROTO_HTTPS,
		CURLOPT_CONNECTTIMEOUT => 15,
		CURLOPT_TIMEOUT       => $to ? 300 : 60,
		CURLOPT_USERAGENT     => 'alastor-threat-data',
		CURLOPT_WRITEFUNCTION => static function ( $c, $part ) use ( &$body, &$size, $max, $file ) {
			$size += strlen( $part );
			if ( $size > $max ) {
				return 0;
			}
			$file ? fwrite( $file, $part ) : $body .= $part;
			return strlen( $part );
		},
	] + ( null !== $post ? [ CURLOPT_POSTFIELDS => $post, CURLOPT_HTTPHEADER => [ 'Content-Type: application/json' ] ] : [] ) );
	$ok     = curl_exec( $c );
	$status = $ok ? (int) curl_getinfo( $c, CURLINFO_RESPONSE_CODE ) : 0;
	if ( $file ) {
		fclose( $file );
	}
	return [ 'status' => $status, 'body' => $body ];
}

function fetch_json( string $url, ?string $post = null ): ?array {
	for ( $try = 1; $try <= 3; $try++ ) {
		$a = fetch( $url, $post );
		if ( 200 === $a['status'] && is_array( $json = json_decode( $a['body'], true, 64 ) ) ) {
			return $json;
		}
		if ( $a['status'] >= 400 && $a['status'] < 500 && 429 !== $a['status'] ) {
			return is_array( $json = json_decode( $a['body'], true, 64 ) ) ? $json : null;
		}
		sleep( 3 * $try );
	}
	return null;
}

/** Asks wordpress.org which versions exist. Null means "no answer", never "missing". */
function on_wordpress_org( string $kind, string $slug ): ?array {
	if ( 'core' === $kind ) {
		$a = fetch_json( 'https://api.wordpress.org/core/stable-check/1.0/' );
		return $a && count( $a ) > 100 ? [ 'state' => 'found', 'versions' => array_map( 'strval', array_keys( $a ) ) ] : null;
	}
	$a = fetch_json( "https://api.wordpress.org/{$kind}s/info/1.2/?" . http_build_query( [ 'action' => $kind . '_information', 'request' => [ 'slug' => $slug, 'fields' => [ 'versions' => 1, 'sections' => 0 ] ] ] ) );
	if ( null === $a ) {
		return null;
	}
	if ( isset( $a['error'] ) ) {
		$closed = ! empty( $a['closed'] ) || 'closed' === $a['error'];
		return $closed || preg_match( '/not found/i', (string) $a['error'] ) ? [ 'state' => $closed ? 'closed' : 'missing', 'versions' => [] ] : null;
	}
	if ( ( $a['slug'] ?? '' ) !== $slug ) {
		return [ 'state' => 'missing', 'versions' => [] ];
	}
	$versions = array_map( 'strval', array_keys( (array) ( $a['versions'] ?? [] ) ) );
	return [ 'state' => 'found', 'versions' => array_values( array_unique( array_merge( $versions, [ (string) ( $a['version'] ?? '' ) ] ) ) ) ];
}

/** @return \Generator<array> OSV records. */
function osv_records( array $o, string $tmp ): \Generator {
	if ( isset( $o['slugs'] ) ) {
		foreach ( explode( ',', $o['slugs'] ) as $slug ) {
			is_slug( $slug ) || throw new Problem( "Not a slug: $slug" );
			$page = '';
			do {
				$a = fetch_json( 'https://api.osv.dev/v1/query', to_json( [ 'package' => 'wordpress' === $slug ? [ 'name' => $slug, 'ecosystem' => 'WordPress:Core' ] : [ 'name' => $slug, 'ecosystem' => 'WordPress:Plugin' ] ] + ( $page ? [ 'page_token' => $page ] : [] ) ) );
				$a ?? throw new Problem( 'OSV did not answer' );
				yield from (array) ( $a['vulns'] ?? [] );
				$page = (string) ( $a['next_page_token'] ?? '' );
			} while ( '' !== $page );
		}
		return;
	}
	$path = $o['osv-zip'] ?? "$tmp/osv.zip";
	if ( ! isset( $o['osv-zip'] ) && 200 !== fetch( OSV_ZIP, null, 150 << 20, $path )['status'] ) {
		throw new Problem( 'The OSV file could not be downloaded' );
	}
	$zip = new \ZipArchive();
	true === $zip->open( $path, \ZipArchive::RDONLY ) || throw new Problem( 'The OSV file is damaged' );
	$zip->numFiles > 20000 || throw new Problem( "The OSV file has only {$zip->numFiles} records. Nothing was changed" );
	for ( $i = 0; $i < $zip->numFiles; $i++ ) {
		$json = json_decode( (string) $zip->getFromIndex( $i, 2 << 20 ), true, 64 );
		if ( is_array( $json ) ) {
			yield $json;
		}
	}
	$zip->close();
	isset( $o['osv-zip'] ) || unlink( $path );
}

function build( array $o ): void {
	$out = $o['out'] ?? throw new Problem( '--out is missing' );
	( ! file_exists( $out ) && mkdir( $out, 0755 ) ) || throw new Problem( "$out exists already or cannot be made" );
	$now   = time();
	$today = gmdate( 'Y-m-d', $now );
	$state = isset( $o['state'] ) && is_file( $o['state'] ) ? read_json( $o['state'] ) : [];
	$state = 1 === ( $state['schema'] ?? null ) ? $state : [ 'schema' => 1, 'seen' => [], 'count' => 0, 'digest' => '', 'day' => '' ];
	$done  = decisions( read_json( __DIR__ . '/reviewed.json' ) );
	$extra = additions( __DIR__ . '/rules' );

	$kev = [];
	foreach ( (array) ( fetch_json( KEV )['vulnerabilities'] ?? [] ) as $v ) {
		if ( is_cve( $v['cveID'] ?? null ) && preg_match( '/^\d{4}-\d\d-\d\d$/D', (string) ( $v['dateAdded'] ?? '' ) ) ) {
			$kev[ $v['cveID'] ] = $v['dateAdded'];
		}
	}
	count( $kev ) > 1000 || throw new Problem( 'The CISA catalogue did not arrive complete. Nothing was changed' );

	$facts = [];
	foreach ( osv_records( $o, $out ) as $record ) {
		foreach ( facts( $record ) as $f ) {
			$f['kev'] = $kev[ $f['cve'] ] ?? '';
			$facts[ "{$f['cve']}|{$f['kind']}|{$f['slug']}" ] = $f;
		}
	}
	uasort( $facts, static fn( $a, $b ) => [ '' !== $b['kev'], $b['published'] ] <=> [ '' !== $a['kev'], $a['published'] ] );
	echo count( $facts ) . " facts from OSV\n";

	$ship    = [];
	$review  = [];
	$seen    = [];
	$org     = [];
	$waiting = 0;
	$rejects = 0;
	$lookups = (int) ( $o['lookups'] ?? 800 );
	$nvd     = (int) ( $o['nvd'] ?? 30 );
	foreach ( $facts as $key => $f ) {
		if ( isset( $done[ $key ] ) ) {
			$rejects += 'reject' === $done[ $key ]['decision'] ? 1 : 0;
			continue;
		}
		$mark = substr( hash( 'sha256', to_json( [ $f['ranges'], $f['named'], $f['tags'] ] ) ), 0, 12 );
		$old  = $state['seen'][ $key ] ?? null;
		$same = is_array( $old ) && $old[0] === $mark; // Nothing in the record changed since the comparison.
		if ( $same && $old[3] > gmdate( 'Y-m-d', $now - ( 'high' === $old[1] ? 90 : 14 ) * 86400 ) ) {
			$result = $old;
		} else {
			$part = "{$f['kind']}:{$f['slug']}";
			if ( ! array_key_exists( $part, $org ) ) {
				$org[ $part ] = $lookups-- > 0 ? on_wordpress_org( $f['kind'], $f['slug'] ) : null;
				usleep( $lookups >= 0 ? 250000 : 0 );
			}
			if ( null === $org[ $part ] && ! $same ) {
				++$waiting;
				continue;
			}
			$c = null === $org[ $part ] ? null : confidence( $f, $org[ $part ] ); // Null: keep the earlier result until there is an answer.
			if ( $c && 'high' === $c['level'] && ( '' !== $f['kev'] || $f['published'] > gmdate( 'Y-m-d', $now - 30 * 86400 ) ) && $nvd-- > 0 ) {
				$n = fetch_json( 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' . $f['cve'] )['vulnerabilities'][0]['cve'] ?? [];
				if ( 'Rejected' === ( $n['vulnStatus'] ?? '' ) || nvd_disagrees( $n, $f['ranges'] ) ) {
					$c = [ 'level' => 'low', 'why' => [ 'Rejected' === ( $n['vulnStatus'] ?? '' ) ? 'NVD lists this CVE as rejected' : 'NVD names other versions' ] ];
				}
				usleep( 6500000 ); // 5 questions in 30 seconds are allowed without a key.
			}
			$result = $c ? [ $mark, $c['level'], $c['why'], $today ] : $old;
		}
		$seen[ $key ] = $result;
		if ( 'high' === $result[1] ) {
			$ship[ $key ] = $f;
		} else {
			$review[] = [ 'cve' => $f['cve'], 'kind' => $f['kind'], 'slug' => $f['slug'], 'confidence' => $result[1], 'why' => $result[2], 'ranges' => $f['ranges'], 'score' => $f['score'], 'published' => $f['published'], 'exploited_since' => $f['kev'], 'look' => 'https://osv.dev/vulnerability/' . $f['cve'] ];
		}
	}
	foreach ( $done as $key => $d ) {
		if ( 'approve' === $d['decision'] ) {
			$ship[ $key ] = [ 'cve' => $d['cve'], 'kind' => $d['kind'], 'slug' => $d['slug'], 'ranges' => $d['ranges'], 'score' => isset( $d['score'] ) ? (float) $d['score'] : ( $facts[ $key ]['score'] ?? null ), 'published' => $facts[ $key ]['published'] ?? $d['date'], 'kev' => $kev[ $d['cve'] ] ?? '' ];
		}
	}
	if ( count( $ship ) < 0.7 * (int) $state['count'] ) {
		throw new Problem( 'Only ' . count( $ship ) . " facts remain of {$state['count']}. That is unlikely, so nothing was changed" );
	}

	$packs = [];
	$files = [];
	$known = $ship ? data_file( array_values( $ship ), '1.0.0', $today ) : null;
	foreach ( $extra as $set => $a ) {
		$files[ $set ] = merged( $set, $a['rules'], file_version( built_in( $set )['version'], $now ), $today, implode( ', ', $a['files'] ) );
	}
	$digest = hash( 'sha256', to_json( [ $known['data'] ?? [], array_map( static fn( $f ) => $f['rules'], $files ) ] ) );
	if ( $known ) {
		// A plugin that has no such file refuses the whole pack, so the facts travel alone until it has one.
		$own              = built_in( SET );
		$known['version'] = file_version( $own['version'] ?? '1.0.0', $now );
		if ( $own ) {
			$files[ SET ] = $known;
		} else {
			$packs['alastor-vulnerabilities'] = pack( 'alastor-vulnerabilities', [ SET => $known ], "Vulnerability facts.\n" . implode( "\n", credits() ), $now );
		}
	}
	if ( $files ) {
		$packs['alastor-rules'] = pack( 'alastor-rules', $files, 'Updated: ' . implode( ', ', array_keys( $files ) ) . ( isset( $files[ SET ] ) ? "\n" . implode( "\n", credits() ) : '' ), $now );
	}
	if ( isset( $o['known'] ) && $ship ) {
		// Its version rises with each release, so that it wins over packs made from an older one.
		$v = explode( '.', ( built_in( SET )['version'] ?? '' ) . '.0.0' );
		$v = built_in( SET ) ? "$v[0].$v[1]." . ( (int) $v[2] + 1 ) : '1.0.0';
		file_put_contents( $o['known'], preg_replace( '/^\{/', '{"copyright":"Selection and form: Copyright (C) ' . gmdate( 'Y', $now ) . ' Muhammad Taha. License: GPL-2.0-or-later. Sources: see credits.",', to_json( data_file( array_values( $ship ), $v, $today, 400000 ) ) ) . "\n" );
	}
	foreach ( $packs as $name => $pack ) {
		file_put_contents( "$out/$name.json", to_json( $pack ) );
	}
	$changed = $packs && ( $digest !== $state['digest'] || $today !== $state['day'] || count( $seen ) !== count( $state['seen'] ) );
	file_put_contents( "$out/state.json", to_json( [ 'schema' => 1, 'day' => $today, 'digest' => $digest, 'count' => count( $ship ), 'seen' => $seen ] ) );
	file_put_contents( "$out/review.json", to_json( [ 'note' => 'Not published. A person decides; see docs/releases/threat-data.md.', 'total' => count( $review ), 'entries' => array_slice( $review, 0, 1000 ) ], JSON_PRETTY_PRINT ) );

	$s = "## Threat data $today\n\n| | |\n|---|---|\n| Facts ready | " . count( $ship ) . ' |' . "\n| Left out for size | " . ( $known['data']['left_out'] ?? 0 ) . " |\n| For review, not published | " . count( $review ) . " |\n| Waiting for a comparison | $waiting |\n| Rejected by a person | $rejects |\n| Rule sets changed | " . ( implode( ', ', array_keys( $extra ) ) ?: 'none' ) . " |\n\n";
	$s .= "### Review first\n\n| CVE | Part | Slug | Used in attacks | Why it waits |\n|---|---|---|---|---|\n";
	foreach ( array_slice( $review, 0, 25 ) as $r ) {
		$s .= "| [{$r['cve']}]({$r['look']}) | {$r['kind']} | `{$r['slug']}` | " . ( $r['exploited_since'] ?: '-' ) . ' | ' . implode( '; ', $r['why'] ) . " |\n";
	}
	file_put_contents( "$out/summary.md", $s );
	if ( getenv( 'GITHUB_OUTPUT' ) ) {
		file_put_contents( getenv( 'GITHUB_OUTPUT' ), 'changed=' . ( $changed ? 'true' : 'false' ) . "\n", FILE_APPEND );
	}
	echo $s . 'Packs: ' . ( implode( ', ', array_keys( $packs ) ) ?: 'none' ) . ', changed: ' . ( $changed ? 'yes' : 'no' ) . "\n";
}

try {
	$do = $argv[1] ?? '';
	$o  = [];
	foreach ( array_slice( $argv, 2 ) as $arg ) {
		preg_match( '/^--(out|slugs|osv-zip|state|lookups|nvd|known)=(.+)$/D', $arg, $m ) || throw new Problem( "Unknown option $arg" );
		$o[ $m[1] ] = $m[2];
	}
	if ( 'build' === $do ) {
		build( $o );
	} elseif ( 'check' === $do ) {
		$sets = additions( __DIR__ . '/rules' );
		$n    = count( decisions( read_json( __DIR__ . '/reviewed.json' ) ) );
		foreach ( glob( PLUGIN . '/*/rules/*.json' ) ?: [] as $path ) {
			$problem = \Alastor\RuleUpdates\Pack::file_problem( read_json( $path ) );
			if ( '' !== $problem ) {
				// The plugin itself accepts the file, but no pack can replace it until this is solved.
				echo ( getenv( 'GITHUB_ACTIONS' ) ? '::warning::' : 'Warning: ' ) . basename( dirname( $path, 2 ) ) . '/' . basename( $path ) . " cannot be updated by a pack: $problem\n";
			}
		}
		echo 'OK: ' . array_sum( array_map( static fn( $a ) => count( $a['rules'] ), $sets ) ) . " ready rule(s), $n decision(s)\n";
	} else {
		throw new Problem( 'Use "check" or "build". See the top of this file' );
	}
} catch ( Problem | \UnexpectedValueException | \JsonException $e ) {
	fwrite( STDERR, 'Error: ' . $e->getMessage() . "\n" );
	exit( 1 );
}
