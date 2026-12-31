<?php
/**
 * Tests that need no WordPress, no network and no other package:
 *   php tools/feed/tests/run.php
 * They cover the feed, the pack format and the version ranges of the plugin.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Feed;

use Alastor\RuleUpdates\Pack;
use Alastor\Vulnerability\Versions;

require dirname( __DIR__ ) . '/lib.php';

$failed = 0;
$count  = 0;
function same( mixed $want, mixed $got, string $what ): void {
	global $failed, $count;
	++$count;
	if ( $want !== $got ) {
		++$failed;
		echo "FAILED: $what\n  expected " . json_encode( $want ) . "\n  got      " . json_encode( $got ) . "\n";
	}
}
function refused( callable $run, string $text, string $what ): void {
	try {
		$run();
		same( $text, 'accepted', $what );
	} catch ( Problem | \UnexpectedValueException $e ) {
		same( true, str_contains( $e->getMessage(), $text ), "$what: {$e->getMessage()}" );
	}
}

$osv = static fn( array $events, array $urls, string $slug = 'sample-plugin' ) => [
	'id'         => 'CVE-2026-10001',
	'summary'    => 'Text by somebody else',
	'published'  => '2026-12-01T00:00:00Z',
	'references' => array_map( static fn( $u ) => [ 'url' => $u ], $urls ),
	'severity'   => [ [ 'type' => 'CVSS_V3', 'score' => 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' ] ],
	'affected'   => [ [ 'package' => [ 'ecosystem' => 'WordPress:Plugin', 'name' => $slug ], 'ranges' => [ [ 'type' => 'ECOSYSTEM', 'events' => $events ] ] ] ],
];
$till  = [ [ 'introduced' => '0' ], [ 'fixed' => '2.0' ] ];
$link  = 'https://plugins.trac.wordpress.org/changeset/123/sample-plugin';
$found = [ 'state' => 'found', 'versions' => [ '1.0', '1.9', '2.0.0' ] ];

// Facts.
$f = facts( $osv( $till, [ $link ] ) )[0];
same( [ 'CVE-2026-10001', 'plugin', 'sample-plugin', 9.8, '2026-12-01', 'same' ], [ $f['cve'], $f['kind'], $f['slug'], $f['score'], $f['published'], $f['named'] ], 'facts of a record' );
same( false, str_contains( to_json( $f ), 'somebody' ), 'no text of others is kept' );
same( [], facts( [ 'withdrawn' => '2026-12-02T00:00:00Z' ] + $osv( $till, [ $link ] ) ), 'withdrawn records are left out' );
same( [], facts( $osv( $till, [], '../evil' ) ), 'names that are no slug are left out' );

// A pack may lack no list that the plugin has, not even an empty one.
same( '', Pack::compare( built_in( SET ), data_file( [ $f + [ 'kev' => '' ] ], '9.0.0', '2026-12-01' ) )['problem'], 'the facts fit the built-in list' );
same( 'S-1', Pack::slow_rule( [ [ 'id' => 'S-0', 'pattern' => 'sample_[a-z]+' ], [ 'id' => 'S-1', 'pattern' => '(a+)+$' ] ] ), 'a slow pattern is named' );
refused( fn() => test_rule( [ 'id' => 'S-1', 'version' => '1', 'title' => 'x', 'severity' => 'low', 'confidence' => 'low', 'pattern' => 'k(\s*\w+)*!!' ], [ 'match' => [ 'k a!!' ], 'clean' => [ 'a', 'b' ] ], 'x.json' ), 'too slow', 'a slow rule is not published' );

// Confidence.
same( 'high', confidence( $f, $found )['level'], 'slug and version fit' );
same( 'low', confidence( $f, [ 'state' => 'missing', 'versions' => [] ] )['level'], 'slug unknown to wordpress.org' );
same( 'medium', confidence( $f, [ 'state' => 'closed', 'versions' => [] ] )['level'], 'closed plugin' );
same( 'medium', confidence( $f, [ 'state' => 'found', 'versions' => [ '1.0', '3.0' ] ] )['level'], 'version not in the list' );
same( 'medium', confidence( facts( $osv( $till, [ 'https://example.com/a' ] ) )[0], $found )['level'], 'no link names the slug' );
same( 'low', confidence( facts( $osv( $till, [ 'https://wordpress.org/plugins/other-plugin/' ] ) )[0], $found )['level'], 'link names another slug' );
same( 'medium', confidence( facts( $osv( [ [ 'introduced' => '0' ] ], [ $link ] ) )[0], $found )['level'], 'no end of the range' );
same( 'high', confidence( facts( $osv( [ [ 'introduced' => '0' ], [ 'last_affected' => '1.8.1' ] ], [ 'https://plugins.trac.wordpress.org/browser/sample-plugin/tags/1.8.1/a.php#L1' ] ) )[0], $found )['level'], 'a link to the code of the version proves it' );

// NVD.
$nvd = static fn( string $end ) => [ 'configurations' => [ [ 'nodes' => [ [ 'cpeMatch' => [ [ 'vulnerable' => true, 'criteria' => 'cpe:2.3:a:x:y:*:*:*:*:*:wordpress:*:*', 'versionEndExcluding' => $end ] ] ] ] ] ] ];
same( false, nvd_disagrees( $nvd( '2.0' ), $f['ranges'] ), 'NVD agrees' );
same( true, nvd_disagrees( $nvd( '1.5' ), $f['ranges'] ), 'NVD ends earlier' );
same( false, nvd_disagrees( [], $f['ranges'] ), 'NVD has no ranges yet' );

// Decisions.
$ok = [ 'cve' => 'CVE-2026-10001', 'kind' => 'plugin', 'slug' => 'sample-plugin', 'decision' => 'approve', 'by' => 'A', 'date' => '2026-12-28', 'evidence' => 'https://example.com/', 'ranges' => [ [ 'max' => '2.0', 'max_op' => 'lt' ] ] ];
same( 1, count( decisions( [ 'schema' => 1, 'decisions' => [ $ok ] ] ) ), 'a complete decision' );
refused( static fn() => decisions( [ 'schema' => 1, 'decisions' => [ [ 'ranges' => [] ] + $ok ] ] ), 'ranges', 'approval without versions' );
refused( static fn() => decisions( [ 'schema' => 1, 'decisions' => [ [ 'evidence' => 'none' ] + $ok ] ] ), 'evidence', 'approval without evidence' );
refused( static fn() => decisions( [ 'schema' => 1, 'decisions' => [ $ok, $ok ] ] ), 'twice', 'two decisions for one entry' );

// Data file, pack and signature.
$now  = 1798500000;
$file = data_file( [ $f + [ 'kev' => '2026-12-05' ] ], '1.0.0.5', '2026-12-28' );
$row  = $file['data']['plugin']['sample-plugin'][0];
same( [ 'CVE-2026-10001', [ [ '', '', '2.0', 'lt' ] ], 9.8, '2026-12-01', '2026-12-05' ], $row, 'one row' );
$range = array_combine( [ 'min', 'min_op', 'max', 'max_op' ], $row[1][0] );
same( [ true, false ], [ Versions::affected( '1.9.9', [ $range ] ), Versions::affected( '2.0.0', [ $range ] ) ], 'the plugin reads the range' );
same( 1, data_file( [ $f + [ 'kev' => '' ] ], '1.0.0.5', '2026-12-28', 2010 )['data']['left_out'], 'what does not fit is counted' );
$pack   = pack( 'alastor-test', [ SET => $file ], 'Test', $now );
$pair   = sodium_crypto_sign_keypair();
$signed = Pack::sign( to_json( $pack ), sodium_crypto_sign_secretkey( $pair ) );
same( $pack, Pack::open( $signed, [ sodium_crypto_sign_publickey( $pair ) ] )['pack'], 'signed and opened' );
$box         = json_decode( $signed, true );
$box['pack'] = base64_encode( str_replace( '2.0', '1.0', to_json( $pack ) ) );
refused( static fn() => Pack::open( to_json( $box ), [ sodium_crypto_sign_publickey( $pair ) ] ), 'does not fit', 'changed after signing' );
same( true, version_compare( file_version( '1.0.0', $now ), '1.0.0', '>' ) && version_compare( file_version( '1.0.0', $now ), '1.0.1', '<' ), 'file version' );

// Rules.
$rule  = [ 'id' => 'AL-TEST-1', 'version' => '1', 'title' => 'Sample', 'severity' => 'low', 'confidence' => 'low', 'pattern' => 'sample_[a-z]+' ];
$tests = [ 'match' => [ 'x sample_one' ], 'clean' => [ 'sample', 'one' ] ];
test_rule( $rule, $tests, 'test' );
refused( static fn() => test_rule( $rule, [ 'match' => [ 'nothing' ] ] + $tests, 'test' ), 'does not find', 'rule that misses' );
refused( static fn() => test_rule( $rule, [ 'clean' => [ 'sample_ok', 'b' ] ] + $tests, 'test' ), 'finds a "clean"', 'rule with a false alarm' );
refused( static fn() => test_rule( $rule, [], 'test' ), 'needs tests', 'rule without tests' );
refused( static fn() => test_rule( [ 'pattern' => 'a*' ] + $rule, $tests, 'test' ), 'empty text', 'rule that matches everything' );
$set  = 'scanner/php';
$old  = built_in( $set );
$like = [ 'id' => 'AL-TEST-1' ] + $old['rules'][0];
$new  = merged( $set, [ 'AL-TEST-1' => $like ], '1.0.0.5', '2026-12-28', 'test' );
same( count( $old['rules'] ) + 1, count( $new['rules'] ), 'an addition removes no rule' );
refused( static fn() => merged( $set, [ $old['rules'][0]['id'] => $old['rules'][0] ], '1.0.0.5', '2026-12-28', 'test' ), 'exists already', 'same id and version' );
refused( static fn() => merged( 'scanner/none', [], '1.0.0.5', '2026-12-28', 'test' ), 'no rule file', 'unknown rule file' );

echo $failed ? "$failed of $count failed\n" : "OK, $count checks\n";
exit( $failed ? 1 : 0 );
