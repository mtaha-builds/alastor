<?php
/**
 * Is the version number the same in every place? Run before a release.
 *
 *   php tools/ci/version.php          compares the places with each other
 *   php tools/ci/version.php 1.2.3    and with this number, for example the name of the tag
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

if ( 'cli' !== PHP_SAPI ) {
	exit( 1 );
}
$dir  = dirname( __DIR__, 2 ) . '/plugin/alastor/';
$find = static function ( string $file, string $pattern ) use ( $dir ): string {
	return preg_match( $pattern, (string) file_get_contents( $dir . $file ), $m ) ? $m[1] : 'not found';
};
$json = static fn( string $file ) => (string) ( json_decode( (string) file_get_contents( $dir . $file ), true )['version'] ?? 'not found' );
$all  = [
	'alastor.php, Version'            => $find( 'alastor.php', '/^ \* Version:\s*(\S+)/m' ),
	'alastor.php, ALASTOR_VERSION'      => $find( 'alastor.php', "/define\( 'ALASTOR_VERSION', '([^']+)' \)/" ),
	'readme.txt, Stable tag'        => $find( 'readme.txt', '/^Stable tag:\s*(\S+)/m' ),
	'package.json'                  => $json( 'package.json' ),
	'package-lock.json'             => $json( 'package-lock.json' ),
	'tools/alastor-scan.php'          => $find( 'tools/alastor-scan.php', "/const VERSION\s*= '([^']+)'/" ),
	'its file list'                 => $json( 'tools/alastor-scan.manifest.json' ),
	'PRIVACY.md'                    => $find( '../../PRIVACY.md', '/It describes version (\d+(?:\.\d+)+)/' ),
];
$want = ltrim( (string) ( $argv[1] ?? '' ), 'v' ) ?: reset( $all );
$bad  = array_filter( $all, static fn( $v ) => $v !== $want );
foreach ( $all as $place => $v ) {
	echo str_pad( $place, 28 ) . $v . ( isset( $bad[ $place ] ) ? "   expected $want" : '' ) . "\n";
}
if ( ! str_contains( (string) file_get_contents( dirname( __DIR__, 2 ) . '/CHANGELOG.md' ), "\n## $want" ) ) {
	$bad['CHANGELOG.md'] = 1;
	echo "CHANGELOG.md has no heading for $want\n";
}
exit( $bad ? 1 : 0 );
