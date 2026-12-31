<?php
/**
 * False alarms: checks the unchanged code of WordPress and of popular plugins from wordpress.org.
 * Each package is downloaded, unpacked, checked and deleted before the next one. Nothing in it is run.
 *
 *   php false-alarms.php [seconds] [part]   does packages until the time is up; repeat until it says "Finished"
 *   php false-alarms.php report             prints the results
 *   php false-alarms.php recheck            downloads again only the packages that had a finding
 *   php false-alarms.php gate [part]        for automatic tests: fails when there is an alarm that known-alarms.json does not
 *                                           name, or when more than one package in ten could not be checked
 *
 * The packages are in packages.txt. "part" is "short" for the first 26 (used when nothing is given), "all", or for
 * example "2/4" for the second of four parts.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

require __DIR__ . '/lib.php';

const MAX_ZIP = 83886080; // 80 MB per package.

function fetch( string $url, ?string $to = null ): string {
	$host = (string) parse_url( $url, PHP_URL_HOST );
	if ( ! in_array( $host, [ 'api.wordpress.org', 'downloads.wordpress.org' ], true ) || ! str_starts_with( $url, 'https://' ) ) {
		throw new RuntimeException( "Address not allowed: $url" );
	}
	$c   = curl_init( $url );
	$out = $to ? fopen( $to, 'wb' ) : null;
	curl_setopt_array( $c, [ CURLOPT_USERAGENT => BENCH_AGENT, CURLOPT_CAINFO => ABSPATH . WPINC . '/certificates/ca-bundle.crt', CURLOPT_TIMEOUT => 100, CURLOPT_FAILONERROR => true, CURLOPT_NOPROGRESS => false,
		CURLOPT_PROGRESSFUNCTION => static fn( $h, $total, $now ) => $total > MAX_ZIP || $now > MAX_ZIP ? 1 : 0 ] + ( $out ? [ CURLOPT_FILE => $out ] : [ CURLOPT_RETURNTRANSFER => true ] ) );
	$r = curl_exec( $c );
	$e = curl_error( $c );
	$out && fclose( $out );
	if ( false === $r ) {
		throw new RuntimeException( "$url: $e" );
	}
	return is_string( $r ) ? $r : '';
}

/** @return array{0:string,1:string} Version and address. */
function package( string $kind, string $slug ): array {
	if ( 'core' === $kind ) {
		$o = json_decode( fetch( 'https://api.wordpress.org/core/version-check/1.7/' ), true )['offers'][0];
		return [ $o['version'], $o['packages']['full'] ];
	}
	$o = json_decode( fetch( 'https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]=' . rawurlencode( $slug ) ), true );
	return [ (string) $o['version'], (string) $o['download_link'] ];
}

function unpack_zip( string $zip, string $dir ): void {
	$z = new ZipArchive();
	if ( true !== $z->open( $zip ) ) {
		throw new RuntimeException( 'The ZIP cannot be opened.' );
	}
	$sum = 0;
	for ( $i = 0; $i < $z->numFiles; $i++ ) {
		$s    = $z->statIndex( $i );
		$sum += $s['size'];
		if ( preg_match( '~(?:^|/)\.\.(?:/|$)|^/|:|\\\\~', $s['name'] ) || $sum > 300 * MB_IN_BYTES ) {
			throw new RuntimeException( 'Unsafe name in the ZIP, or too much data.' );
		}
	}
	mkdir( $dir );
	if ( ! $z->extractTo( $dir ) ) {
		throw new RuntimeException( 'The ZIP cannot be unpacked.' );
	}
	$z->close();
}

function report( array $all ): void {
	$sum = [ 0, 0, 0.0, 0, 0, 0.0 ];
	$by  = [];
	foreach ( $all as $name => $r ) {
		if ( isset( $r['error'] ) ) {
			echo "$name: NOT CHECKED, {$r['error']}\n";
			continue;
		}
		$sev = array_count_values( array_column( $r['found'], 'severity' ) );
		printf( "%-44s %-10s %6d files %6.1f MB %6.1f s  peak %4d MB  findings: %s\n", $name, $r['version'], $r['files'], $r['bytes'] / 1e6, $r['seconds'], $r['peak'] / 1048576, $sev ? json_encode( $sev ) : '0' );
		foreach ( [ $r['files'], $r['bytes'], $r['seconds'], ...$r['php'] ] as $i => $v ) {
			$sum[ $i ] += $v;
		}
		foreach ( $r['found'] as $f ) {
			$by[ $f['rule'] . ' ' . $f['severity'] ][] = $f;
		}
		foreach ( [ 'too_large', 'gave_up', 'partial' ] as $k ) {
			$r[ $k ] && print( "    $k: " . json_encode( $r[ $k ], JSON_UNESCAPED_SLASHES ) . "\n" );
		}
	}
	printf( "\nAll: %d files, %.1f MB, %.1f s = %.2f s per 1,000 files. PHP and server files: %d, %.1f MB, %.2f s per 1,000.\n", $sum[0], $sum[1] / 1e6, $sum[2], $sum[2] / max( 1, $sum[0] ) * 1000, $sum[3], $sum[4] / 1e6, $sum[5] / max( 1, $sum[3] ) * 1000 );
	ksort( $by );
	foreach ( $by as $rule => $list ) {
		echo "\n$rule: " . count( $list ) . " ({$list[0]['title']})\n";
		foreach ( $list as $f ) {
			echo '  ' . $f['file'] . ':' . ( $f['line'] ?? '-' ) . ' [' . ( is_scalar( $f['found'] ) ? $f['found'] : '' ) . '] ' . substr( trim( $f['code'] ), 0, 110 ) . "\n";
		}
	}
}

/** @return string[] */
function packages( string $part ): array {
	$all = array_values( array_filter( array_map( 'trim', (array) file( __DIR__ . '/packages.txt' ) ), static fn( $l ) => preg_match( '/^(core|plugin):[a-z0-9-]+$/', $l ) ) );
	if ( preg_match( '~^(\d+)/(\d+)$~', $part, $m ) && $m[1] >= 1 && $m[1] <= $m[2] ) {
		return array_values( array_filter( $all, static fn( $k ) => $k % $m[2] === $m[1] - 1, ARRAY_FILTER_USE_KEY ) );
	}
	return match ( $part ) {
		'all'   => $all,
		'short' => array_slice( $all, 0, 26 ),
		default => bench_stop( "Unknown part: $part" ),
	};
}

function gate( array $all, array $names, string $engine ): never {
	$known = [];
	foreach ( (array) ( json_decode( (string) file_get_contents( __DIR__ . '/known-alarms.json' ), true )['entries'] ?? [] ) as $k ) {
		$known[ $k['rule'] . ' ' . $k['file'] ] = $k['reason'];
	}
	$new = 0;
	$un  = [];
	$n   = 0;
	foreach ( $names as $name ) {
		$r = $all[ $name ] ?? [ 'error' => 'not done' ];
		if ( isset( $r['error'] ) || $r['engine'] !== $engine ) {
			$un[] = "$name (" . ( $r['error'] ?? 'checked with other rules' ) . ')';
			continue;
		}
		$n += $r['files'];
		foreach ( $r['found'] as $f ) {
			$is   = isset( $known[ $f['rule'] . ' ' . $f['file'] ] );
			$new += $is ? 0 : 1;
			echo ( $is ? 'known:  ' : 'ALARM:  ' ) . "{$f['rule']} {$f['severity']} {$f['file']}:" . ( $f['line'] ?? '-' ) . " in $name {$r['version']}\n";
		}
	}
	echo $un ? 'Not checked: ' . implode( ', ', $un ) . "\n" : '';
	$ok = ! $new && count( $un ) <= intdiv( count( $names ), 10 );
	echo ( $ok ? 'Passed' : 'FAILED' ) . ': ' . ( count( $names ) - count( $un ) ) . ' of ' . count( $names ) . " packages, $n files, $new new alarm(s).\n";
	exit( $ok ? 0 : 1 );
}

bench_boot();
$all = bench_load( 'false-alarms' );
$do  = $argv[1] ?? '45';
if ( 'report' === $do ) {
	report( $all );
	exit;
}
if ( 'recheck' === $do ) {
	$all = array_filter( $all, static fn( $r ) => empty( $r['found'] ) && empty( $r['error'] ) );
	$do  = '45';
}
$engine = new Alastor\Detection\Engine( [] );
$names  = packages( $argv[2] ?? 'short' );
if ( 'gate' === $do ) {
	gate( $all, $names, $engine->version() );
}
// Control: the same steps must report a file that should be reported. Otherwise "0 findings" would mean nothing.
$control = bench_dir() . '/control';
is_dir( $control ) || mkdir( $control );
file_put_contents( "$control/page.php", "<?php return;\ninclude \$_GET['page'];\n" ); // Harmless: nothing after "return" runs.
$seen = array_column( bench_scan( $engine, bench_files( $control ), $control, 'wp-content/uploads/' )['found'], 'rule' );
bench_delete( $control );
if ( array_diff( [ 'AL-PHP-106', 'AL-LOC-401' ], $seen ) ) {
	bench_stop( 'The control file was not reported. Found: ' . implode( ', ', $seen ) );
}
echo "Control file reported, as it should be.\n";
if ( $all && array_filter( $all, static fn( $r ) => isset( $r['engine'] ) && $r['engine'] !== $engine->version() ) ) {
	echo "Note: some results come from another version of the rules.\n";
}
$end = time() + (int) $do;
foreach ( $names as $name ) {
	if ( isset( $all[ $name ] ) && empty( $all[ $name ]['error'] ) ) { // Failed downloads are tried again.
		continue;
	}
	if ( time() >= $end ) {
		echo "Time is up. Start it again to go on.\n";
		exit;
	}
	[ $kind, $slug ] = explode( ':', $name );
	$zip             = bench_dir() . "/$slug.zip";
	$dir             = bench_dir() . "/x-$slug";
	bench_delete( $dir );
	try {
		[ $version, $url ] = package( $kind, $slug );
		fetch( $url, $zip );
		unpack_zip( $zip, $dir );
		memory_reset_peak_usage();
		$base = 'core' === $kind ? "$dir/wordpress" : $dir;
		$r    = bench_scan( $engine, bench_files( $base ), $base, 'core' === $kind ? '' : 'wp-content/plugins/' );
		$all[ $name ] = [ 'version' => $version, 'engine' => $engine->version(), 'peak' => memory_get_peak_usage() ] + $r;
		echo "$name $version: {$r['files']} files, " . round( $r['seconds'], 1 ) . ' s, ' . count( $r['found'] ) . " findings\n";
	} catch ( Throwable $e ) {
		$all[ $name ] = [ 'error' => $e->getMessage() ];
		echo "$name: {$e->getMessage()}\n";
	}
	bench_delete( $zip );
	bench_delete( $dir );
	bench_save( 'false-alarms', $all );
}
echo "Finished.\n";
