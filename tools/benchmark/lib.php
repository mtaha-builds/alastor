<?php
/**
 * Shared parts of the ALASTOR benchmark. Command line only, not part of the plugin ZIP.
 * It loads the test site named in ALASTOR_TEST_WP and only reads from it.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Detection\Engine;

if ( 'cli' !== PHP_SAPI ) {
	exit( 1 );
}

const BENCH_AGENT = 'alastor-benchmark/1.0';

function bench_stop( string $text ): never {
	fwrite( STDERR, "Error: $text\n" );
	exit( 1 );
}

/**
 * Loads WordPress and ALASTOR. The memory limit is the one WordPress uses for admin work. To try a change before it is
 * made in the plugin, put a changed copy of a class into a file and name it in ALASTOR_BENCH_TRY. Results are then kept
 * apart, under names that start with "try-".
 */
function bench_boot( string $memory = '256M' ): void {
	$wp = rtrim( str_replace( '\\', '/', (string) getenv( 'ALASTOR_TEST_WP' ) ), '/' );
	if ( '' === $wp || ! is_file( "$wp/wp-load.php" ) ) {
		bench_stop( 'Set ALASTOR_TEST_WP to the folder of a WordPress test site.' );
	}
	$_SERVER += [ 'HTTP_HOST' => 'localhost', 'REQUEST_URI' => '/', 'REMOTE_ADDR' => '127.0.0.1' ];
	define( 'DISABLE_WP_CRON', true );
	global $wp, $wpdb, $wp_query, $wp_the_query, $wp_rewrite, $wp_filter, $wp_actions, $wp_filters, $wp_current_filter,
		$wp_version, $wp_db_version, $table_prefix, $blog_id, $current_user, $wp_roles, $wp_object_cache, $wp_locale,
		$wp_plugin_paths, $wp_post_types, $wp_taxonomies, $shortcode_tags, $wp_widget_factory, $wp_rest_server, $pagenow;
	require rtrim( str_replace( '\\', '/', (string) getenv( 'ALASTOR_TEST_WP' ) ), '/' ) . '/wp-load.php';
	ini_set( 'memory_limit', $memory );
	if ( 'production' === wp_get_environment_type() ) {
		bench_stop( 'This site says it is a production site.' );
	}
	if ( ! class_exists( Engine::class ) ) {
		bench_stop( 'Activate ALASTOR on the test site first.' );
	}
	$try = (string) getenv( 'ALASTOR_BENCH_TRY' );
	if ( '' !== $try ) {
		require $try; // Changed copy of one class, used in place of the one in the plugin.
		fwrite( STDERR, "Using $try\n" );
	}
	$pack = (string) getenv( 'ALASTOR_BENCH_PACK' );
	if ( '' !== $pack ) {
		bench_pack( $pack );
	}
	$bad = \Alastor\Core\Rules::errors();
	if ( $bad ) {
		bench_stop( 'Rules with errors: ' . implode( '; ', $bad ) );
	}
}

/** Tries an unsigned rule pack before anybody signs it. As in the plugin, only newer files take the place of the built-in ones. */
function bench_pack( string $path ): void {
	$pack = json_decode( (string) file_get_contents( $path ), true, 32 );
	try {
		\Alastor\RuleUpdates\Pack::check( $pack );
	} catch ( UnexpectedValueException $e ) {
		bench_stop( $e->getMessage() );
	}
	$used = [];
	add_filter( 'alastor_rule_file', static function ( $json, string $file ) use ( $pack, &$used ) {
		$set = preg_match( '~/includes/([A-Za-z0-9]+)/rules/([a-z0-9-]+)\.json$~', $file, $m ) ? strtolower( $m[1] ) . '/' . $m[2] : '';
		$new = $pack['files'][ $set ] ?? null;
		if ( ! $new || ! version_compare( $new['version'], (string) ( $json['version'] ?? '0' ), '>' ) ) {
			return $json;
		}
		$used[ $set ] = $new['version'];
		return $new;
	}, 100, 2 );
	( new ReflectionProperty( \Alastor\Core\Rules::class, 'cache' ) )->setValue( null, [] );
	foreach ( array_keys( $pack['files'] ) as $set ) {
		\Alastor\Core\Rules::load( $set );
	}
	if ( ! $used ) {
		bench_stop( 'No file of this pack is newer than the built-in one, so there is nothing to try.' );
	}
	fwrite( STDERR, 'Using the pack: ' . implode( ', ', array_map( static fn( $s, $v ) => "$s $v", array_keys( $used ), $used ) ) . "\n" );
}

/** The folder for downloads and results. It must be outside the repository. */
function bench_dir(): string {
	$dir = rtrim( str_replace( '\\', '/', (string) getenv( 'ALASTOR_BENCH_DIR' ) ), '/' );
	if ( '' === $dir || str_starts_with( $dir, dirname( str_replace( '\\', '/', __DIR__ ), 2 ) ) ) {
		bench_stop( 'Set ALASTOR_BENCH_DIR to an empty folder outside the repository.' );
	}
	is_dir( $dir ) || mkdir( $dir, 0755, true );
	return $dir;
}

/** Every file below a folder, in a fixed order. Links are not followed. */
function bench_files( string $dir ): array {
	$out = [];
	$all = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ) );
	foreach ( $all as $f ) {
		if ( $f->isFile() && ! $f->isLink() ) {
			$out[] = str_replace( '\\', '/', $f->getPathname() );
		}
	}
	sort( $out );
	return $out;
}

function bench_delete( string $dir ): void {
	$base = realpath( bench_dir() );
	$real = realpath( $dir );
	if ( ! $real || ! str_starts_with( $real, $base . DIRECTORY_SEPARATOR ) ) {
		return; // Only ever inside the benchmark folder.
	}
	if ( is_file( $real ) ) {
		unlink( $real );
		return;
	}
	$all = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $real, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::CHILD_FIRST );
	foreach ( $all as $f ) {
		$f->isDir() && ! $f->isLink() ? rmdir( $f->getPathname() ) : unlink( $f->getPathname() );
	}
	rmdir( $real );
}

/**
 * Checks files the way the scan does: read, hash, rules. Files over 5 MB are left out, as in the scan.
 *
 * @param string $base   Folder that is replaced by $prefix, so the path looks as it would in a real site.
 * @return array Totals and findings.
 */
function bench_scan( Engine $engine, array $files, string $base, string $prefix ): array {
	$r = [ 'files' => 0, 'bytes' => 0, 'seconds' => 0.0, 'php' => [ 0, 0, 0.0 ], 'too_large' => [], 'gave_up' => [], 'partial' => [], 'slowest' => [ 0.0, '' ], 'found' => [] ];
	foreach ( $files as $path ) {
		$rel  = $prefix . substr( $path, strlen( $base ) + 1 );
		$size = (int) filesize( $path );
		if ( $size > 5 * MB_IN_BYTES ) {
			$r['too_large'][] = $rel;
			continue;
		}
		$t    = hrtime( true );
		$code = (string) file_get_contents( $path );
		hash( 'sha256', $code );
		$hits = $engine->file( $rel, $code );
		$s    = ( hrtime( true ) - $t ) / 1e9;
		++$r['files'];
		$r['bytes']   += $size;
		$r['seconds'] += $s;
		if ( in_array( Engine::kind( $rel ), \Alastor\Scanner\ScanJob::QUICK, true ) ) {
			++$r['php'][0];
			$r['php'][1] += $size;
			$r['php'][2] += $s;
		}
		if ( $s > $r['slowest'][0] ) {
			$r['slowest'] = [ $s, $rel ];
		}
		if ( $engine->gave_up ) {
			$r['gave_up'][ $rel ] = $engine->gave_up;
		}
		if ( $engine->partial ) {
			$r['partial'][] = $rel;
		}
		foreach ( $hits as $h ) {
			$e            = $h['evidence'];
			$r['found'][] = [ 'file' => $rel, 'rule' => $h['rule_id'], 'severity' => $h['severity'], 'confidence' => $h['confidence'], 'title' => $h['title'], 'line' => $e['line'] ?? null, 'code' => mb_substr( (string) ( $e['code'] ?? '' ), 0, 160 ), 'found' => $e['found'] ?? $e['points'] ?? null ];
		}
	}
	return $r;
}

function bench_save( string $name, array $data ): void {
	$name = ( getenv( 'ALASTOR_BENCH_TRY' ) ? 'try-' : '' ) . $name;
	file_put_contents( bench_dir() . "/$name.json", json_encode( $data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE ) );
}

function bench_load( string $name ): array {
	$name = ( getenv( 'ALASTOR_BENCH_TRY' ) ? 'try-' : '' ) . $name;
	$file = bench_dir() . "/$name.json";
	return is_file( $file ) ? (array) json_decode( (string) file_get_contents( $file ), true ) : [];
}

function bench_median( array $n ): float {
	sort( $n );
	$c = count( $n );
	return $c ? ( $n[ intdiv( $c - 1, 2 ) ] + $n[ intdiv( $c, 2 ) ] ) / 2 : 0.0;
}
