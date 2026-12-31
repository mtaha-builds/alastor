<?php
/**
 * Detection: compares the rules with harmless samples made in memory (samples.php). This shows which traits
 * and which disguises the rules know. It does not show how much real malware is found.
 *
 *   php detection.php
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

require __DIR__ . '/lib.php';
require __DIR__ . '/samples.php';

bench_boot();
$engine = new Alastor\Detection\Engine( [] );
$rank   = [ 'info' => 0, 'low' => 1, 'medium' => 2, 'high' => 3, 'critical' => 4 ];
/** @return array{0:string,1:string[]} Highest severity and rules. "" when nothing was found. */
$check = static function ( string $code, string $path, bool $db ) use ( $engine, $rank ): array {
	$hits = $db ? $engine->text( $code, 'db' ) : $engine->file( $path, $code );
	usort( $hits, static fn( $a, $b ) => $rank[ $b['severity'] ] <=> $rank[ $a['severity'] ] );
	return [ $hits[0]['severity'] ?? '', array_column( $hits, 'rule_id' ) ];
};
$out  = [ 'engine' => $engine->version(), 'date' => gmdate( 'c' ), 'php' => [], 'other' => [], 'invalid' => [] ];
$base = php_families();
$form = php_variations();
foreach ( $base as $id => [ $what, $path, $code ] ) {
	foreach ( $form as $name => $change ) {
		$new = $change( $code );
		if ( 'as written' !== $name && $new === $code ) {
			continue; // This change does not apply to the sample.
		}
		try {
			token_get_all( $new, TOKEN_PARSE );
		} catch ( ParseError $e ) {
			$out['invalid'][] = "$id / $name: " . $e->getMessage();
			continue; // Only code that PHP would accept counts.
		}
		$out['php'][ $id ][ $name ] = $check( $new, $path, false );
	}
}
foreach ( other_families() as $id => [ $what, $place, $path, $code ] ) {
	$out['other'][ $id ] = $check( $code, $path, 'database' === $place );
}
bench_save( 'detection', $out );

$show = static fn( array $r ) => $r[0] ? $r[0] . ' ' . implode( ',', array_unique( $r[1] ) ) : 'MISSED';
$sum  = [];
foreach ( $out['php'] as $id => $list ) {
	foreach ( $list as $name => $r ) {
		$sum[ $name ][0] = ( $sum[ $name ][0] ?? 0 ) + ( '' !== $r[0] && $rank[ $r[0] ] >= 2 ? 1 : 0 );
		$sum[ $name ][1] = ( $sum[ $name ][1] ?? 0 ) + 1;
	}
	$missed = array_keys( array_filter( $list, static fn( $r ) => '' === $r[0] ) );
	echo str_pad( $id, 20 ) . $show( $list['as written'] ?? [ '', [] ] ) . ( $missed ? '   | missed when: ' . implode( '; ', $missed ) : '' ) . "\n";
}
echo "\n";
$n = [ 0, 0 ];
foreach ( $sum as $name => [ $ok, $all ] ) {
	printf( "%-24s %d of %d\n", $name, $ok, $all );
	$n[0] += $ok;
	$n[1] += $all;
}
echo "PHP samples in all: {$n[0]} of {$n[1]}\n\n";
$n = [ 0, 0 ];
foreach ( $out['other'] as $id => $r ) {
	echo str_pad( $id, 26 ) . $show( $r ) . "\n";
	$n[0] += '' !== $r[0] && $rank[ $r[0] ] >= 2 ? 1 : 0;
	++$n[1];
}
echo "Other samples: {$n[0]} of {$n[1]} (medium or higher)\n";
echo $out['invalid'] ? "\nNot counted, not valid PHP:\n  " . implode( "\n  ", $out['invalid'] ) . "\n" : '';
