<?php
/**
 * Makes signing keys and signs and checks ALASTOR rule packs. For the person who
 * publishes the packs. It runs on that person's own computer and is not part of
 * the plugin ZIP. It uses the network for nothing.
 *
 *   php tools/alastor-rules.php keys  <new folder outside the repository>
 *   php tools/alastor-rules.php sign  <pack.json> <secret key file> <signed file>
 *   php tools/alastor-rules.php check <signed file> <public key file or text>
 *   php tools/alastor-rules.php lint  <pack.json>
 *
 * pack.json:
 *   { "schema": 1, "name": "alastor-rules", "version": "1.0.1", "created": "2026-12-28", "notes": "What is new",
 *     "min_alastor": "1.0.0", "files": { "scanner/php": { a complete rule file } } }
 *
 * A file may also be given as a path, relative to pack.json: "files": { "scanner/php": "php.json" }.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\RuleUpdates\Pack;

if ( 'cli' !== PHP_SAPI ) {
	exit( 1 );
}
define( 'ABSPATH', __DIR__ . '/' );
require dirname( __DIR__ ) . '/plugin/alastor/includes/RuleUpdates/Pack.php';

function stop( string $text ): never {
	fwrite( STDERR, "Error: $text\n" );
	exit( 1 );
}

function read_file( string $path ): string {
	$text = is_file( $path ) ? file_get_contents( $path ) : false;
	return is_string( $text ) ? $text : stop( "Cannot read $path" );
}

/** Reads pack.json, puts in the files named by path, and checks everything. */
function read_pack( string $path ): string {
	$pack = json_decode( read_file( $path ), true, 32 );
	if ( ! is_array( $pack ) ) {
		stop( "$path is not valid JSON: " . json_last_error_msg() );
	}
	foreach ( is_array( $pack['files'] ?? null ) ? $pack['files'] : [] as $set => $file ) {
		if ( is_string( $file ) ) {
			$pack['files'][ $set ] = json_decode( read_file( dirname( $path ) . '/' . $file ), true, 32 );
		}
	}
	try {
		Pack::check( $pack );
	} catch ( UnexpectedValueException $e ) {
		stop( $e->getMessage() );
	}
	foreach ( $pack['files'] as $set => $file ) {
		$slow = Pack::slow_rule( $file['rules'] ?? [] );
		if ( '' !== $slow ) {
			stop( "$set: rule $slow could make a site slow" );
		}
	}
	return (string) json_encode( $pack, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR );
}

function write_new( string $path, string $text, int $mode = 0644 ): void {
	if ( file_exists( $path ) ) {
		stop( "$path exists already. Nothing was overwritten." );
	}
	$old = umask( 0777 & ~$mode );
	$ok  = file_put_contents( $path, $text );
	umask( $old );
	if ( strlen( $text ) !== $ok ) {
		stop( "Cannot write $path" );
	}
}

$args = array_slice( $argv, 1 );
$do   = array_shift( $args ) ?? '';
$need = [ 'keys' => 1, 'sign' => 3, 'check' => 2, 'lint' => 1 ];
if ( ! isset( $need[ $do ] ) || count( $args ) !== $need[ $do ] ) {
	fwrite( STDERR, "Usage:\n  php alastor-rules.php keys  <new folder outside the repository>\n  php alastor-rules.php sign  <pack.json> <secret key file> <signed file>\n  php alastor-rules.php check <signed file> <public key file or text>\n  php alastor-rules.php lint  <pack.json>\n" );
	exit( 2 );
}

if ( 'keys' === $do ) {
	$parent = realpath( dirname( $args[0] ) );
	$repo   = realpath( dirname( __DIR__ ) );
	if ( false === $parent ) {
		stop( 'The folder above does not exist: ' . dirname( $args[0] ) );
	}
	if ( str_starts_with( strtolower( $parent . DIRECTORY_SEPARATOR ), strtolower( $repo . DIRECTORY_SEPARATOR ) ) ) {
		stop( 'Choose a folder outside the repository, so that the secret key is never published by mistake.' );
	}
	if ( file_exists( $args[0] ) || ! mkdir( $args[0], 0700 ) ) {
		stop( 'The folder exists already or cannot be made.' );
	}
	$pair   = sodium_crypto_sign_keypair();
	$public = sodium_crypto_sign_publickey( $pair );
	write_new( $args[0] . '/alastor-rules-secret.key', base64_encode( sodium_crypto_sign_secretkey( $pair ) ) . "\n", 0600 );
	write_new( $args[0] . '/alastor-rules-public.key', base64_encode( $public ) . "\n" );
	echo 'Public key: ' . base64_encode( $public ) . "\nKey id:     " . Pack::key_id( $public ) . "\n\n";
	echo "alastor-rules-secret.key signs packs. Keep it offline, with one safe copy, and give it to nobody.\n";
	echo "Whoever has it can change the detection rules of every site that trusts this key.\n";
	exit( 0 );
}

if ( 'lint' === $do ) {
	$pack = json_decode( read_pack( $args[0] ), true );
	echo "OK: {$pack['name']} {$pack['version']}, " . count( $pack['files'] ) . " rule file(s)\n";
	exit( 0 );
}

if ( 'sign' === $do ) {
	$json   = read_pack( $args[0] );
	$secret = base64_decode( trim( read_file( $args[1] ) ), true );
	if ( ! is_string( $secret ) || SODIUM_CRYPTO_SIGN_SECRETKEYBYTES !== strlen( $secret ) ) {
		stop( 'This is not a secret key made by this tool.' );
	}
	$signed = Pack::sign( $json, $secret );
	$public = sodium_crypto_sign_publickey_from_secretkey( $secret );
	sodium_memzero( $secret );
	try {
		Pack::open( $signed, [ $public ] );
	} catch ( UnexpectedValueException $e ) {
		stop( $e->getMessage() );
	}
	write_new( $args[2], $signed );
	echo "Signed: {$args[2]}\nKey id: " . Pack::key_id( $public ) . "\nSHA-256: " . hash( 'sha256', $signed ) . "\n";
	exit( 0 );
}

$key = Pack::key( is_file( $args[1] ) ? read_file( $args[1] ) : $args[1] );
if ( null === $key ) {
	stop( 'This is not a public key.' );
}
try {
	$open = Pack::open( read_file( $args[0] ), [ $key ] );
} catch ( UnexpectedValueException $e ) {
	stop( $e->getMessage() );
}
echo "Valid. {$open['pack']['name']} {$open['pack']['version']} of {$open['pack']['created']}, signed with key {$open['key_id']}\n";
foreach ( $open['pack']['files'] as $set => $file ) {
	echo "  $set {$file['version']}: " . count( $file['rules'] ?? [] ) . ' rules, ' . count( $file['data'] ?? [] ) . " data entries\n";
}
