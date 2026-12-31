<?php
/**
 * A small syslog receiver with TLS for LogExportTest: takes connections on
 * 127.0.0.1 for a few seconds and writes what arrives to a file.
 *
 * Usage: php tls-log-server.php certificate.pem received.txt ready.txt connections [stall|mute]
 * "stall" stops reading after the handshake, "mute" never answers the handshake.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

[ , $pem, $out, $ready, $times ] = $argv;
$mode    = $argv[5] ?? '';
$context = stream_context_create( [ 'ssl' => [ 'local_cert' => $pem, 'verify_peer' => false ] ] );
$server  = stream_socket_server( 'tcp://127.0.0.1:0', $code, $text, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $context );
if ( ! $server ) {
	exit( 1 );
}
file_put_contents( $ready . '.part', substr( strrchr( stream_socket_get_name( $server, false ), ':' ), 1 ) );
rename( $ready . '.part', $ready );
$end = time() + 25;
for ( $i = 0; $i < (int) $times && time() < $end; $i++ ) {
	$c = @stream_socket_accept( $server, 20 );
	if ( $c && 'mute' === $mode ) {
		sleep( 24 );
		exit;
	}
	if ( ! $c || true !== @stream_socket_enable_crypto( $c, true, STREAM_CRYPTO_METHOD_TLS_SERVER ) ) {
		continue;
	}
	if ( 'stall' === $mode ) {
		sleep( 24 );
		exit;
	}
	stream_set_timeout( $c, 5 );
	while ( ! feof( $c ) && time() < $end ) {
		$part = fread( $c, 8192 );
		if ( false === $part || ( '' === $part && stream_get_meta_data( $c )['timed_out'] ) ) {
			break;
		}
		file_put_contents( $out, $part, FILE_APPEND );
	}
	fclose( $c );
}
