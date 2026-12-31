<?php
/**
 * A small https server on this computer for the download tests. Not a web page: it runs only from the command line.
 *   php pack-server.php <folder with cert.pem and routes.json> [port]
 * routes.json: { "/path": { "status": 200, "headers": [], "file": "pack.json", "cut": 100, "zeros": 9000000, "gzip": true } }
 * It is read again for each request. The port is written to port.txt.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

if ( 'cli' !== PHP_SAPI ) {
	exit;
}
[ , $dir, $port ] = $argv + [ 2 => '0' ];
$ssl = stream_context_create( [ 'ssl' => [ 'local_cert' => "$dir/cert.pem", 'verify_peer' => false ] ] );
$at  = stream_socket_server( "ssl://127.0.0.1:$port", $no, $why, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ssl ) ?: exit( 1 );
file_put_contents( "$dir/port.txt", substr( strrchr( stream_socket_get_name( $at, false ), ':' ), 1 ) );
while ( true ) {
	$c = @stream_socket_accept( $at, 600 );
	if ( ! $c ) {
		continue;
	}
	stream_set_timeout( $c, 5 );
	$first = (string) fgets( $c );
	$host  = '';
	while ( '' !== trim( $line = (string) fgets( $c ) ) ) {
		$host = 0 === stripos( $line, 'host:' ) ? trim( substr( $line, 5 ) ) : $host;
	}
	$path = explode( ' ', $first )[1] ?? '';
	file_put_contents( "$dir/log.txt", "$host$path\n", FILE_APPEND );
	$r    = json_decode( (string) file_get_contents( "$dir/routes.json" ), true )[ $host . $path ] ?? [ 'status' => 404 ];
	$body = isset( $r['file'] ) ? (string) file_get_contents( "$dir/{$r['file']}" ) : str_repeat( '0', $r['zeros'] ?? 0 );
	$body = empty( $r['gzip'] ) ? $body : gzencode( $body, 9 );
	$head = [ 'HTTP/1.1 ' . ( $r['status'] ?? 200 ) . ' X', 'Connection: close', 'Content-Type: application/octet-stream', 'Content-Length: ' . strlen( $body ), ...( $r['headers'] ?? [] ), ...( empty( $r['gzip'] ) ? [] : [ 'Content-Encoding: gzip' ] ) ];
	@fwrite( $c, implode( "\r\n", $head ) . "\r\n\r\n" . substr( $body, 0, $r['cut'] ?? null ) );
	@fclose( $c );
}
