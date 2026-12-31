<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

defined( 'ABSPATH' ) || exit;

/** FTP over TLS. Plain FTP is not offered, because it sends the password in the clear. */
final class Ftps implements Target {

	private string $url;
	private string $root;

	/** @param array $c host, port, user, password, path, implicit */
	public function __construct( private array $c ) {
		if ( ! preg_match( '/^[a-z0-9.-]+$/i', $c['host'] ) || '' === $c['user'] || '' === (string) $c['password'] ) {
			throw new \RuntimeException( __( 'The FTPS storage is not completely set up: it needs a host, a user name and a password.', 'alastor' ) );
		}
		$this->url  = ( $c['implicit'] ? 'ftps' : 'ftp' ) . '://' . $c['host'] . ':' . $c['port'] . '/';
		$this->root = self::folder( $c['path'] );
	}

	/** "backups/site/" for a folder below the login folder, "/backups/site/" for an absolute one. */
	public static function folder( string $path ): string {
		$path = trim( str_replace( '\\', '/', $path ) );
		$abs  = str_starts_with( $path, '/' ) ? '/' : '';
		$path = trim( $path, '/' );
		if ( preg_match( '~(^|/)\.\.?(/|$)|[\r\n]~', $path ) ) {
			throw new \RuntimeException( __( 'The folder of the storage is not valid.', 'alastor' ) );
		}
		return $abs . ( '' === $path ? '' : $path . '/' );
	}

	public function id(): string {
		return 'ftps:' . $this->c['host'] . '/' . ltrim( $this->root, '/' );
	}

	public function piece( int $total ): int {
		return 16 * MB_IN_BYTES;
	}

	public function send( string $path, string $data, int $offset, int $total, array $state ): array {
		if ( $offset > 0 ) {
			$there = (int) $this->size( $path );
			if ( $there >= $offset + strlen( $data ) ) {
				return []; // This piece arrived before the last slice was stopped.
			}
			if ( $there < $offset ) {
				throw new \RuntimeException( __( 'The file in the storage is shorter than expected.', 'alastor' ) );
			}
			$data = substr( $data, $there - $offset ); // Part of the piece is there already.
		}
		$h = fopen( 'php://temp', 'w+b' );
		fwrite( $h, $data );
		rewind( $h );
		$this->ask( $path, [ CURLOPT_UPLOAD => true, CURLOPT_APPEND => $offset > 0, CURLOPT_INFILE => $h, CURLOPT_INFILESIZE => strlen( $data ), CURLOPT_FTP_CREATE_MISSING_DIRS => 1 ] );
		fclose( $h );
		return [];
	}

	public function abort( string $path, array $state ): void {
		$this->delete( $path );
	}

	public function size( string $path ): ?int {
		try {
			$n = $this->ask( $path, [ CURLOPT_NOBODY => true ] )['length'];
			return $n < 0 ? null : $n;
		} catch ( \RuntimeException $e ) {
			if ( in_array( $e->getCode(), [ CURLE_REMOTE_FILE_NOT_FOUND, 9, 19 ], true ) ) {
				return null;
			}
			throw $e;
		}
	}

	public function read( string $path, int $offset, int $length ): string {
		return $this->ask( $path, [ CURLOPT_RANGE => $offset . '-' . ( $offset + $length - 1 ) ] )['body'];
	}

	public function delete( string $path ): void {
		if ( null !== $this->size( $path ) ) {
			$this->command( 'DELE ' . $this->root . $path );
		}
	}

	public function remove_folder( string $name ): void {
		$this->command( 'RMD ' . $this->root . $name );
	}

	public function folders(): array {
		try {
			$text = $this->ask( '', [ CURLOPT_DIRLISTONLY => true ] )['body'];
		} catch ( \RuntimeException $e ) {
			if ( in_array( $e->getCode(), [ 9, 78 ], true ) ) {
				return []; // The folder does not exist yet.
			}
			throw $e;
		}
		return array_map( 'basename', array_filter( array_map( 'trim', explode( "\n", $text ) ) ) );
	}

	private function command( string $line ): void {
		$this->ask( null, [ CURLOPT_NOBODY => true, CURLOPT_FRESH_CONNECT => true, CURLOPT_FORBID_REUSE => true, CURLOPT_QUOTE => [ $line ] ] );
	}

	private function ask( ?string $path, array $options ): array {
		$full = null === $path ? '' : $this->root . $path;
		$url  = $this->url . ( str_starts_with( $full, '/' ) ? '%2F' : '' ) . implode( '/', array_map( 'rawurlencode', explode( '/', ltrim( $full, '/' ) ) ) );
		return Wire::send( $url, $options + [
			CURLOPT_USERNAME         => $this->c['user'],
			CURLOPT_PASSWORD         => $this->c['password'],
			CURLOPT_USE_SSL          => CURLUSESSL_ALL,
			CURLOPT_FTP_SKIP_PASV_IP => true,
		], 120 );
	}
}
