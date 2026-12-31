<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

defined( 'ABSPATH' ) || exit;

/** SFTP through the PHP extension ssh2. Offered only where that extension exists. */
final class Sftp implements Target {

	/** @var resource */
	private $sftp;
	private string $root;

	public static function available(): bool {
		return function_exists( 'ssh2_connect' ) && function_exists( 'ssh2_sftp' );
	}

	/** @param array $c host, port, user, password, path, fingerprint */
	public function __construct( private array $c ) {
		if ( ! self::available() ) {
			throw new \RuntimeException( __( 'SFTP needs the PHP extension ssh2, which this server does not have.', 'alastor' ) );
		}
		if ( ! preg_match( '/^[a-z0-9.-]+$/i', $c['host'] ) || '' === $c['user'] || '' === (string) $c['password'] ) {
			throw new \RuntimeException( __( 'The SFTP storage is not completely set up: it needs a host, a user name and a password.', 'alastor' ) );
		}
		Wire::address( $c['host'] );
		$link = @ssh2_connect( $c['host'], $c['port'] ); // phpcs:ignore
		if ( ! $link ) {
			throw new \RuntimeException( __( 'The SFTP server could not be reached.', 'alastor' ) );
		}
		$print = strtolower( ssh2_fingerprint( $link, SSH2_FINGERPRINT_SHA1 | SSH2_FINGERPRINT_HEX ) );
		$known = strtolower( (string) preg_replace( '/[^a-fA-F0-9]/', '', $c['fingerprint'] ) );
		if ( ! hash_equals( $known, $print ) ) {
			/* translators: %s: fingerprint. */
			throw new \RuntimeException( sprintf( __( 'The server shows the key fingerprint %s (SHA-1), which is not the one in the settings. Compare it with the one from your host. If it is right, enter it in the settings.', 'alastor' ), $print ) );
		}
		if ( ! @ssh2_auth_password( $link, $c['user'], (string) $c['password'] ) ) { // phpcs:ignore
			throw new \RuntimeException( __( 'The SFTP server refused the user name or password.', 'alastor' ) );
		}
		$this->sftp = ssh2_sftp( $link );
		$path       = rtrim( Ftps::folder( $c['path'] ), '/' );
		$this->root = str_starts_with( $path, '/' ) ? $path : rtrim( (string) ssh2_sftp_realpath( $this->sftp, '.' ), '/' ) . ( '' === $path ? '' : '/' . $path );
	}

	private function url( string $path ): string {
		return 'ssh2.sftp://' . (int) $this->sftp . $this->root . '/' . $path;
	}

	public function id(): string {
		return 'sftp:' . $this->c['host'] . '/' . trim( $this->c['path'], '/' );
	}

	public function piece( int $total ): int {
		return 8 * MB_IN_BYTES;
	}

	public function send( string $path, string $data, int $offset, int $total, array $state ): array {
		if ( 0 === $offset ) {
			@ssh2_sftp_mkdir( $this->sftp, $this->root . '/' . dirname( $path ), 0700, true ); // phpcs:ignore
		} else {
			$there = (int) $this->size( $path );
			if ( $there >= $offset + strlen( $data ) ) {
				return [];
			}
			if ( $there < $offset ) {
				throw new \RuntimeException( __( 'The file in the storage is shorter than expected.', 'alastor' ) );
			}
			$data = substr( $data, $there - $offset );
		}
		$h = @fopen( $this->url( $path ), 0 === $offset ? 'wb' : 'ab' ); // phpcs:ignore
		for ( $o = 0, $n = strlen( $data ); $h && $o < $n; $o += $w ) {
			$w = fwrite( $h, substr( $data, $o, 32768 ) );
			if ( ! $w ) {
				break;
			}
		}
		if ( ! $h || $o < strlen( $data ) ) {
			throw new \RuntimeException( __( 'The SFTP server did not accept the file.', 'alastor' ) );
		}
		fclose( $h );
		return [];
	}

	public function abort( string $path, array $state ): void {
		$this->delete( $path );
	}

	public function size( string $path ): ?int {
		$s = @ssh2_sftp_stat( $this->sftp, $this->root . '/' . $path ); // phpcs:ignore
		return $s ? (int) $s['size'] : null;
	}

	public function read( string $path, int $offset, int $length ): string {
		$h = @fopen( $this->url( $path ), 'rb' ); // phpcs:ignore
		if ( ! $h ) {
			throw new \RuntimeException( __( 'The file could not be read from the SFTP server.', 'alastor' ) );
		}
		fseek( $h, $offset );
		$text = (string) stream_get_contents( $h, $length );
		fclose( $h );
		return $text;
	}

	public function delete( string $path ): void {
		if ( null !== $this->size( $path ) && ! @ssh2_sftp_unlink( $this->sftp, $this->root . '/' . $path ) ) { // phpcs:ignore
			throw new \RuntimeException( __( 'The SFTP server did not delete the file.', 'alastor' ) );
		}
	}

	public function remove_folder( string $name ): void {
		@ssh2_sftp_rmdir( $this->sftp, $this->root . '/' . $name ); // phpcs:ignore
	}

	public function folders(): array {
		return array_values( array_diff( @scandir( $this->url( '' ) ) ?: [], [ '.', '..' ] ) ); // phpcs:ignore
	}
}
