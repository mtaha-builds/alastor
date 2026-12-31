<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Ip;

defined( 'ABSPATH' ) || exit;

/**
 * Transfers with the owner's storage. The core HTTP service only reads and
 * posts, so this one has the same rules for PUT, DELETE and FTP over TLS:
 * certificates are always checked, only the configured host is contacted,
 * and private addresses are refused unless ALASTOR_BACKUP_PRIVATE_HOST is set.
 */
final class Wire {

	/** @var array<string,\CurlHandle> Kept open, so a TLS session is used again. */
	private static array $handles = [];

	/** @return array{status:int,body:string,headers:array<string,string>,length:int} */
	public static function send( string $url, array $options, int $seconds = 60 ): array {
		if ( ! function_exists( 'curl_init' ) ) {
			throw new \RuntimeException( 'The PHP extension curl is needed for this storage.' );
		}
		$p       = wp_parse_url( $url );
		$host    = strtolower( (string) ( $p['host'] ?? '' ) );
		$port    = (int) ( $p['port'] ?? [ 'https' => 443, 'ftps' => 990, 'ftp' => 21 ][ $p['scheme'] ?? '' ] ?? 0 );
		$ip      = self::address( $host );
		$c       = self::$handles[ "$host:$port" ] ??= curl_init(); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_init -- FTPS and S3 storage of the owner, in parts: the HTTP functions of WordPress cannot do FTPS, PUT in parts or keep a connection.
		$headers = [];
		curl_reset( $c ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_reset -- FTPS and S3 storage of the owner, in parts: the HTTP functions of WordPress cannot do FTPS, PUT in parts or keep a connection.
		curl_setopt_array( $c, $options + [ // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt_array -- FTPS and S3 storage of the owner, in parts: the HTTP functions of WordPress cannot do FTPS, PUT in parts or keep a connection.
			CURLOPT_URL            => $url,
			CURLOPT_RETURNTRANSFER => true,
			CURLOPT_FOLLOWLOCATION => false,
			CURLOPT_CONNECTTIMEOUT => 15,
			CURLOPT_TIMEOUT        => $seconds,
			CURLOPT_SSL_VERIFYPEER => true,
			CURLOPT_SSL_VERIFYHOST => 2,
			CURLOPT_CAINFO         => defined( 'ALASTOR_BACKUP_CA_FILE' ) ? ALASTOR_BACKUP_CA_FILE : ABSPATH . WPINC . '/certificates/ca-bundle.crt',
			CURLOPT_USERAGENT      => 'ALASTOR/' . ALASTOR_VERSION . ' (WordPress plugin)',
			CURLOPT_PROTOCOLS      => CURLPROTO_HTTPS | CURLPROTO_FTPS | CURLPROTO_FTP,
			CURLOPT_HEADERFUNCTION => static function ( $h, string $line ) use ( &$headers ): int {
				if ( str_contains( $line, ':' ) ) {
					[ $k, $v ] = explode( ':', $line, 2 );
					$headers[ strtolower( trim( $k ) ) ] = trim( $v );
				}
				return strlen( $line );
			},
		] );
		if ( filter_var( $host, FILTER_VALIDATE_IP ) === false ) {
			curl_setopt( $c, CURLOPT_RESOLVE, [ "$host:$port:" . ( str_contains( $ip, ':' ) ? "[$ip]" : $ip ) ] ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- FTPS and S3 storage of the owner, in parts: the HTTP functions of WordPress cannot do FTPS, PUT in parts or keep a connection.
		}
		$body = curl_exec( $c ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_exec -- FTPS and S3 storage of the owner, in parts: the HTTP functions of WordPress cannot do FTPS, PUT in parts or keep a connection.
		if ( false === $body ) {
			$text = curl_error( $c ) ?: 'error ' . curl_errno( $c ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_error, WordPress.WP.AlternativeFunctions.curl_curl_errno -- FTPS and S3 storage of the owner, in parts: the HTTP functions of WordPress cannot do FTPS, PUT in parts or keep a connection.
			$code = curl_errno( $c ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_errno -- FTPS and S3 storage of the owner, in parts: the HTTP functions of WordPress cannot do FTPS, PUT in parts or keep a connection.
			curl_close( $c ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_close -- FTPS and S3 storage of the owner, in parts: the HTTP functions of WordPress cannot do FTPS, PUT in parts or keep a connection.
			unset( self::$handles[ "$host:$port" ] );
			/* translators: 1: host name, 2: error text. */
			throw new \RuntimeException( sprintf( __( 'The storage %1$s could not be reached: %2$s', 'alastor' ), $host, $text ), $code );
		}
		return [ 'status' => (int) curl_getinfo( $c, CURLINFO_RESPONSE_CODE ), 'body' => (string) $body, 'headers' => $headers, 'length' => (int) curl_getinfo( $c, CURLINFO_CONTENT_LENGTH_DOWNLOAD_T ) ]; // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_getinfo -- FTPS and S3 storage of the owner, in parts: the HTTP functions of WordPress cannot do FTPS, PUT in parts or keep a connection.
	}

	public static function address( string $host ): string {
		$ips = filter_var( trim( $host, '[]' ), FILTER_VALIDATE_IP ) ? [ trim( $host, '[]' ) ] : ( @gethostbynamel( $host ) ?: [] ); // phpcs:ignore
		if ( ! $ips && function_exists( 'dns_get_record' ) ) {
			$ips = array_filter( array_column( @dns_get_record( $host, DNS_AAAA ) ?: [], 'ipv6' ) ); // phpcs:ignore
		}
		if ( ! $ips ) {
			/* translators: %s: host name. */
			throw new \RuntimeException( sprintf( __( 'The name %s could not be found.', 'alastor' ), $host ) );
		}
		foreach ( $ips as $ip ) {
			if ( ! Ip::is_public( $ip ) && ! ( defined( 'ALASTOR_BACKUP_PRIVATE_HOST' ) && ALASTOR_BACKUP_PRIVATE_HOST ) ) {
				/* translators: %s: host name. */
				throw new \RuntimeException( sprintf( __( '%s is an address inside a private network. To allow it, add define( \'ALASTOR_BACKUP_PRIVATE_HOST\', true ); to wp-config.php.', 'alastor' ), $host ) );
			}
		}
		return reset( $ips );
	}
}
