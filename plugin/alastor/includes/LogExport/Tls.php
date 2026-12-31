<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\LogExport;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Ip;

defined( 'ABSPATH' ) || exit;

/**
 * Syslog over TLS as in RFC 5425: each message has its length in front. The
 * certificate is always checked. The protocol has no receipt, so all ALASTOR can
 * tell is that the connection took the messages.
 *
 * A server inside a private network is refused unless its name is listed in
 * wp-config.php: define( 'ALASTOR_LOG_PRIVATE_HOSTS', 'siem.lan' );
 */
final class Tls {

	/** Test seam: fn( string $host, int $port, string $data ): true|\WP_Error. */
	public static $wire = null;

	private const TIME = 20; // Seconds for one batch, however slowly the server reads.

	/** @param string[] $lines */
	public static function send( array $config, array $lines ): bool|\WP_Error {
		$data = '';
		foreach ( $lines as $line ) {
			$data .= strlen( $line ) . ' ' . $line;
		}
		if ( self::$wire ) {
			return ( self::$wire )( $config['host'], $config['port'], $data );
		}
		$ip = self::address( $config['host'] );
		if ( is_wp_error( $ip ) ) {
			return $ip;
		}
		if ( ! extension_loaded( 'openssl' ) ) {
			return self::error( __( 'The PHP extension openssl is needed for syslog over TLS, and this server does not have it.', 'alastor' ) );
		}
		$ssl = [ 'verify_peer' => true, 'verify_peer_name' => true, 'allow_self_signed' => false, 'peer_name' => $config['host'], 'SNI_enabled' => true, 'disable_compression' => true, 'cafile' => ABSPATH . WPINC . '/certificates/ca-bundle.crt' ];
		$tmp = '';
		if ( '' !== ( $config['ca'] ?? '' ) ) {
			$tmp = (string) tempnam( get_temp_dir(), 'alca' );
			if ( '' === $tmp || false === file_put_contents( $tmp, $config['ca'] ) ) { // phpcs:ignore
				return self::error( __( 'The certificate could not be written to the temporary folder of this server.', 'alastor' ) );
			}
			$ssl['cafile'] = $tmp;
		}
		$why = '';
		set_error_handler( static function ( int $n, string $text ) use ( &$why ): bool { // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- Collects the reason of a failed connection and is taken away right after.
			$why = $why ?: (string) preg_replace( '/^\w+\(\):\s*/', '', $text );
			return true;
		} );
		$stream = null;
		try {
			$methods = STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | ( defined( 'STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT' ) ? STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT : 0 );
			$stream  = stream_socket_client( 'tcp://' . ( str_contains( $ip, ':' ) ? "[$ip]" : $ip ) . ':' . $config['port'], $code, $text, 8, STREAM_CLIENT_CONNECT, stream_context_create( [ 'ssl' => $ssl ] ) );
			if ( ! $stream ) {
				/* translators: %s: error text. */
				return self::error( sprintf( __( 'The syslog server could not be reached: %s', 'alastor' ), $text ?: $why ) );
			}
			stream_set_timeout( $stream, 8 );
			if ( true !== stream_socket_enable_crypto( $stream, true, $methods ) ) {
				/* translators: %s: error text. */
				return self::error( sprintf( __( 'No protected connection was possible, so nothing was sent: %s', 'alastor' ), $why ?: __( 'the server did not answer with TLS 1.2 or newer', 'alastor' ) ) );
			}
			// Not blocking, because a server that stops reading would hold this process.
			stream_set_blocking( $stream, false );
			$end = microtime( true ) + self::TIME;
			for ( $sent = 0, $all = strlen( $data ); $sent < $all; ) {
				$n = fwrite( $stream, substr( $data, $sent, 16384 ) ); // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite -- Writes to a network connection, not to a file.
				if ( false === $n || feof( $stream ) ) {
					return self::error( __( 'The syslog server closed the connection before everything was sent.', 'alastor' ) );
				}
				$sent += $n;
				if ( microtime( true ) >= $end ) {
					return self::error( __( 'The syslog server takes the entries too slowly, so ALASTOR stopped.', 'alastor' ) );
				}
				if ( ! $n ) {
					usleep( 20000 );
				}
			}
			fflush( $stream );
			// A server that refuses the sender closes the connection now.
			usleep( 250000 );
			fread( $stream, 1024 );
			if ( feof( $stream ) ) {
				return self::error( __( 'The syslog server closed the connection right after the messages. It may not accept this sender. Look into its own log.', 'alastor' ) );
			}
			return true;
		} finally {
			restore_error_handler();
			if ( $stream ) {
				fclose( $stream );
			}
			if ( '' !== $tmp ) {
				unlink( $tmp );
			}
		}
	}

	private static function address( string $host ): string|\WP_Error {
		$ips = filter_var( $host, FILTER_VALIDATE_IP ) ? [ $host ] : ( @gethostbynamel( $host ) ?: [] ); // phpcs:ignore
		if ( ! $ips && function_exists( 'dns_get_record' ) ) {
			$ips = array_filter( array_column( @dns_get_record( $host, DNS_AAAA ) ?: [], 'ipv6' ) ); // phpcs:ignore
		}
		if ( ! $ips ) {
			/* translators: %s: host name. */
			return self::error( sprintf( __( 'The name %s could not be found.', 'alastor' ), $host ) );
		}
		$own = defined( 'ALASTOR_LOG_PRIVATE_HOSTS' ) ? preg_split( '/[\s,]+/', strtolower( (string) ALASTOR_LOG_PRIVATE_HOSTS ) ) : [];
		if ( ! in_array( $host, $own, true ) ) {
			foreach ( $ips as $ip ) {
				if ( ! Ip::is_public( $ip ) ) {
					/* translators: 1, 2: host name. */
					return self::error( sprintf( __( '%1$s is inside a private network. If that is your own server, add this line to wp-config.php: define( \'ALASTOR_LOG_PRIVATE_HOSTS\', \'%2$s\' );', 'alastor' ), $host, $host ) );
				}
			}
		}
		return (string) reset( $ips );
	}

	private static function error( string $text ): \WP_Error {
		return new \WP_Error( 'alastor_syslog', $text, [ 'status' => 502 ] );
	}
}
