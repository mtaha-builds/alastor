<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

defined( 'ABSPATH' ) || exit;

/**
 * Storage with the S3 interface. Requests are signed with Signature
 * Version 4; the hash of every piece is part of the signature, so the
 * storage refuses a piece that was changed on the way.
 */
final class S3 implements Target {

	private const EMPTY = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

	private string $scheme_host;
	private string $base;
	private string $prefix;

	/** @param array $c endpoint, region, bucket, prefix, key, secret, path_style */
	public function __construct( private array $c ) {
		$host = strtolower( (string) preg_replace( '~^https://|/+$~i', '', $c['endpoint'] ) );
		if ( ! preg_match( '/^[a-z0-9.-]+(:\d+)?$/', $host ) || ! preg_match( '/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/', $c['bucket'] ) || '' === $c['region'] || '' === $c['key'] || '' === (string) $c['secret'] ) {
			throw new \RuntimeException( __( 'The S3 storage is not completely set up: it needs an endpoint, a region, a bucket and both keys.', 'alastor' ) );
		}
		// A bucket name with dots does not fit the certificate of the storage.
		$path_style        = $c['path_style'] || str_contains( $c['bucket'], '.' );
		$this->scheme_host = $path_style ? $host : $c['bucket'] . '.' . $host;
		$this->base        = $path_style ? '/' . $c['bucket'] : '';
		$this->prefix      = trim( $c['prefix'], '/' );
	}

	public function id(): string {
		return 's3:' . $this->c['bucket'] . '/' . $this->prefix;
	}

	public function piece( int $total ): int {
		return max( 8 * MB_IN_BYTES, (int) ceil( $total / 9000 ) );
	}

	public function send( string $path, string $data, int $offset, int $total, array $state ): array {
		if ( 0 === $offset && strlen( $data ) === $total ) {
			$this->ask( 'PUT', $path, [], $data );
			return [];
		}
		if ( empty( $state['id'] ) ) {
			$state = [ 'id' => $this->tag( $this->ask( 'POST', $path, [ 'uploads' => '' ] )['body'], 'UploadId' ), 'etags' => [] ];
			if ( '' === $state['id'] ) {
				throw new \RuntimeException( __( 'The storage did not start the upload.', 'alastor' ) );
			}
		}
		$n    = intdiv( $offset, $this->piece( $total ) ) + 1;
		$etag = $this->ask( 'PUT', $path, [ 'partNumber' => (string) $n, 'uploadId' => $state['id'] ], $data )['headers']['etag'] ?? '';
		if ( '' === $etag ) {
			throw new \RuntimeException( __( 'The storage did not confirm a piece of the upload.', 'alastor' ) );
		}
		$state['etags'][ $n ] = $etag;
		if ( $offset + strlen( $data ) >= $total ) {
			$xml = '<CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'; // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- The name of an XML format, nothing is loaded.
			foreach ( $state['etags'] as $i => $e ) {
				$xml .= "<Part><PartNumber>$i</PartNumber><ETag>" . esc_html( $e ) . '</ETag></Part>';
			}
			$answer = $this->ask( 'POST', $path, [ 'uploadId' => $state['id'] ], $xml . '</CompleteMultipartUpload>' );
			// This request can fail with status 200.
			if ( str_contains( $answer['body'], '<Error>' ) ) {
				throw new \RuntimeException( $this->problem( $answer ) );
			}
			return [];
		}
		return $state;
	}

	public function abort( string $path, array $state ): void {
		if ( ! empty( $state['id'] ) ) {
			$this->ask( 'DELETE', $path, [ 'uploadId' => $state['id'] ] );
		}
	}

	public function size( string $path ): ?int {
		$a = $this->ask( 'HEAD', $path, [], '', [], [ 404 ] );
		return 404 === $a['status'] ? null : (int) ( $a['headers']['content-length'] ?? $a['length'] );
	}

	public function read( string $path, int $offset, int $length ): string {
		return $this->ask( 'GET', $path, [], '', [ 'range' => 'bytes=' . $offset . '-' . ( $offset + $length - 1 ) ] )['body'];
	}

	public function delete( string $path ): void {
		$this->ask( 'DELETE', $path, [], '', [], [ 404 ] );
	}

	public function remove_folder( string $name ): void {} // Folders do not exist in this kind of storage.

	public function folders(): array {
		$out   = [];
		$token = '';
		$start = '' === $this->prefix ? '' : $this->prefix . '/';
		do {
			$q = [ 'delimiter' => '/', 'list-type' => '2', 'prefix' => $start ] + ( '' === $token ? [] : [ 'continuation-token' => $token ] );
			$a = $this->ask( 'GET', null, $q );
			preg_match_all( '~<CommonPrefixes>\s*<Prefix>([^<]+)</Prefix>~', $a['body'], $m );
			foreach ( $m[1] as $p ) {
				$out[] = basename( rtrim( html_entity_decode( $p, ENT_XML1 | ENT_QUOTES ), '/' ) );
			}
			$token = 'true' === $this->tag( $a['body'], 'IsTruncated' ) ? $this->tag( $a['body'], 'NextContinuationToken' ) : '';
		} while ( '' !== $token && count( $out ) < 5000 );
		return $out;
	}

	private function tag( string $xml, string $name ): string {
		return preg_match( "~<$name>([^<]*)</$name>~", $xml, $m ) ? html_entity_decode( $m[1], ENT_XML1 | ENT_QUOTES ) : '';
	}

	private function ask( string $method, ?string $path, array $query = [], string $body = '', array $headers = [], array $allow = [] ): array {
		$key  = null === $path ? '' : ( '' === $this->prefix ? '' : $this->prefix . '/' ) . $path;
		$uri  = $this->base . '/' . implode( '/', array_map( 'rawurlencode', explode( '/', $key ) ) );
		$sign = self::sign( $method, $this->scheme_host, $uri, $query, $headers, '' === $body ? self::EMPTY : hash( 'sha256', $body ), gmdate( 'Ymd\THis\Z' ), $this->c['region'], $this->c['key'], $this->c['secret'] );
		$send = [ 'Expect:' ];
		foreach ( $sign['headers'] as $k => $v ) {
			if ( 'host' !== $k ) {
				$send[] = "$k: $v";
			}
		}
		$o = [ CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $send ];
		if ( 'HEAD' === $method ) {
			$o = [ CURLOPT_NOBODY => true, CURLOPT_HTTPHEADER => $send ];
		} elseif ( '' !== $body || 'PUT' === $method || 'POST' === $method ) {
			$o[ CURLOPT_POSTFIELDS ] = $body;
			$o[ CURLOPT_HTTPHEADER ][] = 'content-type:';
		}
		$a = Wire::send( "https://$this->scheme_host$uri" . ( '' === $sign['query'] ? '' : '?' . $sign['query'] ), $o );
		if ( ( $a['status'] < 200 || $a['status'] > 299 ) && ! in_array( $a['status'], $allow, true ) ) {
			throw new \RuntimeException( $this->problem( $a ) );
		}
		return $a;
	}

	private function problem( array $a ): string {
		$code = $this->tag( $a['body'], 'Code' );
		$text = $this->tag( $a['body'], 'Message' );
		/* translators: 1: status number, 2: error text of the storage. */
		return sprintf( __( 'The storage refused the request (%1$d): %2$s', 'alastor' ), $a['status'], trim( "$code $text" ) ?: __( 'no reason given', 'alastor' ) );
	}

	/** Signature Version 4 for one request. @return array{headers:array,query:string,signature:string} */
	public static function sign( string $method, string $host, string $uri, array $query, array $headers, string $payload, string $time, string $region, string $key, string $secret ): array {
		$headers = array_change_key_case( $headers ) + [ 'host' => $host, 'x-amz-content-sha256' => $payload, 'x-amz-date' => $time ];
		ksort( $headers, SORT_STRING );
		ksort( $query, SORT_STRING );
		$q = implode( '&', array_map( static fn( $k, $v ) => rawurlencode( (string) $k ) . '=' . rawurlencode( $v ), array_keys( $query ), $query ) );
		$h = '';
		foreach ( $headers as $k => $v ) {
			$h .= $k . ':' . trim( $v ) . "\n";
		}
		$names   = implode( ';', array_keys( $headers ) );
		$day     = substr( $time, 0, 8 );
		$scope   = "$day/$region/s3/aws4_request";
		$text    = "AWS4-HMAC-SHA256\n$time\n$scope\n" . hash( 'sha256', "$method\n$uri\n$q\n$h\n$names\n$payload" );
		$k       = hash_hmac( 'sha256', $day, "AWS4$secret", true );
		foreach ( [ $region, 's3', 'aws4_request' ] as $part ) {
			$k = hash_hmac( 'sha256', $part, $k, true );
		}
		$signature                = hash_hmac( 'sha256', $text, $k );
		$headers['authorization'] = "AWS4-HMAC-SHA256 Credential=$key/$scope,SignedHeaders=$names,Signature=$signature";
		return [ 'headers' => $headers, 'query' => $q, 'signature' => $signature ];
	}
}
