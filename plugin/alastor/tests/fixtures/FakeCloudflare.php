<?php
/**
 * A stand-in for api.cloudflare.com, for tests on a computer without an account.
 * It answers inside WordPress, so no request leaves the site. It follows the
 * documented answers of the few calls ALASTOR uses; it is not Cloudflare.
 *
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

final class FakeCloudflare {

	public const TOKEN = 'cfut_FakeFakeFakeFakeFakeFakeFakeFakeFakeFake123456';
	public const ZONE  = '0123456789abcdef0123456789abcdef';

	public array $settings = [ 'security_level' => 'medium', 'ssl' => 'full', 'always_use_https' => 'on', 'min_tls_version' => '1.2', 'browser_check' => 'on', 'development_mode' => 'off' ];
	public array $rules    = [];
	/** @var array<array{0:string,1:string,2:mixed}> Method, path, body of each request. */
	public array $log      = [];
	public string $zone    = 'localhost';
	/** Answer every request with this status. */
	public int $down       = 0;
	/** Path parts that the token may not use. */
	public array $denied   = [];
	private int $next      = 1;

	public function on(): void {
		add_filter( 'pre_http_request', [ $this, 'answer' ], 10, 3 );
		\Alastor\Core\Http::$resolver = static fn() => [ '104.16.132.229' ];
	}

	public function off(): void {
		remove_filter( 'pre_http_request', [ $this, 'answer' ], 10 );
		\Alastor\Core\Http::$resolver = null;
	}

	public function answer( $before, array $args, string $url ) {
		if ( ! str_starts_with( $url, 'https://api.cloudflare.com/client/v4' ) ) {
			return $before;
		}
		$path        = substr( (string) wp_parse_url( $url, PHP_URL_PATH ), strlen( '/client/v4' ) );
		$body        = json_decode( (string) $args['body'], true );
		$this->log[] = [ $args['method'], $path, $body ];
		if ( $this->down ) {
			return $this->send( $this->down, 'down' );
		}
		if ( '/ips' === $path ) {
			return $this->ok( [ 'ipv4_cidrs' => [ '104.16.0.0/13', '172.64.0.0/13' ], 'ipv6_cidrs' => [ '2606:4700::/32' ] ] );
		}
		if ( 'Bearer ' . self::TOKEN !== ( $args['headers']['Authorization'] ?? '' ) ) {
			return $this->fail( 403, 9109, 'Invalid access token' );
		}
		foreach ( $this->denied as $part ) {
			if ( str_contains( $path, $part ) ) {
				return $this->fail( 403, 10000, 'Authentication error' );
			}
		}
		$zone = [ 'id' => self::ZONE, 'name' => $this->zone, 'status' => 'active', 'paused' => false, 'plan' => [ 'name' => 'Free Website' ] ];
		if ( '/zones' === $path ) {
			return $this->ok( [ $zone ], [ 'total_count' => 1 ] );
		}
		$base = '/zones/' . self::ZONE;
		if ( $base === $path ) {
			return $this->ok( $zone );
		}
		if ( preg_match( "~^$base/settings/([a-z_]+)$~", $path, $m ) && isset( $this->settings[ $m[1] ] ) ) {
			if ( 'PATCH' === $args['method'] ) {
				$this->settings[ $m[1] ] = $body['value'];
			}
			return $this->ok( [ 'id' => $m[1], 'value' => $this->settings[ $m[1] ] ] );
		}
		if ( "$base/firewall/access_rules/rules" === $path ) {
			if ( 'GET' === $args['method'] ) {
				return $this->ok( array_values( $this->rules ) );
			}
			foreach ( $this->rules as $r ) {
				if ( $r['configuration'] === $body['configuration'] ) {
					return $this->fail( 400, 10009, 'firewallaccessrules.api.duplicate_of_existing' );
				}
			}
			$id                 = md5( 'rule' . $this->next++ );
			$this->rules[ $id ] = [ 'id' => $id ] + $body;
			return $this->ok( $this->rules[ $id ] );
		}
		if ( 'DELETE' === $args['method'] && preg_match( "~^$base/firewall/access_rules/rules/([a-f0-9]+)$~", $path, $m ) ) {
			if ( ! isset( $this->rules[ $m[1] ] ) ) {
				return $this->fail( 404, 10001, 'firewallaccessrules.api.not_found' );
			}
			unset( $this->rules[ $m[1] ] );
			return $this->ok( [ 'id' => $m[1] ] );
		}
		return $this->fail( 404, 7003, 'Could not route to ' . $path );
	}

	private function ok( array $result, array $info = [] ): array {
		return $this->send( 200, (string) wp_json_encode( [ 'success' => true, 'errors' => [], 'messages' => [], 'result' => $result, 'result_info' => $info ] ) );
	}

	private function fail( int $status, int $code, string $text ): array {
		return $this->send( $status, (string) wp_json_encode( [ 'success' => false, 'errors' => [ [ 'code' => $code, 'message' => $text ] ], 'messages' => [], 'result' => null ] ) );
	}

	private function send( int $status, string $body ): array {
		return [ 'response' => [ 'code' => $status, 'message' => '' ], 'headers' => [ 'content-type' => 'application/json' ], 'body' => $body, 'cookies' => [], 'filename' => null ];
	}
}
