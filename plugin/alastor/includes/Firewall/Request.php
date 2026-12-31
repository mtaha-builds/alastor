<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Ip;

defined( 'ABSPATH' ) || exit;

/**
 * One web request as plain data. It is read before WordPress adds slashes, and
 * every part has a size limit so a large request cannot slow the site down.
 */
final class Request {

	/** Per kind of input, so many query fields cannot push the form fields out. */
	private const MAX_VALUES = 5000;
	/** Bytes that are compared with the rules, for all values together. */
	private const WORK       = 3145728;
	/** Bytes of a body that are read at most to find its end. */
	private const MAX_READ   = 33554432;
	/** Brackets and commas in a JSON body that is decoded. More would need too much memory. */
	private const MAX_PARTS  = 100000;
	private const MAX_DEPTH  = 64;

	public string $method = 'GET';
	/** Path below the site address, decoded once, starting with a slash. */
	public string $path = '/';
	public string $raw_path = '/';
	/** The address exactly as it was sent, with its query. */
	public string $uri = '/';
	public string $ip = '';
	public string $script = 'index.php';
	public array $query = [];
	public array $body = [];
	public array $cookies = [];
	/** Lower-case names with dashes. */
	public array $headers = [];
	/** Rows of name, field, tmp. */
	public array $files = [];
	/** Raw text of a body that is neither a form nor JSON, or JSON that is too large to decode. */
	public string $raw = '';
	/** Too many or too long values: only a part was checked. */
	public bool $partial = false;
	/** The body is there, but its fields could not be read: too large, or broken. */
	public bool $unread = false;
	/** @var string[] Fields of the body with free text that is not compared. */
	public array $free = [];
	/** @var array<int,array{0:string,1:string,2:string}>|null */
	private ?array $values = null;
	/** Text of a decoded JSON body, for when it has more fields than are read one by one. */
	private string $json = '';
	/** @var array<string,true> Kinds of input with too many or too deeply nested fields. */
	private array $over = [];

	public static function current(): self {
		$r = new self();
		// phpcs:disable WordPress.Security -- this class only reads; it compares and never prints.
		$headers = [];
		foreach ( $_SERVER as $key => $value ) {
			if ( is_string( $value ) && str_starts_with( $key, 'HTTP_' ) ) {
				$headers[ strtolower( strtr( substr( $key, 5 ), '_', '-' ) ) ] = $value;
			}
		}
		$type = (string) ( $_SERVER['CONTENT_TYPE'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$headers['content-type'] = $type;
		// Some servers move the sign-in to another place. WordPress reads it from both.
		$headers['authorization'] ??= (string) ( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? ( isset( $_SERVER['PHP_AUTH_USER'] ) ? 'Basic' : '' ) );
		$r->fill( [
			'method'  => (string) ( $_SERVER['REQUEST_METHOD'] ?? 'GET' ), // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			'uri'     => (string) ( $_SERVER['REQUEST_URI'] ?? '/' ), // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			'script'  => basename( (string) ( $_SERVER['SCRIPT_NAME'] ?? 'index.php' ) ), // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			'ip'      => Ip::client(),
			'query'   => $_GET, // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
			'body'    => $_POST, // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
			'cookies' => $_COOKIE,
			'headers' => $headers,
			'files'   => $_FILES, // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
		] );
		// phpcs:enable WordPress.Security
		// WordPress reads JSON from a GET request too, and "_method" makes it read a form there.
		if ( ! $r->body && ! str_starts_with( strtolower( $type ), 'multipart/' ) ) {
			$r->read_raw( $r->input(), $type );
		}
		return $r;
	}

	/** For the test tool and the tests. "uri" is relative to the site, for example "/?s=shoes". */
	public static function make( array $data ): self {
		$r   = new self();
		$uri = (string) ( $data['uri'] ?? '/' );
		if ( ! isset( $data['query'] ) ) {
			parse_str( (string) ( explode( '?', $uri, 2 )[1] ?? '' ), $data['query'] );
		}
		$data['headers'] = array_change_key_case( (array) ( $data['headers'] ?? [] ) );
		$r->fill( $data + [ 'relative' => true ] );
		if ( isset( $data['raw'] ) ) {
			$r->read_raw( (string) $data['raw'], (string) ( $data['headers']['content-type'] ?? '' ) );
		}
		return $r;
	}

	private function fill( array $d ): void {
		$this->method   = strtoupper( substr( (string) ( $d['method'] ?? 'GET' ), 0, 20 ) );
		$this->uri      = substr( (string) ( $d['uri'] ?? '/' ), 0, 8192 );
		$path           = explode( '?', (string) ( $d['uri'] ?? '/' ), 2 )[0];
		$path           = (string) preg_replace( '~^https?://[^/]*~i', '', $path );
		$home           = empty( $d['relative'] ) ? rtrim( (string) wp_parse_url( (string) get_option( 'home' ), PHP_URL_PATH ), '/' ) : '';
		$path           = '' !== $home && str_starts_with( $path, $home . '/' ) ? substr( $path, strlen( $home ) ) : $path;
		$this->raw_path = '/' . substr( ltrim( $path, '/' ), 0, 4096 );
		$this->path     = '/' . ltrim( rawurldecode( $this->raw_path ), '/' );
		$this->script   = (string) ( $d['script'] ?? ( preg_match( '~/([\w-]+\.php)$~', $this->path, $m ) ? $m[1] : 'index.php' ) );
		$this->ip       = (string) ( $d['ip'] ?? '' );
		$this->query    = (array) ( $d['query'] ?? [] );
		$this->body     = (array) ( $d['body'] ?? [] );
		$this->cookies  = (array) ( $d['cookies'] ?? [] );
		$this->headers  = (array) ( $d['headers'] ?? [] );
		foreach ( (array) ( $d['files'] ?? [] ) as $field => $file ) {
			$this->add_files( (string) $field, $file['name'] ?? '', $file['tmp_name'] ?? '' );
		}
	}

	private function add_files( string $field, mixed $name, mixed $tmp ): void {
		if ( is_array( $name ) ) {
			foreach ( $name as $key => $one ) {
				$this->add_files( $field, $one, is_array( $tmp ) ? ( $tmp[ $key ] ?? '' ) : '' );
			}
		} elseif ( '' !== (string) $name && count( $this->files ) < 50 ) {
			$this->files[] = [ 'field' => $field, 'name' => (string) $name, 'tmp' => (string) $tmp ];
		}
	}

	/** The body, or the start and the end of a very large one. */
	private function input(): string {
		$in = fopen( 'php://input', 'rb' );
		if ( ! $in ) {
			return '';
		}
		// Most requests have no body or a small one. Asking for all at once would take memory for the largest one.
		$head = '';
		do {
			$part  = (string) fread( $in, 8192 );
			$head .= $part;
		} while ( '' !== $part && strlen( $head ) < 65536 );
		if ( '' === $part && feof( $in ) ) {
			fclose( $in );
			return $head;
		}
		rewind( $in );
		$head = (string) stream_get_contents( $in, self::WORK );
		$tail = '';
		$read = strlen( $head );
		while ( ! feof( $in ) && $read < self::MAX_READ ) {
			$part = (string) fread( $in, 65536 );
			if ( '' === $part ) {
				break;
			}
			$read += strlen( $part );
			$tail  = substr( $tail . $part, - intdiv( self::WORK, 4 ) );
		}
		fclose( $in );
		return $head . $tail;
	}

	private function read_raw( string $raw, string $type ): void {
		if ( '' === $raw ) {
			return;
		}
		$type  = strtolower( $type );
		$first = ltrim( substr( $raw, 0, 64 ) )[0] ?? '';
		$whole = strlen( $raw ) < self::WORK;
		// A form can look like JSON. WordPress goes by the type, so the fields of the form come first.
		$form = str_contains( $type, 'x-www-form-urlencoded' );
		if ( $form && $whole ) {
			parse_str( $raw, $this->body );
		}
		if ( str_contains( $type, 'json' ) || '{' === $first || '[' === $first ) {
			$json = $whole && substr_count( $raw, '[' ) + substr_count( $raw, '{' ) + substr_count( $raw, ',' ) <= self::MAX_PARTS ? json_decode( $raw, true ) : null;
			if ( is_array( $json ) ) {
				$this->body = $form ? $this->body + $json : $json;
				$this->json = $raw;
				return;
			}
			// Without the names of the fields the rules for certain fields cannot be used.
			$this->partial = true;
			$this->unread  = ! $form || ! $whole;
			$this->raw     = self::plain_json( self::ends( $raw, self::WORK ) );
			return;
		}
		if ( $form ) {
			if ( $whole ) {
				return;
			}
			$this->unread = true;
			$raw          = strtr( $raw, '+', ' ' );
		}
		$this->raw = $raw;
	}

	/** JSON text with its escaped characters written out, so the rules can read it. */
	private static function plain_json( string $raw ): string {
		return (string) preg_replace_callback( '/\\\\(?:u00([0-7][0-9a-f])|(.))/is', static fn( $m ) => '' !== $m[1] ? chr( (int) hexdec( $m[1] ) ) : ( [ 'n' => "\n", 'r' => "\r", 't' => "\t" ][ $m[2] ] ?? $m[2] ), $raw );
	}

	/** A text that is too long, as its start and its end. */
	private static function ends( string $text, int $max ): string {
		$tail = intdiv( $max, 4 );
		return strlen( $text ) > $max ? substr( $text, 0, $max - $tail ) . ' ' . substr( $text, -$tail ) : $text;
	}

	public function header( string $name ): string {
		return is_scalar( $this->headers[ $name ] ?? null ) ? (string) $this->headers[ $name ] : '';
	}

	public function agent(): string {
		return $this->header( 'user-agent' );
	}

	public function is_xmlrpc(): bool {
		return 'xmlrpc.php' === $this->script;
	}

	/** Route of a REST request, or ''. */
	public function rest_route(): string {
		if ( 'index.php' !== $this->script ) {
			return '';
		}
		$prefix = '/' . ( function_exists( 'rest_get_url_prefix' ) ? rest_get_url_prefix() : 'wp-json' );
		$path   = (string) preg_replace( '~^/index\.php(?=/)~', '', $this->path );
		if ( $path === $prefix || str_starts_with( $path, $prefix . '/' ) ) {
			return '/' . trim( substr( $path, strlen( $prefix ) ), '/' );
		}
		$route = $this->query['rest_route'] ?? $this->body['rest_route'] ?? '';
		return is_string( $route ) && '' !== $route ? '/' . trim( $route, '/' ) : '';
	}

	/**
	 * Every REST route that WordPress could read from this request. A "rest_route" field wins over the path there, so
	 * a harmless path must not hide it. Languages and subfolders can stand before the prefix,
	 * and a theme can choose another prefix later, so the path behind its first part counts as well.
	 *
	 * @return string[]
	 */
	public function rest_routes(): array {
		$out    = [];
		$prefix = '/' . ( function_exists( 'rest_get_url_prefix' ) ? rest_get_url_prefix() : 'wp-json' ) . '/';
		$at     = strpos( $this->path, $prefix );
		if ( false !== $at ) {
			$out[] = substr( $this->path, $at + strlen( $prefix ) );
		} elseif ( preg_match( '~^(?:/index\.php)?/[^/]+/+(.+)$~s', $this->path, $m ) ) {
			$out[] = $m[1];
		}
		foreach ( [ $this->body['rest_route'] ?? '', $this->query['rest_route'] ?? '' ] as $route ) {
			if ( is_string( $route ) && '' !== $route ) {
				$out[] = $route;
			}
		}
		return array_map( static fn( $route ) => '/' . trim( $route, '/' ), $out );
	}

	/**
	 * Every value that is checked: target, name, raw value. Numbers in names of
	 * list fields become "*", so an exception for one row fits all rows.
	 *
	 * @return array<int,array{0:string,1:string,2:string}>
	 */
	public function values(): array {
		if ( null !== $this->values ) {
			return $this->values;
		}
		$this->values = [ [ 'path', '', $this->raw_path ], [ 'method', '', $this->method ] ];
		foreach ( [ 'query' => $this->query, 'body' => $this->body, 'cookie' => $this->cookies ] as $target => $data ) {
			$left = self::MAX_VALUES;
			$this->flatten( $target, $data, '', $left );
		}
		$this->partial = $this->partial || $this->over;
		if ( isset( $this->over['body'] ) && '' !== $this->json ) {
			$this->values[] = [ 'body', '(text)', self::plain_json( $this->json ) ];
		}
		foreach ( [ 'user-agent', 'referer', 'x-forwarded-for', 'x-forwarded-host', 'x-api-version', 'accept-language' ] as $name ) {
			if ( '' !== $this->header( $name ) ) {
				$this->values[] = [ 'header', $name, substr( $this->header( $name ), 0, 2048 ) ];
			}
		}
		if ( '' !== $this->raw && ! $this->is_xmlrpc() ) {
			$this->values[] = [ 'body', '(text)', $this->raw ];
		}
		foreach ( $this->files as $file ) {
			$this->values[] = [ 'file_name', $file['field'], substr( $file['name'], -512 ) ];
		}
		$this->fit();
		return $this->values;
	}

	/**
	 * Every field of the address and the body, whole and without a limit on their number. For the patches: they look
	 * for single fields, and other fields around them must not push those out.
	 *
	 * @return \Generator<array{0:string,1:string,2:string}> Target, name, raw value.
	 */
	public function fields(): \Generator {
		yield from self::each( 'query', $this->query );
		yield from self::each( 'body', $this->body );
	}

	private static function each( string $target, array $data, string $prefix = '' ): \Generator {
		foreach ( $data as $key => $value ) {
			$key  = is_int( $key ) && '' !== $prefix ? '*' : (string) $key;
			$name = '' === $prefix ? $key : $prefix . '[' . $key . ']';
			if ( is_array( $value ) ) {
				yield from self::each( $target, $value, $name );
			} elseif ( is_scalar( $value ) ) {
				yield [ $target, $name, (string) $value ];
			}
		}
	}

	private function flatten( string $target, array $data, string $prefix, int &$left, int $depth = 0 ): void {
		foreach ( $data as $key => $value ) {
			if ( $left <= 0 || $depth > self::MAX_DEPTH ) {
				$this->over[ $target ] = true;
				return;
			}
			--$left;
			$key  = is_int( $key ) && '' !== $prefix ? '*' : substr( (string) $key, 0, 200 );
			$name = '' === $prefix ? $key : $prefix . '[' . $key . ']';
			if ( is_array( $value ) ) {
				$this->flatten( $target, $value, $name, $left, $depth + 1 );
			} elseif ( is_string( $value ) || is_int( $value ) || is_float( $value ) ) {
				$this->values[] = [ $target, substr( $name, 0, 300 ), (string) $value ];
			}
		}
	}

	/**
	 * Keeps the work within its limit. Short values stay whole; of the longest ones the start and the end stay,
	 * all cut to the same length. Short values come first, so long ones cannot use up the time.
	 */
	private function fit(): void {
		$sizes = array_map( static fn( $v ) => strlen( $v[2] ), $this->values );
		$sum   = array_sum( $sizes );
		if ( $sum <= self::WORK / 8 ) {
			return;
		}
		if ( $sum > self::WORK ) {
			$this->partial = true;
			sort( $sizes );
			$room = self::WORK;
			$n    = count( $sizes );
			foreach ( $sizes as $size ) {
				if ( $size * $n > $room ) {
					break;
				}
				$room -= $size;
				--$n;
			}
			$max = intdiv( $room, max( 1, $n ) );
			foreach ( $this->values as $i => $v ) {
				$this->values[ $i ][2] = self::ends( $v[2], $max );
			}
		}
		usort( $this->values, static fn( $a, $b ) => strlen( $a[2] ) <=> strlen( $b[2] ) );
	}
}
