<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SessionGuard;

use Alastor\Core\Crypto;
use Alastor\Core\Ip;

defined( 'ABSPATH' ) || exit;

/**
 * What a request tells about the browser and the place it comes from. All of it
 * can be imitated, so it only ever leads to a question, never to a refusal.
 */
final class Signals {

	/** Cookie with a random value that marks this browser. */
	private const COOKIE = 'alastor_browser_';

	/** @return array{browser:array,place:array,mark:string,print:string} */
	public static function now(): array {
		$agent = self::header( 'HTTP_USER_AGENT' );
		$ip    = Ip::client();
		$mark  = self::mark();
		$hints = self::header( 'HTTP_SEC_CH_UA' ) . '|' . self::header( 'HTTP_SEC_CH_UA_PLATFORM' );
		return [
			'browser' => self::browser( $agent, self::header( 'HTTP_SEC_CH_UA' ), self::header( 'HTTP_SEC_CH_UA_PLATFORM' ), is_ssl() ),
			'place'   => self::place( $ip ),
			'mark'    => $mark,
			'print'   => sha1( implode( '|', [ $ip, $agent, $hints, $mark, class_exists( \Alastor\Geo\Module::class ) ? \Alastor\Geo\Module::unknown_proxy() : '' ] ) ),
		];
	}

	/** @return array{family:string,major:int,system:string,brand:string,hint:string,hints:bool,ssl:bool} */
	public static function browser( string $agent, string $brands = '', string $platform = '', bool $ssl = true ): array {
		$family = '';
		$major  = 0;
		foreach ( [ 'Edge' => 'Edg(?:e|A|iOS)?', 'Opera' => 'OPR|OPT', 'Samsung Internet' => 'SamsungBrowser', 'Yandex Browser' => 'YaBrowser', 'Vivaldi' => 'Vivaldi', 'Firefox' => 'Firefox|FxiOS', 'Chrome' => 'Chrome|CriOS|Chromium' ] as $name => $sign ) {
			if ( preg_match( '~\b(?:' . $sign . ')/(\d+)~', $agent, $m ) ) {
				[ $family, $major ] = [ $name, (int) $m[1] ];
				break;
			}
		}
		if ( '' === $family && preg_match( '~\bVersion/(\d+).*\bSafari/~', $agent, $m ) ) {
			[ $family, $major ] = [ 'Safari', (int) $m[1] ];
		} elseif ( '' === $family && str_contains( $agent, 'AppleWebKit/' ) ) {
			$family = 'WebKit';
		} elseif ( '' === $family && preg_match( '~^([A-Za-z][\w.-]{0,30})(?:/(\d+))?~', $agent, $m ) ) {
			[ $family, $major ] = [ 'Mozilla' === $m[1] ? '' : $m[1], (int) ( $m[2] ?? 0 ) ];
		}
		$system = '';
		foreach ( [ 'iPhone' => 'iPhone|iPod', 'iPad' => 'iPad', 'Android' => 'Android', 'Windows' => 'Windows', 'ChromeOS' => 'CrOS', 'macOS' => 'Macintosh|Mac OS X', 'Linux' => 'Linux|X11' ] as $name => $sign ) {
			if ( preg_match( '~' . $sign . '~', $agent ) ) {
				$system = $name;
				break;
			}
		}
		$brand = '';
		foreach ( [ 'Google Chrome', 'Microsoft Edge', 'Brave', 'Opera', 'Vivaldi', 'Samsung Internet', 'YaBrowser', 'Chromium' ] as $name ) {
			if ( str_contains( $brands, '"' . $name . '"' ) ) {
				$brand = $name;
				break;
			}
		}
		$hint = trim( $platform, " \"" );
		$hint = [ 'Chrome OS' => 'ChromeOS', 'Chromium OS' => 'ChromeOS', 'Mac OS X' => 'macOS' ][ $hint ] ?? $hint;
		return [ 'family' => $family, 'major' => $major, 'system' => $system, 'brand' => $brand, 'hint' => mb_substr( mb_scrub( $hint ), 0, 20 ), 'hints' => '' !== $brands, 'ssl' => $ssl ];
	}

	/**
	 * The network and country of an address, as far as files on this server know them. Without network
	 * data the first part of the address stands for the network. No address is stored here.
	 */
	public static function place( string $ip ): array {
		$public  = Ip::is_public( $ip );
		$bin     = $public ? (string) inet_pton( $ip ) : '';
		$asn     = $public && class_exists( \Alastor\Networks\Data::class ) ? \Alastor\Networks\Data::asn( $ip ) : 0;
		$country = $public && class_exists( \Alastor\Geo\Data::class ) ? \Alastor\Geo\Data::country( $ip ) : '';
		$net     = $public ? bin2hex( substr( $bin, 0, 4 === strlen( $bin ) ? 2 : 4 ) ) : 'local';
		return [
			'key'     => ( $asn ? 'a' . $asn : 'n' . $net ) . '|' . $country,
			'net'     => $net,
			'asn'     => $asn,
			'country' => $country,
			'proxy'   => class_exists( \Alastor\Geo\Module::class ) && '' !== \Alastor\Geo\Module::unknown_proxy(),
		];
	}

	/** Keyed hash of the cookie, or '' when the browser sent none. */
	public static function mark(): string {
		$value = $_COOKIE[ self::cookie() ] ?? ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		return is_string( $value ) && preg_match( '/^[0-9a-f]{64}$/', $value ) ? self::hash( $value ) : '';
	}

	/** Gives this browser a cookie when it has none. Returns its hash, or '' when none could be set. */
	public static function give_mark(): string {
		$known = self::mark();
		$value = '' !== $known ? (string) $_COOKIE[ self::cookie() ] : bin2hex( random_bytes( 32 ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotValidated, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		if ( headers_sent() ) {
			return $known;
		}
		foreach ( array_unique( [ COOKIEPATH ?: '/', SITECOOKIEPATH ?: '/' ] ) as $path ) {
			// No "samesite", like the login cookies of WordPress: a browser then sends both or neither.
			setcookie( self::cookie(), $value, [ 'expires' => time() + YEAR_IN_SECONDS, 'path' => $path, 'domain' => (string) COOKIE_DOMAIN, 'secure' => is_ssl(), 'httponly' => true ] );
		}
		$_COOKIE[ self::cookie() ] = $value;
		return self::hash( $value );
	}

	public static function cookie(): string {
		return self::COOKIE . substr( md5( COOKIEHASH ), 0, 10 );
	}

	/** Short name for the log, such as "Firefox on Windows". */
	public static function name( array $browser ): string {
		if ( '' === $browser['family'] && '' === $browser['system'] ) {
			return __( 'Unknown browser', 'alastor' );
		}
		/* translators: 1: browser, 2: operating system. */
		return '' !== $browser['family'] && '' !== $browser['system'] ? sprintf( __( '%1$s on %2$s', 'alastor' ), $browser['family'], $browser['system'] ) : $browser['family'] . $browser['system'];
	}

	private static function hash( string $value ): string {
		return substr( Crypto::hmac( $value, 'browser_mark' ), 0, 32 );
	}

	private static function header( string $name ): string {
		$value = $_SERVER[ $name ] ?? ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		return is_string( $value ) ? mb_scrub( substr( wp_unslash( $value ), 0, 500 ) ) : '';
	}
}
