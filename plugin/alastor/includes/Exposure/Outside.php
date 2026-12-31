<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Exposure;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Hardening\Fixes;
use Alastor\Hardening\Probe;
use Alastor\Hardening\Runtime;

defined( 'ABSPATH' ) || exit;

/**
 * Certificate, response headers, mail records, and the page as a search
 * engine sees it. All of it about this site only.
 */
final class Outside {

	private const BOT = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';

	/** @return array{state:string,text:string,until:?int,issuer:string,names:string[]} */
	public static function certificate(): array {
		$u   = wp_parse_url( home_url() );
		$out = [ 'state' => 'unknown', 'text' => '', 'until' => null, 'issuer' => '', 'names' => [] ];
		if ( 'https' !== ( $u['scheme'] ?? '' ) ) {
			$out['state'] = Fixes::local() ? 'info' : 'problem';
			$out['text']  = __( 'This site does not use HTTPS, so there is no certificate to check.', 'alastor' );
			return $out;
		}
		$host = $u['host'];
		$open = static function ( bool $verify ) use ( $host, $u ) {
			$ctx = stream_context_create( [ 'ssl' => [ 'capture_peer_cert' => true, 'verify_peer' => $verify, 'verify_peer_name' => $verify, 'peer_name' => $host, 'SNI_enabled' => true, 'cafile' => ABSPATH . WPINC . '/certificates/ca-bundle.crt' ] ] );
			$s   = @stream_socket_client( 'ssl://' . $host . ':' . ( $u['port'] ?? 443 ), $no, $text, 8, STREAM_CLIENT_CONNECT, $ctx ); // phpcs:ignore
			if ( ! $s ) {
				return null;
			}
			$cert = stream_context_get_params( $s )['options']['ssl']['peer_certificate'] ?? null;
			fclose( $s );
			return $cert ? openssl_x509_parse( $cert ) : null;
		};
		$valid = $open( true );
		$cert  = $valid ?: $open( false );
		if ( ! $cert ) {
			$out['text'] = __( 'The server could not open an encrypted connection to this site. A firewall or proxy may be in between.', 'alastor' );
			return $out;
		}
		$out['until']  = (int) $cert['validTo_time_t'];
		$out['issuer'] = sanitize_text_field( (string) ( $cert['issuer']['O'] ?? $cert['issuer']['CN'] ?? '' ) );
		$out['names']  = array_slice( array_map( static fn( $n ) => trim( str_replace( 'DNS:', '', $n ) ), explode( ',', (string) ( $cert['extensions']['subjectAltName'] ?? '' ) ) ), 0, 20 );
		$days          = (int) floor( ( $out['until'] - time() ) / DAY_IN_SECONDS );
		if ( $days < 0 ) {
			return [ 'state' => 'problem', 'text' => __( 'The certificate has expired. Browsers warn visitors.', 'alastor' ) ] + $out;
		}
		if ( ! $valid ) {
			return [ 'state' => 'problem', 'text' => __( 'The certificate does not fit this address or comes from an issuer this server does not know.', 'alastor' ) ] + $out;
		}
		/* translators: %d: number of days. */
		return [ 'state' => $days < 14 ? 'attention' : 'ok', 'text' => sprintf( _n( 'Valid for %d more day.', 'Valid for %d more days.', $days, 'alastor' ), $days ) ] + $out;
	}

	/** @return array<array{name:string,value:string,state:string}> */
	public static function headers(): array {
		$r = Probe::get( home_url( '/' ), [ 'max' => 2048 ] );
		if ( 0 === $r['status'] ) {
			return [];
		}
		$out = [];
		foreach ( Runtime::headers() as $id => [ $name ] ) {
			$v     = $r['headers'][ strtolower( $name ) ] ?? '';
			$out[] = [ 'name' => $name, 'value' => mb_substr( $v, 0, 300 ), 'check' => $id, 'state' => '' !== $v ? 'ok' : ( 'header_hsts' === $id && ! str_starts_with( home_url(), 'https' ) ? 'info' : 'attention' ) ];
		}
		foreach ( [ 'Content-Security-Policy', 'Content-Security-Policy-Report-Only', 'Server', 'X-Powered-By' ] as $name ) {
			$v     = $r['headers'][ strtolower( $name ) ] ?? '';
			$tells = in_array( $name, [ 'Server', 'X-Powered-By' ], true ) && preg_match( '/\d+\.\d+/', $v );
			$out[] = [ 'name' => $name, 'value' => mb_substr( $v, 0, 300 ), 'check' => 'X-Powered-By' === $name ? 'powered_by' : '', 'state' => $tells ? 'attention' : 'info' ];
		}
		return $out;
	}

	/** SPF and DMARC of the mail domain. @return array{domain:string,local:bool,rows:array} */
	public static function mail(): array {
		$host = (string) preg_replace( '/^www\./', '', strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) );
		$out  = [ 'domain' => $host, 'local' => Fixes::local(), 'rows' => [] ];
		if ( $out['local'] || ! function_exists( 'dns_get_record' ) ) {
			return $out;
		}
		$spf   = self::txt( $host, 'v=spf1' );
		$dmarc = self::txt( '_dmarc.' . $host, 'v=DMARC1' );
		// A subdomain without its own rule follows its parent domain.
		$up = $host;
		while ( [] === $dmarc && substr_count( $up, '.' ) > 1 ) {
			$up    = substr( $up, strpos( $up, '.' ) + 1 );
			$dmarc = self::txt( '_dmarc.' . $up, 'v=DMARC1' );
		}
		$out['rows'][] = [ 'id' => 'spf', 'name' => 'SPF', 'value' => implode( "\n", $spf ?? [] ) ] + self::spf( $spf );
		$out['rows'][] = [ 'id' => 'dmarc', 'name' => 'DMARC', 'value' => implode( "\n", $dmarc ?? [] ) ] + self::dmarc( $dmarc );
		return $out;
	}

	/** Null means that DNS did not answer. */
	public static function spf( ?array $r ): array {
		return match ( true ) {
			null === $r                             => [ 'state' => 'unknown', 'text' => __( 'DNS did not answer.', 'alastor' ) ],
			[] === $r                               => [ 'state' => 'attention', 'text' => __( 'There is no SPF record. Others can send mail in the name of this domain more easily. If the domain sends no mail, publish "v=spf1 -all".', 'alastor' ) ],
			count( $r ) > 1                         => [ 'state' => 'problem', 'text' => __( 'There is more than one SPF record. Mail servers then ignore all of them. Merge them into one.', 'alastor' ) ],
			(bool) preg_match( '/[+\s]all\b/i', $r[0] ) && ! preg_match( '/[-~?]all\b/i', $r[0] ) => [ 'state' => 'problem', 'text' => __( 'The record ends in "+all" and so allows every server in the world.', 'alastor' ) ],
			(bool) preg_match( '/[-~]all\b|redirect=/i', $r[0] ) => [ 'state' => 'ok', 'text' => __( 'The record names the servers that may send mail.', 'alastor' ) ],
			default                                 => [ 'state' => 'attention', 'text' => __( 'The record does not say what to do with other servers. End it with "~all" or "-all".', 'alastor' ) ],
		};
	}

	public static function dmarc( ?array $r ): array {
		$p = $r && preg_match( '/\bp\s*=\s*(\w+)/i', $r[0], $m ) ? strtolower( $m[1] ) : '';
		return match ( true ) {
			null === $r     => [ 'state' => 'unknown', 'text' => __( 'DNS did not answer.', 'alastor' ) ],
			[] === $r       => [ 'state' => 'attention', 'text' => __( 'There is no DMARC record. Receivers do not know what to do with forged mail. Start with "v=DMARC1; p=none; rua=mailto:you@example.com" and read the reports.', 'alastor' ) ],
			count( $r ) > 1 => [ 'state' => 'problem', 'text' => __( 'There is more than one DMARC record, so none of them counts.', 'alastor' ) ],
			'none' === $p   => [ 'state' => 'info', 'text' => __( 'The record only asks for reports. Forged mail is still delivered. Move to "quarantine" when the reports look right.', 'alastor' ) ],
			in_array( $p, [ 'quarantine', 'reject' ], true ) => [ 'state' => 'ok', 'text' => __( 'Forged mail is held back or refused.', 'alastor' ) ],
			default         => [ 'state' => 'problem', 'text' => __( 'The record has no valid policy (p=).', 'alastor' ) ],
		};
	}

	/** The same page as a visitor, from a search result, and as a search engine. */
	public static function cloak( string $url ): array {
		$views = [];
		foreach ( [ 'visitor' => [], 'search' => [ 'referrer' => 'https://www.google.com/' ], 'bot' => [ 'agent' => self::BOT ] ] as $id => $o ) {
			$views[ $id ] = self::view( Probe::get( $url, $o + [ 'max' => 600000, 'timeout' => 10 ] ) );
		}
		return [ 'url' => $url, 'views' => $views, 'notes' => self::compare( $views ) ];
	}

	public static function view( array $r ): array {
		$body = $r['body'];
		$own  = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		$out  = [];
		if ( preg_match_all( '~<a\s[^>]*href\s*=\s*["\']?(https?:)?//([a-z0-9.-]+)~i', $body, $m ) ) {
			$out = array_values( array_unique( array_diff( array_map( 'strtolower', $m[2] ), [ $own ] ) ) );
		}
		$scripts = preg_match_all( '~<script\s[^>]*src\s*=\s*["\']?(?:https?:)?//([a-z0-9.-]+)~i', $body, $s ) ? array_values( array_unique( array_diff( array_map( 'strtolower', $s[1] ), [ $own ] ) ) ) : [];
		$plain   = trim( (string) preg_replace( '/\s+/u', ' ', wp_strip_all_tags( (string) preg_replace( '~<(script|style|noscript)\b.*?</\1>~is', ' ', $body ) ) ) );
		return [ 'status' => $r['status'], 'location' => (string) ( $r['headers']['location'] ?? '' ), 'title' => preg_match( '~<title[^>]*>(.*?)</title>~is', $body, $t ) ? mb_substr( trim( html_entity_decode( $t[1], ENT_QUOTES | ENT_HTML5 ) ), 0, 200 ) : '', 'words' => $plain ? count( explode( ' ', $plain ) ) : 0, 'links' => array_slice( $out, 0, 60 ), 'scripts' => array_slice( $scripts, 0, 60 ) ];
	}

	/** Differences that matter. An empty list means the three answers agree. */
	public static function compare( array $v ): array {
		$notes = [];
		$base  = $v['visitor'];
		if ( ! $base['status'] ) {
			return [];
		}
		foreach ( [ 'search' => __( 'Visitors from a search result', 'alastor' ), 'bot' => __( 'Search engines', 'alastor' ) ] as $id => $who ) {
			$x = $v[ $id ];
			if ( ! $x['status'] ) {
				/* translators: %s: who asked. */
				$notes[] = [ 'level' => 'attention', 'text' => sprintf( __( '%s: the site did not answer.', 'alastor' ), $who ) ];
				continue;
			}
			if ( $x['status'] !== $base['status'] || $x['location'] !== $base['location'] ) {
				$away = $x['location'] && ! Probe::own( \WP_Http::make_absolute_url( $x['location'], home_url( '/' ) ) );
				/* translators: 1: who, 2: status, 3: address, 4: status for visitors. */
				$notes[] = [ 'level' => $away ? 'problem' : 'attention', 'text' => sprintf( __( '%1$s get status %2$d %3$s, other visitors get %4$d.', 'alastor' ), $who, $x['status'], $x['location'], $base['status'] ) ];
				continue;
			}
			if ( $x['title'] !== $base['title'] ) {
				/* translators: 1: who, 2: page title. */
				$notes[] = [ 'level' => 'problem', 'text' => sprintf( __( '%1$s see another title: %2$s', 'alastor' ), $who, $x['title'] ) ];
			}
			foreach ( [ 'links' => __( 'links to', 'alastor' ), 'scripts' => __( 'scripts from', 'alastor' ) ] as $k => $word ) {
				$more = array_diff( $x[ $k ], $base[ $k ] );
				if ( $more ) {
					/* translators: 1: who, 2: "links to" or "scripts from", 3: list of domains. */
					$notes[] = [ 'level' => 'problem', 'text' => sprintf( __( '%1$s also get %2$s: %3$s', 'alastor' ), $who, $word, implode( ', ', array_slice( $more, 0, 12 ) ) ) ];
				}
			}
			if ( $base['words'] > 20 && ( $x['words'] > $base['words'] * 1.5 + 50 || $x['words'] < $base['words'] * 0.5 ) ) {
				/* translators: 1: who, 2 and 3: number of words. */
				$notes[] = [ 'level' => 'attention', 'text' => sprintf( __( '%1$s get %2$d words of text, other visitors %3$d.', 'alastor' ), $who, $x['words'], $base['words'] ) ];
			}
		}
		return $notes;
	}

	/** @return string[]|null */
	private static function txt( string $name, string $start ): ?array {
		$rows = @dns_get_record( $name, DNS_TXT ); // phpcs:ignore
		if ( false === $rows ) {
			return null;
		}
		return array_values( array_filter( array_map( static fn( $r ) => (string) ( $r['txt'] ?? '' ), $rows ), static fn( $t ) => 0 === stripos( ltrim( $t ), $start ) ) );
	}
}
