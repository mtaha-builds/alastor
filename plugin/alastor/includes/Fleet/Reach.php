<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Http;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Looks whether the connected sites answer. Both sides have to agree: the hub
 * switches it on, and each site gives the right "reach". One failure can be
 * chance, so only the second one in a row counts and is told.
 */
final class Reach {

	/** Sites in one run, seconds for one page, and seconds after which a run begins no further look. */
	public const BATCH   = 20;
	public const TIMEOUT = 8;
	private const BYTES  = 2 * MB_IN_BYTES;
	private const RUN    = 100;

	public const KEEP_DAYS = 30;
	private const EVERY    = 15 * MINUTE_IN_SECONDS;

	/** Two failures closer together than this count as one, for instance after "Look now". */
	private const APART = 5 * MINUTE_IN_SECONDS;

	/** From this number on, sites that fail in the same run are told in one message. */
	private const MANY = 3;

	/** Answers that are about the caller and not about the page: a firewall, a password, a limit. */
	private const REFUSED = [ 401, 403, 405, 406, 407, 429, 451 ];

	public static function on(): bool {
		return Gate::on() && (bool) Settings::get( 'fleet.reach', false );
	}

	public static function allowed( array $site ): bool {
		return 'active' === $site['state'] && in_array( 'reach', explode( ',', $site['rights'] ), true );
	}

	/** Lists the hosts, for the requests and for the privacy screen. */
	public static function declare(): void {
		global $wpdb;
		foreach ( self::on() ? (array) $wpdb->get_col( 'SELECT url FROM ' . Sites::t() . ' WHERE ' . self::where() ) : [] as $url ) { // phpcs:ignore
			self::allow( $url );
		}
	}

	private static function where(): string {
		return "state = 'active' AND FIND_IN_SET('reach', rights) > 0";
	}

	private static function allow( string $url ): void {
		if ( ! Wire::local( $url ) ) {
			Http::allow(
				(string) wp_parse_url( $url, PHP_URL_HOST ),
				__( 'A site that is connected to this hub. The hub opens its home page to see whether it answers, because you and its owner allowed that.', 'alastor' ),
				'fleet',
				__( 'The network address of this server, and the name and version of ALASTOR. Nothing about you or your visitors.', 'alastor' )
			);
		}
	}

	/* ---------- Looking ---------- */

	/** Every 15 minutes: the sites that were not looked at for the longest time. */
	public static function run(): int {
		if ( ! self::on() ) {
			return 0;
		}
		return (int) Db::locked( 'fleet_reach', static function (): int {
			global $wpdb;
			// A site with one failure comes first, so that the second look does not wait in the queue of a large hub.
			$list = (array) $wpdb->get_col( $wpdb->prepare( 'SELECT id FROM ' . Sites::t() . ' WHERE ' . self::where() . ' AND reach_at < %d ORDER BY reach_fails = 1 DESC, reach_at, id LIMIT %d', time() - self::EVERY + 3 * MINUTE_IN_SECONDS, self::BATCH ) ); // phpcs:ignore
			$end  = time() + self::RUN;
			$n    = 0;
			$news = [ 'down' => [], 'back' => [] ];
			foreach ( $list as $id ) {
				if ( time() >= $end ) {
					break;
				}
				$site = Sites::get( (int) $id );
				if ( $site && self::allowed( $site ) ) {
					++$n;
					$what = self::one( $site );
					if ( $what ) {
						$news[ $what ][] = (int) $id;
					}
				}
			}
			self::tell( $news );
			return $n;
		}, 0, true );
	}

	/** One look, for the button. */
	public static function now( array $site ): array|\WP_Error {
		if ( ! self::on() || ! self::allowed( $site ) ) {
			return new \WP_Error( 'alastor_fleet_reach', __( 'This look is switched off on the hub, or the owner of the site does not allow it.', 'alastor' ), [ 'status' => 409 ] );
		}
		$done = Db::locked( 'fleet_reach', static function () use ( $site ): bool {
			$site = Sites::get( (int) $site['id'] );
			if ( ! $site || ! self::allowed( $site ) || $site['reach_at'] > time() - 20 ) {
				return false;
			}
			$what = self::one( $site );
			self::tell( $what ? [ $what => [ (int) $site['id'] ] ] : [] );
			return true;
		}, 2, true );
		return $done ? self::of( Sites::get( (int) $site['id'] ) ) : new \WP_Error( 'alastor_fleet_reach', __( 'The hub looked a moment ago. Try again in half a minute.', 'alastor' ), [ 'status' => 429 ] );
	}

	/** Looks at one site and stores the result. @return string "down" or "back" when the owner has to be told. */
	private static function one( array $site ): string {
		global $wpdb;
		$id   = (int) $site['id'];
		$last = (int) $site['reach_at'];
		// Written first: if the server stops this run in the middle, the next one does not begin with the same slow site again.
		Sites::update( $id, [ 'reach_at' => time() ] );
		$r    = self::look( $site['url'] );
		$site = Sites::get( $id );
		if ( ! $site || ! self::allowed( $site ) ) {
			if ( $site ) {
				self::forget( $site ); // The owner took the right back meanwhile.
			}
			return '';
		}
		$now  = time();
		$new  = [ 'reach_at' => $now, 'reach_state' => $r['state'], 'reach_why' => $r['why'], 'reach_code' => $r['code'] ];
		$tell = '';
		if ( 'down' === $r['state'] ) {
			// After a long pause of the hub an old failure says nothing about now.
			$fails = $last > $now - max( 2 * HOUR_IN_SECONDS, 3 * self::every() ) ? (int) $site['reach_fails'] : 0;
			$new  += [
				'reach_fails' => ! $fails || $now - $last >= self::APART ? min( 60000, $fails + 1 ) : $fails,
				'reach_down'  => $fails || $site['reach_told'] ? (int) $site['reach_down'] : $now,
			];
			$tell  = $new['reach_fails'] >= 2 && ! $site['reach_told'] ? 'down' : '';
			if ( $new['reach_fails'] < 2 && ! $site['reach_told'] ) {
				$new['reach_state'] = 'once';
			}
		} elseif ( 'up' === $r['state'] ) {
			$new += [ 'reach_ok' => $now, 'reach_fails' => 0 ];
			$tell = $site['reach_told'] ? 'back' : '';
			if ( ! $tell ) {
				$new['reach_down'] = 0;
			}
		} else {
			// Nobody knows. A site that was reported as down stays reported until it really answers.
			$new += [ 'reach_fails' => 0 ] + ( $site['reach_told'] && 'blocked' === $r['state'] ? [] : [ 'reach_down' => 0, 'reach_told' => 0 ] );
		}
		if ( $r['until'] ) {
			$new += self::certificate_seen( $site, $r );
		}
		Sites::update( $id, $new );
		if ( 'skipped' !== $r['state'] ) {
			$wpdb->insert( Sites::t( 'looks' ), [ 'site_id' => $id, 'at' => $now, 'state' => $r['state'], 'code' => $r['code'] ] );
		}
		return $tell;
	}

	/** Tells once that a certificate ends. "cert_told" is its end: several servers behind one name can show an old and a new one in turn. */
	private static function certificate_seen( array $site, array $r ): array {
		$new = [ 'cert_until' => $r['until'], 'cert_warn' => $r['warn'] ];
		if ( $r['warn'] <= time() && $r['until'] > $site['cert_told'] ) {
			$new['cert_told'] = $r['until'];
			Audit::log( 'fleet.certificate', $site['url'], 'info', [ 'until' => gmdate( 'c', $r['until'] ) ], 'warning' );
		}
		return $new;
	}

	/** Marks the sites as told only together with the message, so a stopped run loses no message. */
	private static function tell( array $news ): void {
		foreach ( array_filter( $news ) as $what => $ids ) {
			$sites = array_filter( array_map( [ Sites::class, 'get' ], $ids ) );
			foreach ( count( $sites ) >= self::MANY ? [ $sites ] : array_chunk( $sites, 1 ) as $group ) {
				$rows = array_map( static fn( $s ) => [ 'site' => $s['url'], 'since' => gmdate( 'c', (int) $s['reach_down'] ) ] + ( 'down' === $what ? [ 'reason' => self::why( $s['reach_why'], (int) $s['reach_code'] ) ] : [] ), array_values( $group ) );
				/* translators: 1: number of sites, 2: list of addresses. */
				$name = 1 === count( $rows ) ? $rows[0]['site'] : sprintf( __( '%1$d sites: %2$s', 'alastor' ), count( $rows ), implode( ', ', array_column( $rows, 'site' ) ) );
				foreach ( $group as $s ) {
					Sites::update( (int) $s['id'], 'down' === $what ? [ 'reach_told' => 1 ] : [ 'reach_told' => 0, 'reach_down' => 0 ] );
				}
				Audit::log( 'down' === $what ? 'fleet.unreachable' : 'fleet.back', $name, 'down' === $what ? 'failed' : 'success', 1 === count( $rows ) ? array_diff_key( $rows[0], [ 'site' => 1 ] ) : [ 'sites' => array_slice( $rows, 0, 40 ) ], 'down' === $what ? 'critical' : 'notice' );
			}
		}
	}

	/**
	 * Opens the page and says what came back. The page itself is not kept.
	 *
	 * @return array{state:string,why:string,code:int,until:int,warn:int} State: up, down, blocked (the server answers, but not to the hub), skipped.
	 */
	public static function look( string $url ): array {
		$out = [ 'state' => 'skipped', 'why' => '', 'code' => 0, 'until' => 0, 'warn' => 0 ];
		if ( Wire::local( $url ) ) {
			if ( ! Wire::local( home_url() ) ) {
				return [ 'why' => 'private' ] + $out;
			}
			// Test sites on the same computer, as in Wire::send(). A redirect is an answer, but it is not followed: it could lead into the network.
			$got = wp_remote_get( $url, [ 'timeout' => self::TIMEOUT, 'redirection' => 0, 'limit_response_size' => self::BYTES ] );
			return ( is_wp_error( $got ) ? self::read( $got ) : self::status( (int) wp_remote_retrieve_response_code( $got ) ) ) + $out;
		}
		$p = wp_parse_url( $url );
		if ( 'https' !== strtolower( (string) ( $p['scheme'] ?? '' ) ) ) {
			return [ 'why' => 'plain' ] + $out;
		}
		self::allow( $url );
		if ( ( $p['port'] ?? 443 ) !== 443 || isset( $p['user'] ) || ! in_array( strtolower( (string) ( $p['host'] ?? '' ) ), array_column( Http::hosts(), 'host' ), true ) ) {
			return [ 'why' => 'address' ] + $out;
		}
		// The certificate comes from the same connection, so no second one is needed.
		$line = null;
		$keep = static function ( $handle ) use ( &$line ): void {
			$line = $handle;
			curl_setopt( $handle, CURLOPT_CERTINFO, true ); // phpcs:ignore
			// WordPress cuts a long answer, but goes on loading it. This ends the connection.
			curl_setopt( $handle, CURLOPT_NOPROGRESS, false ); // phpcs:ignore
			curl_setopt( $handle, CURLOPT_PROGRESSFUNCTION, static fn( $h, $all, $done ) => $done > self::BYTES ? 1 : 0 ); // phpcs:ignore
		};
		add_action( 'http_api_curl', $keep, 1 );
		try {
			$got = Http::get( $url, [ 'timeout' => self::TIMEOUT, 'max_bytes' => self::BYTES, 'same_host' => true ] );
		} finally {
			remove_action( 'http_api_curl', $keep, 1 );
		}
		$cert = $line ? (array) curl_getinfo( $line, CURLINFO_CERTINFO ) : []; // phpcs:ignore
		return self::read( $got, $line ? (int) curl_getinfo( $line, CURLINFO_RESPONSE_CODE ) : 0 ) + self::certificate( (string) ( $cert[0]['Cert'] ?? '' ) ) + $out; // phpcs:ignore
	}

	/** @internal Public for the tests. */
	public static function read( array|\WP_Error $got, int $code = 0 ): array {
		if ( ! is_wp_error( $got ) ) {
			return self::status( (int) $got['status'] );
		}
		$curl = preg_match( '/cURL error (\d+)/', $got->get_error_message(), $m ) ? (int) $m[1] : 0;
		if ( 42 === $curl && $code ) {
			return self::status( $code ); // look() ended it, because the answer was long enough.
		}
		$is = static fn( string $state, string $why, int $code = 0 ) => [ 'state' => $state, 'why' => $why, 'code' => $code ];
		return match ( $got->get_error_code() ) {
			'alastor_http_status'                  => self::status( (int) ( ( (array) $got->get_error_data() )['http_status'] ?? 0 ) ),
			'alastor_http_size'                    => self::status( $code ?: 200 ), // An answer, only a long one.
			'alastor_http_away', 'alastor_http_url'  => $is( 'up', 'away' ), // look() checked the first address, so this one came from a redirect.
			'alastor_http_redirects'               => $is( 'blocked', 'loop' ),
			'alastor_http_private'                 => $is( 'skipped', 'private' ),
			'alastor_http_dns'                     => $is( 'down', 'dns' ),
			'http_request_not_executed'          => $is( 'skipped', 'off' ),
			default                              => $is( 'down', match ( $curl ) {
				6       => 'dns',
				28      => 'time',
				51, 60  => 'cert',
				default => 'connect',
			} ),
		};
	}

	private static function status( int $code ): array {
		return match ( true ) {
			$code >= 200 && $code < 400               => [ 'state' => 'up', 'why' => '', 'code' => $code ],
			in_array( $code, self::REFUSED, true )    => [ 'state' => 'blocked', 'why' => 'refused', 'code' => $code ],
			default                                   => [ 'state' => 'down', 'why' => 'http', 'code' => $code ],
		};
	}

	/** @internal Public for the tests. End of the certificate, and the time from which a renewal is overdue. */
	public static function certificate( string $pem ): array {
		$c     = '' !== $pem && function_exists( 'openssl_x509_parse' ) ? openssl_x509_parse( $pem ) : false;
		$until = (int) ( $c['validTo_time_t'] ?? 0 );
		// 14 days, but less for certificates that are made for a few days only.
		return $until ? [ 'until' => $until, 'warn' => $until - min( 14 * DAY_IN_SECONDS, intdiv( max( 0, $until - (int) $c['validFrom_time_t'] ), 4 ) ) ] : [];
	}

	/** The reason in words. */
	public static function why( string $why, int $code = 0 ): string {
		return match ( $why ) {
			/* translators: %d: HTTP status code. */
			'http'    => sprintf( __( 'The server sent an error with status %d instead of the page.', 'alastor' ), $code ),
			/* translators: %d: number of seconds. */
			'time'    => sprintf( __( 'No answer within %d seconds.', 'alastor' ), self::TIMEOUT ),
			'dns'     => __( 'The name of the site was not found.', 'alastor' ),
			'cert'    => __( 'The certificate is not valid, so browsers warn visitors.', 'alastor' ),
			'connect' => __( 'The server did not take the connection.', 'alastor' ),
			/* translators: %d: HTTP status code. */
			'refused' => sprintf( __( 'The server refused the hub with status %d. A firewall or a password may be the reason. Visitors may still get the page.', 'alastor' ), $code ),
			'loop'    => __( 'The page sent the hub on too often, so the hub cannot tell whether visitors get it.', 'alastor' ),
			'away'    => __( 'The page sends visitors on to another address. The hub does not open that one.', 'alastor' ),
			'plain'   => __( 'The site has no https address. The hub opens only https addresses.', 'alastor' ),
			'private' => __( 'The site has a private address. The hub does not open those.', 'alastor' ),
			'address' => __( 'The hub opens only a normal name on the standard https port.', 'alastor' ),
			'off'     => __( 'The settings of this WordPress do not allow requests to other servers (WP_HTTP_BLOCK_EXTERNAL).', 'alastor' ),
			default   => '',
		};
	}

	/* ---------- For the screens ---------- */

	/** Seconds between two looks at the same site. It grows with the number of sites. */
	public static function every(): int {
		global $wpdb;
		return self::EVERY * max( 1, (int) ceil( (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Sites::t() . ' WHERE ' . self::where() ) / self::BATCH ) ); // phpcs:ignore
	}

	/** After three missed rounds the last result says nothing about now. */
	private static function stale( array $site, int $every ): bool {
		return $site['reach_at'] < time() - max( HOUR_IN_SECONDS, 3 * $every );
	}

	/** Reasons for the state of a site. */
	public static function judge( array $site, callable $add, callable $ago ): void {
		static $every = [ 0, 0 ]; // One question for a whole list.
		if ( ! self::allowed( $site ) || ! $site['reach_at'] || ! self::on() ) {
			return;
		}
		if ( $every[0] !== time() ) {
			$every = [ time(), self::every() ];
		}
		if ( 'down' === $site['reach_state'] && ! self::stale( $site, $every[1] ) ) {
			/* translators: 1: time span, 2: reason, a full sentence. */
			$add( 'down', 'problem', sprintf( __( 'The site has not answered the hub for %1$s. %2$s', 'alastor' ), $ago( (int) $site['reach_down'] ), self::why( $site['reach_why'], (int) $site['reach_code'] ) ) );
		}
		if ( $site['cert_until'] && $site['cert_until'] <= time() ) {
			$add( 'certificate', 'attention', __( 'The certificate that the hub saw last has ended. The hub has not seen a new one.', 'alastor' ) );
		} elseif ( $site['cert_until'] && $site['cert_warn'] <= time() ) {
			$days = (int) floor( ( $site['cert_until'] - time() ) / DAY_IN_SECONDS );
			/* translators: %d: number of days. */
			$add( 'certificate', 'attention', sprintf( _n( 'The certificate of the site ends in %d day', 'The certificate of the site ends in %d days', $days, 'alastor' ), $days ) );
		}
	}

	/** Everything about one site. */
	public static function of( array $site, int $days = self::KEEP_DAYS ): array {
		global $wpdb;
		$every = self::every();
		$rows  = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT at, state FROM ' . Sites::t( 'looks' ) . ' WHERE site_id = %d AND at >= %d ORDER BY at, id', $site['id'], time() - $days * DAY_IN_SECONDS ), ARRAY_A ); // phpcs:ignore
		$n     = array_count_values( array_column( $rows, 'state' ) ) + [ 'up' => 0, 'down' => 0, 'blocked' => 0 ];
		$gone  = [];
		$run   = [];
		foreach ( [ ...$rows, null ] as $r ) {
			if ( $r && 'down' === $r['state'] ) {
				$run[] = (int) $r['at'];
				continue;
			}
			if ( count( $run ) > 1 ) {
				$gone[] = [ 'from' => $run[0], 'to' => $r ? (int) $r['at'] : 0, 'looks' => count( $run ) ];
			}
			$run = [];
		}
		return [
			'on'      => self::on(),
			'allowed' => self::allowed( $site ),
			'state'   => $site['reach_state'],
			'why'     => self::why( $site['reach_why'], (int) $site['reach_code'] ),
			'at'      => (int) $site['reach_at'],
			'ok_at'   => (int) $site['reach_ok'],
			'down_at' => (int) $site['reach_down'],
			'stale'   => $site['reach_at'] && self::stale( $site, $every ),
			'until'   => (int) $site['cert_until'],
			'minutes' => intdiv( $every, MINUTE_IN_SECONDS ),
			'looks'   => count( $rows ),
			'up'      => $n['up'],
			'failed'  => $n['down'],
			'blocked' => $n['blocked'],
			'outages' => array_slice( array_reverse( $gone ), 0, 20 ),
		];
	}

	/** For the list of sites: is the hub itself able to look? */
	public static function summary(): array {
		global $wpdb;
		if ( ! self::on() ) {
			return [ 'on' => false ];
		}
		$r = (array) $wpdb->get_row( 'SELECT COUNT(*) AS n, MAX(reach_at) AS last, SUM(reach_at > 0) AS seen, SUM(reach_state = \'down\') AS down FROM ' . Sites::t() . ' WHERE ' . self::where(), ARRAY_A ); // phpcs:ignore
		return [
			'on'    => true,
			'sites' => (int) $r['n'],
			'last'  => (int) $r['last'],
			'late'  => $r['last'] && $r['last'] < time() - HOUR_IN_SECONDS,
			'none'  => $r['seen'] > 1 && $r['seen'] === $r['down'], // More likely the hub or a shared server than each site by itself.
		];
	}

	/** The owner of the site took the right back or left: nothing about its answers is kept. */
	public static function forget( array $site ): void {
		global $wpdb;
		self::forget_host( $site );
		$wpdb->delete( Sites::t( 'looks' ), [ 'site_id' => $site['id'] ] );
		Sites::update( (int) $site['id'], [ 'reach_at' => 0, 'reach_ok' => 0, 'reach_down' => 0, 'reach_fails' => 0, 'reach_told' => 0, 'reach_state' => '', 'reach_why' => '', 'reach_code' => 0, 'cert_until' => 0, 'cert_warn' => 0, 'cert_told' => 0 ] );
	}

	/** The privacy screen has a list of contacts. A site that is gone leaves it, too. */
	public static function forget_host( array $site ): void {
		if ( $site['reach_at'] ) {
			Http::forget( strtolower( (string) wp_parse_url( $site['url'], PHP_URL_HOST ) ) );
		}
	}

	public static function tidy(): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Sites::t( 'looks' ) . ' WHERE at < %d LIMIT 20000', time() - self::KEEP_DAYS * DAY_IN_SECONDS ) ); // phpcs:ignore
		// The last result goes too, for instance when the hub has stopped looking.
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( 'SELECT id, url, reach_at FROM ' . Sites::t() . ' WHERE reach_at > 0 AND reach_at < %d', time() - self::KEEP_DAYS * DAY_IN_SECONDS ), ARRAY_A ) as $site ) { // phpcs:ignore
			self::forget( $site );
		}
	}
}
