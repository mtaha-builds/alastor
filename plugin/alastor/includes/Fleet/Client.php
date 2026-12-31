<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Cron;
use Alastor\Core\Crypto;

defined( 'ABSPATH' ) || exit;

/**
 * This site as a member of a hub: connect, report, do the tasks that are allowed, leave.
 */
final class Client {

	private const LINK = 'alastor_fleet_link';
	private const LOG  = 'alastor_fleet_log';
	private const SEEN = 'alastor_fleet_seen';

	/** The stored connection, or null. The key in it is encrypted. */
	public static function link(): ?array {
		$l = get_option( self::LINK );
		return is_array( $l ) && isset( $l['uid'], $l['secret'], $l['rest'], $l['hub_key'] ) ? $l : null;
	}

	/**
	 * The connection as the database has it now. A report takes a while, and the owner
	 * can take a right back or disconnect in another request meanwhile. WordPress keeps
	 * options in memory for a whole request, so that memory has to go first.
	 */
	public static function fresh(): ?array {
		wp_cache_delete( self::LINK, 'options' );
		wp_cache_delete( 'alloptions', 'options' );
		return self::link();
	}

	/** Is it still the connection that this work began with? */
	private static function still( string $uid ): bool {
		return ( self::fresh()['uid'] ?? '' ) === $uid;
	}

	/** What the screen may know. */
	public static function visible(): ?array {
		$l = self::link();
		if ( ! $l ) {
			return null;
		}
		$l  += (array) get_option( self::SEEN, [] );
		$own = self::keys( $l );
		return [
			'hub'       => $l['name'],
			'host'      => (string) wp_parse_url( $l['rest'], PHP_URL_HOST ),
			'hub_key'   => Sign::short( $l['hub_key'] ),
			'site_key'  => Sign::short( $l['public'] ),
			'rights'    => $l['rights'],
			'paired_at' => $l['paired_at'],
			'last_at'   => $l['last_at'] ?? 0,
			'last_ok'   => $l['last_ok'] ?? 0,
			'error'     => null === $own ? __( 'The key of this connection cannot be read, because the salts in wp-config.php were changed. Disconnect and connect again.', 'alastor' ) : ( self::moved( $l ) ? self::moved_text() : ( $l['error'] ?? '' ) ),
			'log'       => array_slice( (array) get_option( self::LOG, [] ), 0, 50 ),
		];
	}

	/** Changes the connection itself. Only the owner and new salts do that, never a report. */
	private static function save( array $change ): void {
		$l = self::fresh();
		if ( $l ) {
			update_option( self::LINK, $change + $l, true );
		}
	}

	/** How the last contact went. Kept apart from the connection, so that a report never writes old rights back. */
	private static function note( string $uid, string $error = '' ): void {
		if ( self::still( $uid ) ) {
			update_option( self::SEEN, [ 'last_at' => time(), 'error' => $error ] + ( '' === $error ? [ 'last_ok' => time() ] : [] ) + (array) get_option( self::SEEN, [] ), true );
		}
	}

	private static function keys( array $l ): ?string {
		return Crypto::decrypt( (string) $l['secret'] );
	}

	/** A copy of the site, for instance for testing, must not report as if it were the original. */
	private static function moved( array $l ): bool {
		return untrailingslashit( home_url() ) !== $l['home'];
	}

	private static function moved_text(): string {
		return __( 'The address of this site has changed since it was connected, so it does not report. If this is a copy, disconnect it here. If the site moved, connect it again with a new code.', 'alastor' );
	}

	/** Connects this site. Nothing is stored before the hub has proved that it owns the key in the code. */
	public static function pair( string $code, array $rights ): array|\WP_Error {
		if ( self::link() ) {
			return new \WP_Error( 'alastor_fleet_linked', __( 'This site is connected to a hub already. Disconnect it first.', 'alastor' ), [ 'status' => 409 ] );
		}
		$c = Code::read( $code );
		if ( is_wp_error( $c ) ) {
			return $c;
		}
		$rights = Rights::clean( $rights );
		$own    = Sign::pair();
		$route  = Wire::NS . 'pair';
		$body   = Sign::pack( [ 'key' => $own['public'], 'hub' => $c['key'], 'url' => home_url( '/' ), 'rights' => $rights, 'status' => Status::collect() ] );
		$head   = Sign::headers( $own['secret'], $c['id'], 'POST', $route, $body );
		$head['X-Alastor-Proof'] = hash_hmac( 'sha256', $head['X-Alastor-Signature'], $c['secret'] );
		$got    = Wire::send( $c['rest'], $route, $body, $head );
		if ( is_wp_error( $got ) ) {
			Audit::log( 'fleet.connected', $c['name'], 'failed', [ 'reason' => $got->get_error_message() ], 'warning' );
			return $got;
		}
		$answer = Sign::open_answer( $c['key'], $c['id'], $head['X-Alastor-Nonce'], $got['json'] );
		if ( ! $answer || 'active' !== ( $answer['state'] ?? '' ) ) {
			return new \WP_Error( 'alastor_fleet_answer', __( 'The answer does not carry the signature of the hub, so this site was not connected. Something between the two servers may have changed it.', 'alastor' ), [ 'status' => 502 ] );
		}
		update_option( self::LINK, [
			'uid'       => $c['id'],
			'name'      => $c['name'],
			'rest'      => $c['rest'],
			'hub_key'   => $c['key'],
			'secret'    => Crypto::encrypt( $own['secret'] ),
			'public'    => $own['public'],
			'home'      => untrailingslashit( home_url() ),
			'rights'    => $rights,
			'paired_at' => time(),
		], true );
		update_option( self::SEEN, [ 'last_at' => time(), 'last_ok' => time(), 'error' => '' ], true );
		delete_option( self::LOG );
		Cron::schedule();
		Audit::log( 'fleet.connected', $c['name'], 'success', [ 'hub' => wp_parse_url( $c['rest'], PHP_URL_HOST ), 'rights' => $rights ], 'notice' );
		if ( in_array( 'files', $rights, true ) ) {
			\Alastor\Core\Jobs::dispatch( RecordJob::TYPE, [], 'fleet' );
		}
		return [ 'ok' => true, 'message' => __( 'This site is connected.', 'alastor' ), 'link' => self::visible() ];
	}

	public static function set_rights( array $rights ): array|\WP_Error {
		$l = self::fresh();
		if ( ! $l ) {
			return self::none();
		}
		$new = Rights::clean( $rights );
		self::save( [ 'rights' => $new ] );
		Audit::log( 'fleet.rights', $l['name'], 'success', [ 'from' => $l['rights'], 'to' => $new ], 'notice' );
		Cron::schedule();
		self::contact(); // So that the hub knows at once. The new list already counts here.
		return [ 'link' => self::visible() ];
	}

	/** One signed question to the hub and its checked answer. */
	public static function ask( string $what, array $data ): array|\WP_Error {
		$l = self::fresh();
		if ( ! $l ) {
			return self::none();
		}
		$secret = self::keys( $l );
		if ( null === $secret || self::moved( $l ) ) {
			return new \WP_Error( 'alastor_fleet_stopped', self::visible()['error'], [ 'status' => 409 ] );
		}
		$route = Wire::NS . $what;
		$body  = Sign::pack( $data );
		$head  = Sign::headers( $secret, $l['uid'], 'POST', $route, $body );
		$got   = Wire::send( $l['rest'], $route, $body, $head );
		if ( is_wp_error( $got ) ) {
			self::note( $l['uid'], $got->get_error_message() );
			return $got;
		}
		$answer = Sign::open_answer( $l['hub_key'], $l['uid'], $head['X-Alastor-Nonce'], $got['json'] );
		if ( ! $answer ) {
			$bad = new \WP_Error( 'alastor_fleet_answer', __( 'The answer does not carry the signature of the hub, so it was ignored.', 'alastor' ), [ 'status' => 502 ] );
			self::note( $l['uid'], $bad->get_error_message() );
			return $bad;
		}
		if ( 'ended' === ( $answer['state'] ?? '' ) ) {
			if ( self::still( $l['uid'] ) ) {
				self::forget( 'hub' );
			}
			return new \WP_Error( 'alastor_fleet_ended', __( 'The hub has ended the connection. This site no longer reports.', 'alastor' ), [ 'status' => 410 ] );
		}
		self::note( $l['uid'] );
		return $answer;
	}

	/** Reports the state, does the tasks that came back and reports their results. */
	public static function contact(): array|\WP_Error {
		global $wpdb;
		$uid = self::fresh()['uid'] ?? '';
		if ( '' === $uid ) {
			return self::none();
		}
		$lock = 'alastor_fleet_' . md5( DB_NAME . $wpdb->prefix );
		if ( '1' !== (string) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 0)', $lock ) ) ) {
			return new \WP_Error( 'alastor_fleet_busy', __( 'A report is being sent right now.', 'alastor' ), [ 'status' => 409 ] );
		}
		try {
			$did = 0;
			for ( $round = 0; $round < 4; $round++ ) {
				if ( ! self::still( $uid ) ) {
					return self::none();
				}
				$log    = array_values( array_filter( (array) get_option( self::LOG, [] ), 'is_array' ) );
				$waits  = array_values( array_filter( $log, static fn( $r ) => empty( $r['told'] ) ) );
				$answer = self::ask( 'contact', [
					'status'  => Status::collect(),
					'rights'  => self::link()['rights'],
					'results' => array_map( static fn( $r ) => [ 'id' => $r['id'], 'state' => $r['state'], 'message' => $r['message'] ], $waits ),
				] );
				if ( is_wp_error( $answer ) ) {
					return $answer;
				}
				if ( ! self::still( $uid ) ) {
					return self::none(); // Disconnected while the answer was on its way.
				}
				$known = [];
				foreach ( $log as $k => $r ) {
					$log[ $k ]['told'] = true;
					$known[ $r['id'] ] = $k;
				}
				$again = false;
				foreach ( array_slice( array_filter( (array) ( $answer['tasks'] ?? [] ), 'is_array' ), 0, 10 ) as $t ) {
					if ( ! is_int( $t['id'] ?? null ) || ! is_string( $t['kind'] ?? null ) ) {
						continue;
					}
					$again = true;
					if ( isset( $known[ $t['id'] ] ) ) {
						$log[ $known[ $t['id'] ] ]['told'] = false; // Done already; only the result got lost.
						continue;
					}
					// The rights are read again for each task: the owner may have changed them a moment ago.
					$now = self::fresh();
					if ( ( $now['uid'] ?? '' ) !== $uid ) {
						return self::none();
					}
					$done = Tasks::run( $t['kind'], (array) ( $t['args'] ?? [] ), $now['rights'] );
					if ( ! self::still( $uid ) ) {
						return self::none();
					}
					array_unshift( $log, [ 'id' => $t['id'], 'kind' => sanitize_key( $t['kind'] ), 'what' => mb_substr( sanitize_text_field( (string) ( is_string( $t['label'] ?? null ) ? $t['label'] : '' ) ), 0, 150 ), 'state' => $done['state'], 'message' => mb_substr( $done['message'], 0, 500 ), 'at' => time(), 'told' => false ] );
					update_option( self::LOG, array_slice( $log, 0, 100 ), false );
					$known = array_flip( array_column( $log, 'id' ) );
					++$did;
				}
				update_option( self::LOG, array_slice( $log, 0, 100 ), false );
				if ( ! $again ) {
					break;
				}
			}
			return [ 'ok' => true, 'tasks' => $did, 'message' => $did
				/* translators: %d: number of tasks. */
				? sprintf( _n( 'The hub has the state of this site. %d task was done.', 'The hub has the state of this site. %d tasks were done.', $did, 'alastor' ), $did )
				: __( 'The hub has the state of this site.', 'alastor' ) ];
		} finally {
			$wpdb->query( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) );
		}
	}

	/** Ends the connection from this side. It ends here even when the hub cannot be told. */
	public static function leave(): array|\WP_Error {
		if ( ! self::link() ) {
			return self::none();
		}
		$told = self::ask( 'leave', [] );
		if ( self::link() ) {
			self::forget( 'site' );
		}
		return [ 'ok' => true, 'message' => is_wp_error( $told ) && 'alastor_fleet_ended' !== $told->get_error_code()
			? __( 'Disconnected. The hub could not be told, so it lists this site as silent until it is removed there.', 'alastor' )
			: __( 'Disconnected. This site no longer reports, and its key is deleted.', 'alastor' ) ];
	}

	private static function forget( string $by ): void {
		$l = self::link();
		delete_option( self::LINK );
		delete_option( self::LOG );
		delete_option( self::SEEN );
		Cron::schedule();
		Audit::log( 'fleet.disconnected', (string) ( $l['name'] ?? '' ), 'success', [ 'by' => $by ], 'notice' );
	}

	public static function rekey( callable $convert ): void {
		$l   = self::fresh();
		$new = $l ? $convert( (string) $l['secret'] ) : null;
		if ( null !== $new ) {
			self::save( [ 'secret' => $new ] );
		}
	}

	private static function none(): \WP_Error {
		return new \WP_Error( 'alastor_fleet_none', __( 'This site is not connected to a hub.', 'alastor' ), [ 'status' => 404 ] );
	}
}
