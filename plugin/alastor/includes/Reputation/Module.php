<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Reputation;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Audit;
use Alastor\Core\Crypto;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/** Does a browser or filter service warn visitors about this site? */
final class Module extends \Alastor\Core\Module {

	private const WAIT = 60; // Seconds between two checks by hand.
	private const KEEP = 400 * DAY_IN_SECONDS;

	public function id(): string {
		return 'reputation';
	}

	public function label(): string {
		return __( 'Site reputation', 'alastor' );
	}

	public function defaults(): array {
		return [
			'site_use'         => 'business', // The stricter choice until the owner says otherwise.
			'cloudflare_on'    => false,
			'webrisk_on'       => false,
			'webrisk_key'      => '',
			'safebrowsing_on'  => false,
			'safebrowsing_key' => '',
		];
	}

	public function secrets(): array {
		return [ 'webrisk_key', 'safebrowsing_key' ];
	}

	public function sanitize( array $in, array $old ): array {
		$raw = $in;
		$in  = Settings::coerce( $in, $this->defaults() );
		foreach ( $this->secrets() as $k ) {
			$key      = is_string( $raw[ $k ] ?? '' ) ? trim( (string) ( $raw[ $k ] ?? '' ) ) : '';
			$in[ $k ] = $key;
			if ( '' !== $key && ! Crypto::is_encrypted( $key ) && ! preg_match( '/^[A-Za-z0-9_.-]{20,200}$/', $key ) ) {
				throw new \InvalidArgumentException( __( 'This does not look like a Google API key. Copy it again from the Google Cloud console.', 'alastor' ) );
			}
		}
		$in['site_use'] = 'private' === $in['site_use'] ? 'private' : 'business';
		if ( $in['safebrowsing_on'] && 'private' !== $in['site_use'] ) {
			throw new \InvalidArgumentException( __( 'Google allows Safe Browsing only for sites that do not earn money. Turn it off, or choose "Private or non-commercial" if that is true for this site. A business site can use Web Risk.', 'alastor' ) );
		}
		foreach ( [ 'webrisk', 'safebrowsing' ] as $id ) {
			// A stored key is not passed in here, so it is looked up.
			if ( $in[ $id . '_on' ] && '' === $in[ $id . '_key' ] && ! Settings::secret( "reputation.{$id}_key" ) ) {
				/* translators: %s: name of a service. */
				throw new \InvalidArgumentException( sprintf( __( 'Enter an API key for %s first.', 'alastor' ), Sources::all()[ $id ]['name'] ) );
			}
		}
		return $in;
	}

	public function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_reputation (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  checked_at bigint(20) unsigned NOT NULL DEFAULT 0,
  source varchar(20) NOT NULL DEFAULT '',
  address varchar(255) NOT NULL DEFAULT '',
  state varchar(12) NOT NULL DEFAULT '',
  threats varchar(255) NOT NULL DEFAULT '',
  message varchar(500) NOT NULL DEFAULT '',
  expires_at bigint(20) unsigned NOT NULL DEFAULT 0,
  changed tinyint(1) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY source_id (source,id),
  KEY checked_at (checked_at)
) $charset;",
		];
	}

	public function boot(): void {
		Sources::allow();
	}

	public function cron(): array {
		return [ 'alastor_reputation_daily' => [ 'interval' => 'daily', 'callback' => [ $this, 'check' ], 'at' => '04:40' ] ];
	}

	public function routes( Rest $r ): void {
		$r->get( '/reputation', [ $this, 'show' ] );
		$r->post( '/reputation/check', [ $this, 'check_now' ] );
		$r->get( '/reputation/history', [ $this, 'history' ], [ 'page' => 'integer', 'per_page' => 'integer', 'changes' => 'boolean' ] );
	}

	private static function table(): string {
		return Db::table( 'reputation' );
	}

	/** Newest row of one source for the present address of this site. */
	private static function last( string $id, bool $answered = false ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . self::table() . ' WHERE source = %s AND address = %s' . ( $answered ? " AND state <> 'not_checked'" : '' ) . ' ORDER BY id DESC LIMIT 1', $id, mb_substr( Sources::address(), 0, 255 ) ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ?: null;
	}

	/** Asks every source that is on and stores each answer. */
	public function check(): void {
		global $wpdb;
		foreach ( array_keys( Sources::all() ) as $id ) {
			if ( ! Sources::enabled( $id ) ) {
				continue;
			}
			$before  = self::last( $id, true );
			$now     = Sources::check( $id );
			$changed = 'not_checked' !== $now['state'] && ( $before ? $before['state'] !== $now['state'] : 'listed' === $now['state'] );
			$wpdb->insert( self::table(), [
				'checked_at' => time(),
				'source'     => $id,
				'address'    => mb_substr( Sources::address(), 0, 255 ),
				'state'      => $now['state'],
				'threats'    => implode( ',', $now['threats'] ),
				'message'    => mb_substr( $now['message'], 0, 500 ),
				'expires_at' => $now['expires_at'],
				'changed'    => (int) $changed,
			] );
			$this->report( $id, $now, $changed );
		}
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . self::table() . ' WHERE checked_at < %d', time() - self::KEEP ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** A finding for a warning, closed again when the same service stops warning. */
	private function report( string $id, array $now, bool $changed ): void {
		$name = Sources::all()[ $id ]['name'];
		if ( 'listed' === $now['state'] ) {
			$google = Sources::all()[ $id ]['google'];
			Findings::upsert( [
				'module'         => 'reputation',
				'type'           => 'site_warning',
				'rule_id'        => 'REP-' . strtoupper( $id ),
				'rule_version'   => '1',
				/* translators: 1: name of a service, 2: date and time. */
				'title'          => sprintf( __( '%1$s listed this site when asked on %2$s', 'alastor' ), $name, wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) ) ),
				'severity'       => $google ? 'critical' : 'high',
				'confidence'     => $google ? 'high' : 'medium',
				'method'         => 'signature',
				'object_type'    => 'url',
				'object'         => Sources::address(),
				'reason'         => $google
					? __( 'Chrome, Firefox, Safari and other browsers use lists from Google. Visitors may see a full-page warning instead of the site.', 'alastor' )
					: __( 'People who use this filter cannot open the site. Other services may follow.', 'alastor' ),
				'evidence'       => [ 'service' => $name, 'classed_as' => array_map( [ Sources::class, 'threat_label' ], $now['threats'] ), 'answer_valid_until' => gmdate( 'Y-m-d H:i', $now['expires_at'] ) . ' UTC' ],
				'recommendation' => __( 'Scan the site and remove the cause first. Then follow the steps on the Site reputation screen to ask for a review.', 'alastor' ),
				'limitation'     => __( 'This is the opinion of an outside service at the time of the check. It can be wrong or out of date.', 'alastor' ),
			] );
			if ( $changed ) {
				Audit::log( 'reputation.listed', Sources::address(), 'info', [ 'service' => $name ], 'warning' );
			}
			return;
		}
		if ( 'not_listed' !== $now['state'] ) {
			return;
		}
		$open = Findings::query( [ 'module' => 'reputation', 'rule_id' => 'REP-' . strtoupper( $id ), 'status' => 'open', 'per_page' => 20 ] );
		foreach ( $open['items'] as $f ) {
			/* translators: %s: name of a service. */
			Findings::set_status( (int) $f['id'], 'resolved', sprintf( __( '%s no longer lists this site.', 'alastor' ), $name ) );
		}
		if ( $changed ) {
			Audit::log( 'reputation.cleared', Sources::address(), 'info', [ 'service' => $name ], 'notice' );
		}
	}

	public function check_now(): array|\WP_Error {
		if ( ! array_filter( array_keys( Sources::all() ), [ Sources::class, 'enabled' ] ) ) {
			return new \WP_Error( 'alastor_reputation_off', __( 'Turn on at least one service first.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( get_transient( 'alastor_reputation_wait' ) ) {
			return new \WP_Error( 'alastor_reputation_wait', __( 'The last check was less than a minute ago. Wait a moment, then try again.', 'alastor' ), [ 'status' => 429 ] );
		}
		set_transient( 'alastor_reputation_wait', 1, self::WAIT );
		Audit::log( 'reputation.checked', Sources::address(), 'success' );
		$this->check();
		return $this->show();
	}

	public function show(): array {
		$out = [];
		foreach ( Sources::all() as $id => $s ) {
			$last  = self::last( $id );
			$out[] = [
				'id'      => $id,
				'name'    => $s['name'],
				'google'  => $s['google'],
				'on'      => Sources::enabled( $id ),
				'problem' => Sources::enabled( $id ) ? Sources::blocked_by( $id ) : '',
				'last'    => $last ? self::row( $last ) : null,
			];
		}
		return [
			'address'  => Sources::address(),
			'host'     => Sources::host(),
			'sources'  => $out,
			'next'     => wp_next_scheduled( 'alastor_reputation_daily' ) ?: null,
			'scanner'  => class_exists( '\Alastor\Scanner\Module' ),
		];
	}

	private static function row( array $r ): array {
		$exp = (int) $r['expires_at'];
		return [
			'id'         => (int) $r['id'],
			'source'     => $r['source'],
			'name'       => Sources::all()[ $r['source'] ]['name'] ?? $r['source'],
			'checked_at' => (int) $r['checked_at'],
			'state'      => $r['state'],
			'threats'    => array_map( [ Sources::class, 'threat_label' ], array_filter( explode( ',', $r['threats'] ) ) ),
			'message'    => $r['message'],
			'changed'    => (bool) $r['changed'],
			// After this time the answer is history, not a present warning (Google's terms).
			'current'    => 'listed' === $r['state'] ? $exp > time() : (int) $r['checked_at'] > time() - 2 * DAY_IN_SECONDS,
			'expires_at' => $exp ?: null,
		];
	}

	public function history( \WP_REST_Request $q ): array {
		global $wpdb;
		$per  = max( 1, min( 100, (int) ( $q['per_page'] ?: 25 ) ) );
		$page = max( 1, (int) $q['page'] );
		$only = $q['changes'] ? 'WHERE changed = 1' : '';
		// phpcs:disable
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . self::table() . " $only ORDER BY id DESC LIMIT %d OFFSET %d", $per, ( $page - 1 ) * $per ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [ 'items' => array_map( [ self::class, 'row' ], $rows ?: [] ), 'total' => (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . self::table() . " $only" ) ]; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		// phpcs:enable
	}

	public function overview(): array {
		$at   = 0;
		$bad  = [];
		$none = true;
		$good = false;
		foreach ( Sources::all() as $id => $s ) {
			if ( ! Sources::enabled( $id ) ) {
				continue;
			}
			$last = self::last( $id, true ); // A failed check does not end an earlier warning.
			$none = false;
			$good = $good || ( $last && $last['checked_at'] > time() - 3 * DAY_IN_SECONDS );
			$at   = max( $at, (int) ( $last['checked_at'] ?? 0 ) );
			if ( 'listed' === ( $last['state'] ?? '' ) ) {
				$bad[] = $s['name'];
			}
		}
		if ( $none ) {
			return [];
		}
		if ( ! $bad && ! $good ) {
			return [ 'state' => [ 'level' => 'unknown', 'text' => __( 'No service has answered in the last 3 days.', 'alastor' ), 'checked_at' => $at ] ];
		}
		if ( ! $bad ) {
			return [ 'state' => [ 'level' => 'ok', 'text' => __( 'No warning found by the services that answered.', 'alastor' ), 'checked_at' => $at ] ];
		}
		return [
			/* translators: %s: names of services. */
			'state' => [ 'level' => 'problem', 'text' => sprintf( __( 'Listed at the last check by: %s', 'alastor' ), implode( ', ', $bad ) ), 'checked_at' => $at ],
			'next'  => [ [ 'title' => __( 'Get the warning about your site removed', 'alastor' ), 'why' => __( 'Visitors may be stopped before they reach the site.', 'alastor' ), 'link' => '#/reputation', 'priority' => 1 ] ],
		];
	}

	public function privacy(): array {
		return [ [
			'data'        => __( 'Results of the reputation checks', 'alastor' ),
			'purpose'     => __( 'Shows whether a service warns about this site, and when that changed. Only the address of this site is sent, never data about visitors.', 'alastor' ),
			'stored'      => __( 'Database of this site. API keys are encrypted.', 'alastor' ),
			'retention'   => __( '400 days', 'alastor' ),
			'leaves_site' => (bool) array_filter( array_keys( Sources::all() ), [ Sources::class, 'enabled' ] ),
		] ];
	}
}
