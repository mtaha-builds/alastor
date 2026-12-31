<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\ThreatLists;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Audit;
use Alastor\Core\Http;
use Alastor\Core\Ip;
use Alastor\Core\Jobs;
use Alastor\Core\Rest;
use Alastor\Core\Settings;
use Alastor\Geo\Files;
use Alastor\Geo\Guard;
use Alastor\Geo\Log;

defined( 'ABSPATH' ) || exit;

/**
 * Public lists of attacker addresses. The Geo module sees every request and asks
 * this one through alastor_geo_matches.
 */
final class Module extends \Alastor\Core\Module {

	private const ACTIONS = [ 'login_challenge', 'login_block', 'site_block' ];

	/** The list a confirmed request is switching to blocking right now. */
	private static string $confirmed = '';

	public function id(): string {
		return 'threatlists';
	}

	public function label(): string {
		return __( 'Address lists', 'alastor' );
	}

	public function defaults(): array {
		return [
			'lists'         => array_map( static fn( $s ) => [ 'state' => 'off', 'action' => $s['action'] ], Sources::all() ),
			'abuseipdb_key' => '',
			'abuseipdb_use' => '', // private, paid
		];
	}

	public function secrets(): array {
		return [ 'abuseipdb_key' ];
	}

	public function sanitize( array $in, array $old ): array {
		$out = [ 'lists' => [], 'abuseipdb_use' => in_array( $in['abuseipdb_use'], [ 'private', 'paid' ], true ) ? $in['abuseipdb_use'] : '' ];
		$key = is_string( $in['abuseipdb_key'] ) ? trim( $in['abuseipdb_key'] ) : '';
		if ( '' !== $key && ! preg_match( '/^[A-Za-z0-9]{20,200}$/', $key ) ) {
			throw new \InvalidArgumentException( __( 'This does not look like an AbuseIPDB key. It consists of letters and digits only.', 'alastor' ) );
		}
		if ( '' !== $key && '' === $out['abuseipdb_use'] ) {
			throw new \InvalidArgumentException( __( 'Say first whether this is a non-commercial site or you have a paid plan.', 'alastor' ) );
		}
		$out['abuseipdb_key'] = $key;
		foreach ( Sources::all() as $id => $source ) {
			$new   = is_array( $in['lists'][ $id ] ?? null ) ? $in['lists'][ $id ] : [];
			$was   = $old['lists'][ $id ]['state'] ?? 'off';
			$state = in_array( $new['state'] ?? '', [ 'off', 'monitor', 'block' ], true ) ? $new['state'] : 'off';
			if ( 'block' === $state && 'block' !== $was && self::$confirmed !== $id ) {
				throw new \InvalidArgumentException( __( 'Start blocking with the button next to the list. It shows first what would be blocked.', 'alastor' ) );
			}
			$out['lists'][ $id ] = [ 'state' => $state, 'action' => in_array( $new['action'] ?? '', self::ACTIONS, true ) ? $new['action'] : $source['action'] ];
		}
		return $out;
	}

	public function boot(): void {
		foreach ( Sources::all() as $id => $source ) {
			/* translators: %s: name of an address list. */
			Http::allow( $source['host'], sprintf( __( 'Downloads the list "%s". Only while you have this list switched on.', 'alastor' ), $source['label'] ), 'threatlists', $source['key'] ? __( 'Your key for the service. No visitor addresses. The service sees the address of this server.', 'alastor' ) : __( 'Nothing about the site or its visitors. The service sees the address of this server.', 'alastor' ) );
		}
		add_filter( 'alastor_geo_matches', [ $this, 'matches' ], 10, 3 );
		add_filter( 'alastor_geo_lists', [ $this, 'lookup' ], 10, 2 );
		add_action( 'alastor_settings_saved', [ $this, 'saved' ], 10, 1 );
	}

	/** Adds a match for every switched-on list with this address. */
	public function matches( array $found, string $ip, array $areas ): array {
		foreach ( Lists::containing( $ip ) as $id ) {
			$config = Lists::config( $id );
			$login  = str_starts_with( $config['action'], 'login_' );
			$area   = $login ? 'login' : ( in_array( 'site', $areas, true ) ? 'site' : 'login' );
			if ( ! in_array( $area, $areas, true ) ) {
				continue;
			}
			$source  = Sources::get( $id );
			$found[] = [
				'kind'    => 'list',
				'source'  => $id,
				'area'    => $area,
				'action'  => 'login_challenge' === $config['action'] ? 'challenge' : 'block',
				'enforce' => 'block' === $config['state'],
				'country' => \Alastor\Geo\Data::country( $ip ),
				'label'   => $source['label'],
				'credit'  => [ Sources::credit( $id, Lists::state( $id ) ), $source['page'] ],
			];
		}
		return $found;
	}

	/** Names of the switched-on lists with this address, for the lookup tool. */
	public function lookup( array $out, string $ip ): array {
		foreach ( Lists::containing( $ip ) as $id ) {
			$out[] = [ 'id' => $id, 'label' => Sources::get( $id )['label'], 'state' => Lists::config( $id )['state'] ];
		}
		return $out;
	}

	/** A list that was switched off is deleted from this site. */
	public function saved( string $section ): void {
		if ( 'threatlists' !== $section ) {
			return;
		}
		foreach ( array_keys( Sources::all() ) as $id ) {
			if ( 'off' === Lists::config( $id )['state'] ) {
				Lists::drop( $id );
			}
		}
	}

	public function jobs(): array {
		return [ new UpdateJob() ];
	}

	public function cron(): array {
		return [ 'alastor_threatlists_hourly' => [ 'interval' => 'hourly', 'callback' => [ $this, 'hourly' ] ] ];
	}

	public function hourly(): void {
		$due = Lists::due();
		if ( $due ) {
			Jobs::dispatch( 'threatlists_update', [ 'lists' => $due ], 'schedule' );
		}
	}

	public function routes( Rest $r ): void {
		$r->get( '/threatlists', [ $this, 'status' ] );
		$r->post( '/threatlists/update', [ $this, 'update' ] );
		$r->post( '/threatlists/{name}', [ $this, 'change' ], [
			'state'  => [ 'type' => 'string', 'enum' => [ 'off', 'monitor' ] ],
			'action' => [ 'type' => 'string', 'enum' => self::ACTIONS ],
		] );
		$r->confirmed( '/threatlists/{name}/enforce', [ $this, 'preview_enforce' ], [ $this, 'enforce' ] );
	}

	public function status(): array {
		$week  = time() - WEEK_IN_SECONDS;
		$items = [];
		foreach ( Sources::all() as $id => $source ) {
			$s       = Lists::state( $id );
			$config  = Lists::config( $id );
			$items[] = [
				'id'         => $id,
				'label'      => $source['label'],
				'about'      => $source['about'],
				'host'       => $source['host'],
				'page'       => $source['page'],
				'terms'      => $source['terms'],
				'terms_url'  => $source['terms_url'],
				'every'      => $source['every'],
				'needs_key'  => $source['key'],
				'state'      => $config['state'],
				'action'     => $config['action'],
				'condition'  => 'off' === $config['state'] ? 'off' : Lists::condition( $id ),
				'ranges'     => $s['v4'] + $s['v6'],
				'dropped'    => $s['dropped'],
				'date'       => $s['date'] ?: null,
				'fetched_at' => $s['fetched_at'] ?: null,
				'tried_at'   => $s['tried_at'] ?: null,
				'error'      => $s['error'],
				'credit'     => Sources::credit( $id, $s ),
				'totals'     => 'off' === $config['state'] ? null : Log::totals( $week, 'list', $id ),
			];
		}
		$set = Settings::visible( 'threatlists' );
		return [ 'items' => $items, 'key' => $set['abuseipdb_key'], 'use' => $set['abuseipdb_use'], 'expires_days' => Lists::EXPIRES / DAY_IN_SECONDS ];
	}

	/** At most once an hour by hand; some sources ask for no more. */
	public function update(): array|\WP_Error {
		$ids = array_filter( array_keys( Sources::all() ), static fn( $id ) => 'off' !== Lists::config( $id )['state'] && ( time() - Lists::state( $id )['tried_at'] >= HOUR_IN_SECONDS ) );
		if ( ! $ids ) {
			return new \WP_Error( 'alastor_lists_recent', __( 'No list can be downloaded now: none is on, or each was asked less than an hour ago.', 'alastor' ), [ 'status' => 409 ] );
		}
		return \Alastor\Geo\Module::job( Jobs::dispatch( 'threatlists_update', [ 'lists' => array_values( $ids ) ] ) );
	}

	public function change( \WP_REST_Request $q ): array|\WP_Error {
		$id = (string) $q['name'];
		if ( ! Sources::get( $id ) ) {
			return new \WP_Error( 'alastor_missing', __( 'There is no such list.', 'alastor' ), [ 'status' => 404 ] );
		}
		$set  = Settings::section( 'threatlists' );
		$from = Lists::config( $id );
		$to   = [ 'state' => $q['state'] ?? $from['state'], 'action' => $q['action'] ?? $from['action'] ];
		if ( 'off' !== $to['state'] && Sources::get( $id )['key'] && null === Settings::secret( 'threatlists.abuseipdb_key' ) ) {
			return new \WP_Error( 'alastor_key', __( 'Enter your key first.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( $to['action'] !== $from['action'] && 'block' === $to['state'] ) {
			$to['state'] = 'monitor'; // Another action has other effects. It is watched first, too.
		}
		$set['lists'][ $id ] = $to;
		Settings::update( 'threatlists', [ 'lists' => $set['lists'] ] );
		if ( $to['state'] !== $from['state'] ) {
			Audit::log( 'threatlists.state', $id, 'success', [ 'from' => $from['state'], 'to' => $to['state'] ], 'notice' );
		}
		$job = 'off' === $from['state'] && 'off' !== $to['state'] ? Jobs::dispatch( 'threatlists_update', [ 'lists' => [ $id ] ] ) : 0;
		return $this->status() + [ 'job_id' => is_wp_error( $job ) ? 0 : $job ];
	}

	public function preview_enforce( \WP_REST_Request $q ): array|\WP_Error {
		$id     = (string) $q['name'];
		$source = Sources::get( $id );
		$config = $source ? Lists::config( $id ) : null;
		if ( ! $source ) {
			return new \WP_Error( 'alastor_missing', __( 'There is no such list.', 'alastor' ), [ 'status' => 404 ] );
		}
		if ( 'monitor' !== $config['state'] ) {
			return new \WP_Error( 'alastor_lists_mode', __( 'Watch first: switch the list to monitor mode, then start blocking.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( ! in_array( Lists::condition( $id ), [ 'ready', 'stale' ], true ) ) {
			return new \WP_Error( 'alastor_lists_data', __( 'The list is not here yet or is too old. Update it first.', 'alastor' ), [ 'status' => 409 ] );
		}
		$proxy = \Alastor\Geo\Module::proxy_error();
		if ( $proxy ) {
			return $proxy;
		}
		$t       = Log::totals( time() - WEEK_IN_SECONDS, 'list', $id );
		$effects = [
			'login_challenge' => __( 'Asks for a code by email at sign-in.', 'alastor' ),
			'login_block'     => __( 'Refuses the sign-in.', 'alastor' ),
			'site_block'      => __( 'Refuses every page.', 'alastor' ),
		];
		$changes = [
			[ 'label' => $source['label'], 'detail' => $effects[ $config['action'] ] ],
			/* translators: 1: number of requests, 2: number of addresses. */
			[ 'label' => __( 'Last 7 days', 'alastor' ), 'detail' => sprintf( __( 'The list matched %1$s requests from %2$s addresses.', 'alastor' ), number_format_i18n( $t['would_block']['hits'] + $t['would_challenge']['hits'] ), number_format_i18n( $t['would_block']['addresses'] + $t['would_challenge']['addresses'] ) ) ],
		];
		return [
			'summary'    => __( 'Addresses on this list are stopped from now on.', 'alastor' ),
			'changes'    => $changes,
			'reversible' => true,
			'warnings'   => [ __( 'Every list can contain an innocent address. Your "Always allowed" list always wins.', 'alastor' ) ],
			'state'      => md5( (string) wp_json_encode( $config ) ),
		];
	}

	public function enforce( \WP_REST_Request $q ): array {
		$id                           = (string) $q['name'];
		$lists                        = Settings::section( 'threatlists' )['lists'];
		$lists[ $id ]                 = [ 'state' => 'block' ] + Lists::config( $id );
		self::$confirmed              = $id;
		try {
			Settings::update( 'threatlists', [ 'lists' => $lists ] );
		} finally {
			self::$confirmed = '';
		}
		Audit::log( 'threatlists.state', $id, 'success', [ 'from' => 'monitor', 'to' => 'block' ], 'notice' );
		return [ 'ok' => true, 'message' => __( 'The list is blocking now.', 'alastor' ) ];
	}

	public function overview(): array {
		$on  = 0;
		$old = [];
		foreach ( Sources::all() as $id => $source ) {
			if ( 'off' !== Lists::config( $id )['state'] ) {
				++$on;
				if ( 'ready' !== Lists::condition( $id ) ) {
					$old[] = $source['label'];
				}
			}
		}
		if ( ! $on ) {
			return [ 'state' => [ 'level' => 'off', 'text' => __( 'No address list is on.', 'alastor' ) ] ];
		}
		if ( ! $old ) {
			/* translators: %d: number of lists. */
			return [ 'state' => [ 'level' => 'ok', 'text' => sprintf( _n( '%d address list is on and current.', '%d address lists are on and current.', $on, 'alastor' ), $on ) ] ];
		}
		return [
			'state' => [ 'level' => 'attention', 'text' => __( 'An address list is missing or out of date.', 'alastor' ) ],
			/* translators: %s: names of lists. */
			'next'  => [ [ 'title' => __( 'Update the address lists', 'alastor' ), 'why' => sprintf( __( 'Not current: %s.', 'alastor' ), implode( ', ', $old ) ), 'link' => '#/geo/lists', 'priority' => 3 ] ],
		];
	}

	public function privacy(): array {
		return [ [
			'data'        => __( 'Public lists of IP addresses that you switched on', 'alastor' ),
			'purpose'     => __( 'Recognises known attacker addresses on this server', 'alastor' ),
			'stored'      => __( 'In the private folder of ALASTOR on this server', 'alastor' ),
			'retention'   => __( 'Until the next download, or until you switch the list off', 'alastor' ),
			'leaves_site' => false,
		] ];
	}

	public function uninstall(): void {
		Files::clean( 'list' );
	}
}
