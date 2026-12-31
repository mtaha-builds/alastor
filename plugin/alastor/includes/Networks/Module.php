<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Networks;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Audit;
use Alastor\Core\Cli;
use Alastor\Core\Http;
use Alastor\Core\Ip;
use Alastor\Core\Jobs;
use Alastor\Core\Rest;
use Alastor\Core\Settings;
use Alastor\Geo\Files;
use Alastor\Geo\Log;

defined( 'ABSPATH' ) || exit;

/**
 * Rules for whole networks: hosting companies, internet providers, companies.
 * The Geo module sees every request and asks this one through alastor_geo_matches,
 * so exceptions, search engines, codes by email and the log are the same as for countries.
 */
final class Module extends \Alastor\Core\Module {

	public const STATES = [ 'watch', 'challenge', 'block' ];
	private const MAX   = 200;

	/** Network a confirmed request is changing to "challenge" or "block" right now. */
	private static int $confirmed = 0;

	public function id(): string {
		return 'networks';
	}

	public function label(): string {
		return __( 'Networks', 'alastor' );
	}

	public function defaults(): array {
		return [
			'enabled' => false,
			'rules'   => [], // asn, name, state (watch, challenge, block), area (login, site), at
		];
	}

	public function sanitize( array $in, array $old ): array {
		$was = [];
		foreach ( (array) $old['rules'] as $rule ) {
			$was[ (int) $rule['asn'] ] = $rule;
		}
		$rules = [];
		foreach ( (array) $in['rules'] as $rule ) {
			$asn = is_array( $rule ) && is_numeric( $rule['asn'] ?? null ) ? (int) $rule['asn'] : 0;
			if ( $asn < 1 || $asn > 0xFFFFFFFF ) {
				throw new \InvalidArgumentException( __( 'A network number is between 1 and 4294967295.', 'alastor' ) );
			}
			$state = in_array( $rule['state'] ?? '', self::STATES, true ) ? $rule['state'] : 'watch';
			$area  = 'site' === ( $rule['area'] ?? '' ) && 'challenge' !== $state ? 'site' : 'login';
			$same  = isset( $was[ $asn ] ) && $was[ $asn ]['state'] === $state && $was[ $asn ]['area'] === $area;
			if ( 'watch' !== $state && ! $same && self::$confirmed !== $asn ) {
				throw new \InvalidArgumentException( __( 'Start a rule with the button next to the network. It shows first what the rule would do.', 'alastor' ) );
			}
			$rules[ $asn ] = [ 'asn' => $asn, 'name' => mb_substr( sanitize_text_field( (string) ( $rule['name'] ?? '' ) ), 0, 120 ), 'state' => $state, 'area' => $area, 'at' => (int) ( $rule['at'] ?? time() ) ];
		}
		if ( count( $rules ) > self::MAX ) {
			/* translators: %d: number of networks. */
			throw new \InvalidArgumentException( sprintf( __( 'You can choose up to %d networks.', 'alastor' ), self::MAX ) );
		}
		return [ 'enabled' => (bool) $in['enabled'], 'rules' => array_values( $rules ) ];
	}

	/** Files, log and decisions belong to the Geo module. Without it there is nothing to do here. */
	private static function ready(): bool {
		return class_exists( \Alastor\Geo\Module::class ) && class_exists( Files::class ) && class_exists( Log::class );
	}

	public function boot(): void {
		if ( ! self::ready() ) {
			return;
		}
		Http::allow( Data::HOST, __( 'Downloads the public list of networks and their address ranges. Only while network data is on, every two weeks.', 'alastor' ), 'networks', __( 'Nothing about the site or its visitors. The service sees the address of this server.', 'alastor' ) );
		add_filter( 'alastor_geo_matches', [ self::class, 'matches' ], 10, 3 );
		add_filter( 'alastor_geo_lists', [ self::class, 'lookup_note' ], 10, 2 );
		add_filter( 'alastor_geo_source_name', static fn( $name, $source = '', $kind = '' ) => 'network' === $kind && preg_match( '/^AS(\d{1,10})$/', (string) $source, $m ) ? Data::label( (int) $m[1] ) : $name, 10, 3 );
	}

	/** Adds a match when the owner chose the network of this address. Without a rule for the area nothing is looked up. */
	public static function matches( array $found, string $ip, array $areas ): array {
		$set   = Settings::section( 'networks' );
		$rules = $set['enabled'] ? array_filter( $set['rules'], static fn( $r ) => in_array( $r['area'], $areas, true ) || ( 'site' === $r['area'] && in_array( 'login', $areas, true ) ) ) : [];
		$asn   = $rules && ! Data::expired() ? Data::asn( $ip ) : 0;
		foreach ( $asn ? $rules : [] as $rule ) {
			if ( $rule['asn'] !== $asn ) {
				continue;
			}
			$found[] = [
				'kind'    => 'network',
				'source'  => 'AS' . $asn,
				'area'    => 'site' === $rule['area'] && in_array( 'site', $areas, true ) ? 'site' : 'login',
				'action'  => 'challenge' === $rule['state'] ? 'challenge' : 'block',
				'enforce' => 'watch' !== $rule['state'],
				'country' => \Alastor\Geo\Data::country( $ip ),
				/* translators: %s: number and name of a network. */
				'label'   => sprintf( __( 'networks chosen by the owner, %s', 'alastor' ), Data::label( $asn, $rule['name'] ) ),
			];
		}
		return $found;
	}

	/** Shows the network in the address check of the country screen. */
	public static function lookup_note( array $out, string $ip ): array {
		$asn = Settings::get( 'networks.enabled', false ) ? Data::asn( $ip ) : 0;
		foreach ( $asn ? Settings::get( 'networks.rules', [] ) : [] as $rule ) {
			if ( $rule['asn'] === $asn ) {
				$out[] = [ 'id' => 'AS' . $asn, 'label' => Data::label( $asn, $rule['name'] ), 'state' => 'watch' === $rule['state'] ? 'monitor' : 'block' ];
			}
		}
		return $out;
	}

	public function jobs(): array {
		return self::ready() ? [ new UpdateJob() ] : [];
	}

	public function cron(): array {
		return [ 'alastor_networks_daily' => [ 'interval' => 'daily', 'callback' => [ $this, 'daily' ] ] ];
	}

	public function daily(): void {
		if ( self::ready() && self::due() ) {
			Jobs::dispatch( 'networks_update', [], 'schedule' );
		}
	}

	/** Every two weeks. The day differs from site to site, so that they do not all come at once. */
	public static function due(): bool {
		return Settings::get( 'networks.enabled', false ) && ( ! Data::ready() || Data::age() > ( 13 + crc32( home_url() ) % 4 ) * DAY_IN_SECONDS );
	}

	public function routes( Rest $r ): void {
		if ( ! self::ready() ) {
			return;
		}
		$asn = [ 'asn' => [ 'type' => 'integer', 'required' => true, 'minimum' => 1, 'maximum' => 0xFFFFFFFF ] ];
		$r->get( '/networks', [ $this, 'status' ] );
		$r->post( '/networks/enabled', [ $this, 'switch' ], [ 'on' => [ 'type' => 'boolean', 'required' => true ] ] );
		$r->post( '/networks/update', [ $this, 'update' ] );
		$r->get( '/networks/find', [ $this, 'find' ], [ 'q' => [ 'type' => 'string', 'required' => true ] ] );
		$r->get( '/networks/seen', static fn() => [ 'items' => Data::ready() ? Seen::top() : [], 'days' => 30 ] );
		$r->post( '/networks/rules', [ $this, 'watch' ], $asn + [ 'area' => [ 'type' => 'string', 'enum' => [ 'login', 'site' ], 'default' => 'login' ] ] );
		$r->post( '/networks/rules/remove', [ $this, 'remove' ], $asn );
		$r->confirmed( '/networks/rules/enforce', [ $this, 'preview_enforce' ], [ $this, 'enforce' ], $asn + [
			'state' => [ 'type' => 'string', 'enum' => [ 'challenge', 'block' ], 'required' => true ],
			'area'  => [ 'type' => 'string', 'enum' => [ 'login', 'site' ], 'default' => 'login' ],
		] );
	}

	public function status(): array {
		$week  = time() - WEEK_IN_SECONDS;
		$ip    = Ip::client();
		$set   = Settings::section( 'networks' );
		$mine  = $set['enabled'] ? Data::asn( $ip ) : 0;
		$rules = array_map( static function ( $r ) use ( $week ) {
			$known = Data::get( $r['asn'] );
			$all   = Log::totals( $week, 'network', 'AS' . $r['asn'] );
			return $r + [
				'country'   => $known['country'] ?? '',
				'label'     => $known['name'] ?? $r['name'],
				'matched'   => array_sum( array_column( $all, 'hits' ) ),
				'stopped'   => $all['blocked']['hits'] + $all['challenged']['hits'],
				'addresses' => max( array_column( $all, 'addresses' ) ),
			];
		}, $set['rules'] );
		return [
			'enabled'  => $set['enabled'],
			'data'     => Data::summary(),
			'rules'    => $rules,
			'you'      => [ 'ip' => $ip, 'public' => Ip::is_public( $ip ), 'asn' => $mine, 'name' => $mine ? Data::name( $mine ) : '' ],
			'proxy'    => \Alastor\Geo\Module::unknown_proxy(),
			'disabled' => \Alastor\Core\Plugin::firewall_disabled(),
		];
	}

	public function switch( \WP_REST_Request $q ): array|\WP_Error {
		$on = (bool) $q->get_param( 'on' );
		if ( Settings::get( 'networks.enabled' ) !== $on ) {
			Settings::update( 'networks', [ 'enabled' => $on ] );
			Audit::log( 'networks.data', 'networks', 'success', [ 'on' => $on ], 'notice' );
		}
		if ( ! $on ) {
			self::drop();
		}
		$job = $on && self::due() ? Jobs::dispatch( 'networks_update' ) : 0;
		return $this->status() + [ 'job_id' => is_wp_error( $job ) ? 0 : $job ];
	}

	/** By hand at most once an hour, out of respect for a service that costs nothing. */
	public function update(): array|\WP_Error {
		if ( ! Settings::get( 'networks.enabled' ) ) {
			return new \WP_Error( 'alastor_networks_off', __( 'Switch network data on first.', 'alastor' ), [ 'status' => 409 ] );
		}
		$s = Data::state();
		if ( time() - $s['tried_at'] < HOUR_IN_SECONDS && '' === $s['error'] && Data::ready() ) {
			return new \WP_Error( 'alastor_networks_recent', __( 'The list was downloaded less than an hour ago.', 'alastor' ), [ 'status' => 409 ] );
		}
		return \Alastor\Geo\Module::job( Jobs::dispatch( 'networks_update' ) );
	}

	/** By number ("AS13335" or "13335"), by address, or by words of the name. */
	public function find( \WP_REST_Request $q ): array|\WP_Error {
		if ( ! Data::ready() ) {
			return new \WP_Error( 'alastor_networks_data', __( 'The network data is not here yet.', 'alastor' ), [ 'status' => 409 ] );
		}
		$text = trim( mb_substr( (string) $q->get_param( 'q' ), 0, 100 ) );
		$ip   = Ip::normalize( $text );
		$time = null;
		if ( '' !== $ip ) {
			$from = hrtime( true );
			$asn  = Data::asn( $ip );
			$time = round( ( hrtime( true ) - $from ) / 1e6, 3 );
			$one  = $asn ? ( Data::get( $asn ) ?? [ 'asn' => $asn, 'country' => '', 'name' => '' ] ) : null;
			$got  = [ 'items' => $one ? [ $one ] : [], 'total' => $one ? 1 : 0 ];
		} elseif ( preg_match( '/^(?:AS)?\s*(\d{1,10})$/i', $text, $m ) ) {
			$one = Data::get( (int) $m[1] );
			$got = [ 'items' => $one ? [ $one ] : [], 'total' => $one ? 1 : 0 ];
		} elseif ( mb_strlen( $text ) < 2 ) {
			return new \WP_Error( 'alastor_invalid', __( 'Enter a number, an address, or at least two letters of the name.', 'alastor' ), [ 'status' => 400, 'fields' => [ 'q' => __( 'Too short.', 'alastor' ) ] ] );
		} else {
			$got = NameFile::search( Data::state()['names'], $text );
		}
		return $got + [ 'ip' => $ip, 'ms' => $time ];
	}

	/** Adds a network, or puts a rule back to watching. */
	public function watch( \WP_REST_Request $q ): array|\WP_Error {
		$asn  = (int) $q->get_param( 'asn' );
		$old  = self::rule( $asn );
		$name = Data::name( $asn );
		if ( ! $old && '' === $name && ! Data::get( $asn ) ) {
			return new \WP_Error( 'alastor_missing', __( 'This network number is not in the list.', 'alastor' ), [ 'status' => 404 ] );
		}
		self::store( [ 'asn' => $asn, 'name' => $name ?: ( $old['name'] ?? '' ), 'state' => 'watch', 'area' => $q->get_param( 'area' ), 'at' => time() ] );
		Audit::log( 'networks.rule', 'AS' . $asn, 'success', [ 'from' => $old['state'] ?? 'none', 'to' => 'watch' ], 'notice' );
		return $this->status();
	}

	public function remove( \WP_REST_Request $q ): array|\WP_Error {
		$asn = (int) $q->get_param( 'asn' );
		$old = self::rule( $asn );
		if ( ! $old ) {
			return new \WP_Error( 'alastor_missing', __( 'There is no rule for this network.', 'alastor' ), [ 'status' => 404 ] );
		}
		Settings::update( 'networks', [ 'rules' => array_values( array_filter( Settings::get( 'networks.rules' ), static fn( $r ) => $r['asn'] !== $asn ) ) ] );
		Audit::log( 'networks.rule', 'AS' . $asn, 'success', [ 'from' => $old['state'], 'to' => 'none' ], 'notice' );
		return $this->status();
	}

	public function preview_enforce( \WP_REST_Request $q ): array|\WP_Error {
		$asn   = (int) $q->get_param( 'asn' );
		$state = (string) $q->get_param( 'state' );
		$site  = 'site' === $q->get_param( 'area' ) && 'block' === $state;
		$rule  = self::rule( $asn );
		if ( ! $rule ) {
			return new \WP_Error( 'alastor_networks_rule', __( 'Watch this network first, then start the rule.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( ! Settings::get( 'networks.enabled' ) || ! Data::ready() || Data::expired() ) {
			return new \WP_Error( 'alastor_networks_data', __( 'The network data is missing or too old. Update it first.', 'alastor' ), [ 'status' => 409 ] );
		}
		$proxy = \Alastor\Geo\Module::proxy_error();
		if ( $proxy ) {
			return $proxy;
		}
		if ( Data::asn( Ip::client() ) === $asn && 'block' === $state ) {
			return new \WP_Error( 'alastor_networks_own', __( 'This is the network you use right now, so the rule would shut you out. Choose "Ask for a code" instead.', 'alastor' ), [ 'status' => 409 ] );
		}
		$t        = Log::totals( time() - WEEK_IN_SECONDS, 'network', 'AS' . $asn );
		$accounts = Seen::accounts( $asn );
		$warnings = [ __( 'A network can have millions of customers. Hosting companies are rarely used by people; internet and mobile providers are.', 'alastor' ) ];
		if ( $accounts ) {
			/* translators: %s: names of accounts. */
			$warnings[] = sprintf( __( 'These accounts signed in from this network in the last 30 days: %s.', 'alastor' ), implode( ', ', array_slice( $accounts, 0, 10 ) ) . ( count( $accounts ) > 10 ? ', …' : '' ) );
		}
		if ( $site ) {
			$warnings[] = __( 'Visits that say they are a search engine are let through, unless the firewall found the claim to be false. Pages served by a page cache do not reach ALASTOR.', 'alastor' );
		}
		if ( 'challenge' === $state ) {
			$warnings[] = __( 'Programs that use an application password cannot answer. They are refused from an address of this network until the user has entered a code there once.', 'alastor' );
		}
		return [
			'summary'    => match ( true ) {
				$site               => __( 'Every page is refused for this network.', 'alastor' ),
				'block' === $state  => __( 'Signing in is refused for this network. Pages stay open.', 'alastor' ),
				default             => __( 'After the right password, people in this network enter a code sent by email. Accounts with two-step login use their usual code. Pages stay open.', 'alastor' ),
			},
			'changes'    => [
				[ 'label' => Data::label( $asn, $rule['name'] ), 'detail' => 'watch' === $rule['state'] ? __( 'Only watched until now.', 'alastor' ) : __( 'The rule is changed.', 'alastor' ) ],
				/* translators: 1: number of requests, 2: number of addresses. */
				[ 'label' => __( 'Last 7 days', 'alastor' ), 'detail' => sprintf( __( 'Requests matched: %1$s. Different addresses: %2$s.', 'alastor' ), number_format_i18n( array_sum( array_column( $t, 'hits' ) ) ), number_format_i18n( max( array_column( $t, 'addresses' ) ) ) ) ],
			],
			'reversible' => true,
			'warnings'   => $warnings,
			'state'      => md5( (string) wp_json_encode( $rule ) ),
		];
	}

	public function enforce( \WP_REST_Request $q ): array {
		$asn             = (int) $q->get_param( 'asn' );
		$old             = self::rule( $asn );
		self::$confirmed = $asn;
		try {
			self::store( [ 'state' => $q->get_param( 'state' ), 'area' => $q->get_param( 'area' ), 'at' => time() ] + $old );
		} finally {
			self::$confirmed = 0;
		}
		Audit::log( 'networks.rule', 'AS' . $asn, 'success', [ 'from' => $old['state'], 'to' => $q->get_param( 'state' ), 'area' => $q->get_param( 'area' ) ], 'notice' );
		return [ 'ok' => true, 'message' => __( 'The rule works from now on.', 'alastor' ) ];
	}

	public static function rule( int $asn ): ?array {
		foreach ( (array) Settings::get( 'networks.rules', [] ) as $rule ) {
			if ( $rule['asn'] === $asn ) {
				return $rule;
			}
		}
		return null;
	}

	private static function store( array $new ): void {
		$rules   = array_values( array_filter( Settings::get( 'networks.rules', [] ), static fn( $r ) => $r['asn'] !== $new['asn'] ) );
		$rules[] = $new;
		Settings::update( 'networks', [ 'rules' => $rules ] );
	}

	/** Deletes the downloaded files. Rules stay, but match nothing. */
	private static function drop(): void {
		foreach ( self::ready() ? [ 'network', 'networkname', 'networkwork' ] : [] as $prefix ) {
			Files::clean( $prefix );
		}
		delete_option( Data::OPTION );
		Data::save( [] );
	}

	public function overview(): array {
		$set = Settings::section( 'networks' );
		if ( ! $set['enabled'] ) {
			return [ 'state' => [ 'level' => 'off', 'text' => __( 'Network rules are off.', 'alastor' ), 'checked_at' => null ] ];
		}
		$on   = count( array_filter( $set['rules'], static fn( $r ) => 'watch' !== $r['state'] ) );
		$late = ! Data::ready() || Data::stale();
		$out  = [
			'state' => [
				'level'      => $late ? 'attention' : 'ok',
				/* translators: %d: number of networks. */
				'text'       => $late ? __( 'The network data is missing or out of date.', 'alastor' ) : ( $on ? sprintf( _n( '%d network rule is active.', '%d network rules are active.', $on, 'alastor' ), $on ) : __( 'Network data is current. No network rule is active.', 'alastor' ) ),
				'checked_at' => Data::state()['built_at'] ?: null,
			],
		];
		if ( $late ) {
			$out['next'] = [ [ 'title' => __( 'Update the network data', 'alastor' ), 'why' => __( 'Network rules and the session guard need current data.', 'alastor' ), 'link' => '#/networks', 'priority' => 3 ] ];
		}
		return $out;
	}

	public function commands(): array {
		return [ 'network' => [ $this, 'cli' ] ];
	}

	/** wp alastor network <address or number>, or wp alastor network --update. */
	public function cli( array $args, array $assoc ): void {
		if ( isset( $assoc['update'] ) ) {
			$id = Jobs::dispatch( 'networks_update', [], 'cli' );
			if ( is_wp_error( $id ) ) {
				Cli::error( $id->get_error_message() );
				return;
			}
			$job = Jobs::run_to_end( $id );
			$job && 'failed' !== $job->state ? Cli::success( $job->state ) : Cli::error( $job->error ?? '' );
			return;
		}
		$text = (string) ( $args[0] ?? '' );
		$ip   = Ip::normalize( $text );
		$asn  = '' !== $ip ? Data::asn( $ip ) : (int) preg_replace( '/\D/', '', $text );
		$got  = Data::get( $asn );
		$got ? Cli::line( Data::label( $asn ) . ( '' !== $got['country'] ? ', ' . $got['country'] : '' ) ) : Cli::error( __( 'Not known. Give an IP address or a network number, or use --update.', 'alastor' ) );
	}

	public function privacy(): array {
		return [ [
			'data'        => __( 'Network of an address, worked out from a list on this server. Matches are stored in the log of the country rules.', 'alastor' ),
			'purpose'     => __( 'Applies your rules for networks and notices when a session moves to another network', 'alastor' ),
			'stored'      => __( 'In the database of this site', 'alastor' ),
			/* translators: %d: number of days. */
			'retention'   => sprintf( __( '%d days', 'alastor' ), (int) Settings::get( 'geo.keep_days', 14 ) ),
			'leaves_site' => false,
		] ];
	}

	public function uninstall(): void {
		self::drop();
		$dir = \Alastor\Core\Vault::dir( false );
		if ( null !== $dir && is_dir( "$dir/lists" ) ) {
			@rmdir( "$dir/lists" ); // phpcs:ignore
		}
	}
}
