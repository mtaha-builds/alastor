<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Geo;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Audit;
use Alastor\Core\Cli;
use Alastor\Core\Http;
use Alastor\Core\Ip;
use Alastor\Core\Jobs;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Country rules for the sign-in, the whole site or chosen paths. The country is
 * looked up in a local file; the address of a visitor is not sent anywhere.
 */
final class Module extends \Alastor\Core\Module {

	/** Set only while a confirmed request switches blocking on. */
	private static bool $confirmed = false;

	public function id(): string {
		return 'geo';
	}

	public function label(): string {
		return __( 'Countries and address lists', 'alastor' );
	}

	public function defaults(): array {
		return [
			'mode'      => 'off', // off, monitor, block
			'login'     => [ 'policy' => 'none', 'countries' => [], 'action' => 'block' ],
			'site'      => [ 'policy' => 'none', 'countries' => [] ],
			'paths'     => [ 'policy' => 'none', 'countries' => [], 'paths' => [] ],
			'allow'     => [],
			'keep_days' => 14,
		];
	}

	public function sanitize( array $in, array $old ): array {
		$out = [
			'mode'      => in_array( $in['mode'], [ 'off', 'monitor', 'block' ], true ) ? $in['mode'] : 'off',
			'allow'     => [],
			'keep_days' => max( 1, min( 90, (int) $in['keep_days'] ) ),
		];
		if ( 'block' === $out['mode'] && 'block' !== $old['mode'] && ! self::$confirmed ) {
			throw new \InvalidArgumentException( __( 'Start blocking with the button on the Countries page. It shows first what would be blocked.', 'alastor' ) );
		}
		$codes = Countries::codes();
		foreach ( [ 'login', 'site', 'paths' ] as $area ) {
			$rule         = is_array( $in[ $area ] ?? null ) ? $in[ $area ] : [];
			$list         = array_map( static fn( $c ) => strtoupper( is_string( $c ) ? $c : '' ), array_values( (array) ( $rule['countries'] ?? [] ) ) );
			$out[ $area ] = [
				'policy'    => in_array( $rule['policy'] ?? '', [ 'none', 'block', 'only' ], true ) ? $rule['policy'] : 'none',
				'countries' => array_values( array_intersect( $codes, $list ) ),
			];
			if ( 'none' !== $out[ $area ]['policy'] && ! $out[ $area ]['countries'] ) {
				throw new \InvalidArgumentException( __( 'Choose at least one country, or switch the rule off.', 'alastor' ) );
			}
		}
		$out['login']['action'] = 'challenge' === ( $in['login']['action'] ?? '' ) ? 'challenge' : 'block';
		$out['paths']['paths']  = self::clean_paths( (array) ( $in['paths']['paths'] ?? [] ) );
		if ( 'none' !== $out['paths']['policy'] && ! $out['paths']['paths'] ) {
			throw new \InvalidArgumentException( __( 'Enter at least one path, or switch the rule off.', 'alastor' ) );
		}
		foreach ( array_slice( array_values( (array) $in['allow'] ), 0, 200 ) as $range ) {
			$range = is_string( $range ) ? trim( $range ) : '';
			if ( '' === $range ) {
				continue;
			}
			if ( ! Ip::valid_range( $range ) ) {
				/* translators: %s: text the user entered. */
				throw new \InvalidArgumentException( sprintf( __( '%s is not an IP address or range.', 'alastor' ), $range ) );
			}
			$out['allow'][] = strtolower( $range );
		}
		$out['allow'] = array_values( array_unique( $out['allow'] ) );
		if ( 'block' === $out['mode'] ) {
			$this->protect_owner( $out );
		}
		return $out;
	}

	/** Refuses rules that would shut out the administrator who saves them. */
	private function protect_owner( array $set ): void {
		$ip      = is_user_logged_in() ? Ip::client() : '';
		$country = '' !== $ip && Ip::is_public( $ip ) && Data::ready() ? Data::country( $ip ) : '';
		if ( '' === $country || Ip::in_any( $ip, $set['allow'] ) ) {
			return;
		}
		foreach ( [ 'login', 'site', 'paths' ] as $area ) {
			if ( Guard::rule_hits( $set[ $area ], $country ) ) {
				/* translators: 1: IP address, 2: country. */
				throw new \InvalidArgumentException( sprintf( __( 'This would also stop you: your address %1$s belongs to %2$s. Add the address to "Always allowed" first.', 'alastor' ), $ip, Countries::name( $country ) ) );
			}
		}
	}

	private static function clean_paths( array $list ): array {
		$out = [];
		foreach ( array_slice( array_values( $list ), 0, 50 ) as $path ) {
			$path = is_string( $path ) ? mb_strtolower( trim( $path ) ) : '';
			if ( '' === $path ) {
				continue;
			}
			if ( ! str_starts_with( $path, '/' ) || strlen( $path ) > 190 || substr_count( $path, '*' ) > 3 || preg_match( '/[\s?#\x00-\x1f]/', $path ) || ! mb_check_encoding( $path, 'UTF-8' ) ) {
				/* translators: %s: text the user entered. */
				throw new \InvalidArgumentException( sprintf( __( '%s is not a path. Start with a slash and leave out the part after the question mark, for example /shop.', 'alastor' ), sanitize_text_field( $path ) ) );
			}
			$out[] = $path;
		}
		return array_values( array_unique( $out ) );
	}

	public function schema( string $charset, string $prefix ): array {
		return [ Log::schema( $charset, $prefix ) ];
	}

	public function boot(): void {
		Http::allow( Data::HOST, __( 'Downloads the DB-IP list of countries and address ranges. Only while country rules are on, about once a month.', 'alastor' ), 'geo', __( 'Nothing about the site or its visitors. The service sees the address of this server.', 'alastor' ) );
		Guard::hooks();
	}

	public function jobs(): array {
		return [ new UpdateJob() ];
	}

	public function cron(): array {
		return [ 'alastor_geo_daily' => [ 'interval' => 'daily', 'callback' => [ $this, 'daily' ] ] ];
	}

	/** Removes old entries, and starts the monthly download on this site's own day. */
	public function daily(): void {
		Log::prune( (int) Settings::get( 'geo.keep_days', 14 ) );
		Challenge::purge();
		if ( 'off' !== Settings::get( 'geo.mode', 'off' ) && self::due() ) {
			Jobs::dispatch( 'geo_update', [], 'schedule' );
		}
	}

	/** New data appears monthly. Sites ask on different days (2 to 9), so that they do not all come at once. */
	public static function due(): bool {
		$state = Data::state();
		if ( ! Data::ready() ) {
			return true;
		}
		$day = 2 + crc32( home_url() ) % 8;
		return $state['month'] < gmdate( 'Y-m' ) && (int) gmdate( 'j' ) >= $day;
	}

	public function routes( Rest $r ): void {
		$r->get( '/geo', [ $this, 'status' ] );
		$r->post( '/geo/mode', [ $this, 'set_mode' ], [ 'mode' => [ 'type' => 'string', 'enum' => [ 'off', 'monitor' ], 'required' => true ] ] );
		$r->confirmed( '/geo/enforce', [ $this, 'preview_enforce' ], [ $this, 'enforce' ] );
		$r->post( '/geo/update', static fn() => self::job( Jobs::dispatch( 'geo_update' ) ) );
		$r->post( '/geo/lookup', [ $this, 'lookup' ], [ 'ip' => [ 'type' => 'string', 'required' => true ] ] );
		$list = [ 'type' => 'array', 'items' => [ 'type' => 'string' ] ];
		$r->get( '/geo/log', static fn( \WP_REST_Request $q ) => Log::query( $q->get_params() ), [ 'action' => $list, 'kind' => $list, 'source' => $list, 'country' => $list, 'search' => 'string', 'page' => 'integer', 'per_page' => 'integer', 'orderby' => 'string', 'order' => 'string' ] );
		$r->confirmed( '/geo/log/clear',
			static fn() => [ 'summary' => __( 'All entries are deleted. Rules and lists stay as they are.', 'alastor' ), 'changes' => [], 'reversible' => false, 'warnings' => [] ],
			static function () {
				$n = Log::clear();
				Audit::log( 'geo.log_cleared', 'geo', 'success', [ 'entries' => $n ], 'notice' );
				return [ 'ok' => true, 'message' => __( 'The entries were deleted.', 'alastor' ) ];
			}
		);
	}

	/** @internal Shape a start button expects. */
	public static function job( int|\WP_Error $id ): array|\WP_Error {
		return is_wp_error( $id ) ? $id : [ 'job_id' => $id ];
	}

	public function status(): array {
		$ip   = Ip::client();
		$week = time() - WEEK_IN_SECONDS;
		return [
			'settings'  => Settings::section( 'geo' ),
			'data'      => Data::summary(),
			'countries' => Countries::codes(),
			'totals'    => Log::totals( $week ),
			'top'       => Log::countries( $week ),
			'you'       => [ 'ip' => $ip, 'country' => Data::country( $ip ), 'public' => Ip::is_public( $ip ), 'allowed' => '' !== $ip && Guard::allowed( $ip ) ],
			'proxy'     => self::unknown_proxy(),
			'disabled'  => \Alastor\Core\Plugin::firewall_disabled(),
			'networks'  => null !== \Alastor\Core\Plugin::module( 'networks' ),
		];
	}

	/**
	 * Name of a header that shows a proxy nobody told ALASTOR about. Every visitor then
	 * seems to come from the proxy, so rules by address would hit the wrong people.
	 */
	public static function unknown_proxy(): string {
		$remote = Ip::normalize( (string) ( $_SERVER['REMOTE_ADDR'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		if ( Ip::in_any( $remote, (array) Settings::get( 'general.trusted_proxies', [] ) ) ) {
			return '';
		}
		foreach ( Ip::HEADERS as $header ) {
			if ( ! empty( $_SERVER[ 'HTTP_' . strtoupper( str_replace( '-', '_', $header ) ) ] ) ) {
				return $header;
			}
		}
		return '';
	}

	/** Error to show before blocking starts behind a proxy that is not set up. */
	public static function proxy_error(): ?\WP_Error {
		$header = self::unknown_proxy();
		return '' === $header ? null : new \WP_Error( 'alastor_proxy',
			/* translators: %s: name of an HTTP header. */
			sprintf( __( 'Your request carries the header %s, so the site seems to be behind a proxy. ALASTOR would see the address of the proxy instead of the visitor. Enter the proxy in the general settings first.', 'alastor' ), $header ),
			[ 'status' => 409 ]
		);
	}

	public function set_mode( \WP_REST_Request $q ): array|\WP_Error {
		$mode = $q->get_param( 'mode' );
		$old  = Settings::get( 'geo.mode' );
		Settings::update( 'geo', [ 'mode' => $mode ] );
		if ( $mode !== $old ) {
			Audit::log( 'geo.mode', 'geo', 'success', [ 'from' => $old, 'to' => $mode ], 'notice' );
		}
		$job = 'monitor' === $mode && self::due() ? Jobs::dispatch( 'geo_update' ) : 0;
		return $this->status() + [ 'job_id' => is_wp_error( $job ) ? 0 : $job ];
	}

	public function preview_enforce(): array|\WP_Error {
		$set = Settings::section( 'geo' );
		if ( 'monitor' !== $set['mode'] ) {
			return new \WP_Error( 'alastor_geo_mode', __( 'Watch first: switch on monitor mode, then start blocking.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( ! Data::ready() ) {
			return new \WP_Error( 'alastor_geo_data', __( 'The country data is not here yet. Wait for the download to finish.', 'alastor' ), [ 'status' => 409 ] );
		}
		$areas = array_keys( array_filter( [ 'login' => $set['login'], 'site' => $set['site'], 'paths' => $set['paths'] ], static fn( $r ) => 'none' !== $r['policy'] ) );
		if ( ! $areas ) {
			return new \WP_Error( 'alastor_geo_rules', __( 'There is no country rule yet. Save one first.', 'alastor' ), [ 'status' => 409 ] );
		}
		$proxy = self::proxy_error();
		if ( $proxy ) {
			return $proxy;
		}
		$labels  = [ 'login' => __( 'Sign-in', 'alastor' ), 'site' => __( 'Whole site', 'alastor' ), 'paths' => __( 'Chosen paths', 'alastor' ) ];
		$changes = [];
		foreach ( $areas as $area ) {
			$t         = Log::totals( time() - WEEK_IN_SECONDS, 'country', '', [ $area ] );
			$changes[] = [
				'label'  => $labels[ $area ],
				/* translators: 1: number of requests, 2: number of addresses. */
				'detail' => sprintf( __( 'Last 7 days: this rule matched %1$s requests from %2$s addresses.', 'alastor' ), number_format_i18n( $t['would_block']['hits'] + $t['would_challenge']['hits'] ), number_format_i18n( $t['would_block']['addresses'] + $t['would_challenge']['addresses'] ) ),
			];
		}
		$ip = Ip::client();
		if ( Ip::is_public( $ip ) && ! Ip::in_any( $ip, $set['allow'] ) ) {
			/* translators: %s: IP address. */
			$changes[] = [ 'label' => __( 'Always allowed', 'alastor' ), 'detail' => sprintf( __( 'Your address %s is added.', 'alastor' ), $ip ) ];
		}
		return [
			'summary'    => __( 'Requests that match your country rules are refused or asked for a code from now on.', 'alastor' ),
			'changes'    => $changes,
			'reversible' => true,
			'warnings'   => [
				__( 'Country data is not exact. Some visitors are assigned to the wrong country, and a VPN gets around the rule.', 'alastor' ),
				__( 'The page a blocked visitor sees contains a public link to DB-IP. The licence of the data requires it.', 'alastor' ),
			],
			'state'      => md5( (string) wp_json_encode( $set ) ),
		];
	}

	public function enforce(): array {
		$set = Settings::section( 'geo' );
		$ip  = Ip::client();
		if ( Ip::is_public( $ip ) && ! Ip::in_any( $ip, $set['allow'] ) ) {
			$set['allow'][] = $ip;
		}
		self::$confirmed = true;
		try {
			Settings::update( 'geo', [ 'mode' => 'block', 'allow' => $set['allow'] ] );
		} finally {
			self::$confirmed = false;
		}
		Audit::log( 'geo.mode', 'geo', 'success', [ 'from' => 'monitor', 'to' => 'block' ], 'notice' );
		return [ 'ok' => true, 'message' => __( 'Country rules are blocking now.', 'alastor' ) ];
	}

	/** What ALASTOR knows about one address, and how long the lookup took. */
	public function lookup( \WP_REST_Request $q ): array|\WP_Error {
		$ip = Ip::normalize( (string) $q->get_param( 'ip' ) );
		if ( '' === $ip ) {
			return new \WP_Error( 'alastor_invalid', __( 'Enter one IPv4 or IPv6 address.', 'alastor' ), [ 'status' => 400, 'fields' => [ 'ip' => __( 'Not an IP address.', 'alastor' ) ] ] );
		}
		$start   = hrtime( true );
		$country = Data::country( $ip );
		$time    = ( hrtime( true ) - $start ) / 1000;
		$lists   = (array) apply_filters( 'alastor_geo_lists', [], $ip );
		return [
			'ip'       => $ip,
			'public'   => Ip::is_public( $ip ),
			'country'  => $country,
			'ready'    => Data::ready(),
			'micros'   => round( $time, 1 ),
			'lists'    => array_values( $lists ),
			'allowed'  => Guard::allowed( $ip ),
			'owner'    => \Alastor\Core\Recovery::protects_ip( $ip ),
		];
	}

	public function overview(): array {
		$mode = Settings::get( 'geo.mode', 'off' );
		$t    = Log::totals( time() - WEEK_IN_SECONDS );
		$out  = [
			'state' => match ( true ) {
				'off' === $mode   => [ 'level' => 'off', 'text' => __( 'Country rules are off.', 'alastor' ) ],
				! Data::ready()   => [ 'level' => 'unknown', 'text' => __( 'Country rules are on, but the country data is not here yet.', 'alastor' ) ],
				Data::stale()     => [ 'level' => 'attention', 'text' => __( 'The country data is out of date.', 'alastor' ), 'checked_at' => Data::state()['built_at'] ],
				'block' === $mode => [ 'level' => 'ok', 'text' => __( 'Country rules are blocking.', 'alastor' ), 'checked_at' => Data::state()['built_at'] ],
				default           => [ 'level' => 'ok', 'text' => __( 'Country rules only watch.', 'alastor' ), 'checked_at' => Data::state()['built_at'] ],
			},
		];
		$stopped = $t['blocked']['hits'] + $t['challenged']['hits'];
		if ( $stopped ) {
			$out['back'] = [ [ 'label' => __( 'Stopped by country or list, 7 days', 'alastor' ), 'value' => $stopped, 'link' => '#/geo/log' ] ];
		}
		if ( 'off' !== $mode && ( Data::stale() || ! Data::ready() ) ) {
			$out['next'] = [ [ 'title' => __( 'Update the country data', 'alastor' ), 'why' => __( 'Country rules need current data.', 'alastor' ), 'link' => '#/geo', 'priority' => 3 ] ];
		}
		return $out;
	}

	public function commands(): array {
		return [ 'geo' => [ $this, 'cli' ] ];
	}

	/** wp alastor geo <address>, or wp alastor geo --update. */
	public function cli( array $args, array $assoc ): void {
		if ( isset( $assoc['update'] ) ) {
			$id = Jobs::dispatch( 'geo_update', [], 'cli' );
			if ( is_wp_error( $id ) ) {
				Cli::error( $id->get_error_message() );
				return;
			}
			$job = Jobs::run_to_end( $id );
			$job && 'failed' !== $job->state ? Cli::success( $job->state ) : Cli::error( $job->error ?? '' );
			return;
		}
		$ip = Ip::normalize( (string) ( $args[0] ?? '' ) );
		if ( '' === $ip ) {
			Cli::error( __( 'Give an IP address, or --update.', 'alastor' ) );
			return;
		}
		$country = Data::country( $ip );
		Cli::line( $ip . ': ' . ( '' === $country ? __( 'country not known', 'alastor' ) : $country . ' ' . Countries::name( $country ) ) );
		foreach ( (array) apply_filters( 'alastor_geo_lists', [], $ip ) as $list ) {
			Cli::line( $list['label'] );
		}
		Cli::line( 'IP Geolocation by DB-IP, https://db-ip.com' );
	}

	public function privacy(): array {
		return [
			[
				'data'        => __( 'Address, country, path and time of requests that matched a country rule or an address list', 'alastor' ),
				'purpose'     => __( 'Shows what was refused and why, so that mistakes can be found', 'alastor' ),
				'stored'      => __( 'In the database of this site', 'alastor' ),
				/* translators: %d: number of days. */
				'retention'   => sprintf( __( '%d days', 'alastor' ), (int) Settings::get( 'geo.keep_days', 14 ) ),
				'leaves_site' => false,
			],
			[
				'data'        => __( 'A keyed hash of the addresses from which a user confirmed a sign-in code', 'alastor' ),
				'purpose'     => __( 'Does not ask again from the same address', 'alastor' ),
				'stored'      => __( 'With the user account', 'alastor' ),
				'retention'   => __( '30 days', 'alastor' ),
				'leaves_site' => false,
			],
		];
	}

	public function uninstall(): void {
		foreach ( [ 'country', 'work', 'list' ] as $prefix ) {
			Files::clean( $prefix );
		}
		$dir = \Alastor\Core\Vault::dir( false );
		if ( null !== $dir && is_dir( "$dir/lists" ) ) {
			@rmdir( "$dir/lists" ); // phpcs:ignore
		}
	}
}
