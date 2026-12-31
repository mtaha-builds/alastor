<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Cli;
use Alastor\Core\Findings;
use Alastor\Core\Ip;
use Alastor\Core\Jetpack;
use Alastor\Core\Plugin;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Request protection inside WordPress. It starts in monitor mode. It is not a
 * filter in front of the server and cannot absorb a flood of traffic.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'firewall';
	}

	public function label(): string {
		return __( 'Firewall', 'alastor' );
	}

	public function defaults(): array {
		return [
			'mode'            => 'monitor',
			'rule_modes'      => [],
			'patches_block'   => false,
			'bans'            => true,
			'ban_after'       => 5,
			'ban_minutes'     => 60,
			'rate_per_minute' => 0,
			'probe_limit'     => 30,
			'decoys'          => true,
			'decoy_robots'    => false,
			'crawlers'        => 'off',
			'xmlrpc'          => 'allow',
			'hide_users'      => false,
			'rest'            => 'open',
			'rest_allow'      => [ 'oembed/1.0', 'contact-form-7/v1', 'wc/store' ],
			'direct'          => false,
			'keep_days'       => 30,
		];
	}

	public function sanitize( array $in, array $old ): array {
		$out = Settings::coerce( $in, $this->defaults() );
		if ( 'off' === $out['xmlrpc'] && 'off' !== ( $old['xmlrpc'] ?? '' ) && Jetpack::connected() ) {
			throw new \InvalidArgumentException( Jetpack::needs_xmlrpc() );
		}
		foreach ( [ 'mode' => [ 'off', 'monitor', 'block' ], 'crawlers' => [ 'off', 'monitor', 'block' ], 'xmlrpc' => [ 'allow', 'limited', 'off' ], 'rest' => [ 'open', 'members' ] ] as $key => $allowed ) {
			if ( ! in_array( $out[ $key ], $allowed, true ) ) {
				$out[ $key ] = $old[ $key ] ?? $this->defaults()[ $key ];
			}
		}
		foreach ( [ 'ban_after' => [ 1, 100 ], 'ban_minutes' => [ 1, 1440 ], 'probe_limit' => [ 0, 1000 ], 'keep_days' => [ 1, 365 ] ] as $key => [ $min, $max ] ) {
			$out[ $key ] = max( $min, min( $max, $out[ $key ] ) );
		}
		if ( $out['rate_per_minute'] && $out['rate_per_minute'] < 30 ) {
			throw new \InvalidArgumentException( __( 'Use 0 to switch the request limit off, or at least 30 requests a minute. One page can need several requests.', 'alastor' ) );
		}
		$out['rate_per_minute'] = max( 0, min( 10000, $out['rate_per_minute'] ) );
		$out['rule_modes']      = array_filter( $out['rule_modes'], static fn( $m, $id ) => is_string( $id ) && preg_match( '/^AL-[A-Z]{2}-[A-Z0-9-]{1,30}$/', $id ) && in_array( $m, [ 'off', 'monitor', 'block' ], true ), ARRAY_FILTER_USE_BOTH );
		$out['rest_allow']      = array_slice( array_values( array_unique( array_filter( array_map( static fn( $v ) => trim( (string) preg_replace( '~[^A-Za-z0-9_./-]~', '', (string) $v ), '/' ), $out['rest_allow'] ) ) ) ), 0, 100 );
		return $out;
	}

	public function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_fw_events (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  same char(32) NOT NULL DEFAULT '',
  ref varchar(20) NOT NULL DEFAULT '',
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  last_at bigint(20) unsigned NOT NULL DEFAULT 0,
  action varchar(10) NOT NULL DEFAULT '',
  category varchar(20) NOT NULL DEFAULT '',
  rule_id varchar(60) NOT NULL DEFAULT '',
  title varchar(200) NOT NULL DEFAULT '',
  score smallint(5) unsigned NOT NULL DEFAULT 0,
  matches text NULL,
  ip varchar(45) NOT NULL DEFAULT '',
  method varchar(20) NOT NULL DEFAULT '',
  path varchar(500) NOT NULL DEFAULT '',
  agent varchar(300) NOT NULL DEFAULT '',
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  partial tinyint(1) unsigned NOT NULL DEFAULT 0,
  hits int(10) unsigned NOT NULL DEFAULT 1,
  review varchar(10) NOT NULL DEFAULT 'new',
  PRIMARY KEY  (id),
  UNIQUE KEY same (same),
  KEY last_at (last_at),
  KEY created_at (created_at),
  KEY ip (ip),
  KEY rule_id (rule_id)
) $charset;",
			"CREATE TABLE {$prefix}alastor_fw_bans (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  ip varchar(45) NOT NULL DEFAULT '',
  reason varchar(250) NOT NULL DEFAULT '',
  rule_id varchar(60) NOT NULL DEFAULT '',
  source varchar(20) NOT NULL DEFAULT 'automatic',
  times int(10) unsigned NOT NULL DEFAULT 1,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  until bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY ip (ip),
  KEY until (until)
) $charset;",
			"CREATE TABLE {$prefix}alastor_fw_hits (
  k char(32) NOT NULL DEFAULT '',
  n int(10) unsigned NOT NULL DEFAULT 0,
  until bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (k),
  KEY until (until)
) $charset;",
		];
	}

	public function activate(): void {
		Ready::restart(); // Nothing was watched before.
	}

	public function boot(): void {
		Ready::hooks();
		add_filter( 'alastor_lockdown_firewall', static fn( $done, $on ) => Config::lockdown( (bool) $on ), 10, 2 );
		add_action( 'alastor_unlock', [ self::class, 'unlock' ] );
		add_action( Plugin::quiet() ? 'rest_api_init' : 'alastor_loaded', [ self::class, 'actions' ] ); // For the page of a finding only.
		add_action( 'admin_init', [ Proxy::class, 'note' ] );
		add_action( 'admin_init', [ Loader::class, 'refresh' ] );
		if ( ! Plugin::quiet() || get_option( 'alastor_fw_early' ) ) {
			Early::hooks();
		}
		Patches::hooks();
		Jetpack::hooks();
		if ( Plugin::firewall_disabled() ) {
			return;
		}
		Guard::run();
		if ( 'off' === Config::mode() ) {
			return;
		}
		Controls::hooks();
		add_action( 'template_redirect', [ Guard::class, 'not_found' ], 0 );
	}

	public static function unlock( array $what ): void {
		$ip = Ip::normalize( (string) ( $what['ip'] ?? '' ) );
		if ( ! empty( $what['all'] ) || '' !== $ip ) {
			Bans::lift( ! empty( $what['all'] ) ? '' : $ip );
		}
	}

	/** Actions on findings. */
	public static function actions(): void {
		$ip = static fn( array $f ): string => Ip::normalize( (string) ( $f['evidence']['ip'] ?? '' ) );
		Findings::register_action( 'firewall_block_ip', [
			'label'       => static fn() => __( 'Block this address for 90 days', 'alastor' ),
			'description' => static fn() => __( 'Puts the address on the block list of the firewall.', 'alastor' ),
			'danger'      => true,
			'types'       => [],
			'preview'     => static function ( array $f ) use ( $ip ): array|\WP_Error {
				$one = $ip( $f );
				if ( '' === $one ) {
					return new \WP_Error( 'alastor_no_ip', __( 'This finding has no address.', 'alastor' ) );
				}
				return [
					/* translators: %s: IP address. */
					'summary'    => sprintf( __( 'Requests from %s are refused for 90 days.', 'alastor' ), $one ),
					'changes'    => [ __( 'One new entry on the block list. It works in monitor mode too.', 'alastor' ) ],
					'reversible' => true,
					'warnings'   => [ __( 'Other people can share this address, for example in a mobile network.', 'alastor' ) ],
				];
			},
			'run'         => static function ( array $f ) use ( $ip ): array {
				try {
					/* translators: %d: number of the finding. */
					$row = Lists::add( 'block', $ip( $f ), sprintf( __( 'From finding %d', 'alastor' ), $f['id'] ), 90 );
				} catch ( \InvalidArgumentException $e ) {
					return [ 'ok' => false, 'message' => $e->getMessage() ];
				}
				/* translators: %s: IP address. */
				return [ 'ok' => true, 'message' => sprintf( __( '%s is blocked. You can remove it under Firewall, Addresses.', 'alastor' ), $row['range'] ) ];
			},
		] );
	}

	public function routes( Rest $r ): void {
		( new Routes() )->register( $r );
	}

	public function cron(): array {
		return [ 'alastor_firewall_daily' => [ 'interval' => 'daily', 'callback' => [ $this, 'daily' ], 'at' => '03:40' ] ];
	}

	public function daily(): void {
		Log::clean( (int) Config::get( 'keep_days' ) );
		Bans::clean();
		Patches::refresh();
		if ( Jetpack::needs_ranges() ) {
			Jetpack::refresh();
		}
	}

	public function overview(): array {
		$mode    = Config::mode();
		$from    = time() - WEEK_IN_SECONDS;
		$proxy   = Proxy::seen();
		$blocked = Log::count( 'blocked', $from );
		$seen    = Log::count( 'monitored', $from );
		$out     = [
			'state' => [
				'level'      => 'off' === $mode || $proxy ? 'attention' : 'ok',
				'text'       => match ( $mode ) {
					'block'   => __( 'The firewall blocks requests that look like attacks.', 'alastor' ),
					'monitor' => __( 'The firewall records what it would block and blocks only addresses on your list.', 'alastor' ),
					default   => Plugin::firewall_disabled() ? __( 'The firewall is switched off in wp-config.php.', 'alastor' ) : __( 'The firewall is off.', 'alastor' ),
				},
				'checked_at' => time(),
			],
			'back'  => [
				[ 'label' => __( 'Blocked requests, 7 days', 'alastor' ), 'value' => $blocked, 'detail' => '', 'link' => '#/firewall' ],
				[ 'label' => __( 'Would have been blocked, 7 days', 'alastor' ), 'value' => $seen, 'detail' => '', 'link' => '#/firewall' ],
			],
			'ahead' => [],
			'next'  => [],
		];
		$early = Early::report();
		$out['ahead'][] = [ 'label' => __( 'Start before WordPress', 'alastor' ), 'value' => [ 'on' => __( 'On', 'alastor' ), 'trial' => __( 'Trial run', 'alastor' ), 'broken' => __( 'Does not work', 'alastor' ) ][ $early['state'] ] ?? __( 'Off', 'alastor' ), 'detail' => '', 'link' => '#/firewall/settings' ];
		if ( 'broken' === $early['state'] ) {
			$out['state']['level'] = 'attention';
			$out['state']['text'] .= ' ' . __( 'The start before WordPress does not work.', 'alastor' );
		}
		if ( 'trial' === $early['state'] ) {
			$out['next'][] = [ 'title' => __( 'Keep the start before WordPress, or undo it', 'alastor' ), 'why' => __( 'The trial run ends by itself and takes everything back if you do nothing.', 'alastor' ), 'link' => '#/firewall/settings', 'priority' => 1 ];
		} elseif ( 'broken' === $early['state'] ) {
			$out['next'][] = [ 'title' => __( 'The start before WordPress does not work', 'alastor' ), 'why' => $early['fault'], 'link' => '#/firewall/settings', 'priority' => 2 ];
		}
		if ( Patches::active() ) {
			$out['ahead'][] = [ 'label' => __( 'Virtual patches in use', 'alastor' ), 'value' => count( Patches::active() ), 'detail' => __( 'Update these components', 'alastor' ), 'link' => '#/firewall/rules', 'level' => 'attention' ];
		}
		if ( Patches::early() && 'on' !== Loader::state() && 'off' !== $mode ) {
			$out['next'][] = [ 'title' => __( 'Switch on the early start of the firewall', 'alastor' ), 'why' => __( 'A virtual patch for a plugin on this site works only with it.', 'alastor' ), 'link' => '#/firewall/settings', 'priority' => 1 ];
		}
		if ( $proxy ) {
			$out['next'][] = [ 'title' => __( 'Tell ALASTOR about your proxy', 'alastor' ), 'why' => __( 'All visitors seem to share one address, so automatic bans and request limits are paused.', 'alastor' ), 'link' => '#/firewall/settings', 'priority' => 1 ];
		}
		if ( ! $proxy && Jetpack::needs_ranges() && ! Jetpack::ranges() ) {
			$out['state']['level'] = 'attention';
			$out['next'][]         = [ 'title' => __( 'Automatic bans are paused', 'alastor' ), 'why' => __( 'Jetpack is connected, and the list of its addresses has not been loaded yet. ALASTOR still refuses single requests and tries to load the list every day.', 'alastor' ), 'link' => '#/firewall', 'priority' => 2 ];
		}
		$ready = Ready::state();
		if ( $ready ) {
			$out['next'][] = [ 'id' => 'firewall-block', 'title' => __( 'The firewall could block now', 'alastor' ), 'why' => __( 'It has watched for some days without a wrong hit. You decide.', 'alastor' ), 'link' => '#/firewall', 'priority' => 3, 'suggest' => $ready ];
		} elseif ( 'monitor' === $mode && ! Ready::hidden() ) {
			$out['next'][] = [ 'title' => __( 'Look at the firewall list, then switch blocking on', 'alastor' ), 'why' => __( 'In monitor mode attacks are recorded and still reach your plugins.', 'alastor' ), 'link' => '#/firewall', 'priority' => 3 ];
		} elseif ( 'off' === $mode ) {
			$out['next'][] = [ 'title' => __( 'Switch the firewall to monitor mode', 'alastor' ), 'why' => __( 'It is off and records nothing.', 'alastor' ), 'link' => '#/firewall', 'priority' => 2 ];
		}
		return $out;
	}

	public function commands(): array {
		return [ 'firewall' => [ $this, 'cli' ] ];
	}

	/** wp alastor firewall [status|mode <off|monitor|block>|events|unban <ip|all>|early-off] */
	public function cli( array $args, array $assoc ): void {
		switch ( $args[0] ?? 'status' ) {
			case 'mode':
				if ( ! in_array( $args[1] ?? '', [ 'off', 'monitor', 'block' ], true ) ) {
					Cli::error( 'Use: wp alastor firewall mode <off|monitor|block>' );
				}
				Settings::update( 'firewall', [ 'mode' => $args[1] ] );
				Cli::success( 'Mode: ' . Config::mode() );
				break;
			case 'events':
				$rows = array_map( static fn( $e ) => [ 'time' => gmdate( 'Y-m-d H:i', $e['last_at'] ) ] + $e, Log::query( [ 'per_page' => 50 ] )['items'] );
				Cli::table( $rows, [ 'time', 'action', 'rule_id', 'ip', 'method', 'path', 'hits', 'ref' ], $assoc );
				break;
			case 'unban':
				$ip = $args[1] ?? '';
				if ( 'all' !== $ip && '' === Ip::normalize( $ip ) ) {
					Cli::error( 'Use: wp alastor firewall unban <ip|all>' );
				}
				Bans::lift( 'all' === $ip ? '' : Ip::normalize( $ip ) );
				Cli::success( 'Lifted.' );
				break;
			case 'early-off':
				$done = Early::stop( 'command' );
				is_wp_error( $done ) ? Cli::error( $done->get_error_message() ) : Cli::success( 'The start before WordPress is off.' );
				break;
			case 'status':
				Cli::line( 'Mode: ' . Config::mode() . ( Config::in_lockdown() ? ' (lockdown)' : '' ) );
				Cli::line( 'Banned addresses: ' . Bans::count() );
				Cli::line( 'Early start: ' . Loader::state() );
				Cli::line( 'Start before WordPress: ' . Early::report()['state'] );
				break;
			default:
				Cli::error( 'Use: wp alastor firewall [status|mode|events|unban|early-off]' );
		}
	}

	public function privacy(): array {
		$early = 'off' === Early::report()['state'] ? [] : [
			[ 'data' => __( 'Your firewall lists, banned addresses, the addresses of signed-in administrators and a fingerprint of each open sign-in of people who may write posts, with the time each entry ends', 'alastor' ), 'purpose' => __( 'The start before WordPress works without the database, so it needs a copy', 'alastor' ), 'stored' => __( 'A closed file in wp-content', 'alastor' ), 'retention' => __( 'Renewed all the time, deleted when you switch the start before WordPress off', 'alastor' ), 'leaves_site' => false ],
			[ 'data' => __( 'IP address, address of the page and browser name of a request that matched a rule before WordPress started, without the suspicious text', 'alastor' ), 'purpose' => __( 'Moves into the request list of the firewall', 'alastor' ), 'stored' => __( 'A closed file in wp-content', 'alastor' ), 'retention' => __( 'Until WordPress runs the next time, usually seconds', 'alastor' ), 'leaves_site' => false ],
		];
		return [
			...$early,
			[ 'data' => __( 'IP address, address of the page, browser name and a short part of the suspicious text', 'alastor' ), 'purpose' => __( 'Shows what the firewall blocked or would have blocked, and requests that were too large to check completely. Normal requests are not stored.', 'alastor' ), 'stored' => __( 'Your database', 'alastor' ), 'retention' => sprintf( /* translators: %d: days. */ __( '%d days', 'alastor' ), (int) Config::get( 'keep_days' ) ), 'leaves_site' => false ],
			[ 'data' => __( 'Banned IP addresses', 'alastor' ), 'purpose' => __( 'Keeps attackers away for a while', 'alastor' ), 'stored' => __( 'Your database', 'alastor' ), 'retention' => __( 'Until the ban is over and at least a week old', 'alastor' ), 'leaves_site' => false ],
			[ 'data' => __( 'IP address of a visitor who claims to be a search engine', 'alastor' ), 'purpose' => __( 'DNS lookup by your server, only when the crawler check is on', 'alastor' ), 'stored' => __( 'Your database', 'alastor' ), 'retention' => __( '7 days', 'alastor' ), 'leaves_site' => true ],
		];
	}

	public function deactivate(): void {
		Loader::remove();
		Early::stop( 'deactivate' );
	}

	public function uninstall(): void {
		Loader::remove();
		Early::stop( 'uninstall' );
	}
}
