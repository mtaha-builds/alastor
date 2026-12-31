<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Tripwires;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Cli;
use Alastor\Core\Findings;
use Alastor\Core\Plugin;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Tripwires: things nobody has a reason to touch. Whoever does is worth a look.
 */
final class Module extends \Alastor\Core\Module {

	private const WIRES = [ 'names', 'file', 'setting' ];

	public function id(): string {
		return 'tripwires';
	}

	public function label(): string {
		return __( 'Tripwires', 'alastor' );
	}

	public function defaults(): array {
		return [
			'names_on'    => true,
			'names'       => [ 'administrator', 'wpadmin', 'webadmin', 'siteadmin', 'sysadmin' ],
			'names_ban'   => false,
			'file_on'     => true,
			'file_ban'    => false,
			'setting_on'  => true,
			'setting_ban' => false,
			'ban_minutes' => 60,
		];
	}

	public function sanitize( array $in, array $old ): array {
		$out   = Settings::coerce( $in, $this->defaults() );
		$known = (array) ( $old['names'] ?? $this->defaults()['names'] );
		$names = [];
		foreach ( $out['names'] as $name ) {
			$name = Watch::name( is_scalar( $name ) ? (string) $name : '' );
			if ( '' === $name || in_array( $name, $names, true ) ) {
				continue;
			}
			if ( mb_strlen( $name ) < 3 || mb_strlen( $name ) > 60 || sanitize_user( $name, true ) !== $name ) {
				/* translators: %s: user name. */
				throw new \InvalidArgumentException( sprintf( __( '"%s" cannot be a user name. Use 3 to 60 letters, digits, spaces or . _ - @', 'alastor' ), $name ) );
			}
			if ( ! in_array( $name, $known, true ) && ( get_user_by( 'login', $name ) || get_user_by( 'email', $name ) ) ) {
				/* translators: %s: user name. */
				throw new \InvalidArgumentException( sprintf( __( 'An account of this site uses "%s". A decoy must be a name nobody has.', 'alastor' ), $name ) );
			}
			$names[] = $name;
		}
		if ( count( $names ) > 50 ) {
			throw new \InvalidArgumentException( __( 'Use at most 50 decoy names.', 'alastor' ) );
		}
		$out['names']       = $names;
		$out['ban_minutes'] = max( 5, min( 1440, $out['ban_minutes'] ) );
		return $out;
	}

	public function schema( string $charset, string $prefix ): array {
		return Hits::schema( $charset, $prefix );
	}

	public function boot(): void {
		add_action( 'alastor_settings_saved', static function ( string $section ): void {
			if ( 'tripwires' === $section ) {
				Decoys::sync();
			}
		} );
		Watch::hooks();
	}

	public function cron(): array {
		return [
			'alastor_tripwires_check' => [ 'interval' => Settings::get( 'tripwires.file_on', true ) || Settings::get( 'tripwires.setting_on', true ) ? 'alastor_15min' : 'off', 'callback' => [ self::class, 'check' ] ],
			'alastor_tripwires_daily' => [ 'interval' => 'daily', 'callback' => [ Hits::class, 'purge' ] ],
		];
	}

	public static function check(): void {
		Decoys::sync();
		Decoys::check();
	}

	public function activate(): void {
		Decoys::sync();
	}

	public function deactivate(): void {
		Decoys::disarm( 'file' );
		Decoys::disarm( 'setting' );
	}

	public function uninstall(): void {
		$this->deactivate();
	}

	public function routes( Rest $r ): void {
		$wire = [ 'wire' => [ 'type' => 'string', 'enum' => self::WIRES, 'required' => true ] ];
		$r->get( '/tripwires', [ $this, 'status' ] );
		$r->get( '/tripwires/hits', static fn( \WP_REST_Request $q ) => Hits::query( $q->get_params() ), [ 'wire' => [ 'type' => 'string', 'enum' => [ '', ...self::WIRES ] ], 'page' => 'integer', 'per_page' => 'integer', 'orderby' => 'string', 'order' => 'string' ] );
		$r->post( '/tripwires/check', function (): array|\WP_Error {
			if ( Decoys::held() ) {
				return new \WP_Error( 'alastor_tripwire_busy', __( 'A test is running, so nothing was compared. Try again in a minute.', 'alastor' ), [ 'status' => 409 ] );
			}
			self::check();
			return $this->status();
		} );
		$r->post( '/tripwires/test', static fn( \WP_REST_Request $q ) => Plugin::disabled()
			? new \WP_Error( 'alastor_disabled', __( 'ALASTOR is switched off in wp-config.php, so nothing is watched.', 'alastor' ), [ 'status' => 409 ] )
			: Trial::run( (string) $q['wire'] ), $wire );
		$place = [ 'wire' => [ 'type' => 'string', 'enum' => [ 'file', 'setting' ], 'required' => true ] ];
		$r->confirmed( '/tripwires/renew', static function ( \WP_REST_Request $q ): array|\WP_Error {
			$id = (string) $q['wire'];
			if ( ! Settings::get( "tripwires.{$id}_on" ) ) {
				return new \WP_Error( 'alastor_tripwire_off', __( 'This tripwire is off. Switch it on first.', 'alastor' ), [ 'status' => 409 ] );
			}
			$s = Decoys::state( $id );
			if ( 'file' === $id ) {
				return [
					'summary'    => __( 'ALASTOR places a new decoy file with a new random name and watches that one.', 'alastor' ),
					/* translators: %s: file. */
					'changes'    => $s ? [ sprintf( __( 'The old decoy goes: %s', 'alastor' ), Decoys::rel( $s ) ) ] : [],
					'warnings'   => $s && $s['tripped'] ? [ __( 'If the old file was changed, it goes to quarantine, where you can still look at it. Files that somebody added to its folder stay.', 'alastor' ) ] : [],
					'reversible' => false,
					'state'      => md5( (string) wp_json_encode( $s ) ),
				];
			}
			return [
				'summary'    => __( 'ALASTOR stores a new decoy setting with a new random name and value and watches that one.', 'alastor' ),
				/* translators: %s: name of the setting. */
				'changes'    => $s ? [ sprintf( __( 'The old decoy goes: %s', 'alastor' ), $s['name'] ) ] : [],
				'warnings'   => [],
				'reversible' => false,
				'state'      => md5( (string) wp_json_encode( $s ) ),
			];
		}, static fn( \WP_REST_Request $q ) => Decoys::renew( (string) $q['wire'] ), $place );
	}

	/** No decoy file is placed where the server ignores .htaccess. That is no fault to repair. */
	private static function unfit( string $id, array $state ): bool {
		return 'file' === $id && ! $state && ! \Alastor\Core\Host::reads_htaccess();
	}

	public function status(): array {
		$totals = Hits::totals( time() - 30 * DAY_IN_SECONDS );
		$wires  = [];
		foreach ( self::WIRES as $id ) {
			$s       = 'names' === $id ? [] : Decoys::state( $id );
			$checked = 'names' === $id ? [ 'at' => null, 'problem' => '' ] : Decoys::checked( $id );
			if ( 'names' !== $id && ! $s ) { // An old check says nothing when there is no decoy now.
				$checked = [ 'at' => null, 'problem' => $checked['problem'] ?: ( self::unfit( $id, $s ) ? Decoys::unfit_text() : __( 'There is no decoy now. Select "Check now" to place one.', 'alastor' ) ) ];
			}
			$names   = 'names' === $id ? (array) Settings::get( 'tripwires.names', [] ) : [];
			$used    = array_values( array_filter( $names, static fn( $n ) => get_user_by( 'login', $n ) || get_user_by( 'email', $n ) ) );
			$on      = (bool) Settings::get( "tripwires.{$id}_on" );
			$missing = 'names' === $id ? count( $used ) === count( $names ) : ! $s;
			$wires[] = [
				'id'         => $id,
				'on'         => $on,
				'ban'        => (bool) Settings::get( "tripwires.{$id}_ban" ),
				'state'      => ! $on || Plugin::disabled() || self::unfit( $id, $s ) ? 'off' : ( ! empty( $s['tripped'] ) ? 'tripped' : ( $missing || '' !== $checked['problem'] ? 'problem' : ( 'names' !== $id && $checked['at'] < time() - 2 * HOUR_IN_SECONDS ? 'stale' : 'armed' ) ) ),
				'what'       => 'names' === $id ? implode( ', ', array_diff( $names, $used ) ) : ( $s ? ( 'file' === $id ? Decoys::rel( $s ) : $s['name'] ) : '' ),
				'used'       => $used,
				'placed_at'  => $s['at'] ?? null,
				'checked_at' => $checked['at'],
				'problem'    => $checked['problem'],
				'unseen'     => 'file' === $id && false === Decoys::web(),
				'tripped_at' => ( $s['tripped'] ?? 0 ) ?: null,
				'how'        => ! empty( $s['how'] ) ? Hits::label( $s['how'] ) : '',
			] + $totals[ $id ];
		}
		$fw = Plugin::module( 'firewall' );
		return [
			'wires'    => $wires,
			'findings' => Findings::query( [ 'module' => 'tripwires', 'status' => 'open', 'per_page' => 1 ] )['total'],
			// Bans are kept by the firewall and work only while it is on.
			'firewall' => ! $fw || Plugin::firewall_disabled() || 'off' === Settings::get( 'firewall.mode' ) ? 'off' : ( \Alastor\Firewall\Proxy::unclear() ? 'proxy' : 'on' ),
			'decoy_addresses' => $fw && Settings::get( 'firewall.decoys' ),
			'accounts' => class_exists( \Alastor\Accounts\Admins::class ) && Plugin::module( 'persistence' ) ? [ 'hourly' => (bool) Settings::get( 'persistence.quick', true ), 'checked_at' => \Alastor\Persistence\Store::states()['admins']['checked_at'] ?? null ] : null,
		];
	}

	public function overview(): array {
		$back    = [];
		$next    = [];
		$level   = 'ok';
		$text    = __( 'No tripwire was set off by a change.', 'alastor' );
		$at      = [];
		$on      = 0;
		foreach ( [ 'file', 'setting' ] as $id ) {
			if ( ! Settings::get( "tripwires.{$id}_on" ) ) {
				continue;
			}
			++$on;
			$s = Decoys::state( $id );
			$c = Decoys::checked( $id );
			if ( self::unfit( $id, $s ) ) {
				--$on;
				continue;
			}
			if ( ! empty( $s['tripped'] ) ) {
				$level  = 'problem';
				$text   = Hits::label( $s['how'] );
				$next[] = [ 'title' => Hits::label( $s['how'] ), 'why' => __( 'Nothing on this site has a reason to touch it. Look at the finding, then place a new decoy.', 'alastor' ), 'link' => '#/tripwires', 'priority' => 1 ];
			} elseif ( 'problem' !== $level && ( ! $s || ! $c['at'] || '' !== $c['problem'] ) ) {
				$level = 'unknown';
				$text  = $c['problem'] ?: __( 'A decoy was not checked yet.', 'alastor' );
			}
			$at[] = $c['at'];
		}
		$totals = Hits::totals( time() - WEEK_IN_SECONDS );
		$count  = array_sum( array_column( $totals, 'count' ) );
		if ( $count ) {
			$back[] = [ 'label' => __( 'Tripwire alarms', 'alastor' ), 'value' => $count, 'detail' => __( 'In the last 7 days', 'alastor' ), 'link' => '#/tripwires' ];
		}
		return [ 'state' => $on ? [ 'level' => $level, 'text' => $text, 'checked_at' => array_filter( $at ) ? min( array_filter( $at ) ) : null ] : [ 'level' => 'off', 'text' => __( 'No tripwire is set.', 'alastor' ), 'checked_at' => null ] ] + [ 'back' => $back, 'next' => $next ];
	}

	public function commands(): array {
		return [ 'tripwires' => [ $this, 'cli' ] ];
	}

	/** wp alastor tripwires [--check] */
	public function cli( array $args, array $assoc ): void {
		if ( ! empty( $assoc['check'] ) ) {
			self::check();
		}
		Cli::table( array_map( static fn( $w ) => [ 'tripwire' => $w['id'], 'state' => $w['state'], 'what' => $w['what'], 'alarms_30_days' => $w['count'] ], $this->status()['wires'] ), [ 'tripwire', 'state', 'what', 'alarms_30_days' ], $assoc );
	}

	public function privacy(): array {
		return [ [ 'data' => __( 'IP address, browser name, time and the decoy that was touched', 'alastor' ), 'purpose' => __( 'Shows who set off a tripwire', 'alastor' ), 'stored' => __( 'Database of this site', 'alastor' ), 'retention' => __( '90 days', 'alastor' ), 'leaves_site' => false ] ];
	}
}
