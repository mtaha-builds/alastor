<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Edge;

use Alastor\Core\Audit;
use Alastor\Core\Ip;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/** The connection to the owner's account: connect, read, "under attack", disconnect. */
final class Edge {

	private const STATE = 'alastor_edge_state';
	private const READ  = [ 'security_level', 'ssl', 'always_use_https', 'min_tls_version', 'browser_check', 'development_mode' ];

	public static function state(): array {
		$s = get_option( self::STATE, [] );
		return is_array( $s ) ? $s : [];
	}

	private static function save( array $s ): void {
		update_option( self::STATE, $s, false );
	}

	public static function connected(): bool {
		return ! empty( self::state()['zone_id'] );
	}

	/** False when the saved token is gone or can no longer be decrypted, for instance after the WordPress salts changed. */
	public static function has_token(): bool {
		return (bool) Settings::secret( 'edge.token' );
	}

	public static function host(): string {
		return strtolower( rtrim( (string) wp_parse_url( home_url(), PHP_URL_HOST ), '.' ) );
	}

	/** Path of the connected zone, for the API. */
	public static function zone( string $rest = '' ): string {
		return '/zones/' . ( self::state()['zone_id'] ?? '' ) . $rest;
	}

	/** Checks the token with read requests only, finds the website, then stores the token encrypted. */
	public static function connect( string $token ): array|\WP_Error {
		$token   = trim( $token );
		$problem = Cloudflare::token_problem( $token );
		if ( $problem ) {
			return new \WP_Error( 'alastor_invalid', $problem, [ 'status' => 400, 'fields' => [ 'token' => $problem ] ] );
		}
		if ( self::connected() && self::has_token() ) {
			return new \WP_Error( 'alastor_edge_connected', __( 'An account is connected already. Disconnect it first.', 'alastor' ), [ 'status' => 409 ] );
		}
		$zones = Cloudflare::call( 'GET', '/zones?per_page=50', null, $token );
		if ( is_wp_error( $zones ) ) {
			Audit::log( 'edge.connected', 'cloudflare', 'failed', [ 'reason' => $zones->get_error_message() ], 'notice' );
			return $zones;
		}
		$zone = Cloudflare::pick_zone( (array) $zones['result'], self::host() );
		if ( ! $zone ) {
			/* translators: 1: number of websites, 2: host name of this site. */
			return new \WP_Error( 'alastor_edge_zone', sprintf( __( 'The token can see %1$d websites at Cloudflare, but none of them is %2$s. Add the website at Cloudflare first, or allow the token to use it.', 'alastor' ), count( (array) $zones['result'] ), self::host() ), [ 'status' => 409 ] );
		}
		foreach ( [ '/settings/security_level' => __( 'Zone Settings: Edit', 'alastor' ), '/firewall/access_rules/rules?per_page=1' => __( 'Firewall Services: Edit', 'alastor' ) ] as $path => $name ) {
			$try = Cloudflare::call( 'GET', '/zones/' . $zone['id'] . $path, null, $token );
			if ( is_wp_error( $try ) ) {
				/* translators: 1: name of a permission, 2: error text. */
				return new \WP_Error( 'alastor_edge_permission', sprintf( __( 'ALASTOR could not use the permission "%1$s". %2$s', 'alastor' ), $name, $try->get_error_message() ), [ 'status' => 409 ] );
			}
		}
		Settings::update( 'edge', [ 'token' => $token ] );
		$old = self::state();
		if ( isset( $old['zone_id'] ) && $old['zone_id'] !== $zone['id'] ) {
			Blocks::forget(); // They belong to another website, which this token does not manage.
		}
		self::save( [
			'zone_id'      => $zone['id'],
			'zone_name'    => $zone['name'],
			'zones'        => (int) ( $zones['result_info']['total_count'] ?? count( (array) $zones['result'] ) ),
			'connected_at' => time(),
		] + ( isset( $old['attack'] ) && $old['zone_id'] === $zone['id'] ? [ 'attack' => $old['attack'] ] : [] ) );
		Audit::log( 'edge.connected', $zone['name'], 'success', [], 'notice' );
		return self::refresh();
	}

	/** Reads the current settings. Each one that fails is reported as unread, never as off. */
	public static function refresh(): array|\WP_Error {
		$s = self::state();
		if ( ! self::connected() ) {
			return self::not_connected();
		}
		$zone = Cloudflare::call( 'GET', self::zone() );
		if ( is_wp_error( $zone ) ) {
			$s['error'] = [ 'text' => $zone->get_error_message(), 'at' => time() ];
			self::save( $s );
			return $zone;
		}
		$z      = (array) $zone['result'];
		$values = [];
		foreach ( self::READ as $id ) {
			$one           = Cloudflare::call( 'GET', self::zone( '/settings/' . $id ) );
			$values[ $id ] = is_wp_error( $one ) || ! is_scalar( $one['result']['value'] ?? null ) ? null : sanitize_text_field( (string) $one['result']['value'] );
		}
		$s = self::state();
		unset( $s['error'] );
		$s['plan']       = sanitize_text_field( (string) ( $z['plan']['name'] ?? '' ) );
		$s['status']     = sanitize_key( (string) ( $z['status'] ?? '' ) );
		$s['paused']     = ! empty( $z['paused'] );
		$s['proxied']    = self::proxied();
		$s['values']     = $values;
		$s['checked_at'] = time();
		if ( isset( $s['attack'] ) && null !== $values['security_level'] && 'under_attack' !== $values['security_level'] ) {
			unset( $s['attack'] ); // Turned off in the Cloudflare dashboard.
		}
		self::save( $s );
		return $s;
	}

	/** Do visitors reach this site through Cloudflare? Null when the name has no public address. */
	private static function proxied(): ?bool {
		$ips    = @gethostbynamel( self::host() ) ?: []; // phpcs:ignore
		$ips    = array_filter( $ips, [ Ip::class, 'is_public' ] );
		$ranges = $ips ? Cloudflare::ranges() : [];
		return $ranges ? Ip::in_any( reset( $ips ), $ranges ) : null;
	}

	/* ---------- Under attack mode ---------- */

	private static function level(): string|\WP_Error {
		$now = Cloudflare::call( 'GET', self::zone( '/settings/security_level' ) );
		return is_wp_error( $now ) ? $now : sanitize_key( (string) ( $now['result']['value'] ?? '' ) );
	}

	public static function attack_preview( bool $on, int $hours ): array|\WP_Error {
		if ( ! self::connected() ) {
			return self::not_connected();
		}
		$level = self::level();
		if ( is_wp_error( $level ) ) {
			return $level;
		}
		if ( $on === ( 'under_attack' === $level ) ) {
			self::refresh();
			return new \WP_Error( 'alastor_edge_same', $on ? __( 'Under attack mode is on already.', 'alastor' ) : __( 'Under attack mode is off already.', 'alastor' ), [ 'status' => 409 ] );
		}
		$back = self::state()['attack']['previous'] ?? 'medium';
		if ( $on ) {
			return [
				/* translators: %s: website name. */
				'summary'    => sprintf( __( 'Cloudflare will show a short check page to every visitor of %s before the site opens.', 'alastor' ), self::state()['zone_name'] ),
				'changes'    => [
					[ 'label' => __( 'Security level at Cloudflare', 'alastor' ), 'from' => $level, 'to' => 'under_attack' ],
					$hours > 0
						/* translators: %d: number of hours. */
						? sprintf( _n( 'ALASTOR turns it off again after %d hour.', 'ALASTOR turns it off again after %d hours.', $hours, 'alastor' ), $hours )
						: __( 'It stays on until you turn it off.', 'alastor' ),
				],
				'reversible' => true,
				'warnings'   => [
					__( 'It applies to the whole Cloudflare website, including subdomains that run through Cloudflare.', 'alastor' ),
					__( 'Visitors without JavaScript cannot pass. Payment notices, apps, feeds and other automatic requests may be stopped, and so may the scheduled tasks of this site.', 'alastor' ),
				],
				'state'      => $level,
			];
		}
		return [
			'summary'    => __( 'Visitors open the site directly again, without the check page.', 'alastor' ),
			'changes'    => [ [ 'label' => __( 'Security level at Cloudflare', 'alastor' ), 'from' => $level, 'to' => $back ] ],
			'reversible' => true,
			'warnings'   => [ __( 'If the attack is still going on, the site may become slow or unreachable.', 'alastor' ) ],
			'state'      => $level,
		];
	}

	public static function attack( bool $on, int $hours, string $by = 'admin' ): array|\WP_Error {
		if ( ! self::connected() ) {
			return self::not_connected();
		}
		$level = self::level();
		if ( is_wp_error( $level ) ) {
			return $level;
		}
		$s  = self::state();
		$to = $on ? 'under_attack' : ( $s['attack']['previous'] ?? 'medium' );
		if ( $on && 'under_attack' !== $level ) {
			// Stored before the change, so the way back is known even if the answer gets lost.
			$s['attack'] = [ 'previous' => $level ?: 'medium', 'since' => time(), 'until' => $hours > 0 ? time() + $hours * HOUR_IN_SECONDS : 0 ];
			self::save( $s );
		}
		if ( $on || 'under_attack' === $level ) {
			$set = Cloudflare::call( 'PATCH', self::zone( '/settings/security_level' ), [ 'value' => $to ] );
			$ok  = ! is_wp_error( $set ) && $to === ( $set['result']['value'] ?? '' );
			Audit::log( $on ? 'edge.attack_on' : 'edge.attack_off', $s['zone_name'], $ok ? 'success' : 'failed', [ 'from' => $level, 'to' => $to, 'by' => $by, 'hours' => $hours ], $ok ? 'notice' : 'warning' );
			if ( ! $ok ) {
				if ( $on && is_wp_error( $set ) && ( $set->get_error_data()['http_status'] ?? 0 ) >= 400 && ( $set->get_error_data()['http_status'] ?? 0 ) < 500 ) {
					unset( $s['attack'] ); // Refused, so nothing changed.
					self::save( $s );
				}
				return is_wp_error( $set ) ? $set : new \WP_Error( 'alastor_edge_answer', __( 'Cloudflare did not confirm the change. Read the settings again to see the current state.', 'alastor' ), [ 'status' => 502 ] );
			}
		}
		if ( ! $on ) {
			unset( $s['attack'] );
		}
		$s['values']['security_level'] = $to;
		self::save( $s );
		return [ 'ok' => true, 'message' => $on ? __( 'Under attack mode is on. Cloudflare may need a moment to apply it.', 'alastor' ) : __( 'Under attack mode is off. The earlier level is back.', 'alastor' ) ];
	}

	/** Turns the mode off when its time is over. Runs every 15 minutes. */
	public static function end_attack(): void {
		$until = (int) ( self::state()['attack']['until'] ?? 0 );
		if ( $until > 0 && $until <= time() ) {
			self::attack( false, 0, 'schedule' );
		}
	}

	/* ---------- Disconnect ---------- */

	public static function disconnect_preview( bool $rules ): array|\WP_Error {
		if ( ! self::connected() ) {
			return self::not_connected();
		}
		$n     = Blocks::count_active();
		$rules = $rules && self::has_token();
		$c = [ __( 'ALASTOR deletes the saved token from this site.', 'alastor' ) ];
		if ( isset( self::state()['attack'] ) && self::has_token() ) {
			$c[] = __( 'Under attack mode is turned off and the earlier level is put back.', 'alastor' );
		}
		if ( $rules && $n ) {
			/* translators: %d: number of rules. */
			$c[] = sprintf( _n( '%d block made by ALASTOR is removed at Cloudflare.', '%d blocks made by ALASTOR are removed at Cloudflare.', $n, 'alastor' ), $n );
		}
		return [
			'summary'    => __( 'ALASTOR stops using your Cloudflare account. Your website stays at Cloudflare with its other settings.', 'alastor' ),
			'changes'    => $c,
			'reversible' => true,
			'warnings'   => array_merge(
				[ __( 'The token itself stays valid at Cloudflare until you delete it there.', 'alastor' ) ],
				/* translators: %d: number of rules. */
				! $rules && $n ? [ sprintf( _n( '%d block stays active at Cloudflare. You can then remove it only in the Cloudflare dashboard.', '%d blocks stay active at Cloudflare. You can then remove them only in the Cloudflare dashboard.', $n, 'alastor' ), $n ) ] : []
			),
		];
	}

	public static function disconnect( bool $rules ): array|\WP_Error {
		if ( ! self::connected() ) {
			return self::not_connected();
		}
		$rules = $rules && self::has_token(); // Without a token nothing can be changed there; the preview says so.
		if ( isset( self::state()['attack'] ) && self::has_token() ) {
			$off = self::attack( false, 0 );
			if ( is_wp_error( $off ) ) {
				return $off;
			}
		}
		if ( $rules ) {
			$left = Blocks::remove_all();
			if ( $left ) {
				/* translators: %d: number of rules. */
				return new \WP_Error( 'alastor_edge_left', sprintf( _n( '%d block could not be removed, so the account stays connected. Try again, or disconnect without removing the blocks.', '%d blocks could not be removed, so the account stays connected. Try again, or disconnect without removing the blocks.', $left, 'alastor' ), $left ), [ 'status' => 502 ] );
			}
		}
		$name = self::state()['zone_name'];
		Settings::update( 'edge', [ 'token' => [ 'clear' => true ], 'auto_push' => false ] );
		delete_option( self::STATE );
		Blocks::forget();
		Audit::log( 'edge.disconnected', $name, 'success', [ 'rules_removed' => $rules ], 'notice' );
		return [ 'ok' => true, 'message' => __( 'The account is disconnected and the token is deleted from this site.', 'alastor' ) ];
	}

	public static function not_connected(): \WP_Error {
		return new \WP_Error( 'alastor_edge_off', __( 'No Cloudflare account is connected.', 'alastor' ), [ 'status' => 409 ] );
	}
}
