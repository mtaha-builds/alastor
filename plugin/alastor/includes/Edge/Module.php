<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Edge;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Crypto;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Protection in front of the server, through the owner's own Cloudflare account.
 * ALASTOR runs on the web server and is not a network of its own.
 */
final class Module extends \Alastor\Core\Module {

	private const HOURS = [ 0, 1, 6, 24, 72 ];

	public function id(): string {
		return 'edge';
	}

	public function label(): string {
		return __( 'Network protection', 'alastor' );
	}

	public function defaults(): array {
		return [ 'token' => '', 'auto_push' => false, 'mode' => 'block' ];
	}

	public function secrets(): array {
		return [ 'token' ];
	}

	public function sanitize( array $in, array $old ): array {
		$raw = is_string( $in['token'] ?? '' ) ? trim( (string) ( $in['token'] ?? '' ) ) : '';
		$in  = Settings::coerce( $in, $this->defaults() );
		if ( '' !== $raw && ! Crypto::is_encrypted( $raw ) && Cloudflare::token_problem( $raw ) ) {
			throw new \InvalidArgumentException( Cloudflare::token_problem( $raw ) );
		}
		$in['token'] = $raw;
		$in['mode']  = in_array( $in['mode'], [ 'block', 'managed_challenge' ], true ) ? $in['mode'] : 'block';
		return $in;
	}

	public function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_edge_blocks (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  remote_id varchar(64) NOT NULL DEFAULT '',
  ip varchar(45) NOT NULL DEFAULT '',
  mode varchar(20) NOT NULL DEFAULT '',
  source varchar(10) NOT NULL DEFAULT '',
  note varchar(200) NOT NULL DEFAULT '',
  state varchar(10) NOT NULL DEFAULT '',
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  expires_at bigint(20) unsigned NOT NULL DEFAULT 0,
  removed_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY state_expires (state,expires_at),
  KEY ip (ip)
) $charset;",
		];
	}

	public function boot(): void {
		Cloudflare::allow();
		if ( class_exists( '\Alastor\Firewall\Bans' ) && method_exists( '\Alastor\Firewall\Bans', 'active' ) ) {
			add_filter( 'alastor_edge_bans', [ Blocks::class, 'from_firewall' ] );
		}
		add_action( 'alastor_unlock', static function ( array $c ): void {
			// A lifted ban must not go on at Cloudflare.
			if ( Edge::connected() && ( ! empty( $c['all'] ) || ! empty( $c['ip'] ) ) ) {
				Blocks::remove_all( empty( $c['all'] ) ? (string) $c['ip'] : '' );
			}
		} );
	}

	public function cron(): array {
		return [ 'alastor_edge_sync' => [ 'interval' => 'alastor_15min', 'callback' => [ $this, 'sync' ] ] ];
	}

	public function sync(): array {
		if ( ! Edge::connected() ) {
			return [];
		}
		Edge::end_attack();
		return Blocks::sync();
	}

	public function routes( Rest $r ): void {
		$r->get( '/edge', [ $this, 'show' ] );
		$r->post( '/edge/connect', function ( \WP_REST_Request $q ) {
			$done = Edge::connect( (string) $q['token'] );
			return is_wp_error( $done ) ? $done : $this->show();
		}, [ 'token' => [ 'type' => 'string', 'required' => true ] ] );
		$r->post( '/edge/refresh', function () {
			$done = Edge::refresh();
			return is_wp_error( $done ) ? $done : $this->show();
		} );
		$r->confirmed( '/edge/attack',
			static fn( \WP_REST_Request $q ) => Edge::attack_preview( (bool) $q['on'], (int) $q['hours'] ),
			static fn( \WP_REST_Request $q ) => Edge::attack( (bool) $q['on'], (int) $q['hours'] ),
			[ 'on' => [ 'type' => 'boolean', 'required' => true ], 'hours' => [ 'type' => 'integer', 'enum' => self::HOURS, 'default' => 0 ] ]
		);
		$r->confirmed( '/edge/disconnect',
			static fn( \WP_REST_Request $q ) => Edge::disconnect_preview( (bool) $q['rules'] ),
			static fn( \WP_REST_Request $q ) => Edge::disconnect( (bool) $q['rules'] ),
			[ 'rules' => [ 'type' => 'boolean', 'default' => true ] ]
		);
		$r->get( '/edge/blocks', static fn( \WP_REST_Request $q ) => Blocks::query( $q->get_params() ), [ 'page' => 'integer', 'per_page' => 'integer', 'search' => 'string', 'orderby' => 'string', 'order' => 'string' ] );
		$r->post( '/edge/blocks', static function ( \WP_REST_Request $q ) {
			$days = (int) $q['days'];
			return Blocks::add( (string) $q['ip'], $days > 0 ? time() + $days * DAY_IN_SECONDS : 0, 'manual', (string) $q['note'] );
		}, [ 'ip' => [ 'type' => 'string', 'required' => true ], 'days' => [ 'type' => 'integer', 'enum' => [ 0, 1, 7, 30 ], 'default' => 7 ], 'note' => [ 'type' => 'string', 'default' => '', 'maxLength' => 200 ] ] );
		$r->delete( '/edge/blocks/{id}', static fn( \WP_REST_Request $q ) => Blocks::remove( (int) $q['id'] ) );
		$r->post( '/edge/sync', function () {
			if ( ! Edge::connected() ) {
				return Edge::not_connected();
			}
			return $this->sync();
		} );
	}

	public function show(): array {
		$s = Edge::state();
		unset( $s['zone_id'] );
		return [
			'connected' => Edge::connected(),
			'token'     => Edge::has_token(),
			'host'      => Edge::host(),
			'state'     => $s ?: null,
			'blocks'    => Blocks::count_active(),
			'limit'     => Blocks::LIMIT,
			'bans'      => count( Blocks::bans() ),
			'can_push'  => (bool) has_filter( 'alastor_edge_bans' ),
			'auto_push' => (bool) Settings::get( 'edge.auto_push', false ),
			'mode'      => Settings::get( 'edge.mode', 'block' ),
		];
	}

	public function overview(): array {
		$s = Edge::state();
		if ( ! Edge::connected() ) {
			return [ 'state' => [ 'level' => 'off', 'text' => __( 'No Cloudflare account is connected.', 'alastor' ), 'checked_at' => null ] ];
		}
		if ( ! empty( $s['error'] ) ) {
			return [ 'state' => [ 'level' => 'attention', 'text' => __( 'Cloudflare could not be read the last time.', 'alastor' ), 'checked_at' => $s['error']['at'] ] ];
		}
		$out = [
			'state' => [ 'level' => isset( $s['attack'] ) ? 'attention' : 'ok', 'text' => isset( $s['attack'] ) ? __( 'Under attack mode is on at Cloudflare.', 'alastor' ) : __( 'Your Cloudflare account is connected.', 'alastor' ), 'checked_at' => $s['checked_at'] ?? null ],
		];
		if ( isset( $s['attack'] ) && ! $s['attack']['until'] ) {
			$out['next'] = [ [ 'title' => __( 'Check whether under attack mode is still needed', 'alastor' ), 'why' => __( 'Every visitor sees a check page, and it has no end time.', 'alastor' ), 'link' => '#/edge', 'priority' => 3 ] ];
		}
		return $out;
	}

	public function privacy(): array {
		return [ [
			'data'        => __( 'Cloudflare token, website name and the addresses blocked there', 'alastor' ),
			'purpose'     => __( 'Reads and changes the protection of your own Cloudflare account. Cloudflare is a separate company with its own terms and privacy policy.', 'alastor' ),
			'stored'      => __( 'Database of this site. The token is encrypted.', 'alastor' ),
			'retention'   => __( 'Until you disconnect. Removed blocks are deleted from the list after 30 days.', 'alastor' ),
			'leaves_site' => Edge::connected(),
		] ];
	}
}
