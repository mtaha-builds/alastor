<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Hardening;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Jetpack;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Checks of settings and server, with fixes that can be taken back.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'hardening';
	}

	public function label(): string {
		return __( 'Hardening', 'alastor' );
	}

	/** Switches for Runtime. All off: the owner decides. */
	public function defaults(): array {
		return array_fill_keys( [ 'xmlrpc', 'pingback', 'app_passwords', 'user_names', 'version', 'powered_by', 'header_nosniff', 'header_frame', 'header_referrer', 'header_permissions', 'header_hsts' ], false );
	}

	public function sanitize( array $in, array $old ): array {
		$out = Settings::coerce( $in, $this->defaults() );
		if ( ! empty( $out['xmlrpc'] ) && empty( $old['xmlrpc'] ) && Jetpack::connected() ) {
			throw new \InvalidArgumentException( Jetpack::needs_xmlrpc() );
		}
		return $out;
	}

	public function boot(): void {
		Runtime::boot();
		add_action( \Alastor\Core\Plugin::quiet() ? 'rest_api_init' : 'init', [ Fixes::class, 'register' ] ); // For the page of a finding only.
	}

	public function cron(): array {
		return [ 'alastor_hardening_daily' => [ 'interval' => 'daily', 'at' => '03:40', 'callback' => [ $this, 'check' ] ] ];
	}

	public function routes( Rest $r ): void {
		$r->get( '/hardening', static fn() => Fixes::report() );
		$r->post( '/hardening/check', [ $this, 'check' ] );
		foreach ( [ 'apply' => false, 'undo' => true ] as $verb => $undo ) {
			$r->confirmed( "/hardening/{check}/$verb", static fn( \WP_REST_Request $q ) => Fixes::preview( (string) $q['check'], $undo ), static fn( \WP_REST_Request $q ) => Fixes::run( (string) $q['check'], $undo ) );
		}
	}

	public function check(): array {
		Checks::probe();
		Fixes::findings();
		return Fixes::report();
	}

	public function overview(): array {
		$at = get_option( Checks::PROBES, [] )['at'] ?? null;
		if ( ! $at ) {
			return [
				'state' => [ 'level' => 'unknown', 'text' => __( 'Hardening was not checked yet.', 'alastor' ), 'checked_at' => null ],
				'next'  => [ [ 'title' => __( 'Check the settings of this site', 'alastor' ), 'why' => __( 'It takes a few seconds and shows open doors you can close.', 'alastor' ), 'link' => '#/hardening', 'priority' => 3 ] ],
			];
		}
		$n = \Alastor\Core\Findings::query( [ 'module' => 'hardening', 'status' => 'open', 'per_page' => 1 ] )['total'];
		return [
			/* translators: %d: number. */
			'state' => [ 'level' => $n ? 'attention' : 'ok', 'text' => $n ? sprintf( _n( '%d setting is a problem.', '%d settings are a problem.', $n, 'alastor' ), $n ) : __( 'No setting is a problem.', 'alastor' ), 'checked_at' => $at ],
			'ahead' => [ [ 'label' => __( 'Weak settings', 'alastor' ), 'value' => $n, 'detail' => __( 'that make an attack easier', 'alastor' ), 'link' => '#/hardening', 'level' => $n ? 'attention' : 'ok' ] ],
		];
	}

	public function commands(): array {
		return [ 'hardening' => function ( array $args, array $assoc ) {
			$rows = array_map( static fn( $c ) => [ 'check' => $c['id'], 'state' => $c['state'], 'now' => $c['current'], 'by_alastor' => $c['applied'] ? 'yes' : '' ], $this->check()['items'] );
			\Alastor\Core\Cli::table( $rows, [ 'check', 'state', 'now', 'by_alastor' ], $assoc );
		} ];
	}

	public function uninstall(): void {
		Fixes::undo_files();
		delete_option( Checks::PROBES );
	}
}
