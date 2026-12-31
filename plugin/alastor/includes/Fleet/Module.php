<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Cli;
use Alastor\Core\Jobs;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Many sites, one place: a WordPress site of the owner becomes the hub, and other
 * sites report to it. No service of anybody else is needed.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'fleet';
	}

	public function label(): string {
		return __( 'Many sites', 'alastor' );
	}

	public function defaults(): array {
		return [ 'hub' => false, 'reach' => false, 'brand_name' => '', 'brand_colour' => '#17171a', 'brand_note' => '' ];
	}

	public function sanitize( array $in, array $old ): array {
		$in                 = Settings::coerce( $in, $this->defaults() );
		$in['brand_name']   = mb_substr( sanitize_text_field( $in['brand_name'] ), 0, 100 );
		$in['brand_note']   = mb_substr( $in['brand_note'], 0, 600 );
		$in['brand_colour'] = strtolower( trim( $in['brand_colour'] ) );
		if ( ! preg_match( '/^#[0-9a-f]{6}$/', $in['brand_colour'] ) ) {
			throw new \InvalidArgumentException( __( 'Enter the colour as # and six characters, for example #1a4f8b.', 'alastor' ) );
		}
		return $in;
	}

	public function schema( string $charset, string $prefix ): array {
		return Sites::schema( $charset, $prefix );
	}

	public function boot(): void {
		$link = Client::link();
		if ( $link ) {
			Wire::allow( $link['rest'] ); // Also lists the hub on the privacy screen.
		}
		add_action( 'alastor_rekey', [ Client::class, 'rekey' ] );
		add_action( 'alastor_rekey', [ Sites::class, 'rekey' ] );
		if ( Gate::on() ) {
			add_filter( 'rest_authentication_errors', [ Gate::class, 'let_in' ], 300 );
		}
	}

	public function routes( Rest $r ): void {
		Reach::declare();
		Api::register( $r );
		if ( Gate::on() && ! \Alastor\Core\Plugin::disabled() ) {
			Gate::register();
		}
	}

	public function jobs(): array {
		return [ new RecordJob(), new OfficialJob() ];
	}

	public function cron(): array {
		$link = Client::link();
		return [
			'alastor_fleet_contact' => [ 'interval' => $link ? 'alastor_15min' : 'off', 'callback' => static fn() => Client::contact() ],
			'alastor_fleet_record'  => [ 'interval' => $link && in_array( 'files', $link['rights'], true ) ? 'daily' : 'off', 'at' => '05:10', 'callback' => static fn() => Jobs::dispatch( RecordJob::TYPE, [], 'schedule' ) ],
			'alastor_fleet_reach'   => [ 'interval' => Reach::on() ? 'alastor_15min' : 'off', 'callback' => static fn() => Reach::run() ],
			'alastor_fleet_hub'     => [ 'interval' => Gate::on() ? 'hourly' : 'off', 'callback' => [ $this, 'hourly' ] ],
		];
	}

	public function hourly(): void {
		global $wpdb;
		Sites::tidy();
		if ( $wpdb->get_var( 'SELECT id FROM ' . Sites::t() . " WHERE compare_due = 1 AND state = 'active' LIMIT 1" ) ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			Jobs::dispatch( OfficialJob::TYPE, [], 'schedule' );
		}
	}

	public function overview(): array {
		$link = Client::visible();
		$out  = [];
		if ( Gate::on() ) {
			$n = [ 'problem' => 0, 'attention' => 0, 'unknown' => 0, 'ok' => 0 ];
			foreach ( Sites::all() as $s ) {
				++$n[ Posture::of( $s )['level'] ];
			}
			$all  = array_sum( $n );
			$need = $n['problem'] + $n['unknown'];
			$out  = [
				'state' => [
					'level'      => ! $all ? 'unknown' : ( $n['problem'] ? 'problem' : ( $n['unknown'] || $n['attention'] ? 'attention' : 'ok' ) ),
					/* translators: 1: number of sites with a problem or without a report, 2: number of all sites. */
					'text'       => $all ? sprintf( __( '%1$d of %2$d connected sites have a problem or do not report', 'alastor' ), $need, $all ) : __( 'No site is connected yet', 'alastor' ),
					'checked_at' => time(),
				],
			];
			if ( $need ) {
				$out['ahead'] = [ [ 'label' => __( 'Other sites with a problem', 'alastor' ), 'value' => $need, 'detail' => __( 'Including sites that stopped reporting', 'alastor' ), 'link' => '#/fleet', 'level' => $n['problem'] ? 'problem' : 'attention' ] ];
				$out['next']  = [ [ 'title' => __( 'Look at your other sites', 'alastor' ), 'why' => __( 'At least one of them has a serious reason, or has stopped reporting.', 'alastor' ), 'link' => '#/fleet', 'priority' => 2 ] ];
			}
		} elseif ( $link ) {
			$late = $link['last_ok'] < time() - DAY_IN_SECONDS;
			$out  = [ 'state' => [
				'level'      => '' !== $link['error'] || $late ? 'attention' : 'ok',
				/* translators: %s: name of the hub. */
				'text'       => '' !== $link['error'] ? $link['error'] : sprintf( __( 'Reports to %s', 'alastor' ), $link['hub'] ),
				'checked_at' => $link['last_ok'] ?: null,
			] ];
		}
		return $out;
	}

	public function commands(): array {
		return [
			/** Usage: wp alastor fleet-report (on a connected site) */
			'fleet-report' => static function (): void {
				$done = Client::contact();
				is_wp_error( $done ) ? Cli::error( $done->get_error_message() ) : Cli::success( $done['message'] );
			},
		];
	}

	public function privacy(): array {
		$link = Client::link();
		$out  = [];
		if ( $link ) {
			$out[] = [
				'data'        => sprintf(
					in_array( 'files', $link['rights'], true )
						/* translators: %s: host name of the hub. */
						? __( 'Open findings, versions, plugins and themes, known holes, times of checks and backup, protection settings, and names, sizes and checksums of code files, sent to %s', 'alastor' )
						/* translators: %s: host name of the hub. */
						: __( 'Open findings, versions, plugins and themes, known holes, times of checks and backup, and protection settings, sent to %s', 'alastor' ),
					wp_parse_url( $link['rest'], PHP_URL_HOST )
				),
				'purpose'     => __( 'You connected this site to that hub, so that it can be looked after from there', 'alastor' ),
				'stored'      => __( 'On the hub', 'alastor' ),
				'retention'   => __( 'Until the hub removes this site. File changes at most 400 days', 'alastor' ),
				'leaves_site' => true,
			];
			if ( in_array( 'reach', $link['rights'], true ) ) {
				$out[] = [
					'data'        => __( 'Whether the home page answered, with time and status number, and the end of the certificate. The hub opens the page as a visitor does and does not keep it', 'alastor' ),
					'purpose'     => __( 'You allowed the hub to look whether this site answers', 'alastor' ),
					'stored'      => __( 'On the hub', 'alastor' ),
					'retention'   => __( '30 days, or until you take the right back', 'alastor' ),
					'leaves_site' => true,
				];
			}
			$out[] = [
				'data'        => __( 'Address and keys of the hub, and the last 100 tasks it gave', 'alastor' ),
				'purpose'     => __( 'Signs the reports and shows you what the hub did here', 'alastor' ),
				'stored'      => __( 'Database of this site. The secret key is encrypted', 'alastor' ),
				'retention'   => __( 'Until you disconnect', 'alastor' ),
				'leaves_site' => false,
			];
		}
		if ( Gate::on() ) {
			$out[] = [
				'data'        => __( 'Number of wrong requests per sender, under a code made from its IP address. The address itself is not in it', 'alastor' ),
				'purpose'     => __( 'Stops whoever tries to guess a connection code', 'alastor' ),
				'stored'      => __( 'Database of this site', 'alastor' ),
				'retention'   => __( '10 minutes after the last wrong request', 'alastor' ),
				'leaves_site' => false,
			];
			$out[] = [
				'data'        => __( 'Reports, file checksums and tasks of the connected sites', 'alastor' ),
				'purpose'     => __( 'Shows the state of all sites in one place', 'alastor' ),
				'stored'      => __( 'Database of this site', 'alastor' ),
				'retention'   => __( 'Until you remove the site. Daily numbers and file changes 400 days, tasks 180 days', 'alastor' ),
				'leaves_site' => false,
			];
			if ( Reach::on() ) {
				$out[] = [
					'data'        => __( 'The home pages of connected sites that allow it are opened from this server every 15 minutes, less often with more than 20 sites. Kept are the time, the status number and the end of the certificate', 'alastor' ),
					'purpose'     => __( 'Shows and tells you when a site does not answer', 'alastor' ),
					'stored'      => __( 'Database of this site', 'alastor' ),
					'retention'   => __( '30 days, or until the site takes the right back', 'alastor' ),
					'leaves_site' => true,
				];
			}
		}
		return $out;
	}
}
