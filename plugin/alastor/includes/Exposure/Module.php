<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Exposure;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Findings;
use Alastor\Core\Jobs;
use Alastor\Core\Rest;
use Alastor\Core\Settings;
use Alastor\Hardening\Fixes;
use Alastor\Hardening\Probe;

defined( 'ABSPATH' ) || exit;

/**
 * What outsiders see on this site.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'exposure';
	}

	public function label(): string {
		return __( 'Outside view', 'alastor' );
	}

	public function defaults(): array {
		return [
			'schedule'       => 'weekly',
			'txt_on'         => false,
			'txt_contact'    => [],
			'txt_expires'    => '',
			'txt_languages'  => '',
			'txt_policy'     => '',
			'txt_thanks'     => '',
			'txt_encryption' => '',
			'csp_on'         => false,
			'csp_policy'     => '',
		];
	}

	public function sanitize( array $in, array $old ): array {
		$in               = Settings::coerce( $in, $this->defaults() );
		$in['schedule']   = in_array( $in['schedule'], [ 'off', 'daily', 'weekly' ], true ) ? $in['schedule'] : 'weekly';
		$in['csp_policy'] = Csp::clean( $in['csp_policy'] );
		if ( $in['csp_on'] && '' === $in['csp_policy'] ) {
			throw new \InvalidArgumentException( __( 'Build or enter a policy first.', 'alastor' ) );
		}
		if ( strlen( $in['csp_policy'] ) > 6000 ) {
			throw new \InvalidArgumentException( __( 'The policy is too long for a header.', 'alastor' ) );
		}
		return SecurityTxt::clean( $in );
	}

	public function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_csp (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  hash char(32) NOT NULL DEFAULT '',
  directive varchar(30) NOT NULL DEFAULT '',
  source varchar(190) NOT NULL DEFAULT '',
  page varchar(190) NOT NULL DEFAULT '',
  hits bigint(20) unsigned NOT NULL DEFAULT 0,
  first_at bigint(20) unsigned NOT NULL DEFAULT 0,
  last_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY hash (hash)
) $charset;",
		];
	}

	public function boot(): void {
		SecurityTxt::boot();
		Csp::boot();
		add_action( 'init', static function () {
			Findings::register_action( 'exposure.close', [
				'label'       => static fn() => __( 'Close it for visitors', 'alastor' ),
				'description' => static fn() => __( 'Adds a rule to .htaccess that refuses logs, backups and settings files. The file stays where it is.', 'alastor' ),
				'danger'      => false,
				'preview'     => static fn( array $f ) => Fixes::preview( 'files', false ),
				'run'         => [ self::class, 'close' ],
			] );
		} );
	}

	public function jobs(): array {
		return [ new CheckJob() ];
	}

	public function cron(): array {
		return [ 'alastor_exposure_check' => [ 'interval' => Settings::get( 'exposure.schedule', 'weekly' ), 'at' => '05:10', 'callback' => static fn() => Jobs::dispatch( CheckJob::TYPE, [], 'cron' ) ] ];
	}

	public function routes( Rest $r ): void {
		$r->get( '/exposure', [ $this, 'show' ] );
		$r->get( '/exposure/securitytxt', static fn() => SecurityTxt::status() );
		$r->post( '/exposure/cloak', static function ( \WP_REST_Request $q ) {
			$url = esc_url_raw( trim( (string) $q['url'] ), [ 'http', 'https' ] );
			$url = str_starts_with( trim( (string) $q['url'] ), '/' ) ? home_url( trim( (string) $q['url'] ) ) : $url;
			if ( ! Probe::own( $url ) ) {
				return new \WP_Error( 'alastor_not_own', __( 'Enter an address of this site.', 'alastor' ), [ 'status' => 400 ] );
			}
			return Outside::cloak( $url );
		}, [ 'url' => [ 'type' => 'string', 'required' => true, 'maxLength' => 1000 ] ] );
		$r->get( '/exposure/csp', static fn() => [ 'on' => (bool) Settings::get( 'exposure.csp_on' ), 'policy' => (string) Settings::get( 'exposure.csp_policy' ), 'reports' => Csp::reports() ] );
		$r->post( '/exposure/csp/suggest', static fn() => Csp::suggest() );
		$r->post( '/exposure/csp/allow/{id}', static fn( \WP_REST_Request $q ) => Csp::allow( (int) $q['id'] ) );
		$r->delete( '/exposure/csp/reports', static fn() => Csp::clear() );
		// Browsers of visitors send these reports, so this one address is open. See Csp::receive().
		register_rest_route( Rest::NS, '/csp-report', [ 'methods' => 'POST', 'permission_callback' => '__return_true', 'callback' => [ Csp::class, 'receive' ] ] );
	}

	public function show(): array {
		$r = (array) get_option( CheckJob::RESULT, [] );
		return [
			'checked_at' => $r['at'] ?? null,
			'stale'      => isset( $r['at'] ) && $r['at'] < time() - 14 * DAY_IN_SECONDS,
			'site'       => home_url( '/' ),
			'result'     => $r ? [ 'files' => array_map( static fn( $f ) => $f + [ 'advice' => CheckJob::advice( $f['kind'] ), 'closable' => CheckJob::closable( $f['path'] ) ], $r['files'] ) ] + $r : null,
		];
	}

	/** Adds the rule and opens the address again. */
	public static function close( array $f ): array|\WP_Error {
		$r = Fixes::run( 'files', false );
		if ( is_wp_error( $r ) ) {
			return $r;
		}
		$url    = (string) ( $f['evidence']['address'] ?? Paths::url( (string) $f['object'] ) );
		$status = Probe::get( $url, [ 'max' => 512 ] )['status'];
		return $status >= 400
			/* translators: %d: HTTP status. */
			? [ 'ok' => true, 'message' => sprintf( __( 'Closed. The address now answers with status %d.', 'alastor' ), $status ), 'status' => 'resolved' ]
			: [ 'ok' => true, 'message' => __( 'The rule is in place, but this address still opens. Remove the file instead.', 'alastor' ) ];
	}

	public function overview(): array {
		$r = (array) get_option( CheckJob::RESULT, [] );
		if ( empty( $r['at'] ) ) {
			return [ 'state' => [ 'level' => 'unknown', 'text' => __( 'The outside view was not checked yet.', 'alastor' ), 'checked_at' => null ] ];
		}
		$n = Findings::query( [ 'module' => 'exposure', 'status' => 'open', 'per_page' => 1 ] )['total'];
		return [
			/* translators: %d: number. */
			'state' => [ 'level' => $n ? 'attention' : 'ok', 'text' => $n ? sprintf( _n( '%d thing is open to outsiders that should not be.', '%d things are open to outsiders that should not be.', $n, 'alastor' ), $n ) : __( 'None of the tried files opens for visitors.', 'alastor' ), 'checked_at' => $r['at'] ],
			'ahead' => [ [ 'label' => __( 'Open to outsiders', 'alastor' ), 'value' => $n, 'detail' => __( 'files, folders and certificate', 'alastor' ), 'link' => '#/exposure', 'level' => $n ? 'attention' : 'ok' ] ],
		];
	}

	public function privacy(): array {
		return [ [ 'data' => __( 'Reports of the content policy: blocked domain and page path', 'alastor' ), 'purpose' => __( 'Shows what a policy would block', 'alastor' ), 'stored' => __( 'Database of this site, without IP address', 'alastor' ), 'retention' => __( 'Until you clear them, 300 at most', 'alastor' ), 'leaves_site' => false ] ];
	}

	public function uninstall(): void {
		delete_option( CheckJob::RESULT );
	}
}
