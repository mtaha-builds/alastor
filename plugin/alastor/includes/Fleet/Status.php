<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

use Alastor\Backup\Store as Backups;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Jobs;
use Alastor\Core\Plugin;
use Alastor\Core\Redact;
use Alastor\Core\Settings;
use Alastor\RuleUpdates\Packs;
use Alastor\Vulnerability\Inventory;

defined( 'ABSPATH' ) || exit;

/**
 * What a site tells its hub, and the strict check of the same data on the hub.
 * It reads stored results only and starts nothing.
 */
final class Status {

	private const SEVERITIES = [ 'critical', 'high', 'medium', 'low', 'info' ];
	private const CHECKS     = [ 'scan' => 'scanner.scan', 'integrity' => 'integrity.check', 'persistence' => 'persistence.check', 'vulnerabilities' => 'vulnerability.check' ];

	public static function collect(): array {
		$open  = Findings::query( [ 'status' => 'open', 'orderby' => 'severity', 'order' => 'desc', 'per_page' => 100 ] );
		$parts = class_exists( Inventory::class ) ? Inventory::report() : [];
		$holes = class_exists( Inventory::class ) && Settings::get( 'vulnerability.enabled', false ) ? [] : null;
		$soft  = [];
		foreach ( array_slice( $parts, 0, 400 ) as $c ) {
			$soft[] = [ 'kind' => $c['kind'], 'slug' => $c['slug'], 'dir' => self::folder( $c ), 'name' => $c['name'], 'version' => $c['version'], 'update' => $c['update'], 'active' => (bool) $c['active'], 'listed' => (bool) $c['listed'] ];
			foreach ( null === $holes ? [] : $c['matches'] as $m ) {
				$holes[] = [ 'name' => $c['name'], 'version' => $c['version'], 'fixed' => (string) $m['fixed'], 'severity' => $m['severity'] ?: 'medium', 'title' => implode( ', ', (array) $m['cves'] ) ?: (string) ( $m['cwe_name'] ?? '' ), 'exploited' => $m['exploited'] ];
			}
		}
		$checks = [];
		foreach ( self::CHECKS as $id => $type ) {
			$checks[ $id ] = (int) ( Jobs::last_completed( $type )?->finished_at ?? 0 );
		}
		$pack = class_exists( Packs::class ) ? Packs::active() : null;
		return [
			'name'     => html_entity_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES ),
			'url'      => home_url( '/' ),
			'admin'    => admin_url( 'admin.php?page=alastor' ),
			'versions' => [ 'alastor' => ALASTOR_VERSION, 'wordpress' => (string) ( function_exists( 'wp_get_wp_version' ) ? wp_get_wp_version() : $GLOBALS['wp_version'] ), 'php' => PHP_VERSION, 'rules' => $pack ? $pack['name'] . ' ' . $pack['version'] : '' ],
			'open'     => array_map( 'intval', Findings::counts( 'severity', [ 'status' => 'open' ] ) ),
			'findings' => array_map( [ self::class, 'finding' ], $open['items'] ),
			'holes'    => null === $holes ? null : array_slice( $holes, 0, 100 ),
			'checks'   => $checks,
			'backup'   => self::backup(),
			'software' => $soft,
			'settings' => Minimum::current(),
			'faults'   => count( Plugin::errors() ),
		];
	}

	/** Language edition of WordPress. Some of its files differ from the English one. */
	public static function locale(): string {
		$l = (string) ( $GLOBALS['wp_local_package'] ?? '' );
		return preg_match( '/^[A-Za-z_0-9]{2,20}$/', $l ) ? $l : 'en_US';
	}

	/** Addresses of people and secrets do not leave the site, wherever a check put them. */
	private static function plain( string $text, int $max ): string {
		$text = (string) preg_replace( '/[\w.+-]+@[\w-]+(\.[\w-]+)+/u', __( '(email address)', 'alastor' ), Redact::text( Db::text( $text ) ) );
		$text = (string) preg_replace_callback( '/(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})(?![\w.:])/i', static fn( $m ) => filter_var( $m[0], FILTER_VALIDATE_IP ) ? __( '(IP address)', 'alastor' ) : $m[0], $text );
		return mb_substr( $text, 0, $max );
	}

	/** Accounts are personal data, so a finding about one goes out without its name. */
	private static function finding( array $f ): array {
		$user = 'user' === $f['object_type'];
		$hide = $user || 'request' === $f['object_type']; // A request finding names a visitor: an address, or a name somebody typed.
		return [
			'title'      => $user ? __( 'A user account needs a look', 'alastor' ) : self::plain( $f['title'], 200 ),
			'severity'   => $f['severity'],
			'confidence' => $f['confidence'],
			'object'     => $hide ? '' : self::plain( (string) $f['object'], 300 ),
			'since'      => (int) $f['first_seen'],
			'returned'   => (int) ( $f['times_returned'] ?? 0 ),
		];
	}

	public static function folder( array $c ): string {
		return match ( $c['kind'] ) {
			'plugin' => str_contains( $c['file'], '/' ) ? 'wp-content/plugins/' . dirname( $c['file'] ) : 'wp-content/plugins/' . $c['file'],
			'theme'  => 'wp-content/themes/' . $c['file'],
			default  => '',
		};
	}

	/** Time of the newest verified backup, 0 for none, null when backups are not part of this copy. */
	private static function backup(): ?int {
		if ( ! class_exists( Backups::class ) ) {
			return null;
		}
		foreach ( Backups::all( 50 ) as $r ) {
			if ( 'ready' === $r['state'] && $r['verified_at'] && in_array( $r['kind'], [ 'manual', 'scheduled' ], true ) ) {
				return (int) $r['verified_at'];
			}
		}
		return 0;
	}

	/**
	 * Checks a status that came from a site. A site can be broken into, so its
	 * data is only text and numbers of known kinds and limited length.
	 */
	public static function clean( array $in, string $home ): array {
		$text = static fn( mixed $v, int $max = 200 ): string => is_scalar( $v ) ? mb_substr( sanitize_text_field( (string) $v ), 0, $max ) : '';
		$time = static fn( mixed $v ): int => is_int( $v ) && $v > 0 ? min( $v, time() ) : 0;
		$sev  = static fn( mixed $v ): string => in_array( $v, self::SEVERITIES, true ) ? $v : 'medium';
		$rows = static fn( mixed $v, int $max ): array => is_array( $v ) ? array_slice( array_values( array_filter( $v, 'is_array' ) ), 0, $max ) : [];
		$same = static fn( string $url ): string => wp_parse_url( $url, PHP_URL_HOST ) === wp_parse_url( $home, PHP_URL_HOST ) ? esc_url_raw( $url, [ 'http', 'https' ] ) : '';
		$out  = [
			'name'     => $text( $in['name'] ?? '', 150 ),
			'admin'    => $same( $text( $in['admin'] ?? '', 500 ) ),
			'versions' => [],
			'open'     => [],
			'findings' => [],
			'holes'    => is_array( $in['holes'] ?? null ) ? [] : null,
			'checks'   => [],
			'backup'   => is_int( $in['backup'] ?? null ) ? $time( $in['backup'] ) : null,
			'software' => [],
			'settings' => Minimum::clean( $in['settings'] ?? [] ),
			'faults'   => max( 0, min( 999, (int) ( is_scalar( $in['faults'] ?? 0 ) ? $in['faults'] ?? 0 : 0 ) ) ),
		];
		foreach ( [ 'alastor', 'wordpress', 'php', 'rules' ] as $k ) {
			$out['versions'][ $k ] = $text( $in['versions'][ $k ] ?? '', 100 );
		}
		foreach ( self::SEVERITIES as $s ) {
			$out['open'][ $s ] = max( 0, min( 1000000, is_int( $in['open'][ $s ] ?? null ) ? $in['open'][ $s ] : 0 ) );
		}
		foreach ( array_keys( self::CHECKS ) as $c ) {
			$out['checks'][ $c ] = $time( $in['checks'][ $c ] ?? 0 );
		}
		foreach ( $rows( $in['findings'] ?? [], 100 ) as $f ) {
			$out['findings'][] = [ 'title' => $text( $f['title'] ?? '' ), 'severity' => $sev( $f['severity'] ?? '' ), 'confidence' => in_array( $f['confidence'] ?? '', [ 'confirmed', 'high', 'medium', 'low' ], true ) ? $f['confidence'] : 'low', 'object' => $text( $f['object'] ?? '', 300 ), 'since' => $time( $f['since'] ?? 0 ), 'returned' => max( 0, (int) ( is_int( $f['returned'] ?? null ) ? $f['returned'] : 0 ) ) ];
		}
		foreach ( $rows( $in['holes'] ?? [], 100 ) as $h ) {
			$out['holes'][] = [ 'name' => $text( $h['name'] ?? '' ), 'version' => $text( $h['version'] ?? '', 40 ), 'fixed' => $text( $h['fixed'] ?? '', 40 ), 'severity' => $sev( $h['severity'] ?? '' ), 'title' => $text( $h['title'] ?? '' ), 'exploited' => true === ( $h['exploited'] ?? false ) ];
		}
		foreach ( $rows( $in['software'] ?? [], 400 ) as $s ) {
			$dir               = $text( $s['dir'] ?? '', 300 );
			$slug              = $text( $s['slug'] ?? '' );
			$version           = $text( $s['version'] ?? '' );
			$out['software'][] = [
				'kind'    => in_array( $s['kind'] ?? '', [ 'core', 'plugin', 'theme' ], true ) ? $s['kind'] : 'plugin',
				'slug'    => preg_match( '/^[a-z0-9][a-z0-9_\-.]{0,150}$/i', $slug ) ? $slug : '',
				'dir'     => str_contains( $dir, '..' ) ? '' : $dir,
				'name'    => $text( $s['name'] ?? '' ),
				'version' => preg_match( '/^[0-9A-Za-z][0-9A-Za-z.\-+_]{0,40}$/', $version ) ? $version : '',
				'update'  => $text( $s['update'] ?? '', 40 ),
				'active'  => true === ( $s['active'] ?? false ),
				'listed'  => true === ( $s['listed'] ?? false ),
			];
		}
		return $out;
	}
}
