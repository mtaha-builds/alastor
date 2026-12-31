<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Budget;
use Alastor\Core\Db;
use Alastor\Core\Http;
use Alastor\Core\Job;
use Alastor\Core\StepResult;

defined( 'ABSPATH' ) || exit;

/**
 * On the hub: compares the file records with the checksums that WordPress.org
 * publishes for WordPress and for plugins. Themes have no published checksums.
 */
final class OfficialJob implements \Alastor\Core\JobHandler {

	public const TYPE = 'fleet.official';

	/** Lists that one site can make the hub fetch per day. A site that was broken into could name plugins without end. */
	private const LISTS = 500;

	/** Site whose lists are fetched now. */
	private static int $for = 0;

	/** Differ between language editions of the same release. */
	private const LOCAL_EDITION = [ 'wp-includes/version.php', 'wp-config-sample.php', 'readme.html' ];

	public function type(): string {
		return self::TYPE;
	}

	public function label(): string {
		return __( 'Comparison of connected sites with official checksums', 'alastor' );
	}

	public function start( Job $job ): array {
		return [ 'site' => 0, 'parts' => [], 'i' => 0, 'done' => 0, 'failed' => 0, 'tried' => [] ];
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		global $wpdb;
		if ( ! $c['site'] ) {
			$tried = array_map( 'intval', $c['tried'] ) ?: [ 0 ];
			$id    = (int) $wpdb->get_var( 'SELECT id FROM ' . Sites::t() . " WHERE compare_due = 1 AND state = 'active' AND id NOT IN (" . implode( ',', $tried ) . ') ORDER BY record_at LIMIT 1' ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			if ( ! $id ) {
				return StepResult::done( $c );
			}
			Sites::update( $id, [ 'compare_due' => 0 ] ); // A record that arrives during the comparison sets it again.
			$c['site']    = $id;
			$c['tried'][] = $id;
			$c['i']       = 0;
			$c['bad']     = 0;
			$c['parts']   = Db::decode( Sites::get( $id )['record_parts'] ) ?? []; // From the same moment as the record.
			self::forget_others( $id, array_column( $c['parts'], 3 ) );
			return StepResult::next( $c, $c['done'], null, __( 'Reading the record', 'alastor' ) );
		}
		$warn = '';
		$part = $c['parts'][ $c['i'] ] ?? null;
		if ( $part ) {
			self::$for = (int) $c['site'];
			$list = ! self::has_files( $c['site'], $part[0], $part[3] ) ? [] : ( 'core' === $part[0] ? self::core( $part[2], $part[4] ) : self::plugin( $part[1], $part[2] ) );
			if ( is_wp_error( $list ) ) {
				++$c['bad'];
				/* translators: 1: plugin name, 2: reason. */
				$warn = sprintf( __( 'The official list for %1$s could not be fetched: %2$s', 'alastor' ), 'core' === $part[0] ? 'WordPress' : $part[1], $list->get_error_message() );
				if ( in_array( $list->get_error_code(), [ 'alastor_fleet_lists', 'alastor_http_consent' ], true ) ) {
					$c['i'] = count( $c['parts'] ); // The rest would get the same answer.
				}
			} else {
				self::compare( $c['site'], $part[0], $part[3], $list ); // When the list could not be fetched, the last result stays.
			}
			++$c['i'];
		}
		if ( $c['i'] >= count( $c['parts'] ) ) {
			if ( $c['bad'] ) {
				++$c['failed'];
				Sites::update( $c['site'], [ 'compare_due' => 1 ] ); // Tried again by the hourly task.
			}
			Record::compared( $c['site'] );
			++$c['done'];
			$c['site']  = 0;
			$c['parts'] = [];
		}
		$out = StepResult::next( $c, $c['done'], null, $part ? ( 'core' === $part[0] ? 'WordPress' : $part[1] ) : '' );
		return '' === $warn ? $out : $out->warn( $warn );
	}

	public function finish( Job $job, array $c ): array {
		return [ 'sites' => $c['done'], 'failed' => $c['failed'] ];
	}

	/** A plugin that no list is asked for any more must not keep an old result. */
	private static function forget_others( int $site, array $dirs ): void {
		global $wpdb;
		$t   = Sites::t( 'files' );
		$had = (array) $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT SUBSTRING_INDEX(path, '/', 3) FROM $t WHERE site_id = %d AND official <> 0 AND path LIKE 'wp-content/plugins/%%'", $site ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.LikeWildcardsInQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		foreach ( array_diff( $had, $dirs ) as $dir ) {
			$wpdb->query( $wpdb->prepare( "UPDATE $t SET official = 0 WHERE site_id = %d AND ( path LIKE %s OR path = %s )", $site, $wpdb->esc_like( $dir ) . '/%', $dir ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
	}

	/** Without a file in the record there is nothing to compare, so no list is fetched. */
	private static function has_files( int $site, string $kind, string $dir ): bool {
		global $wpdb;
		$t = Sites::t( 'files' );
		return (bool) $wpdb->get_var( 'core' === $kind // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			? $wpdb->prepare( "SELECT id FROM $t WHERE site_id = %d AND path NOT LIKE 'wp-content/%%' LIMIT 1", $site ) // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.LikeWildcardsInQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
			: $wpdb->prepare( "SELECT id FROM $t WHERE site_id = %d AND ( path LIKE %s OR path = %s ) LIMIT 1", $site, $wpdb->esc_like( $dir ) . '/%', $dir ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** @param array<string,string[]> $list Path inside the part => accepted hashes; an empty text accepts any. */
	private static function compare( int $site, string $kind, string $dir, array $list ): void {
		global $wpdb;
		$t     = Sites::t( 'files' );
		$core  = 'core' === $kind;
		$where = $core ? "path NOT LIKE 'wp-content/%%'" : '( path LIKE %s OR path = %s )';
		$new   = [ 0 => [], 1 => [], 2 => [], 3 => [] ];
		$found = 0;
		$last  = 0;
		do { // In parts: a large site has 200,000 files, and that does not fit into memory at once.
			$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT id,path,sha256,md5 FROM $t WHERE site_id = %d AND id > %d AND $where ORDER BY id LIMIT 5000", $site, $last, ...( $core ? [] : [ $wpdb->esc_like( $dir ) . '/%', $dir ] ) ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
			foreach ( $rows as $r ) {
				$last = (int) $r['id'];
				$in   = $core ? $r['path'] : ( $r['path'] === $dir ? basename( $dir ) : substr( $r['path'], strlen( $dir ) + 1 ) );
				if ( ! isset( $list[ $in ] ) ) {
					// In the main folder other tools put files too, such as wp-config.php. That is no difference.
					$new[ $list && ( ! $core || preg_match( '~^wp-(admin|includes)/~', $in ) ) ? 3 : 0 ][] = $last;
					continue;
				}
				++$found;
				$ok = false;
				foreach ( $list[ $in ] as $h ) {
					$ok = $ok || '' === $h || hash_equals( $h, 32 === strlen( $h ) ? $r['md5'] : $r['sha256'] );
				}
				$new[ $ok ? 1 : 2 ][] = $last;
			}
		} while ( 5000 === count( $rows ) );
		// Another plugin can use the same folder name. Then hardly any official file is there, and the list says nothing.
		$code = count( preg_grep( RecordJob::KINDS, array_keys( $list ) ) ?: [] );
		if ( ! $core && $found < $code * 0.4 ) {
			$new = [ 0 => array_merge( ...array_values( $new ) ) ];
		}
		foreach ( $new as $state => $ids ) {
			foreach ( array_chunk( $ids, 1000 ) as $some ) {
				$wpdb->query( "UPDATE $t SET official = $state WHERE id IN (" . implode( ',', $some ) . ')' ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			}
		}
	}

	private static function fetch( string $url, string $host ): array|\WP_Error {
		if ( ! in_array( $host, array_column( Http::hosts(), 'host' ), true ) ) {
			Http::allow( $host, __( 'Published checksums, to compare the file records of connected sites.', 'alastor' ), 'fleet', __( 'Names and versions of WordPress and plugins on connected sites. Not which site.', 'alastor' ) );
		}
		$key = 'alastor_fleet_lists_' . self::$for . '_' . gmdate( 'Ymd' );
		$n   = (int) get_transient( $key );
		if ( $n >= self::LISTS ) {
			/* translators: %d: number of lists. */
			return new \WP_Error( 'alastor_fleet_lists', sprintf( __( 'This site needed more than %d lists today. The comparison goes on tomorrow.', 'alastor' ), self::LISTS ) );
		}
		$got = Http::get( $url, [ 'ttl' => WEEK_IN_SECONDS, 'timeout' => 25, 'max_bytes' => 20 * MB_IN_BYTES ] );
		if ( is_wp_error( $got ) ? 'alastor_http_consent' !== $got->get_error_code() : ! $got['cached'] ) { // Without consent nothing was asked.
			set_transient( $key, $n + 1, 2 * DAY_IN_SECONDS );
		}
		if ( is_wp_error( $got ) ) {
			return in_array( (int) ( ( (array) $got->get_error_data() )['http_status'] ?? 0 ), [ 404, 410 ], true ) ? [] : $got;
		}
		return is_array( $got['json'] ) ? $got['json'] : [];
	}

	/** Empty when nothing is published for this release. */
	private static function core( string $version, string $locale ): array|\WP_Error {
		foreach ( array_unique( [ $locale, 'en_US' ] ) as $l ) {
			$json = self::fetch( 'https://api.wordpress.org/core/checksums/1.0/?' . http_build_query( [ 'version' => $version, 'locale' => $l ] ), 'api.wordpress.org' );
			if ( is_wp_error( $json ) ) {
				return $json;
			}
			$out = [];
			foreach ( is_array( $json['checksums'] ?? null ) ? $json['checksums'] : [] as $path => $sum ) {
				if ( is_string( $sum ) && preg_match( '/^[a-f0-9]{32}$/', $sum ) ) {
					$out[ (string) $path ] = [ $l !== $locale && in_array( $path, self::LOCAL_EDITION, true ) ? '' : $sum ];
				}
			}
			if ( count( $out ) > 100 ) {
				return $out;
			}
		}
		return [];
	}

	private static function plugin( string $slug, string $version ): array|\WP_Error {
		$json = self::fetch( 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json', 'downloads.wordpress.org' );
		if ( is_wp_error( $json ) || ! is_array( $json['files'] ?? null ) ) {
			return is_wp_error( $json ) ? $json : [];
		}
		$out = [];
		foreach ( $json['files'] as $path => $sums ) {
			$list = array_values( array_filter( (array) ( $sums['sha256'] ?? $sums['md5'] ?? [] ), static fn( $s ) => is_string( $s ) && preg_match( '/^([a-f0-9]{32}|[a-f0-9]{64})$/', $s ) ) );
			if ( $list ) {
				$out[ (string) $path ] = $list;
			}
		}
		return $out;
	}
}
