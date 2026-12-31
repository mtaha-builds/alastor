<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Checkup;

use Alastor\Core\Findings;
use Alastor\Core\Jobs;
use Alastor\Core\Paths;
use Alastor\Core\Plugin;

defined( 'ABSPATH' ) || exit;

/**
 * Repeats the matching check after a fix. A step counts as solved only when that check ran without gaps
 * and did not see the problem again.
 */
final class Retest {

	private const STEPS = 'alastor_checkup_steps';
	private const KEEP  = 100;

	/** @return array{key:string,title:string,state:string,text:string,job_id:int,at:int,before:string}|\WP_Error */
	public static function finding( int $id ): array|\WP_Error {
		$f = Findings::get( $id );
		if ( ! $f ) {
			return new \WP_Error( 'alastor_not_found', __( 'This finding no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		if ( 'hardening' === $f['module'] ) {
			return self::check( (string) $f['object'], $id );
		}
		$step = [ 'key' => 'finding:' . $id, 'finding_id' => $id, 'title' => $f['title'], 'object' => $f['object'], 'before' => $f['severity'], 'started' => time(), 'at' => time(), 'job_id' => 0 ];
		[ $type, $scope ] = self::job( $f );
		if ( '' === $type || ! isset( Jobs::handlers()[ $type ] ) ) {
			return self::save( $step + [ 'state' => 'unknown', 'text' => __( 'No check of ALASTOR can repeat this one. Look at it yourself.', 'alastor' ) ] );
		}
		if ( 'scanner.scan' === $type && null === $scope ) {
			$there = file_exists( Paths::abs( $f['object'] ) );
			if ( ! $there && Findings::get( $id )['open'] ) {
				Findings::set_status( $id, 'resolved', __( 'The file no longer exists.', 'alastor' ) );
			}
			return self::save( $step + ( $there
				? [ 'state' => 'unknown', 'text' => __( 'The file is there but cannot be read, so it was not checked.', 'alastor' ) ]
				: [ 'state' => 'solved', 'text' => __( 'Checked again: the file is no longer there.', 'alastor' ) ] ) );
		}
		if ( 'vulnerability.check' === $type && '' !== Stages::missing( 'vulnerabilities' ) ) {
			return self::save( $step + [ 'state' => 'unknown', 'text' => Stages::missing( 'vulnerabilities' ) ] );
		}
		$job = Jobs::dispatch( $type, $scope ?? [], 'checkup' );
		if ( is_wp_error( $job ) ) {
			return $job;
		}
		return self::save( [ 'job_id' => $job ] + $step + [ 'state' => 'testing', 'text' => __( 'The check runs again.', 'alastor' ) ] );
	}

	/** A hardening check is repeated at once. */
	public static function check( string $check, int $finding_id = 0 ): array|\WP_Error {
		$module = Plugin::module( 'hardening' );
		$items  = $module ? array_column( $module->check()['items'], null, 'id' ) : [];
		if ( ! isset( $items[ $check ] ) ) {
			return new \WP_Error( 'alastor_not_found', __( 'This check does not exist.', 'alastor' ), [ 'status' => 404 ] );
		}
		$c     = $items[ $check ];
		$state = match ( $c['state'] ) {
			'ok'                   => 'solved',
			'problem', 'attention' => 'still',
			default                => 'unknown',
		};
		return self::save( [
			'key' => $finding_id ? 'finding:' . $finding_id : 'check:' . $check, 'finding_id' => $finding_id, 'title' => $c['title'], 'object' => '', 'before' => '', 'started' => time(), 'at' => time(), 'job_id' => 0,
			'state' => $state, 'text' => $c['current'],
		] );
	}

	/**
	 * Job type and scope that repeat the check of a finding. The scope is null when its file is gone.
	 *
	 * @return array{0:string,1:?array}
	 */
	private static function job( array $f ): array {
		if ( 'scanner' === $f['module'] ) {
			if ( 'file' !== $f['object_type'] ) {
				return [ 'scanner.scan', [ 'mode' => 'custom', 'paths' => [], 'database' => \Alastor\Scanner\ScanJob::TABLES, 'reread' => true ] ];
			}
			$path = Paths::safe( Paths::abs( $f['object'] ) );
			return [ 'scanner.scan', $path ? [ 'mode' => 'custom', 'paths' => [ $path ], 'database' => [], 'reread' => true ] : null ];
		}
		return match ( $f['module'] ) {
			'integrity'     => [ 'integrity.check', [] ],
			'persistence'   => [ 'persistence.check', [] ],
			'vulnerability' => [ 'vulnerability.check', [] ],
			'exposure'      => [ 'exposure.check', [] ],
			default         => [ '', [] ],
		};
	}

	/** All steps, newest first. Jobs that ended since are judged now. */
	public static function steps(): array {
		$list    = (array) get_option( self::STEPS, [] );
		$changed = false;
		foreach ( $list as $k => $s ) {
			if ( 'testing' !== ( $s['state'] ?? '' ) ) {
				continue;
			}
			$job = Jobs::get( (int) $s['job_id'] );
			if ( $job && $job->active() ) {
				continue;
			}
			$list[ $k ] = self::judge( $s, $job );
			$changed    = true;
		}
		if ( $changed ) {
			update_option( self::STEPS, $list, false );
		}
		return array_values( $list );
	}

	/** Public for the tests. */
	public static function judge( array $s, ?\Alastor\Core\Job $job ): array {
		$f       = Findings::get( (int) $s['finding_id'] );
		$s['at'] = $job && $job->finished_at ? $job->finished_at : time();
		if ( $f && $f['last_seen'] >= $s['started'] ) {
			return ( match ( true ) {
				$f['open']                   => [ 'state' => 'still', 'text' => __( 'Checked again: the problem is still there.', 'alastor' ) ],
				'dismissed' === $f['status'] => [ 'state' => 'still', 'text' => __( 'Checked again: it is still there. You dismissed it, so it is not listed as open.', 'alastor' ) ],
				default                      => [ 'state' => 'unknown', 'text' => __( 'The check still saw it, and it was marked as resolved after that. Check again.', 'alastor' ) ],
			} ) + $s;
		}
		if ( $job && 'scanner.scan' === $job->type && 'completed' === $job->state && ! self::was_read( $job, $f ) ) {
			return [ 'state' => 'unknown', 'text' => __( 'The scan ended, but it did not read this place, for example because the file is too large or excluded. So this step is not marked as solved.', 'alastor' ) ] + $s;
		}
		if ( ! $job || 'completed' !== $job->state ) {
			return [ 'state' => 'unknown', 'text' => $job && 'completed_with_warnings' === $job->state ? __( 'The check did not see it again, but it could not read everything. So this step is not marked as solved.', 'alastor' ) : __( 'The check did not finish, so nobody knows yet.', 'alastor' ) ] + $s;
		}
		$gaps = match ( $job->type ) {
			'scanner.scan'        => false, // Looked at above.
			'vulnerability.check' => ! self::was_asked( $f ),
			default               => Stages::gaps( $job ) > 0,
		};
		if ( $gaps ) {
			return [ 'state' => 'unknown', 'text' => __( 'The check did not see it again, but it could not read everything. So this step is not marked as solved.', 'alastor' ) ] + $s;
		}
		if ( $f && $f['open'] ) {
			Findings::set_status( (int) $f['id'], 'resolved', __( 'The repeated check no longer sees it.', 'alastor' ) );
		}
		return [ 'state' => 'solved', 'text' => __( 'Checked again: the problem is gone.', 'alastor' ) ] + $s;
	}

	/** True when the sources answered for the plugin or theme of a finding, or when it is no longer installed. Others do not matter here. */
	private static function was_asked( ?array $f ): bool {
		foreach ( $f && class_exists( \Alastor\Vulnerability\Inventory::class ) ? \Alastor\Vulnerability\Inventory::report() : [] as $c ) {
			if ( $c['kind'] === $f['object_type'] && $c['slug'] === $f['object'] && ! in_array( $c['state'], [ 'none', 'vulnerable' ], true ) ) {
				return false;
			}
		}
		return (bool) $f;
	}

	/** True when a repeated scan really read what the finding is about, or when the file is gone. */
	private static function was_read( \Alastor\Core\Job $job, ?array $f ): bool {
		if ( $f && 'file' === $f['object_type'] ) {
			return ! file_exists( Paths::abs( $f['object'] ) ) || ( 0 === Stages::gaps( $job ) && (int) ( $job->summary['files'] ?? 0 ) + (int) ( $job->summary['unchanged'] ?? 0 ) > 0 );
		}
		return 0 === Stages::gaps( $job );
	}

	private static function save( array $s ): array {
		$list = array_filter( (array) get_option( self::STEPS, [] ), static fn( $o ) => ( $o['key'] ?? '' ) !== $s['key'] );
		array_unshift( $list, $s );
		update_option( self::STEPS, array_slice( array_values( $list ), 0, self::KEEP ), false );
		return $s;
	}
}
