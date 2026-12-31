<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

use Alastor\Core\Jobs;
use Alastor\Core\Plugin;

defined( 'ABSPATH' ) || exit;

/**
 * The guide of an incident: contain, clean, close the doors, verify. ALASTOR
 * ticks what it can see; the owner ticks the rest.
 */
final class Steps {

	/** Steps only a person can confirm. */
	public static function manual(): array {
		return [
			[ 'id' => 'passwords', 'phase' => 'doors', 'title' => __( 'Change all administrator passwords', 'alastor' ), 'text' => __( 'Use new ones, not used anywhere else. Include the hosting account, SFTP and the database if the attacker could read wp-config.php.', 'alastor' ), 'link' => admin_url( 'users.php?role=administrator' ), 'link_label' => __( 'Open administrators', 'alastor' ) ],
			[ 'id' => 'keys', 'phase' => 'doors', 'title' => __( 'Replace the WordPress security keys', 'alastor' ), 'text' => __( 'New keys in wp-config.php end every session, stolen ones included.', 'alastor' ), 'link' => Plugin::module( 'hardening' ) ? '/hardening' : '', 'link_label' => __( 'Open Hardening', 'alastor' ) ],
			[ 'id' => 'accounts', 'phase' => 'doors', 'title' => __( 'Review every administrator', 'alastor' ), 'text' => __( 'Remove accounts nobody knows and application passwords nobody uses.', 'alastor' ), 'link' => admin_url( 'users.php?role=administrator' ), 'link_label' => __( 'Open administrators', 'alastor' ) ],
			[ 'id' => 'cause', 'phase' => 'doors', 'title' => __( 'Find out how it started', 'alastor' ), 'text' => __( 'Read the timeline from its oldest entry. Write down what you know and what stays unknown.', 'alastor' ) ],
			[ 'id' => 'visit', 'phase' => 'verify', 'title' => __( 'Use the site yourself', 'alastor' ), 'text' => __( 'Open the home page, a form, the shop or anything else that earns money, also on a phone and signed out.', 'alastor' ), 'link' => home_url( '/' ), 'link_label' => __( 'Open the site', 'alastor' ) ],
		];
	}

	/** All steps with their present state. */
	public static function for_incident( array $incident ): array {
		$id       = $incident['id'];
		$findings = $incident['findings'];
		$open     = count( array_filter( $findings, static fn( $f ) => $f['open'] ) );
		$kept     = count( array_unique( array_column( Evidence::list( [ 'incident_id' => $id ] ), 'finding_id' ) ) );
		$backup   = Backups::status();
		$lock     = Lockdown::state();
		$locked   = $lock['on'] || (bool) array_filter( Incidents::entries( $id ), static fn( $e ) => 'lockdown.on' === ( $e['data']['action'] ?? '' ) );
		$updates  = self::updates();
		$check    = Watch::last_check( $id );
		$watch    = Watch::for_incident( $id );
		$scan     = self::last_scan( max( array_merge( [ $incident['created_at'] ], array_column( $findings, 'status_at' ) ) ) );
		$auto     = [
			[ 'id' => 'evidence', 'phase' => 'contain', 'title' => __( 'Keep the evidence', 'alastor' ), 'done' => $findings && $kept >= count( $findings ),
				/* translators: 1: number kept, 2: number of findings. */
				'text' => sprintf( __( 'Kept for %1$d of %2$d findings.', 'alastor' ), $kept, count( $findings ) ), 'action' => 'evidence' ],
			[ 'id' => 'backup', 'phase' => 'contain', 'title' => __( 'Check the backup', 'alastor' ), 'done' => 'problem' !== $backup['level'], 'text' => $backup['text'], 'action' => 'backup', 'link' => $backup['link'], 'link_label' => __( 'Open Backups', 'alastor' ) ],
			[ 'id' => 'lockdown', 'phase' => 'contain', 'title' => __( 'Lock the site while you work', 'alastor' ), 'done' => $locked, 'optional' => true, 'text' => $lock['on'] ? __( 'The lockdown is on.', 'alastor' ) : ( $locked ? __( 'The lockdown was used and has ended.', 'alastor' ) : __( 'Useful when somebody unknown is signed in or files change while you look. It keeps customers from signing in.', 'alastor' ) ), 'action' => 'lockdown' ],
			[ 'id' => 'handle', 'phase' => 'clean', 'title' => __( 'Handle every finding', 'alastor' ), 'done' => $findings && 0 === $open,
				/* translators: 1: number still open, 2: total. */
				'text' => $open ? sprintf( __( '%1$d of %2$d still open.', 'alastor' ), $open, count( $findings ) ) : __( 'No finding of this incident is open.', 'alastor' ), 'action' => 'plan' ],
			[ 'id' => 'updates', 'phase' => 'doors', 'title' => __( 'Install waiting updates', 'alastor' ), 'done' => null !== $updates && 0 === $updates,
				'text' => null === $updates
					? __( 'WordPress has not checked for updates in the last two days.', 'alastor' )
					/* translators: %d: number of updates. */
					: ( $updates ? sprintf( _n( '%d update is waiting.', '%d updates are waiting.', $updates, 'alastor' ), $updates ) : __( 'WordPress reports no waiting updates.', 'alastor' ) ), 'link' => admin_url( 'update-core.php' ), 'link_label' => __( 'Open updates', 'alastor' ) ],
			[ 'id' => 'recheck', 'phase' => 'verify', 'title' => __( 'Look at the same places again', 'alastor' ), 'done' => $check && 0 === $check['returned'] && 0 === $check['present'], 'text' => $check ? Watch::sentence( $check ) : __( 'Not done since the last clean-up step.', 'alastor' ), 'action' => 'recheck' ],
			[ 'id' => 'scan', 'phase' => 'verify', 'title' => __( 'Run a new scan', 'alastor' ), 'done' => (bool) $scan, 'text' => $scan
				/* translators: 1: scan name, 2: time span. */
				? sprintf( __( '%1$s finished %2$s ago.', 'alastor' ), $scan->to_array()['label'], human_time_diff( $scan->finished_at ) )
				: __( 'No scan has finished since the last change to these findings.', 'alastor' ), 'link' => Plugin::module( 'scanner' ) ? '/scanner' : '', 'link_label' => __( 'Open the scanner', 'alastor' ) ],
			[ 'id' => 'watch', 'phase' => 'verify', 'title' => __( 'Start the return watch', 'alastor' ), 'done' => $watch && in_array( $watch['state'], [ 'active', 'done' ], true ), 'text' => $watch && 'active' === $watch['state']
				/* translators: %s: date and time. */
				? sprintf( __( 'The next check is due %s.', 'alastor' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $watch['next_at'] ) )
				: ( $watch && 'done' === $watch['state'] ? __( 'All three checks were made.', 'alastor' ) : __( 'ALASTOR looks again after 1 hour, 1 day and 7 days.', 'alastor' ) ), 'action' => 'watch' ],
		];
		$manual = array_map( static function ( $s ) use ( $incident ) {
			$mark = $incident['steps'][ $s['id'] ] ?? null;
			return $s + [ 'done' => null !== $mark, 'manual' => true, 'done_at' => $mark['at'] ?? null, 'done_by' => $mark ? \Alastor\Core\Findings::user_name( (int) $mark['by'] ) : '', 'note' => $mark['note'] ?? '' ];
		}, self::manual() );
		$out    = [];
		foreach ( [ 'contain', 'clean', 'doors', 'verify' ] as $phase ) {
			foreach ( array_merge( $auto, $manual ) as $s ) {
				if ( $s['phase'] === $phase ) {
					$s['done'] = (bool) $s['done'];
					$out[]     = $s + [ 'manual' => false, 'optional' => false, 'action' => '', 'link' => '', 'link_label' => '', 'done_at' => null, 'done_by' => '', 'note' => '' ];
				}
			}
		}
		return $out;
	}

	/** Waiting updates, or null when WordPress has no recent answer. */
	private static function updates(): ?int {
		$count = 0;
		foreach ( [ 'update_core', 'update_plugins', 'update_themes' ] as $name ) {
			$data = get_site_transient( $name );
			if ( ! is_object( $data ) || ( $data->last_checked ?? 0 ) < time() - 2 * DAY_IN_SECONDS ) {
				return null;
			}
			$count += 'update_core' === $name
				? count( array_filter( (array) ( $data->updates ?? [] ), static fn( $u ) => 'upgrade' === ( $u->response ?? '' ) ) ) > 0 ? 1 : 0
				: count( (array) ( $data->response ?? [] ) );
		}
		return $count;
	}

	/** Newest finished scan that began after a moment. */
	private static function last_scan( int $after ): ?\Alastor\Core\Job {
		foreach ( Jobs::history( '', 100 ) as $job ) {
			if ( preg_match( '/^(scanner|integrity|persistence|database)[._]/', $job->type . '.' ) && in_array( $job->state, [ 'completed', 'completed_with_warnings' ], true ) && $job->started_at >= $after ) {
				return $job;
			}
		}
		return null;
	}
}
