<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

use Alastor\Core\Findings;

defined( 'ABSPATH' ) || exit;

/**
 * Clean-up assistant: puts the open findings in the order in which they
 * should be handled and proposes one action for each.
 */
final class Plan {

	public const MAX_BATCH = 20;
	/** Actions that keep a copy and can run one after the other. */
	private const BATCH    = [ FileActions::QUARANTINE, FileActions::CLEAN, FileActions::RESTORE ];

	/** @return array{backup:array,lockdown:array,groups:array,total:int,shown:int} */
	public static function make( int $incident_id = 0 ): array {
		$list = $incident_id
			? array_values( array_filter( Incidents::findings( $incident_id ), static fn( $f ) => $f['open'] ) )
			: Findings::query( [ 'status' => 'open', 'per_page' => 200 ] )['items'];
		$total  = $incident_id ? count( $list ) : Findings::query( [ 'status' => 'open', 'per_page' => 1 ] )['total'];
		$groups = [];
		foreach ( self::stages() as $id => $s ) {
			$groups[ $id ] = [ 'id' => $id, 'title' => $s[0], 'why' => $s[1], 'items' => [] ];
		}
		$map = Incidents::map( array_column( $list, 'id' ) );
		$copy = FileActions::with_copy( array_column( $list, 'id' ) );
		foreach ( $list as $f ) {
			$look    = FileActions::look( $f, isset( $copy[ $f['id'] ] ) );
			$actions = array_values( array_filter( Findings::actions_for( $f ), static fn( $a ) => FileActions::usable( $f, $a['id'], $look ) ) );
			$pick    = self::pick( $f, array_column( $actions, 'id' ) );
			$groups[ self::stage( $f ) ]['items'][] = [
				'id'             => $f['id'],
				'title'          => $f['title'],
				'severity'       => $f['severity'],
				'confidence'     => $f['confidence'],
				'object_type'    => $f['object_type'],
				'object'         => $f['object'],
				'recommendation' => FileActions::advice( $f, $look ),
				'incident_id'    => $map[ $f['id'] ] ?? 0,
				'action'         => $pick,
				'actions'        => $actions,
				'batch'          => in_array( $pick, self::BATCH, true ),
				'doubt'          => in_array( $f['confidence'], [ 'low', 'medium' ], true ),
			];
		}
		return [
			'backup'   => Backups::status(),
			'lockdown' => Lockdown::state() + [ 'suggested' => (bool) array_filter( $list, static fn( $f ) => 'critical' === $f['severity'] && in_array( $f['confidence'], [ 'confirmed', 'high' ], true ) ) ],
			'groups'   => array_values( array_filter( $groups, static fn( $g ) => (bool) $g['items'] ) ),
			'total'    => $total,
			'shown'    => count( $list ),
		];
	}

	/** Combined preview for several proposed actions. */
	public static function preview( array $items ): array|\WP_Error {
		$items = self::clean( $items );
		if ( is_wp_error( $items ) ) {
			return $items;
		}
		$changes  = [];
		$warnings = [];
		$diffs    = [];
		$state    = '';
		$undo     = true;
		foreach ( $items as $i ) {
			$one = Findings::preview_action( $i['id'], $i['action'] );
			if ( is_wp_error( $one ) || ! empty( $one['nothing'] ) ) {
				/* translators: 1: finding number, 2: reason. */
				$warnings[] = sprintf( __( 'Finding %1$d is skipped: %2$s', 'alastor' ), $i['id'], is_wp_error( $one ) ? $one->get_error_message() : $one['summary'] );
				$state     .= '-';
				continue;
			}
			$finding  = Findings::get( $i['id'] );
			$first    = $one['changes'][0] ?? [];
			$changes[] = is_array( $first ) ? $first : [ 'label' => $first, 'path' => $finding['object'] ];
			foreach ( $one['warnings'] as $w ) {
				$warnings[] = basename( $finding['object'] ) . ': ' . $w;
			}
			$undo   = $undo && $one['reversible'];
			$state .= $one['state'] ?? '';
			if ( isset( $one['diff'] ) ) {
				$diffs[] = $one['diff'];
			}
		}
		if ( ! $changes ) {
			return new \WP_Error( 'alastor_nothing', $warnings[0] ?? __( 'There is nothing to do.', 'alastor' ), [ 'status' => 409 ] );
		}
		return [
			/* translators: %d: number of steps. */
			'summary'    => sprintf( _n( '%d step runs. It stops at the first problem.', '%d steps run one after the other. They stop at the first problem.', count( $changes ), 'alastor' ), count( $changes ) ),
			'changes'    => $changes,
			'reversible' => $undo,
			'warnings'   => array_values( array_unique( $warnings ) ),
			'diffs'      => $diffs,
			'state'      => md5( $state ),
		];
	}

	public static function run( array $items ): array|\WP_Error {
		$items = self::clean( $items );
		if ( is_wp_error( $items ) ) {
			return $items;
		}
		$done  = [];
		$error = '';
		$end   = time() + 45;
		foreach ( $items as $n => $i ) {
			if ( time() > $end ) {
				$error = __( 'The time for one request was used up.', 'alastor' );
				break;
			}
			$check = Findings::preview_action( $i['id'], $i['action'] );
			if ( is_wp_error( $check ) || ! empty( $check['nothing'] ) ) {
				continue; // The preview said that it is skipped.
			}
			$one = Runner::run( $i['id'], $i['action'] );
			if ( is_wp_error( $one ) ) {
				$error = sprintf( '%s: %s', Findings::get( $i['id'] )['object'] ?? $i['id'], $one->get_error_message() );
				break;
			}
			$done[] = $i['id'];
		}
		if ( ! $done && '' !== $error ) {
			return new \WP_Error( 'alastor_plan', $error, [ 'status' => 409 ] );
		}
		/* translators: %d: number of steps. */
		$text = sprintf( _n( '%d step done.', '%d steps done.', count( $done ), 'alastor' ), count( $done ) );
		/* translators: %s: reason. */
		return [ 'ok' => true, 'done' => $done, 'stopped' => $error, 'message' => $text . ( '' !== $error ? ' ' . sprintf( __( 'Then it stopped. %s', 'alastor' ), $error ) : '' ) ];
	}

	/** Order and reason. What can bring the rest back comes first. */
	private static function stages(): array {
		return [
			'return'  => [ __( 'Ways to come back', 'alastor' ), __( 'Hidden loaders, scheduled tasks and unknown accounts can restore everything else, so they go first.', 'alastor' ) ],
			'malware' => [ __( 'Harmful files and content', 'alastor' ), __( 'With nothing left that restores them, these stay gone.', 'alastor' ) ],
			'changed' => [ __( 'Changed files', 'alastor' ), __( 'Compare them with the official version. Some changes may be your own.', 'alastor' ) ],
			'holes'   => [ __( 'Known holes', 'alastor' ), __( 'Update these so the same way in is closed.', 'alastor' ) ],
			'config'  => [ __( 'Settings', 'alastor' ), __( 'They make the next attempt harder and can wait until the site is clean.', 'alastor' ) ],
		];
	}

	private static function stage( array $f ): string {
		return match ( true ) {
			'persistence' === $f['method'], in_array( $f['object_type'], [ 'cron', 'user' ], true ) && 'configuration' !== $f['method'] => 'return',
			'vulnerability' === $f['method'] => 'holes',
			'configuration' === $f['method'] => 'config',
			'integrity' === $f['method']     => 'changed',
			default                          => 'malware',
		};
	}

	/** A file that belongs to a package is cleaned, any other file is moved away. */
	private static function pick( array $f, array $ids ): ?string {
		// "Accept" says that something is fine. That is the owner's decision and never a proposed step.
		$ids = array_values( array_filter( $ids, static fn( $id ) => ! str_ends_with( $id, 'accept' ) ) );
		if ( 'integrity.unexpected' === $f['type'] && ! isset( $f['evidence']['block'] ) ) {
			// Nobody published this file, so there is no original to go back to.
			return in_array( $f['severity'], [ 'critical', 'high' ], true ) && in_array( FileActions::QUARANTINE, $ids, true ) ? FileActions::QUARANTINE : null;
		}
		if ( in_array( $f['method'], [ 'configuration', 'vulnerability' ], true ) ) {
			$ids = array_values( array_intersect( $ids, $f['actions'] ) );
		}
		if ( in_array( FileActions::CLEAN, $ids, true ) && 'file' === $f['object_type'] ) {
			$part = Component::of( $f['object'] );
			if ( ! $part || 'integrity' === $f['method'] || 'core' === $part['type'] || ! in_array( FileActions::QUARANTINE, $ids, true ) || isset( $f['evidence']['block'] ) ) {
				return FileActions::CLEAN;
			}
		}
		if ( 'integrity' !== $f['method'] && in_array( FileActions::QUARANTINE, $ids, true ) ) {
			return FileActions::QUARANTINE;
		}
		foreach ( $f['actions'] as $id ) {
			if ( in_array( $id, $ids, true ) && FileActions::DELETE !== $id ) {
				return $id;
			}
		}
		return null;
	}

	private static function clean( array $items ): array|\WP_Error {
		$out = [];
		foreach ( $items as $i ) {
			$id     = (int) ( $i['id'] ?? 0 );
			$action = (string) ( $i['action'] ?? '' );
			if ( $id && in_array( $action, self::BATCH, true ) ) {
				$out[ $id ] = [ 'id' => $id, 'action' => $action ];
			}
		}
		if ( ! $out || count( $out ) > self::MAX_BATCH ) {
			/* translators: %d: number. */
			return new \WP_Error( 'alastor_batch', sprintf( __( 'Choose between 1 and %d files that can be quarantined, cleaned or replaced.', 'alastor' ), self::MAX_BATCH ), [ 'status' => 400 ] );
		}
		return array_values( $out );
	}
}
