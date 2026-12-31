<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

use Alastor\Core\Findings;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Makes every action on a finding careful, whoever starts it: keep the evidence,
 * act, note it in the incident, start the return watch.
 */
final class Runner {

	public static function hooks(): void {
		add_filter( 'alastor_before_finding_action', [ self::class, 'before' ], 10, 3 );
		add_filter( 'alastor_finding_action_result', [ self::class, 'after' ], 10, 3 );
	}

	/** Keeps the evidence. When that fails, the action does not run. */
	public static function before( mixed $stop, array $finding, string $action ): mixed {
		// Accepting something changes nothing on the site, so there is nothing to keep.
		if ( is_wp_error( $stop ) || ! $finding['open'] || str_ends_with( $action, 'accept' ) ) {
			return $stop;
		}
		// Quarantine and cleaning store the file themselves; other actions get a copy here.
		$kept = Evidence::capture( $finding, Incidents::of_finding( $finding['id'] ), 'before_change', ! in_array( $action, [ FileActions::QUARANTINE, FileActions::CLEAN ], true ) );
		return is_wp_error( $kept ) ? $kept : $stop;
	}

	public static function after( array|\WP_Error $result, array $finding, string $action ): array|\WP_Error {
		$ok       = ! is_wp_error( $result ) && $result['ok'];
		$incident = Incidents::of_finding( $finding['id'] );
		if ( $incident ) {
			$label = array_column( Findings::actions_for( $finding ), 'label', 'id' )[ $action ] ?? $action;
			Incidents::log( $incident, 'action', $label . ': ' . $finding['object'], is_wp_error( $result ) ? $result->get_error_message() : $result['message'], [ 'action' => $action, 'finding_id' => $finding['id'], 'ok' => $ok ] );
		}
		$now = $ok && $finding['open'] ? Findings::get( $finding['id'] ) : null;
		if ( $now && ! $now['open'] && ! str_ends_with( $action, 'accept' ) && Settings::get( 'incident.auto_watch', true ) ) {
			$result['watch_id'] = Watch::start( [ $now ], $incident );
		}
		return $result;
	}

	/** For the incident routes: a refusal becomes an error, and the finding comes with the answer. */
	public static function run( int $finding_id, string $action ): array|\WP_Error {
		$result = Findings::run_action( $finding_id, $action );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return $result['ok'] ? $result + [ 'finding' => Findings::get( $finding_id ) ] : new \WP_Error( 'alastor_action', $result['message'], [ 'status' => 409 ] );
	}
}
