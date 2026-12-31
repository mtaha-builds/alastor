<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

use Alastor\Core\Audit;
use Alastor\Core\Jobs;
use Alastor\RuleUpdates\Packs;

defined( 'ABSPATH' ) || exit;

/**
 * Everything a hub can ask of a site: three kinds of task, and no more. None of
 * them takes a file name, an address, a user or code. An unknown task is refused.
 */
final class Tasks {

	/** Checks by name: type and scope of the job, both fixed here. */
	public static function checks(): array {
		return [
			'scan_quick'      => [ 'label' => __( 'Quick malware scan', 'alastor' ), 'type' => 'scanner.scan', 'scope' => [ 'mode' => 'quick' ] ],
			'scan_full'       => [ 'label' => __( 'Full malware scan', 'alastor' ), 'type' => 'scanner.scan', 'scope' => [ 'mode' => 'full' ] ],
			'integrity'       => [ 'label' => __( 'File check', 'alastor' ), 'type' => 'integrity.check', 'scope' => [] ],
			'persistence'     => [ 'label' => __( 'Check of the return paths', 'alastor' ), 'type' => 'persistence.check', 'scope' => [] ],
			'vulnerabilities' => [ 'label' => __( 'Vulnerability check', 'alastor' ), 'type' => 'vulnerability.check', 'scope' => [] ],
			'files'           => [ 'label' => __( 'New file record', 'alastor' ), 'type' => RecordJob::TYPE, 'scope' => [] ],
		];
	}

	/** The right a task needs. */
	public static function right( string $kind, array $args = [] ): string {
		return match ( $kind ) {
			'check'             => 'files' === ( $args['check'] ?? '' ) ? 'files' : 'checks',
			'settings', 'rules' => 'settings',
			default             => '',
		};
	}

	/** Runs one task on this site. @return array{state:string,message:string} */
	public static function run( string $kind, array $args, array $rights ): array {
		$right = self::right( $kind, $args );
		if ( '' === $right || ! in_array( $right, $rights, true ) ) {
			Audit::log( 'fleet.task', $kind, 'denied', [ 'reason' => 'not allowed on this site' ], 'warning' );
			return [ 'state' => 'refused', 'message' => __( 'The owner of the site does not allow this.', 'alastor' ) ];
		}
		try {
			$done = match ( $kind ) {
				'check'    => self::check( (string) ( is_string( $args['check'] ?? null ) ? $args['check'] : '' ) ),
				'settings' => Minimum::apply( Minimum::clean( $args['values'] ?? [] ) ),
				default    => self::rules( (string) ( is_string( $args['pack'] ?? null ) ? $args['pack'] : '' ) ),
			};
		} catch ( \Throwable $e ) {
			\Alastor\Core\ErrorLog::add( 'fleet task ' . $kind, $e );
			$done = [ 'ok' => false, 'message' => __( 'The task stopped with an error. The cause is listed in Diagnostics on that site.', 'alastor' ) ];
		}
		Audit::log( 'fleet.task', 'check' === $kind ? (string) ( $args['check'] ?? '' ) : $kind, $done['ok'] ? 'success' : 'failed', [ 'result' => $done['message'] ], 'notice' );
		return [ 'state' => $done['ok'] ? 'done' : 'failed', 'message' => $done['message'] ];
	}

	private static function check( string $name ): array {
		$c = self::checks()[ $name ] ?? null;
		if ( ! $c ) {
			return [ 'ok' => false, 'message' => __( 'This site does not know this check.', 'alastor' ) ];
		}
		$id = Jobs::dispatch( $c['type'], $c['scope'], 'hub' );
		if ( is_wp_error( $id ) ) {
			return [ 'ok' => 'alastor_job_active' === $id->get_error_code(), 'message' => $id->get_error_message() ];
		}
		return [ 'ok' => true, 'message' => __( 'Started. The result comes with one of the next reports of the site.', 'alastor' ) ];
	}

	/** A rule pack counts only when its signature belongs to a key that is trusted on this site. The hub cannot add a key. */
	private static function rules( string $pack ): array {
		if ( ! class_exists( Packs::class ) ) {
			return [ 'ok' => false, 'message' => __( 'Rule updates are not available on this site.', 'alastor' ) ];
		}
		$used = Packs::active();
		$new  = Packs::inspect( $pack );
		if ( $used && is_array( $new ) && $new['pack']['name'] !== $used['name'] ) {
			// Only one pack is in use at a time. A stolen hub could send an old one with a valid signature and so take the newer rules away.
			/* translators: %s: name of a rule pack. */
			return [ 'ok' => false, 'message' => sprintf( __( 'The site uses the rule pack "%s". Only its owner can change to a different one, under "Rule updates" on the site.', 'alastor' ), $used['name'] ) ];
		}
		$seen = Packs::install_preview( $pack );
		if ( is_wp_error( $seen ) ) {
			return [ 'ok' => 'alastor_rules_old' === $seen->get_error_code(), 'message' => $seen->get_error_message() ];
		}
		$done = Packs::install( $pack, 'hub' );
		return is_wp_error( $done ) ? [ 'ok' => false, 'message' => $done->get_error_message() ] : [ 'ok' => true, 'message' => $done['message'] ];
	}
}
