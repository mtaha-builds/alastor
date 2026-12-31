<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Checkup;

use Alastor\Core\Findings;
use Alastor\Core\Job;
use Alastor\Core\Jobs;
use Alastor\Core\Plugin;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The checks of a check-up in their order. Each one belongs to another module; nothing is checked here
 * except waiting updates, which WordPress itself knows.
 */
final class Stages {

	/** A backup older than this is no way back to the present site. */
	private const OLD_BACKUP = 30 * DAY_IN_SECONDS;

	/** @return array<string,array{label:string,module:string,link:string,job:string}> An empty job means that the check runs at once. */
	public static function all(): array {
		return [
			'scan'            => [ 'label' => __( 'Malware scan', 'alastor' ), 'module' => 'scanner', 'link' => '#/scanner', 'job' => 'scanner.scan' ],
			'integrity'       => [ 'label' => __( 'File integrity', 'alastor' ), 'module' => 'integrity', 'link' => '#/integrity', 'job' => 'integrity.check' ],
			'persistence'     => [ 'label' => __( 'Ways back in', 'alastor' ), 'module' => 'persistence', 'link' => '#/persistence', 'job' => 'persistence.check' ],
			'accounts'        => [ 'label' => __( 'Accounts', 'alastor' ), 'module' => 'accounts', 'link' => '#/persistence', 'job' => 'persistence.check' ],
			'database'        => [ 'label' => __( 'Database', 'alastor' ), 'module' => 'database', 'link' => '#/database', 'job' => 'persistence.check' ],
			'vulnerabilities' => [ 'label' => __( 'Known holes in plugins, themes and WordPress', 'alastor' ), 'module' => 'vulnerability', 'link' => '#/vulnerabilities', 'job' => 'vulnerability.check' ],
			'hardening'       => [ 'label' => __( 'Hardening', 'alastor' ), 'module' => 'hardening', 'link' => '#/hardening', 'job' => '' ],
			'exposure'        => [ 'label' => __( 'Outside view', 'alastor' ), 'module' => 'exposure', 'link' => '#/exposure', 'job' => 'exposure.check' ],
			'backup'          => [ 'label' => __( 'Backups', 'alastor' ), 'module' => 'backup', 'link' => '#/backups', 'job' => 'backup.verify' ],
			'updates'         => [ 'label' => __( 'Updates', 'alastor' ), 'module' => '', 'link' => '', 'job' => '' ],
		];
	}

	/** Why a check cannot run, or an empty text. */
	public static function missing( string $id ): string {
		$s = self::all()[ $id ];
		if ( '' !== $s['module'] && ! Plugin::module( $s['module'] ) || '' !== $s['job'] && ! isset( Jobs::handlers()[ $s['job'] ] ) ) {
			return __( 'This part of ALASTOR is not installed or did not start.', 'alastor' );
		}
		if ( 'vulnerabilities' === $id && ! Settings::get( 'vulnerability.enabled' ) ) {
			return __( 'The check for known holes is switched off in its settings.', 'alastor' );
		}
		return '';
	}

	/** What the job of a check gets. An error is the reason why it cannot run. */
	public static function scope( string $id, string $mode ): array|\WP_Error {
		if ( 'scan' === $id ) {
			return [ 'mode' => $mode, 'reread' => false ];
		}
		if ( 'backup' === $id ) {
			$b = self::newest_backup();
			return $b ? [ 'backup_id' => $b['id'] ] : new \WP_Error( 'alastor_no_backup', __( 'There is no finished backup on this server, so nothing could be read back.', 'alastor' ) );
		}
		return [];
	}

	public static function newest_backup(): ?array {
		if ( ! Plugin::module( 'backup' ) || ! class_exists( \Alastor\Backup\Store::class ) ) {
			return null;
		}
		foreach ( \Alastor\Backup\Store::all( 50 ) as $b ) {
			if ( 'ready' === $b['state'] && $b['local'] && \Alastor\Backup\Store::visible( $b )['openable'] ) {
				return $b;
			}
		}
		return null;
	}

	/** When the backup was made that a finished job read back, or 0. */
	public static function backup_time( ?Job $job ): int {
		$b = $job && class_exists( \Alastor\Backup\Store::class ) ? \Alastor\Backup\Store::get( (int) ( $job->scope['backup_id'] ?? 0 ) ) : null;
		return (int) ( $b['created_at'] ?? 0 );
	}

	public static function row( string $id, string $state, string $text, ?Job $job = null ): array {
		$s = self::all()[ $id ];
		return [ 'id' => $id, 'label' => $s['label'], 'link' => $s['link'], 'state' => $state, 'text' => $text, 'job_id' => $job->id ?? 0, 'at' => time() ];
	}

	/** Result of a check that ran as a job. Only a completed job without gaps can be "ok". */
	public static function from_job( string $id, ?Job $job, int $made_at = 0 ): array {
		if ( ! $job || ! in_array( $job->state, [ 'completed', 'completed_with_warnings' ], true ) ) {
			$why = $job && '' !== $job->error ? $job->error : ( $job && 'cancelled' === $job->state ? __( 'The check was stopped before it was done.', 'alastor' ) : __( 'The check did not finish.', 'alastor' ) );
			return self::row( $id, 'unknown', $why, $job );
		}
		if ( 'backup' === $id ) {
			if ( empty( $job->summary['ok'] ) ) {
				return self::row( $id, 'problem', (string) ( $job->summary['text'] ?? __( 'The backup could not be read back.', 'alastor' ) ), $job );
			}
			$text = __( 'The newest backup on this server was read back and its hashes match.', 'alastor' );
			if ( $made_at && $made_at < time() - self::OLD_BACKUP ) {
				/* translators: %s: time span. */
				return self::row( $id, 'attention', $text . ' ' . sprintf( __( 'It is %s old. Make a new one.', 'alastor' ), human_time_diff( $made_at ) ), $job );
			}
			return self::row( $id, 'ok', $text, $job );
		}
		$row = self::from_findings( $id, $job, 'completed_with_warnings' === $job->state || self::gaps( $job ) > 0 );
		if ( 'scan' === $id && 'quick' === ( $job->summary['mode'] ?? '' ) ) {
			$row['text'] .= ' ' . __( 'The quick scan reads only files that the server can run.', 'alastor' );
		}
		return $row;
	}

	/** Number of files, entries or parts that a finished job could not check. A file that was deleted meanwhile is no gap. */
	public static function gaps( Job $job ): int {
		$s = $job->summary;
		return match ( $job->type ) {
			'scanner.scan'      => (int) array_sum( array_diff_key( (array) ( $s['skipped'] ?? [] ), [ 'gone' => 1 ] ) ),
			'integrity.check'   => (int) ( $s['failed'] ?? 0 ) + (int) ( $s['unreadable'] ?? 0 ) + (int) ( $s['unchecked'] ?? 0 ),
			'persistence.check' => (int) ( $s['incomplete'] ?? 0 ),
			'exposure.check'    => (int) ( $s['unknown'] ?? 0 ),
			'vulnerability.check' => self::unasked(),
			default             => 0,
		};
	}

	/** Whether a row of a finished check-up leaves something open that nobody looked at. */
	public static function has_gap( array $row ): bool {
		if ( 'unknown' === $row['state'] || ( 'backup' === $row['id'] && 'problem' === $row['state'] ) ) {
			return true;
		}
		if ( 'hardening' === $row['id'] ) {
			return 'attention' === $row['state'] && ! Findings::counts( 'severity', [ 'status' => 'open', 'module' => 'hardening' ] ); // Then the reason is a check without an answer.
		}
		$job = $row['job_id'] ? Jobs::get( (int) $row['job_id'] ) : null;
		return $job && ( 'completed' !== $job->state || self::gaps( $job ) > 0 );
	}

	/** Plugins, themes or WordPress itself for which nobody was asked, or without a whole and recent answer. */
	private static function unasked(): int {
		return ! class_exists( \Alastor\Vulnerability\Inventory::class ) ? 1 : count( array_filter( \Alastor\Vulnerability\Inventory::report(), static fn( $c ) => ! in_array( $c['state'], [ 'vulnerable', 'none' ], true ) ) );
	}

	/** Whether a finding belongs to the row of a check. */
	public static function holds( string $id, array $finding ): bool {
		$f = self::filter( $id );
		return in_array( $finding['module'], (array) $f['module'], true ) && ( ! isset( $f['object_type'] ) || in_array( $finding['object_type'], $f['object_type'], true ) );
	}

	/** Which findings belong to the row of a check. */
	private static function filter( string $id ): array {
		$args = [ 'status' => 'open', 'module' => in_array( $id, [ 'accounts', 'database' ], true ) ? 'persistence' : self::all()[ $id ]['module'] ];
		$user = [ 'user' ];
		$data = [ 'option', 'post' ];
		if ( 'accounts' === $id ) {
			$args['module']      = [ 'persistence', 'login', 'passkeys' ]; // The login part reports administrators without two-step login.
			$args['object_type'] = $user;
		} elseif ( 'database' === $id ) {
			$args['object_type'] = $data;
		} elseif ( 'persistence' === $id ) {
			$args['object_type'] = array_values( array_diff( Findings::OBJECTS, $user, $data ) );
		}
		return $args;
	}

	public static function from_findings( string $id, ?Job $job = null, bool $gaps = false ): array {
		$counts = array_map( 'intval', Findings::counts( 'severity', self::filter( $id ) ) );
		$total  = array_sum( $counts );
		$bad    = ( $counts['critical'] ?? 0 ) + ( $counts['high'] ?? 0 ) + ( $counts['medium'] ?? 0 );
		/* translators: %d: number. */
		$text = $total ? sprintf( _n( '%d open finding.', '%d open findings.', $total, 'alastor' ), $total ) : __( 'No open finding.', 'alastor' );
		if ( $gaps ) {
			$text .= ' ' . __( 'Some parts could not be checked; the check lists them.', 'alastor' );
		}
		return self::row( $id, $bad ? 'problem' : ( $total || $gaps ? 'attention' : 'ok' ), $text, $job );
	}

	/** Checks that need no job. */
	public static function now( string $id ): array {
		if ( 'hardening' === $id ) {
			$module = Plugin::module( 'hardening' );
			$report = $module->check();
			$blind  = count( array_filter( $report['items'], static fn( $c ) => 'unknown' === $c['state'] ) );
			return self::from_findings( $id, null, $blind > 0 );
		}
		require_once ABSPATH . 'wp-admin/includes/update.php';
		// WordPress notes the time before it asks, so a failed request would look like a fresh answer.
		$failed = false;
		$watch  = static function ( $answer, $context, $class, $args, $url ) use ( &$failed ): void {
			if ( str_contains( (string) $url, '//api.wordpress.org/' ) ) {
				$failed = $failed || is_wp_error( $answer ) || 200 !== wp_remote_retrieve_response_code( $answer );
			}
		};
		add_action( 'http_api_debug', $watch, 10, 5 );
		if ( \Alastor\Core\General::may_ask_wporg() ) { // Without it the answer counts that WordPress got by itself, twice a day.
			wp_version_check();
			wp_update_plugins();
			wp_update_themes();
		}
		remove_action( 'http_api_debug', $watch, 10 );
		$age = min( array_map( static fn( $k ) => (int) ( get_site_transient( $k )->last_checked ?? 0 ), [ 'update_core', 'update_plugins', 'update_themes' ] ) );
		$n   = self::updates();
		if ( $failed || $age < time() - 2 * DAY_IN_SECONDS ) {
			return self::row( $id, 'unknown', __( 'WordPress could not ask wordpress.org for updates, so nobody knows whether one is waiting.', 'alastor' ) );
		}
		/* translators: %d: number. */
		return $n ? self::row( $id, 'attention', sprintf( _n( '%d update is waiting.', '%d updates are waiting.', $n, 'alastor' ), $n ) ) : self::row( $id, 'ok', __( 'WordPress reports no waiting update. Paid plugins count only when their maker reports updates to WordPress.', 'alastor' ) );
	}

	/** Waiting updates that WordPress already knows about. */
	public static function updates(): int {
		$core = get_site_transient( 'update_core' );
		$n    = count( array_filter( (array) ( $core->updates ?? [] ), static fn( $u ) => 'upgrade' === ( $u->response ?? '' ) ) ) ? 1 : 0;
		return $n + count( (array) ( get_site_transient( 'update_plugins' )->response ?? [] ) ) + count( (array) ( get_site_transient( 'update_themes' )->response ?? [] ) );
	}
}
