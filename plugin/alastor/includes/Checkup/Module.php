<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Checkup;

use Alastor\Core\Alerts;
use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Cli;
use Alastor\Core\Findings;
use Alastor\Core\Job;
use Alastor\Core\Jobs;
use Alastor\Core\Notifier;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Full check-up: find, recommend, fix, test again. It uses the checks and actions of the other modules.
 */
final class Module extends \Alastor\Core\Module {

	/** What a planned check-up has to say and no channel took so far. */
	private const WAITS = 'alastor_checkup_waits';

	public function id(): string {
		return 'checkup';
	}

	public function label(): string {
		return __( 'Full check-up', 'alastor' );
	}

	public function defaults(): array {
		return [ 'schedule' => 'weekly', 'scan' => 'quick', 'notify' => true ];
	}

	public function sanitize( array $in, array $old ): array {
		$out             = Settings::coerce( $in, $this->defaults() );
		$out['schedule'] = in_array( $out['schedule'], [ 'off', 'weekly', 'alastor_monthly' ], true ) ? $out['schedule'] : 'weekly';
		$out['scan']     = in_array( $out['scan'], [ 'quick', 'full' ], true ) ? $out['scan'] : 'quick';
		return $out;
	}

	public function boot(): void {
		add_action( 'alastor_event', [ $this, 'follow' ] );
		add_action( 'alastor_job_finished', [ $this, 'finished' ] );
		add_action( 'alastor_checkup_tell', fn() => $this->tell() );
	}

	public function jobs(): array {
		return [ new CheckupJob() ];
	}

	public function cron(): array {
		return [ 'alastor_checkup' => [ 'interval' => Settings::get( 'checkup.schedule', 'weekly' ), 'at' => '04:20', 'callback' => static fn() => Jobs::dispatch( CheckupJob::TYPE, [ 'mode' => Settings::get( 'checkup.scan', 'quick' ) ], 'schedule' ) ] ];
	}

	public function routes( Rest $r ): void {
		$checks = [ 'checks' => [ 'type' => 'array', 'required' => true, 'maxItems' => Together::MAX, 'items' => [ 'type' => 'string' ] ] ];
		$r->get( '/checkup', [ $this, 'show' ] );
		$r->get( '/checkup/plan', static fn() => Advice::make() );
		$r->get( '/checkup/steps', static fn() => [ 'items' => Retest::steps() ] );
		$r->get( '/checkup/tests', static fn() => [ 'items' => SelfTest::results() ] );
		$r->post( '/checkup/tests/{test}', static fn( \WP_REST_Request $q ) => SelfTest::run( (string) $q['test'] ) );
		$r->post( '/checkup/retest', static fn( \WP_REST_Request $q ) => $q['finding_id'] ? Retest::finding( (int) $q['finding_id'] ) : Retest::check( (string) $q['check'] ), [ 'finding_id' => 'integer', 'check' => 'string' ] );
		$r->confirmed( '/checkup/together', static fn( \WP_REST_Request $q ) => Together::preview( (array) $q['checks'] ), static fn( \WP_REST_Request $q ) => Together::run( (array) $q['checks'] ), $checks );
	}

	public function show(): array {
		$all = CheckupJob::results();
		$new = $all[0] ?? null;
		return [
			'stages'   => array_map( static fn( $id, $s ) => [ 'id' => $id, 'label' => $s['label'], 'link' => $s['link'], 'missing' => Stages::missing( $id ) ], array_keys( Stages::all() ), Stages::all() ),
			'last'     => $new ? array_diff_key( $new, [ 'open' => 1 ] ) + [ 'open_count' => count( $new['open'] ), 'changes' => self::names( $new['diff'] ) ] : null,
			'history'  => array_map( static fn( $r ) => [ 'job_id' => $r['job_id'], 'at' => $r['at'], 'source' => $r['source'], 'open' => count( $r['open'] ), 'worse' => $r['diff']['worse'] ?? null ], $all ),
			'progress' => self::progress(),
			'mode'     => Settings::get( 'checkup.scan', 'quick' ),
			'next'     => wp_next_scheduled( 'alastor_checkup' ) ?: null,
			'site'     => [ 'name' => get_bloginfo( 'name' ), 'url' => home_url() ],
		];
	}

	/** Rows that a running check-up has finished already. */
	private static function progress(): ?array {
		$job = Jobs::active( CheckupJob::TYPE )[0] ?? null;
		return $job ? [ 'job_id' => $job->id, 'state' => $job->state, 'at' => (int) ( $job->checkpoint['i'] ?? 0 ), 'rows' => (array) ( $job->checkpoint['rows'] ?? [] ) ] : null;
	}

	/** Titles for the numbers of a comparison. */
	private static function names( ?array $diff ): ?array {
		if ( ! $diff ) {
			return null;
		}
		$name = static fn( $id ) => ( $f = Findings::get( (int) $id ) ) ? [ 'id' => $f['id'], 'title' => $f['title'], 'object' => $f['object'], 'severity' => $f['severity'], 'status' => $f['status'] ] : null;
		return [ 'new' => array_values( array_filter( array_map( $name, array_slice( $diff['new'], 0, 25 ) ) ) ), 'gone' => array_values( array_filter( array_map( $name, array_slice( $diff['gone'], 0, 25 ) ) ) ) ];
	}

	/** Pause and resume reach the check that is running for the check-up. */
	public function follow( array $event ): void {
		if ( CheckupJob::TYPE !== ( $event['object'] ?? '' ) || ! in_array( $event['action'], [ 'job.paused', 'job.resumed' ], true ) ) {
			return;
		}
		$job = Jobs::get( (int) ( $event['context']['job_id'] ?? 0 ) );
		if ( $job && ! empty( $job->checkpoint['own'] ) && ! empty( $job->checkpoint['child'] ) ) {
			$child = Jobs::get( (int) $job->checkpoint['child'] );
			if ( $child && 'job.paused' === $event['action'] && in_array( $child->state, [ 'queued', 'running' ], true ) ) {
				Jobs::pause( $child->id );
			} elseif ( $child && 'job.resumed' === $event['action'] && 'paused' === $child->state ) {
				Jobs::resume( $child->id );
			}
		}
	}

	/** Tells the owner about a scheduled check-up only when something got worse. */
	public function finished( Job $job ): void {
		if ( CheckupJob::TYPE !== $job->type || 'schedule' !== $job->source || empty( $job->summary['worse'] ) ) {
			return;
		}
		$last = CheckupJob::results()[0] ?? null;
		if ( ! $last || $last['job_id'] !== $job->id ) {
			return;
		}
		Audit::log( 'checkup.worse', 'site', 'info', [ 'job_id' => $job->id, 'new' => count( $last['diff']['new'] ) ], 'warning' );
		if ( ! Settings::get( 'checkup.notify', true ) || ! Settings::get( 'notifications.enabled' ) ) {
			return;
		}
		// New findings have their own message, by the rules under Notifications. Here is only what no such message says.
		$items = [];
		$own   = [];
		$rest  = [];
		$least = Findings::SEVERITIES[ Settings::get( 'notifications.min_severity', 'high' ) ] ?? 4;
		foreach ( $last['diff']['new'] as $id ) {
			$f    = Findings::get( (int) $id );
			$rank = $f ? Findings::SEVERITIES[ $f['severity'] ] : 0;
			if ( $rank >= $least ) {
				$own[] = $f;
			} elseif ( $rank >= Findings::SEVERITIES['medium'] ) {
				$rest[ $id ] = $f;
			}
		}
		foreach ( $last['diff']['rows'] as $r ) {
			$here = static fn( $f ) => Stages::holds( $r['id'], $f );
			if ( 'unknown' === $r['to'] || ( 'problem' === $r['to'] && ! array_filter( $own, $here ) ) ) {
				$rest              = 'problem' === $r['to'] ? array_filter( $rest, static fn( $f ) => ! $here( $f ) ) : $rest;
				$items[ $r['id'] ] = Alerts::check( $r['label'], 'problem' === $r['to'], $last['at'] );
			}
		}
		foreach ( $rest as $id => $f ) { // In a check that showed a problem before, so its row says nothing new.
			$items[ 'finding' . $id ] = Alerts::finding( [ 'evidence' => Db::encode( $f['evidence'] ), 'severity_rank' => Findings::SEVERITIES[ $f['severity'] ] ] + $f );
		}
		if ( $items ) {
			$this->tell( $items );
		}
	}

	/** Sends what a check-up has to say. When no channel takes it, it is sent again later, unless the check is fine or the finding is dealt with by then. */
	private function tell( array $items = [] ): void {
		$now    = array_column( CheckupJob::results()[0]['rows'] ?? [], 'state', 'id' );
		$items += array_filter( (array) get_option( self::WAITS, [] ), static fn( $id ) => str_starts_with( $id, 'finding' ) ? in_array( Findings::get( (int) substr( $id, 7 ) )['status'] ?? '', [ 'new', 'reopened' ], true ) : 'ok' !== ( $now[ $id ] ?? '' ), ARRAY_FILTER_USE_KEY );
		if ( ! $items || ! Settings::get( 'checkup.notify', true ) || ! Settings::get( 'notifications.enabled' ) || Notifier::tell( array_values( $items ), 'checkup', '#/checkup' ) ) {
			delete_option( self::WAITS );
			return;
		}
		update_option( self::WAITS, array_slice( $items, 0, 50, true ), false );
		if ( ! wp_next_scheduled( 'alastor_checkup_tell' ) ) {
			wp_schedule_single_event( time() + 30 * MINUTE_IN_SECONDS, 'alastor_checkup_tell' );
		}
	}

	public function overview(): array {
		$last = CheckupJob::results()[0] ?? null;
		if ( ! $last ) {
			return [ 'next' => [ [ 'title' => __( 'Run the first full check-up', 'alastor' ), 'why' => __( 'It runs all checks one after another and gives you one ordered list of what to do.', 'alastor' ), 'link' => '#/checkup', 'priority' => 2 ] ] ];
		}
		$blind = count( array_filter( $last['rows'], static fn( $r ) => 'unknown' === $r['state'] ) );
		/* translators: %d: number. */
		return [ 'back' => [ [ 'label' => __( 'Checks in the last check-up', 'alastor' ), 'value' => count( $last['rows'] ) - $blind, 'detail' => $blind ? sprintf( _n( '%d was not checked', '%d were not checked', $blind, 'alastor' ), $blind ) : __( 'All of them ran', 'alastor' ), 'link' => '#/checkup' ] ] ];
	}

	public function commands(): array {
		return [ 'checkup' => static function ( array $args, array $assoc ): void {
			// [--full] [--format=json] [--fail-on=<severity>]
			Cli::fail_on( $assoc );
			$id = Jobs::dispatch( CheckupJob::TYPE, [ 'mode' => isset( $assoc['full'] ) ? 'full' : 'quick' ], 'cli' );
			if ( is_wp_error( $id ) ) {
				Cli::broken( $id->get_error_message(), $assoc );
				return;
			}
			$job = Jobs::run_to_end( $id );
			if ( ! $job || ! in_array( $job->state, [ 'completed', 'completed_with_warnings' ], true ) ) {
				Cli::broken( $job && $job->error ? $job->error : 'The check-up did not finish.', $assoc );
				return;
			}
			$last = CheckupJob::results()[0];
			Cli::table( array_map( static fn( $r ) => [ 'check' => $r['label'], 'state' => 'unknown' === $r['state'] ? 'not checked' : $r['state'], 'result' => $r['text'] ], $last['rows'] ), [ 'check', 'state', 'result' ], $assoc );
			Cli::finish( $assoc, array_count_values( $last['open'] ), 'completed' === $job->state && ! array_filter( $last['rows'], [ Stages::class, 'has_gap' ] ) );
		} ];
	}

	public function privacy(): array {
		return [ [ 'data' => __( 'Results of the last check-ups and tests, numbers of findings', 'alastor' ), 'purpose' => __( 'Comparison before and after', 'alastor' ), 'stored' => __( 'Database of this site', 'alastor' ), 'retention' => __( 'The last 10 check-ups', 'alastor' ), 'leaves_site' => false ] ];
	}
}
