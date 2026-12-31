<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Integrity;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Audit;
use Alastor\Core\Cli;
use Alastor\Core\Findings;
use Alastor\Core\Jobs;
use Alastor\Core\Paths;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/** File integrity: official checksums where they exist, a local baseline for the rest. */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'integrity';
	}

	public function label(): string {
		return __( 'File integrity', 'alastor' );
	}

	public function defaults(): array {
		return [
			'schedule'     => 'daily',
			'schedule_at'  => '04:00',
			'watch_hourly' => true,
			'watch'        => [],
			'exclude'      => [ 'wp-content/cache', 'wp-content/upgrade', 'wp-content/upgrade-temp-backup' ], // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
			'all_files'    => false,
			'max_mb'       => 200,
			'history_days' => 180,
		];
	}

	public function sanitize( array $in, array $old ): array {
		$in                 = Settings::coerce( $in, $this->defaults() );
		$in['schedule']     = in_array( $in['schedule'], [ 'off', 'daily', 'weekly' ], true ) ? $in['schedule'] : 'daily';
		$in['schedule_at']  = preg_match( '/^([01]\d|2[0-3]):[0-5]\d$/', $in['schedule_at'] ) ? $in['schedule_at'] : '04:00';
		$in['max_mb']       = max( 1, min( 2000, $in['max_mb'] ) );
		$in['history_days'] = max( 7, min( 3650, $in['history_days'] ) );
		$clean              = static fn( array $list ): array => array_slice( array_values( array_unique( array_filter( array_map( static fn( $p ) => trim( str_replace( '\\', '/', (string) $p ), " \t/" ), $list ), 'strlen' ) ) ), 0, 100 );
		$in['exclude']      = $clean( $in['exclude'] ); // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
		$in['watch']        = $clean( $in['watch'] );
		foreach ( array_diff( $in['watch'], (array) ( $old['watch'] ?? [] ) ) as $p ) { // One that vanished later must not block saving.
			$path = Paths::safe( $p );
			if ( null === $path || ! is_file( $path ) ) {
				/* translators: %s: path. */
				throw new \InvalidArgumentException( sprintf( __( 'The watched file %s does not exist inside this site.', 'alastor' ), $p ) );
			}
		}
		foreach ( $in['exclude'] as $p ) {
			if ( preg_match( '~^(\*+|wp-admin|wp-includes|wp-content|wp-content/(plugins|themes|mu-plugins|uploads))$~i', $p ) ) {
				/* translators: %s: path. */
				throw new \InvalidArgumentException( sprintf( __( 'Leaving out %s would switch off most of the check. Name a folder inside it.', 'alastor' ), $p ) );
			}
		}
		return $in;
	}

	public function schema( string $charset, string $prefix ): array {
		return Store::schema( $charset, $prefix );
	}

	public function boot(): void {
		Reference::hosts();
		Restorer::register();
		add_filter( 'alastor_official_copy', [ Restorer::class, 'official' ], 10, 2 );
		add_filter( 'alastor_recheck_finding', [ Checker::class, 'recheck' ], 10, 3 );
		add_action( 'alastor_settings_saved', static function ( $section, $new, $old ): void {
			if ( 'integrity' === $section && ( $new['watch'] ?? [] ) !== ( $old['watch'] ?? [] ) ) {
				Checker::rewatch();
			}
		}, 10, 3 );
		add_action( 'upgrader_process_complete', [ $this, 'updated' ], 20, 2 );
	}

	public function routes( Rest $r ): void {
		( new Routes() )->register( $r );
	}

	public function jobs(): array {
		return [ new CheckJob() ];
	}

	public function cron(): array {
		return [
			'alastor_integrity_check' => [ 'interval' => (string) Settings::get( 'integrity.schedule', 'daily' ), 'at' => (string) Settings::get( 'integrity.schedule_at', '04:00' ), 'callback' => [ $this, 'scheduled' ] ],
			'alastor_integrity_watch' => [ 'interval' => Settings::get( 'integrity.watch_hourly', true ) ? 'hourly' : 'off', 'callback' => [ $this, 'watch' ] ],
		];
	}

	public function scheduled(): void {
		$id = Jobs::dispatch( CheckJob::TYPE, [], 'schedule' );
		if ( is_wp_error( $id ) ) {
			Audit::log( 'integrity.skipped', 'schedule', 'failed', [ 'cause' => $id->get_error_message() ], 'warning' );
		}
	}

	/** Compares the watched files between two full checks. The first full check makes their baseline. */
	public function watch(): void {
		if ( ! Jobs::active( CheckJob::TYPE ) && Jobs::last_completed( CheckJob::TYPE ) ) {
			$mark = Store::untold();
			Checker::now( 'area:watch' );
			Store::tell( $mark );
		}
	}

	/** Notes in the history that WordPress itself installed or updated something. */
	public function updated( $upgrader, $info ): void {
		$info = (array) $info;
		$type = (string) ( $info['type'] ?? '' );
		$keys = match ( $type ) {
			'core'        => [ 'core' ],
			'plugin'      => array_map( static fn( $f ) => 'plugin:' . ( str_contains( (string) $f, '/' ) ? explode( '/', (string) $f )[0] : $f ), (array) ( $info['plugins'] ?? $info['plugin'] ?? [] ) ),
			'theme'       => array_map( static fn( $s ) => 'theme:' . $s, (array) ( $info['themes'] ?? $info['theme'] ?? [] ) ),
			'translation' => [ 'area:languages' ],
			default       => [],
		};
		foreach ( $keys as $key ) {
			$row = Store::by_key( (string) $key );
			if ( $row ) {
				Store::log( $row['id'], 'updated', '', '', '', __( 'Updated or installed again through WordPress.', 'alastor' ) );
			}
		}
	}

	public function overview(): array {
		$last = Jobs::last_completed( CheckJob::TYPE );
		if ( ! $last ) {
			return [
				'state' => [ 'level' => 'unknown', 'text' => __( 'The files were never checked.', 'alastor' ), 'checked_at' => 0 ],
				'next'  => [ [ 'title' => __( 'Check the files', 'alastor' ), 'why' => __( 'It shows which files differ from the official versions and records a baseline of the rest.', 'alastor' ), 'link' => '#/integrity', 'priority' => 2 ] ],
			];
		}
		$n    = Store::counts();
		$bad  = $n['modified'] + $n['missing'] + $n['unexpected'];
		$week = Store::changes_since( time() - WEEK_IN_SECONDS );
		$old  = 'off' !== Settings::get( 'integrity.schedule', 'daily' ) && $last->finished_at < time() - 9 * DAY_IN_SECONDS;
		$next = [];
		if ( $bad ) {
			$next[] = [ 'title' => __( 'Review the changed files', 'alastor' ), 'why' => __( 'Each one is either an edit you know or a change you should undo.', 'alastor' ), 'link' => '#/integrity/files', 'priority' => 2 ];
		}
		if ( ! \Alastor\Core\General::may_ask_wporg() ) {
			$next[] = [ 'title' => __( 'Decide about the comparison with WordPress.org', 'alastor' ), 'why' => __( 'Until you allow it, ALASTOR compares your files only with its own record. A file that was changed before that record then goes unnoticed.', 'alastor' ), 'link' => '#/settings/general', 'priority' => 2 ];
		}
		return [
			'state' => [
				'level'      => $old ? 'unknown' : ( $bad || $n['unreadable'] ? 'attention' : 'ok' ),
				'text'       => match ( true ) {
					$old             => __( 'The last file check is more than nine days old.', 'alastor' ),
					/* translators: %s: number of files. */
					$bad > 0         => sprintf( _n( '%s file differs from what is expected.', '%s files differ from what is expected.', $bad, 'alastor' ), number_format_i18n( $bad ) ),
					$n['unreadable'] > 0 => __( 'Some files could not be read.', 'alastor' ),
					default          => __( 'No checked file differs from its official version or baseline.', 'alastor' ),
				},
				'checked_at' => $last->finished_at,
			],
			'back'  => [ [ 'label' => __( 'File changes in 7 days', 'alastor' ), 'value' => $week, 'detail' => __( 'Compared with official versions or the baseline', 'alastor' ), 'link' => '#/integrity/history' ] ],
			'ahead' => $n['unexpected'] ? [ [ 'label' => __( 'Files that nobody expects', 'alastor' ), 'value' => $n['unexpected'], 'detail' => __( 'Not in the official release or new since the baseline', 'alastor' ), 'link' => '#/integrity/files?state[]=unexpected', 'level' => 'attention' ] ] : [],
			'next'  => $next,
		];
	}

	public function commands(): array {
		return [ 'integrity' => [ $this, 'cli' ] ];
	}

	/** wp alastor integrity [--part=<key>] [--refresh] [--list] [--format=json] [--fail-on=<severity>] */
	public function cli( array $args, array $assoc ): void {
		Cli::fail_on( $assoc );
		$done = true;
		if ( empty( $assoc['list'] ) ) {
			$id = Jobs::dispatch( CheckJob::TYPE, array_filter( [ 'part' => (string) ( $assoc['part'] ?? '' ), 'refresh' => ! empty( $assoc['refresh'] ) ] ), 'cli' );
			if ( is_wp_error( $id ) ) {
				Cli::broken( $id->get_error_message(), $assoc );
			}
			$job = Jobs::run_to_end( $id );
			if ( ! $job || ! str_starts_with( $job->state, 'completed' ) ) {
				Cli::broken( $job && '' !== $job->error ? $job->error : 'The check did not finish.', $assoc );
			}
			$done = 'completed' === $job->state;
			foreach ( $job->warnings as $w ) {
				Cli::note( $w, $assoc );
			}
		}
		$parts = Store::components();
		Cli::table( array_map( static fn( $c ) => [ 'part' => $c['ckey'], 'version' => $c['version'], 'compared with' => 'unavailable' === $c['state'] ? 'not checked' : Texts::compared( $c['origin'] ), 'state' => $c['state'], 'files' => $c['files'], 'differences' => array_sum( array_diff_key( (array) $c['counts'], [ 'minor' => 1, 'unchecked' => 1 ] ) ) ], $parts ), [ 'part', 'version', 'compared with', 'state', 'files', 'differences' ], $assoc );
		if ( isset( $assoc['fail-on'] ) ) {
			$part  = (string) ( $assoc['part'] ?? '' );
			$parts = '' === $part ? $parts : array_filter( $parts, static fn( $c ) => $c['ckey'] === $part );
			$gaps  = array_filter( $parts, static fn( $c ) => in_array( $c['state'], [ 'unavailable', 'unchecked' ], true ) || ! $c['checked_at'] || array_intersect_key( (array) $c['counts'], [ 'unreadable' => 1, 'unchecked' => 1 ] ) );
			$ids   = '' === $part ? [] : array_merge( [ 0 ], ...array_map( [ Store::class, 'finding_ids' ], array_column( $parts, 'id' ) ) );
			Cli::finish( $assoc, $ids === [ 0 ] ? [] : Findings::counts( 'severity', [ 'module' => 'integrity', 'status' => 'open', 'id' => $ids ] ), $done && $parts && ! $gaps );
		}
	}

	public function privacy(): array {
		return [
			[ 'data' => __( 'Paths, hashes, sizes and dates of the files of this site', 'alastor' ), 'purpose' => __( 'To notice changed files', 'alastor' ), 'stored' => __( 'In the database', 'alastor' ), 'retention' => __( 'The history as long as you set, 180 days at first. The last 10 baselines of each part.', 'alastor' ), 'leaves_site' => false ],
			[ 'data' => __( 'Copies of the watched files, for example wp-config.php and .htaccess', 'alastor' ), 'purpose' => __( 'To show what changed in them', 'alastor' ), 'stored' => __( 'Encrypted in the vault', 'alastor' ), 'retention' => __( 'As long as their baseline', 'alastor' ), 'leaves_site' => false ],
			[ 'data' => __( 'Only after you allow it: names and versions of WordPress, plugins and themes, the language and, for a single file, its name. Plugins and themes that WordPress.org does not list are left out once WordPress has looked for updates, and those that name another update address in their header.', 'alastor' ), 'purpose' => __( 'To get official checksums and packages', 'alastor' ), 'stored' => __( 'Not stored elsewhere by ALASTOR', 'alastor' ), 'retention' => __( 'Set by WordPress.org', 'alastor' ), 'leaves_site' => \Alastor\Core\General::may_ask_wporg() ],
		];
	}
}
