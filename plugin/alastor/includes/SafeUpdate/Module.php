<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SafeUpdate;

use Alastor\Core\Cli;
use Alastor\Core\Jobs;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/** Updates with fewer surprises: signs before, a copy and a look at the site around it, and a way back. */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'safe_update';
	}

	public function label(): string {
		return __( 'Updates with a way back', 'alastor' );
	}

	/** The check after usual updates is off: it opens pages of the site, and each update takes longer. */
	public function defaults(): array {
		return [ 'check_after' => false, 'keep_days' => 30, 'max_mb' => 2000 ];
	}

	public function sanitize( array $in, array $old ): array {
		$in              = Settings::coerce( $in, $this->defaults() );
		$in['keep_days'] = max( 1, min( 365, $in['keep_days'] ) );
		$in['max_mb']    = max( 50, min( 1048576, $in['max_mb'] ) );
		return $in;
	}

	public function boot(): void {
		Pages::hold_back();
		Errors::start();
		Watcher::hooks();
		add_action( 'init', [ Api::class, 'action' ] );
		add_action( 'alastor_safe_update_tidy', static fn( $session ) => Shop::tidy( (string) $session ) );
		add_action( 'alastor_safe_update_later', static fn( $key ) => Watcher::later( (string) $key ) );
		if ( is_admin() ) {
			Screens::hooks();
			add_action( 'admin_init', [ Watcher::class, 'remember' ] );
		}
	}

	public function jobs(): array {
		return [ new UpdateJob(), new BackJob() ];
	}

	public function cron(): array {
		return [ 'alastor_safe_update_daily' => [ 'interval' => 'daily', 'at' => '03:40', 'callback' => static function (): void {
			Errors::stop();
			Records::close_old();
			Records::prune();
		} ] ];
	}

	public function routes( Rest $r ): void {
		( new Api() )->register( $r );
	}

	public function overview(): array {
		$next = [];
		foreach ( Records::open() as $e ) {
			/* translators: 1: name of a plugin, theme or WordPress, 2: version. */
			$next[] = [ 'title' => sprintf( __( 'Look at the update of %1$s to %2$s', 'alastor' ), $e['name'], $e['to'] ), 'why' => Records::text( $e ), 'link' => '#/vulnerabilities/updates/' . $e['key'], 'priority' => 1 ];
		}
		return $next ? [ 'next' => $next ] : [];
	}

	public function commands(): array {
		return [ 'updates' => [ $this, 'cli' ] ];
	}

	/** wp alastor updates list|run|history|check|undo [<plugin:file>|<key>] [--database] [--yes] [--format=json] */
	public function cli( array $args, array $assoc ): void {
		$do  = $args[0] ?? 'list';
		$id  = (string) ( $args[1] ?? '' );
		$yes = ! empty( $assoc['yes'] );
		if ( 'list' === $do ) {
			Cli::table( array_map( static fn( $u ) => [ 'part' => $u['id'], 'version' => $u['version'], 'update' => $u['update'], 'result' => $u['label'], 'signs' => implode( ' ', array_column( $u['signs'], 'text' ) ), 'closes' => implode( ' ', array_column( $u['holes'], 'id' ) ) ], Signs::waiting( true ) ), [ 'part', 'version', 'update', 'result', 'signs', 'closes' ], $assoc );
			return;
		}
		if ( 'history' === $do ) {
			Cli::table( array_map( static fn( $e ) => [ 'key' => $e['key'], 'date' => gmdate( 'Y-m-d H:i', $e['at'] ), 'part' => $e['name'], 'from' => $e['from'], 'to' => $e['to'], 'state' => $e['state'], 'way back' => $e['can_undo'] ? 'yes' : 'no' ], array_map( [ Records::class, 'shown' ], Records::all() ) ), [ 'key', 'date', 'part', 'from', 'to', 'state', 'way back' ], $assoc );
			return;
		}
		if ( 'check' === $do ) {
			Watcher::busy() && Cli::error( 'An update, a backup or a restore is running. Check again when it has finished.' );
			$e = Watcher::later( $id ) ?? Cli::error( 'Give the key of an update, see "wp alastor updates history".' );
			foreach ( Records::shown( $e )['problems'] as $line ) {
				Cli::line( '- ' . $line );
			}
			'ok' === $e['state'] ? Cli::success( Records::text( $e ) ) : Cli::error( Records::text( $e ) );
			return;
		}
		if ( ! in_array( $do, [ 'run', 'undo' ], true ) ) {
			Cli::error( 'Use: list, run, history, check or undo.' );
		}
		$plan = 'run' === $do ? Api::preview( $id, ! empty( $assoc['database'] ) ) : Api::undo_preview( $id );
		if ( is_wp_error( $plan ) ) {
			Cli::error( $plan->get_error_message() );
		}
		Cli::line( $plan['summary'] );
		foreach ( [ ...$plan['changes'], ...$plan['warnings'] ] as $line ) {
			Cli::line( '- ' . ( is_array( $line ) ? "{$line['label']}: {$line['from']} > {$line['to']}" : $line ) );
		}
		if ( ! $yes ) {
			Cli::error( 'Nothing was changed. Add --yes to go on.' );
		}
		$job = 'run' === $do ? Api::run( $id, ! empty( $assoc['database'] ), 'cli' ) : Api::undo( $id, 'cli', 'cli' );
		if ( is_wp_error( $job ) ) {
			Cli::error( $job->get_error_message() );
		}
		$end = Jobs::run_to_end( $job, DAY_IN_SECONDS );
		foreach ( $end->warnings as $w ) {
			Cli::line( 'Warning: ' . $w );
		}
		if ( ! str_starts_with( $end->state, 'completed' ) || empty( $end->summary['ok'] ) ) {
			$e = Records::get( (string) ( $end->summary['key'] ?? '' ) );
			foreach ( $e ? Records::shown( $e )['problems'] : [] as $line ) {
				Cli::line( '- ' . $line );
			}
			Cli::error( $end->error ?: (string) ( $end->summary['text'] ?? $end->state ) );
		}
		Cli::success( (string) $end->summary['text'] );
	}

	public function privacy(): array {
		return [ [
			'data'        => __( 'Updates that were checked: name, versions, time, who started them, the answers of a few pages, and errors that stopped PHP in the days after', 'alastor' ),
			'purpose'     => __( 'Shows whether an update broke something, and offers a way back', 'alastor' ),
			'stored'      => __( 'Database of this site. The copies lie in the vault folder.', 'alastor' ),
			'retention'   => __( 'The last 30 updates. Copies as long as you set, 30 days at first.', 'alastor' ),
			'leaves_site' => false,
		] ];
	}
}
