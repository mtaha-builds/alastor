<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SafeUpdate;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Backup\Api;
use Alastor\Backup\Maker;
use Alastor\Backup\Reader;
use Alastor\Backup\RestoreJob;
use Alastor\Backup\Store as Copies;
use Alastor\Core\Audit;
use Alastor\Core\Budget;
use Alastor\Core\Job;
use Alastor\Core\JobCleanup;
use Alastor\Core\JobHandler;
use Alastor\Core\Jobs;
use Alastor\Core\Paths;
use Alastor\Core\StepResult;
use Alastor\Vulnerability\Watch;

defined( 'ABSPATH' ) || exit;

/**
 * Goes back to the version before an update. The restore of the backups puts the files back; it checks the
 * copy first and undoes its own work when something fails. Then files that only the newer version had are
 * removed. All of them are in a full copy that is made at the start.
 */
final class BackJob implements JobHandler, JobCleanup {

	public const TYPE = 'backup.undo';

	public function type(): string {
		return self::TYPE;
	}

	public function label(): string {
		return __( 'Go back to the version before', 'alastor' );
	}

	public static function scope( array $entry, string $how, ?array $plan = null ): array {
		return [ 'key' => $entry['key'], 'how' => $how, 'plan' => $plan ];
	}

	/** Half of the old files would be worse than a long request, so this takes its time. */
	private const LONG = 1800;

	/** Goes back in this request, because there may be no next one. */
	public static function now( array $entry, string $how, ?array $plan ): void {
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( self::LONG + 60 ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- Stopping in the middle would leave a broken site.
		}
		foreach ( Jobs::active() as $j ) { // Two of them would write the same files, and the site may no longer start the next slice of the other one.
			if ( str_starts_with( $j->type, 'backup.' ) && 'paused' !== $j->state && ! in_array( $j->type, [ UpdateJob::TYPE, self::TYPE ], true ) ) {
				Jobs::run_to_end( $j->id, 240 );
			}
		}
		$id  = Jobs::dispatch( self::TYPE, self::scope( $entry, $how, $plan ), 'auto' );
		$end = is_wp_error( $id ) ? null : Jobs::run_to_end( $id, self::LONG );
		if ( ! $end || ! str_starts_with( $end->state, 'completed' ) ) {
			$e = Records::get( $entry['key'] ) ?? $entry;
			Records::save( [ 'error' => is_wp_error( $id ) ? $id->get_error_message() : (string) $end?->error ] + $e );
			Audit::log( 'component.update_back', $entry['name'], 'failed', [ 'to' => $entry['from'] ], 'critical' );
		}
	}

	public function start( Job $job ): array {
		$e = Records::get( (string) $job->scope['key'] );
		if ( ! $e ) {
			throw new \RuntimeException( 'This update is no longer in the list.' );
		}
		$why = Records::no_way_back( $e );
		if ( '' !== $why ) {
			throw new \RuntimeException( $why );
		}
		$paths = Updater::own( $e['kind'], (array) ( Records::copy( $e )['meta']['paths'] ?? [] ) );
		$scope = $paths ? Api::restore_scope( (int) $e['backup_id'], [ 'what' => 'files', 'paths' => $paths, 'config' => false ] ) : new \WP_Error( 'alastor_backup_empty', 'The copy does not say which part it holds.' );
		if ( is_wp_error( $scope ) ) {
			throw new \RuntimeException( $scope->get_error_message() );
		}
		$here  = array_values( array_filter( $paths, static fn( $p ) => ( $t = Copies::target( $p ) ) && file_exists( $t ) ) );
		$maker = null;
		if ( $here ) {
			/* translators: 1: name, 2: version, 3: version. */
			$note  = sprintf( __( '%1$s %2$s, before going back to %3$s', 'alastor' ), $e['name'], Updater::installed( $e['kind'], $e['file'] ) ?: '?', $e['from'] );
			$maker = Maker::start( [ 'what' => 'files', 'paths' => $here, 'kind' => 'safety', 'note' => $note, 'job_id' => $job->id ] );
		}
		$maker && Copies::update( $maker['id'], [ 'pinned' => 1 ] ); // The restore deletes old safety copies, and this one is needed until the end.
		return [ 'newer' => Updater::installed( $e['kind'], $e['file'] ), 'phase' => $maker ? 'keep' : 'files', 'maker' => $maker, 'kept' => $maker['id'] ?? 0, 'scope' => $scope, 'child' => 0, 'removed' => 0, 'plan' => $job->scope['plan'] ?? null ];
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		$warnings = [];
		match ( $c['phase'] ) {
			'keep'  => $c = $this->keep( $c, $budget, $warnings ),
			'files' => $c = $this->files( $c, $budget, $warnings ),
			'extra' => $c = $this->extra( $c ),
			'look'  => $c = $this->look( $job, $c ),
			default => null,
		};
		$result = 'end' === $c['phase'] ? StepResult::done( $c ) : StepResult::next( $c, (int) ( $c['maker']['files_done'] ?? 0 ), null, match ( $c['phase'] ) {
			'keep'  => __( 'Saving a copy of the version that is there now', 'alastor' ),
			'files' => __( 'Putting the files of the version before back', 'alastor' ),
			'extra' => __( 'Removing files that only the newer version had', 'alastor' ),
			default => __( 'Opening the pages again', 'alastor' ),
		} );
		foreach ( $warnings as $w ) {
			$result->warn( $w );
		}
		return $result;
	}

	private function keep( array $c, Budget $budget, array &$warnings ): array {
		$m          = Maker::step( $c['maker'], $budget );
		$c['maker'] = $m->s;
		$warnings   = $m->warnings;
		if ( 'end' === $m->s['phase'] ) {
			$c['maker'] = [ 'files_done' => $m->s['files_done'] ];
			$c['phase'] = 'files';
		}
		return $c;
	}

	private function files( array $c, Budget $budget, array &$warnings ): array {
		if ( ! $c['child'] ) {
			$id = Jobs::dispatch( 'backup.restore', $c['scope'] + [ 'ticket' => RestoreJob::ticket( $c['scope'] ) ], 'undo' );
			if ( is_wp_error( $id ) ) {
				throw new \RuntimeException( $id->get_error_message() );
			}
			$c['child'] = $id;
			return $c; // Saved first, so that a stopped request does not start a second one.
		}
		$job = Jobs::run( $c['child'], $budget );
		if ( ! $job || in_array( $job->state, [ 'failed', 'cancelled', 'stale' ], true ) ) {
			throw new \RuntimeException( $job && '' !== $job->error ? $job->error : 'The files could not be put back.' );
		}
		if ( str_starts_with( $job->state, 'completed' ) ) {
			$warnings = $job->warnings;
			// It holds only the replaced files. The full copy of the newer version makes it superfluous.
			$part = (int) ( $job->summary['safety_id'] ?? 0 );
			$part && $c['kept'] && Copies::delete( $part );
			$c['phase']  = 'extra';
			$c['put_at'] = time();
		}
		return $c;
	}

	/** Removes what only the newer version had. A file is removed only when exactly this content is in the full copy. */
	private function extra( array $c ): array {
		$kept = $c['kept'] ? Copies::get( $c['kept'] ) : null;
		$c['phase'] = 'look';
		if ( ! $kept || 'ready' !== $kept['state'] ) {
			return $c;
		}
		$old  = [];
		$copy = Reader::of( Copies::get( $c['scope']['backup_id'] ) ?? throw new \RuntimeException( 'The copy is gone.' ) );
		foreach ( $copy->entries() as $e ) {
			$old[ $e['f'] ?? $e['d'] ?? '' ] = true;
		}
		$own  = RestoreJob::own_folder();
		$dirs = [];
		foreach ( Reader::of( $kept )->entries() as $e ) {
			$name = $e['f'] ?? $e['d'] ?? '';
			if ( '' === $name || isset( $old[ $name ] ) || ! RestoreJob::chosen( $name, $c['scope']['paths'] ) || RestoreJob::skip( $name, $own, false ) ) {
				continue;
			}
			$path = Copies::target( $name );
			if ( null === $path || is_link( $path ) ) {
				continue;
			}
			if ( isset( $e['d'] ) ) {
				$dirs[] = $path;
			} elseif ( is_file( $path ) && hash_file( 'sha256', $path ) === $e['h'] ) {
				if ( function_exists( 'opcache_invalidate' ) ) {
					@opcache_invalidate( $path, true ); // phpcs:ignore
				}
				$c['removed'] += @unlink( $path ) ? 1 : 0; // phpcs:ignore
			}
			Jobs::beat();
		}
		usort( $dirs, static fn( $a, $b ) => strlen( $b ) <=> strlen( $a ) );
		foreach ( $dirs as $d ) {
			@rmdir( $d ); // phpcs:ignore -- only when it is empty.
		}
		return $c;
	}

	private function look( Job $job, array $c ): array {
		wp_clean_plugins_cache( false );
		wp_clean_themes_cache( false );
		$e     = Records::get( (string) $job->scope['key'] ) ?? throw new \RuntimeException( 'This update is no longer in the list.' );
		self::unpin( $c );
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( self::LONG + 60 ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- All files of WordPress are read once more, and then the pages are opened.
		}
		$left  = self::differs( Copies::get( (int) $c['scope']['backup_id'] ), $c['scope']['paths'], $c['put_at'] );
		$plan  = $c['plan'] ?? Pages::plan();
		$after = null;
		if ( $e['before'] ) {
			Errors::watch();
			$after = Pages::look( $plan );
			if ( 'broken' === Pages::compare( $e['before'], $after )['state'] ) {
				UpdateJob::later( $after['session'] );
				sleep( 4 );
				$after = Pages::look( $plan );
			}
			UpdateJob::later( $after['session'] );
		}
		$e = Records::undone( $e, $after, (string) $job->scope['how'], $left, $c['newer'] );
		Audit::log( 'component.update_back', $e['name'], $left ? 'partial' : 'success', [ 'from' => $e['to'], 'to' => $e['from'], 'how' => $e['undo']['how'], 'pages' => $e['undo']['compared']['state'] ?? 'unknown' ], 'warning' );
		$c['phase'] = 'end';
		return $c;
	}

	private static function unpin( array $c ): void {
		$c['kept'] && Copies::update( (int) $c['kept'], [ 'pinned' => 0 ] );
	}

	public function finish( Job $job, array $c ): array {
		if ( class_exists( Watch::class ) ) {
			Watch::settle(); // The version before may have a known hole.
		}
		$e = Records::get( (string) $job->scope['key'] );
		return [ 'ok' => 'undone' === ( $e['state'] ?? '' ) && 'same' === ( $e['undo']['compared']['state'] ?? '' ), 'text' => $e ? trim( Records::text( $e ) . ( 'undone' === $e['state'] ? '' : ' ' . $e['error'] ) ) : '', 'key' => $job->scope['key'], 'removed' => $c['removed'], 'safety_id' => $c['kept'] ];
	}

	public function cleanup( Job $job, array $c ): void {
		self::unpin( $c );
		if ( 'keep' === $c['phase'] && isset( $c['maker']['uid'] ) ) {
			Maker::abort( $c['maker'], $job->error ?: __( 'Stopped before it was complete.', 'alastor' ) );
		}
		if ( $c['child'] && Jobs::get( $c['child'] )?->active() ) {
			Jobs::cancel( $c['child'] ); // The restore puts everything back that it has changed.
		}
		$e = Records::get( (string) $job->scope['key'] );
		if ( $e && 'undone' !== $e['state'] && 'keep' !== $c['phase'] ) {
			Records::save( [ 'state' => 'undo_failed', 'error' => $job->error ] + $e );
		}
	}

	/** True when the files of this part are exactly those in the copy. */
	public static function is_same( ?array $row, array $paths, int $since = PHP_INT_MAX ): bool {
		return [] === self::differs( $row, $paths, $since );
	}

	/**
	 * Names of the files that are not as in the copy: changed, missing, or not in it. A file without PHP that was
	 * written after $since does not count, because some parts keep a log or a cache in their own folder.
	 *
	 * @return string[] An empty name stands for a copy that is gone.
	 */
	public static function differs( ?array $row, array $paths, int $since = PHP_INT_MAX ): array {
		if ( ! $row || 'ready' !== $row['state'] ) {
			return [ '' ];
		}
		clearstatcache();
		$own   = RestoreJob::own_folder();
		$count = static fn( string $name ): bool => RestoreJob::chosen( $name, $paths ) && ! RestoreJob::skip( $name, $own, false );
		$later = static fn( string $path ): bool => ! preg_match( '/\.(?:php\d?|phtml|phar|inc)$/i', $path ) && (int) @filemtime( $path ) > $since; // phpcs:ignore
		$old   = [];
		$bad   = [];
		foreach ( Reader::of( $row )->entries() as $e ) {
			if ( ! isset( $e['f'] ) || ! $count( $e['f'] ) ) {
				continue;
			}
			$old[ $e['f'] ] = true;
			$path           = Copies::target( $e['f'] );
			if ( null === $path || ! is_file( $path ) || ( ( filesize( $path ) !== $e['z'] || hash_file( 'sha256', $path ) !== $e['h'] ) && ! $later( $path ) ) ) {
				$bad[] = $e['f'];
			}
			Jobs::beat();
		}
		foreach ( $paths as $p ) {
			$path  = Copies::target( $p );
			$state = [];
			while ( null !== $path && is_dir( $path ) ) {
				$w     = Paths::walk( $path, $state, new Budget( 30 ), [ 'max' => 2000 ] );
				$state = $w['state'];
				foreach ( $w['files'] as $f ) {
					$name = Copies::name( $f ) ?? $f;
					if ( ! isset( $old[ $name ] ) && ! RestoreJob::skip( $name, $own, false ) && ! $later( $f ) ) {
						$bad[] = $name;
					}
				}
				Jobs::beat();
				if ( $w['done'] ) {
					break;
				}
			}
		}
		return $bad;
	}
}
