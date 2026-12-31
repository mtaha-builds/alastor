<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SafeUpdate;

use Alastor\Backup\Store as Copies;
use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Host;
use Alastor\Core\Jobs;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/** The last updates that were checked or made with a copy: what was found, and whether there is a way back. */
final class Records {

	private const OPTION = 'alastor_safe_updates';
	private const KEEP   = 30;
	private const EMPTY  = [ 'state' => 'updating', 'how' => 'button', 'backup_id' => 0, 'database' => false, 'active' => true, 'before' => null, 'after' => null, 'compared' => null, 'error' => '', 'undo' => null, 'holes' => [], 'finding_id' => 0, 'together' => 1 ];

	/** Newest first. */
	public static function all(): array {
		wp_cache_delete( self::OPTION, 'options' ); // Jobs and pages write it at the same time.
		return array_values( array_filter( (array) get_option( self::OPTION, [] ), 'is_array' ) );
	}

	public static function get( string $key ): ?array {
		foreach ( self::all() as $e ) {
			if ( $e['key'] === $key ) {
				return $e;
			}
		}
		return null;
	}

	public static function save( array $entry ): array {
		$entry += self::EMPTY;
		Db::locked( 'safe_update', static function () use ( $entry ): void {
			$list = array_filter( self::all(), static fn( $e ) => $e['key'] !== $entry['key'] );
			$list = [ $entry, ...$list ];
			usort( $list, static fn( $a, $b ) => $b['at'] <=> $a['at'] );
			update_option( self::OPTION, array_slice( $list, 0, self::KEEP ), false );
		} );
		return $entry;
	}

	public static function key(): string {
		return bin2hex( random_bytes( 6 ) );
	}

	/** The copy of an update when it can be used now. */
	public static function copy( array $e ): ?array {
		$row = $e['backup_id'] ? Copies::get( (int) $e['backup_id'] ) : null;
		return $row && 'ready' === $row['state'] && $row['local'] ? $row : null;
	}

	/** Why going back is not possible, or ''. */
	public static function no_way_back( array $e ): string {
		if ( 'undone' === $e['state'] || ( Updater::installed( $e['kind'], $e['file'] ) === $e['from'] && ! in_array( $e['state'], [ 'interrupted', 'undo_failed' ], true ) ) ) {
			return __( 'The version before is in place already.', 'alastor' );
		}
		if ( 'plugin' === $e['kind'] && plugin_basename( ALASTOR_FILE ) === $e['file'] ) {
			return __( 'ALASTOR cannot replace itself while it is working.', 'alastor' );
		}
		if ( Host::core_is_read_only() ) {
			return Host::no_backup();
		}
		if ( ! $e['backup_id'] ) {
			return __( 'No copy was made before this update.', 'alastor' );
		}
		$row = self::copy( $e );
		if ( ! $row ) {
			return __( 'The copy is no longer on this server. Copies are kept for a limited time.', 'alastor' );
		}
		return Copies::visible( $row )['openable'] ? '' : __( 'The copy is encrypted, and its key is not known here any more. Open it under Backups with its passphrase first.', 'alastor' );
	}

	/** Stores a result, tells the owner about a problem, and closes that message when it is over. */
	public static function settle( array $e, ?array $after ): array {
		$now = self::get( $e['key'] );
		if ( $now && in_array( $now['state'], [ 'undone', 'undo_failed' ], true ) ) {
			return $now; // Somebody went back while the pages were being opened.
		}
		$e            += self::EMPTY;
		$e['after']    = $after;
		$e['compared'] = $after && $e['before'] ? Pages::compare( $e['before'], $after ) : null;
		$e['state']    = match ( $e['compared']['state'] ?? 'unknown' ) {
			'broken' => 'broken',
			'same'   => 'ok',
			default  => 'unknown',
		};
		$e = self::save( self::tell( $e ) );
		self::close_old();
		return $e;
	}

	/** Problems that still matter: the newest entry of a part, and for a broken one while that version is installed. */
	public static function open(): array {
		$seen = [];
		$out  = [];
		$list = self::all();
		usort( $list, static fn( $a, $b ) => ( $b['undo']['at'] ?? $b['at'] ) <=> ( $a['undo']['at'] ?? $a['at'] ) ); // Going back with an older entry is the newest event of a part.
		foreach ( $list as $e ) {
			$part  = $e['kind'] . ':' . $e['file'];
			$first = ! isset( $seen[ $part ] );
			$seen[ $part ] = true;
			if ( $first && in_array( $e['state'], [ 'broken', 'interrupted', 'undo_failed' ], true ) && $e['at'] > time() - 14 * DAY_IN_SECONDS && ( 'broken' !== $e['state'] || Updater::installed( $e['kind'], $e['file'] ) === $e['to'] ) ) {
				$out[] = $e;
			}
		}
		return $out;
	}

	/** Closes the findings of broken updates whose version is no longer installed. */
	public static function close_old(): void {
		$keep = array_column( self::open(), 'finding_id' );
		foreach ( self::all() as $e ) {
			if ( 'broken' !== $e['state'] || ! $e['finding_id'] || in_array( $e['finding_id'], $keep, true ) || Updater::installed( $e['kind'], $e['file'] ) === $e['to'] ) {
				continue;
			}
			$f = Findings::get( (int) $e['finding_id'] );
			if ( $f && ! in_array( $f['status'], [ 'resolved', 'dismissed' ], true ) ) {
				Findings::set_status( (int) $e['finding_id'], 'resolved', __( 'Another version is installed now.', 'alastor' ) );
			}
		}
	}

	private static function tell( array $e ): array {
		if ( 'broken' === $e['state'] ) {
			$texts = array_map( [ Pages::class, 'text' ], $e['compared']['problems'] );
			$hard  = array_filter( $e['compared']['problems'], static fn( $p ) => ! in_array( $p['code'], [ 'methods', 'moved' ], true ) );
			$e['worse']      = array_column( $e['compared']['problems'], 'page' );
			$e['finding_id'] = Findings::upsert( [
				'module'         => 'safe_update',
				'type'           => 'update_broke',
				'rule_id'        => 'AL-UPD-001',
				'rule_version'   => '1',
				/* translators: 1: name of a plugin, theme or WordPress, 2: version. */
				'title'          => sprintf( __( 'Something no longer works since the update of %1$s to %2$s', 'alastor' ), $e['name'], $e['to'] ),
				'severity'       => $hard ? 'critical' : 'high',
				'confidence'     => $e['together'] > 1 ? 'medium' : 'high',
				'method'         => 'behaviour',
				'object_type'    => $e['kind'],
				'object'         => 'core' === $e['kind'] ? 'WordPress' : $e['file'],
				'reason'         => implode( ' ', $texts ) . ( $e['together'] > 1 ? ' ' . self::together() : '' ),
				'evidence'       => [ 'from' => $e['from'], 'to' => $e['to'], 'update' => $e['key'] ],
				'recommendation' => '' === self::no_way_back( $e ) ? __( 'Look at these pages. If they do not work, go back to the version before. You can update again later.', 'alastor' ) : __( 'Look at these pages. There is no copy to go back to, so ask the author of the part for help or use a backup.', 'alastor' ),
				'limitation'     => __( 'Only a few pages were opened, without a login. No order was placed.', 'alastor' ),
				'actions'        => '' === self::no_way_back( $e ) ? [ 'safe_update.undo' ] : [],
			] );
			Audit::log( 'component.update_broke', $e['name'], 'failed', [ 'from' => $e['from'], 'to' => $e['to'], 'problems' => $texts ], 'warning' ); // The finding is what alerts.
		} elseif ( $e['finding_id'] && ( in_array( $e['state'], [ 'ok', 'undone' ], true ) || ( 'unknown' === $e['state'] && ! array_diff( $e['worse'] ?? [ '' ], $e['compared']['checked'] ?? [] ) ) ) ) {
			$f = Findings::get( (int) $e['finding_id'] );
			if ( $f && ! in_array( $f['status'], [ 'resolved', 'dismissed' ], true ) ) {
				Findings::set_status( (int) $e['finding_id'], 'resolved', 'undone' === $e['state'] ? __( 'The version before is in place again.', 'alastor' ) : __( 'The pages answer as before the update.', 'alastor' ) );
			}
		}
		return $e;
	}

	/**
	 * After going back: the result of the same check.
	 *
	 * @param string[] $left  Files that are not as in the copy. Then nobody says that the version before is back.
	 * @param string   $newer The version that was there until now. It can be newer than the one this record is about.
	 */
	public static function undone( array $e, ?array $after, string $how, array $left = [], string $newer = '' ): array {
		$compared   = $after && $e['before'] ? Pages::compare( $e['before'], $after ) : null;
		$names      = array_filter( $left );
		$e['error'] = match ( true ) {
			/* translators: %s: names of files. */
			(bool) $names                 => sprintf( __( 'These files are not as in the copy: %s. Look at them, or go back once more.', 'alastor' ), implode( ', ', array_slice( $names, 0, 5 ) ) . ( count( $names ) > 5 ? ' ...' : '' ) ),
			(bool) $left                  => __( 'The copy is gone, so the files could not be compared with it.', 'alastor' ),
			'undo_failed' === $e['state'] => '', // Of the try before.
			default                       => $e['error'],
		};
		$e['state'] = $left ? 'undo_failed' : 'undone';
		$e['undo']  = [ 'at' => time(), 'how' => $how, 'compared' => $compared, 'error' => '', 'newer' => $newer ];
		return self::save( self::tell( $e ) );
	}

	private static function together(): string {
		return __( 'Several updates were installed at the same time, so any of them can be the cause.', 'alastor' );
	}

	/** True when WordPress must not install this version by itself: the owner went back from it. */
	public static function refused( string $kind, string $file, string $version ): bool {
		$last = null;
		$when = static fn( array $e ): int => (int) ( $e['undo']['at'] ?? $e['at'] );
		foreach ( self::all() as $e ) {
			if ( $e['kind'] === $kind && $e['file'] === $file && in_array( $version, [ $e['to'], $e['undo']['newer'] ?? '' ], true ) && ( ! $last || $when( $e ) > $when( $last ) ) ) {
				$last = $e;
			}
		}
		return in_array( $last['state'] ?? '', [ 'undone', 'undo_failed' ], true );
	}

	/**
	 * Copies that this list promises, and those of updates that are still being installed. The rules for backups
	 * leave them alone. prune() says how long they stay.
	 *
	 * @param array[] $rows All copies.
	 * @return int[]
	 */
	public static function promised( array $rows ): array {
		$since = Watcher::since();
		return [ ...array_map( 'intval', array_column( self::all(), 'backup_id' ) ), ...array_column( array_filter( $rows, static fn( $r ) => $r['created_at'] >= $since ), 'id' ) ];
	}

	/** Deletes copies that are too old or take too much space. The newest one may be larger, but its time ends too. */
	public static function prune(): int {
		$until = time() - (int) Settings::get( 'safe_update.keep_days', 30 ) * DAY_IN_SECONDS;
		$max   = (int) Settings::get( 'safe_update.max_mb', 2000 ) * MB_IN_BYTES;
		$sum   = 0;
		$n     = 0;
		$first = true;
		$using = []; // An undo or a restore reads from these now.
		foreach ( Jobs::active() as $j ) {
			$using[] = (int) ( $j->scope['backup_id'] ?? ( BackJob::TYPE === $j->type ? self::get( (string) $j->scope['key'] )['backup_id'] ?? 0 : 0 ) );
		}
		foreach ( self::all() as $e ) {
			$row = self::copy( $e );
			if ( ! $row || $row['pinned'] || 'update' !== $row['kind'] || in_array( $row['id'], $using, true ) ) {
				continue;
			}
			$sum += $row['size'];
			if ( $row['created_at'] < $until || ( ! $first && $sum > $max ) ) {
				$sum -= $row['size'];
				$n   += true === Copies::delete( $row['id'] ) ? 1 : 0;
			}
			$first = false;
		}
		return $n;
	}

	/** For the browser and the command line. */
	public static function shown( array $e ): array {
		$c    = $e['compared'];
		$why  = self::no_way_back( $e );
		$row  = self::copy( $e );
		$user = ! empty( $e['user'] ) ? get_userdata( (int) $e['user'] ) : null;
		return [
			'key'       => $e['key'],
			'at'        => $e['at'],
			'kind'      => $e['kind'],
			'file'      => $e['file'],
			'name'      => $e['name'],
			'from'      => $e['from'],
			'to'        => $e['to'],
			'installed' => Updater::installed( $e['kind'], $e['file'] ),
			'how'       => $e['how'],
			'by'        => $user ? $user->display_name : '',
			'state'     => $e['state'],
			'text'      => self::text( $e ),
			'error'     => $e['error'],
			'problems'  => array_map( [ Pages::class, 'text' ], $c['problems'] ?? [] ),
			'pages'     => self::pages( $e['before'], $e['after'], $c ),
			'errors'    => in_array( $e['state'], [ 'ok', 'broken', 'unknown', 'waiting', 'undone' ], true ) ? array_slice( Errors::since( $e['at'] ), 0, 10 ) : [],
			'off'       => 'plugin' === $e['kind'] && $e['active'] && ! Updater::is_active( 'plugin', $e['file'] ) ? __( 'This plugin was active before the update and is not active now. You can switch it on again on the Plugins page.', 'alastor' ) : '',
			'together'  => $e['together'] > 1 ? self::together() : '',
			'can_undo'  => '' === $why,
			'why_not'   => $why,
			'copy'      => $row ? [ 'id' => $row['id'], 'size' => $row['size'], 'database' => 'files' !== $row['what'], 'until' => $row['pinned'] ? null : $row['created_at'] + (int) Settings::get( 'safe_update.keep_days', 30 ) * DAY_IN_SECONDS ] : null,
			'undo'      => $e['undo'] ? [ 'at' => $e['undo']['at'], 'how' => $e['undo']['how'], 'error' => $e['undo']['error'], 'state' => $e['undo']['compared']['state'] ?? 'unknown', 'problems' => array_map( [ Pages::class, 'text' ], $e['undo']['compared']['problems'] ?? [] ) ] : null,
			'finding'   => (int) $e['finding_id'],
		];
	}

	/** One row for each page: how it was before and after. */
	private static function pages( ?array $before, ?array $after, ?array $c ): array {
		$out = [];
		foreach ( $c ? Pages::names() : [] as $id => $name ) {
			if ( ! isset( $before['pages'][ $id ] ) && ( 'payment' !== $id || ! isset( $before['pages']['checkout'] ) ) ) {
				continue;
			}
			$bad   = in_array( $id, array_column( $c['problems'], 'page' ), true );
			if ( 'payment' === $id && ! $bad && in_array( 'checkout', array_column( $c['problems'], 'page' ), true ) ) {
				continue; // The checkout itself does not work, so its payment methods say nothing.
			}
			$out[] = [
				'id'     => $id,
				'name'   => $name,
				'result' => $bad ? 'worse' : ( in_array( $id, $c['open'], true ) ? 'open' : ( in_array( $id, $c['already'], true ) ? 'already' : ( in_array( $id, $c['checked'], true ) ? 'same' : 'open' ) ) ),
				'before' => 'payment' === $id ? implode( ', ', $before['methods'] ?? [] ) : (string) ( $before['pages'][ $id ]['s'] ?: '' ),
				'after'  => 'payment' === $id && $bad && null === ( $after['methods'] ?? null ) ? __( 'no answer', 'alastor' ) : ( 'payment' === $id ? implode( ', ', $after['methods'] ?? [] ) : (string) ( ( $after['pages'][ $id ]['s'] ?? 0 ) ?: '' ) ),
			];
		}
		return $out;
	}

	/** What happened, in one or two sentences. */
	public static function text( array $e ): string {
		if ( 'undone' === $e['state'] ) {
			/* translators: 1: name, 2: version. */
			$text = 'auto' === $e['undo']['how'] ? sprintf( __( 'After the update the login or the admin area no longer opened. ALASTOR went back to %1$s %2$s, because nobody could have pressed a button.', 'alastor' ), $e['name'], $e['from'] ) : ( 'interrupted' === $e['undo']['how']
				/* translators: 1: name, 2: version. */
				? sprintf( __( 'The update stopped in the middle, so its files were not complete. ALASTOR put %1$s %2$s back.', 'alastor' ), $e['name'], $e['from'] )
				/* translators: 1: name, 2: version. */
				: sprintf( __( '%1$s %2$s is in place again.', 'alastor' ), $e['name'], $e['from'] ) );
			return $text . ' ' . match ( $e['undo']['compared']['state'] ?? 'unknown' ) {
				'same'   => __( 'The checked pages answer as they did before the update.', 'alastor' ),
				'broken' => __( 'Some pages still differ from before the update, so the cause may be something else.', 'alastor' ),
				default  => '' !== Pages::unseen( $e['undo']['compared'] ?? null )
					/* translators: %s: names of pages. */
					? sprintf( __( 'Not checked: %s. The other pages answer as they did before the update.', 'alastor' ), Pages::unseen( $e['undo']['compared'] ) )
					: __( 'The pages could not be checked.', 'alastor' ),
			};
		}
		return match ( $e['state'] ) {
			'updating'    => __( 'The update is running, or it was stopped before its result was stored.', 'alastor' ),
			'failed'      => __( 'The update was not installed. The version before is still in place.', 'alastor' ),
			'interrupted' => __( 'The update stopped in the middle. Its files may be incomplete.', 'alastor' ),
			'undo_failed' => __( 'Going back did not finish.', 'alastor' ),
			'waiting'     => __( 'Installed. The check of the pages follows in a few minutes.', 'alastor' ),
			'broken'      => __( 'Installed, but something that worked before does not work now.', 'alastor' ),
			'ok'          => __( 'Installed. The checked pages answer as before. Other pages were not opened.', 'alastor' ),
			default       => '' !== Pages::unseen( $e['compared'] )
				/* translators: %s: names of pages. */
				? sprintf( __( 'Installed. Not checked, so look yourself: %s. The other checked pages answer as before.', 'alastor' ), Pages::unseen( $e['compared'] ) )
				: __( 'Installed. The pages could not be checked, so look at your site yourself.', 'alastor' ),
		};
	}
}
