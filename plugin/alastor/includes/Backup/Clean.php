<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Jobs;
use Alastor\Core\Paths;
use Alastor\Detection\Engine;
use Alastor\Persistence\CheckJob as Returns;
use Alastor\Scanner\ScanJob;

defined( 'ABSPATH' ) || exit;

/**
 * Says for each backup whether anything harmful was found in what it holds. Three answers: nothing was found,
 * there were problems, or nobody knows. Whatever is not certain counts as the last one.
 *
 * The facts are kept in the "clean" part of the backup's meta column:
 * files, db, hits, unread (from Look), open (problems at the time of the backup) and later (what a finding that
 * came afterwards says about this backup).
 */
final class Clean {

	/** A scan of the database counts for a backup when both ended within this time. */
	public const NEAR = 26 * HOUR_IN_SECONDS;
	private const MAX = 5000;

	/** What the rules are now; asked once per review. */
	private static ?string $rules = null;

	private static function rules(): string {
		return self::$rules ??= ( new Engine() )->version();
	}

	/** Findings that count here, newest first. The second value is true when there are more than were read. */
	private static function findings(): array {
		$got = Findings::query( [ 'severity' => [ 'critical', 'high' ], 'per_page' => self::MAX, 'orderby' => 'first_seen' ] );
		return [ array_column( $got['items'], null, 'id' ), $got['total'] > self::MAX ];
	}

	/** Problems that are open now, as they are kept with a backup. */
	public static function open_now(): array {
		$got = Findings::query( [ 'severity' => [ 'critical', 'high' ], 'status' => 'open', 'per_page' => 500 ] );
		return [ 'n' => $got['total'], 'items' => array_map( [ self::class, 'short' ], $got['items'] ) ];
	}

	private static function short( array $f ): array {
		return [ 'id' => (int) $f['id'], 'title' => Db::text( (string) $f['title'], 120 ) ];
	}

	/** Adds facts to the meta column without touching the rest of it. */
	public static function save( int $id, array $facts ): void {
		$row = Store::get( $id );
		if ( $row ) {
			Store::update( $id, [ 'meta' => [ 'clean' => $facts + ( $row['meta']['clean'] ?? [] ) ] + $row['meta'] ] );
		}
	}

	/** The scan that read the whole database close enough to a backup. One that started after it says more than one before. */
	public static function db_scan( array $row ): ?array {
		if ( is_multisite() || 'found' === $row['kind'] ) {
			return null; // The scan reads the main site only, and a found backup may be from another site.
		}
		$at    = $row['created_at'];
		$after = null;
		foreach ( Jobs::history( 'scanner.scan', 200 ) as $j ) {
			if ( ! str_starts_with( $j->state, 'completed' ) || array_diff( ScanJob::TABLES, (array) ( $j->summary['tables'] ?? [] ) ) ) {
				continue;
			}
			if ( $j->started_at >= $at ) {
				$after = $j->finished_at - $at <= self::NEAR ? $j : $after; // Newest first, so the one closest to the backup stays.
				continue;
			}
			$best = $after ?? ( $at - $j->finished_at <= self::NEAR ? $j : null );
			return $best ? self::scan( $best ) : null;
		}
		return $after ? self::scan( $after ) : null;
	}

	private static function scan( \Alastor\Core\Job $j ): array {
		global $wpdb;
		$skips = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Db::table( 'scan_skips' ) . ' WHERE scan_id = %d AND path REGEXP %s', $j->id, '^(' . implode( '|', ScanJob::TABLES ) . '): ' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [ 'how' => 'scan', 'at' => $j->finished_at, 'from' => $j->started_at, 'unread' => $skips ];
	}

	/**
	 * Brings the facts of some backups up to date and adds the answer to each row as "clean". What does not fit
	 * into the time stays open, and such a backup counts as not checked.
	 *
	 * @param array[] $rows
	 */
	public static function review( array $rows, float $seconds = 3.0 ): array {
		self::$rules = null;
		$until = microtime( true ) + $seconds;
		[ $all, $more ] = $rows ? self::findings() : [ [], false ];
		foreach ( $rows as $i => $row ) {
			$c = $row['meta']['clean'] ?? null;
			if ( null !== $c && 'ready' === $row['state'] ) {
				$new = $c;
				if ( 'files' !== $row['what'] && empty( $c['db'] ) && ! empty( $c['files'] ) ) {
					$new['db'] = self::db_scan( $row );
				}
				if ( ! empty( $c['files'] ) || ! empty( $c['db'] ) ) {
					[ $new['later'], $open ] = self::later( $row, $new, $all, $until );
					$row['pending']          = $open || $more;
				}
				if ( $new !== $c ) {
					$row = self::keep( $row, $c, $new );
				}
			}
			$rows[ $i ] = $row + [ 'clean' => self::state( $row, $all ) ];
		}
		return $rows;
	}

	/** Saves what was compared. When somebody checked the backup itself meanwhile, that answer counts and stays. */
	private static function keep( array $row, array $old, array $new ): array {
		$now = Store::get( $row['id'] );
		if ( $now && [ $now['meta']['clean']['at'] ?? 0, $now['meta']['clean']['how'] ?? '' ] !== [ $old['at'] ?? 0, $old['how'] ?? '' ] ) {
			return [ 'pending' => true ] + $now;
		}
		self::save( $row['id'], array_intersect_key( $new, [ 'db' => 1, 'later' => 1 ] ) );
		$row['meta']['clean'] = $new;
		return $row;
	}

	/**
	 * What findings from after the backup say about it: "before" (it was there already), "after", or "maybe".
	 *
	 * @return array{0:array,1:bool} The answers by finding, and whether some are still missing.
	 */
	private static function later( array $row, array $c, array $all, float $until ): array {
		$known = $c['later'] ?? [];
		$then  = array_column( $c['open']['items'] ?? [], 'id' );
		$todo  = [];
		foreach ( $all as $f ) {
			$again = 'reopened' === $f['status'] ? (int) $f['status_at'] : 0;
			$over  = 'resolved' === $f['status'] && $f['resolved_at'] <= $row['created_at'];
			if ( 'dismissed' === $f['status'] || $over || in_array( $f['id'], $then, true ) || in_array( $f['method'], [ 'vulnerability', 'configuration', 'behaviour' ], true ) ) {
				continue;
			}
			$sha = 'file' === $f['object_type'] ? self::content_of( $f ) : '';
			$key = $f['id'] . '.' . substr( md5( $sha . '|' . $again ), 0, 8 );
			if ( 'maybe' === ( $known[ $key ][0] ?? 'maybe' ) ) {
				$seen         = max( (int) $f['first_seen'], $again );
				$todo[ $key ] = [ $f, $sha, $seen ];
			}
		}
		if ( ! $todo ) {
			return [ $known, false ];
		}
		$index = null;
		foreach ( $todo as $key => [ $f, $sha, $seen ] ) {
			$say = 'maybe';
			if ( 'file' === $f['object_type'] ) {
				if ( 'db' === $row['what'] ) {
					$say = 'after';
				} else {
					$index ??= self::hashes( $row, array_map( static fn( $t ) => $t[0]['object'], $todo ), $until, array_flip( array_filter( array_column( $todo, 1 ) ) ) );
					if ( null === $index ) {
						return [ $known, true ];
					}
					$had = $index[ $f['object'] ] ?? '';
					$say = '' === $had || ( '' !== $sha && 'folder' !== $had && $had !== $sha ) ? 'after' : ( $had === $sha ? 'before' : 'maybe' );
					// The same content under another name, or an older version that only older rules have read.
					if ( 'after' === $say && ( isset( $index[ 'sha:' . $sha ] ) || ( '' !== $had && ( $c['engine'] ?? '' ) !== self::rules() ) ) ) {
						$say = 'maybe';
					}
				}
			} elseif ( 'files' === $row['what'] ) {
				$say = 'after';
			} elseif ( 'user' === $f['object_type'] ) {
				$user = get_user_by( 'login', (string) $f['object'] );
				if ( ! $user && preg_match( '/^(?:user:)?(\d+)$/', (string) $f['object'], $m ) ) {
					$user = get_user_by( 'id', (int) $m[1] );
				}
				$say  = $user && strtotime( $user->user_registered . ' UTC' ) > $row['created_at'] ? 'after' : 'maybe';
			} elseif ( self::looked_between( $f['module'], $row['created_at'], $seen ) ) {
				$say = 'after';
			}
			// Somebody had the backup itself read after this was found, and it holds nothing of the kind.
			// That was done with the rules of the malware scan, so it says nothing about what other checks report.
			if ( 'maybe' === $say && 'scanner' === $f['module'] && 'inside' === ( $c['how'] ?? '' ) && $seen <= $c['at'] ) {
				$say = 'after';
			}
			$known[ $key ] = [ $say, $f['id'], Db::text( (string) $f['title'], 120 ) ];
		}
		return [ $known, false ];
	}

	/** Hash of the content a finding is about; empty when it is not known. */
	private static function content_of( array $f ): string {
		$sha = (string) ( $f['evidence']['sha256'] ?? '' );
		if ( preg_match( '/^[a-f0-9]{64}$/', $sha ) ) {
			return $sha;
		}
		$path = 'resolved' === $f['status'] ? null : Paths::safe( (string) $f['object'] );
		return null !== $path && is_file( $path ) && is_readable( $path ) && filesize( $path ) < 50 * MB_IN_BYTES ? (string) hash_file( 'sha256', $path ) : '';
	}

	/** Did a complete check of the same kind, with the rules of today, start after the backup and end before the finding? Then the finding is newer than the backup. */
	private static function looked_between( string $module, int $from, int $to ): bool {
		$type = [ 'scanner' => 'scanner.scan', 'persistence' => 'persistence.check' ][ $module ] ?? '';
		foreach ( '' === $type ? [] : Jobs::history( $type, 200 ) as $j ) {
			if ( $j->started_at >= $from && $j->finished_at && $j->finished_at < $to && str_starts_with( $j->state, 'completed' ) && self::complete( $j ) ) {
				return true;
			}
		}
		return false;
	}

	/** Did this check look everywhere, and with the rules of today? */
	private static function complete( \Alastor\Core\Job $j ): bool {
		static $unread = []; // What a finished scan left out does not change, and this is asked for every finding and every backup.
		$s = $j->summary;
		if ( ScanJob::TYPE === $j->type ) {
			return ( $s['engine'] ?? '' ) === self::rules() && ! array_diff( ScanJob::TABLES, (array) ( $s['tables'] ?? [] ) ) && ! ( $unread[ $j->id ] ??= self::scan( $j )['unread'] );
		}
		return empty( $j->scope['quick'] ) && empty( $j->scope['surfaces'] ) && 0 === ( $s['incomplete'] ?? 1 ) && class_exists( Returns::class ) && ( $s['engine'] ?? '' ) === Returns::version();
	}

	/** Hashes of some files in a backup, "folder" for a folder. With $shas also "sha:<hash>" for each of these contents under any name. Null when it could not be read, or not in time. */
	private static function hashes( array $row, array $paths, float $until, array $shas = [] ): ?array {
		if ( ! $row['local'] ) {
			return null;
		}
		$want = array_combine( $paths, $paths );
		$conf = null === Paths::config() ? '' : Paths::rel( Paths::config() );
		if ( isset( $want[ $conf ] ) ) {
			$want['wp-config.php'] = $conf; // It keeps this name in a backup, also when it lies one folder above.
		}
		$out = [];
		try {
			foreach ( Reader::of( $row )->entries() as $e ) {
				$name = $e['f'] ?? $e['d'] ?? '';
				if ( isset( $want[ $name ] ) ) {
					$out[ $want[ $name ] ] = $e['h'] ?? 'folder';
				}
				if ( ! empty( $e['z'] ) && isset( $shas[ $e['h'] ?? '' ] ) ) {
					$out[ 'sha:' . $e['h'] ] = '1';
				}
				if ( microtime( true ) > $until ) {
					return null;
				}
			}
		} catch ( \RuntimeException $e ) {
			return null;
		}
		return $out;
	}

	/**
	 * The answer for one backup.
	 *
	 * @param array $all Findings by id. Those the owner dismissed do not count against a backup.
	 * @return array{level:string,at:?int,how:string,text:string,reasons:string[],unread:int,can:bool}|null
	 */
	public static function state( array $row, array $all ): ?array {
		if ( 'ready' !== $row['state'] ) {
			return null;
		}
		$c    = $row['meta']['clean'] ?? [];
		$gone = static fn( int $id ) => 'dismissed' === ( $all[ $id ]['status'] ?? '' );
		$db   = 'files' !== $row['what'];
		$fs   = 'db' !== $row['what'];
		$out  = [ 'level' => 'unknown', 'at' => $c['at'] ?? null, 'how' => $c['how'] ?? '', 'text' => '', 'reasons' => [], 'unread' => (int) ( $c['unread']['n'] ?? 0 ) + (int) ( $c['db']['unread'] ?? 0 ), 'can' => (bool) $row['local'], 'settled' => false, 'hold' => false, 'near' => false ];

		// 1. What speaks against it.
		$bad = [];
		foreach ( $c['hits'] ?? [] as $h ) {
			$id = $h['id'] ?? 0;
			if ( ! ( $id && $gone( $id ) ) ) {
				/* translators: 1: what was found, 2: file or place. */
				$bad[] = sprintf( __( '%1$s in %2$s', 'alastor' ), $h['title'], $h['object'] );
			}
		}
		$open = isset( $c['open'] ) ? $c['open'] : self::open_then( $row, $all );
		$left = array_filter( $open['items'], static fn( $o ) => ! $gone( $o['id'] ) );
		foreach ( $left as $o ) {
			/* translators: %s: title of a finding. */
			$bad[] = sprintf( __( 'Open when the backup was made: %s', 'alastor' ), $o['title'] );
		}
		$late  = false; // Is there a finding that is newer than the last look into the backup?
		$maybe = [];
		foreach ( $c['later'] ?? [] as [ $say, $id, $title ] ) {
			if ( 'before' === $say && ! $gone( $id ) ) {
				/* translators: %s: title of a finding. */
				$bad[] = sprintf( __( 'Found later, but it is in this backup too: %s', 'alastor' ), $title );
			} elseif ( 'maybe' === $say && ! $gone( $id ) ) {
				/* translators: %s: title of a finding. */
				$maybe[] = sprintf( __( 'Found later, and it may be older than this backup: %s', 'alastor' ), $title );
				$late    = $late || max( (int) ( $all[ $id ]['first_seen'] ?? 0 ), 'reopened' === ( $all[ $id ]['status'] ?? '' ) ? (int) $all[ $id ]['status_at'] : 0 ) > ( $c['at'] ?? 0 );
			}
		}
		if ( $bad ) {
			$out['level']   = 'problems';
			$out['text']    = __( 'Something was found that needs a look. Going back to this backup may bring it back.', 'alastor' );
			$out['reasons'] = self::cut( $bad );
			return $out;
		}

		// 2. What is not known.
		$no = $maybe;
		if ( '' !== $row['verify_error'] || '' !== $row['test_error'] ) {
			array_unshift( $no, __( 'The last check of its files failed.', 'alastor' ) );
		}
		if ( ! $c || ( $fs && empty( $c['files'] ) ) ) {
			$no[] = __( 'Nobody has looked for harmful code in it yet.', 'alastor' );
		} elseif ( ! empty( $c['unread']['code'] ) ) {
			/* translators: %s: number of files. */
			$no[] = sprintf( _n( '%s file or text in it could not be read completely.', '%s files or texts in it could not be read completely.', $c['unread']['code'], 'alastor' ), number_format_i18n( $c['unread']['code'] ) ) . ( empty( $c['unread']['names'] ) ? '' : ' (' . implode( ', ', $c['unread']['names'] ) . ')' );
		}
		if ( $db && $c && empty( $c['db'] ) && ( ! $fs || ! empty( $c['files'] ) ) ) {
			$no[] = 'inside' === ( $c['how'] ?? '' ) ? __( 'Its database was not checked.', 'alastor' ) : __( 'Its database was not checked: no complete scan ran within a day of the backup.', 'alastor' );
		}
		$hold = $no === $maybe; // Nothing speaks against it but what is still open.
		if ( $db && ! empty( $c['db'] ) && 'inside' !== ( $c['db']['how'] ?? $c['how'] ?? '' ) ) {
			$no[] = __( 'The database in the backup itself was not read, only the one of the site at that time.', 'alastor' );
		}
		if ( ! empty( $row['pending'] ) ) {
			$no[] = __( 'Newer findings still have to be compared with it.', 'alastor' );
		}
		if ( $no ) {
			$out['hold']    = $hold;
			$out['near']    = $hold && ! $maybe && empty( $row['pending'] );
			$out['settled'] = 'inside' === ( $c['how'] ?? '' ) && ( $c['engine'] ?? '' ) === self::rules() && ! $late && empty( $row['pending'] );
			$out['text']    = __( 'It is not known whether this backup holds harmful code.', 'alastor' );
			$out['reasons'] = self::cut( $no );
			return $out;
		}

		// 3. Nothing was found.
		$out['level'] = 'clean';
		$day          = static fn( int $at ) => wp_date( 'Y-m-d H:i', $at );
		if ( 'inside' === $c['how'] ) {
			$out['text'] = ! $db
				/* translators: %s: date and time. */
				? sprintf( __( 'The files in this backup were read on %s.', 'alastor' ), $day( $c['at'] ) )
				/* translators: %s: date and time. */
				: sprintf( $fs ? __( 'The files and the database in this backup were read on %s.', 'alastor' ) : __( 'The database in this backup was read on %s.', 'alastor' ), $day( $c['at'] ) );
		} else {
			$texts = [];
			if ( $fs ) {
				$texts[] = __( 'Its files are the same as those the malware scan has read, or they were read when the backup was made.', 'alastor' );
			}
			if ( $db ) {
				/* translators: %s: date and time. */
				$texts[] = sprintf( __( 'The database was scanned on %s.', 'alastor' ), $day( $c['db']['at'] ) );
			}
			$out['text'] = implode( ' ', $texts );
		}
		if ( $db ) {
			$out['reasons'][] = __( 'User accounts were not checked. Look at the list of administrators after you go back.', 'alastor' );
		}
		if ( ( $c['engine'] ?? '' ) !== self::rules() ) {
			$out['reasons'][] = __( 'It was checked with older rules. Check it again to use the current ones.', 'alastor' );
		}
		if ( $out['unread'] ) {
			/* translators: %s: number. */
			$out['reasons'][] = sprintf( _n( '%s very large file or text was not read.', '%s very large files or texts were not read.', $out['unread'], 'alastor' ), number_format_i18n( $out['unread'] ) );
		}
		return $out;
	}

	/** Problems that were open when a backup was made: kept with it, or taken from the times of the findings. */
	public static function open_at( array $row ): array {
		return $row['meta']['clean']['open'] ?? self::open_then( $row, self::findings()[0] );
	}

	/** For a backup from before this was kept: findings that were open at that time, as far as the list still knows. */
	private static function open_then( array $row, array $all ): array {
		$at    = $row['created_at'];
		$items = [];
		foreach ( 'found' === $row['kind'] ? [] : $all as $f ) {
			$newer = 'reopened' === $f['status'] && $f['status_at'] > $at;
			if ( $f['first_seen'] <= $at && ! $newer && ( in_array( $f['status'], Findings::OPEN, true ) || ( 'resolved' === $f['status'] && $f['resolved_at'] > $at ) ) ) {
				$items[] = self::short( $f );
			}
		}
		return [ 'n' => count( $items ), 'items' => $items ];
	}

	private static function cut( array $list ): array {
		$list = array_values( array_unique( $list ) );
		$more = count( $list ) - 8;
		if ( $more > 0 ) {
			$list = array_slice( $list, 0, 8 );
			/* translators: %s: number. */
			$list[] = sprintf( __( 'and %s more', 'alastor' ), number_format_i18n( $more ) );
		}
		return $list;
	}

	/** Was it made on this site? One that was found and names no address may be from anywhere. */
	private static function from_here( array $r ): bool {
		$plain = static fn( string $url ) => untrailingslashit( (string) preg_replace( '~^https?://~i', '', $url ) );
		$site  = (string) ( $r['meta']['site'] ?? '' );
		return '' === $site ? 'found' !== $r['kind'] : $plain( $site ) === $plain( home_url() );
	}

	/**
	 * Backups the rules for old ones leave alone: the last clean one, and until one is known to be clean also
	 * those that are still open. Nothing speaks against them, and one of them may be the way back.
	 *
	 * @param array[] $rows Newest first.
	 * @return int[]
	 */
	public static function worth_keeping( array $rows, float $seconds = 1.0 ): array {
		$out  = [];
		$near = false;
		foreach ( self::review( array_values( array_filter( $rows, [ self::class, 'whole' ] ) ), $seconds ) as $r ) {
			if ( 'clean' === $r['clean']['level'] ) {
				$out[] = $r['id'];
				break;
			}
			if ( ! $near && $r['clean']['hold'] && count( $out ) < 30 ) {
				$out[] = $r['id'];
				$near  = $r['clean']['near'];
			}
		}
		return $out;
	}

	/** A backup that can bring the whole site back. Copies made before an update or a restore, or of chosen tables, hold only a part, also when they were found again. One of another site never counts. */
	public static function whole( array $r ): bool {
		return 'ready' === $r['state'] && 'both' === $r['what'] && empty( $r['meta']['paths'] ) && in_array( $r['kind'], [ 'manual', 'scheduled', 'found' ], true ) && empty( $r['meta']['part'] ) && self::from_here( $r );
	}

	/**
	 * The last backup of the whole site in which nothing harmful was found, and the newest one that could still be checked.
	 *
	 * @return array{clean:?array,check:?array}
	 */
	public static function last( ?array $rows = null, float $seconds = 3.0 ): array {
		$out = [ 'clean' => null, 'check' => null ];
		foreach ( self::review( array_values( array_filter( $rows ?? Store::all( 200 ), [ self::class, 'whole' ] ) ), $seconds ) as $r ) {
			if ( 'clean' === $r['clean']['level'] ) {
				$out['clean'] = $r;
				break;
			}
			if ( 'unknown' === $r['clean']['level'] && ! $r['clean']['settled'] && '' === $r['verify_error'] ) {
				$out['check'] ??= $r;
			}
		}
		return $out;
	}
}
