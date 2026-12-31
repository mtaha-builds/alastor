<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.

use Alastor\Core\Budget;
use Alastor\Core\Db;
use Alastor\Core\Host;
use Alastor\Core\Jobs;
use Alastor\Core\Paths;
use Alastor\Core\Settings;
use Alastor\Core\VaultCheck;
use Alastor\Detection\Engine;

defined( 'ABSPATH' ) || exit;

/** Figures for the way back: what is newer than a backup, whether there is room, and what was added since. */
final class GoBack {

	private const LIST_MAX = 100;

	/** For the button: the last clean backup, the newest one that can be checked, and a job that is at work. */
	public static function last(): array {
		$last = Clean::last();
		$busy = null;
		foreach ( Jobs::active() as $j ) {
			$busy = str_starts_with( $j->type, 'backup.' ) || ( ! $busy && AutoLook::TYPE === $j->type ) ? $j->to_array() : $busy;
		}
		return [
			'clean'   => $last['clean'] ? Store::visible( $last['clean'] ) : null,
			'check'   => $last['check'] ? Store::visible( $last['check'] ) : null,
			'job'     => $busy,
			'blocked' => Host::core_is_read_only() ? Host::no_backup() : '',
		];
	}

	/**
	 * What is newer than a backup and would be gone from the site after a restore of its database.
	 *
	 * @return array<int,array{key:string,n:int,text:string,items:string[]}>
	 */
	public static function newer( array $row ): array {
		global $wpdb;
		if ( 'files' === $row['what'] ) {
			return [];
		}
		$at    = gmdate( 'Y-m-d H:i:s', $row['created_at'] );
		$out   = [];
		$count = static fn( string $sql ) => (int) $wpdb->get_var( $wpdb->prepare( $sql, $at ) );
		$add   = static function ( string $key, int $n, string $text, array $items = [] ) use ( &$out ): void {
			if ( $n > 0 ) {
				$out[] = [ 'key' => $key, 'n' => $n, 'text' => sprintf( $text, number_format_i18n( $n ) ), 'items' => $items ];
			}
		};

		$hpos = $wpdb->prefix . 'wc_orders';
		$shop = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $hpos ) ) ) === $hpos;
		$n    = max(
			$shop ? $count( "SELECT COUNT(*) FROM $hpos WHERE type = 'shop_order' AND status NOT IN ('trash','auto-draft','wc-checkout-draft') AND date_created_gmt > %s" ) : 0,
			$count( "SELECT COUNT(*) FROM $wpdb->posts WHERE post_type = 'shop_order' AND post_status NOT IN ('trash','auto-draft','wc-checkout-draft') AND post_date_gmt > %s" )
		);
		/* translators: %s: number. */
		$add( 'orders', $n, _n( '%s new order', '%s new orders', $n, 'alastor' ) );

		$n = max(
			$shop ? $count( "SELECT COUNT(*) FROM $hpos WHERE type = 'shop_order' AND status NOT IN ('trash','auto-draft','wc-checkout-draft') AND date_updated_gmt > %s AND date_created_gmt <= '$at'" ) : 0,
			$count( "SELECT COUNT(*) FROM $wpdb->posts WHERE post_type = 'shop_order' AND post_status NOT IN ('trash','auto-draft','wc-checkout-draft') AND post_modified_gmt > %s AND post_date_gmt <= '$at'" )
		);
		/* translators: %s: number. */
		$add( 'orders_changed', $n, _n( '%s order changed since then', '%s orders changed since then', $n, 'alastor' ) );

		$types = array_diff( array_values( get_post_types( [ 'public' => true ] ) ), [ 'attachment' ] );
		$in    = $types ? "'" . implode( "','", array_map( 'esc_sql', $types ) ) . "'" : "''";
		$new   = "FROM $wpdb->posts WHERE post_type IN ($in) AND post_status NOT IN ('trash','auto-draft') AND post_date_gmt > %s";
		$n     = $count( "SELECT COUNT(*) $new" );
		$names = $n ? array_map( static fn( $t ) => '' === trim( (string) $t ) ? __( '(no title)', 'alastor' ) : Db::text( wp_strip_all_tags( (string) $t ), 100 ), (array) $wpdb->get_col( $wpdb->prepare( "SELECT post_title $new ORDER BY post_date_gmt DESC LIMIT 5", $at ) ) ) : []; // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- The placeholder for the date stands in $new.
		/* translators: %s: number. */
		$add( 'posts', $n, _n( '%s new post or page', '%s new posts and pages', $n, 'alastor' ), $names );

		$n = $count( "SELECT COUNT(*) FROM $wpdb->posts WHERE post_type IN ($in) AND post_status NOT IN ('trash','auto-draft') AND post_modified_gmt > %s AND post_date_gmt <= '$at'" );
		/* translators: %s: number. */
		$add( 'edited', $n, _n( '%s post or page changed since then', '%s posts and pages changed since then', $n, 'alastor' ) );

		$n = $count( "SELECT COUNT(*) FROM $wpdb->posts WHERE post_type = 'attachment' AND post_date_gmt > %s" );
		/* translators: %s: number. */
		$add( 'media', $n, _n( '%s new entry in the media library (its file stays on the server)', '%s new entries in the media library (their files stay on the server)', $n, 'alastor' ) );

		$n = $count( "SELECT COUNT(*) FROM $wpdb->comments WHERE comment_approved NOT IN ('spam','trash') AND comment_type NOT IN ('order_note','action_log') AND comment_date_gmt > %s" );
		/* translators: %s: number. */
		$add( 'comments', $n, _n( '%s new comment', '%s new comments', $n, 'alastor' ) );

		$n = $count( "SELECT COUNT(*) FROM $wpdb->users WHERE user_registered > %s" );
		/* translators: %s: number. */
		$add( 'users', $n, _n( '%s new user account', '%s new user accounts', $n, 'alastor' ) );
		return $out;
	}

	/** Room for the safety copy. The same sum as at the start of the copy itself, which checks it again. */
	public static function space( array $tables, int $bytes ): array {
		foreach ( $tables ? ( new Link() )->tables() : [] as $name => $t ) {
			$bytes += in_array( (string) $name, $tables, true ) ? intdiv( $t['bytes'], 2 ) : 0;
		}
		$need = $bytes + max( 20, (int) Settings::get( 'backup.reserve_mb', 200 ) ) * MB_IN_BYTES;
		$free = Store::free();
		return [ 'need' => $need, 'free' => $free, 'enough' => null === $free || $free >= $need ];
	}

	/** Size and room for a schedule, so the owner knows both before choosing one. */
	public static function schedule(): array {
		$size  = 0;
		$basis = '';
		foreach ( Store::all( 100 ) as $r ) {
			if ( Clean::whole( $r ) && $r['size'] ) {
				$size  = $r['size'];
				$basis = 'backup';
				break;
			}
		}
		if ( ! $size ) {
			$budget = new Budget( 2.0 );
			$basis  = 'files';
			foreach ( self::folders() as $dir ) {
				$state = [];
				do {
					$w     = Paths::walk( $dir, $state, $budget, [ 'max' => 2000, 'exclude' => (array) Settings::get( 'backup.exclude', [] ) ] ); // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
					$state = $w['state'];
					foreach ( $w['files'] as $f ) {
						$size += (int) @filesize( $f ); // phpcs:ignore
					}
				} while ( ! $w['done'] && $budget->ok() );
				$basis = $w['done'] ? $basis : 'part'; // Not everything was counted, so it needs at least this much.
			}
			try {
				$size += (int) array_sum( array_column( ( new Link() )->tables(), 'bytes' ) );
			} catch ( \RuntimeException $e ) {
				$basis = 'part';
			}
		}
		$free = Store::free();
		$room = null === $free || ! $size ? null : (int) floor( max( 0, $free - (int) Settings::get( 'backup.reserve_mb', 200 ) * MB_IN_BYTES ) / $size );
		return [
			'schedule' => (string) Settings::get( 'backup.schedule', 'off' ),
			'size'     => $size,
			'basis'    => $basis,
			'free'     => $free,
			'keep'     => (int) Settings::get( 'backup.keep_scheduled', 7 ),
			'room'     => $room,
			'at'       => (string) Settings::get( 'backup.schedule_at', '03:00' ),
			'blocked'  => match ( true ) {
				Host::core_is_read_only()       => Host::no_backup(),
				! Settings::get( 'backup.encrypt' ) && VaultCheck::needs_encryption() => __( 'On this server a backup needs encryption first. Switch it on in the backup settings.', 'alastor' ),
				null !== $room && $room < 1     => __( 'There is not enough free disk space for a backup. Free some space first, or send the backups to your own storage.', 'alastor' ),
				default                         => '',
			},
		];
	}

	/** @return string[] */
	private static function folders(): array {
		return array_values( array_filter( array_map( static fn( $r ) => '' === $r ? Paths::root() : $r, Maker::roots() ), 'is_dir' ) );
	}

	/* ---------- After a restore: files the backup does not know ---------- */

	public static function added_start(): array {
		return [ 'root' => 0, 'walk' => [], 'n' => 0, 'code' => 0, 'list' => [], 'more' => [], 'left' => [], 'big' => 0, 'idle' => 0, 'end' => false ];
	}

	/** A short mark of a name. The names of a large site would need too much memory. */
	private static function mark( string $name ): string {
		return md5( $name, true ); // All of it: half would be short enough to look for a name that fits.
	}

	/** Lists files that are not in the backup. They stay in place, and one of them could be from an attacker. */
	public static function added( Reader $reader, array $a, Budget $budget ): array {
		$known = [];
		foreach ( $reader->entries() as $e ) {
			if ( isset( $e['f'] ) ) {
				$known[ self::mark( $e['f'] ) ] = true;
			}
		}
		if ( ! $budget->ok() ) { // Time or memory was used up before the first file. That may be bad luck, but not again and again.
			if ( ++$a['idle'] > 3 ) {
				throw new \RuntimeException( 'The backup holds more files than this server can compare.' );
			}
			return $a;
		}
		$a['idle'] = 0;
		$roots = self::folders();
		$skip  = array_merge( [ '.maintenance' ], (array) Settings::get( 'backup.exclude', [] ) );
		$max   = (int) Settings::get( 'backup.max_file_mb', 0 ) * MB_IN_BYTES;
		while ( isset( $roots[ $a['root'] ] ) ) {
			$w         = Paths::walk( $roots[ $a['root'] ], $a['walk'], $budget, [ 'exclude' => $skip, 'max' => 2000 ] ); // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
			$a['walk'] = $w['state'];
			foreach ( $w['files'] as $path ) {
				$name = Store::name( $path );
				if ( null === $name || isset( $known[ self::mark( $name ) ] ) ) {
					continue;
				}
				if ( $max && (int) @filesize( $path ) > $max ) { // phpcs:ignore -- larger ones are left out of every backup.
					++$a['big'];
					continue;
				}
				++$a['n'];
				$code       = in_array( Engine::kind( $name ), [ 'php', 'htaccess', 'ini' ], true );
				$a['code'] += $code ? 1 : 0;
				$to         = $code ? 'list' : 'more';
				if ( count( $a[ $to ] ) < self::LIST_MAX ) {
					$a[ $to ][] = [ 'path' => mb_check_encoding( $name, 'UTF-8' ) ? $name : Paths::encode( $name ), 'at' => (int) @filemtime( $path ), 'size' => (int) @filesize( $path ), 'code' => $code ]; // phpcs:ignore
				}
			}
			foreach ( $w['skipped'] as $s ) {
				$name = Paths::rel( $s['path'] );
				if ( 'gone' !== $s['reason'] && '.maintenance' !== $name && count( $a['left'] ) < 20 && ! in_array( $name, $a['left'], true ) ) {
					$a['left'][] = mb_check_encoding( $name, 'UTF-8' ) ? $name : Paths::encode( $name );
				}
			}
			if ( $w['done'] ) {
				$a['walk'] = [];
				++$a['root'];
			}
			if ( ! $budget->ok() ) {
				return $a;
			}
		}
		$a['end'] = true;
		return $a;
	}

	public static function added_result( array $a ): array {
		return [ 'left' => $a['left'], 'big' => $a['big'], 'n' => $a['n'], 'code' => $a['code'], 'items' => array_slice( array_merge( $a['list'], $a['more'] ), 0, self::LIST_MAX ) ];
	}
}
