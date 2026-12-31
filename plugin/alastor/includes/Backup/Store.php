<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Paths;
use Alastor\Core\Settings;
use Alastor\Core\Vault;

defined( 'ABSPATH' ) || exit;

/**
 * The list of backups, their folders, and how long they are kept.
 */
final class Store {

	public static function table(): string {
		return Db::table( 'backups' );
	}

	/** Folder of all backups inside the vault, or null when it cannot be created. */
	public static function base(): ?string {
		$vault = Vault::dir();
		if ( null === $vault ) {
			return null;
		}
		$dir = $vault . '/backups';
		if ( ! is_dir( $dir ) && ! @mkdir( $dir, 0700, true ) ) { // phpcs:ignore
			return null;
		}
		return $dir;
	}

	public static function valid_uid( string $uid ): bool {
		return (bool) preg_match( '/^alastor-\d{8}-\d{6}-[a-f0-9]{8}$/', $uid );
	}

	public static function dir( string $uid ): string {
		$base = self::base();
		if ( null === $base || ! self::valid_uid( $uid ) ) {
			throw new \RuntimeException( 'The backup folder is not available. Check the permissions of the vault folder.' );
		}
		return "$base/$uid";
	}

	public static function insert( array $data ): int {
		global $wpdb;
		if ( ! $wpdb->insert( self::table(), $data + [ 'created_at' => time(), 'created_by' => get_current_user_id(), 'meta' => '{}' ] ) ) {
			throw new \RuntimeException( 'The backup could not be added to the list: ' . $wpdb->last_error );
		}
		return (int) $wpdb->insert_id;
	}

	public static function update( int $id, array $data ): void {
		global $wpdb;
		if ( isset( $data['meta'] ) && is_array( $data['meta'] ) ) {
			$data['meta'] = Db::encode( $data['meta'] );
		}
		if ( false === $wpdb->update( self::table(), $data, [ 'id' => $id ] ) ) {
			throw new \RuntimeException( 'The backup list could not be saved: ' . $wpdb->last_error );
		}
	}

	public static function get( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . self::table() . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::shape( $row ) : null;
	}

	public static function by_uid( string $uid ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . self::table() . ' WHERE uid = %s', $uid ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::shape( $row ) : null;
	}

	/** Newest first. @return array[] */
	public static function all( int $limit = 500 ): array {
		global $wpdb;
		return array_map( [ self::class, 'shape' ], (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . self::table() . ' ORDER BY created_at DESC, id DESC LIMIT %d', $limit ), ARRAY_A ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/**
	 * The backup that can bring the whole site back. One whose files were checked counts more than a newer one
	 * nobody checked. Copies made before an update or a restore hold only a part and do not count.
	 *
	 * @return array{at:int,verified:bool,label:string}|null
	 */
	public static function newest_full(): ?array {
		$last = null;
		foreach ( self::all( 50 ) as $b ) {
			if ( 'ready' !== $b['state'] || ! in_array( $b['kind'], [ 'manual', 'scheduled' ], true ) || 'both' !== $b['what'] || ! empty( $b['meta']['paths'] ) ) {
				continue;
			}
			$found = [ 'at' => $b['created_at'], 'verified' => $b['verified_at'] > 0, 'label' => (string) $b['note'] ];
			if ( $found['verified'] ) {
				return $found;
			}
			$last ??= $found;
		}
		return $last;
	}

	/**
	 * The newest backup somebody made of one part only. It does not count as a backup of the site, but it is there.
	 *
	 * @return array{at:int,verified:bool,what:string}|null
	 */
	public static function newest_part(): ?array {
		foreach ( self::all( 50 ) as $b ) {
			$some = ! empty( $b['meta']['paths'] );
			if ( 'ready' === $b['state'] && in_array( $b['kind'], [ 'manual', 'scheduled' ], true ) && ( $some || 'both' !== $b['what'] ) ) {
				return [ 'at' => $b['created_at'], 'verified' => $b['verified_at'] > 0, 'what' => $some ? 'some' : $b['what'] ];
			}
		}
		return null;
	}

	private static function shape( array $r ): array {
		foreach ( [ 'id', 'job_id', 'created_at', 'created_by', 'finished_at', 'size', 'files', 'tables_n', 'rows_n', 'encrypted', 'verified_at', 'tested_at', 'remote_at', 'remote_ok_at', 'local', 'pinned' ] as $k ) {
			$r[ $k ] = (int) $r[ $k ];
		}
		$r['meta'] = Db::decode( $r['meta'] ) ?? [];
		return $r;
	}

	/** What the browser may see. */
	public static function visible( array $r ): array {
		$user = $r['created_by'] ? get_userdata( $r['created_by'] ) : null;
		$m    = $r['meta'];
		return [
			'id'           => $r['id'],
			'uid'          => $r['uid'],
			'kind'         => $r['kind'],
			'state'        => $r['state'],
			'what'         => $r['what'],
			'note'         => $r['note'],
			'job_id'       => $r['job_id'],
			'created_at'   => $r['created_at'],
			'created_by'   => $user ? $user->display_name : '',
			'finished_at'  => $r['finished_at'] ?: null,
			'size'         => $r['size'],
			'files'        => $r['files'],
			'tables'       => $r['tables_n'],
			'rows'         => $r['rows_n'],
			'encrypted'    => (bool) $r['encrypted'],
			'openable'     => ! $r['encrypted'] || null !== Sealer::kept( $r['data_key'] ),
			'verified_at'  => $r['verified_at'] ?: null,
			'verify_error' => $r['verify_error'],
			'tested_at'    => $r['tested_at'] ?: null,
			'test_error'   => $r['test_error'],
			'local'        => (bool) $r['local'],
			'remote'       => $r['remote'],
			'remote_at'    => $r['remote_at'] ?: null,
			'remote_ok_at' => $r['remote_ok_at'] ?: null,
			'remote_error' => $r['remote_error'],
			'pinned'       => (bool) $r['pinned'],
			'site'         => $m['site'] ?? '',
			'wp'           => $m['wp'] ?? '',
			'prefix'       => $m['prefix'] ?? '',
			'paths'        => $m['paths'] ?? [],
			'consistent'   => $m['consistent'] ?? null,
			'clean'        => AutoLook::note( $r ),
			'checking'     => AutoLook::checking( $r['id'] ),
			'whole'        => Clean::whole( $r ),
			'skipped'      => (object) ( $m['skipped'] ?? [] ),
			'parts'        => array_map( static fn( $p ) => [ 'file' => $p['file'], 'size' => $p['size'], 'sha256' => $p['sha256'] ], $m['parts'] ?? [] ),
		];
	}

	/** Removes the files here and, when there is a copy in the storage, there too. */
	public static function delete( int $id, bool $remote = true ): bool|\WP_Error {
		$row = self::get( $id );
		if ( ! $row ) {
			return new \WP_Error( 'alastor_not_found', __( 'This backup no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		if ( $remote && '' !== $row['remote'] ) {
			try {
				$target = Targets::current();
				if ( ! $target || $target->id() !== $row['remote'] ) {
					return new \WP_Error( 'alastor_backup_remote', __( 'The copy is in a storage that is no longer set up here. Set it up again, or remove only the entry on this site.', 'alastor' ), [ 'status' => 409 ] );
				}
				$names = array_column( $row['meta']['parts'] ?? [], 'file' );
				foreach ( array_merge( [ 'manifest.json' ], $names, isset( $row['meta']['index'] ) ? [ $row['meta']['index']['file'] ] : [] ) as $name ) {
					$target->delete( $row['uid'] . '/' . $name );
				}
				$target->remove_folder( $row['uid'] );
			} catch ( \Throwable $e ) {
				return new \WP_Error( 'alastor_backup_remote', $e->getMessage(), [ 'status' => 502 ] );
			}
		}
		self::remove_local( $row['uid'] );
		global $wpdb;
		$wpdb->delete( self::table(), [ 'id' => $id ] );
		Audit::log( 'backup.deleted', $row['uid'], 'success', [ 'kind' => $row['kind'], 'remote' => $row['remote'] ], 'notice' );
		return true;
	}

	/** Deletes the folder of one backup. Only files that ALASTOR itself names are touched. */
	public static function remove_local( string $uid ): void {
		$dir = self::dir( $uid );
		foreach ( is_dir( $dir ) ? (array) scandir( $dir ) : [] as $name ) {
			if ( is_file( "$dir/$name" ) && preg_match( '/^(files-\d+\.tar\.gz|database-\d+\.sql\.gz|index\.jsonl\.gz)(\.albk)?(\.part)?$|^manifest\.json(\.part)?$|\.work$/', (string) $name ) ) {
				unlink( "$dir/$name" );
			}
		}
		if ( is_dir( $dir ) ) {
			@rmdir( $dir ); // phpcs:ignore
		}
	}

	/** Applies the retention rules. Pinned and manual backups are never removed, and neither is the newest verified one or the last one in which nothing harmful was found. */
	public static function prune(): int {
		$removed = 0;
		$seen    = [];
		$newest  = 0;
		$limits  = [
			'scheduled' => (int) Settings::get( 'backup.keep_scheduled', 7 ),
			'update'    => (int) Settings::get( 'backup.keep_update', 5 ),
			'safety'    => (int) Settings::get( 'backup.keep_safety', 3 ),
		];
		$days = (int) Settings::get( 'backup.keep_days', 0 );
		$all  = self::all( 5000 );
		$good = Clean::worth_keeping( $all );
		foreach ( $all as $r ) {
			if ( 'ready' === $r['state'] && $r['verified_at'] && 'scheduled' === $r['kind'] ) {
				$newest = $r['id'];
				break;
			}
		}
		foreach ( $all as $r ) {
			if ( 'failed' === $r['state'] ) {
				if ( $r['created_at'] < time() - 2 * DAY_IN_SECONDS && true === self::delete( $r['id'], false ) ) {
					++$removed;
				}
				continue;
			}
			if ( 'ready' !== $r['state'] || $r['pinned'] || ! isset( $limits[ $r['kind'] ] ) || $r['id'] === $newest || in_array( $r['id'], $good, true ) ) {
				continue;
			}
			if ( 'update' === $r['kind'] && class_exists( \Alastor\SafeUpdate\Records::class ) && in_array( $r['id'], $promised ??= \Alastor\SafeUpdate\Records::promised( $all ), true ) ) {
				continue; // The list of updates says until when it is kept.
			}
			$n   = $seen[ $r['kind'] ] = ( $seen[ $r['kind'] ] ?? 0 ) + 1;
			$old = $days > 0 && $r['created_at'] < time() - $days * DAY_IN_SECONDS;
			if ( ( $n > $limits[ $r['kind'] ] || $old ) && true === self::delete( $r['id'] ) ) {
				++$removed;
			}
		}
		return $removed;
	}

	/** Bytes used by all backups on this server. */
	public static function used(): int {
		$sum = 0;
		foreach ( glob( ( self::base() ?? '|' ) . '/*/*' ) ?: [] as $f ) {
			$sum += (int) @filesize( $f ); // phpcs:ignore
		}
		return $sum;
	}

	public static function free(): ?int {
		$base = self::base();
		$free = null !== $base && function_exists( 'disk_free_space' ) ? @disk_free_space( $base ) : false; // phpcs:ignore
		return false === $free ? null : (int) $free;
	}

	/* ---------- Paths as they are named in a backup ---------- */

	/** Real path for a name from a backup; null when it would leave the site. */
	public static function target( string $rel ): ?string {
		if ( '' === $rel || str_contains( $rel, "\0" ) || str_contains( $rel, '\\' ) || preg_match( '~^/|^[A-Za-z]:|(^|/)\.\.?(/|$)~', $rel ) ) {
			return null;
		}
		if ( 'wp-config.php' === $rel && null !== Paths::config() ) {
			return Paths::config();
		}
		return Paths::safe_new( Paths::abs( $rel ) );
	}

	/** Name of a file in a backup, or null when it is not below WordPress or its content folder. */
	public static function name( string $path ): ?string {
		if ( null !== Paths::config() && 0 === strcasecmp( $path, Paths::config() ) ) {
			return 'wp-config.php';
		}
		$rel = Paths::rel( $path );
		return preg_match( '~^/|^[A-Za-z]:~', $rel ) ? null : $rel;
	}
}
