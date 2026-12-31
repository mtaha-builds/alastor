<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Audit;
use Alastor\Core\Cron;
use Alastor\Core\Db;
use Alastor\Core\Host;
use Alastor\Core\Jobs;
use Alastor\Core\Redact;
use Alastor\Core\Rest;
use Alastor\Core\Settings;
use Alastor\Core\Vault;
use Alastor\Core\VaultCheck;

defined( 'ABSPATH' ) || exit;

/** REST routes of the backups. */
final class Api {

	public function register( Rest $r ): void {
		$list = [ 'type' => 'array', 'items' => [ 'type' => 'string' ] ];
		$r->get( '/backup', [ $this, 'index' ] );
		$r->get( '/backup/tables', [ $this, 'tables' ] );
		$r->get( '/backup/restores', [ $this, 'restores' ] );
		$r->get( '/backup/last', [ GoBack::class, 'last' ] );
		$r->get( '/backup/plan', [ GoBack::class, 'schedule' ] );
		$r->post( '/backup/create', [ $this, 'create' ], [
			'what'   => [ 'type' => 'string', 'enum' => [ 'both', 'db', 'files' ], 'default' => 'both' ],
			'paths'  => $list + [ 'default' => [] ],
			'tables' => $list + [ 'default' => [] ],
			'note'   => [ 'type' => 'string', 'default' => '', 'maxLength' => 250 ],
		] );
		$r->post( '/backup/discover', [ $this, 'discover' ], [ 'passphrase' => [ 'type' => 'string', 'default' => '' ] ] );
		$r->post( '/backup/destination/test', static function () {
			$out = Targets::test();
			Audit::log( 'backup.storage_tested', (string) Settings::get( 'backup.destination' ), $out['ok'] ? 'success' : 'failed' );
			return $out;
		} );
		$r->get( '/backup/{id}', [ $this, 'show' ] );
		$r->post( '/backup/{id}', [ $this, 'edit' ], [ 'pinned' => 'boolean', 'note' => [ 'type' => 'string', 'maxLength' => 250 ] ] );
		$r->get( '/backup/{id}/entries', [ $this, 'entries' ], [ 'path' => [ 'type' => 'string', 'default' => '' ], 'search' => [ 'type' => 'string', 'default' => '' ] ] );
		$r->get( '/backup/{id}/tables', [ $this, 'saved_tables' ] );
		$r->get( '/backup/{id}/file', [ $this, 'file' ], [ 'path' => [ 'type' => 'string', 'required' => true ] ] );
		$r->post( '/backup/{id}/unlock', [ $this, 'unlock' ], [ 'passphrase' => [ 'type' => 'string', 'required' => true ] ] );
		$r->post( '/backup/{id}/link', static fn( $q ) => Download::link( (int) $q['id'], (string) $q['file'] ), [ 'file' => [ 'type' => 'string', 'default' => 'all' ] ] );
		$r->post( '/backup/{id}/start', [ $this, 'start' ], [ 'job' => [ 'type' => 'string', 'enum' => [ 'verify', 'test', 'scan', 'push', 'check', 'pull' ], 'required' => true ] ] );
		$r->confirmed( '/backup/{id}/delete', [ $this, 'delete_preview' ], [ $this, 'delete' ], [ 'entry_only' => [ 'type' => 'boolean', 'default' => false ] ] );
		$r->confirmed( '/backup/{id}/restore', [ $this, 'restore_preview' ], [ $this, 'restore' ], [
			'what'       => [ 'type' => 'string', 'enum' => [ 'both', 'db', 'files' ], 'default' => 'both' ],
			'all_tables' => [ 'type' => 'boolean', 'default' => false ],
			'all_files'  => [ 'type' => 'boolean', 'default' => false ],
			'tables'     => $list + [ 'default' => [] ],
			'paths'      => $list + [ 'default' => [] ],
			'config'     => [ 'type' => 'boolean', 'default' => false ],
			'scan'       => [ 'type' => 'boolean', 'default' => false ],
		] );
	}

	private static function row( \WP_REST_Request $q ): array|\WP_Error {
		return Store::get( (int) $q['id'] ) ?? new \WP_Error( 'alastor_not_found', __( 'This backup no longer exists.', 'alastor' ), [ 'status' => 404 ] );
	}

	private static function job( int|\WP_Error $id ): array|\WP_Error {
		return is_wp_error( $id ) ? $id : [ 'job' => Jobs::get( $id )->to_array() ];
	}

	public function index(): array {
		$s     = Settings::section( 'backup' );
		$next  = wp_next_scheduled( 'alastor_backup_run' );
		$newer = null;
		foreach ( Jobs::history( '', 60 ) as $job ) {
			if ( str_starts_with( $job->type, 'backup.' ) ) {
				$newer = $job->to_array();
				break;
			}
		}
		$dir = Store::base();
		return [
			'items'  => array_map( [ Store::class, 'visible' ], Clean::review( Store::all() ) ),
			'job'    => $newer,
			'status' => [
				'used'         => Store::used(),
				'free'         => Store::free(),
				'folder'       => $dir,
				'outside_web'  => Vault::is_outside_web_root(),
				'blocked'      => Host::core_is_read_only() ? Host::no_backup() : '',
				'must_encrypt' => VaultCheck::needs_encryption(),
				'web_test'     => VaultCheck::last(),
				'schedule'     => $s['schedule'],
				'next_run'     => $next ? (int) $next : null,
				'destination'  => $s['destination'],
				'encrypt'      => (bool) $s['encrypt'],
				'has_ssh2'     => Sftp::available(),
				'has_curl'     => function_exists( 'curl_init' ),
				'can_schedule' => isset( Cron::events()['alastor_backup_run'] ),
			],
		];
	}

	public function tables(): array {
		global $wpdb;
		$link = new Link();
		$out  = [];
		foreach ( $link->tables() as $name => $t ) {
			$name = (string) $name;
			if ( str_starts_with( $name, $wpdb->base_prefix ) && ! in_array( $name, [ Db::table( 'jobs' ), Store::table() ], true ) ) {
				$out[] = [ 'name' => $name, 'rows' => $t['rows'], 'bytes' => $t['bytes'] ];
			}
		}
		return [ 'items' => $out ];
	}

	public function restores(): array {
		return [ 'items' => array_map( static fn( $j ) => array_diff_key( $j->to_array(), [ 'scope' => 1 ] ) + [ 'backup_id' => (int) ( $j->scope['backup_id'] ?? 0 ) ], Jobs::history( 'backup.restore', 50 ) ) ];
	}

	public function create( \WP_REST_Request $q ): array|\WP_Error {
		$paths = [];
		foreach ( (array) $q['paths'] as $p ) {
			$p = trim( str_replace( '\\', '/', $p ), " /\t" );
			if ( '' === $p ) {
				continue;
			}
			$at = Store::target( $p );
			if ( null === $at || ! file_exists( $at ) ) {
				/* translators: %s: path. */
				return new \WP_Error( 'alastor_backup_path', sprintf( __( '%s is not a file or folder of this site.', 'alastor' ), $p ), [ 'status' => 400 ] );
			}
			$paths[] = $p;
		}
		return self::job( Module::launch( 'backup.create', [ 'what' => $q['what'], 'paths' => $paths, 'tables' => array_values( (array) $q['tables'] ), 'note' => sanitize_text_field( $q['note'] ) ] ) );
	}

	public function show( \WP_REST_Request $q ): array|\WP_Error {
		$row = self::row( $q );
		return is_wp_error( $row ) ? $row : Store::visible( Clean::review( [ $row ] )[0] ) + [ 'folder' => $row['local'] ? Store::dir( $row['uid'] ) : '', 'removed_by_rule' => ! $row['pinned'] && 'manual' !== $row['kind'] ];
	}

	public function edit( \WP_REST_Request $q ): array|\WP_Error {
		$row = self::row( $q );
		if ( is_wp_error( $row ) ) {
			return $row;
		}
		$new = [];
		if ( null !== $q['pinned'] ) {
			$new['pinned'] = $q['pinned'] ? 1 : 0;
		}
		if ( null !== $q['note'] ) {
			$new['note'] = Db::text( sanitize_text_field( $q['note'] ), 250 );
		}
		if ( $new ) {
			Store::update( $row['id'], $new );
			Audit::log( 'backup.edited', $row['uid'], 'success', $new );
		}
		return $this->show( $q );
	}

	/** Folders and files directly below a folder, or all files whose name contains the search text. */
	public function entries( \WP_REST_Request $q ): array|\WP_Error {
		$row = self::row( $q );
		if ( is_wp_error( $row ) ) {
			return $row;
		}
		if ( ! $row['local'] ) {
			return new \WP_Error( 'alastor_backup_away', __( 'The files are only in the storage. Bring the backup back to look into it.', 'alastor' ), [ 'status' => 409 ] );
		}
		$base   = trim( (string) $q['path'], '/' );
		$base   = '' === $base ? '' : $base . '/';
		$search = mb_strtolower( trim( (string) $q['search'] ) );
		$dirs   = [];
		$files  = [];
		$more   = false;
		foreach ( Reader::of( $row )->entries() as $e ) {
			$name = $e['f'] ?? $e['d'] ?? null;
			if ( null === $name ) {
				continue;
			}
			if ( '' !== $search ) {
				if ( isset( $e['f'] ) && str_contains( mb_strtolower( $name ), $search ) ) {
					if ( count( $files ) >= 500 ) {
						$more = true;
						break;
					}
					$files[] = [ 'path' => $name, 'name' => $name, 'size' => $e['z'], 'mtime' => $e['m'] ];
				}
				continue;
			}
			if ( '' !== $base && ! str_starts_with( $name, $base ) ) {
				continue;
			}
			$rest = substr( $name, strlen( $base ) );
			$cut  = strpos( $rest, '/' );
			if ( false !== $cut || isset( $e['d'] ) ) {
				$dir            = false === $cut ? $rest : substr( $rest, 0, $cut );
				$dirs[ $dir ] ??= [ 'path' => $base . $dir, 'name' => $dir, 'files' => 0, 'size' => 0 ];
				if ( isset( $e['f'] ) ) {
					++$dirs[ $dir ]['files'];
					$dirs[ $dir ]['size'] += $e['z'];
				}
			} elseif ( count( $files ) < 2000 ) {
				$files[] = [ 'path' => $name, 'name' => $rest, 'size' => $e['z'], 'mtime' => $e['m'] ];
			} else {
				$more = true;
			}
		}
		ksort( $dirs, SORT_NATURAL | SORT_FLAG_CASE );
		return [ 'path' => rtrim( $base, '/' ), 'dirs' => array_values( $dirs ), 'files' => $files, 'more' => $more ];
	}

	public function saved_tables( \WP_REST_Request $q ): array|\WP_Error {
		$row = self::row( $q );
		if ( is_wp_error( $row ) || ! $row['local'] ) {
			return is_wp_error( $row ) ? $row : new \WP_Error( 'alastor_backup_away', __( 'The files are only in the storage. Bring the backup back to look into it.', 'alastor' ), [ 'status' => 409 ] );
		}
		$now = ( new Link() )->tables();
		$out = [];
		foreach ( Reader::of( $row )->tables() as $name => $e ) {
			$out[] = [ 'name' => (string) $name, 'rows' => $e['r'], 'rows_now' => $now[ $name ]['rows'] ?? null, 'own' => str_starts_with( (string) $name, Db::table( '' ) ) ];
		}
		return [ 'items' => $out ];
	}

	/** Text of a saved file and of the one in use, for comparing. Secrets are left out. */
	public function file( \WP_REST_Request $q ): array|\WP_Error {
		$row = self::row( $q );
		$e   = is_wp_error( $row ) || ! $row['local'] ? null : Reader::of( $row )->find( (string) $q['path'] );
		if ( ! $e ) {
			return new \WP_Error( 'alastor_not_found', __( 'This file is not in the backup.', 'alastor' ), [ 'status' => 404 ] );
		}
		$max  = 262144;
		$path = Store::target( $e['f'] );
		$has  = null !== $path && is_file( $path );
		$out  = [ 'path' => $e['f'], 'size' => $e['z'], 'mtime' => $e['m'], 'sha256' => $e['h'], 'exists' => $has, 'same' => $has && filesize( $path ) === $e['z'] && hash_file( 'sha256', $path ) === $e['h'], 'text' => null, 'text_now' => null ];
		if ( $e['z'] <= $max && ( ! $has || filesize( $path ) <= $max ) ) {
			$text = implode( '', iterator_to_array( Reader::of( $row )->content( $e ), false ) );
			$now  = $has ? (string) file_get_contents( $path ) : '';
			if ( mb_check_encoding( $text . $now, 'UTF-8' ) && ! str_contains( $text . $now, "\0" ) ) {
				$out['text']     = Redact::text( $text );
				$out['text_now'] = $has ? Redact::text( $now ) : null;
			}
		}
		return $out;
	}

	public function unlock( \WP_REST_Request $q ): array|\WP_Error {
		$row = self::row( $q );
		if ( is_wp_error( $row ) ) {
			return $row;
		}
		$text = $row['local'] ? (string) @file_get_contents( Store::dir( $row['uid'] ) . '/manifest.json' ) : Copier::manifest( $row['uid'], Targets::current() ?? throw new \InvalidArgumentException( __( 'No storage is chosen.', 'alastor' ) ) ); // phpcs:ignore
		$key  = Sealer::unlock( (array) Reader::parse( $text )['lock'], (string) $q['passphrase'] );
		if ( null === $key ) {
			Audit::log( 'backup.unlock_failed', $row['uid'], 'failed', [], 'notice' );
			return new \WP_Error( 'alastor_backup_passphrase', __( 'This passphrase does not open the backup.', 'alastor' ), [ 'status' => 400, 'fields' => [ 'passphrase' => __( 'This passphrase does not open the backup.', 'alastor' ) ] ] );
		}
		Store::update( $row['id'], [ 'data_key' => Sealer::keep( $key ) ] );
		Audit::log( 'backup.unlocked', $row['uid'], 'success' );
		return $this->show( $q );
	}

	public function start( \WP_REST_Request $q ): array|\WP_Error {
		$row = self::row( $q );
		if ( is_wp_error( $row ) ) {
			return $row;
		}
		$job = $q['job'];
		if ( 'ready' !== $row['state'] || ( ! $row['local'] && in_array( $job, [ 'verify', 'test', 'scan', 'push' ], true ) ) || ( '' === $row['remote'] && in_array( $job, [ 'check', 'pull' ], true ) ) ) {
			return new \WP_Error( 'alastor_backup_state', __( 'This is not possible for this backup.', 'alastor' ), [ 'status' => 409 ] );
		}
		return self::job( in_array( $job, [ 'verify', 'test', 'scan' ], true ) ? Module::launch( 'backup.' . $job, [ 'backup_id' => $row['id'] ] ) : Module::launch( 'backup.copy', [ 'backup_id' => $row['id'], 'mode' => $job ] ) );
	}

	/** Adds backups to the list that are in the folder or the storage but unknown here, for example after a new installation. */
	public function discover( \WP_REST_Request $q ): array {
		$pass  = (string) $q['passphrase'];
		$pass  = '' !== $pass ? $pass : (string) Settings::secret( 'backup.passphrase' );
		$added = [];
		$notes = [];
		$known = array_column( Store::all( 5000 ), 'uid' );
		$add   = static function ( string $uid, string $text, bool $local, string $remote ) use ( $pass, &$added, &$notes ): void {
			try {
				$m = Reader::parse( $text );
				if ( $m['uid'] !== $uid ) {
					throw new \RuntimeException( 'The folder name and the manifest do not match.' );
				}
				$key = $m['encrypted'] && '' !== $pass ? Sealer::unlock( (array) $m['lock'], $pass ) : null;
				$n   = $m['counts'];
				Store::insert( [
					'uid' => $uid, 'kind' => 'found', 'state' => 'ready', 'what' => in_array( $m['what'], [ 'db', 'files', 'both' ], true ) ? $m['what'] : 'both', 'note' => Db::text( (string) ( $m['note'] ?? '' ), 250 ),
					'created_at' => $m['created_at'], 'finished_at' => $m['created_at'], 'encrypted' => $m['encrypted'] ? 1 : 0, 'data_key' => null === $key ? '' : Sealer::keep( $key ),
					'size' => array_sum( array_column( $m['parts'], 'size' ) ) + $m['index']['size'] + strlen( $text ), 'files' => (int) ( $n['files'] ?? 0 ), 'tables_n' => (int) ( $n['tables'] ?? 0 ), 'rows_n' => (int) ( $n['rows'] ?? 0 ),
					'manifest_sha' => hash( 'sha256', $text ), 'local' => $local ? 1 : 0, 'remote' => $remote, 'remote_at' => '' === $remote ? 0 : $m['created_at'], 'meta' => Db::encode( Maker::meta( $m ) ),
				] );
				$added[] = $uid;
			} catch ( \Throwable $e ) {
				$notes[] = $uid . ': ' . $e->getMessage();
			}
		};
		$base = Store::base();
		foreach ( null === $base ? [] : ( scandir( $base ) ?: [] ) as $name ) {
			if ( Store::valid_uid( $name ) && ! in_array( $name, $known, true ) && is_file( "$base/$name/manifest.json" ) && count( $added ) < 50 ) {
				$add( $name, (string) file_get_contents( "$base/$name/manifest.json", false, null, 0, 50 * MB_IN_BYTES ), true, '' );
			}
		}
		try {
			$target = Targets::current();
			foreach ( $target ? $target->folders() : [] as $name ) {
				if ( Store::valid_uid( $name ) && ! in_array( $name, array_merge( $known, $added ), true ) && count( $added ) < 50 ) {
					$add( $name, Copier::manifest( $name, $target ), false, $target->id() );
				}
			}
		} catch ( \Throwable $e ) {
			$notes[] = $e->getMessage();
		}
		Audit::log( 'backup.searched', 'backups', 'success', [ 'added' => count( $added ) ] );
		return [ 'added' => count( $added ), 'notes' => $notes ];
	}

	public function delete_preview( \WP_REST_Request $q ): array|\WP_Error {
		$row = self::row( $q );
		if ( is_wp_error( $row ) ) {
			return $row;
		}
		foreach ( Jobs::active() as $j ) {
			if ( str_starts_with( $j->type, 'backup.' ) && ( (int) ( $j->scope['backup_id'] ?? 0 ) === $row['id'] || $j->id === $row['job_id'] || (int) ( $j->checkpoint['safety'] ?? 0 ) === $row['id'] ) ) {
				return new \WP_Error( 'alastor_job_active', __( 'This backup is in use by a running job.', 'alastor' ), [ 'status' => 409 ] );
			}
		}
		$changes = [];
		if ( $row['local'] ) {
			/* translators: %s: size. */
			$changes[] = sprintf( __( 'Delete the files on this server (%s)', 'alastor' ), size_format( $row['size'], 1 ) ?: '0 B' );
		}
		if ( '' !== $row['remote'] ) {
			$changes[] = $q['entry_only']
				/* translators: %s: name of the storage. */
				? sprintf( __( 'The copy in %s stays there', 'alastor' ), $row['remote'] )
				/* translators: %s: name of the storage. */
				: sprintf( __( 'Delete the copy in %s', 'alastor' ), $row['remote'] );
		}
		$others = count( array_filter( Store::all(), static fn( $r ) => $r['id'] !== $row['id'] && 'ready' === $r['state'] && $r['verified_at'] ) );
		return [
			/* translators: %s: date and time. */
			'summary'    => sprintf( __( 'The backup of %s is deleted for good.', 'alastor' ), wp_date( 'Y-m-d H:i', $row['created_at'] ) ),
			'changes'    => $changes ?: [ __( 'Remove the entry from the list', 'alastor' ) ],
			'reversible' => false,
			'warnings'   => $others ? [] : [ __( 'This is the last verified backup.', 'alastor' ) ],
		];
	}

	public function delete( \WP_REST_Request $q ): array|\WP_Error {
		$ok = Store::delete( (int) $q['id'], ! $q['entry_only'] );
		return is_wp_error( $ok ) ? $ok : [ 'ok' => true, 'message' => __( 'The backup was deleted.', 'alastor' ) ];
	}

	/* ---------- Restore ---------- */

	/** Turns a choice into the scope of the job. In $c, null means all tables or all files. */
	public static function restore_scope( int $id, array $c ): array|\WP_Error {
		global $wpdb;
		$row = Store::get( $id );
		if ( ! $row || 'ready' !== $row['state'] ) {
			return new \WP_Error( 'alastor_not_found', __( 'This backup does not exist or is not complete.', 'alastor' ), [ 'status' => 404 ] );
		}
		if ( ! $row['local'] ) {
			return new \WP_Error( 'alastor_backup_away', __( 'The files are only in the storage. Bring the backup back first, so the preview can show what would change.', 'alastor' ), [ 'status' => 409 ] );
		}
		try {
			$reader = Reader::of( $row );
			$reader->tables();
		} catch ( \RuntimeException $e ) {
			if ( null !== Store::base() && ( ! $row['encrypted'] || null !== Sealer::kept( $row['data_key'] ) ) ) {
				Store::update( $id, [ 'verified_at' => 0, 'verify_error' => Db::text( $e->getMessage(), 500 ) ] ); // So that it is not suggested again.
			}
			/* translators: %s: error text. */
			return new \WP_Error( 'alastor_backup_damaged', sprintf( __( 'This backup cannot be used: %s', 'alastor' ), $e->getMessage() ), [ 'status' => 409 ] );
		}
		$have   = array_map( 'strval', array_keys( $reader->tables() ) );
		$own    = array_filter( $have, static fn( $t ) => str_starts_with( $t, Db::table( '' ) ) );
		$tables = 'files' === $c['what'] ? [] : ( $c['tables'] ?? array_values( array_diff( $have, $own ) ) );
		if ( array_diff( $tables, $have ) || array_intersect( $tables, $own ) ) {
			return new \WP_Error( 'alastor_backup_tables', __( 'A chosen table is not in the backup, or belongs to ALASTOR itself. The records of ALASTOR are never replaced.', 'alastor' ), [ 'status' => 400 ] );
		}
		if ( $tables && $reader->manifest['prefix'] !== $wpdb->base_prefix ) {
			/* translators: 1: prefix, 2: prefix. */
			return new \WP_Error( 'alastor_backup_prefix', sprintf( __( 'The tables in this backup start with "%1$s", those of this site with "%2$s". Set $table_prefix in wp-config.php to "%1$s" first, or restore only files.', 'alastor' ), $reader->manifest['prefix'], $wpdb->base_prefix ), [ 'status' => 409 ] );
		}
		$paths = 'db' === $c['what'] || 'db' === $row['what'] ? [] : ( $c['paths'] ?? null );
		if ( null !== $paths ) {
			$paths = array_values( array_unique( array_filter( array_map( static fn( $p ) => trim( (string) $p, '/' ), $paths ), 'strlen' ) ) );
			foreach ( $paths as $p ) {
				if ( null === Store::target( $p ) ) {
					return new \WP_Error( 'alastor_backup_path', __( 'A chosen path is outside this site.', 'alastor' ), [ 'status' => 400 ] );
				}
			}
			$paths = count( $paths ) > 2000 ? array_slice( $paths, 0, 2000 ) : $paths;
		}
		if ( ! $tables && [] === $paths ) {
			return new \WP_Error( 'alastor_backup_empty', __( 'Choose at least one table, folder or file.', 'alastor' ), [ 'status' => 400 ] );
		}
		if ( $tables ) {
			$names = implode( ', ', array_map( [ Link::class, 'text' ], $tables ) );
			$refs  = ( new Link() )->rows( "SELECT DISTINCT TABLE_NAME AS t FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = DATABASE() AND REFERENCED_TABLE_NAME IN ($names) AND TABLE_NAME NOT IN ($names)" );
			if ( $refs ) {
				/* translators: %s: table names. */
				return new \WP_Error( 'alastor_backup_linked', sprintf( __( 'These tables are linked to the chosen ones and have to be restored with them: %s', 'alastor' ), implode( ', ', array_column( $refs, 't' ) ) ), [ 'status' => 409 ] );
			}
		}
		return [ 'backup_id' => $id, 'tables' => array_values( $tables ), 'paths' => $paths, 'config' => ! empty( $c['config'] ) ];
	}

	/** What a restore would do, from the index and the files that are there now. */
	public static function plan( array $scope ): array {
		$row     = Store::get( $scope['backup_id'] );
		$reader  = Reader::of( $row );
		$changes = [];
		$warn    = [];
		$link    = new Link();
		$now     = $link->tables();
		$saved   = $reader->tables();
		foreach ( $scope['tables'] as $i => $t ) {
			if ( $i >= 30 ) {
				/* translators: %d: number. */
				$changes[] = sprintf( __( 'and %d more tables', 'alastor' ), count( $scope['tables'] ) - 30 );
				break;
			}
			$n         = isset( $now[ $t ] ) ? (int) $link->one( 'SELECT COUNT(*) FROM ' . Link::id( $t ) ) : null;
			$changes[] = null === $n
				/* translators: 1: table name, 2: number of rows. */
				? sprintf( __( 'Table %1$s: create with %2$s rows', 'alastor' ), $t, number_format_i18n( $saved[ $t ]['r'] ) )
				/* translators: 1: table name, 2: number of rows now, 3: number of rows in the backup. */
				: sprintf( __( 'Table %1$s: replace (%2$s rows now, %3$s in the backup)', 'alastor' ), $t, number_format_i18n( $n ), number_format_i18n( $saved[ $t ]['r'] ) );
		}
		$files = 0;
		$bytes = 0;
		if ( [] !== $scope['paths'] ) {
			$until  = microtime( true ) + 4;
			$new    = 0;
			$differ = [];
			$same   = 0;
			$open   = 0;
			foreach ( $reader->entries() as $e ) {
				if ( ! isset( $e['f'] ) || ! RestoreJob::chosen( $e['f'], $scope['paths'] ) || RestoreJob::skip( $e['f'], RestoreJob::own_folder(), $scope['config'] ) ) {
					continue;
				}
				++$files;
				$path = Store::target( $e['f'] );
				if ( microtime( true ) > $until ) {
					++$open;
				} elseif ( null === $path || ! is_file( $path ) ) {
					++$new;
					$differ[] = [ $e['f'], true ];
				} elseif ( filesize( $path ) !== $e['z'] || hash_file( 'sha256', $path ) !== $e['h'] ) {
					$differ[] = [ $e['f'], false ];
					$bytes   += (int) filesize( $path );
				} else {
					++$same;
				}
			}
			foreach ( array_slice( $differ, 0, 30 ) as [ $name, $is_new ] ) {
				/* translators: %s: path. */
				$changes[] = sprintf( $is_new ? __( 'Create %s', 'alastor' ) : __( 'Replace %s', 'alastor' ), $name );
			}
			if ( count( $differ ) > 30 ) {
				/* translators: %d: number. */
				$changes[] = sprintf( __( 'and %d more files', 'alastor' ), count( $differ ) - 30 );
			}
			if ( $same ) {
				/* translators: %s: number. */
				$changes[] = sprintf( __( '%s files are the same already and stay as they are', 'alastor' ), number_format_i18n( $same ) );
			}
			if ( $open ) {
				/* translators: %s: number. */
				$changes[] = sprintf( __( '%s more files are compared during the restore; only different ones are replaced', 'alastor' ), number_format_i18n( $open ) );
			}
			$warn[] = __( 'Files that were added since the backup stay where they are. A restore alone does not remove files of an attacker; scan the site afterwards.', 'alastor' );
			if ( ! $scope['config'] && $reader->find( 'wp-config.php' ) && RestoreJob::chosen( 'wp-config.php', $scope['paths'] ) ) {
				$warn[] = __( 'wp-config.php is not replaced, because it was not chosen.', 'alastor' );
			}
		}
		if ( $scope['tables'] ) {
			$warn[] = __( 'Everything written to these tables since the backup is replaced: orders, comments, posts, users. It stays in the safety copy.', 'alastor' );
			$warn[] = __( 'Visitors see the maintenance page from before the safety copy until the restore ends, so no order can get lost in between. The admin pages are closed for that time too.', 'alastor' );
			if ( false === $reader->manifest['consistent'] ) {
				$warn[] = __( 'The tables of this backup were saved over several moments, so changes made during the backup may be in one table and not in another.', 'alastor' );
			}
		}
		if ( ! $row['verified_at'] ) {
			$warn[] = __( 'This backup has not been verified. ALASTOR checks its files first and stops when something does not match.', 'alastor' );
		}
		return [
			/* translators: 1: date and time, 2: number of tables, 3: number of files. */
			'summary'    => sprintf( __( 'From the backup of %1$s: %2$d tables and %3$s files. A safety copy of everything that is replaced is made first.', 'alastor' ), wp_date( 'Y-m-d H:i', $row['created_at'] ), count( $scope['tables'] ), number_format_i18n( $files ) ),
			'changes'    => $changes,
			'reversible' => true,
			'warnings'   => $warn,
			'state'      => $row['manifest_sha'],
			'newer'      => $scope['tables'] ? GoBack::newer( $row ) : [],
			'space'      => GoBack::space( $scope['tables'], $bytes ),
			'counts'     => [ 'tables' => count( $scope['tables'] ), 'files' => $files, 'create' => $new ?? 0, 'replace' => count( $differ ?? [] ) - ( $new ?? 0 ), 'later' => $open ?? 0 ],
		];
	}

	private static function scope_of( \WP_REST_Request $q ): array|\WP_Error {
		return self::restore_scope( (int) $q['id'], [ 'what' => $q['what'], 'tables' => $q['all_tables'] ? null : array_values( (array) $q['tables'] ), 'paths' => $q['all_files'] ? null : array_values( (array) $q['paths'] ), 'config' => (bool) $q['config'] ] );
	}

	public function restore_preview( \WP_REST_Request $q ): array|\WP_Error {
		$scope = self::scope_of( $q );
		return is_wp_error( $scope ) ? $scope : self::plan( $scope );
	}

	public function restore( \WP_REST_Request $q ): array|\WP_Error {
		$scope = self::scope_of( $q );
		if ( ! is_wp_error( $scope ) && $q['scan'] ) {
			$scope['scan'] = true;
		}
		return is_wp_error( $scope ) ? $scope : self::job( Module::launch( 'backup.restore', $scope + [ 'ticket' => RestoreJob::ticket( $scope ) ] ) );
	}
}
