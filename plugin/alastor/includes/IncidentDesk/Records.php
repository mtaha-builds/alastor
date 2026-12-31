<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\IncidentDesk;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Job;
use Alastor\Core\Jobs;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Sealed records of the site before and after a clean-up.
 *
 * The seal is a keyed checksum over the facts and over the list of files. The key is in the same
 * database, so the seal alone cannot convince a stranger. The fingerprint in the owner's mailbox can.
 */
final class Records {

	/** Starts a record. @return int|\WP_Error Its number. */
	public static function start( int $ticket, string $kind, bool $backup ): int|\WP_Error {
		global $wpdb;
		$t = Tickets::row( $ticket );
		if ( ! $t || 'closed' === $t['status'] ) {
			return $t ? Tickets::closed() : Tickets::missing();
		}
		$have = array_filter( self::of( $ticket ), static fn( $r ) => 'before' === $r['kind'] && 'ready' === $r['state'] );
		if ( 'before' === $kind && $have ) {
			return new \WP_Error( 'alastor_record_exists', __( 'The record before the clean-up exists already. It is not replaced, because the site may have changed since.', 'alastor' ), [ 'status' => 409 ] );
		}
		$wpdb->insert( Db::table( 'desk_records' ), [ 'ticket_id' => $ticket, 'kind' => 'after' === $kind ? 'after' : 'before', 'state' => 'making', 'created_by' => get_current_user_id(), 'created_at' => time() ] );
		$id  = (int) $wpdb->insert_id;
		$job = $id ? Jobs::dispatch( RecordJob::TYPE, [ 'record_id' => $id, 'backup' => $backup && 'before' === $kind ], 'manual' ) : new \WP_Error( 'alastor_record_store', __( 'The record could not be saved in the database.', 'alastor' ), [ 'status' => 500 ] );
		if ( is_wp_error( $job ) ) {
			$wpdb->delete( Db::table( 'desk_records' ), [ 'id' => $id ] );
			return $job;
		}
		$wpdb->update( Db::table( 'desk_records' ), [ 'job_id' => $job ], [ 'id' => $id ] );
		foreach ( self::of( $ticket ) as $r ) {
			if ( 'failed' === $r['state'] ) {
				self::remove( $r['id'] );
			}
		}
		History::add( $ticket, 'record', 'after' === $kind ? __( 'Record after the clean-up started', 'alastor' ) : __( 'Record before the clean-up started', 'alastor' ) );
		return $id;
	}

	/** A job that was stopped or failed leaves no half record that looks complete. */
	public static function job_ended( ?Job $job ): void {
		global $wpdb;
		if ( ! $job || RecordJob::TYPE !== $job->type || in_array( $job->state, [ 'completed', 'completed_with_warnings' ], true ) ) {
			return;
		}
		$r = self::get( (int) ( $job->scope['record_id'] ?? 0 ) );
		if ( $r && 'making' === $r['state'] ) {
			$wpdb->update( Db::table( 'desk_records' ), [ 'state' => 'failed' ], [ 'id' => $r['id'] ] );
			History::add( $r['ticket_id'], 'record', __( 'The record was not finished', 'alastor' ), $job->error );
		}
	}

	/** Closes a record: checksum of the facts, of the files, and the seal over both. */
	public static function seal( int $id, array $facts, array $summary, int $files, string $digest ): array {
		global $wpdb;
		$row  = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'desk_records' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$row  = [ 'facts' => Db::encode( $facts ), 'summary' => Db::encode( $summary ), 'files' => $files, 'digest' => $digest, 'finished_at' => time() ] + (array) $row;
		$text = self::text( $row );
		$done = $wpdb->update( Db::table( 'desk_records' ), [
			'state'       => 'ready',
			'facts'       => $row['facts'],
			'summary'     => $row['summary'],
			'files'       => $files,
			'digest'      => $digest,
			'finished_at' => $row['finished_at'],
			'fingerprint' => hash( 'sha256', $text ),
			'seal'        => History::mac( $text ),
		], [ 'id' => $id ] );
		if ( ! $done ) {
			throw new \RuntimeException( 'The record could not be saved: ' . $wpdb->last_error );
		}
		$r = self::get( $id );
		History::add( $r['ticket_id'], 'record', 'after' === $r['kind'] ? __( 'Record after the clean-up sealed', 'alastor' ) : __( 'Record before the clean-up sealed', 'alastor' ), 'SHA-256 ' . $r['fingerprint'], [ 'record_id' => $id ] );
		Audit::log( 'desk.record_sealed', 'ticket:' . $r['ticket_id'], 'success', [ 'record_id' => $id, 'kind' => $r['kind'], 'files' => $files, 'sha256' => $r['fingerprint'] ], 'notice' );
		$user = get_userdata( $r['creator_id'] );
		if ( $user && Settings::get( 'desk.mail_seal', true ) ) {
			/* translators: %d: ticket number. */
			Mail::send( $r['ticket_id'], [ $user->user_email ], sprintf( __( 'Fingerprint of the record in ticket %d', 'alastor' ), $r['ticket_id'] ), [
				'SHA-256: ' . $r['fingerprint'],
				/* translators: %s: date and time. */
				sprintf( __( 'Finished: %s', 'alastor' ), wp_date( 'Y-m-d H:i:s T', $r['finished_at'] ) ),
				'',
				__( 'Keep this message. If somebody changes the record on the site later, its fingerprint no longer matches this one.', 'alastor' ),
			] );
		}
		return $r;
	}

	/** The text that is sealed. */
	private static function text( array $r ): string {
		return implode( "\n", [ 'alastor-record-1', $r['id'], $r['ticket_id'], $r['kind'], $r['created_at'], $r['finished_at'], hash( 'sha256', (string) $r['facts'] ), hash( 'sha256', (string) $r['summary'] ), $r['files'], $r['digest'] ] );
	}

	/** One line of the file list goes into the running checksum. */
	public static function chain( string $digest, string $path, string $sha, int $size, int $mtime ): string {
		return hash( 'sha256', $digest . "\n" . $path . "\0" . $sha . "\0" . $size . "\0" . $mtime );
	}

	/** Reads the record again and compares it with its seal. */
	public static function verify( int $id ): array|\WP_Error {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'desk_records' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( ! $row || 'ready' !== $row['state'] ) {
			return Tickets::missing();
		}
		$n      = 0;
		$digest = '';
		foreach ( self::files( $id ) as $f ) {
			$digest = self::chain( $digest, $f['path'], $f['sha256'], (int) $f['size'], (int) $f['mtime'] );
			++$n;
		}
		$text = self::text( $row );
		$ok   = hash_equals( $row['seal'], History::mac( $text ) ) && hash_equals( $row['fingerprint'], hash( 'sha256', $text ) ) && (int) $row['files'] === $n && hash_equals( $row['digest'], $digest );
		return [ 'ok' => $ok, 'checked_at' => time(), 'files' => $n, 'fingerprint' => $row['fingerprint'] ];
	}

	/** All file lines in the order in which they were recorded. */
	public static function files( int $id ): \Generator {
		global $wpdb;
		$last = 0;
		do {
			$rows = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT id, path, sha256, size, mtime FROM ' . Db::table( 'desk_files' ) . ' WHERE record_id = %d AND id > %d ORDER BY id ASC LIMIT 2000', $id, $last ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			foreach ( $rows as $r ) {
				$last = (int) $r['id'];
				yield $r;
			}
		} while ( count( $rows ) === 2000 );
	}

	/** Newest first, without the facts. */
	public static function of( int $ticket ): array {
		global $wpdb;
		return array_map( [ self::class, 'shape' ], (array) $wpdb->get_results( $wpdb->prepare( 'SELECT ' . self::COLUMNS . ' FROM ' . Db::table( 'desk_records' ) . ' WHERE ticket_id = %d ORDER BY id DESC', $ticket ), ARRAY_A ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function get( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT ' . self::COLUMNS . ' FROM ' . Db::table( 'desk_records' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::shape( $row ) : null;
	}

	public static function facts( int $id ): array {
		global $wpdb;
		return Db::decode( $wpdb->get_var( $wpdb->prepare( 'SELECT facts FROM ' . Db::table( 'desk_records' ) . ' WHERE id = %d', $id ) ) ) ?? []; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** The newest finished record of a kind. */
	public static function ready( int $ticket, string $kind ): ?array {
		foreach ( self::of( $ticket ) as $r ) {
			if ( $kind === $r['kind'] && 'ready' === $r['state'] ) {
				return $r;
			}
		}
		return null;
	}

	/** The whole record as text. The owner can keep it away from the site. */
	public static function export( int $id ): string|\WP_Error {
		$r = self::get( $id );
		if ( ! $r || 'ready' !== $r['state'] ) {
			return Tickets::missing();
		}
		$head = [
			'format'      => 'alastor-record',
			'version'     => 1,
			'site'        => home_url( '/' ),
			'ticket'      => $r['ticket_id'],
			'record'      => $id,
			'kind'        => $r['kind'],
			'created_at'  => gmdate( 'c', $r['created_at'] ),
			'finished_at' => gmdate( 'c', $r['finished_at'] ),
			'fingerprint' => $r['fingerprint'],
			'summary'     => $r['summary'],
			'facts'       => self::facts( $id ),
		];
		// Without the last "}", because the files follow.
		$json = substr( (string) wp_json_encode( $head, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE ), 0, -2 );
		$list = [];
		foreach ( self::files( $id ) as $f ) {
			$list[] = '        ' . wp_json_encode( [ $f['path'], $f['sha256'], (int) $f['size'], (int) $f['mtime'] ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE );
		}
		return $json . ",\n    \"files\": [\n" . implode( ",\n", $list ) . "\n    ]\n}\n";
	}

	public static function remove( int $id ): void {
		global $wpdb;
		$r = self::get( $id );
		if ( $r && 'making' === $r['state'] && $r['job_id'] ) {
			Jobs::cancel( $r['job_id'] );
		}
		$wpdb->delete( Db::table( 'desk_files' ), [ 'record_id' => $id ] );
		$wpdb->delete( Db::table( 'desk_records' ), [ 'id' => $id ] );
	}

	private const COLUMNS = 'id, ticket_id, kind, state, job_id, summary, files, fingerprint, created_by, created_at, finished_at';

	private static function shape( array $r ): array {
		return [
			'id'          => (int) $r['id'],
			'ticket_id'   => (int) $r['ticket_id'],
			'kind'        => $r['kind'],
			'state'       => $r['state'],
			'job_id'      => (int) $r['job_id'],
			'summary'     => Db::decode( $r['summary'] ) ?? [],
			'files'       => (int) $r['files'],
			'fingerprint' => $r['fingerprint'],
			'by'          => Findings::user_name( (int) $r['created_by'] ),
			'creator_id'  => (int) $r['created_by'],
			'created_at'  => (int) $r['created_at'],
			'finished_at' => (int) $r['finished_at'] ?: null,
		];
	}
}
