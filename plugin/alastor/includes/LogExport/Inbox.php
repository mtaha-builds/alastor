<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\LogExport;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Audit;
use Alastor\Core\Crypto;
use Alastor\Core\Db;
use Alastor\Core\Http;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The other end: this site keeps the log of another site of the same owner.
 * The sending site can add entries and read them back. It cannot change or
 * delete any, and what it sends again under a used number is kept next to the
 * first version.
 */
final class Inbox {

	private const BODY  = 4 * MB_IN_BYTES;
	private const PLAIN = 16 * MB_IN_BYTES;
	private const DOC   = 131072;
	private const ALL   = 5; // All sites together may use this many times the room of one.
	private const SIZE  = 2048; // Bytes for each entry of the limit. Normal entries need about half, so only huge ones reach this first.
	private const READ  = 8 * MB_IN_BYTES; // Text in one answer. It has to stay well below PLAIN.

	/** Packed, so that attack text inside the log is not mistaken for an attack by a firewall on the way. */
	public static function pack( array $docs ): string {
		return base64_encode( (string) gzdeflate( Format::json( $docs ), 6 ) );
	}

	public static function unpack( string $data ): ?array {
		$raw  = base64_decode( $data, true );
		$text = false === $raw ? false : @gzinflate( $raw, self::PLAIN ); // phpcs:ignore
		$docs = false === $text ? null : json_decode( $text, true, 32 );
		return is_array( $docs ) && array_is_list( $docs ) ? $docs : null;
	}

	/** Routes for the other site. Signed with the secret of the connection; no WordPress account is involved. */
	public static function routes(): void {
		$base = '/log-inbox/(?P<key>[a-f0-9]{16})';
		register_rest_route( Rest::NS, $base, [ 'methods' => 'POST', 'permission_callback' => '__return_true', 'callback' => [ self::class, 'receive' ] ] );
		register_rest_route( Rest::NS, $base . '/read', [
			'methods'             => 'GET',
			'permission_callback' => '__return_true',
			'callback'            => [ self::class, 'serve' ],
			'args'                => [ 'after' => [ 'type' => 'integer', 'default' => 0, 'minimum' => 0 ], 'limit' => [ 'type' => 'integer', 'default' => 500, 'minimum' => 1, 'maximum' => 500 ] ],
		] );
	}

	/** ALASTOR itself can close the REST API for visitors. These routes check a signature, so they stay open. */
	public static function keep_open( mixed $result ): mixed {
		$route = (string) ( $GLOBALS['wp']->query_vars['rest_route'] ?? '' );
		return is_wp_error( $result ) && 'alastor_rest_members' === $result->get_error_code() && ( preg_match( '~^/alastor/v1/log-inbox/[a-f0-9]{16}(/read)?/?$~', $route ) || Hub::is_route( $route ) ) ? null : $result;
	}

	public static function receive( \WP_REST_Request $q ): array|\WP_Error {
		$body   = (string) $q->get_body();
		$source = strlen( $body ) <= self::BODY ? self::verify( $q, $body ) : new \WP_Error( 'alastor_too_large', 'The request is too large.', [ 'status' => 413 ] );
		if ( is_wp_error( $source ) ) {
			return $source;
		}
		$in   = json_decode( $body, true, 8 );
		$docs = is_array( $in ) && 1 === ( $in['version'] ?? null ) && is_string( $in['data'] ?? null ) ? self::unpack( $in['data'] ) : null;
		if ( null === $docs || count( $docs ) !== ( $in['count'] ?? null ) || count( $docs ) > 1000 ) {
			return new \WP_Error( 'alastor_unreadable', 'The entries could not be read.', [ 'status' => 400 ] );
		}
		$n = self::store( $source, $docs );
		return is_wp_error( $n ) ? $n : [ 'ok' => true, 'stored' => $n ];
	}

	/** A site that is connected through the hub. It has no secret of its own here, so the open routes refuse it. */
	public static function member( string $uid, string $name ): ?array {
		global $wpdb;
		$key = substr( hash( 'sha256', 'hub|' . $uid ), 0, 16 );
		$s   = self::by_key( $key );
		if ( ! $s ) {
			$wpdb->query( $wpdb->prepare( 'INSERT IGNORE INTO ' . Db::table( 'export_sources' ) . " (key_id, name, secret, created_at) VALUES (%s, %s, '', %d)", $key, Db::text( sanitize_text_field( $name ), 80 ) ?: $key, time() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$s = self::by_key( $key );
			if ( $s ) {
				Audit::log( 'logexport.source_added', $s['name'], 'success', [ 'through' => 'hub' ], 'notice' );
			}
		}
		return $s;
	}

	/** Is there room for this many more? The owner hears about a full inbox at most once a day. */
	private static function room( array $source, int $more, int $bytes ): bool {
		global $wpdb;
		$t   = Db::table( 'export_inbox' );
		$max = (int) Settings::get( 'logexport.inbox_max', 200000 );
		$used = array_map( 'intval', array_column( (array) $wpdb->get_results( 'SELECT id, bytes FROM ' . Db::table( 'export_sources' ), ARRAY_A ), 'bytes', 'id' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $t WHERE source_id = %d", $source['id'] ) ) + $more <= $max // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			&& (int) $wpdb->get_var( "SELECT COUNT(*) FROM $t" ) + $more <= self::ALL * $max // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			&& ( $used[ $source['id'] ] ?? 0 ) + $bytes <= $max * self::SIZE
			&& array_sum( $used ) + $bytes <= self::ALL * $max * self::SIZE ) {
			return true;
		}
		if ( self::first( 'full', $source, DAY_IN_SECONDS ) ) {
			Audit::log( 'logexport.full', $source['name'], 'failed', [ 'source' => (int) $source['id'], 'limit' => $max ], 'critical' );
		}
		return false;
	}

	/** True once in this time for each source and kind of message. */
	private static function first( string $what, array $source, int $time ): bool {
		$key = "alastor_log_{$what}_{$source['id']}";
		return ! get_transient( $key ) && set_transient( $key, 1, $time );
	}

	/**
	 * Keeps documents of a source.
	 *
	 * @return int|\WP_Error Number of documents that are safe here now, new or known.
	 */
	public static function store( array $source, array $docs ): int|\WP_Error {
		global $wpdb;
		$t    = Db::table( 'export_inbox' );
		$rows = [];
		foreach ( $docs as $doc ) {
			$json = is_array( $doc ) && $doc ? Format::json( $doc ) : '';
			if ( '' === $json || strlen( $json ) > self::DOC ) {
				return new \WP_Error( 'alastor_too_large', 'An entry is too large or empty.', [ 'status' => 413 ] );
			}
			$id     = max( 0, (int) ( $doc['alastor']['entry']['id'] ?? 0 ) );
			$mark   = (string) ( $doc['alastor']['entry']['fingerprint'] ?? '' );
			$rows[] = [ $id, $id && preg_match( '/^[0-9a-f]{64}$/', $mark ) ? $mark : hash( 'sha256', $json ), max( 0, (int) strtotime( (string) ( $doc['@timestamp'] ?? '' ) ) ), Db::text( (string) ( $doc['event']['action'] ?? '' ), 80 ), $json ];
		}
		if ( ! $rows ) {
			return 0;
		}
		if ( ! self::room( $source, count( $rows ), array_sum( array_map( static fn( $r ) => strlen( $r[4] ), $rows ) ) ) ) {
			// Never make room by deleting: whoever controls the sender could push the old entries out.
			return new \WP_Error( 'alastor_full', 'There is no room left for this log.', [ 'status' => 507 ] );
		}
		$ids   = array_filter( array_column( $rows, 0 ) );
		$known = $ids ? (array) $wpdb->get_results( $wpdb->prepare( "SELECT event_id, fingerprint FROM $t WHERE source_id = %d AND event_id IN (" . implode( ',', $ids ) . ')', $source['id'] ), ARRAY_A ) : []; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$have  = [];
		foreach ( $known as $k ) {
			$have[ (int) $k['event_id'] ][ $k['fingerprint'] ] = true;
		}
		$twice = 0;
		$bytes = 0;
		foreach ( $rows as [ $id, $mark, , , $json ] ) {
			$twice += $id && isset( $have[ $id ] ) && ! isset( $have[ $id ][ $mark ] ) ? 1 : 0;
			$bytes += isset( $have[ $id ][ $mark ] ) ? 0 : strlen( $json );
		}
		foreach ( array_chunk( $rows, 50 ) as $part ) {
			$values = implode( ',', array_map( static fn( $r ) => $wpdb->prepare( '(%d,%d,%s,%d,%d,%s,%s)', $source['id'], $r[0], $r[1], $r[2], time(), $r[3], $r[4] ), $part ) );
			if ( false === $wpdb->query( "INSERT IGNORE INTO $t (source_id,event_id,fingerprint,created_at,received_at,action,record) VALUES $values" ) ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				return new \WP_Error( 'alastor_database', 'The entries could not be stored.', [ 'status' => 503 ] );
			}
		}
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'export_sources' ) . ' SET last_at = %d, alerted_at = 0, conflicts = conflicts + %d, bytes = bytes + %d WHERE id = %d', time(), $twice, $bytes, $source['id'] ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		foreach ( $docs as $doc ) {
			$action = $doc['event']['action'] ?? '';
			if ( 'log.copy_stopped' === $action || ( 'plugin.deactivated' === $action && str_starts_with( (string) wp_json_encode( $doc['alastor']['object'] ?? '' ), '"ALASTOR ' ) ) ) {
				if ( self::first( 'stopped', $source, HOUR_IN_SECONDS ) ) {
					Audit::log( 'logexport.stopped_there', $source['name'], 'info', [ 'source' => (int) $source['id'], 'account' => (int) ( is_scalar( $doc['user']['id'] ?? null ) ? $doc['user']['id'] : 0 ) ], 'critical' );
				}
				break;
			}
		}
		// At most once a day. A site in wrong hands could otherwise fill the log and the mailbox here.
		if ( $twice && self::first( 'twice', $source, DAY_IN_SECONDS ) ) {
			Audit::log( 'logexport.second_version', $source['name'], 'info', [ 'source' => (int) $source['id'], 'entries' => $twice ], 'critical' );
		}
		return count( $rows );
	}

	/** Gives the entries back to the site they came from, for a comparison. */
	public static function serve( \WP_REST_Request $q ): array|\WP_Error {
		$source = self::verify( $q, 'read|' . $q['after'] . '|' . $q['limit'] );
		if ( is_wp_error( $source ) ) {
			return $source;
		}
		nocache_headers();
		return [ 'version' => 1 ] + self::part( $source, (int) $q['after'], (int) $q['limit'] );
	}

	/** Entries after a row of this table, so two versions of one entry are never lost. "days" is how long they stay here. */
	public static function part( array $source, int $after, int $limit ): array {
		global $wpdb;
		$rows = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT id, record FROM ' . Db::table( 'export_inbox' ) . ' WHERE source_id = %d AND event_id > 0 AND id > %d ORDER BY id LIMIT %d', $source['id'], $after, $limit ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		for ( $size = 0, $i = 0, $n = count( $rows ); $i < $n; $i++ ) {
			$size += strlen( $rows[ $i ]['record'] );
			if ( $i > 0 && $size > self::READ ) {
				$rows = array_slice( $rows, 0, $i ); // Long entries: the rest comes with the next question.
				break;
			}
		}
		return [ 'next' => $rows ? (int) end( $rows )['id'] : 0, 'count' => count( $rows ), 'days' => (int) Settings::get( 'logexport.inbox_days', 365 ), 'data' => self::pack( array_map( static fn( $r ) => json_decode( $r['record'], true ), $rows ) ) ];
	}

	/** The sending side of serve(). @return array{docs:array,next:int,days:int}|\WP_Error */
	public static function fetch( array $t, int $after, int $limit = 500 ): array|\WP_Error {
		$secret = Targets::secrets( $t )['secret'] ?? '';
		if ( '' === $secret ) {
			return new \WP_Error( 'alastor_not_set_up', __( 'The connection code can no longer be read. Enter it again.', 'alastor' ), [ 'status' => 400 ] );
		}
		$uid    = wp_generate_uuid4();
		$time   = (string) time();
		$answer = Http::get( add_query_arg( [ 'after' => $after, 'limit' => $limit ], self::read_url( $t['config']['url'] ) ), [
			'headers'   => [ 'X-Alastor-Id' => $uid, 'X-Alastor-Timestamp' => $time, 'X-Alastor-Signature' => Targets::sign( $secret, $uid, $time, "read|$after|$limit" ) ],
			'redirects' => 0,
			'timeout'   => 20,
			'max_bytes' => 20 * MB_IN_BYTES,
		] );
		if ( is_wp_error( $answer ) ) {
			return $answer;
		}
		$docs = is_string( $answer['json']['data'] ?? null ) ? self::unpack( $answer['json']['data'] ) : null;
		if ( null === $docs || count( $docs ) !== ( $answer['json']['count'] ?? null ) ) {
			return new \WP_Error( 'alastor_unreadable', __( 'The answer of the other site could not be read.', 'alastor' ), [ 'status' => 502 ] );
		}
		return [ 'docs' => $docs, 'next' => (int) $answer['json']['next'], 'days' => (int) ( $answer['json']['days'] ?? 0 ) ];
	}

	/** Sites without permalinks carry the route in the query. */
	private static function read_url( string $url ): string {
		return str_contains( $url, 'rest_route=' ) ? add_query_arg( 'rest_route', '/alastor/v1/log-inbox/' . substr( $url, -16 ) . '/read', strtok( $url, '?' ) ) : rtrim( $url, '/' ) . '/read';
	}

	private static function verify( \WP_REST_Request $q, string $signed ): array|\WP_Error {
		$source = self::by_key( (string) $q['key'] );
		$secret = $source ? (string) Crypto::decrypt( $source['secret'] ) : '';
		$time   = (string) $q->get_header( 'X-Alastor-Timestamp' );
		$uid    = (string) $q->get_header( 'X-Alastor-Id' );
		$good   = Targets::sign( '' !== $secret ? $secret : 'none', $uid, $time, $signed );
		if ( ! hash_equals( $good, (string) $q->get_header( 'X-Alastor-Signature' ) ) || '' === $secret || ! ctype_digit( $time ) || abs( time() - (int) $time ) > 300 ) {
			return new \WP_Error( 'alastor_signature', 'The signature does not fit.', [ 'status' => 401 ] ); // One answer for every reason.
		}
		return $source;
	}

	private static function by_key( string $key ): ?array {
		global $wpdb;
		return $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'export_sources' ) . ' WHERE key_id = %s', $key ), ARRAY_A ) ?: null; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function source( int $id ): ?array {
		global $wpdb;
		return $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'export_sources' ) . ' WHERE id = %d', $id ), ARRAY_A ) ?: null; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** @return array{id:int,code:string} The code is shown once. */
	public static function add( string $name ): array {
		global $wpdb;
		$name = Db::text( sanitize_text_field( $name ), 80 );
		if ( '' === $name ) {
			throw new \InvalidArgumentException( __( 'Give the other site a name.', 'alastor' ) );
		}
		if ( (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Db::table( 'export_sources' ) . " WHERE secret <> ''" ) >= 100 ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			throw new \InvalidArgumentException( __( 'This site already keeps the logs of 100 sites.', 'alastor' ) );
		}
		$key    = bin2hex( random_bytes( 8 ) );
		$secret = Targets::random();
		$wpdb->insert( Db::table( 'export_sources' ), [ 'key_id' => $key, 'name' => $name, 'secret' => Crypto::encrypt( $secret ), 'created_at' => time() ] );
		$id = (int) $wpdb->insert_id;
		if ( ! $id ) {
			throw new \InvalidArgumentException( __( 'The database did not store this. Open Diagnostics to see why.', 'alastor' ) );
		}
		Audit::log( 'logexport.source_added', $name, 'success', [], 'notice' );
		$code = 'alastor-log:' . rtrim( strtr( base64_encode( (string) wp_json_encode( [ 'u' => rest_url( Rest::NS . '/log-inbox/' . $key ), 'k' => $key, 's' => $secret ], JSON_UNESCAPED_SLASHES ) ), '+/', '-_' ), '=' );
		return [ 'id' => $id, 'code' => $code ];
	}

	public static function remove( int $id ): void {
		global $wpdb;
		$wpdb->delete( Db::table( 'export_inbox' ), [ 'source_id' => $id ] );
		$wpdb->delete( Db::table( 'export_sources' ), [ 'id' => $id ] );
		foreach ( [ 'full', 'twice', 'stopped' ] as $what ) {
			delete_transient( "alastor_log_{$what}_$id" );
		}
	}

	public static function sources(): array {
		global $wpdb;
		$i     = Db::table( 'export_inbox' );
		$count = array_column( (array) $wpdb->get_results( "SELECT source_id, COUNT(*) AS n, MIN(received_at) AS oldest FROM $i GROUP BY source_id", ARRAY_A ), null, 'source_id' ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$hours = (int) Settings::get( 'logexport.silent_hours', 48 );
		return array_map( static fn( $s ) => [
			'id'         => (int) $s['id'],
			'name'       => $s['name'],
			'created_at' => (int) $s['created_at'],
			'last_at'    => (int) $s['last_at'] ?: null,
			'entries'    => (int) ( $count[ $s['id'] ]['n'] ?? 0 ),
			'oldest'     => (int) ( $count[ $s['id'] ]['oldest'] ?? 0 ) ?: null,
			'conflicts'  => (int) $s['conflicts'],
			'through_hub' => '' === (string) $s['secret'],
			'readable'   => '' === (string) $s['secret'] || null !== Crypto::decrypt( $s['secret'] ),
			'silent'     => (int) $s['last_at'] > 0 && (int) $s['last_at'] < time() - $hours * HOUR_IN_SECONDS,
		], (array) $wpdb->get_results( 'SELECT * FROM ' . Db::table( 'export_sources' ) . ' ORDER BY name', ARRAY_A ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** @return array{items:array,total:int} */
	public static function entries( int $source, array $a ): array {
		global $wpdb;
		$t     = Db::table( 'export_inbox' );
		$where = $wpdb->prepare( 'source_id = %d', $source );
		if ( ! empty( $a['search'] ) ) {
			$like   = '%' . $wpdb->esc_like( (string) $a['search'] ) . '%';
			$where .= $wpdb->prepare( ' AND (action LIKE %s OR record LIKE %s)', $like, $like );
		}
		$per  = max( 1, min( 200, (int) ( $a['per_page'] ?? 25 ) ) );
		$skip = ( max( 1, (int) ( $a['page'] ?? 1 ) ) - 1 ) * $per;
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, event_id, created_at, received_at, action, record FROM $t WHERE $where ORDER BY id DESC LIMIT %d OFFSET %d", $per, $skip ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [
			'items' => array_map( static function ( $r ) {
				$d = json_decode( $r['record'], true ) ?: [];
				return [ 'id' => (int) $r['id'], 'event_id' => (int) $r['event_id'], 'created_at' => (int) $r['created_at'], 'received_at' => (int) $r['received_at'], 'message' => (string) ( $d['message'] ?? $r['action'] ), 'level' => (string) ( $d['log']['level'] ?? '' ), 'record' => $d ];
			}, $rows ),
			'total' => (int) $wpdb->get_var( "SELECT COUNT(*) FROM $t WHERE $where" ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		];
	}

	/** Old entries go after the time the owner set, counted from the day they arrived here. */
	public static function daily(): void {
		global $wpdb;
		$t    = Db::table( 'export_inbox' );
		$s    = Db::table( 'export_sources' );
		$days = (int) Settings::get( 'logexport.inbox_days', 365 );
		$end  = time() + 30;
		do {
			$n = (int) $wpdb->query( $wpdb->prepare( "DELETE FROM $t WHERE received_at < %d LIMIT 10000", time() - $days * DAY_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		} while ( 10000 === $n && time() < $end );
		if ( $wpdb->get_var( "SELECT id FROM $s LIMIT 1" ) ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$wpdb->query( "UPDATE $s s SET s.bytes = ( SELECT COALESCE( SUM( LENGTH( i.record ) ), 0 ) FROM $t i WHERE i.source_id = s.id )" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
	}

	/** Each site sends at least its daily seal. If nothing comes, its copy was switched off, or the site is down. */
	public static function watch(): void {
		global $wpdb;
		$t     = Db::table( 'export_sources' );
		$hours = (int) Settings::get( 'logexport.silent_hours', 48 );
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $t WHERE last_at > 0 AND alerted_at = 0 AND last_at < %d", time() - $hours * HOUR_IN_SECONDS ), ARRAY_A ) as $s ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$wpdb->update( $t, [ 'alerted_at' => time() ], [ 'id' => $s['id'] ] );
			Audit::log( 'logexport.silent', $s['name'], 'info', [ 'source' => (int) $s['id'], 'last_contact' => gmdate( 'c', (int) $s['last_at'] ) ], 'critical' );
		}
	}
}
