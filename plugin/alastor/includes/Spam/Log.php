<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Spam;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Crypto;
use Alastor\Core\Db;

defined( 'ABSPATH' ) || exit;

/**
 * What the check decided and why, and which texts were seen before. Author and
 * text of a comment are read from WordPress when they are shown, not copied.
 */
final class Log {

	public const KINDS    = [ 'comment', 'review', 'pingback', 'register', 'form', 'cf7', 'wpforms', 'woo' ];
	public const VERDICTS = [ 'hold', 'spam', 'refuse', 'wordpress', 'note' ];
	private const MAX     = 20000;
	private const TEXTS   = 100000;

	public static function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_spam_log (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  same char(40) NOT NULL DEFAULT '',
  kind varchar(10) NOT NULL DEFAULT '',
  comment_id bigint(20) unsigned NOT NULL DEFAULT 0,
  verdict varchar(10) NOT NULL DEFAULT '',
  acted tinyint(1) NOT NULL DEFAULT 0,
  score smallint(5) unsigned NOT NULL DEFAULT 0,
  reasons text NOT NULL,
  domain varchar(190) NOT NULL DEFAULT '',
  state varchar(10) NOT NULL DEFAULT '',
  hits int(10) unsigned NOT NULL DEFAULT 1,
  at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY same (same),
  KEY comment_id (comment_id),
  KEY at (at)
) $charset;",
			"CREATE TABLE {$prefix}alastor_spam_texts (
  hash char(64) NOT NULL DEFAULT '',
  times int(10) unsigned NOT NULL DEFAULT 1,
  state varchar(10) NOT NULL DEFAULT '',
  last_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (hash),
  KEY last_at (last_at)
) $charset;",
		];
	}

	private static function hash( string $text ): string {
		$plain = Score::plain( $text );
		return '' === $plain ? '' : Crypto::hmac( $plain, 'spam-text' );
	}

	/** @return array{seen:int,text_state:string} */
	public static function text( string $text ): array {
		global $wpdb;
		$hash = self::hash( $text );
		$row  = '' === $hash ? null : $wpdb->get_row( $wpdb->prepare( 'SELECT times, state FROM ' . Db::table( 'spam_texts' ) . ' WHERE hash = %s', $hash ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [ 'seen' => (int) ( $row['times'] ?? 0 ), 'text_state' => (string) ( $row['state'] ?? '' ) ];
	}

	/** Counts a text. With $state ('spam', 'ok') it only records what a person decided. */
	public static function remember( string $text, string $state = '' ): void {
		global $wpdb;
		$hash = self::hash( $text );
		if ( '' === $hash ) {
			return;
		}
		$change = '' === $state ? 'times = times + 1' : 'state = VALUES(state)';
		$wpdb->query( $wpdb->prepare( 'INSERT INTO ' . Db::table( 'spam_texts' ) . " (hash,times,state,last_at) VALUES (%s,1,%s,%d) ON DUPLICATE KEY UPDATE $change, last_at = VALUES(last_at)", $hash, $state, time() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/**
	 * One row per comment. Refused registrations and forms are counted per day and
	 * reason, so that many attempts do not fill the database.
	 */
	public static function add( string $kind, int $comment, string $verdict, bool $acted, array $result ): void {
		global $wpdb;
		$domain = '';
		foreach ( $result['reasons'] as $reason ) {
			$domain = 'disposable' === $reason['id'] ? $reason['value'] : $domain;
		}
		$same = $comment ? 'comment|' . $comment : implode( '|', [ gmdate( 'Ymd' ), $kind, $verdict, (int) $acted, $domain, ...array_column( $result['reasons'], 'id' ) ] );
		$wpdb->query( $wpdb->prepare( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			'INSERT INTO ' . Db::table( 'spam_log' ) . ' (same,kind,comment_id,verdict,acted,score,reasons,domain,at) VALUES (%s,%s,%d,%s,%d,%d,%s,%s,%d) ON DUPLICATE KEY UPDATE hits = hits + 1, at = VALUES(at), score = VALUES(score), reasons = VALUES(reasons)', // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			sha1( $same ), $kind, $comment, $verdict, (int) $acted, $result['score'], (string) wp_json_encode( $result['reasons'] ), $domain, time()
		) );
	}

	public static function get( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'spam_log' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::row( $row ) : null;
	}

	public static function of_comment( int $comment ): ?array {
		global $wpdb;
		$row = $comment ? $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'spam_log' ) . ' WHERE comment_id = %d', $comment ), ARRAY_A ) : null; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::row( $row ) : null;
	}

	private static function row( array $r ): array {
		$out = [ 'id' => (int) $r['id'], 'kind' => $r['kind'], 'comment_id' => (int) $r['comment_id'], 'verdict' => $r['verdict'], 'acted' => (bool) $r['acted'], 'score' => (int) $r['score'], 'domain' => $r['domain'], 'state' => $r['state'], 'hits' => (int) $r['hits'], 'at' => (int) $r['at'], 'reasons' => [], 'comment' => null ];
		foreach ( Db::decode( $r['reasons'] ) ?? [] as $reason ) {
			$out['reasons'][] = [ 'id' => (string) $reason['id'], 'points' => (int) $reason['points'], 'text' => Score::explain( $reason ) ];
		}
		$comment = $out['comment_id'] ? get_comment( $out['comment_id'] ) : null;
		if ( $comment ) {
			$out['comment'] = [
				'author' => $comment->comment_author,
				'text'   => wp_html_excerpt( $comment->comment_content, 400, '...' ),
				'post'   => html_entity_decode( get_the_title( (int) $comment->comment_post_ID ), ENT_QUOTES, 'UTF-8' ),
				'status' => (string) wp_get_comment_status( $comment ),
				'edit'   => admin_url( 'comment.php?action=editcomment&c=' . $comment->comment_ID ),
			];
		}
		return $out;
	}

	/** @return array{items:array[],total:int} */
	public static function query( array $args ): array {
		global $wpdb;
		$table = Db::table( 'spam_log' );
		$where = [ '1=1' ];
		$vals  = [];
		foreach ( [ 'kind', 'verdict' ] as $key ) {
			$want = array_values( array_filter( (array) ( $args[ $key ] ?? [] ), static fn( $v ) => is_string( $v ) && '' !== $v ) );
			if ( $want ) {
				$where[] = $key . ' IN (' . implode( ',', array_fill( 0, count( $want ), '%s' ) ) . ')';
				$vals    = array_merge( $vals, $want );
			}
		}
		$where = implode( ' AND ', $where );
		$by    = in_array( $args['orderby'] ?? '', [ 'at', 'score' ], true ) ? $args['orderby'] : 'at';
		$dir   = 'asc' === strtolower( (string) ( $args['order'] ?? '' ) ) ? 'ASC' : 'DESC';
		$per   = max( 1, min( 100, (int) ( $args['per_page'] ?? 25 ) ) );
		$from  = ( max( 1, (int) ( $args['page'] ?? 1 ) ) - 1 ) * $per;
		$count = "SELECT COUNT(*) FROM $table WHERE $where";
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $table WHERE $where ORDER BY $by $dir, id DESC LIMIT %d OFFSET %d", [ ...$vals, $per, $from ] ), ARRAY_A ) ?: []; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		return [ 'items' => array_map( [ self::class, 'row' ], $rows ), 'total' => (int) $wpdb->get_var( $vals ? $wpdb->prepare( $count, $vals ) : $count ) ]; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/**
	 * Messages since a time: acted on, only recorded, and called wrong by a person.
	 *
	 * @param string[] $without Kinds and verdicts that do not count.
	 */
	public static function totals( int $since, array $without = [] ): array {
		global $wpdb;
		$list = implode( ',', array_fill( 0, count( $without ), '%s' ) );
		$more = $without ? " AND kind NOT IN ($list) AND verdict NOT IN ($list)" : '';
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT SUM(IF(acted=1,hits,0)) acted, SUM(IF(acted=0,hits,0)) watched, SUM(IF(state=\'not_spam\',1,0)) wrong, SUM(IF(state=\'not_spam\' AND acted=0,1,0)) wrong_watched FROM ' . Db::table( 'spam_log' ) . ' WHERE at >= %d' . $more, [ $since, ...$without, ...$without ] ), ARRAY_A ); // phpcs:ignore
		return array_map( 'intval', $row ?: [ 'acted' => 0, 'watched' => 0, 'wrong' => 0, 'wrong_watched' => 0 ] );
	}

	/** Keeps the decision of a person: 'not_spam' or 'spam'. */
	public static function decide( int $id, string $state ): void {
		global $wpdb;
		$wpdb->update( Db::table( 'spam_log' ), [ 'state' => $state ], [ 'id' => $id ], [ '%s' ], [ '%d' ] );
	}

	public static function forget_comment( int $comment ): void {
		global $wpdb;
		$wpdb->delete( Db::table( 'spam_log' ), [ 'comment_id' => $comment ], [ '%d' ] );
	}

	/** Entries about comments that were written with an email address. */
	public static function of_email( string $email, int $page, int $per = 100 ): array {
		global $wpdb;
		return array_map( [ self::class, 'row' ], $wpdb->get_results( $wpdb->prepare( 'SELECT l.* FROM ' . Db::table( 'spam_log' ) . " l JOIN {$wpdb->comments} c ON c.comment_ID = l.comment_id WHERE c.comment_author_email = %s ORDER BY l.id LIMIT %d OFFSET %d", $email, $per, ( max( 1, $page ) - 1 ) * $per ), ARRAY_A ) ?: [] ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function prune( int $days ): void {
		global $wpdb;
		$old   = time() - max( 1, $days ) * DAY_IN_SECONDS;
		$table = Db::table( 'spam_log' );
		$wpdb->query( $wpdb->prepare( "DELETE FROM $table WHERE at < %d", $old ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'spam_texts' ) . ' WHERE last_at < %d', $old ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		self::cap( $table, 'at', self::MAX );
		self::cap( Db::table( 'spam_texts' ), "state <> '', last_at", self::TEXTS ); // What a person decided goes last.
	}

	private static function cap( string $table, string $order, int $max ): void {
		global $wpdb;
		$over = (int) $wpdb->get_var( "SELECT COUNT(*) FROM $table" ) - $max; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( $over > 0 ) {
			$wpdb->query( $wpdb->prepare( "DELETE FROM $table ORDER BY $order LIMIT %d", $over ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
	}
}
