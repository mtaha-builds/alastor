<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Login;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.

use Alastor\Core\Audit;
use Alastor\Core\Crypto;
use Alastor\Core\Db;
use Alastor\Core\Ip;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The sign-in log and the counters behind delays and lockouts. Counting is one
 * SQL statement, so many attempts at the same moment cannot slip past a limit.
 */
final class Store {

	private const LONGEST = DAY_IN_SECONDS;

	/** IPv6 users hold a whole /64 network, so that is what is counted. */
	public static function ip_subject( string $ip ): string {
		$ip = Ip::normalize( $ip );
		if ( ! str_contains( $ip, ':' ) ) {
			return $ip;
		}
		return inet_ntop( substr( (string) inet_pton( $ip ), 0, 8 ) . str_repeat( "\0", 8 ) ) . '/64';
	}

	/** The same account counts once, whether its name or its email address was typed. Unknown names may be passwords, so their hash needs the key of this site. */
	public static function user_subject( string $name ): array {
		$name = trim( $name );
		$user = get_user_by( 'login', $name ) ?: ( str_contains( $name, '@' ) ? get_user_by( 'email', $name ) : false );
		return $user ? [ 'user:' . $user->ID, $user ] : [ 'name:' . substr( Crypto::hmac( mb_strtolower( $name ), 'login_name' ), 0, 40 ), null ];
	}

	/** People sometimes type their password into the name field, so unknown names are shortened unless they are common guesses. */
	public static function shown_name( string $name, ?\WP_User $user ): string {
		if ( $user ) {
			return $user->user_login;
		}
		$name = sanitize_text_field( $name );
		if ( in_array( strtolower( $name ), [ 'admin', 'administrator', 'root', 'test', 'user', 'demo', 'webmaster', 'wordpress', 'editor', 'info', 'support' ], true ) ) {
			return $name;
		}
		return mb_substr( $name, 0, 2 ) . '…';
	}

	public static function log( string $name, int $user_id, string $result, string $reason, string $channel ): void {
		global $wpdb;
		$wpdb->insert( Db::table( 'login_log' ), [
			'created_at' => time(),
			'name'       => mb_substr( $name, 0, 60 ),
			'user_id'    => $user_id,
			'ip'         => Ip::client(),
			'channel'    => $channel,
			'result'     => $result,
			'reason'     => substr( $reason, 0, 40 ),
			'agent'      => mb_substr( sanitize_text_field( (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ) ), 0, 190 ), // phpcs:ignore
		] );
	}

	/** Wrong passwords for an account in the last day, since somebody last signed in to it. */
	public static function failures( int $user_id ): int {
		global $wpdb;
		$t    = Db::table( 'login_log' );
		$from = time() - DAY_IN_SECONDS;
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $t WHERE user_id = %d AND result = 'failed' AND channel <> 'app' AND RIGHT(reason, 4) <> 'code' AND created_at > %d AND id > (SELECT COALESCE(MAX(s.id),0) FROM $t s WHERE s.user_id = %d AND s.result = 'success' AND s.created_at > %d)", $user_id, $from, $user_id, $from ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- The name of the table comes from a fixed list in the code; values are prepared.
	}

	/**
	 * Counts one failure and returns the row. When the limit is reached the subject is locked; every further
	 * lockout within a week lasts twice as long, up to one day.
	 *
	 * @param array{limit:int,window:int,lock:int,delay?:bool,never_lock?:bool,user_id?:int,label?:string} $rule Times in seconds.
	 */
	public static function fail( string $kind, string $subject, array $rule ): array {
		global $wpdb;
		$t   = Db::table( 'login_locks' );
		$now = time();
		$old = $now - $rule['window'];
		$wpdb->query( $wpdb->prepare( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			"INSERT INTO $t (kind, subject, label, user_id, fails, since, last_at) VALUES (%s, %s, %s, %d, 1, %d, %d)
			ON DUPLICATE KEY UPDATE fails = IF(since < %d, 1, fails + 1), since = IF(since < %d, %d, since),
			times = IF(last_at < %d, 0, times), last_at = %d",
			$kind, $subject, mb_substr( $rule['label'] ?? '', 0, 60 ), $rule['user_id'] ?? 0, $now, $now, $old, $old, $now, $now - WEEK_IN_SECONDS, $now
		) );
		$row = self::row( $kind, $subject );
		if ( ! $row ) {
			return [ 'fails' => 1, 'locked_until' => 0, 'wait_until' => 0, 'new_lock' => false ];
		}
		$row['new_lock'] = false;
		if ( $row['fails'] >= $rule['limit'] && empty( $rule['never_lock'] ) ) {
			$until = $now + min( self::LONGEST, $rule['lock'] * 2 ** min( 8, $row['times'] ) );
			$row['new_lock'] = 1 === $wpdb->query( $wpdb->prepare( "UPDATE $t SET locked_until = %d, times = times + 1, fails = 0, since = %d, wait_until = 0 WHERE id = %d AND locked_until <= %d", $until, $now, $row['id'], $now ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$row['locked_until'] = $until;
		} elseif ( ! empty( $rule['delay'] ) && $row['fails'] >= 3 ) {
			$row['wait_until'] = $now + min( 60, 2 ** min( 6, $row['fails'] - 3 ) );
			$wpdb->update( $t, [ 'wait_until' => $row['wait_until'] ], [ 'id' => $row['id'] ] );
		}
		return $row;
	}

	public static function row( string $kind, string $subject ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'login_locks' ) . ' WHERE kind = %s AND subject = %s', $kind, $subject ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::typed( $row ) : null;
	}

	/** Counts a refused request and tells whether this one should get a line in the log: at most one a minute. */
	public static function refused( int $id ): bool {
		global $wpdb;
		$t = Db::table( 'login_locks' );
		$wpdb->query( $wpdb->prepare( "UPDATE $t SET blocked = blocked + 1 WHERE id = %d", $id ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return 1 === $wpdb->query( $wpdb->prepare( "UPDATE $t SET logged_at = %d WHERE id = %d AND logged_at < %d", time(), $id, time() - MINUTE_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function clear( string $kind, string $subject ): void {
		global $wpdb;
		$wpdb->delete( Db::table( 'login_locks' ), [ 'kind' => $kind, 'subject' => $subject ] );
	}

	/** Answers alastor_unlock. */
	public static function unlock( array $c ): void {
		global $wpdb;
		$t = Db::table( 'login_locks' );
		if ( ! empty( $c['all'] ) ) {
			$wpdb->query( "DELETE FROM $t" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			return;
		}
		if ( ! empty( $c['ip'] ) ) {
			self::clear( 'ip', self::ip_subject( $c['ip'] ) );
		}
		if ( ! empty( $c['user_id'] ) ) {
			$wpdb->delete( $t, [ 'user_id' => (int) $c['user_id'] ] );
		}
	}

	public static function locks(): array {
		global $wpdb;
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'login_locks' ) . " WHERE kind IN ('ip','user') AND (locked_until > %d OR last_at > %d) ORDER BY locked_until DESC, last_at DESC LIMIT 500", time(), time() - DAY_IN_SECONDS ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return array_map( [ self::class, 'typed' ], $rows );
	}

	public static function release( int $id ): bool {
		global $wpdb;
		$t   = Db::table( 'login_locks' );
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $t WHERE id = %d", $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( ! $row ) {
			return false;
		}
		$wpdb->delete( $t, [ 'id' => $id ] );
		Audit::log( 'login.unlocked', 'ip' === $row['kind'] ? $row['subject'] : $row['label'], 'success', [ 'kind' => $row['kind'] ], 'notice' );
		return true;
	}

	public static function query( array $a ): array {
		global $wpdb;
		$t     = Db::table( 'login_log' );
		$where = [ '1=1' ];
		$args  = [];
		foreach ( [ 'result', 'channel' ] as $key ) {
			if ( ! empty( $a[ $key ] ) ) {
				$list    = array_map( 'strval', (array) $a[ $key ] );
				$where[] = "$key IN (" . implode( ',', array_fill( 0, count( $list ), '%s' ) ) . ')';
				array_push( $args, ...$list );
			}
		}
		if ( ! empty( $a['user_id'] ) ) {
			$where[] = 'user_id = %d';
			$args[]  = (int) $a['user_id'];
		}
		if ( ! empty( $a['search'] ) ) {
			$like    = '%' . $wpdb->esc_like( $a['search'] ) . '%';
			$where[] = '(name LIKE %s OR ip LIKE %s)';
			array_push( $args, $like, $like );
		}
		$sql   = implode( ' AND ', $where );
		$per   = min( 100, max( 1, (int) ( $a['per_page'] ?? 25 ) ) );
		$start = ( max( 1, (int) ( $a['page'] ?? 1 ) ) - 1 ) * $per;
		$total = "SELECT COUNT(*) FROM $t WHERE $sql";
		$items = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $t WHERE $sql ORDER BY id DESC LIMIT %d OFFSET %d", [ ...$args, $per, $start ] ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		return [
			'items' => array_map( static fn( $r ) => [ 'id' => (int) $r['id'], 'created_at' => (int) $r['created_at'], 'user_id' => (int) $r['user_id'], 'reason_text' => self::reason( $r['reason'] ), 'device' => Devices::name( $r['agent'] ) ] + $r, $items ),
			'total' => (int) $wpdb->get_var( $args ? $wpdb->prepare( $total, $args ) : $total ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		];
	}

	/** Count per result since a time. */
	public static function totals( int $since ): array {
		global $wpdb;
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT result, COUNT(*) n FROM ' . Db::table( 'login_log' ) . ' WHERE created_at >= %d GROUP BY result', $since ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return array_map( 'intval', array_column( $rows, 'n', 'result' ) ) + [ 'success' => 0, 'failed' => 0, 'blocked' => 0 ];
	}

	/** Failed and refused attempts per day of the site's time zone, oldest first. */
	public static function days( int $count ): array {
		global $wpdb;
		$zone  = wp_timezone();
		$first = new \DateTimeImmutable( 'today -' . ( $count - 1 ) . ' days', $zone );
		$shift = $zone->getOffset( new \DateTimeImmutable( 'now' ) );
		$rows  = $wpdb->get_results( $wpdb->prepare( 'SELECT FLOOR((created_at + %d) / 86400) d, result, COUNT(*) n FROM ' . Db::table( 'login_log' ) . ' WHERE created_at >= %d GROUP BY d, result', $shift, $first->getTimestamp() ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$by    = [];
		foreach ( $rows as $r ) {
			$by[ (int) $r['d'] ][ $r['result'] ] = (int) $r['n'];
		}
		$out = [];
		for ( $i = 0; $i < $count; $i++ ) {
			$time  = $first->modify( "+$i days" )->getTimestamp();
			$day   = $by[ intdiv( $time + $shift + 7200, 86400 ) ] ?? [];
			$out[] = [ 'time' => $time, 'failed' => $day['failed'] ?? 0, 'blocked' => $day['blocked'] ?? 0 ];
		}
		return $out;
	}

	public static function purge(): void {
		global $wpdb;
		$days = max( 1, (int) Settings::get( 'login.log_days', 30 ) );
		do {
			$gone = (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'login_log' ) . ' WHERE created_at < %d LIMIT 5000', time() - $days * DAY_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		} while ( 5000 === $gone );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . Db::table( 'login_locks' ) . ' WHERE locked_until < %d AND last_at < %d', time(), time() - WEEK_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function reason( string $code ): string {
		return match ( $code ) {
			'incorrect_password'  => __( 'Wrong password', 'alastor' ),
			'invalid_username', 'invalid_email' => __( 'No such account', 'alastor' ),
			'alastor_locked'        => __( 'Address locked', 'alastor' ),
			'alastor_locked_user'   => __( 'Account locked for unknown addresses', 'alastor' ),
			'alastor_wait'          => __( 'Too soon after a failed attempt', 'alastor' ),
			'alastor_code'          => __( 'Password right, second step wrong', 'alastor' ),
			'alastor_two_step'      => __( 'Password right, two-step login needs the login page', 'alastor' ),
			'alastor_xmlrpc'        => __( 'XML-RPC accepts application passwords only', 'alastor' ),
			'alastor_captcha'       => __( 'CAPTCHA not solved', 'alastor' ),
			'alastor_geo_blocked'   => __( 'Country or address list not allowed', 'alastor' ),
			'alastor_geo_wait'      => __( 'Password right, waiting for the code from the email', 'alastor' ),
			'alastor_geo_code'      => __( 'Password right, wrong code from the email', 'alastor' ),
			'alastor_lockdown'      => __( 'Sign-in paused by the lockdown', 'alastor' ),
			'alastor_session_paused' => __( 'Session paused by the session guard', 'alastor' ),
			'passkey'             => __( 'Passkey', 'alastor' ),
			'alastor_passkey'       => __( 'Passkey not accepted', 'alastor' ),
			'totp'                => __( 'Password and authenticator code', 'alastor' ),
			'recovery_code'       => __( 'Password and recovery code', 'alastor' ),
			'email_code'          => __( 'Password and code from the email', 'alastor' ),
			'alastor_waiting'       => __( 'Password right, account waits for approval', 'alastor' ),
			'trusted_device'      => __( 'Password on a trusted device', 'alastor' ),
			'enrolled'            => __( 'Password, then two-step login set up', 'alastor' ),
			'password'            => __( 'Password', 'alastor' ),
			default               => $code,
		};
	}

	private static function typed( array $row ): array {
		foreach ( [ 'id', 'user_id', 'fails', 'since', 'last_at', 'wait_until', 'locked_until', 'times', 'blocked', 'logged_at' ] as $key ) {
			$row[ $key ] = (int) $row[ $key ];
		}
		return $row;
	}
}
