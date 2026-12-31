<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Tripwires;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Ip;
use Alastor\Core\Plugin;
use Alastor\Core\Recovery;
use Alastor\Core\Redact;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Every alarm: one row per address, decoy and day, a finding, a line in the
 * activity log and, if the owner chose that, a ban by the firewall.
 */
final class Hits {

	/** kind => tripwire it belongs to. */
	public const KINDS = [
		'username'        => 'names',
		'file_read'       => 'file',
		'file_changed'    => 'file',
		'file_deleted'    => 'file',
		'file_added'      => 'file',
		'setting_changed' => 'setting',
		'setting_deleted' => 'setting',
		'setting_used'    => 'setting',
	];

	/** Only these come from a visitor who can be banned. */
	private const VISITOR = [ 'username', 'file_read', 'setting_used' ];

	public static function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_tripwire_hits (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  k char(32) NOT NULL,
  kind varchar(20) NOT NULL,
  detail varchar(190) NOT NULL DEFAULT '',
  ip varchar(45) NOT NULL DEFAULT '',
  agent varchar(190) NOT NULL DEFAULT '',
  banned tinyint(1) NOT NULL DEFAULT 0,
  n int(10) unsigned NOT NULL DEFAULT 1,
  first_at bigint(20) unsigned NOT NULL DEFAULT 0,
  last_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY k (k),
  KEY last_at (last_at)
) $charset;",
		];
	}

	/**
	 * Stores an alarm. Returns true when the address was banned now.
	 *
	 * @param bool $live The request itself touched the decoy. False when a check found it later: then
	 *                   the address belongs to whoever ran the check and is not stored as the culprit.
	 */
	public static function record( string $kind, string $detail, array $evidence = [], bool $live = true ): bool {
		// Visitors meet this code: an error in it is written down and never stops a sign-in or a page.
		return Plugin::guard( 'tripwires.record', static fn() => self::store( $kind, $detail, $evidence, $live ), false );
	}

	private static function store( string $kind, string $detail, array $evidence, bool $live ): bool {
		global $wpdb;
		$visitor = in_array( $kind, self::VISITOR, true );
		$ip      = ! $live || wp_doing_cron() ? '' : Ip::client();
		$agent   = $visitor ? Redact::text( Db::text( (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ), 180 ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		$detail  = Db::text( $detail, 190 );
		$table   = Db::table( 'tripwire_hits' );
		$key     = md5( implode( '|', [ $kind, $detail, $ip, gmdate( 'Ymd' ) ] ) );
		$rows    = $wpdb->query( $wpdb->prepare( "INSERT INTO $table (k, kind, detail, ip, agent, n, first_at, last_at) VALUES (%s, %s, %s, %s, %s, 1, %d, %d) ON DUPLICATE KEY UPDATE n = n + 1, last_at = VALUES(last_at)", $key, $kind, $detail, $ip, Db::text( $agent, 190 ), time(), time() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$banned  = $visitor && self::ban( self::KINDS[ $kind ], $kind, $ip );
		if ( $banned ) {
			$wpdb->query( $wpdb->prepare( "UPDATE $table SET banned = 1 WHERE k = %s", $key ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
		// The same address and decoy again on the same day only raises the number.
		if ( 2 === $rows ) {
			return $banned;
		}
		Audit::log( 'tripwire.' . $kind, $detail, $banned ? 'blocked' : 'info', array_filter( [ 'ip' => $ip, 'note' => $live ? '' : 'Found by a check. The user and address of this entry ran the check and did not necessarily touch the decoy.' ] ) + $evidence, 'username' === $kind ? 'notice' : 'warning' );
		Findings::upsert( self::finding( $kind, $detail, $ip, $evidence ) );
		return $banned;
	}

	/** Bans through the firewall. Never a signed-in administrator, a recovery visitor or a claimed search engine. */
	private static function ban( string $wire, string $kind, string $ip ): bool {
		if ( '' === $ip || ! Settings::get( "tripwires.{$wire}_ban" ) || ! class_exists( \Alastor\Firewall\Bans::class )
			|| Plugin::firewall_disabled() || Recovery::bypass() || Recovery::protects_ip( $ip ) || isset( $_GET['alastor_recovery'] ) // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Every request is looked at, also from visitors without a nonce. The code that acts on it does its own check.
			|| self::is_admin() || \Alastor\Firewall\Bots::claimed( (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ) ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			return false;
		}
		return \Alastor\Firewall\Bans::add( $ip, self::label( $kind ), (int) Settings::get( 'tripwires.ban_minutes' ) * MINUTE_IN_SECONDS, 'AL-TW-' . strtoupper( $wire ) );
	}

	public static function is_admin(): bool {
		return current_user_can( Plugin::CAP ) || current_user_can( 'manage_options' );
	}

	public static function label( string $kind ): string {
		return match ( $kind ) {
			'username'        => __( 'Login try with a decoy user name', 'alastor' ),
			'file_read'       => __( 'Decoy file opened over the web', 'alastor' ),
			'file_changed'    => __( 'Decoy file changed', 'alastor' ),
			'file_deleted'    => __( 'Decoy file deleted', 'alastor' ),
			'file_added'      => __( 'New file next to the decoy file', 'alastor' ),
			'setting_changed' => __( 'Decoy setting changed', 'alastor' ),
			'setting_deleted' => __( 'Decoy setting deleted', 'alastor' ),
			'setting_used'    => __( 'Value of the decoy setting sent to this site', 'alastor' ),
			default           => $kind,
		};
	}

	private static function finding( string $kind, string $detail, string $ip, array $evidence ): array {
		$disk  = __( 'Run a full malware scan and look at the return paths. Then change the passwords of all administrators and of your hosting account, unless you know who did this.', 'alastor' );
		$data  = __( 'Someone or something with access to the database did this. Check administrators, plugins and the database password, unless you know who did it.', 'alastor' );
		$clean = __( 'A person, a clean-up plugin, a site move or a restored backup can cause this as well.', 'alastor' );
		[ $severity, $confidence, $reason, $advice, $limit ] = match ( $kind ) {
			'username'        => [ 'low', 'high', __( 'Somebody tried to sign in with a name that no account of this site has. Only a person or program that guesses names does that.', 'alastor' ), __( 'Nothing is broken. If it happens often, switch on the ban for this tripwire, and use two-step login for administrators.', 'alastor' ), __( 'A person who forgot their user name can do this once.', 'alastor' ) ],
			'file_read'       => [ 'high', 'high', __( 'Somebody opened the decoy file or its folder over the web. No page links to it and its name is random, so the visitor learned the name from the files or the database of this site.', 'alastor' ), $disk, __( 'A person you gave the address to, or a tool of your host that lists files, can cause this as well.', 'alastor' ) ],
			'file_changed'    => [ 'high', 'high', __( 'No part of WordPress writes to the decoy file or its folder. Malware that changes many files at once does.', 'alastor' ), $disk, $clean ],
			'file_added'      => [ 'high', 'high', __( 'A file appeared in the folder of the decoy file. Nothing on this site has a reason to write there. Some malware puts a copy of itself into every folder.', 'alastor' ), $disk, $clean ],
			'file_deleted'    => [ 'medium', 'medium', __( 'The decoy file or its folder is gone. No part of WordPress removes it.', 'alastor' ), $disk, $clean ],
			'setting_changed' => [ 'high', 'medium', __( 'No plugin or theme uses this setting, so nothing should change it.', 'alastor' ), $data, $clean ],
			'setting_deleted' => [ 'medium', 'medium', __( 'No plugin or theme uses this setting, so nothing should remove it.', 'alastor' ), $data, $clean ],
			'setting_used'    => [ 'critical', 'high', __( 'The random value of the decoy setting arrived in a request. It is stored only in the database of this site, so the sender has read the database or a copy of it.', 'alastor' ), __( 'Treat the database as read by a stranger: change the passwords of all users with rights, the database password, the WordPress salts and every key stored in plugins. Look for open backups too.', 'alastor' ), __( 'A person with a copy of the database, for example a developer who tests, can cause this as well.', 'alastor' ) ],
		};
		return [
			'module'         => 'tripwires',
			'type'           => 'tripwires.' . $kind,
			'rule_id'        => 'AL-TW-' . strtoupper( str_replace( '_', '-', $kind ) ),
			'rule_version'   => '1',
			'title'          => self::label( $kind ),
			'severity'       => $severity,
			'confidence'     => $confidence,
			'method'         => 'behaviour',
			'object_type'    => [ 'names' => 'request', 'file' => 'file', 'setting' => 'option' ][ self::KINDS[ $kind ] ],
			'object'         => $detail,
			'reason'         => $reason,
			'evidence'       => array_filter( [ 'ip' => $ip, 'time' => gmdate( 'Y-m-d H:i:s' ) . ' UTC' ] ) + $evidence,
			'recommendation' => $advice,
			'limitation'     => $limit,
		];
	}

	/** @return array{items:array[],total:int} */
	public static function query( array $a ): array {
		global $wpdb;
		$table = Db::table( 'tripwire_hits' );
		$per   = max( 1, min( 100, (int) ( $a['per_page'] ?? 25 ) ) );
		$page  = max( 1, (int) ( $a['page'] ?? 1 ) );
		$kinds = array_keys( self::KINDS, (string) ( $a['wire'] ?? '' ), true );
		$where = $kinds ? 'WHERE kind IN (' . implode( ',', array_fill( 0, count( $kinds ), '%s' ) ) . ')' : 'WHERE %d = 1';
		$args  = $kinds ?: [ 1 ];
		$rows  = (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, kind, detail, ip, agent, banned, n, first_at, last_at FROM $table $where ORDER BY last_at DESC, id DESC LIMIT %d OFFSET %d", array_merge( $args, [ $per, ( $page - 1 ) * $per ] ) ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		return [
			'items' => array_map( static fn( $r ) => [ 'id' => (int) $r['id'], 'label' => self::label( $r['kind'] ), 'banned' => (bool) $r['banned'], 'n' => (int) $r['n'], 'first_at' => (int) $r['first_at'], 'last_at' => (int) $r['last_at'] ] + $r, $rows ),
			'total' => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $table $where", $args ) ), // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers. The placeholders are made to fit the number of values.
		];
	}

	/** Rows and newest alarm per tripwire since a time. */
	public static function totals( int $since ): array {
		global $wpdb;
		$out = array_fill_keys( [ 'names', 'file', 'setting' ], [ 'count' => 0, 'last_at' => null ] );
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( 'SELECT kind, SUM(n) AS n, MAX(last_at) AS t FROM ' . Db::table( 'tripwire_hits' ) . ' WHERE last_at > %d GROUP BY kind', $since ), ARRAY_A ) as $r ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$wire = self::KINDS[ $r['kind'] ] ?? '';
			if ( isset( $out[ $wire ] ) ) {
				$out[ $wire ] = [ 'count' => $out[ $wire ]['count'] + (int) $r['n'], 'last_at' => max( (int) $out[ $wire ]['last_at'], (int) $r['t'] ) ];
			}
		}
		return $out;
	}

	/** Keeps 90 days and at most the newest 20,000 rows. */
	public static function purge(): void {
		global $wpdb;
		$table = Db::table( 'tripwire_hits' );
		$wpdb->query( $wpdb->prepare( "DELETE FROM $table WHERE last_at < %d", time() - 90 * DAY_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$edge = (int) $wpdb->get_var( "SELECT id FROM $table ORDER BY id DESC LIMIT 1 OFFSET 20000" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( $edge ) {
			$wpdb->query( $wpdb->prepare( "DELETE FROM $table WHERE id <= %d", $edge ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
	}
}
