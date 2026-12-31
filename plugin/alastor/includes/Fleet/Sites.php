<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Crypto;
use Alastor\Core\Db;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The connected sites, as the hub stores them. State: active, left (the site
 * ended the connection), ended (the hub did; kept until the site has been told).
 */
final class Sites {

	public const MAX = 500;

	public static function t( string $name = 'sites' ): string {
		return Db::table( 'fleet_' . $name );
	}

	public static function schema( string $charset, string $p ): array {
		return [
			"CREATE TABLE {$p}alastor_fleet_codes (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  uid char(32) NOT NULL DEFAULT '',
  secret text NOT NULL,
  hub_secret text NOT NULL,
  hub_public varchar(60) NOT NULL DEFAULT '',
  label varchar(100) NOT NULL DEFAULT '',
  created_by bigint(20) unsigned NOT NULL DEFAULT 0,
  until bigint(20) unsigned NOT NULL DEFAULT 0,
  used_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY uid (uid)
) $charset;",
			"CREATE TABLE {$p}alastor_fleet_sites (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  uid char(32) NOT NULL DEFAULT '',
  state varchar(10) NOT NULL DEFAULT 'active',
  name varchar(150) NOT NULL DEFAULT '',
  url varchar(500) NOT NULL DEFAULT '',
  label varchar(100) NOT NULL DEFAULT '',
  rights varchar(100) NOT NULL DEFAULT '',
  site_public varchar(60) NOT NULL DEFAULT '',
  hub_secret text NOT NULL,
  hub_public varchar(60) NOT NULL DEFAULT '',
  paired_at bigint(20) unsigned NOT NULL DEFAULT 0,
  contact_at bigint(20) unsigned NOT NULL DEFAULT 0,
  ended_at bigint(20) unsigned NOT NULL DEFAULT 0,
  silent_told tinyint(1) unsigned NOT NULL DEFAULT 0,
  facts text NULL,
  status longtext NULL,
  template_id bigint(20) unsigned NOT NULL DEFAULT 0,
  drift_told varchar(40) NOT NULL DEFAULT '',
  record_tag bigint(20) unsigned NOT NULL DEFAULT 0,
  record_no int(10) unsigned NOT NULL DEFAULT 0,
  record_part int(10) unsigned NOT NULL DEFAULT 0,
  record_at bigint(20) unsigned NOT NULL DEFAULT 0,
  record_files int(10) unsigned NOT NULL DEFAULT 0,
  record_skipped int(10) unsigned NOT NULL DEFAULT 0,
  record_parts text NULL,
  compared_at bigint(20) unsigned NOT NULL DEFAULT 0,
  compare_due tinyint(1) unsigned NOT NULL DEFAULT 0,
  files_bad int(10) unsigned NOT NULL DEFAULT 0,
  files_new int(10) unsigned NOT NULL DEFAULT 0,
  reach_at bigint(20) unsigned NOT NULL DEFAULT 0,
  reach_ok bigint(20) unsigned NOT NULL DEFAULT 0,
  reach_down bigint(20) unsigned NOT NULL DEFAULT 0,
  reach_fails smallint(5) unsigned NOT NULL DEFAULT 0,
  reach_told tinyint(1) unsigned NOT NULL DEFAULT 0,
  reach_state varchar(10) NOT NULL DEFAULT '',
  reach_why varchar(10) NOT NULL DEFAULT '',
  reach_code smallint(5) unsigned NOT NULL DEFAULT 0,
  cert_until bigint(20) unsigned NOT NULL DEFAULT 0,
  cert_warn bigint(20) unsigned NOT NULL DEFAULT 0,
  cert_told bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY uid (uid),
  KEY state (state)
) $charset;",
			"CREATE TABLE {$p}alastor_fleet_nonces (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  nonce char(64) NOT NULL DEFAULT '',
  at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY nonce (nonce),
  KEY at (at)
) $charset;",
			"CREATE TABLE {$p}alastor_fleet_tasks (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  site_id bigint(20) unsigned NOT NULL DEFAULT 0,
  batch char(16) NOT NULL DEFAULT '',
  kind varchar(20) NOT NULL DEFAULT '',
  label varchar(190) NOT NULL DEFAULT '',
  args text NULL,
  state varchar(10) NOT NULL DEFAULT 'queued',
  message varchar(500) NOT NULL DEFAULT '',
  tries tinyint(3) unsigned NOT NULL DEFAULT 0,
  created_by bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  sent_at bigint(20) unsigned NOT NULL DEFAULT 0,
  done_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY site_state (site_id,state),
  KEY batch (batch)
) $charset;",
			"CREATE TABLE {$p}alastor_fleet_sets (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  kind varchar(10) NOT NULL DEFAULT 'template',
  name varchar(100) NOT NULL DEFAULT '',
  data longtext NULL,
  updated_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY kind (kind)
) $charset;",
			"CREATE TABLE {$p}alastor_fleet_files (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  site_id bigint(20) unsigned NOT NULL DEFAULT 0,
  path_hash char(40) NOT NULL DEFAULT '',
  path text NOT NULL,
  size bigint(20) unsigned NOT NULL DEFAULT 0,
  sha256 char(64) NOT NULL DEFAULT '',
  md5 char(32) NOT NULL DEFAULT '',
  since bigint(20) unsigned NOT NULL DEFAULT 0,
  seen int(10) unsigned NOT NULL DEFAULT 0,
  official tinyint(3) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY one (site_id,path_hash),
  KEY official (site_id,official)
) $charset;",
			"CREATE TABLE {$p}alastor_fleet_changes (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  site_id bigint(20) unsigned NOT NULL DEFAULT 0,
  path_hash char(40) NOT NULL DEFAULT '',
  path text NOT NULL,
  kind varchar(10) NOT NULL DEFAULT '',
  old_hash char(64) NOT NULL DEFAULT '',
  new_hash char(64) NOT NULL DEFAULT '',
  at bigint(20) unsigned NOT NULL DEFAULT 0,
  official tinyint(3) unsigned NOT NULL DEFAULT 0,
  reviewed_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY site_at (site_id,at),
  KEY site_path (site_id,path_hash)
) $charset;",
			"CREATE TABLE {$p}alastor_fleet_days (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  site_id bigint(20) unsigned NOT NULL DEFAULT 0,
  day int(10) unsigned NOT NULL DEFAULT 0,
  level varchar(10) NOT NULL DEFAULT '',
  critical int(10) unsigned NOT NULL DEFAULT 0,
  high int(10) unsigned NOT NULL DEFAULT 0,
  medium int(10) unsigned NOT NULL DEFAULT 0,
  low int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY one (site_id,day)
) $charset;",
			"CREATE TABLE {$p}alastor_fleet_looks (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  site_id bigint(20) unsigned NOT NULL DEFAULT 0,
  at bigint(20) unsigned NOT NULL DEFAULT 0,
  state varchar(10) NOT NULL DEFAULT '',
  code smallint(5) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY site_at (site_id,at),
  KEY at (at)
) $charset;",
		];
	}

	/* ---------- Codes ---------- */

	/** A new one-time code. It is shown once; the hub keeps its secret encrypted until it is used or expires. */
	public static function code( string $label, array $asks ): array|\WP_Error {
		global $wpdb;
		$rest  = rest_url( '/' );
		$local = Wire::local( $rest );
		if ( ! $local && 'https' !== wp_parse_url( $rest, PHP_URL_SCHEME ) ) {
			return new \WP_Error( 'alastor_fleet_https', __( 'A hub needs https. Set up a certificate for this site first; many hosts offer one for free.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( ! $local && ! in_array( wp_parse_url( $rest, PHP_URL_PORT ), [ null, 443 ], true ) ) {
			return new \WP_Error( 'alastor_fleet_https', __( 'A hub needs an address on the standard https port.', 'alastor' ), [ 'status' => 409 ] );
		}
		$n = (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . self::t() . " WHERE state = 'active'" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( $n >= self::MAX ) {
			/* translators: %d: number of sites. */
			return new \WP_Error( 'alastor_fleet_full', sprintf( __( 'A hub looks after at most %d sites.', 'alastor' ), self::MAX ), [ 'status' => 409 ] );
		}
		$keys   = Sign::pair();
		$uid    = bin2hex( random_bytes( 16 ) );
		$secret = bin2hex( random_bytes( 32 ) );
		$until  = time() + Code::MINUTES * MINUTE_IN_SECONDS;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . self::t( 'codes' ) . ' WHERE until < %d', time() - HOUR_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$ok = $wpdb->insert( self::t( 'codes' ), [ 'uid' => $uid, 'secret' => Crypto::encrypt( $secret ), 'hub_secret' => Crypto::encrypt( $keys['secret'] ), 'hub_public' => $keys['public'], 'label' => $label, 'created_by' => get_current_user_id(), 'until' => $until ] );
		if ( ! $ok ) {
			return new \WP_Error( 'alastor_db', __( 'The code could not be stored in the database.', 'alastor' ), [ 'status' => 500 ] );
		}
		Audit::log( 'fleet.code', $label ?: __( 'without a name', 'alastor' ), 'success', [ 'minutes' => Code::MINUTES ] );
		return [
			'code'    => Code::write( [ 'id' => $uid, 'secret' => $secret, 'key' => $keys['public'], 'rest' => $rest, 'name' => self::own_name(), 'until' => $until, 'asks' => Rights::clean( $asks ) ] ),
			'uid'     => $uid,
			'until'   => $until,
			'key'     => Sign::short( $keys['public'] ),
			'local'   => $local,
		];
	}

	/** Has the site with this code arrived? The screen asks this while it shows the code. */
	public static function code_state( string $uid ): array {
		global $wpdb;
		$site = self::by_uid( $uid );
		if ( $site ) {
			return [ 'state' => 'used', 'site' => (int) $site['id'], 'name' => $site['name'] ];
		}
		$until = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT until FROM ' . self::t( 'codes' ) . ' WHERE uid = %s AND used_at = 0', $uid ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [ 'state' => $until > time() ? 'waiting' : 'expired', 'site' => 0, 'name' => '' ];
	}

	public static function open_code( string $uid ): ?array {
		global $wpdb;
		return $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . self::t( 'codes' ) . ' WHERE uid = %s AND used_at = 0 AND until >= %d', $uid, time() ), ARRAY_A ) ?: null; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Uses up a code and stores the site. Of two requests at the same time only one gets through. */
	public static function join( array $code, string $public, string $url, array $rights, array $status ): bool {
		global $wpdb;
		$mine = $wpdb->query( $wpdb->prepare( 'UPDATE ' . self::t( 'codes' ) . " SET used_at = %d, secret = '', hub_secret = '' WHERE id = %d AND used_at = 0", time(), $code['id'] ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( 1 !== $mine ) {
			return false;
		}
		$clean = Status::clean( $status, $url );
		$ok    = $wpdb->insert( self::t(), [
			'uid'         => $code['uid'],
			'name'        => $clean['name'] ?: (string) wp_parse_url( $url, PHP_URL_HOST ),
			'url'         => $url,
			'label'       => $code['label'],
			'rights'      => implode( ',', $rights ),
			'site_public' => $public,
			'hub_secret'  => $code['hub_secret'],
			'hub_public'  => $code['hub_public'],
			'paired_at'   => time(),
		] );
		if ( ! $ok ) {
			return false;
		}
		$site = self::by_uid( $code['uid'] );
		self::report( $site, $clean, $rights );
		Audit::log( 'fleet.site_connected', $url, 'success', [ 'rights' => $rights ], 'notice' );
		return true;
	}

	/* ---------- Rows ---------- */

	public static function get( int $id ): ?array {
		global $wpdb;
		return $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . self::t() . ' WHERE id = %d', $id ), ARRAY_A ) ?: null; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function by_uid( string $uid ): ?array {
		global $wpdb;
		return $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . self::t() . ' WHERE uid = %s', $uid ), ARRAY_A ) ?: null; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Every listed site without its long status. */
	public static function all(): array {
		global $wpdb;
		return (array) $wpdb->get_results( 'SELECT id,uid,state,name,url,label,rights,paired_at,contact_at,ended_at,facts,template_id,record_at,record_files,record_skipped,compared_at,files_bad,files_new,reach_at,reach_ok,reach_down,reach_state,reach_why,reach_code,cert_until,cert_warn FROM ' . self::t() . " WHERE state <> 'ended' ORDER BY id LIMIT 1000", ARRAY_A ); // phpcs:ignore
	}

	public static function update( int $id, array $data ): void {
		global $wpdb;
		$wpdb->update( self::t(), $data, [ 'id' => $id ] );
	}

	/**
	 * Counts one more in this hour. True when it is too many: a site that was broken into must
	 * not keep the hub busy. The database counts, so requests at the same time count too.
	 */
	public static function often( int $id, string $what, int $max ): bool {
		global $wpdb;
		$key  = "alastor_fleet_n_{$id}_{$what}";
		$hour = intdiv( time(), HOUR_IN_SECONDS );
		$wpdb->query( $wpdb->prepare( "INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'off') ON DUPLICATE KEY UPDATE option_value = IF( SUBSTRING_INDEX(option_value, ':', 1) = %s, CONCAT( %s, ':', SUBSTRING_INDEX(option_value, ':', -1) + 1 ), VALUES(option_value) )", $key, "$hour:1", (string) $hour, (string) $hour ) );
		return (int) explode( ':', (string) $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $key ) ) . ':0' )[1] > $max;
	}

	/** This site is no hub any more: what disconnected sites and unused codes left goes too. */
	public static function clear(): void {
		global $wpdb;
		foreach ( (array) $wpdb->get_col( 'SELECT id FROM ' . self::t() ) as $id ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			self::drop( (int) $id );
		}
		$wpdb->query( 'DELETE FROM ' . self::t( 'codes' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$wpdb->query( 'DELETE FROM ' . self::t( 'nonces' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** Stores what a site reported. */
	public static function report( array $site, array $clean, array $rights ): void {
		global $wpdb;
		$facts = array_diff_key( $clean, array_flip( [ 'findings', 'software', 'holes' ] ) );
		$holes = [ 'urgent' => 0, 'other' => 0, 'exploited' => 0, 'fixable' => 0 ];
		foreach ( (array) $clean['holes'] as $h ) {
			++$holes[ in_array( $h['severity'], [ 'critical', 'high' ], true ) || $h['exploited'] ? 'urgent' : 'other' ];
			$holes['exploited'] += $h['exploited'] ? 1 : 0;
			$holes['fixable']   += '' !== $h['fixed'] ? 1 : 0;
		}
		$facts['holes']   = null === $clean['holes'] ? null : $holes;
		$facts['updates'] = count( array_filter( $clean['software'], static fn( $s ) => '' !== $s['update'] ) );
		$new              = [
			'name'        => $clean['name'] ?: $site['name'],
			'rights'      => implode( ',', $rights ),
			'contact_at'  => time(),
			'silent_told' => 0,
			'facts'       => Db::encode( $facts ),
			'status'      => Db::encode( $clean ),
		];
		if ( $site['rights'] !== $new['rights'] ) {
			Audit::log( 'fleet.site_rights', $site['url'], 'info', [ 'from' => $site['rights'], 'to' => $new['rights'] ], 'notice' );
		}
		self::update( (int) $site['id'], $new );
		$site  = $new + $site;
		if ( $site['reach_at'] && ! Reach::allowed( $site ) ) {
			Reach::forget( $site );
		}
		$level = Posture::of( $site )['level'];
		$open  = $clean['open'];
		$wpdb->query( $wpdb->prepare( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			'INSERT INTO ' . self::t( 'days' ) . ' (site_id,day,level,critical,high,medium,low) VALUES (%d,%d,%s,%d,%d,%d,%d) ON DUPLICATE KEY UPDATE level=VALUES(level),critical=VALUES(critical),high=VALUES(high),medium=VALUES(medium),low=VALUES(low)', // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$site['id'], (int) wp_date( 'Ymd' ), $level, $open['critical'], $open['high'], $open['medium'], $open['low']
		) );
		self::watch_drift( $site, $clean['settings'] );
	}

	/** Tells the owner of the hub once when a site falls below its template. */
	private static function watch_drift( array $site, array $settings ): void {
		$below = self::drift( $site, $settings );
		$mark  = $below ? sha1( (string) wp_json_encode( array_keys( $below ) ) ) : '';
		if ( $mark === $site['drift_told'] ) {
			return;
		}
		self::update( (int) $site['id'], [ 'drift_told' => $mark ] );
		// Right after a template was chosen, the site has not had the chance to follow yet.
		if ( $below && ! Queue::waiting( (int) $site['id'], 'settings' ) ) {
			Audit::log( 'fleet.drift', $site['url'], 'info', [ 'settings' => array_column( $below, 'label' ) ], 'warning' );
		}
	}

	public static function drift( array $site, ?array $settings = null ): array {
		$template = $site['template_id'] ? Sets::get( (int) $site['template_id'], 'template' ) : null;
		return $template ? Minimum::below( $template['data'], $settings ?? (array) ( Db::decode( $site['facts'] )['settings'] ?? [] ) ) : [];
	}

	/** Shape for the table. */
	public static function shape( array $s ): array {
		$f = Db::decode( $s['facts'] ) ?? [];
		return [
			'id'          => (int) $s['id'],
			'state'       => $s['state'],
			'name'        => $s['name'],
			'url'         => $s['url'],
			'label'       => $s['label'],
			'admin'       => $f['admin'] ?? '',
			'rights'      => explode( ',', $s['rights'] ),
			'posture'     => Posture::of( $s ),
			'open'        => $f['open'] ?? null,
			'holes'       => $f['holes'] ?? null,
			'updates'     => $f['updates'] ?? null,
			'checks'      => $f['checks'] ?? [],
			'backup'      => $f['backup'] ?? null,
			'versions'    => $f['versions'] ?? [],
			'paired_at'   => (int) $s['paired_at'],
			'contact_at'  => (int) $s['contact_at'],
			'template_id' => (int) $s['template_id'],
			'record_at'   => (int) $s['record_at'],
			'files_bad'   => (int) $s['files_bad'],
			'files_new'   => (int) $s['files_new'],
		];
	}

	/** Ends a connection from the hub. The row stays until the site has been told, at most 30 days. */
	public static function end( array $site ): void {
		Reach::forget( $site );
		self::wipe( (int) $site['id'] );
		if ( 'active' === $site['state'] ) {
			self::update( (int) $site['id'], [ 'state' => 'ended', 'ended_at' => time(), 'facts' => null, 'status' => null, 'name' => '', 'label' => '' ] );
		} else {
			self::drop( (int) $site['id'] );
		}
		Audit::log( 'fleet.site_removed', $site['url'], 'success', [], 'notice' );
	}

	/** The site ended the connection itself. Its last data stay until the hub removes them, but its keys go now. */
	public static function left( array $site ): void {
		global $wpdb;
		Reach::forget( $site );
		self::update( (int) $site['id'], [ 'state' => 'left', 'ended_at' => time(), 'site_public' => '', 'hub_secret' => '' ] );
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . self::t( 'tasks' ) . " SET state = 'failed', done_at = %d, message = %s WHERE site_id = %d AND state IN ('queued','sent')", time(), __( 'The site ended the connection.', 'alastor' ), $site['id'] ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		Audit::log( 'fleet.site_left', $site['url'], 'info', [], 'warning' );
	}

	public static function drop( int $id ): void {
		global $wpdb;
		self::wipe( $id );
		$wpdb->delete( self::t(), [ 'id' => $id ] );
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( "alastor_fleet_n_{$id}_" ) . '%' ) );
	}

	private static function wipe( int $id ): void {
		global $wpdb;
		foreach ( [ 'tasks', 'files', 'changes', 'days', 'looks' ] as $t ) {
			$wpdb->delete( self::t( $t ), [ 'site_id' => $id ] );
		}
	}

	public static function own_name(): string {
		return (string) Settings::get( 'fleet.brand_name', '' ) ?: mb_substr( html_entity_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES ), 0, 100 );
	}

	public static function rekey( callable $convert ): void {
		global $wpdb;
		foreach ( [ [ 'sites', 'hub_secret' ], [ 'codes', 'hub_secret' ], [ 'codes', 'secret' ] ] as [ $table, $col ] ) {
			foreach ( (array) $wpdb->get_results( "SELECT id, $col AS v FROM " . self::t( $table ) . " WHERE $col <> ''", ARRAY_A ) as $row ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				$new = $convert( $row['v'] );
				if ( null !== $new ) {
					$wpdb->update( self::t( $table ), [ $col => $new ], [ 'id' => $row['id'] ] );
				}
			}
		}
	}

	/** Hourly on the hub: forget what is too old, and say when a site has fallen silent. */
	public static function tidy(): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . self::t( 'nonces' ) . ' WHERE at < %d', time() - 3 * Sign::WINDOW ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . self::t( 'codes' ) . ' WHERE until < %d', time() - DAY_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . self::t( 'changes' ) . ' WHERE at < %d LIMIT 20000', time() - 400 * DAY_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . self::t( 'days' ) . ' WHERE day < %d LIMIT 20000', (int) wp_date( 'Ymd', time() - 400 * DAY_IN_SECONDS ) ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . self::t( 'tasks' ) . ' WHERE created_at < %d LIMIT 20000', time() - 180 * DAY_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		foreach ( (array) $wpdb->get_col( $wpdb->prepare( 'SELECT id FROM ' . self::t() . " WHERE state = 'ended' AND ended_at < %d", time() - 30 * DAY_IN_SECONDS ) ) as $id ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			self::drop( (int) $id );
		}
		Queue::expire();
		Reach::tidy();
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( 'SELECT id,url,contact_at FROM ' . self::t() . " WHERE state = 'active' AND silent_told = 0 AND contact_at < %d", time() - Posture::SILENT ), ARRAY_A ) as $s ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			self::update( (int) $s['id'], [ 'silent_told' => 1 ] );
			Audit::log( 'fleet.silent', $s['url'], 'failed', [ 'last_contact' => gmdate( 'c', (int) $s['contact_at'] ) ], 'critical' );
		}
	}
}
