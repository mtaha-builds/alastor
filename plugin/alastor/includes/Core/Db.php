<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

defined( 'ABSPATH' ) || exit;

/**
 * Table names, schema and small database helpers.
 */
final class Db {

	public static function table( string $name ): string {
		global $wpdb;
		return $wpdb->prefix . 'alastor_' . $name;
	}

	public static function core_schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_events (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  level varchar(10) NOT NULL DEFAULT 'info',
  action varchar(80) NOT NULL DEFAULT '',
  object varchar(500) NOT NULL DEFAULT '',
  outcome varchar(20) NOT NULL DEFAULT '',
  actor_id bigint(20) unsigned NOT NULL DEFAULT 0,
  actor_label varchar(100) NOT NULL DEFAULT '',
  ip varchar(45) NOT NULL DEFAULT '',
  source varchar(10) NOT NULL DEFAULT 'web',
  context longtext NULL,
  notify tinyint(1) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY created_at (created_at),
  KEY action (action),
  KEY object (object(100)),
  KEY actor_id (actor_id),
  KEY notify (notify)
) $charset;",
			"CREATE TABLE {$prefix}alastor_findings (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  fingerprint char(40) NOT NULL DEFAULT '',
  module varchar(40) NOT NULL DEFAULT '',
  type varchar(60) NOT NULL DEFAULT '',
  rule_id varchar(100) NOT NULL DEFAULT '',
  rule_version varchar(20) NOT NULL DEFAULT '',
  title varchar(255) NOT NULL DEFAULT '',
  severity varchar(10) NOT NULL DEFAULT 'info',
  severity_rank tinyint(1) unsigned NOT NULL DEFAULT 0,
  confidence varchar(10) NOT NULL DEFAULT 'low',
  method varchar(20) NOT NULL DEFAULT '',
  object_type varchar(20) NOT NULL DEFAULT '',
  object text NULL,
  reason text NULL,
  evidence longtext NULL,
  recommendation text NULL,
  limitation text NULL,
  actions text NULL,
  scan_id bigint(20) unsigned NOT NULL DEFAULT 0,
  status varchar(15) NOT NULL DEFAULT 'new',
  status_reason text NULL,
  status_by bigint(20) unsigned NOT NULL DEFAULT 0,
  status_at bigint(20) unsigned NOT NULL DEFAULT 0,
  times_returned int(10) unsigned NOT NULL DEFAULT 0,
  first_seen bigint(20) unsigned NOT NULL DEFAULT 0,
  last_seen bigint(20) unsigned NOT NULL DEFAULT 0,
  resolved_at bigint(20) unsigned NOT NULL DEFAULT 0,
  notified_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY fingerprint (fingerprint),
  KEY status_rank (status,severity_rank),
  KEY module_type (module,type),
  KEY last_seen (last_seen),
  KEY scan_id (scan_id)
) $charset;",
			"CREATE TABLE {$prefix}alastor_suppressions (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  fingerprint char(40) NOT NULL DEFAULT '',
  finding_id bigint(20) unsigned NOT NULL DEFAULT 0,
  rule_id varchar(100) NOT NULL DEFAULT '',
  rule_version varchar(20) NOT NULL DEFAULT '',
  title varchar(255) NOT NULL DEFAULT '',
  object text NULL,
  object_hash varchar(64) NOT NULL DEFAULT '',
  severity_rank tinyint(1) unsigned NOT NULL DEFAULT 0,
  reason text NULL,
  created_by bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  expires_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY fingerprint (fingerprint),
  KEY expires_at (expires_at)
) $charset;",
			"CREATE TABLE {$prefix}alastor_jobs (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  type varchar(60) NOT NULL DEFAULT '',
  state varchar(30) NOT NULL DEFAULT 'queued',
  scope longtext NULL,
  source varchar(20) NOT NULL DEFAULT 'manual',
  actor_id bigint(20) unsigned NOT NULL DEFAULT 0,
  phase varchar(190) NOT NULL DEFAULT '',
  done bigint(20) unsigned NOT NULL DEFAULT 0,
  total bigint(20) unsigned NULL,
  checkpoint longtext NULL,
  summary longtext NULL,
  warnings longtext NULL,
  error text NULL,
  attempts int(10) unsigned NOT NULL DEFAULT 0,
  lock_token varchar(40) NOT NULL DEFAULT '',
  lock_until bigint(20) unsigned NOT NULL DEFAULT 0,
  heartbeat_at bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  started_at bigint(20) unsigned NOT NULL DEFAULT 0,
  finished_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY type_state (type,state),
  KEY state (state)
) $charset;",
			"CREATE TABLE {$prefix}alastor_vault (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  file varchar(80) NOT NULL DEFAULT '',
  state varchar(10) NOT NULL DEFAULT 'stored',
  kind varchar(20) NOT NULL DEFAULT 'copy',
  path text NULL,
  sha256 char(64) NOT NULL DEFAULT '',
  size bigint(20) unsigned NOT NULL DEFAULT 0,
  perms varchar(4) NOT NULL DEFAULT '0644',
  mtime bigint(20) unsigned NOT NULL DEFAULT 0,
  finding_id bigint(20) unsigned NOT NULL DEFAULT 0,
  reason text NULL,
  meta longtext NULL,
  created_by bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  changed_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY state (state),
  KEY finding_id (finding_id)
) $charset;",
		];
	}

	/** Creates or updates all tables. Returns the names that are missing afterwards. */
	public static function install(): array {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$charset = $wpdb->get_charset_collate();
		$missing = [];
		foreach ( self::statements( $charset ) as $sql ) {
			dbDelta( $sql );
			if ( preg_match( '/CREATE TABLE\s+`?([A-Za-z0-9_$]+)/i', $sql, $m )
				&& $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $m[1] ) ) ) !== $m[1] ) {
				$missing[] = $m[1];
			}
		}
		return $missing;
	}

	/** Every CREATE TABLE statement, core first. */
	public static function statements( string $charset ): array {
		global $wpdb;
		$all = self::core_schema( $charset, $wpdb->prefix );
		foreach ( Plugin::modules() as $module ) {
			$more = Plugin::guard( $module->id() . ' schema', static fn() => $module->schema( $charset, $wpdb->prefix ), [] );
			$all  = array_merge( $all, array_values( (array) $more ) );
		}
		return $all;
	}

	/**
	 * Existing tables that ALASTOR created here. A second WordPress in the same database may use the
	 * prefix "wp_alastor_"; its tables also begin with that text and are left out.
	 */
	public static function own_tables(): array {
		$own = [];
		foreach ( self::statements( '' ) as $sql ) {
			if ( preg_match( '/CREATE TABLE\s+(?:IF NOT EXISTS\s+)?`?([A-Za-z0-9_$]+)/i', $sql, $m ) ) {
				$own[] = strtolower( $m[1] );
			}
		}
		return array_values( array_filter( self::tables(), static fn( $t ) => in_array( strtolower( $t ), $own, true ) ) );
	}

	/** Names of all tables on this site that begin with the ALASTOR prefix. */
	public static function tables(): array {
		global $wpdb;
		return (array) $wpdb->get_col( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $wpdb->prefix . 'alastor_' ) . '%' ) );
	}

	/** @var array<string,true> Locks this process holds now. */
	private static array $held = [];

	/**
	 * Runs code while no other process of this site runs code under the same name. When the lock does not come
	 * within the seconds given, the code runs anyway, or with $must not at all.
	 *
	 * @return mixed Result of the code; null when it did not run.
	 */
	public static function locked( string $name, callable $code, int $seconds = 5, bool $must = false ): mixed {
		global $wpdb;
		$key = 'alastor_' . md5( DB_NAME . '|' . $wpdb->prefix . '|' . $name );
		if ( isset( self::$held[ $key ] ) ) {
			return $code();
		}
		$got = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, %d)', $key, $seconds ) );
		if ( '1' !== (string) $got ) {
			// "0": somebody else has it. No answer at all: this database has no such locks, so waiting would never end.
			return $must && null !== $got ? null : $code();
		}
		self::$held[ $key ] = true;
		try {
			return $code();
		} finally {
			unset( self::$held[ $key ] );
			$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $key ) );
		}
	}

	/** JSON for a text column. File names that are not valid UTF-8 survive. */
	public static function encode( array $data ): string {
		$json = wp_json_encode( $data, JSON_UNESCAPED_SLASHES );
		return false !== $json && json_last_error() === JSON_ERROR_NONE && self::is_utf8( $data )
			? $json
			: 'b64:' . base64_encode( serialize( $data ) ); // phpcs:ignore
	}

	public static function decode( ?string $text ): ?array {
		if ( null === $text || '' === $text ) {
			return null;
		}
		$data = str_starts_with( $text, 'b64:' )
			? unserialize( (string) base64_decode( substr( $text, 4 ), true ), [ 'allowed_classes' => false ] ) // phpcs:ignore -- own data, no objects.
			: json_decode( $text, true );
		return is_array( $data ) ? $data : null;
	}

	/**
	 * Valid UTF-8, cut to a number of characters. On a connection that is not UTF-8 the database counts each byte
	 * as a character, so there the text is cut to that number of bytes, never in the middle of a letter.
	 */
	public static function text( string $text, int $max = 0 ): string {
		$text = str_replace( "\0", '', mb_scrub( $text, 'UTF-8' ) );
		if ( $max < 1 ) {
			return $text;
		}
		global $wpdb;
		$charset = strtolower( (string) ( $wpdb->charset ?? '' ) );
		return '' === $charset || str_starts_with( $charset, 'utf8' ) ? mb_substr( $text, 0, $max, 'UTF-8' ) : mb_strcut( $text, 0, $max, 'UTF-8' );
	}

	private static function is_utf8( mixed $data ): bool {
		if ( is_string( $data ) ) {
			return mb_check_encoding( $data, 'UTF-8' );
		}
		if ( is_array( $data ) ) {
			foreach ( $data as $k => $v ) {
				if ( ! self::is_utf8( $k ) || ! self::is_utf8( $v ) ) {
					return false;
				}
			}
		}
		return true;
	}
}
