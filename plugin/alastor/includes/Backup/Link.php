<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

defined( 'ABSPATH' ) || exit;

/**
 * A second connection to the site's own database. It returns text exactly as
 * stored and has fixed session settings, so $wpdb is never disturbed.
 */
final class Link {

	private \mysqli $db;

	public function __construct( bool $loading = false ) {
		global $wpdb;
		if ( ! function_exists( 'mysqli_init' ) || ! ( $wpdb->dbh instanceof \mysqli ) ) {
			throw new \RuntimeException( 'Database backups need the PHP extension mysqli and a MySQL or MariaDB database.' );
		}
		$at = $wpdb->parse_db_host( DB_HOST );
		if ( ! $at ) {
			throw new \RuntimeException( 'The database address in wp-config.php could not be read.' );
		}
		[ $host, $port, $socket, $is_v6 ] = $at;
		if ( $is_v6 && extension_loaded( 'mysqlnd' ) ) {
			$host = "[$host]";
		}
		mysqli_report( MYSQLI_REPORT_OFF ); // phpcs:ignore WordPress.DB.RestrictedFunctions.mysql_mysqli_report -- A second connection, so that the settings of a backup do not disturb $wpdb.
		$this->db = mysqli_init(); // phpcs:ignore WordPress.DB.RestrictedFunctions.mysql_mysqli_init -- A second connection, so that the settings of a backup do not disturb $wpdb.
		$flags    = defined( 'MYSQL_CLIENT_FLAGS' ) ? (int) MYSQL_CLIENT_FLAGS : 0;
		if ( ! @$this->db->real_connect( $host, DB_USER, DB_PASSWORD, DB_NAME, $port ? (int) $port : null, $socket ?: null, $flags ) ) { // phpcs:ignore
			throw new \RuntimeException( 'A second database connection was refused: ' . $this->db->connect_error );
		}
		$this->db->set_charset( 'utf8mb4' );
		$mode = $loading ? 'NO_AUTO_VALUE_ON_ZERO' : '';
		$this->run( "SET SESSION sql_mode = '$mode', time_zone = '+00:00', foreign_key_checks = 0, unique_checks = 0" );
		$this->run( 'SET character_set_results = NULL' );
		$this->db->query( 'SET SESSION sql_quote_show_create = 1' );
	}

	public function run( string $sql ): int {
		if ( false === $this->db->query( $sql ) ) {
			throw new \RuntimeException( 'Database error: ' . mb_substr( $this->db->error, 0, 300 ) );
		}
		return (int) $this->db->affected_rows;
	}

	/** @return array<int,array> */
	public function rows( string $sql, int $mode = MYSQLI_ASSOC ): array {
		$r = $this->db->query( $sql );
		if ( ! $r instanceof \mysqli_result ) {
			throw new \RuntimeException( 'Database error: ' . mb_substr( $this->db->error, 0, 300 ) );
		}
		$out = $r->fetch_all( $mode );
		$r->free();
		return $out;
	}

	public function one( string $sql ): ?string {
		$row = $this->rows( $sql, MYSQLI_NUM )[0] ?? null;
		return null === $row ? null : ( null === $row[0] ? null : (string) $row[0] );
	}

	/** One row at a time, without holding the result in memory. */
	public function stream( string $sql ): \Generator {
		$r = $this->db->query( $sql, MYSQLI_USE_RESULT );
		if ( ! $r instanceof \mysqli_result ) {
			throw new \RuntimeException( 'Database error: ' . mb_substr( $this->db->error, 0, 300 ) );
		}
		try {
			while ( $row = $r->fetch_row() ) { // phpcs:ignore
				yield $row;
			}
			if ( $this->db->errno ) {
				throw new \RuntimeException( 'Database error: ' . mb_substr( $this->db->error, 0, 300 ) );
			}
		} finally {
			$r->free();
		}
	}

	/** Base tables of this database, or only those named. name => { engine, rows, bytes } */
	public function tables(): array {
		$out = [];
		foreach ( $this->rows( "SHOW TABLE STATUS" ) as $r ) {
			if ( null !== $r['Engine'] && 'VIEW' !== strtoupper( (string) $r['Comment'] ) ) {
				$out[ $r['Name'] ] = [ 'engine' => (string) $r['Engine'], 'rows' => (int) $r['Rows'], 'bytes' => (int) $r['Data_length'] ];
			}
		}
		return $out;
	}

	public function packet(): int {
		return max( 65536, (int) $this->one( 'SELECT @@max_allowed_packet' ) );
	}

	public static function id( string $name ): string {
		return '`' . str_replace( '`', '``', $name ) . '`';
	}

	public static function text( string $value ): string {
		return "'" . strtr( $value, [ '\\' => '\\\\', "\0" => '\\0', "\n" => '\\n', "\r" => '\\r', "'" => "\\'", '"' => '\\"', "\x1a" => '\\Z' ] ) . "'";
	}

	public function close(): void {
		@$this->db->close(); // phpcs:ignore
	}
}
