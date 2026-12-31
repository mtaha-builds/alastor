<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\LogExport;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Db;

defined( 'ABSPATH' ) || exit;

/**
 * The seal of a day: how many entries, which ones, one hash over all their
 * fingerprints, and the end of the chain. Kept in a mailbox, it shows later
 * whether an entry of that day was changed, removed or added.
 */
final class Seal {

	public const MAX_LIST  = 20000;           // Entries in one attachment.
	public const MAX_BYTES = 5 * MB_IN_BYTES; // Many mail servers refuse larger ones.

	/** From the start of one day to the end of another, in the time zone of the site. Both like 20261228. */
	public static function days( string $first, string $last ): array {
		$from = \DateTimeImmutable::createFromFormat( '!Ymd', $first, wp_timezone() );
		$last = \DateTimeImmutable::createFromFormat( '!Ymd', $last, wp_timezone() );
		$a    = $from->getTimestamp();
		$b    = $last->modify( '+1 day' )->getTimestamp();
		return [ 'day' => $last->format( 'Y-m-d' ), 'since' => $from->format( 'Y-m-d' ), 'from' => $a, 'to' => $b ] + self::between( $a, $b );
	}

	/** "2026-12-28", or "2026-12-25 to 2026-12-28". */
	private static function period( array $s ): string {
		$since = $s['since'] ?? $s['day'];
		/* translators: 1, 2: dates. */
		return $since === $s['day'] ? $s['day'] : sprintf( __( '%1$s to %2$s', 'alastor' ), $since, $s['day'] );
	}

	/** Today up to this moment, so that the line stays true when more is written later. */
	public static function today(): array {
		$from = ( new \DateTimeImmutable( 'today', wp_timezone() ) )->getTimestamp();
		$to   = time();
		return [ 'day' => wp_date( 'Y-m-d' ), 'from' => $from, 'to' => $to ] + self::between( $from, $to );
	}

	/** Entries from a time up to, but not including, another one. */
	public static function between( int $from, int $to ): array {
		$hash = hash_init( 'sha256' );
		$out  = [ 'entries' => 0, 'first' => 0, 'last' => 0 ];
		foreach ( self::rows( $from, $to ) as $row ) {
			hash_update( $hash, $row['id'] . ':' . Format::fingerprint( $row ) . "\n" );
			$out['first'] = $out['first'] ?: (int) $row['id'];
			$out['last']  = (int) $row['id'];
			++$out['entries'];
		}
		return $out + [ 'list' => hash_final( $hash ), 'key_id' => Format::key_id() ] + self::end( $out['last'] );
	}

	/** Newest link of the chain, or the newest one that belongs to an entry up to this number. */
	private static function end( int $last ): array {
		global $wpdb;
		$c   = Db::table( 'event_chain' );
		$row = $last ? $wpdb->get_row( $wpdb->prepare( "SELECT seq, hash FROM $c WHERE event_id <= %d ORDER BY seq DESC LIMIT 1", $last ), ARRAY_A ) : null; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [ 'seal_number' => (int) ( $row['seq'] ?? 0 ), 'seal_hash' => (string) ( $row['hash'] ?? '' ) ];
	}

	/** Rows of the log in order, a few hundred at a time so that memory stays small. */
	public static function rows( int $from, int $to ): \Generator {
		global $wpdb;
		$id = 0;
		do {
			$rows = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'events' ) . ' WHERE id > %d AND created_at >= %d AND created_at < %d ORDER BY id LIMIT 500', $id, $from, $to ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			foreach ( $rows as $row ) {
				yield $row;
				$id = (int) $row['id'];
			}
		} while ( 500 === count( $rows ) );
	}

	/** The line that is compared later. */
	public static function line( array $s ): string {
		return sprintf( 'ALASTOR-SEAL/1 site=%s day=%s from=%d to=%d entries=%d first=%d last=%d list=%s seal=%d:%s key=%s', Format::host(), $s['day'], $s['from'], $s['to'], $s['entries'], $s['first'], $s['last'], $s['list'], $s['seal_number'], $s['seal_hash'] ?: '-', $s['key_id'] );
	}

	public static function parse( string $text ): array {
		// A mail program may have broken the line.
		$text = (string) preg_replace( '/[>\s]+/', ' ', $text );
		$out  = [];
		preg_match_all( '~ALASTOR-SEAL/1 site=(\S+) day=([\d-]{8,10}|now) from=(\d+) to=(\d+) entries=(\d+) first=(\d+) last=(\d+) list=([0-9a-f]{64}) seal=(\d+):([0-9a-f]{64}|-) key=([0-9a-f]{12})~', $text, $all, PREG_SET_ORDER );
		foreach ( $all as $m ) {
			$out[ $m[0] ] = [ 'site' => $m[1], 'day' => $m[2], 'from' => (int) $m[3], 'to' => (int) $m[4], 'entries' => (int) $m[5], 'first' => (int) $m[6], 'last' => (int) $m[7], 'list' => $m[8], 'seal_number' => (int) $m[9], 'seal_hash' => '-' === $m[10] ? '' : $m[10], 'key_id' => $m[11] ];
		}
		return array_values( $out );
	}

	/** The seal as an entry, for places that get single entries. */
	public static function row( array $s ): array {
		return Format::own( 'log.summary', $s ? self::period( $s ) : '', $s ? $s + [ 'line' => self::line( $s ) ] : [], 'info', $s ? $s['to'] - 1 : 0 );
	}

	/** Text file with one line for each entry, or the complete entries. */
	public static function file( array $s, string $what, string $people ): string {
		$out  = '# ' . self::line( $s ) . "\n";
		$out .= 'entries' === $what ? '' : "# number, time (UTC), action, fingerprint\n";
		$n    = 0;
		foreach ( self::rows( $s['from'], $s['to'] ) as $row ) {
			$line = 'entries' === $what
				? Format::json( Format::ecs( $row, $people ) ) . "\n"
				: $row['id'] . ' ' . gmdate( 'Y-m-d\TH:i:s\Z', (int) $row['created_at'] ) . ' ' . $row['action'] . ' ' . Format::fingerprint( $row ) . "\n";
			if ( ++$n > self::MAX_LIST || strlen( $out ) + strlen( $line ) > self::MAX_BYTES ) {
				$out .= '# Cut here, because the file would become too large. Entries that are not listed: ' . ( $s['entries'] - $n + 1 ) . "\n";
				break;
			}
			$out .= $line;
		}
		return $out;
	}

	/** @return array{subject:string,text:string,name:string} */
	public static function mail( array $s, array $t ): array {
		$attach = $t['config']['attach'] ?? 'list';
		$text   = [
			/* translators: 1: site name, 2: date. */
			sprintf( __( 'Seal of the ALASTOR activity log on %1$s for %2$s', 'alastor' ), Format::host(), self::period( $s ) ),
			'',
			0 === $s['entries']
				? __( 'There were no entries in this time.', 'alastor' )
				/* translators: 1: number of entries, 2, 3: numbers of the first and last entry. */
				: sprintf( _n( '%1$d entry, number %2$d to %3$d.', '%1$d entries, number %2$d to %3$d.', $s['entries'], 'alastor' ), $s['entries'], $s['first'], $s['last'] ),
			'',
			self::line( $s ),
			'',
			__( 'Keep this message. If you doubt the log later, open ALASTOR, Log copies, Compare, and paste the line above. ALASTOR then tells you whether an entry of this time was changed, removed or added since.', 'alastor' ),
		];
		if ( 'none' !== $attach ) {
			$text[] = __( 'With the attached file, ALASTOR can also show which entry is different.', 'alastor' );
		}
		$text[] = '';
		$text[] = admin_url( 'admin.php?page=alastor' ) . '#/logexport/compare';
		return [
			/* translators: 1: site name, 2: date. */
			'subject' => sprintf( __( 'Log seal of %1$s for %2$s', 'alastor' ), Format::host(), self::period( $s ) ),
			'text'    => implode( "\n", $text ) . "\n",
			'name'    => 'alastor-log-' . $s['day'] . ( 'entries' === $attach ? '.ndjson' : '.txt' ),
		];
	}
}
