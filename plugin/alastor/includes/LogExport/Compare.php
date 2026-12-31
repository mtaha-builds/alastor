<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\LogExport;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Activity\Chain;
use Alastor\Core\Db;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Compares the log of this site with a copy that was outside. Every entry has
 * a fingerprint; where it differs, the parts that differ are shown.
 */
final class Compare {

	public const MAX_BYTES   = 10 * MB_IN_BYTES;
	public const MAX_RECORDS = 50000;

	private const LIST = 50;

	public static function begin( int $from = 0 ): array {
		return [ 'checked' => 0, 'same' => 0, 'erased' => 0, 'aged' => 0, 'removed' => 0, 'unverifiable' => 0, 'resealed' => 0, 'changed' => 0, 'missing' => 0, 'extra' => 0, 'min' => 0, 'max' => $from, 'kept' => 0, 'gone' => self::gone(), 'maybe' => [], 'more' => 0, 'list' => [] ];
	}

	/**
	 * What this log says about entries that ALASTOR itself deleted: up to which time, when and by whom.
	 * "limit" is the start of the log after ALASTOR removed old entries because there were too many.
	 */
	private static function gone(): array {
		global $wpdb;
		$e   = Db::table( 'events' );
		$out = [ 'before' => 0, 'limit' => 0, 'at' => 0, 'by' => '', 'ids' => [] ];
		foreach ( (array) $wpdb->get_results( "SELECT id, created_at, actor_label, context FROM $e WHERE action = 'events.deleted' ORDER BY id DESC LIMIT 100", ARRAY_A ) as $row ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$days            = (int) ( Db::decode( $row['context'] )['older_than_days'] ?? 0 );
			$out['before']   = max( $out['before'], (int) $row['created_at'] + ( $days > 0 ? -$days * DAY_IN_SECONDS : 1 ) );
			$out['at']       = $out['at'] ?: (int) $row['created_at'];
			$out['by']       = $out['by'] ?: $row['actor_label'];
			$out['ids'][]    = (int) $row['id'];
		}
		// Only believed while the log is still large. Otherwise one forged line could explain deleted entries away.
		if ( $wpdb->get_var( "SELECT id FROM $e WHERE action = 'events.limited' LIMIT 1" ) && (int) $wpdb->get_var( "SELECT COUNT(*) FROM $e" ) >= max( 1000, (int) apply_filters( 'alastor_max_events', 500000 ) ) / 2 ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$out['limit'] = (int) $wpdb->get_var( "SELECT MIN(created_at) FROM $e" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
		return $out;
	}

	/**
	 * Compares a part of the copy.
	 *
	 * @param array[]    $records From parse() or of().
	 * @param array|null $t       The place the copy is from. Then entries that are only here are found too.
	 * @param bool       $whole   The copy holds every entry of its range, whatever the place is.
	 */
	public static function add( array $s, array $records, ?array $t = null, bool $whole = false ): array {
		global $wpdb;
		$by = [];
		foreach ( $records as $r ) {
			$by[ $r['id'] ][ $r['fingerprint'] ] = $r;
		}
		if ( ! $by ) {
			return $s;
		}
		ksort( $by );
		$ids  = array_keys( $by );
		$rows = [];
		$link = [];
		foreach ( array_chunk( $ids, 1000 ) as $part ) {
			$in    = implode( ',', array_map( 'intval', $part ) );
			$rows += array_column( (array) $wpdb->get_results( 'SELECT * FROM ' . Db::table( 'events' ) . " WHERE id IN ($in)", ARRAY_A ), null, 'id' ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			self::sure();
			$link += array_column( (array) $wpdb->get_results( 'SELECT event_id, seq, hash FROM ' . Db::table( 'event_chain' ) . " WHERE event_id IN ($in)", ARRAY_A ), null, 'event_id' ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		}
		foreach ( $by as $id => $versions ) {
			// A second version under one number is judged like the first. Otherwise a changed entry that was sent
			// again would look right.
			foreach ( $versions as $one ) {
				++$s['checked'];
				$s = self::one( $s, (int) $id, $one, $rows[ $id ] ?? null, $link[ $id ] ?? null );
			}
			unset( $s['maybe'][ $id ] );
		}
		$last = (int) end( $ids );
		if ( ! $s['min'] ) {
			$s['min'] = (int) $ids[0];
			$s['max'] = $t ? $s['max'] : $s['min'] - 1;
		}
		if ( $last > $s['max'] ) {
			$s        = self::only_here( $s, $s['max'], $last, $by, $t, $whole );
			$s['max'] = $last;
		}
		return $s;
	}

	/** Entries of this site in a range that the copy does not have. They may still come in a later part. */
	private static function only_here( array $s, int $after, int $to, array $by, ?array $t, bool $whole ): array {
		global $wpdb;
		if ( ! $t && ! $whole ) {
			return $s;
		}
		$e    = Db::table( 'events' );
		$q    = Db::table( 'export_queue' );
		$from = $after;
		do {
			$rows = $t
				? (array) $wpdb->get_results( $wpdb->prepare( "SELECT e.id, e.action, e.level FROM $e e LEFT JOIN $q q ON q.target_id = %d AND q.kind = 'event' AND q.event_id = e.id WHERE e.id > %d AND e.id <= %d AND e.created_at >= %d AND ( q.state = 'sent' OR ( q.id IS NULL AND e.created_at < %d ) ) ORDER BY e.id LIMIT 2000", $t['id'], $from, $to, $s['kept'], time() - Queue::LATE ), ARRAY_A ) // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				: (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, action, level FROM $e WHERE id > %d AND id <= %d ORDER BY id LIMIT 2000", $from, $to ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			self::sure();
			foreach ( $rows as $row ) {
				$from = (int) $row['id'];
				if ( ! isset( $by[ $from ] ) && ( ! $t || Queue::matches( $row, $t ) ) ) {
					if ( count( $s['maybe'] ) < 1000 ) {
						$s['maybe'][ $from ] = 1;
					} else {
						++$s['more'];
					}
				}
			}
		} while ( 2000 === count( $rows ) );
		return $s;
	}

	/** One entry of the copy against the row in the log. */
	private static function one( array $s, int $id, array $first, ?array $row, ?array $link ): array {
		if ( ! $row ) {
			$limit = (int) Settings::get( 'general.event_retention_days', 90 );
			if ( $first['time'] && ( ( $limit > 0 && $first['time'] < time() - $limit * DAY_IN_SECONDS ) || $first['time'] < $s['gone']['limit'] ) ) {
				++$s['aged'];
				return $s;
			}
			if ( $first['time'] && $first['time'] < $s['gone']['before'] ) {
				++$s['removed'];
				return $s;
			}
			++$s['missing'];
			return self::note( $s, [ 'id' => $id, 'type' => 'missing', 'time' => $first['time'], 'fields' => self::fields( $first, null ) ] );
		}
		$mine = Format::fingerprint( $row );
		if ( hash_equals( $mine, $first['fingerprint'] ) ) {
			++$s['same'];
			$seal = $first['seal'];
			if ( '' !== $seal && ( ! $link || $link['hash'] !== $seal ) ) {
				++$s['resealed'];
			}
			return $s;
		}
		if ( $first['key_id'] !== Format::key_id() ) {
			// Another key made these fingerprints. What the copy shows can still be compared.
			$fields = self::fields( $first, $row );
			if ( ! $fields ) {
				++$s['unverifiable'];
				return $s;
			}
		}
		if ( class_exists( Chain::class ) && 'erased' === Chain::state_of( $row )['state'] ) {
			++$s['erased'];
			return $s;
		}
		++$s['changed'];
		return self::note( $s, [ 'id' => $id, 'type' => 'changed', 'time' => (int) $row['created_at'], 'fields' => $fields ?? self::fields( $first, $row ) ] );
	}

	private static function note( array $s, array $item ): array {
		if ( count( $s['list'] ) < self::LIST ) {
			$s['list'][] = $item;
		}
		return $s;
	}

	/** Last step. */
	public static function finish( array $s, ?array $t = null ): array {
		global $wpdb;
		if ( $t && $t['read_to'] > $s['max'] ) {
			$s = self::only_here( $s, $s['max'], $t['read_to'], [], $t, false );
		}
		ksort( $s['maybe'] );
		$s['extra'] = count( $s['maybe'] ) + $s['more'];
		foreach ( array_slice( array_keys( $s['maybe'] ), 0, self::LIST ) as $id ) {
			$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'events' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			if ( $row ) {
				$s['list'][] = [ 'id' => (int) $id, 'type' => 'extra', 'time' => (int) $row['created_at'], 'fields' => self::fields( null, $row ) ];
			}
		}
		usort( $s['list'], static fn( $a, $b ) => $a['id'] <=> $b['id'] );
		$s['list']   = array_slice( $s['list'], 0, self::LIST );
		$s['differ'] = $s['changed'] + $s['missing'] + $s['extra'];
		$s['first']  = $s['list'][0] ?? null;
		$s['text']   = self::text( $s );
		$s['removed_at'] = $s['removed'] ? $s['gone']['at'] : 0;
		$s['removed_by'] = $s['removed'] ? $s['gone']['by'] : '';
		$s['removed_in'] = $s['removed'] ? $s['gone']['ids'] : [];
		unset( $s['maybe'], $s['more'], $s['gone'], $s['kept'] );
		return $s;
	}

	private static function text( array $s ): string {
		if ( ! $s['checked'] && ! $s['differ'] ) {
			return __( 'The copy holds no entries of the log, so there was nothing to compare.', 'alastor' );
		}
		$out = [];
		if ( ! $s['differ'] ) {
			/* translators: %s: number of entries. */
			$out[] = $s['same'] ? sprintf( _n( '%s entry is the same in the log and in the copy.', '%s entries are the same in the log and in the copy.', $s['same'], 'alastor' ), number_format_i18n( $s['same'] ) ) : __( 'No entry could be confirmed.', 'alastor' );
		}
		foreach ( [
			/* translators: %s: number of entries. */
			'changed'      => _n( '%s entry is different from its copy.', '%s entries are different from their copies.', $s['changed'], 'alastor' ),
			/* translators: %s: number of entries. */
			'missing'      => _n( '%s entry is in the copy, but not in the log any more.', '%s entries are in the copy, but not in the log any more.', $s['missing'], 'alastor' ),
			/* translators: %s: number of entries. */
			'extra'        => _n( '%s entry is in the log, but not in the copy.', '%s entries are in the log, but not in the copy.', $s['extra'], 'alastor' ),
			/* translators: %s: number of entries. */
			'aged'         => _n( '%s entry is only in the copy, because it was too old or over the limit and ALASTOR removed it here.', '%s entries are only in the copy, because they were too old or over the limit and ALASTOR removed them here.', $s['aged'], 'alastor' ),
			/* translators: %s: number of entries. */
			'erased'       => _n( 'In %s entry a name and address were erased through the privacy tools.', 'In %s entries names and addresses were erased through the privacy tools.', $s['erased'], 'alastor' ),
			/* translators: %s: number of entries. */
			'unverifiable' => _n( '%s entry could not be checked, because its copy was made with another key.', '%s entries could not be checked, because their copies were made with another key.', $s['unverifiable'], 'alastor' ),
			/* translators: %s: number of entries. */
			'resealed'     => _n( 'The seal of %s entry is another one than in the copy. This happens when the seal was started again.', 'The seals of %s entries are others than in the copy. This happens when the seal was started again.', $s['resealed'], 'alastor' ),
		] as $k => $text ) {
			if ( $s[ $k ] ) {
				$out[] = sprintf( $text, number_format_i18n( $s[ $k ] ) );
			}
		}
		if ( $s['removed'] ) {
			/* translators: 1: number of entries, 2: date and time, 3: user name. */
			$out[] = sprintf( _n( '%1$s entry is only in the copy, because someone deleted it here with ALASTOR (last on %2$s, user: %3$s).', '%1$s entries are only in the copy, because someone deleted them here with ALASTOR (last on %2$s, user: %3$s).', $s['removed'], 'alastor' ), number_format_i18n( $s['removed'] ), wp_date( 'Y-m-d H:i', $s['gone']['at'] ), $s['gone']['by'] ?: __( 'none', 'alastor' ) );
		}
		return implode( ' ', $out );
	}

	/**
	 * The parts that differ, or all parts when there is only one side.
	 *
	 * @return array<int,array{label:string,copy:?string,log:?string}>
	 */
	private static function fields( ?array $copy, ?array $row ): array {
		$people = $copy['doc']['alastor']['people'] ?? ( $copy ? 'masked' : 'full' );
		$log    = $row ? self::parts( Format::ecs( $row, $people ) ) : null;
		if ( $copy && ! $copy['doc'] ) {
			// A list of fingerprints: it has only the time and the action, and some formats not even these.
			$have = array_filter( [ 'time' => $copy['time'] ? gmdate( 'Y-m-d\TH:i:s\Z', $copy['time'] ) : '', 'action' => $copy['action'] ], 'strlen' );
			$log  = $log ? array_intersect_key( $log, $have ) : null;
		} else {
			$have = $copy ? self::parts( $copy['doc'] ) : null;
		}
		$labels = [
			'time'    => __( 'Time (UTC)', 'alastor' ),
			'action'  => __( 'Action', 'alastor' ),
			'object'  => __( 'Object', 'alastor' ),
			'outcome' => __( 'Outcome', 'alastor' ),
			'level'   => __( 'Level', 'alastor' ),
			'user'    => __( 'User', 'alastor' ),
			'ip'      => __( 'IP address', 'alastor' ),
			'source'  => __( 'Source', 'alastor' ),
			'details' => __( 'Details', 'alastor' ),
		];
		$out    = [];
		foreach ( $labels as $k => $label ) {
			$a = $have[ $k ] ?? null;
			$b = $log[ $k ] ?? null;
			if ( ( $have && $log && $a !== $b ) || ( ! ( $have && $log ) && '' !== (string) ( $a ?? $b ) ) ) {
				$out[] = [ 'label' => $label, 'copy' => null === $a ? null : mb_substr( $a, 0, 600 ), 'log' => null === $b ? null : mb_substr( $b, 0, 600 ) ];
			}
		}
		return $out;
	}

	private static function parts( array $d ): array {
		$details = (array) ( $d['alastor']['details'] ?? [] );
		return [
			'time'    => (string) ( $d['@timestamp'] ?? '' ),
			'action'  => (string) ( $d['event']['action'] ?? '' ),
			'object'  => (string) ( $d['alastor']['object'] ?? '' ),
			'outcome' => (string) ( $d['alastor']['outcome'] ?? '' ),
			'level'   => (string) ( $d['log']['level'] ?? '' ),
			'user'    => trim( ( $d['user']['name'] ?? '' ) . ( isset( $d['user']['id'] ) ? ' #' . $d['user']['id'] : '' ) ),
			'ip'      => (string) ( $d['source']['ip'] ?? '' ),
			'source'  => (string) ( $d['alastor']['source'] ?? '' ),
			'details' => $details ? Format::json( $details ) : '',
		];
	}

	/** One document as a record, or null when it is no entry of a log. */
	public static function of( array $doc ): ?array {
		$e = $doc['alastor']['entry'] ?? null;
		if ( ! is_array( $e ) || (int) ( $e['id'] ?? 0 ) < 1 || ! preg_match( '/^[0-9a-f]{64}$/', (string) ( $e['fingerprint'] ?? '' ) ) ) {
			return null;
		}
		return [
			'id'          => (int) $e['id'],
			'fingerprint' => $e['fingerprint'],
			'key_id'      => (string) ( $e['key_id'] ?? '' ),
			'time'        => (int) strtotime( (string) ( $doc['@timestamp'] ?? '' ) ),
			'action'      => (string) ( $doc['event']['action'] ?? '' ),
			'seal'        => (string) ( $doc['alastor']['seal']['hash'] ?? '' ),
			'site'        => (string) ( $doc['host']['name'] ?? '' ),
			'doc'         => $doc,
		];
	}

	/**
	 * Reads a copy: the attachment of the daily email, JSON in any wrapping, one JSON document per line,
	 * syslog lines, or CEF.
	 *
	 * @return array{records:array[],seals:array[],whole:bool,cut:bool}
	 */
	public static function parse( string $text ): array {
		$text    = (string) preg_replace( '/^\xEF\xBB\xBF/', '', $text );
		$seals   = Seal::parse( $text );
		$records = [];
		$take    = static function ( mixed $data, int $depth = 0 ) use ( &$take, &$records ): void {
			if ( ! is_array( $data ) || $depth > 12 || count( $records ) > self::MAX_RECORDS ) {
				return;
			}
			$r = self::of( $data );
			if ( $r ) {
				$records[] = $r;
				return;
			}
			foreach ( $data as $v ) {
				// Some systems keep the original line as text.
				$take( is_string( $v ) && str_contains( $v, '"fingerprint"' ) && str_contains( $v, '{' ) ? json_decode( substr( $v, (int) strpos( $v, '{' ) ), true, 64 ) : $v, $depth + 1 );
			}
		};
		$all = in_array( ltrim( $text )[0] ?? '', [ '{', '[' ], true ) ? json_decode( $text, true, 64 ) : null;
		$key = $seals[0]['key_id'] ?? '';
		$lines = 0;
		if ( is_array( $all ) ) {
			$take( $all );
		} else {
			foreach ( preg_split( '/\r\n|\n|\r/', $text ) ?: [] as $line ) {
				if ( count( $records ) > self::MAX_RECORDS ) {
					break;
				}
				if ( preg_match( '/^(\d+) (\d{4}-\d\d-\d\dT[\d:]{8}Z) (\S+) ([0-9a-f]{64})$/', trim( $line ), $m ) ) {
					$records[] = [ 'id' => (int) $m[1], 'fingerprint' => $m[4], 'key_id' => $key, 'time' => (int) strtotime( $m[2] ), 'action' => $m[3], 'seal' => '', 'site' => '', 'doc' => null ];
					++$lines;
				} elseif ( str_contains( $line, 'CEF:0|ALASTOR|' ) && preg_match( '/\bexternalId=(\d+)/', $line, $id ) && preg_match( '/\bcs2=([0-9a-f]{64})\b/', $line, $mark ) ) {
					$records[] = [
						'id'          => (int) $id[1],
						'fingerprint' => $mark[1],
						'key_id'      => preg_match( '/\bcs4=([0-9a-f]{12})\b/', $line, $m ) ? $m[1] : '',
						'time'        => preg_match( '/\brt=(\d{10})\d{3}\b/', $line, $m ) ? (int) $m[1] : 0,
						'action'      => preg_match( '/\bact=(\S+)/', $line, $m ) ? $m[1] : '',
						'seal'        => preg_match( '/\bcs3=\d+:([0-9a-f]{64})\b/', $line, $m ) ? $m[1] : '',
						'site'        => preg_match( '/\bdvchost=(\S+)/', $line, $m ) ? $m[1] : '',
						'doc'         => null,
					];
				} elseif ( str_contains( $line, '"fingerprint"' ) ) {
					$take( json_decode( substr( $line, (int) strpos( $line, '{' ) ), true, 64 ) );
				}
			}
		}
		$cut = count( $records ) > self::MAX_RECORDS;
		return [
			'records' => array_slice( $records, 0, self::MAX_RECORDS ),
			'seals'   => array_slice( $seals, 0, 400 ),
			'whole'   => ! $cut && 1 === count( $seals ) && $seals[0]['entries'] === count( $records ) && count( $records ) > 0,
			'cut'     => $cut,
		];
	}

	/**
	 * Compares the seal of a day with the log as it is now.
	 *
	 * @return array{day:string,state:string,text:string} State: same, differs or unknown.
	 */
	public static function seal( array $s ): array {
		global $wpdb;
		$say = static fn( string $state, string $text ) => [ 'day' => $s['day'], 'state' => $state, 'text' => $text ];
		if ( $s['key_id'] !== Format::key_id() ) {
			return $say( 'unknown', __( 'This seal was made with another key, so it cannot be checked here. It may be from another site.', 'alastor' ) );
		}
		$now = Seal::between( $s['from'], $s['to'] );
		if ( $now['entries'] === $s['entries'] && hash_equals( $s['list'], $now['list'] ) ) {
			$link = $s['seal_hash'] ? $wpdb->get_var( $wpdb->prepare( 'SELECT hash FROM ' . Db::table( 'event_chain' ) . ' WHERE seq = %d', $s['seal_number'] ) ) : null; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			/* translators: %s: number of entries. */
			$text = sprintf( _n( '%s entry, the same as when the seal was made.', '%s entries, the same as when the seal was made.', $s['entries'], 'alastor' ), number_format_i18n( $s['entries'] ) );
			return $say( 'same', $s['seal_hash'] && $link !== $s['seal_hash'] ? $text . ' ' . __( 'The end of the chain is another one. This happens when the seal was started again.', 'alastor' ) : $text );
		}
		$days = (int) Settings::get( 'general.event_retention_days', 90 );
		if ( $days > 0 && $s['from'] < time() - $days * DAY_IN_SECONDS ) {
			return $say( 'unknown', __( 'Entries of this time are older than the time you keep the log and were removed, so it cannot be checked any more.', 'alastor' ) );
		}
		$erased = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . Db::table( 'event_chain' ) . " WHERE erased <> '' AND created_at >= %d AND created_at < %d", $s['from'], $s['to'] ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( $erased && $now['entries'] === $s['entries'] ) {
			/* translators: %s: number of entries. */
			return $say( 'unknown', sprintf( _n( 'In %s entry of this day a name was erased through the privacy tools, so the seal of the day cannot match. Compare the attached file to check the others.', 'In %s entries of this day names were erased through the privacy tools, so the seal of the day cannot match. Compare the attached file to check the others.', $erased, 'alastor' ), number_format_i18n( $erased ) ) );
		}
		if ( $now['entries'] !== $s['entries'] ) {
			/* translators: 1: number then, 2: number now. */
			$text = sprintf( __( 'There were %1$s entries when the seal was made, and there are %2$s now.', 'alastor' ), number_format_i18n( $s['entries'] ), number_format_i18n( $now['entries'] ) );
			$gone = self::gone();
			if ( $s['from'] < $gone['limit'] && $now['entries'] < $s['entries'] ) {
				return $say( 'unknown', $text . ' ' . __( 'ALASTOR removed the oldest entries, because the log had reached its limit.', 'alastor' ) );
			}
			/* translators: 1: date and time, 2: user name. */
			return $say( 'differs', $s['from'] < $gone['before'] ? $text . ' ' . sprintf( __( 'Old entries were deleted with ALASTOR on %1$s by %2$s.', 'alastor' ), wp_date( 'Y-m-d H:i', $gone['at'] ), $gone['by'] ?: __( 'nobody who was signed in', 'alastor' ) ) : $text );
		}
		return $say( 'differs', __( 'The number of entries is the same, but at least one of them was changed.', 'alastor' ) );
	}

	/** A failed query must not look like deleted entries. */
	private static function sure(): void {
		global $wpdb;
		if ( '' !== $wpdb->last_error ) {
			throw new \RuntimeException( 'The log could not be read: ' . $wpdb->last_error );
		}
	}
}
