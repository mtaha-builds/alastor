<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\OutsideScan;

use Alastor\Core\{Audit, Findings, Job, Jobs, Paths, Rules};

defined( 'ABSPATH' ) || exit;

/**
 * Turns the JSON result of the outside scan into findings. The file is untrusted: titles, reasons and advice come
 * from ALASTOR itself, looked up by rule. From the file come only checked paths, numbers and short pieces of evidence.
 */
final class Import {

	public const OPTION = 'alastor_outside_scan';
	public const MODULE = 'outside_scan';
	/** Size of the text in bytes. */
	public const MAX    = 3145728;
	/** Rules whose severity depends on the file, and the levels the scan gives them. */
	private const SCORED = [ 'AL-PHP-120', 'AL-PHP-121' ];
	private const SCORES = [ 'high', 'medium' ];
	/** A clock may be this many seconds ahead before the result mentions it. */
	private const AHEAD  = 300;

	/**
	 * Checks a result and hands it to the import job.
	 *
	 * @param bool $elsewhere Accept a result that names another folder.
	 * @return int|\WP_Error Number of the job.
	 */
	public static function queue( string $text, bool $elsewhere = false, string $source = 'manual' ): int|\WP_Error {
		$r = self::read( $text );
		if ( is_wp_error( $r ) ) {
			return $r;
		}
		if ( ! $elsewhere && ! self::same_folder( rtrim( $r['path'], '/' ), rtrim( Paths::encode( Paths::root() ), '/' ) ) ) {
			/* translators: %s: folder. */
			return new \WP_Error( 'alastor_outside_path', sprintf( __( 'This result is from the folder %s, not from this site. Import it only if that folder is this site under another name.', 'alastor' ), $r['path'] ), [ 'status' => 409, 'path' => $r['path'] ] );
		}
		$last = get_option( self::OPTION, [] );
		$last = is_array( $last ) ? $last : [];
		// A result cannot be newer than its own import, whatever date it carried.
		if ( min( $last['finished'] ?? 0, $last['imported_at'] ?? 0 ) > $r['finished'] ) {
			return new \WP_Error( 'alastor_outside_old', __( 'A newer result was imported already.', 'alastor' ), [ 'status' => 409 ] );
		}
		$findings = [];
		foreach ( $r['findings'] as $f ) {
			$findings[ Findings::fingerprint( self::MODULE, $f['rule_id'], $f['object'] ) ] ??= $f;
		}
		$batch = Queue::put( array_diff_key( $r, [ 'findings' => 1 ] ), $findings );
		if ( '' === $batch ) {
			return new \WP_Error( 'alastor_outside_store', __( 'The result could not be saved in the database. Nothing was imported.', 'alastor' ), [ 'status' => 500 ] );
		}
		$job = Jobs::dispatch( ImportJob::TYPE, [ 'batch' => $batch, 'total' => count( $findings ), 'finished' => $r['finished'], 'complete' => $r['complete'] ], $source );
		is_wp_error( $job ) ? Queue::forget( $batch ) : Queue::forget_others( $batch );
		return $job;
	}

	/** Upper and lower case are the same only on Windows. */
	private static function same_folder( string $a, string $b ): bool {
		return '\\' === DIRECTORY_SEPARATOR ? 0 === strcasecmp( $a, $b ) : $a === $b;
	}

	/**
	 * Stores one finding. Storing it a second time changes nothing.
	 *
	 * @return string What to count: "unknown" (rule not known here, not stored), "hidden" (WordPress does not see the file) or "seen".
	 */
	public static function store( array $f, int $finished, int $job ): string {
		$kind = self::kind( $f['rule_id'] );
		if ( ! $kind ) {
			return 'unknown';
		}
		$evidence = $f['evidence'] + [ 'scanned_at' => gmdate( 'Y-m-d H:i', $finished ) . ' UTC' ];
		$hidden   = 'OS-CORE-MISSING' !== $f['rule_id'] && 'missing' !== ( $evidence['now'] ?? '' ) && null === Paths::safe( $f['object'] );
		if ( $hidden ) {
			$evidence['wordpress'] = __( 'WordPress does not see this file now. It was removed after the scan, or something hides it.', 'alastor' );
		}
		Findings::upsert( [
			'module'      => self::MODULE,
			'object_type' => 'file',
			'object'      => $f['object'],
			'fingerprint' => Findings::fingerprint( self::MODULE, $f['rule_id'], $f['object'] ),
			'severity'    => self::severity( $f, $kind ),
			'evidence'    => $evidence,
			'scan_id'     => $job,
		] + $kind );
		return $hidden ? 'hidden' : 'seen';
	}

	/** The level comes from the rule. Two rules score each file; for them the file may name one of the levels the scan can give. */
	private static function severity( array $f, array $kind ): string {
		return in_array( $f['rule_id'], self::SCORED, true ) && in_array( $f['severity'], self::SCORES, true ) ? $f['severity'] : $kind['severity'];
	}

	public static function close( int $id ): void {
		Findings::set_status( $id, 'resolved', __( 'The newest outside scan checked everything and no longer finds it.', 'alastor' ) );
	}

	/** Saves the result after its last finding was stored. Null when the uploaded result is gone. */
	public static function save( Job $job, int $last_id, int $unknown, int $hidden, int $closed ): ?array {
		$last = get_option( self::OPTION );
		if ( is_array( $last ) && ( $last['job'] ?? 0 ) === $job->id ) {
			return $last; // PHP stopped after saving; this is the second try.
		}
		$sum = Queue::summary( $job->scope['batch'] );
		if ( ! $sum ) {
			return null;
		}
		$sum['complete'] = $sum['complete'] && ! $unknown; // A finding this ALASTOR cannot name is no all-clear.
		$sum += [
			'job'         => $job->id,
			'imported_at' => time(),
			'imported'    => Queue::stored( $job->id ),
			'added'       => Queue::stored( $job->id, $last_id ),
			'unknown'     => $unknown,
			'hidden'      => $hidden,
			'closed'      => $closed,
		];
		update_option( self::OPTION, $sum, false );
		Audit::log( 'outside_scan.imported', Paths::rel( Paths::root() ) ?: '/', 'success', [ 'findings' => $sum['imported'], 'added' => $sum['added'], 'closed' => $closed, 'complete' => $sum['complete'], 'not_checked' => $sum['unread']['total'], 'job_id' => $job->id ], $sum['imported'] ? 'warning' : 'info' );
		return $sum;
	}

	/** Fixed texts and levels for a rule, or null when this ALASTOR does not know it. */
	private static function kind( string $id ): ?array {
		$own = Kinds::all()[ $id ] ?? null;
		if ( $own ) {
			return $own + [ 'rule_id' => $id, 'rule_version' => '1', 'method' => 'integrity' ];
		}
		$r = Rules::load( 'scanner' )[ $id ] ?? null;
		return $r ? [
			'rule_id'        => $id,
			'rule_version'   => $r['version'],
			'type'           => (string) ( $r['type'] ?? 'malware' ),
			'title'          => $r['title'],
			'severity'       => $r['severity'],
			'confidence'     => $r['confidence'],
			'method'         => (string) ( $r['method'] ?? 'heuristic' ),
			'reason'         => (string) ( $r['reason'] ?? '' ),
			'recommendation' => (string) ( $r['recommendation'] ?? '' ),
			'limitation'     => (string) ( $r['limitation'] ?? '' ),
		] : null;
	}

	/** Checks the whole text before anything is stored, and keeps only known fields. */
	public static function read( string $text ): array|\WP_Error {
		$bad = static fn( string $why ) => new \WP_Error( 'alastor_outside_invalid', $why, [ 'status' => 400 ] );
		if ( strlen( $text ) > self::MAX ) {
			return $bad( __( 'The file is larger than 3 MB.', 'alastor' ) );
		}
		$text = str_starts_with( $text, "\xEF\xBB\xBF" ) ? substr( $text, 3 ) : $text;
		$j    = json_decode( trim( $text ), true, 12 );
		if ( ! is_array( $j ) || Kinds::FORMAT !== ( $j['format'] ?? null ) ) {
			return $bad( __( 'This is not a result of the ALASTOR outside scan. Run the scan with --json and import that file unchanged.', 'alastor' ) );
		}
		if ( Kinds::SCHEMA !== ( $j['schema'] ?? null ) ) {
			return $bad( __( 'The result comes from another version of ALASTOR. Run the scan with the version installed here.', 'alastor' ) );
		}
		$broken = $bad( __( 'The result is damaged or was changed. Nothing was imported.', 'alastor' ) );
		$num    = static fn( mixed $v ) => is_int( $v ) && $v >= 0 && $v < 1e15;
		foreach ( [ 'counts', 'unread', 'findings', 'lists', 'list_totals', 'own', 'core', 'exclude', 'warnings' ] as $k ) {
			if ( ! is_array( $j[ $k ] ?? null ) ) {
				return $broken;
			}
		}
		if ( ! is_bool( $j['complete'] ?? null ) || ! $num( $j['started'] ?? null ) || ! $num( $j['finished'] ?? null ) || $j['finished'] < $j['started'] || ! $num( $j['since'] ?? null ) || ! $num( $j['findings_total'] ?? null )
			|| ! is_string( $j['path'] ?? null ) || ! is_string( $j['wordpress'] ?? null ) || ! array_is_list( $j['findings'] ) || count( $j['findings'] ) > Kinds::MAX || $j['findings_total'] < count( $j['findings'] )
			|| ! in_array( $j['own']['state'] ?? null, [ 'ok', 'changed', 'unchecked' ], true ) || ! in_array( $j['core']['state'] ?? null, [ 'compared', 'not_compared', 'skipped' ], true ) || ! $num( $j['core']['checked'] ?? null ) || ! $num( $j['unread']['total'] ?? null ) ) {
			return $broken;
		}
		if ( $j['finished'] > time() + DAY_IN_SECONDS || $j['finished'] < 1700000000 ) {
			return $bad( __( 'The date in the result is not possible. Check the clock of the computer that ran the scan.', 'alastor' ) );
		}
		$now = time();
		$out = [
			'started'        => min( $j['started'], $now ),
			'finished'       => min( $j['finished'], $now ), // A date in the future would keep real results out until then.
			'path'           => self::text( $j['path'], 1000 ),
			'wordpress'      => self::text( $j['wordpress'], 40 ),
			'own'            => $j['own']['state'],
			'core'           => [ 'state' => $j['core']['state'], 'checked' => $j['core']['checked'] ],
			'since'          => $j['since'],
			'findings_total' => $j['findings_total'],
			'excluded'       => array_map( static fn( $x ) => self::text( $x, 200 ), array_slice( array_values( $j['exclude'] ), 0, 50 ) ),
			'warnings'       => array_map( static fn( $x ) => self::text( $x, 600 ), array_slice( array_values( $j['warnings'] ), 0, 20 ) ),
			'counts'         => [],
			'unread'         => [ 'total' => $j['unread']['total'], 'reasons' => [], 'examples' => [] ],
			'lists'          => [],
			'list_totals'    => [],
			'findings'       => [],
		];
		if ( $j['finished'] > $now + self::AHEAD ) {
			$out['warnings'][] = __( 'The date in the result was in the future, so the time of the import is shown. Check the clock of the computer that ran the scan.', 'alastor' );
		}
		foreach ( [ 'listed', 'read', 'verified', 'excluded' ] as $k ) {
			if ( ! $num( $j['counts'][ $k ] ?? null ) ) {
				return $broken;
			}
			$out['counts'][ $k ] = $j['counts'][ $k ];
		}
		foreach ( Kinds::UNREAD as $k ) {
			if ( $num( $j['unread']['reasons'][ $k ] ?? null ) ) {
				$out['unread']['reasons'][ $k ] = $j['unread']['reasons'][ $k ];
			}
		}
		foreach ( array_slice( is_array( $j['unread']['examples'] ?? null ) ? $j['unread']['examples'] : [], 0, 100 ) as $x ) {
			if ( is_array( $x ) && ( '.' === ( $x['path'] ?? null ) || Kinds::path( $x['path'] ?? null ) ) && in_array( $x['reason'] ?? null, Kinds::UNREAD, true ) ) {
				$out['unread']['examples'][] = [ 'path' => $x['path'], 'reason' => $x['reason'] ];
			}
		}
		foreach ( Kinds::LISTS as $k ) {
			$out['lists'][ $k ]       = [];
			$out['list_totals'][ $k ] = $num( $j['list_totals'][ $k ] ?? null ) ? $j['list_totals'][ $k ] : 0;
			foreach ( array_slice( is_array( $j['lists'][ $k ] ?? null ) ? $j['lists'][ $k ] : [], 0, Kinds::LISTED ) as $x ) {
				if ( is_array( $x ) && Kinds::path( $x['path'] ?? null ) && $num( $x['changed'] ?? null ) && $num( $x['size'] ?? null ) ) {
					$out['lists'][ $k ][] = [ 'path' => $x['path'], 'changed' => $x['changed'], 'size' => $x['size'] ];
				}
			}
		}
		foreach ( $j['findings'] as $f ) {
			if ( ! is_array( $f ) || ! is_string( $f['rule_id'] ?? null ) || ! preg_match( '/^[A-Z]{2,4}-[A-Z0-9-]{1,40}$/', $f['rule_id'] ) || ! Kinds::path( $f['object'] ?? null ) || ! in_array( $f['severity'] ?? null, array_keys( Findings::SEVERITIES ), true ) || ! is_array( $f['evidence'] ?? null ) ) {
				return $broken;
			}
			$out['findings'][] = [ 'rule_id' => $f['rule_id'], 'object' => $f['object'], 'severity' => $f['severity'], 'evidence' => self::evidence( $f['evidence'] ) ];
		}
		// "Everything was checked" must follow from the numbers, not only from the word in the file.
		$out['complete'] = $j['complete'] && 0 === $out['unread']['total'] && 0 === $out['counts']['excluded'] && 'ok' === $out['own'] && 'compared' === $out['core']['state'] && $out['findings_total'] === count( $out['findings'] );
		return $out;
	}

	private static function evidence( array $e ): array {
		$out = [];
		foreach ( [ 'line', 'places', 'points', 'size' ] as $k ) {
			if ( is_int( $e[ $k ] ?? null ) && abs( $e[ $k ] ) < 1e15 ) {
				$out[ $k ] = $e[ $k ];
			}
		}
		foreach ( [ 'code' => 600, 'found' => 200, 'modified' => 40 ] as $k => $max ) {
			if ( is_string( $e[ $k ] ?? null ) ) {
				$out[ $k ] = self::text( $e[ $k ], $max );
			}
		}
		if ( in_array( $e['now'] ?? null, [ 'different', 'missing' ], true ) ) {
			$out['now'] = $e['now'];
		}
		if ( is_string( $e['sha256'] ?? null ) && preg_match( '/^[a-f0-9]{64}$/', $e['sha256'] ) ) {
			$out['sha256'] = $e['sha256'];
		}
		return $out;
	}

	private static function text( mixed $s, int $max ): string {
		$s = is_string( $s ) ? mb_scrub( $s, 'UTF-8' ) : '';
		return mb_substr( (string) preg_replace( '/[\x00-\x08\x0B-\x1F\x7F]/', '', $s ), 0, $max );
	}
}
