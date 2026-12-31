<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Scanner;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\{Audit, Budget, Http, Job, Paths, Plugin, Settings, StartableJob, StepResult};
use Alastor\Detection\Engine;

defined( 'ABSPATH' ) || exit;

/**
 * One scan: lists the files, reads them, then reads the database. It can stop after any file and go on later.
 */
final class ScanJob implements StartableJob {

	public const TYPE   = 'scanner.scan';
	public const TABLES = [ 'options', 'posts', 'postmeta', 'comments' ];
	/** Files a quick scan reads: those the server can run or obeys. */
	public const QUICK  = [ 'php', 'htaccess', 'ini' ];
	private const ROW_MAX = 2097152;

	private ?Engine $engine = null;
	/** @var array<string,string>|null Published checksums (MD5) of the installed WordPress, once they were needed. */
	private ?array $core = null;

	public function type(): string {
		return self::TYPE;
	}

	public function label(): string {
		return __( 'Malware scan', 'alastor' );
	}

	/** A scan only reads, so the overview may start one. Chosen folders go through POST /scanner/start, which checks them. */
	public function scope( array $input ): array|\WP_Error {
		$mode = $input['mode'] ?? 'quick';
		return in_array( $mode, [ 'quick', 'full' ], true )
			? [ 'mode' => $mode, 'reread' => ! empty( $input['reread'] ) ]
			: new \WP_Error( 'alastor_invalid', __( 'Unknown kind of scan.', 'alastor' ), [ 'status' => 400 ] );
	}

	public function start( Job $job ): array {
		$scope = $job->scope + [ 'mode' => 'quick', 'paths' => [], 'database' => self::TABLES, 'reread' => false ];
		$dirs  = $scope['paths'] ? array_values( array_filter( array_map( [ Paths::class, 'safe' ], $scope['paths'] ) ) ) : ( 'custom' === $scope['mode'] ? [] : array_map( static fn( $r ) => rtrim( $r, '/' ), Paths::roots() ) );
		$this->core = null;
		Audit::log( 'scan.started', $scope['mode'], 'success', [ 'job_id' => $job->id, 'source' => $job->source ] );
		return [
			'mode'   => $scope['mode'],
			'reread' => (bool) $scope['reread'],
			'dirs'   => $dirs,
			'tables' => array_values( array_intersect( self::TABLES, (array) $scope['database'] ) ),
			'engine' => $this->engine()->version(),
			'phase'  => $dirs ? 'list' : 'database',
			'dir'    => 0,
			'walk'   => [],
			'todo'   => [],
			'end'    => false,
			'table'  => 0,
			'last'   => 0,
			'full'   => [],
			'files'  => 0,
			'rows'   => 0,
			'n'      => [ 'read' => 0, 'unchanged' => 0, 'other' => 0, 'rows' => 0, 'bytes' => 0, 'seen' => 0 ],
			'slow'   => [],
		];
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		return match ( $c['phase'] ) {
			'list'  => $this->list( $job, $c, $budget ),
			'files' => $this->files( $job, $c, $budget ),
			default => $this->database( $job, $c, $budget ),
		};
	}

	private function engine(): Engine {
		return $this->engine ??= new Engine();
	}

	private function walk( array $c, Budget $budget, int $max ): array {
		return Paths::walk( $c['dirs'][ $c['dir'] ], $c['walk'], $budget, [ 'max' => $max, 'exclude' => (array) Settings::get( 'scanner.exclude', [] ) ] ); // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
	}

	private function list( Job $job, array $c, Budget $budget ): StepResult {
		if ( is_file( $c['dirs'][ $c['dir'] ] ) ) {
			++$c['files'];
			$done = true;
		} else {
			$w           = $this->walk( $c, $budget, 3000 );
			$c['files'] += count( $w['files'] );
			$c['walk']   = $w['state'];
			$done        = $w['done'];
			foreach ( $w['skipped'] as $s ) {
				Store::skip( $job->id, Paths::rel( $s['path'] ), $s['reason'] );
			}
		}
		if ( $done ) {
			$c['walk'] = [];
			if ( ++$c['dir'] >= count( $c['dirs'] ) ) {
				$c['dir']   = 0;
				$c['phase'] = 'files';
			}
		}
		return StepResult::next( $c, $c['files'], null, __( 'Listing files', 'alastor' ) );
	}

	private function files( Job $job, array $c, Budget $budget ): StepResult {
		if ( ! $c['todo'] && ! $c['end'] ) {
			$dir = $c['dirs'][ $c['dir'] ];
			if ( is_file( $dir ) ) {
				$c['todo'] = [ $dir ];
				$done      = true;
			} else {
				$w         = $this->walk( $c, $budget, 100 );
				$c['todo'] = $w['files'];
				$c['walk'] = $w['state'];
				$done      = $w['done'];
			}
			if ( $done ) {
				$c['walk'] = [];
				$c['end']  = ++$c['dir'] >= count( $c['dirs'] );
			}
		}
		$known = Store::files( array_map( [ Paths::class, 'rel' ], $c['todo'] ) );
		$same  = [];
		$new   = [];
		$until = microtime( true ) + 2; // Save progress every two seconds.
		while ( $c['todo'] ) {
			$path = array_shift( $c['todo'] );
			$this->file( $job->id, $path, $c, $known, $same, $new );
			++$c['n']['seen'];
			if ( ! $budget->ok() || microtime( true ) > $until ) {
				break;
			}
		}
		Store::save_files( $new ); // One query for all. After a break in between, these files are read again.
		Store::seen( $same, $job->id );
		if ( ! $c['todo'] && $c['end'] ) {
			$c['phase'] = 'database';
		}
		return StepResult::next( $c, $c['n']['seen'], max( $c['files'], $c['n']['seen'] ), __( 'Checking files', 'alastor' ) );
	}

	private function file( int $scan, string $path, array &$c, array $known, array &$same, array &$new ): void {
		$rel  = Paths::rel( $path );
		$kind = Engine::kind( $rel );
		if ( 'quick' === $c['mode'] && ! in_array( $kind, self::QUICK, true ) ) {
			++$c['n']['other'];
			return;
		}
		clearstatcache( true, $path );
		$stat = @stat( $path ); // phpcs:ignore -- the file may be gone by now.
		if ( ! $stat || ! is_file( $path ) ) {
			Store::skip( $scan, $rel, 'gone' );
			return;
		}
		$row  = $known[ sha1( $rel ) ] ?? null;
		$fits = $row && $row['engine'] === $c['engine'] && 0 === (int) $row['hits'];
		$days = (int) Settings::get( 'scanner.reread_days', 7 );
		if ( $fits && ! $c['reread'] && (int) $row['size'] === $stat['size'] && (int) $row['mtime'] === $stat['mtime'] && (int) $row['ctime'] === $stat['ctime'] && (int) $row['read_at'] > time() - $days * DAY_IN_SECONDS ) {
			++$c['n']['unchanged'];
			$same[] = $row['path_hash'];
			return;
		}
		if ( $stat['size'] > (int) Settings::get( 'scanner.max_mb', 5 ) * MB_IN_BYTES ) {
			if ( ! $this->official( $path, $rel, $stat['size'] ) ) {
				Store::skip( $scan, $rel, 'too_large' );
				return;
			}
			++$c['n']['read'];
			$c['n']['bytes'] += $stat['size'];
			$new[] = [ 'path' => $rel, 'size' => $stat['size'], 'mtime' => $stat['mtime'], 'ctime' => $stat['ctime'], 'sha256' => (string) hash_file( 'sha256', $path ), 'engine' => $c['engine'], 'hits' => 0, 'read_at' => time(), 'scan_id' => $scan ];
			return;
		}
		$code = is_readable( $path ) ? @file_get_contents( $path ) : false; // phpcs:ignore -- reported as unreadable.
		if ( false === $code ) {
			Store::skip( $scan, $rel, 'unreadable' );
			return;
		}
		++$c['n']['read'];
		$c['n']['bytes'] += strlen( $code );
		$sha              = hash( 'sha256', $code );
		$hits             = [];
		$partial          = false;
		if ( ! $fits || $row['sha256'] !== $sha ) {
			$hits    = $this->check( $rel, $code, $sha );
			$partial = $this->engine()->partial || $this->engine()->gave_up;
			foreach ( $hits as $hit ) {
				$block = Plugin::module( 'incident' ) && strlen( $code ) <= 2 * MB_IN_BYTES ? \Alastor\Incident\Cleaner::find_block( $path, $code, \Alastor\Incident\Cleaner::lines( $hit ) ) : null;
				if ( $block ) {
					$hit['evidence']['block'] = $block;
				}
				Store::hit( $hit, 'file', $rel, $scan, [ 'size' => $stat['size'], 'modified' => gmdate( 'Y-m-d H:i:s', $stat['mtime'] ) . ' UTC', 'sha256' => $sha ] );
			}
			if ( $partial ) {
				Store::skip( $scan, $rel, 'partial' );
			}
		}
		// A file that was only partly checked is never treated as known.
		$new[] = [ 'path' => $rel, 'size' => $stat['size'], 'mtime' => $stat['mtime'], 'ctime' => $stat['ctime'], 'sha256' => $sha, 'engine' => $partial ? '' : $c['engine'], 'hits' => count( $hits ), 'read_at' => time(), 'scan_id' => $scan ];
	}

	/**
	 * A file of WordPress itself that is too large for the rules counts as checked when it is identical to the
	 * published release. Without an answer from wordpress.org it stays "not checked".
	 */
	private function official( string $path, string $rel, int $size ): bool {
		if ( $size > 50 * MB_IN_BYTES || ! preg_match( '~^wp-(?:includes|admin)/~', $rel ) || ! is_readable( $path ) ) {
			return false;
		}
		if ( null === $this->core ) {
			require ABSPATH . WPINC . '/version.php'; // The version of the files, not one that a plugin may have changed.
			$this->core = [];
			foreach ( array_unique( [ $wp_local_package ?? 'en_US', 'en_US' ] ) as $locale ) {
				$got  = Http::get( 'https://api.wordpress.org/core/checksums/1.0/?' . http_build_query( [ 'version' => (string) $wp_version, 'locale' => $locale ] ), [ 'ttl' => DAY_IN_SECONDS, 'timeout' => 8 ] );
				$sums = is_wp_error( $got ) ? null : ( $got['json']['checksums'] ?? null );
				if ( is_array( $sums ) && $sums ) {
					$this->core = array_filter( $sums, 'is_string' );
					break;
				}
			}
		}
		$want = $this->core[ $rel ] ?? '';
		return 32 === strlen( $want ) && hash_equals( strtolower( $want ), (string) md5_file( $path ) );
	}

	/** True when the last file that check() got could not be checked completely. */
	public function incomplete(): bool {
		return $this->engine()->partial || (bool) $this->engine()->gave_up;
	}

	/** Rules, plus lists of known bad files from other parts of ALASTOR. */
	public function check( string $rel, string $code, string $sha ): array {
		$hits = $this->engine()->file( $rel, $code );
		if ( $hits && class_exists( \Alastor\Firewall\Early::class ) && \Alastor\Firewall\Early::is_ours( Paths::abs( $rel ) ) ) {
			$hits = []; // The rules in the data of the early start name attack tools. Only its unchanged files are left out.
		}
		/**
		 * Lets a threat list name a file by its SHA-256.
		 *
		 * @param array|null $known  rule_id, title, reason and source, or null.
		 * @param string     $sha256
		 * @param string     $rel    Path relative to WordPress.
		 */
		$known = apply_filters( 'alastor_scanner_known_hash', null, $sha, $rel );
		if ( is_array( $known ) && isset( $known['rule_id'], $known['title'] ) ) {
			$hits[] = [
				'rule_id'        => (string) $known['rule_id'],
				'rule_version'   => (string) ( $known['rule_version'] ?? '1' ),
				'type'           => 'malware.known',
				'title'          => (string) $known['title'],
				'severity'       => 'critical',
				'confidence'     => 'confirmed',
				'method'         => 'signature',
				'reason'         => (string) ( $known['reason'] ?? __( 'The file is identical to a known malware file.', 'alastor' ) ),
				'recommendation' => __( 'Move the file to quarantine.', 'alastor' ),
				'limitation'     => '',
				'evidence'       => [ 'source' => (string) ( $known['source'] ?? '' ) ],
			];
		}
		return $hits;
	}

	/**
	 * Answers the return watch: does the rule that reported a file still match it?
	 *
	 * @param array|null $result  An answer another part gave already.
	 * @param array|null $finding
	 * @param array      $was     State right after the clean-up: open, existed, sha256, bad.
	 */
	public static function recheck( $result, $finding, $was ) {
		if ( null !== $result || ! is_array( $finding ) || 'scanner' !== $finding['module'] || 'file' !== $finding['object_type'] || 'dismissed' === $finding['status'] ) {
			return $result;
		}
		$path = Paths::safe( $finding['object'] );
		if ( null === $path || ! is_file( $path ) || ! is_readable( $path ) || filesize( $path ) > (int) Settings::get( 'scanner.max_mb', 5 ) * MB_IN_BYTES ) {
			return $result; // The general check says what can be said about it.
		}
		$code = (string) file_get_contents( $path );
		$sha  = hash( 'sha256', $code );
		$job  = new self();
		$ids  = array_column( $job->check( Paths::rel( $path ), $code, $sha ), 'rule_id' );
		if ( in_array( $finding['rule_id'], $ids, true ) ) {
			return ! empty( $was['open'] )
				? [ 'state' => 'present', 'detail' => __( 'The same scan rule still matches.', 'alastor' ) ]
				: [ 'state' => 'returned', 'detail' => __( 'The same scan rule matches this file again.', 'alastor' ) ];
		}
		if ( $job->engine()->partial || $job->engine()->gave_up ) {
			return [ 'state' => 'unknown', 'detail' => __( 'The file could only be checked in part.', 'alastor' ) ];
		}
		if ( $ids ) {
			return [ 'state' => 'changed', 'detail' => __( 'The first rule no longer matches, but another one does. Run a scan.', 'alastor' ) ];
		}
		if ( empty( $was['existed'] ) || in_array( $sha, (array) ( $was['bad'] ?? [] ), true ) ) {
			return $result; // A file that is back is never called clean only because the rules are silent.
		}
		return [ 'state' => 'clean', 'detail' => __( 'Read again. No scan rule matches.', 'alastor' ) ];
	}

	private function database( Job $job, array $c, Budget $budget ): StepResult {
		if ( ! isset( $c['tables'][ $c['table'] ] ) ) {
			return StepResult::done( $c );
		}
		if ( ! $c['rows'] ) {
			foreach ( $c['tables'] as $t ) {
				$c['rows'] += $this->rows( $t );
			}
		}
		$table = $c['tables'][ $c['table'] ];
		$rows  = $this->read( $table, (int) $c['last'] );
		$until = microtime( true ) + 2;
		$left  = false;
		foreach ( $rows as $r ) {
			$this->row( $job->id, $table, $r );
			$c['last'] = (int) $r['id'];
			++$c['n']['rows'];
			if ( ! $budget->ok() || microtime( true ) > $until ) {
				$left = true;
				break;
			}
		}
		if ( ! $rows && ! $left ) {
			$c['full'][] = $table;
			$c['last']   = 0;
			++$c['table'];
		}
		return StepResult::next( $c, $c['n']['rows'], max( $c['rows'], $c['n']['rows'] ), __( 'Checking the database', 'alastor' ) );
	}

	private function rows( string $table ): int {
		global $wpdb;
		return (int) $wpdb->get_var( match ( $table ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			'posts' => "SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type <> 'revision'", // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			default => 'SELECT COUNT(*) FROM ' . $wpdb->$table, // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- fixed table names.
		} );
	}

	/** Next rows of a table. Texts beyond two megabytes come back as null. */
	private function read( string $table, int $last ): array {
		global $wpdb;
		$max = self::ROW_MAX;
		$cut = static fn( string $col ) => "IF(LENGTH($col) > $max, NULL, $col)";
		$sql = match ( $table ) {
			'posts'    => "SELECT ID AS id, ID AS owner, 'post_content' AS name, " . $cut( 'post_content' ) . " AS value, post_excerpt AS more FROM {$wpdb->posts} WHERE ID > %d AND post_type <> 'revision' ORDER BY ID LIMIT 50",
			'postmeta' => 'SELECT meta_id AS id, post_id AS owner, meta_key AS name, ' . $cut( 'meta_value' ) . " AS value, '' AS more FROM {$wpdb->postmeta} WHERE meta_id > %d ORDER BY meta_id LIMIT 200",
			'comments' => "SELECT comment_ID AS id, comment_ID AS owner, 'comment_content' AS name, " . $cut( 'comment_content' ) . " AS value, comment_author_url AS more FROM {$wpdb->comments} WHERE comment_ID > %d ORDER BY comment_ID LIMIT 200",
			default    => 'SELECT option_id AS id, 0 AS owner, option_name AS name, ' . $cut( "IFNULL(option_value,'')" ) . " AS value, '' AS more FROM {$wpdb->options} WHERE option_id > %d ORDER BY option_id LIMIT 50",
		};
		$rows = $wpdb->get_results( $wpdb->prepare( $sql, $last ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( ! is_array( $rows ) || '' !== $wpdb->last_error ) {
			throw new \RuntimeException( 'The table could not be read: ' . $wpdb->last_error );
		}
		return $rows;
	}

	private function row( int $scan, string $table, array $r ): void {
		$where = 'options' === $table ? $r['name'] : ( 'comments' === $table ? 'comment:' . $r['owner'] : 'post:' . $r['owner'] );
		if ( null === $r['value'] ) {
			if ( 'postmeta' !== $table || '' !== (string) $r['name'] ) {
				Store::skip( $scan, $table . ': ' . $where . ( 'postmeta' === $table ? ' ' . $r['name'] : '' ), 'too_large' );
			}
			return;
		}
		$text = $r['value'] . ( '' !== (string) $r['more'] ? "\n" . $r['more'] : '' );
		if ( strlen( $text ) < 20 ) {
			return;
		}
		$text = str_replace( [ '\\/', '\\"' ], [ '/', '"' ], $text ); // Page builders store HTML inside JSON.
		foreach ( $this->engine()->text( $text, 'db', $table . ': ' . $r['name'] ) as $hit ) {
			[ $type, $object ] = match ( $table ) {
				'options'  => [ 'option', $r['name'] ],
				'comments' => [ 'url', admin_url( 'comment.php?action=editcomment&c=' . $r['owner'] ) ],
				default    => [ 'post', $where ],
			};
			Store::hit( $hit, $type, $object, $scan, [ 'table' => $table, 'field' => $r['name'] ], 'postmeta' === $table ? $r['name'] : '' );
		}
		if ( $this->engine()->gave_up ) {
			Store::skip( $scan, $table . ': ' . $where, 'partial' );
		}
	}

	public function finish( Job $job, array $c ): array {
		$closed = Store::close( $job->id, $c['full'] );
		$hits   = Store::hits( $job->id );
		$skips  = Store::skipped( $job->id );
		$sum    = [
			'mode'      => $c['mode'],
			'engine'    => $c['engine'],
			'listed'    => $c['files'],
			'files'     => $c['n']['read'],
			'bytes'     => $c['n']['bytes'],
			'unchanged' => $c['n']['unchanged'],
			'other'     => $c['n']['other'],
			'rows'      => $c['n']['rows'],
			'skipped'   => $skips,
			'hits'      => count( $hits ),
			'severity'  => array_count_values( array_column( $hits, 'severity' ) ),
			'closed'    => $closed,
			'paths'     => array_map( [ Paths::class, 'rel' ], 'custom' === $c['mode'] ? $c['dirs'] : [] ),
			'tables'    => $c['full'],
		];
		Audit::log( 'scan.finished', $c['mode'], 'success', [ 'job_id' => $job->id, 'files' => $sum['files'], 'findings' => $sum['hits'], 'not_checked' => array_sum( $skips ) ], $hits ? 'warning' : 'info' );
		Store::prune();
		return $sum;
	}
}
