<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Scanner;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Http;
use Alastor\Core\{Audit, Cli, Findings, Job, Jobs, Paths, Rest, Rules, Settings};
use Alastor\Detection\Engine;

defined( 'ABSPATH' ) || exit;

/**
 * Looks for malware indicators in files and in the database.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'scanner';
	}

	public function label(): string {
		return __( 'Malware scanner', 'alastor' );
	}

	public function defaults(): array {
		return [
			'schedule'       => 'daily',
			'schedule_time'  => '03:00',
			'schedule_mode'  => 'full',
			'max_mb'         => 5,
			'reread_days'    => 7,
			'exclude'        => [], // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
			'uploads'        => 'report',
			'packages'       => 'report',
			'disabled_rules' => [],
		];
	}

	public function sanitize( array $in, array $old ): array {
		$out                  = Settings::coerce( $in, $this->defaults() );
		$out['schedule']      = in_array( $out['schedule'], [ 'off', 'twicedaily', 'daily', 'weekly' ], true ) ? $out['schedule'] : 'daily';
		$out['schedule_mode'] = 'quick' === $out['schedule_mode'] ? 'quick' : 'full';
		$out['schedule_time'] = preg_match( '/^(?:[01]\d|2[0-3]):[0-5]\d$/', $out['schedule_time'] ) ? $out['schedule_time'] : '03:00';
		$out['max_mb']        = max( 1, min( 50, $out['max_mb'] ) );
		$out['reread_days']   = max( 1, min( 60, $out['reread_days'] ) );
		$out['uploads']       = in_array( $out['uploads'], [ 'off', 'report', 'block' ], true ) ? $out['uploads'] : 'report';
		$out['packages']      = in_array( $out['packages'], [ 'off', 'report', 'block' ], true ) ? $out['packages'] : 'report';
		$exclude              = [];
		foreach ( (array) $out['exclude'] as $p ) {
			$p = trim( str_replace( '\\', '/', sanitize_text_field( (string) $p ) ), '/ ' );
			if ( '' === $p ) {
				continue;
			}
			if ( str_contains( $p, '..' ) || preg_match( '/^[A-Za-z]:|\0/', $p ) || ! preg_match( '/[A-Za-z0-9]/', $p ) || in_array( strtolower( $p ), [ 'wp-content', 'wp-content/plugins', 'wp-content/themes', 'wp-content/uploads', 'wp-includes', 'wp-admin' ], true ) ) {
				/* translators: %s: folder */
				throw new \InvalidArgumentException( sprintf( __( '"%s" cannot be left out. Name a smaller folder, relative to the WordPress folder.', 'alastor' ), $p ) );
			}
			$exclude[] = $p;
		}
		$out['exclude']        = array_slice( array_values( array_unique( $exclude ) ), 0, 200 ); // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
		$out['disabled_rules'] = array_values( array_intersect( array_unique( array_map( 'strval', (array) $out['disabled_rules'] ) ), array_keys( Rules::load( 'scanner' ) ) ) );
		return $out;
	}

	public function schema( string $charset, string $prefix ): array {
		return Store::schema( $charset, $prefix );
	}

	public function boot(): void {
		Uploads::hooks();
		Packages::hooks();

		Http::allow( 'api.wordpress.org', __( 'Published checksums of the installed WordPress release.', 'alastor' ), 'scanner', __( 'The WordPress version and language', 'alastor' ) );
		add_filter( 'alastor_recheck_finding', [ ScanJob::class, 'recheck' ], 10, 3 );
		add_filter( 'alastor_planned_labels', static fn( $names ) => [ 'alastor_scanner_scheduled' => __( 'Malware scan', 'alastor' ) ] + (array) $names );
	}

	public function jobs(): array {
		return [ new ScanJob() ];
	}

	public function cron(): array {
		return [ 'alastor_scanner_scheduled' => [ 'interval' => Settings::get( 'scanner.schedule', 'daily' ), 'callback' => [ $this, 'scheduled' ], 'at' => Settings::get( 'scanner.schedule_time', '03:00' ) ] ];
	}

	public function scheduled(): void {
		$id = Jobs::dispatch( ScanJob::TYPE, [ 'mode' => Settings::get( 'scanner.schedule_mode', 'full' ) ], 'schedule' );
		if ( is_wp_error( $id ) ) {
			Audit::log( 'scan.not_started', 'schedule', 'failed', [ 'reason' => $id->get_error_message() ], 'notice' );
		}
	}

	public function routes( Rest $r ): void {
		$r->get( '/scanner', [ $this, 'state' ] );
		$r->post( '/scanner/start', [ $this, 'start' ], [
			'mode'     => [ 'type' => 'string', 'enum' => [ 'quick', 'full', 'custom' ], 'default' => 'quick' ],
			'paths'    => [ 'type' => 'array', 'items' => [ 'type' => 'string' ], 'maxItems' => 50, 'default' => [] ],
			'database' => [ 'type' => 'array', 'items' => [ 'type' => 'string', 'enum' => ScanJob::TABLES ], 'default' => ScanJob::TABLES ],
			'reread'   => [ 'type' => 'boolean', 'default' => false ],
		] );
		$r->confirmed( '/scanner/packages/{package}/allow', [ Packages::class, 'allow_preview' ], [ Packages::class, 'allow' ] );
		$r->get( '/scanner/history', [ $this, 'history' ] );
		$r->get( '/scanner/scans/{id}', [ $this, 'scan' ] );
		$r->get( '/scanner/scans/{id}/skipped', [ $this, 'skipped' ], [ 'reason' => 'string', 'search' => 'string', 'page' => [ 'type' => 'integer', 'minimum' => 1, 'default' => 1 ], 'per_page' => [ 'type' => 'integer', 'minimum' => 1, 'maximum' => 200, 'default' => 25 ] ] );
		$r->get( '/scanner/compare', [ $this, 'compare' ], [ 'old' => [ 'type' => 'integer', 'required' => true ], 'new' => [ 'type' => 'integer', 'required' => true ] ] );
		$r->get( '/scanner/rules', [ $this, 'rules' ] );
		$r->post( '/scanner/rules/{rule}', [ $this, 'switch_rule' ], [ 'enabled' => [ 'type' => 'boolean', 'required' => true ] ] );
		$r->post( '/scanner/test', [ $this, 'test' ], [ 'code' => [ 'type' => 'string', 'required' => true ], 'kind' => [ 'type' => 'string', 'enum' => [ 'php', 'js', 'html', 'db', 'htaccess' ], 'default' => 'php' ] ] );
	}

	public function state(): array {
		$engine = new Engine();
		$last   = Jobs::last_completed( ScanJob::TYPE );
		$all    = Rules::load( 'scanner' );
		$full   = $this->last_full();
		return [
			'last'      => $last?->to_array(),
			'last_full' => $full?->to_array(),
			'open'      => Findings::counts( 'severity', [ 'module' => 'scanner', 'status' => 'open' ] ),
			'engine'    => $engine->version(),
			'rules'     => count( $all ),
			'rules_on'  => count( $engine->rules() ),
			'files'     => Rules::versions( 'scanner' ),
			'schedule'  => Settings::get( 'scanner.schedule' ),
			'mode'      => Settings::get( 'scanner.schedule_mode' ),
			'next'      => wp_next_scheduled( 'alastor_scanner_scheduled' ) ?: null,
			'uploads'   => Settings::get( 'scanner.uploads' ),
			'packages'  => Settings::get( 'scanner.packages' ),
			'installed' => array_map( static fn( $p ) => array_diff_key( $p, [ 'digest' => 1 ] ) + [ 'can_allow' => 'blocked' === $p['state'] && '' !== $p['digest'] ], Packages::recent() ),
			'exclude'   => Settings::get( 'scanner.exclude' ), // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
			'max_mb'    => Settings::get( 'scanner.max_mb' ),
			'reread'    => Settings::get( 'scanner.reread_days' ),
			'folders'   => $this->folders(),
		];
	}

	/** Folders offered for a custom scan. */
	private function folders(): array {
		$out = [];
		foreach ( [ 'wp-admin', 'wp-includes', 'wp-content/plugins', 'wp-content/themes', 'wp-content/mu-plugins', 'wp-content/uploads', 'wp-content/languages' ] as $rel ) {
			$path = Paths::safe( $rel );
			if ( null !== $path && is_dir( $path ) ) {
				$out[] = $rel;
			}
		}
		return $out;
	}

	private function last_full(): ?Job {
		foreach ( Jobs::history( ScanJob::TYPE, 60 ) as $job ) {
			if ( 'full' === ( $job->summary['mode'] ?? '' ) && in_array( $job->state, [ 'completed', 'completed_with_warnings' ], true ) ) {
				return $job;
			}
		}
		return null;
	}

	public function start( \WP_REST_Request $q ): array|\WP_Error {
		$scope = [ 'mode' => $q['mode'], 'reread' => (bool) $q['reread'] ];
		if ( 'custom' === $q['mode'] ) {
			$paths = [];
			foreach ( (array) $q['paths'] as $p ) {
				$p = trim( (string) $p );
				if ( '' === $p ) {
					continue;
				}
				$path = Paths::safe( $p );
				if ( null === $path ) {
					/* translators: %s: folder */
					$text = sprintf( __( '"%s" does not exist inside this site.', 'alastor' ), $p );
					return new \WP_Error( 'alastor_invalid', $text, [ 'status' => 400, 'fields' => [ 'paths' => $text ] ] );
				}
				$paths[] = $path;
			}
			$scope['paths']    = self::outer( $paths );
			$scope['database'] = array_values( (array) $q['database'] );
			if ( ! $scope['paths'] && ! $scope['database'] ) {
				$text = __( 'Choose at least one folder or one part of the database.', 'alastor' );
				return new \WP_Error( 'alastor_invalid', $text, [ 'status' => 400, 'fields' => [ 'paths' => $text ] ] );
			}
		}
		$id = Jobs::dispatch( ScanJob::TYPE, $scope );
		return is_wp_error( $id ) ? $id : [ 'job' => Jobs::get( $id )->to_array() ];
	}

	/** Leaves out folders that are inside another chosen folder. */
	private static function outer( array $paths ): array {
		$paths = array_unique( $paths );
		return array_values( array_filter( $paths, static function ( $p ) use ( $paths ) {
			foreach ( $paths as $o ) {
				if ( $o !== $p && str_starts_with( $p, $o . '/' ) ) {
					return false;
				}
			}
			return true;
		} ) );
	}

	public function history(): array {
		$items = array_map( static fn( $j ) => $j->to_array(), Jobs::history( ScanJob::TYPE, 100 ) );
		return [ 'items' => $items, 'total' => count( $items ) ];
	}

	private static function find( int $id ): Job|\WP_Error {
		$job = Jobs::get( $id );
		return $job && ScanJob::TYPE === $job->type ? $job : new \WP_Error( 'alastor_not_found', __( 'This scan does not exist any more.', 'alastor' ), [ 'status' => 404 ] );
	}

	public function scan( \WP_REST_Request $q ): array|\WP_Error {
		$job = self::find( (int) $q['id'] );
		if ( is_wp_error( $job ) ) {
			return $job;
		}
		$others = array_values( array_filter( Jobs::history( ScanJob::TYPE, 60 ), static fn( $j ) => $j->id !== $job->id && in_array( $j->state, [ 'completed', 'completed_with_warnings' ], true ) ) );
		return [
			'job'     => $job->to_array(),
			'hits'    => Store::hits( $job->id ),
			'skipped' => (object) Store::skipped( $job->id ),
			'others'  => array_map( static fn( $j ) => [ 'id' => $j->id, 'at' => $j->finished_at, 'mode' => (string) ( $j->summary['mode'] ?? '' ) ], $others ),
		];
	}

	public function skipped( \WP_REST_Request $q ): array {
		return Store::skips( (int) $q['id'], (string) $q['reason'], (string) $q['search'], (int) $q['page'], (int) $q['per_page'] );
	}

	public function compare( \WP_REST_Request $q ): array|\WP_Error {
		$a = self::find( (int) $q['old'] );
		$b = self::find( (int) $q['new'] );
		if ( is_wp_error( $a ) || is_wp_error( $b ) ) {
			return is_wp_error( $a ) ? $a : $b;
		}
		if ( $a->id > $b->id ) {
			[ $a, $b ] = [ $b, $a ];
		}
		return [
			'old'        => $a->to_array(),
			'new'        => $b->to_array(),
			'same_scope' => ( $a->summary['mode'] ?? '' ) === ( $b->summary['mode'] ?? '' ) && ( $a->summary['paths'] ?? [] ) === ( $b->summary['paths'] ?? [] ),
			'same_rules' => ( $a->summary['engine'] ?? '' ) === ( $b->summary['engine'] ?? '' ),
		] + Store::compare( $a->id, $b->id );
	}

	public function rules(): array {
		$off   = array_flip( (array) Settings::get( 'scanner.disabled_rules', [] ) );
		$open  = [];
		foreach ( Findings::query( [ 'module' => 'scanner', 'status' => 'open', 'per_page' => 5000 ] )['items'] as $f ) {
			$open[ $f['rule_id'] ] = ( $open[ $f['rule_id'] ] ?? 0 ) + 1;
		}
		$model = Rules::data( 'scanner/analysis' );
		$items = [];
		foreach ( Rules::load( 'scanner' ) as $id => $r ) {
			$signs   = [ 'AL-PHP-120' => 'obfuscation', 'AL-PHP-121' => 'webshell' ][ $id ] ?? null;
			$items[] = [
				'id'         => $id,
				'version'    => $r['version'],
				'title'      => $r['title'],
				'group'      => (string) ( $r['group'] ?? '' ),
				'method'     => (string) ( $r['method'] ?? 'heuristic' ),
				'severity'   => $r['severity'],
				'confidence' => $r['confidence'],
				'reason'     => (string) ( $r['reason'] ?? '' ),
				'limitation' => (string) ( $r['limitation'] ?? '' ),
				'in'         => isset( $r['on'] ) ? [ 'path' ] : (array) ( $r['in'] ?? [] ),
				'how'        => isset( $r['pattern'] ) || isset( $r['patterns'] ) ? 'pattern' : 'tokens',
				'patterns'   => isset( $r['pattern'] ) ? [ $r['pattern'] ] : (array) ( $r['patterns'] ?? [] ),
				'signs'      => $signs ? array_values( array_map( static fn( $s ) => [ 'sign' => $s[1], 'points' => $s[0] ], $model[ $signs ]['signs'] ?? [] ) ) : [],
				'enabled'    => ! isset( $off[ $id ] ),
				'open'       => $open[ $id ] ?? 0,
			];
		}
		return [ 'items' => $items, 'files' => Rules::versions( 'scanner' ), 'errors' => array_values( Rules::errors() ) ];
	}

	public function switch_rule( \WP_REST_Request $q ): array|\WP_Error {
		$id = (string) $q['rule'];
		if ( ! isset( Rules::load( 'scanner' )[ $id ] ) ) {
			return new \WP_Error( 'alastor_not_found', __( 'This rule does not exist.', 'alastor' ), [ 'status' => 404 ] );
		}
		$off = array_diff( (array) Settings::get( 'scanner.disabled_rules', [] ), [ $id ] );
		if ( ! $q['enabled'] ) {
			$off[] = $id;
		}
		Settings::update( 'scanner', [ 'disabled_rules' => array_values( $off ) ] );
		Audit::log( $q['enabled'] ? 'scanner.rule_on' : 'scanner.rule_off', $id, 'success', [], $q['enabled'] ? 'info' : 'notice' );
		return [ 'id' => $id, 'enabled' => (bool) $q['enabled'] ];
	}

	/** Checks pasted code. Nothing is stored or run. */
	public function test( \WP_REST_Request $q ): array|\WP_Error {
		$code = (string) $q['code'];
		if ( strlen( $code ) > 262144 ) {
			return new \WP_Error( 'alastor_invalid', __( 'Paste at most 256 KB.', 'alastor' ), [ 'status' => 400, 'fields' => [ 'code' => __( 'Paste at most 256 KB.', 'alastor' ) ] ] );
		}
		if ( 'php' === $q['kind'] && ! str_contains( $code, '<?' ) ) {
			$code = '<?php ' . $code;
		}
		$engine = new Engine();
		$hits   = $engine->text( $code, (string) $q['kind'] );
		return [ 'hits' => $hits, 'rules' => count( $engine->rules() ), 'engine' => $engine->version(), 'incomplete' => $engine->partial || (bool) $engine->gave_up ];
	}

	public function overview(): array {
		$last = Jobs::last_completed( ScanJob::TYPE );
		$open = Findings::counts( 'severity', [ 'module' => 'scanner', 'status' => 'open' ] );
		$bad  = ( $open['critical'] ?? 0 ) + ( $open['high'] ?? 0 );
		$sum  = array_sum( $open );
		$old  = $last && $last->finished_at < time() - 8 * DAY_IN_SECONDS;
		if ( ! $last ) {
			$state = [ 'level' => 'unknown', 'text' => __( 'No malware scan has finished yet.', 'alastor' ), 'checked_at' => null ];
		} elseif ( $sum ) {
			/* translators: %s: number */
			$state = [ 'level' => $bad ? 'problem' : 'attention', 'text' => sprintf( _n( 'The malware scanner has %s open finding.', 'The malware scanner has %s open findings.', $sum, 'alastor' ), number_format_i18n( $sum ) ), 'checked_at' => $last->finished_at ];
		} else {
			$state = [ 'level' => $old ? 'unknown' : 'ok', 'text' => $old ? __( 'The last malware scan is more than a week old.', 'alastor' ) : __( 'The last scan found no known signs of malware in what it read.', 'alastor' ), 'checked_at' => $last->finished_at ];
		}
		$next = [];
		if ( $bad ) {
			$next[] = [ 'title' => __( 'Look at the malware findings', 'alastor' ), 'why' => __( 'Code that takes orders from strangers gives away the whole site.', 'alastor' ), 'link' => '#/findings?module[]=scanner', 'priority' => 1 ];
		} elseif ( ! $this->last_full() ) {
			$next[] = [ 'title' => __( 'Run a full scan', 'alastor' ), 'why' => __( 'Only a full scan reads pictures, scripts and all other files.', 'alastor' ), 'link' => '#/scanner', 'priority' => 2 ];
		}
		return [
			'state' => $state,
			'back'  => $last ? [ [ 'label' => __( 'Files checked in the last scan', 'alastor' ), 'value' => (int) ( $last->summary['files'] ?? 0 ) + (int) ( $last->summary['unchanged'] ?? 0 ), 'detail' => '', 'link' => '#/scanner/scans/' . $last->id ] ] : [],
			'next'  => $next,
		];
	}

	public function commands(): array {
		return [ 'scan' => [ $this, 'cli_scan' ] ];
	}

	/**
	 * Scans the site for malware.
	 *
	 * ## OPTIONS
	 *
	 * [--mode=<mode>]
	 * : quick or full. Default: full.
	 *
	 * [--folder=<path>]
	 * : Only this file or folder, relative to the WordPress folder. --only means the same.
	 *
	 * [--reread]
	 * : Read files again that did not change.
	 *
	 * [--format=<format>]
	 * : table or json. JSON has one entry for each result; the numbers go to the error output.
	 *
	 * [--fail-on=<severity>]
	 * : critical, high, medium, low or info. The command then ends with 0 when nothing of this severity or worse was
	 * found, 1 when something was found, and 2 when nothing was found but not everything was read, or after an error.
	 */
	public function cli_scan( array $args, array $assoc ): void {
		$gate = '' !== Cli::fail_on( $assoc );
		$json = 'json' === ( $assoc['format'] ?? '' );
		$only = (string) ( $assoc['folder'] ?? $assoc['only'] ?? $assoc['path'] ?? '' ); // WP-CLI keeps --path for itself.
		$scope = [ 'mode' => 'quick' === ( $assoc['mode'] ?? '' ) ? 'quick' : 'full', 'reread' => ! empty( $assoc['reread'] ) ];
		if ( '' !== $only ) {
			$path = Paths::safe( $only );
			if ( null === $path ) {
				Cli::broken( 'This path does not exist inside the site.', $assoc );
				return;
			}
			$scope = [ 'mode' => 'custom', 'paths' => [ $path ], 'database' => [] ] + $scope;
		}
		$id = Jobs::dispatch( ScanJob::TYPE, $scope, 'cli' );
		if ( is_wp_error( $id ) ) {
			Cli::broken( $id->get_error_message(), $assoc );
			return;
		}
		$job = Jobs::run_to_end( $id );
		if ( ! $job || ! in_array( $job->state, [ 'completed', 'completed_with_warnings' ], true ) ) {
			Cli::broken( 'The scan ended as ' . ( $job->state ?? 'unknown' ) . '. ' . ( $job->error ?? '' ), $assoc );
			return;
		}
		$s    = $job->summary;
		$hits = Store::hits( $id );
		if ( $json ) {
			Cli::table( $hits, [ 'severity', 'confidence', 'status', 'rule_id', 'object', 'title' ], $assoc );
		}
		foreach ( $json ? [] : $hits as $h ) {
			Cli::line( strtoupper( $h['severity'] ) . " ({$h['confidence']} confidence)  {$h['rule_id']}  {$h['object']}  {$h['title']}" );
		}
		Cli::note( sprintf( 'Read %d files, %d unchanged, %d database entries. Not checked: %d.', $s['files'], $s['unchanged'], $s['rows'], array_sum( (array) $s['skipped'] ) ), $assoc );
		if ( ! $gate ) {
			$json || Cli::success( sprintf( '%d findings.', $s['hits'] ) );
			return;
		}
		// What somebody dismissed does not count again. A file that was deleted during the scan is no gap.
		$open = array_filter( $hits, static fn( $h ) => 'dismissed' !== $h['status'] );
		Cli::finish( $assoc, array_count_values( array_column( $open, 'severity' ) ), 'completed' === $job->state && ! array_sum( array_diff_key( (array) $s['skipped'], [ 'gone' => 1 ] ) ) );
	}

	public function privacy(): array {
		return [ [
			'data'        => __( 'Path, size, times and SHA-256 of each checked file, and short pieces of suspicious code', 'alastor' ),
			'purpose'     => __( 'To skip unchanged files and to show why something was reported', 'alastor' ),
			'stored'      => __( 'Database of this site', 'alastor' ),
			'retention'   => __( 'The newest 30 scans', 'alastor' ),
			'leaves_site' => false,
		], [
			'data'        => __( 'Name, version, time and result of up to 20 plugins and themes that were checked before the installation, with the suspicious places', 'alastor' ),
			'purpose'     => __( 'To show what was found, and to let you allow a stopped package once', 'alastor' ),
			'stored'      => __( 'Database of this site', 'alastor' ),
			'retention'   => __( 'At most 20. New ones replace old ones, stopped packages last.', 'alastor' ),
			'leaves_site' => false,
		], [
			'data'        => __( 'WordPress version and language', 'alastor' ),
			'purpose'     => __( 'To compare WordPress files that are too large to read with the published checksums', 'alastor' ),
			'stored'      => __( 'Not stored by ALASTOR. WordPress.org sees the address of your server.', 'alastor' ),
			'retention'   => __( 'The answer is kept for one day', 'alastor' ),
			'leaves_site' => \Alastor\Core\General::may_ask_wporg(),
		] ];
	}
}
