<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Scanner;

use Alastor\Core\{Audit, Budget, ErrorLog, Findings, Paths, Settings};
use Alastor\Detection\Engine;

defined( 'ABSPATH' ) || exit;

/**
 * Checks a plugin or theme after WordPress has unpacked it and before it is copied into place. The files are only
 * read. Language packs and WordPress itself are not checked here, and neither are plugins that somebody copies to
 * the server without WordPress.
 */
final class Packages {

	private const LIST = 'alastor_packages';
	private const KEEP = 20;
	/** Seconds for one package, and for all packages of one request. An installation must not run into the time limit of the server. */
	private const ONE  = 15.0;
	private const ALL  = 45.0;
	private const MOST = 100;
	private const OPEN = HOUR_IN_SECONDS;
	/** Rules that never stop a package by themselves, whatever level a rule pack gives them. Plugins with sign-in links can look like this. */
	private const REPORT_ONLY = [ 'AL-PHP-117' ];

	private static float $spent = 0.0;
	/** @var array|null What is known about the package that WordPress is installing right now. */
	private static ?array $now = null;
	/** @var array|null What WordPress may switch on or off before the check: plugin, active, network, closed. */
	private static ?array $was = null;

	public static function hooks(): void {
		add_filter( 'upgrader_pre_install', [ self::class, 'remember' ], 1, 2 ); // Before WordPress switches the plugin off or closes the site.
		add_filter( 'upgrader_source_selection', [ self::class, 'before' ], 999, 4 ); // After others, some of which rename the folder.
		add_filter( 'upgrader_post_install', [ self::class, 'after' ], 1, 3 ); // First: a child theme installs its parent in a later one.
	}

	/** Remembers what a stopped update must put back. */
	public static function remember( mixed $response, mixed $extra = [] ): mixed {
		$plugin    = is_array( $extra ) && is_string( $extra['plugin'] ?? null ) && function_exists( 'is_plugin_active' ) ? $extra['plugin'] : '';
		self::$was = [
			'plugin'  => $plugin,
			'active'  => '' !== $plugin && is_plugin_active( $plugin ),
			'network' => '' !== $plugin && is_plugin_active_for_network( $plugin ),
			'closed'  => is_file( ABSPATH . '.maintenance' ),
		];
		return $response;
	}

	/**
	 * After an error WordPress leaves the site in maintenance mode when the update was for the active theme, and the
	 * plugin switched off when it was updated on its own page. A stopped update must not do that.
	 */
	private static function put_back( mixed $upgrader ): void {
		$was       = self::$was;
		self::$was = null;
		if ( ! $was ) {
			return;
		}
		try {
			if ( ! $was['closed'] && is_file( ABSPATH . '.maintenance' ) && $upgrader instanceof \WP_Upgrader ) {
				$upgrader->maintenance_mode( false );
			}
			if ( $was['active'] && ! is_plugin_active( $was['plugin'] ) ) {
				activate_plugin( $was['plugin'], '', $was['network'], true ); // Silent, as WordPress switched it off.
			}
		} catch ( \Throwable $e ) {
			ErrorLog::add( 'package check', $e ); // The package stays stopped.
		}
	}

	/** @param mixed $source Unpacked folder, or an error of somebody else. */
	public static function before( mixed $source, mixed $remote = '', mixed $upgrader = null, mixed $extra = [] ): mixed {
		self::$now = null;
		$mode      = Settings::get( 'scanner.packages', 'report' );
		$extra     = is_array( $extra ) ? $extra : [];
		$kind      = self::kind( $upgrader, $extra );
		if ( 'off' === $mode || '' === $kind || ! is_string( $source ) ) {
			return $source;
		}
		$start = microtime( true );
		try {
			$p     = self::check( $source, $kind, $extra );
			$worst = array_values( array_filter( $p['hits'], static fn( $h ) => 'critical' === $h['severity'] && in_array( $h['confidence'], [ 'confirmed', 'high' ], true ) && ! in_array( $h['rule_id'], self::REPORT_ONLY, true ) ) );
			if ( $worst && 'block' === $mode ) {
				$p['digest'] = self::digest( $source, $kind );
				if ( ! self::may( $p['digest'] ) ) {
					return self::stop( $p, $worst[0], (string) $remote, $upgrader );
				}
				$p['allowed'] = true;
			}
			self::$now = $p;
			self::tell( $upgrader, $p );
		} catch ( \Throwable $e ) {
			ErrorLog::add( 'package check', $e ); // An error here never stops an installation.
			self::say( $upgrader, __( 'ALASTOR could not check this package. Start a malware scan after the installation.', 'alastor' ) );
		} finally {
			self::$spent += microtime( true ) - $start;
		}
		return $source;
	}

	/** Findings are stored only now, because before this moment the files are not in the site. */
	public static function after( mixed $response, mixed $extra = [], mixed $result = [] ): mixed {
		$p         = self::$now;
		self::$now = null;
		if ( ! $p || is_wp_error( $response ) ) {
			return $response;
		}
		try {
			$real = is_array( $result ) && is_string( $result['destination'] ?? null ) ? Paths::safe( untrailingslashit( $result['destination'] ) ) : null;
			$to   = null !== $real ? Paths::rel( $real ) : $p['to'];
			foreach ( array_slice( $p['hits'], 0, self::MOST ) as $h ) {
				Store::hit( $h, 'file', $to . $h['at'], 0, [ 'size' => $h['size'], 'sha256' => $h['sha256'], 'noticed' => __( 'before the installation', 'alastor' ) ] );
			}
			$state = $p['allowed'] ? 'allowed' : ( $p['hits'] ? 'reported' : 'quiet' );
			self::note( $p, $state );
			if ( $p['hits'] ) {
				Audit::log( 'package.reported', $p['name'], 'info', self::facts( $p ) + [ 'allowed_by_owner' => $p['allowed'] ], 'warning' );
			} elseif ( self::partial( $p ) ) {
				Audit::log( 'package.partly_checked', $p['name'], 'info', self::facts( $p ), 'notice' );
			}
		} catch ( \Throwable $e ) {
			ErrorLog::add( 'package check', $e );
		}
		return $response;
	}

	private static function kind( mixed $upgrader, array $extra ): string {
		$type = (string) ( $extra['type'] ?? '' );
		if ( isset( $extra['language_update'] ) || ! in_array( $type, [ '', 'plugin', 'theme' ], true ) ) {
			return '';
		}
		return match ( true ) {
			'' !== $type                                                      => $type,
			isset( $extra['plugin'] ), $upgrader instanceof \Plugin_Upgrader => 'plugin', // Bulk updates do not name the type.
			isset( $extra['theme'] ), $upgrader instanceof \Theme_Upgrader   => 'theme',
			default                                                          => '',
		};
	}

	/** Folder of the package as this server sees it. With FTP, WordPress uses other paths. */
	private static function folder( string $source ): string {
		global $wp_filesystem;
		$dir = is_dir( $source ) || ! $wp_filesystem ? $source : str_replace( $wp_filesystem->wp_content_dir(), trailingslashit( WP_CONTENT_DIR ), $source );
		$dir = Paths::safe( untrailingslashit( $dir ) );
		if ( null === $dir || ! is_dir( $dir ) ) {
			throw new \RuntimeException( 'The unpacked package could not be opened.' );
		}
		return $dir;
	}

	/** Folder of the version that is installed now, if there is one. */
	private static function installed( string $root, string $slug, string $kind, array $extra ): ?string {
		$old = $slug;
		if ( isset( $extra[ $kind ] ) && is_string( $extra[ $kind ] ) ) {
			$old = 'plugin' === $kind ? dirname( $extra[ $kind ] ) : $extra[ $kind ];
		}
		$dir = '.' === $old || '' === $old ? null : Paths::safe( $root . '/' . $old );
		return null !== $dir && is_dir( $dir ) && Paths::safe( $root ) !== $dir ? $dir : null;
	}

	/**
	 * Reads the package within the time limit. Files that are the same in the installed version are passed over, and
	 * of the others only signs count that the installed version does not have.
	 */
	private static function check( string $source, string $kind, array $extra ): array {
		$dir    = self::folder( $source );
		$slug   = basename( untrailingslashit( $source ) );
		$root   = untrailingslashit( 'theme' === $kind ? get_theme_root() : WP_PLUGIN_DIR );
		$to     = Paths::rel( ( Paths::safe( $root ) ?? $root ) . '/' . $slug );
		$from   = Paths::rel( $dir );
		$old    = self::installed( $root, $slug, $kind, $extra );
		$out    = self::header( $dir, $kind, $slug ) + [ 'kind' => $kind, 'to' => $to, 'files' => 0, 'same' => 0, 'known' => 0, 'left' => [], 'hits' => [], 'update' => null !== $old, 'allowed' => false, 'digest' => '' ];
		$budget = new Budget( max( 0.0, min( self::ONE, self::ALL - self::$spent ) ) );
		$left   = static function ( string $why, int $n = 1 ) use ( &$out ): void {
			$out['left'][ $why ] = ( $out['left'][ $why ] ?? 0 ) + $n;
		};
		[ $files, $skipped, $all ] = self::files( $dir, $budget );
		foreach ( $skipped as $s ) {
			$left( $s['reason'] );
		}
		// What the server can run comes first, in case the time runs out.
		$files   = array_merge( array_filter( $files, static fn( $f ) => in_array( Engine::kind( $f ), ScanJob::QUICK, true ) ), array_filter( $files, static fn( $f ) => ! in_array( Engine::kind( $f ), ScanJob::QUICK, true ) ) );
		$job     = new ScanJob();
		$max     = (int) Settings::get( 'scanner.max_mb', 5 ) * MB_IN_BYTES;
		$max     = min( $max, intdiv( max( 0, Budget::limit() - memory_get_usage() ), 6 ) ); // Too little memory would end the installation in the middle.
		$exclude = (array) Settings::get( 'scanner.exclude', [] );
		if ( ! $all ) {
			$left( 'time' );
		}
		foreach ( $files as $i => $path ) {
			if ( ! $budget->ok() ) {
				$left( 'time', count( $files ) - $i );
				break;
			}
			$at   = substr( Paths::rel( $path ), strlen( $from ) );
			$size = (int) @filesize( $path ); // phpcs:ignore -- counted as unreadable below.
			if ( Paths::excluded( $to . $at, $exclude ) ) {
				$left( 'excluded' );
				continue;
			}
			$prev = null !== $old ? $old . substr( $path, strlen( $dir ) ) : '';
			$prev = '' !== $prev && is_file( $prev ) && is_readable( $prev ) ? $prev : '';
			if ( $size > $max ) {
				'' !== $prev && filesize( $prev ) === $size && hash_file( 'sha256', $prev ) === hash_file( 'sha256', $path ) ? ++$out['same'] : $left( 'too_large' );
				continue;
			}
			$code = is_readable( $path ) ? @file_get_contents( $path ) : false; // phpcs:ignore -- counted as unreadable.
			if ( false === $code ) {
				$left( 'unreadable' );
				continue;
			}
			$was = '' !== $prev && filesize( $prev ) <= $max ? (string) file_get_contents( $prev ) : null;
			if ( $was === $code ) {
				++$out['same'];
				continue;
			}
			$sha  = hash( 'sha256', $code );
			$hits = Uploads::serious( $job->check( $to . $at, $code, $sha ) );
			$job->incomplete() ? $left( 'partial' ) : ++$out['files'];
			if ( $hits && null !== $was ) {
				$n             = count( $hits );
				$hits          = self::fresh( $hits, $job->check( $to . $at, $was, hash( 'sha256', $was ) ) );
				$out['known'] += $n - count( $hits );
			}
			foreach ( $hits as $h ) {
				$out['hits'][] = $h + [ 'at' => $at, 'size' => $size, 'sha256' => $sha ];
			}
		}
		usort( $out['hits'], static fn( $a, $b ) => Findings::SEVERITIES[ $b['severity'] ] <=> Findings::SEVERITIES[ $a['severity'] ] );
		return $out;
	}

	/** @return array{0:string[],1:array,2:bool} Files, what could not be listed, and whether the list is complete. */
	private static function files( string $dir, Budget $budget ): array {
		$files   = [];
		$skipped = [];
		$state   = [];
		do {
			$w       = Paths::walk( $dir, $state, $budget, [ 'max' => 2000 ] );
			$state   = $w['state'];
			$files   = array_merge( $files, $w['files'] );
			$skipped = array_merge( $skipped, $w['skipped'] );
		} while ( ! $w['done'] && $budget->ok() );
		return [ $files, $skipped, $w['done'] ];
	}

	/** Signs that the installed version does not have at the same place: another rule, other code, or more places. */
	private static function fresh( array $hits, array $before ): array {
		$before = array_column( $before, 'evidence', 'rule_id' );
		$codes  = static fn( array $e ) => array_map( static fn( $x ) => trim( (string) ( $x['code'] ?? '' ) ), array_merge( [ $e ], (array) ( $e['also'] ?? [] ) ) );
		return array_values( array_filter( $hits, static fn( $h ) => ! isset( $before[ $h['rule_id'] ] )
			|| array_diff( $codes( $h['evidence'] ), $codes( $before[ $h['rule_id'] ] ) )
			|| (int) ( $h['evidence']['places'] ?? 0 ) > (int) ( $before[ $h['rule_id'] ]['places'] ?? 0 ) ) );
	}

	/** Name and version, read as text. */
	private static function header( string $dir, string $kind, string $slug ): array {
		$list = 'theme' === $kind ? [ $dir . '/style.css' ] : ( glob( addcslashes( $dir, '[]*?{}\\' ) . '/*.php' ) ?: [] );
		foreach ( array_slice( $list, 0, 50 ) as $file ) {
			$h = is_file( $file ) ? get_file_data( $file, [ 'name' => 'theme' === $kind ? 'Theme Name' : 'Plugin Name', 'version' => 'Version' ] ) : [];
			if ( ! empty( $h['name'] ) ) {
				return [ 'name' => mb_substr( sanitize_text_field( $h['name'] ), 0, 100 ) ?: $slug, 'version' => mb_substr( sanitize_text_field( $h['version'] ), 0, 40 ) ];
			}
		}
		return [ 'name' => mb_substr( sanitize_text_field( $slug ), 0, 100 ), 'version' => '' ];
	}

	/**
	 * One SHA-256 for the content of the whole package: every path and the hash of every file. WordPress has deleted
	 * the ZIP by now. Empty when a part cannot be read, and then the package cannot be allowed.
	 */
	private static function digest( string $source, string $kind ): string {
		$dir                       = self::folder( $source );
		$budget                    = new Budget( 20 );
		[ $files, $skipped, $all ] = self::files( $dir, $budget );
		if ( ! $all || $skipped ) {
			return '';
		}
		$lines = [];
		foreach ( $files as $f ) {
			$sum = $budget->ok() && is_readable( $f ) ? hash_file( 'sha256', $f ) : false;
			if ( ! $sum ) {
				return '';
			}
			$lines[] = substr( $f, strlen( $dir ) ) . "\0" . $sum;
		}
		sort( $lines, SORT_STRING );
		return hash( 'sha256', $kind . "\n" . implode( "\n", $lines ) );
	}

	/** Refuses the package. The unpacked copy goes too: WordPress would leave it in a folder that the web can reach. */
	private static function stop( array $p, array $hit, string $remote, mixed $upgrader ): \WP_Error {
		global $wp_filesystem;
		self::put_back( $upgrader );
		// Another plugin can install from a folder of its own. Only the temporary folder of WordPress is emptied.
		$temp         = $wp_filesystem ? $wp_filesystem->wp_content_dir() . 'upgrade/' : '';
		$p['removed'] = '' !== $temp && str_starts_with( $remote, $temp ) && '' !== trim( substr( $remote, strlen( $temp ) ), '/.' ) && ! str_contains( $remote, '..' ) && $wp_filesystem->delete( $remote, true );
		self::note( $p, 'blocked' );
		Audit::log( 'package.blocked', $p['name'], 'blocked', self::facts( $p ) + [ 'reason' => $hit['title'], 'content_sha256' => $p['digest'], 'unpacked_copy_removed' => $p['removed'] ], 'warning' );
		// WordPress prints this text as HTML.
		return new \WP_Error( 'alastor_package', esc_html( sprintf(
			/* translators: 1: name of a plugin or theme, 2: what was found, 3: file */
			__( 'ALASTOR stopped "%1$s" before it was installed. Reason: %2$s, in %3$s. Nothing on your site was changed. You can look at the reasons and allow it once in the malware scanner of ALASTOR.', 'alastor' ),
			$p['name'],
			$hit['title'],
			ltrim( $hit['at'], '/' )
		) ) );
	}

	/** One line in the output of the installation, only when there is something to say. */
	private static function tell( mixed $upgrader, array $p ): void {
		$n    = count( array_unique( array_column( $p['hits'], 'at' ) ) );
		$text = '';
		if ( $n ) {
			/* translators: %s: number */
			$text = sprintf( _n( 'ALASTOR found signs of malware in %s file of this package. Look at the findings of ALASTOR before you activate or use it.', 'ALASTOR found signs of malware in %s files of this package. Look at the findings of ALASTOR before you activate or use it.', $n, 'alastor' ), number_format_i18n( $n ) );
		}
		if ( self::partial( $p ) ) {
			$text .= ( '' !== $text ? ' ' : '' ) . __( 'ALASTOR could check only a part of this package. Start a malware scan after the installation.', 'alastor' );
		}
		self::say( $upgrader, $text );
	}

	private static function say( mixed $upgrader, string $text ): void {
		if ( '' !== $text && is_object( $upgrader ) && isset( $upgrader->skin ) && method_exists( $upgrader->skin, 'feedback' ) ) {
			$upgrader->skin->feedback( esc_html( $text ) );
		}
	}

	private static function partial( array $p ): bool {
		return (bool) array_diff_key( $p['left'], [ 'excluded' => 1 ] );
	}

	private static function facts( array $p ): array {
		return [ 'type' => $p['kind'], 'version' => $p['version'], 'update' => $p['update'], 'files' => $p['files'], 'not_checked' => array_sum( $p['left'] ), 'rules' => array_values( array_unique( array_column( $p['hits'], 'rule_id' ) ) ) ];
	}

	/** Results of the newest packages, newest first. */
	public static function recent(): array {
		return array_values( array_filter( (array) get_option( self::LIST, [] ), 'is_array' ) );
	}

	/** Remembers a result. It also uses up the permission for the same content. */
	private static function note( array $p, string $state ): void {
		$list = array_filter( self::recent(), static fn( $x ) => '' === $p['digest'] || $x['digest'] !== $p['digest'] );
		array_unshift( $list, [
			'id'      => bin2hex( random_bytes( 6 ) ),
			'at'      => time(),
			'state'   => $state,
			'kind'    => $p['kind'],
			'name'    => $p['name'],
			'version' => $p['version'],
			'update'  => $p['update'],
			'files'   => $p['files'],
			'same'    => $p['same'],
			'known'   => $p['known'],
			'left'    => $p['left'],
			'partial' => self::partial( $p ),
			'total'   => count( $p['hits'] ),
			'hits'    => array_map( static fn( $h ) => [ 'rule_id' => $h['rule_id'], 'title' => $h['title'], 'severity' => $h['severity'], 'confidence' => $h['confidence'], 'file' => ltrim( $h['at'], '/' ), 'line' => (int) ( $h['evidence']['line'] ?? 0 ) ], array_slice( $p['hits'], 0, 10 ) ),
			'digest'  => $p['digest'],
			'until'   => 0,
		] );
		$list = array_values( $list );
		while ( count( $list ) > self::KEEP ) {
			// Stopped packages go last. Otherwise one large update could push them out before the owner sees them.
			$rest = array_filter( $list, static fn( $x, $i ) => $i > 0 && 'blocked' !== $x['state'], ARRAY_FILTER_USE_BOTH );
			array_splice( $list, $rest ? array_key_last( $rest ) : count( $list ) - 1, 1 );
		}
		update_option( self::LIST, $list, false );
	}

	private static function may( string $digest ): bool {
		foreach ( '' === $digest ? [] : self::recent() as $x ) {
			if ( hash_equals( $x['digest'], $digest ) && $x['until'] > time() ) {
				return true;
			}
		}
		return false;
	}

	private static function blocked( string $id ): array|\WP_Error {
		foreach ( self::recent() as $x ) {
			if ( $x['id'] === $id && 'blocked' === $x['state'] ) {
				return '' !== $x['digest'] ? $x : new \WP_Error( 'alastor_unknown_content', __( 'ALASTOR could not read this package completely, so it cannot allow it once. You can choose "Report" in the settings instead.', 'alastor' ), [ 'status' => 409 ] );
			}
		}
		return new \WP_Error( 'alastor_not_found', __( 'This package is not on the list any more. Install it again to see it here.', 'alastor' ), [ 'status' => 404 ] );
	}

	public static function allow_preview( \WP_REST_Request $q ): array|\WP_Error {
		$x = self::blocked( (string) $q['package'] );
		if ( is_wp_error( $x ) ) {
			return $x;
		}
		return [
			/* translators: %s: name of a plugin or theme */
			'summary'    => sprintf( __( 'For one hour you can install "%s" once, although ALASTOR found signs of malware in it.', 'alastor' ), $x['name'] ),
			'changes'    => [ __( 'The next installation of this package is not stopped.', 'alastor' ) ],
			'reversible' => false,
			'undo'       => __( 'The permission ends after one hour. What you install in that time stays.', 'alastor' ),
			'warnings'   => [ __( 'If the signs are right, this gives a stranger control of your site. Allow it only when you know the author and where the file comes from.', 'alastor' ), __( 'It counts only for exactly the same files. ALASTOR installs nothing itself: install the package again afterwards.', 'alastor' ) ],
			'state'      => $x['digest'],
		];
	}

	public static function allow( \WP_REST_Request $q ): array|\WP_Error {
		$x = self::blocked( (string) $q['package'] );
		if ( is_wp_error( $x ) ) {
			return $x;
		}
		$until = time() + self::OPEN;
		update_option( self::LIST, array_map( static fn( $y ) => $y['id'] === $x['id'] ? [ 'until' => $until ] + $y : $y, self::recent() ), false );
		Audit::log( 'package.allowed', $x['name'], 'success', [ 'version' => $x['version'], 'content_sha256' => $x['digest'], 'until' => gmdate( 'Y-m-d H:i:s', $until ) . ' UTC' ], 'warning' );
		return [ 'ok' => true, 'message' => __( 'Allowed once. Install the package again within one hour.', 'alastor' ) ];
	}
}
