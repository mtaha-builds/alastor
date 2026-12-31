<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\OutsideScan;

use Alastor\Core\{Cli, Findings, Jobs, Paths, Rest};

defined( 'ABSPATH' ) || exit;

/** Shows how to run tools/alastor-scan.php on this server and imports its result. */
final class Module extends \Alastor\Core\Module {

	private const OLD = 30 * DAY_IN_SECONDS;

	public function id(): string {
		return Import::MODULE;
	}

	public function label(): string {
		return __( 'Outside scan', 'alastor' );
	}

	public function boot(): void {}

	public function schema( string $charset, string $prefix ): array {
		return Queue::schema( $charset, $prefix );
	}

	public function jobs(): array {
		return [ new ImportJob() ];
	}

	public function routes( Rest $r ): void {
		$r->get( '/outside-scan', [ $this, 'show' ] );
		$r->post( '/outside-scan/import', [ $this, 'import' ], [
			'text'       => [ 'type' => 'string', 'required' => true ],
			'other_path' => [ 'type' => 'boolean', 'default' => false ],
		] );
	}

	public function show(): array {
		$last = $this->last();
		return [
			'commands' => self::commands_for( ALASTOR_DIR . 'tools/alastor-scan.php', Paths::root() ),
			'exists'   => is_file( ALASTOR_DIR . 'tools/alastor-scan.php' ),
			'root'     => rtrim( Paths::root(), '/' ),
			'php_ok'   => (bool) self::php(),
			'max'      => Import::MAX,
			'last'     => $last,
			'stale'    => $last && $last['finished'] < time() - self::OLD,
			'open'     => Findings::query( [ 'module' => Import::MODULE, 'status' => 'open', 'per_page' => 1 ] )['total'],
		];
	}

	/** Checks the result and starts the import. The job stores it. */
	public function import( \WP_REST_Request $q ): array|\WP_Error {
		$id = Import::queue( (string) $q['text'], (bool) $q['other_path'] );
		return is_wp_error( $id ) ? $id : [ 'job' => Jobs::get( $id )?->to_array() ];
	}

	private function last(): ?array {
		$last = get_option( Import::OPTION );
		return is_array( $last ) && isset( $last['finished'], $last['imported_at'] ) ? $last : null;
	}

	/** The command line program of the PHP that runs this site, or an empty text when it cannot be found from here. */
	private static function php(): string {
		$win  = '\\' === DIRECTORY_SEPARATOR;
		$list = $win ? [ dirname( (string) php_ini_loaded_file() ) . '/php.exe', PHP_BINDIR . '/php.exe' ] : [ PHP_BINDIR . '/php' ];
		if ( 'cli' === PHP_SAPI && '' !== PHP_BINARY ) {
			array_unshift( $list, PHP_BINARY );
		}
		foreach ( $list as $p ) {
			if ( @is_file( $p ) ) { // phpcs:ignore -- open_basedir may forbid the look.
				return $p;
			}
		}
		return '';
	}

	/** @return array{system:string,look:string,save:string,file:string} */
	public static function commands_for( string $script, string $root ): array {
		$win   = '\\' === DIRECTORY_SEPARATOR;
		$quote = static function ( string $s ) use ( $win ): string {
			$s = $win ? str_replace( '/', '\\', $s ) : $s;
			if ( preg_match( '~^[A-Za-z0-9_./:\\\\-]+$~', $s ) ) {
				return $s;
			}
			return $win ? '"' . str_replace( '"', '', $s ) . '"' : "'" . str_replace( "'", "'\\''", $s ) . "'";
		};
		$file = $win ? '"%USERPROFILE%\alastor-result.json"' : '~/alastor-result.json';
		$run  = $quote( self::php() ?: 'php' ) . ' -d auto_prepend_file= ' . $quote( $script ) . ' --path=' . $quote( rtrim( $root, '/' ) ) . ' --online';
		return [
			'system' => $win ? 'windows' : 'unix',
			'look'   => $run,
			'save'   => $run . ' --json > ' . $file,
			'file'   => trim( $file, '"' ),
		];
	}

	public function overview(): array {
		$last = $this->last();
		if ( ! $last ) {
			return [];
		}
		$open = Findings::query( [ 'module' => Import::MODULE, 'status' => 'open', 'per_page' => 1 ] )['total'];
		return [
			'state' => [
				'level'      => $open ? 'attention' : ( $last['complete'] ? 'ok' : 'unknown' ),
				/* translators: %d: number of findings. */
				'text'       => $open ? sprintf( _n( '%d finding of the outside scan is open.', '%d findings of the outside scan are open.', $open, 'alastor' ), $open ) : ( $last['complete'] ? __( 'The last outside scan left nothing open.', 'alastor' ) : __( 'The last outside scan did not check everything.', 'alastor' ) ),
				'checked_at' => (int) $last['finished'],
			],
			'back' => [ [
				'label'  => __( 'Open findings from outside scans', 'alastor' ),
				'value'  => $open,
				/* translators: %s: date. */
				'detail' => sprintf( $last['complete'] ? __( 'Last scan: %s', 'alastor' ) : __( 'Last scan: %s, not everything was checked', 'alastor' ), wp_date( (string) get_option( 'date_format' ), $last['finished'] ) ),
				'link'   => '#/outside',
			] ],
		];
	}

	public function commands(): array {
		return [ 'outside-import' => [ $this, 'cli_import' ] ];
	}

	/** wp alastor outside-import <file> [--other-path] */
	public function cli_import( array $args, array $assoc ): void {
		$file = (string) ( $args[0] ?? '' );
		if ( '' === $file || ! is_file( $file ) || filesize( $file ) > Import::MAX ) {
			Cli::error( __( 'Give a result file of at most 3 MB: wp alastor outside-import <file>', 'alastor' ) );
			return;
		}
		$id = Import::queue( (string) file_get_contents( $file ), ! empty( $assoc['other-path'] ), 'cli' );
		if ( is_wp_error( $id ) ) {
			Cli::error( $id->get_error_message() );
			return;
		}
		$job  = Jobs::run_to_end( $id );
		$done = $this->last();
		if ( ! $job || ! $done || ( $done['job'] ?? 0 ) !== $id ) {
			/* translators: %s: reason. */
			Cli::error( sprintf( __( 'The import did not finish. Some findings may be stored already. %s', 'alastor' ), $job->error ?? '' ) );
			return;
		}
		/* translators: 1: number of findings, 2: number of new findings, 3: number of files. */
		Cli::success( sprintf( __( '%1$d findings imported, %2$d of them new. Not completely checked: %3$d.', 'alastor' ), $done['imported'], $done['added'], $done['unread']['total'] ) );
	}

	public function privacy(): array {
		return [ [
			'data'        => __( 'Result of the last outside scan: file names, times and counts', 'alastor' ),
			'purpose'     => __( 'To show what a scan without WordPress found', 'alastor' ),
			'stored'      => __( 'Database of this site', 'alastor' ),
			'retention'   => __( 'Until the next import. An uploaded result is deleted when its import ends, or at the next import if it failed.', 'alastor' ),
			'leaves_site' => false,
		] ];
	}
}
