<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

defined( 'ABSPATH' ) || exit;

/**
 * "wp alastor ..." commands. Without WP-CLI they can be called with Cli::call().
 */
final class Cli {

	/** @var string[]|null Collects the output while call() runs. */
	private static ?array $lines = null;

	public static function register(): void {
		foreach ( self::commands() as $name => $callback ) {
			\WP_CLI::add_command( 'alastor ' . $name, $callback );
		}
	}

	/** @return array<string,callable> */
	public static function commands(): array {
		$out = [
			'status'        => [ self::class, 'status' ],
			'run'           => [ self::class, 'run' ],
			'jobs'          => [ self::class, 'jobs' ],
			'findings'      => [ self::class, 'findings' ],
			'unlock'        => [ self::class, 'unlock' ],
			'recovery-link' => [ self::class, 'recovery_link' ],
			'diagnostics'   => [ self::class, 'diagnostics' ],
		];
		foreach ( Plugin::modules() as $id => $module ) {
			$out += (array) Plugin::guard( $id . ' commands', static fn() => $module->commands(), [] );
		}
		return $out;
	}

	/** Runs a command from PHP. @return array{ok:bool,output:string,code:int} The code is what a terminal would get. */
	public static function call( string $command, array $args = [], array $assoc = [] ): array {
		$callback    = self::commands()[ $command ] ?? null;
		self::$lines = [];
		$code        = 0;
		try {
			$callback ? $callback( $args, $assoc ) : self::error( "Unknown command \"$command\"." );
		} catch ( \RuntimeException $e ) {
			$code = max( 1, (int) $e->getCode() );
			if ( '' !== $e->getMessage() ) {
				self::$lines[] = 'Error: ' . $e->getMessage();
			}
		} finally {
			$text        = implode( "\n", self::$lines );
			self::$lines = null;
		}
		return [ 'ok' => 0 === $code, 'output' => $text, 'code' => $code ];
	}

	public static function line( string $text ): void {
		if ( null !== self::$lines ) {
			self::$lines[] = $text;
		} elseif ( class_exists( '\WP_CLI' ) ) {
			\WP_CLI::line( $text );
		} else {
			echo $text, "\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- terminal.
		}
	}

	public static function success( string $text ): void {
		self::line( 'Success: ' . $text );
	}

	/** Stops the command. */
	public static function error( string $text, int $code = 1 ): never {
		if ( null === self::$lines && class_exists( '\WP_CLI' ) ) {
			\WP_CLI::error( $text, $code );
		}
		throw new \RuntimeException( $text, $code );
	}

	/** Something for the person at the terminal that must not be mixed with JSON on the normal output. */
	public static function note( string $text, array $assoc = [] ): void {
		if ( 'json' !== ( $assoc['format'] ?? '' ) ) {
			self::line( $text );
		} elseif ( null === self::$lines && defined( 'STDERR' ) ) {
			fwrite( STDERR, $text . "\n" ); // phpcs:ignore -- terminal.
		}
	}

	/**
	 * Commands that look for something take --fail-on=<severity>, so that a script can rely on how they end:
	 * 0 nothing of this severity or worse, 1 found, 2 nothing found but not everything was checked, or an error.
	 * These are the numbers of tools/alastor-scan.php. Without the option a command ends as it always did.
	 *
	 * @return string The severity, or '' without the option.
	 */
	public static function fail_on( array $assoc ): string {
		if ( ! isset( $assoc['fail-on'] ) ) {
			return '';
		}
		$level = is_string( $assoc['fail-on'] ) ? strtolower( trim( $assoc['fail-on'] ) ) : '';
		if ( ! isset( Findings::SEVERITIES[ $level ] ) ) {
			self::error( 'Use --fail-on with one of: ' . implode( ', ', array_keys( Findings::SEVERITIES ) ) . '.', 2 );
		}
		return $level;
	}

	/** Stops because the check itself failed. With --fail-on that is never the number for "found". */
	public static function broken( string $text, array $assoc ): never {
		self::error( $text, '' === self::fail_on( $assoc ) ? 1 : 2 );
	}

	/**
	 * Ends a command that was called with --fail-on.
	 *
	 * @param array<string,int> $counts   Number of findings for each severity.
	 * @param bool              $complete Whether everything was checked that should be.
	 */
	public static function finish( array $assoc, array $counts, bool $complete ): void {
		$level = self::fail_on( $assoc );
		if ( '' === $level ) {
			return;
		}
		$found = array_sum( array_filter( $counts, static fn( $severity ) => ( Findings::SEVERITIES[ $severity ] ?? 0 ) >= Findings::SEVERITIES[ $level ], ARRAY_FILTER_USE_KEY ) );
		self::note( ( $found ? "Found with severity $level or worse: $found." : "Nothing found with severity $level or worse." ) . ( $complete ? '' : ' Not everything was checked.' ), $assoc );
		$code = $found ? 1 : ( $complete ? 0 : 2 );
		if ( ! $code ) {
			return;
		}
		if ( null === self::$lines && class_exists( '\WP_CLI' ) ) {
			\WP_CLI::halt( $code );
		}
		throw new \RuntimeException( '', $code );
	}

	/** Prints rows as a table, or as JSON when --format=json was given. */
	public static function table( array $rows, array $columns, array $assoc = [] ): void {
		$rows = array_map( static fn( $r ) => array_combine( $columns, array_map( static fn( $c ) => $r[ $c ] ?? '', $columns ) ), $rows );
		if ( 'json' === ( $assoc['format'] ?? '' ) ) {
			self::line( (string) wp_json_encode( $rows, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) );
			return;
		}
		$width = [];
		foreach ( $columns as $c ) {
			$width[ $c ] = max( mb_strlen( $c ), ...array_map( static fn( $r ) => mb_strlen( (string) $r[ $c ] ), $rows ?: [ [ $c => '' ] ] ) );
		}
		$format = static fn( $r ) => rtrim( implode( '  ', array_map( static fn( $c ) => (string) $r[ $c ] . str_repeat( ' ', $width[ $c ] - mb_strlen( (string) $r[ $c ] ) ), $columns ) ) );
		self::line( $format( array_combine( $columns, $columns ) ) );
		foreach ( $rows as $r ) {
			self::line( $format( $r ) );
		}
	}

	/** wp alastor status */
	public static function status( array $args, array $assoc ): void {
		self::line( 'ALASTOR ' . ALASTOR_VERSION . ( Plugin::disabled() ? ' (off: ALASTOR_DISABLE is set)' : '' ) );
		$rows = [];
		foreach ( Plugin::modules() as $id => $module ) {
			$state  = (array) ( Plugin::guard( $id . ' overview', static fn() => $module->overview(), [] )['state'] ?? [] );
			$rows[] = [ 'module' => $id, 'state' => $state['level'] ?? 'unknown', 'text' => $state['text'] ?? '' ];
		}
		foreach ( Plugin::errors() as $e ) {
			$rows[] = [ 'module' => $e['module'], 'state' => 'not started', 'text' => $e['text'] ];
		}
		self::table( $rows, [ 'module', 'state', 'text' ], $assoc );
		$open = Findings::counts( 'severity', [ 'status' => 'open' ] );
		self::line( 'Open findings: ' . array_sum( $open ) . ( $open ? ' (' . implode( ', ', array_map( static fn( $k, $n ) => "$n $k", array_keys( $open ), $open ) ) . ')' : '' ) );
	}

	/** wp alastor run [<job-id>] [--seconds=<n>]: works on waiting jobs until they are done. */
	public static function run( array $args, array $assoc ): void {
		$ids = $args ? array_map( 'intval', $args ) : array_map( static fn( $j ) => $j->id, array_filter( array_reverse( Jobs::active() ), static fn( $j ) => 'paused' !== $j->state ) );
		if ( ! $ids ) {
			self::success( 'No jobs are waiting.' );
			return;
		}
		foreach ( $ids as $id ) {
			$job = Jobs::run_to_end( $id, (int) ( $assoc['seconds'] ?? 3600 ), static function ( Job $j ): void {
				self::line( trim( "#$j->id $j->type: $j->state $j->done" . ( $j->total ? "/$j->total" : '' ) . " $j->phase" ) );
			} );
			if ( ! $job ) {
				self::error( "Job $id does not exist." );
			}
			if ( 'failed' === $job->state ) {
				self::error( "Job $id failed: $job->error" );
			}
			self::success( "Job $id: $job->state." );
		}
	}

	/** wp alastor jobs [--limit=<n>] [--pause=<id>] [--resume=<id>] [--cancel=<id>] [--format=json] */
	public static function jobs( array $args, array $assoc ): void {
		foreach ( [ 'pause', 'resume', 'cancel' ] as $verb ) {
			if ( isset( $assoc[ $verb ] ) ) {
				$done = Jobs::$verb( (int) $assoc[ $verb ] );
				is_wp_error( $done ) ? self::error( $done->get_error_message() ) : self::success( "Job {$assoc[ $verb ]}: " . Jobs::get( (int) $assoc[ $verb ] )->state . '.' );
				return;
			}
		}
		$rows = array_map( static fn( $j ) => [ 'id' => $j->id, 'type' => $j->type, 'state' => $j->state, 'done' => $j->done, 'total' => $j->total ?? '', 'started' => $j->started_at ? wp_date( 'Y-m-d H:i:s', $j->started_at ) : '' ], Jobs::history( '', (int) ( $assoc['limit'] ?? 20 ) ) );
		self::table( $rows, [ 'id', 'type', 'state', 'done', 'total', 'started' ], $assoc );
	}

	/** wp alastor findings [--status=open] [--severity=high,critical] [--module=<id>] [--limit=<n>] [--format=json] [--fail-on=<severity>] */
	public static function findings( array $args, array $assoc ): void {
		self::fail_on( $assoc );
		$query = [ 'status' => explode( ',', $assoc['status'] ?? 'open' ), 'per_page' => (int) ( $assoc['limit'] ?? 100 ) ];
		foreach ( [ 'severity', 'module', 'confidence', 'type' ] as $key ) {
			if ( isset( $assoc[ $key ] ) ) {
				$query[ $key ] = explode( ',', $assoc[ $key ] );
			}
		}
		$set = Findings::query( $query );
		self::table( $set['items'], [ 'id', 'severity', 'confidence', 'status', 'title', 'object' ], $assoc );
		if ( 'json' !== ( $assoc['format'] ?? '' ) ) {
			self::line( $set['total'] . ' in total' );
		}
		// This command only lists. Without any finished check an empty list says nothing.
		self::finish( $assoc, Findings::counts( 'severity', $query ), (bool) array_filter( [ 'scanner.scan', 'integrity.check', 'vulnerability.check', 'persistence.check' ], [ Jobs::class, 'last_completed' ] ) );
	}

	/** wp alastor unlock [<ip>]: lifts all lockouts and blocks, or those of one address. */
	public static function unlock( array $args, array $assoc ): void {
		$ip = $args ? Ip::normalize( (string) $args[0] ) : '';
		if ( $args && '' === $ip ) {
			self::error( 'This is not an IP address.' );
		}
		Recovery::unlock( $ip, 'cli' );
		self::success( '' === $ip ? 'All lockouts and automatic blocks were lifted.' : "Lockouts and blocks of $ip were lifted." );
	}

	/** wp alastor recovery-link [<user>]: prints a one-time link that lifts blocks for one browser. */
	public static function recovery_link( array $args, array $assoc ): void {
		$user = $args ? ( get_user_by( 'login', $args[0] ) ?: get_user_by( 'email', $args[0] ) ) : ( get_users( [ 'capability' => Plugin::CAP, 'number' => 1 ] )[0] ?? false );
		if ( ! $user || ! user_can( $user, Plugin::CAP ) ) {
			self::error( 'No such administrator.' );
		}
		self::line( Recovery::create_link( $user->ID ) );
		self::line( 'Works once and for 30 minutes.' );
		Audit::log( 'recovery.link_created', 'user:' . $user->ID, 'success', [], 'notice' );
	}

	/** wp alastor diagnostics */
	public static function diagnostics( array $args, array $assoc ): void {
		self::line( (string) wp_json_encode( Diagnostics::report(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) );
	}
}
