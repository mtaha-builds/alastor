<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Audit;
use Alastor\Core\Budget;
use Alastor\Core\Crypto;
use Alastor\Core\Db;
use Alastor\Core\Job;
use Alastor\Core\JobCleanup;
use Alastor\Core\JobHandler;
use Alastor\Core\Paths;
use Alastor\Core\Settings;
use Alastor\Core\StepResult;

defined( 'ABSPATH' ) || exit;

/**
 * Restores chosen tables and files. Order: check the backup, switch on
 * maintenance mode when tables are replaced, save what will be replaced, load
 * the tables next to the ones in use and compare them, write the files, swap
 * all tables in one step, check the result. When anything fails after the first change, everything
 * is put back.
 */
final class RestoreJob implements JobHandler, JobCleanup {

	/** Phases in which the site is already changed. */
	private const CHANGED = [ 'write', 'swap', 'proof' ];
	/** Phases whose failure still allows going back. */
	private const LARGE   = 50;
	/** Seconds a page that was already being served, for example a payment, gets to finish before the safety copy. */
	private const SETTLE  = 5;
	/** So often the safety copy is made anew. Each new one starts the count of failures again, so without this the job would never end. */
	private const AGAIN   = 2;

	public function type(): string {
		return 'backup.restore';
	}

	public function label(): string {
		return __( 'Restore', 'alastor' );
	}

	/** Shows that the job was confirmed in the preview and not started in another way. */
	public static function ticket( array $scope ): string {
		unset( $scope['ticket'] );
		ksort( $scope );
		return Crypto::hmac( (string) wp_json_encode( $scope ), 'backup-restore' );
	}

	public function start( Job $job ): array {
		$scope = $job->scope;
		if ( ! hash_equals( self::ticket( $scope ), (string) ( $scope['ticket'] ?? '' ) ) ) {
			throw new \RuntimeException( 'A restore has to be confirmed in the preview first.' );
		}
		$row = Store::get( (int) $scope['backup_id'] );
		if ( ! $row || 'ready' !== $row['state'] ) {
			throw new \RuntimeException( 'This backup is not available.' );
		}
		$hex = bin2hex( random_bytes( 4 ) );
		$dir = Store::base() . "/restore-$hex";
		if ( ! wp_mkdir_p( $dir ) ) {
			throw new \RuntimeException( 'The work folder could not be created.' );
		}
		touch( "$dir/changes.work" );
		Audit::log( 'backup.restore_started', $row['uid'], 'success', [ 'tables' => count( $scope['tables'] ), 'files' => null === $scope['paths'] ? 'all' : count( $scope['paths'] ) ], 'warning' );
		return [
			'backup' => $row['id'], 'hex' => $hex, 'phase' => $row['local'] ? 'check' : 'fetch', 'v' => Verifier::start( true, true ), 'c' => Copier::start(),
			'at' => [ 0, 0 ], 'same' => 0, 'changes' => 0, 'new' => 0, 'len' => 0, 'maker' => null, 'safety' => 0,
			'loader' => null, 'extra' => [], 'n' => 0, 'off' => 0, 'maintenance' => false, 'swapped' => false, 'proof' => [], 'error' => '', 'keep_address' => false, 'added' => null,
		];
	}

	private function changes_file( array $c ): string {
		return Store::base() . "/restore-{$c['hex']}/changes.work";
	}

	public function step( Job $job, array $c, Budget $budget ): StepResult {
		if ( 'undone' === $c['phase'] ) {
			throw new \RuntimeException( $c['error'] );
		}
		if ( 'end' === $c['phase'] ) {
			return StepResult::done( $c ); // All work was done, and the request stopped before the result was stored.
		}
		if ( ! is_file( $this->changes_file( $c ) ) ) {
			throw new \RuntimeException( 'This restore was given up and cleaned up. Start a new one.' );
		}
		// An order placed while the site was open is not in the safety copy.
		$open = $c['maintenance'] && $job->scope['tables'] && Maintenance::lapsed();
		if ( $open && in_array( $c['phase'], [ 'safety', 'load' ], true ) ) {
			if ( ( $c['again'] ?? 0 ) >= self::AGAIN ) {
				return $this->give_up( $job, $c, 'The restore had to start over several times, because the site was open again in between. Leave the page of the restore open until it ends, and start it again.' );
			}
			$c = $this->again( $c );
		}
		if ( $c['maintenance'] ) {
			Maintenance::on();
		}
		$warnings = [];
		try {
			if ( $open && ( 'write' === $c['phase'] || ( 'swap' === $c['phase'] && ! self::swapped( $c ) ) ) ) {
				throw new Damaged( 'The restore stood still for a while and the site was open meanwhile, so newer content would be missing from the safety copy. Start the restore again.' );
			}
			$c = $this->{'do_' . $c['phase']}( $job, $c, $budget, $warnings );
		} catch ( \Throwable $e ) {
			if ( ! in_array( $c['phase'], self::CHANGED, true ) ) {
				if ( $c['maintenance'] ) {
					Maintenance::off(); // Nobody knows when the next try starts, so the site does not stay closed for it.
				}
				if ( ( $c['again'] ?? 0 ) >= self::AGAIN && in_array( $c['phase'], [ 'safety', 'load' ], true ) ) {
					return $this->give_up( $job, $c, $e->getMessage() );
				}
				throw $e;
			}
			$problems   = $this->undo( $c );
			$c['phase'] = 'undone';
			$c['error'] = $e->getMessage() . ' ' . ( $problems
				? sprintf( 'Going back did not work for everything: %s. The state before is in the safety copy no. %d.', implode( '; ', array_slice( $problems, 0, 5 ) ), $c['safety'] )
				: 'Everything was put back as it was before.' );
			Audit::log( 'backup.restore_undone', 'backup:' . $c['backup'], $problems ? 'partial' : 'success', [ 'cause' => $e->getMessage() ], 'warning' );
		}
		if ( 'end' === $c['phase'] ) {
			return StepResult::done( $c );
		}
		[ $done, $total, $text ] = $this->progress( $c );
		$result                  = StepResult::next( $c, $done, $total, $text );
		foreach ( $warnings as $w ) {
			$result->warn( $w );
		}
		return $result;
	}

	/** The site was open again before anything was replaced: the safety copy is made once more, with everything that came in. */
	private function again( array $c ): array {
		if ( isset( $c['maker']['uid'] ) ) {
			Maker::abort( $c['maker'], 'The restore was interrupted and made this copy again.' );
		} elseif ( $c['safety'] ) {
			Store::delete( $c['safety'], false );
		}
		if ( $c['loader'] ) {
			Loader::drop( $c['loader'] );
		}
		return [ 'phase' => 'safety', 'maintenance' => false, 'maker' => null, 'safety' => 0, 'loader' => null, 'again' => ( $c['again'] ?? 0 ) + 1 ] + $c;
	}

	/** Nothing was replaced yet. The next step reports why the restore ends. */
	private function give_up( Job $job, array $c, string $why ): StepResult {
		$this->cleanup( $job, $c );
		return StepResult::next( [ 'phase' => 'undone', 'error' => $why . ' Nothing was changed.' ] + $c, 0, null, __( 'Finishing', 'alastor' ) );
	}

	/** Have the tables changed places already? A slice can end right after that, before it is written down. */
	private static function swapped( array $c ): bool {
		$first = reset( $c['loader']['done'] );
		return $first && ! isset( ( new Link() )->tables()[ $first['temp'] ] );
	}

	private function progress( array $c ): array {
		return match ( $c['phase'] ) {
			'fetch'   => [ (int) $c['c']['bytes'], null, __( 'Bringing the backup back from the storage', 'alastor' ) ],
			'check'   => [ $c['v']['n'], null, __( 'Checking the backup', 'alastor' ) ],
			'compare' => [ $c['same'] + $c['changes'], null, __( 'Comparing files', 'alastor' ) ],
			'safety'  => [ $c['maker']['files_done'] ?? 0, null, __( 'Saving a safety copy of what will be replaced', 'alastor' ) ],
			'load'    => [ $c['loader']['i'] ?? 0, count( $c['loader']['names'] ?? [] ) ?: null, __( 'Loading and comparing tables', 'alastor' ) ],
			'write'   => [ $c['n'], $c['changes'], __( 'Writing files', 'alastor' ) ],
			'swap'    => [ $c['changes'], $c['changes'] ?: null, __( 'Switching to the restored tables', 'alastor' ) ],
			'proof'   => [ $c['n'], $c['changes'] ?: null, __( 'Checking the result', 'alastor' ) ],
			'added'   => [ $c['added']['n'] ?? 0, null, __( 'Looking for files that are not in the backup', 'alastor' ) ],
			'undone'  => [ 0, null, __( 'Put back', 'alastor' ) ],
			default   => [ $c['changes'], $c['changes'] ?: null, __( 'Finishing', 'alastor' ) ],
		};
	}

	private function reader( array $c ): Reader {
		return Reader::of( Store::get( $c['backup'] ) ?? throw new \RuntimeException( 'The backup was deleted during the restore.' ) );
	}

	private function do_fetch( Job $job, array $c, Budget $budget ): array {
		$row    = Store::get( $c['backup'] );
		$target = Targets::current();
		if ( ! $target || $target->id() !== $row['remote'] ) {
			throw new Damaged( 'This backup is in a storage that is not set up here.' );
		}
		$c['c'] = Copier::pull( $row, $target, $c['c'], $budget );
		if ( 'end' === $c['c']['phase'] ) {
			Store::update( $row['id'], [ 'local' => 1 ] );
			$c['phase'] = 'check';
		}
		return $c;
	}

	private function do_check( Job $job, array $c, Budget $budget ): array {
		try {
			$c['v'] = Verifier::step( $this->reader( $c ), $c['v'], $budget );
		} catch ( Damaged $e ) {
			// Kept with the backup, so that it is not suggested again.
			Store::update( $c['backup'], [ 'verified_at' => 0, 'verify_error' => Db::text( $e->getMessage(), 500 ) ] );
			throw $e;
		}
		if ( 'end' === $c['v']['phase'] ) {
			$c['phase'] = 'compare';
		}
		return $c;
	}

	/** Finds the files that differ, so only those are saved and written. */
	private function do_compare( Job $job, array $c, Budget $budget, array &$warnings ): array {
		$paths = $job->scope['paths'];
		$out   = fopen( $this->changes_file( $c ), 'c+b' );
		ftruncate( $out, $c['len'] );
		fseek( $out, $c['len'] );
		$own    = self::own_folder();
		$reader = $this->reader( $c );
		if ( null === $paths || $paths ) {
			foreach ( $reader->entries( $c['at'] ) as $next => $e ) {
				$name    = $e['f'] ?? $e['d'] ?? null;
				$c['at'] = $next;
				if ( null === $name || ! self::chosen( $name, $paths ) || self::skip( $name, $own, (bool) $job->scope['config'] ) ) {
					if ( ! $budget->ok() ) {
						fclose( $out );
						return $c;
					}
					continue;
				}
				$path = Store::target( $name );
				if ( null === $path || is_link( $path ) || ( isset( $e['f'] ) && is_dir( $path ) ) || ( isset( $e['d'] ) && is_file( $path ) ) ) {
					/* translators: %s: path. */
					$warnings[] = sprintf( __( 'Not restored, because something else is in its place or it is outside this site: %s', 'alastor' ), $name );
					continue;
				}
				$old = isset( $e['f'] ) && is_file( $path ) ? (string) hash_file( 'sha256', $path ) : null;
				if ( isset( $e['d'] ) ? is_dir( $path ) : $old === $e['h'] ) {
					$c['same'] += isset( $e['f'] ) ? 1 : 0;
				} else {
					$e['old']  = $old;
					$c['len'] += (int) fwrite( $out, Db::encode( $e ) . "\n" );
					++$c['changes'];
					$c['new'] += null === $old ? 1 : 0;
				}
				if ( ! $budget->ok() ) {
					fclose( $out );
					return $c;
				}
			}
		}
		fclose( $out );
		$c['phase'] = 'safety';
		return $c;
	}

	public static function chosen( string $name, ?array $paths ): bool {
		if ( null === $paths ) {
			return true;
		}
		foreach ( $paths as $p ) {
			if ( $name === $p || str_starts_with( $name, rtrim( $p, '/' ) . '/' ) ) {
				return true;
			}
		}
		return false;
	}

	public static function own_folder(): string {
		return Store::name( rtrim( ALASTOR_DIR, '/' ) ) ?? 'wp-content/plugins/' . dirname( plugin_basename( ALASTOR_FILE ) );
	}

	/** ALASTOR does not replace itself while it is working, and wp-config.php only when that was chosen. */
	public static function skip( string $name, string $own, bool $config ): bool {
		return '.maintenance' === $name || $name === $own || str_starts_with( $name, $own . '/' ) || ( 'wp-config.php' === $name && ! $config && null !== Paths::config() );
	}

	private function do_safety( Job $job, array $c, Budget $budget, array &$warnings ): array {
		if ( $job->scope['tables'] && ! $c['maintenance'] ) {
			Maintenance::on(); // From here on nothing new comes in, so everything is in the safety copy.
			return [ 'maintenance' => true, 'closed' => time() ] + $c;
		}
		if ( null === $c['maker'] ) {
			sleep( min( self::SETTLE, max( 0, ( $c['closed'] ?? 0 ) + self::SETTLE - time() ) ) );
			$link   = new Link();
			$now    = array_values( array_intersect( $job->scope['tables'], array_map( 'strval', array_keys( $link->tables() ) ) ) );
			$files  = $c['changes'] - $c['new'] > 0;
			if ( ! $now && ! $files ) {
				return [ 'phase' => $job->scope['tables'] ? 'load' : 'write' ] + $c;
			}
			$row = Store::get( $c['backup'] );
			/* translators: %s: date and time. */
			$note       = sprintf( __( 'Before restoring the backup of %s', 'alastor' ), wp_date( 'Y-m-d H:i', $row['created_at'] ) );
			$c['maker'] = Maker::start( [
				'what'      => $now && $files ? 'both' : ( $now ? 'db' : 'files' ),
				'tables'    => $now ?: null,
				'kind'      => 'safety',
				'note'      => $note,
				'job_id'    => $job->id,
				'from_list' => $files ? $this->changes_file( $c ) : '',
			] );
			$c['safety'] = $c['maker']['id'];
			return $c;
		}
		$m          = Maker::step( $c['maker'], $budget );
		$c['maker'] = $m->s;
		$warnings   = $m->warnings;
		if ( ! empty( $m->s['skipped']['unreadable'] ) || ! empty( $m->s['skipped']['too_big'] ) ) {
			throw new Damaged( 'The safety copy is not complete, so nothing was changed. The cause is in the list of warnings.' );
		}
		if ( 'end' === $m->s['phase'] ) {
			$c['maker'] = [ 'files_done' => $m->s['files_done'] ];
			$c['phase'] = $job->scope['tables'] ? 'load' : 'write';
		}
		return $c;
	}

	private function do_load( Job $job, array $c, Budget $budget, array &$warnings ): array {
		if ( null === $c['loader'] ) {
			$c['loader'] = Loader::start( $job->scope['tables'], $c['hex'] );
			return $c; // Saved first, so a failure in the first table is cleaned up too.
		}
		$c['loader'] = Loader::step( $this->reader( $c ), $c['loader'], $budget );
		if ( $c['loader']['end'] ) {
			$this->adjust( $c, $warnings );
			$c['phase'] = 'write';
		}
		return $c;
	}

	/**
	 * Small changes to the loaded tables before they are used: ALASTOR keeps its
	 * own settings and keys, the site keeps its address, and nobody stays
	 * logged in through a session from the time of the backup.
	 */
	private function adjust( array &$c, array &$warnings ): void {
		global $wpdb;
		$done = &$c['loader']['done'];
		$link = new Link( true );
		if ( isset( $done[ $wpdb->options ] ) ) {
			$t    = Link::id( $done[ $wpdb->options ]['temp'] );
			$now  = Link::id( $wpdb->options );
			$like = "(option_name LIKE 'alastor\\_%' OR option_name LIKE '\\_transient\\_alastor\\_%' OR option_name LIKE '\\_transient\\_timeout\\_alastor\\_%')";
			$link->run( "DELETE FROM $t WHERE $like" );
			$link->run( "INSERT INTO $t (option_name, option_value, autoload) SELECT option_name, option_value, autoload FROM $now WHERE $like" );
			foreach ( [ 'siteurl', 'home' ] as $name ) {
				$new = $link->one( "SELECT option_value FROM $t WHERE option_name = '$name'" );
				$old = $link->one( "SELECT option_value FROM $now WHERE option_name = '$name'" );
				if ( null !== $old && $new !== $old ) {
					$link->run( "UPDATE $t SET option_value = " . Link::text( $old ) . " WHERE option_name = '$name'" );
					/* translators: 1: address, 2: address. */
					$warnings[] = sprintf( __( 'The backup is from %1$s. The site keeps its address %2$s. Links inside the content still point to the old one.', 'alastor' ), (string) $new, $old );
				}
			}
			$active = $link->one( "SELECT option_value FROM $t WHERE option_name = 'active_plugins'" );
			$list   = null === $active ? null : @unserialize( $active, [ 'allowed_classes' => false ] ); // phpcs:ignore
			$me     = plugin_basename( ALASTOR_FILE );
			if ( is_array( $list ) && ! in_array( $me, $list, true ) && in_array( $me, (array) get_option( 'active_plugins', [] ), true ) ) {
				$list[] = $me;
				$link->run( "UPDATE $t SET option_value = " . Link::text( serialize( array_values( $list ) ) ) . " WHERE option_name = 'active_plugins'" ); // phpcs:ignore
			}
			$done[ $wpdb->options ] = [ 'sum' => null, 'rows' => (int) $link->one( "SELECT COUNT(*) FROM $t" ) ] + $done[ $wpdb->options ];
		}
		if ( isset( $done[ $wpdb->usermeta ] ) ) {
			$t   = Link::id( $done[ $wpdb->usermeta ]['temp'] );
			$now = Link::id( $wpdb->usermeta );
			$u   = Link::id( $wpdb->users );
			$n   = isset( $done[ $wpdb->users ] ) ? Link::id( $done[ $wpdb->users ]['temp'] ) : $u;
			$link->run( "DELETE FROM $t WHERE meta_key = 'session_tokens'" );
			$link->run( "INSERT INTO $t (user_id, meta_key, meta_value) SELECT m.user_id, m.meta_key, m.meta_value FROM $now m JOIN $u a ON a.ID = m.user_id JOIN $n b ON b.ID = a.ID AND b.user_login = a.user_login AND b.user_pass = a.user_pass WHERE m.meta_key = 'session_tokens'" );
			$done[ $wpdb->usermeta ] = [ 'sum' => null, 'rows' => (int) $link->one( "SELECT COUNT(*) FROM $t" ) ] + $done[ $wpdb->usermeta ];
		}
	}

	private function do_write( Job $job, array $c, Budget $budget ): array {
		if ( ! $c['maintenance'] && ( $job->scope['tables'] || $c['changes'] > self::LARGE ) ) {
			Maintenance::on();
			$c['maintenance'] = true;
			return $c;
		}
		$reader = $this->reader( $c );
		foreach ( $this->changes( $c ) as [ $e, $after ] ) {
			$path = Store::target( $e['f'] ?? $e['d'] ) ?? throw new Damaged( 'A target folder is no longer inside this site.' );
			if ( isset( $e['d'] ) ) {
				if ( ! is_dir( $path ) && ! wp_mkdir_p( $path ) ) {
					throw new \RuntimeException( sprintf( 'The folder %s could not be created.', $e['d'] ) );
				}
			} else {
				$now = is_file( $path ) ? (string) hash_file( 'sha256', $path ) : null;
				if ( $now !== $e['h'] ) {
					if ( $now !== $e['old'] ) {
						throw new Damaged( sprintf( 'The file %s was changed by somebody else during the restore.', $e['f'] ) );
					}
					self::put( $reader, $e, $path );
				}
			}
			++$c['n'];
			$c['off'] = $after;
			if ( ! $budget->ok() ) {
				return $c;
			}
		}
		[ $c['n'], $c['off'] ] = [ 0, 0 ];
		$c['phase']            = $job->scope['tables'] ? 'swap' : 'proof';
		return $c;
	}

	/** Lines of the list of changes from the saved position on. */
	private function changes( array $c ): \Generator {
		$h = fopen( $this->changes_file( $c ), 'rb' );
		fseek( $h, $c['off'] );
		try {
			while ( false !== ( $line = fgets( $h ) ) ) { // phpcs:ignore
				yield [ Db::decode( rtrim( $line, "\n" ) ) ?? throw new Damaged( 'The list of changes is damaged.' ), ftell( $h ) ];
			}
		} finally {
			fclose( $h );
		}
	}

	/** Writes one file next to its place, checks it, and moves it there. */
	private static function put( Reader $reader, array $e, string $path ): void {
		if ( ! is_dir( dirname( $path ) ) && ! wp_mkdir_p( dirname( $path ) ) ) {
			throw new \RuntimeException( sprintf( 'The folder of %s could not be created.', $e['f'] ) );
		}
		$temp = Paths::temp( $path );
		$out  = @fopen( $temp, 'xb' ); // phpcs:ignore
		if ( ! $out ) {
			throw new \RuntimeException( sprintf( 'The folder of %s is not writable.', $e['f'] ) );
		}
		try {
			foreach ( $reader->content( $e ) as $text ) {
				if ( strlen( $text ) !== fwrite( $out, $text ) ) {
					throw new \RuntimeException( 'The disk is full or not writable.' );
				}
			}
			fclose( $out );
			$out = null;
			if ( hash_file( 'sha256', $temp ) !== $e['h'] ) {
				throw new Damaged( sprintf( 'The restored copy of %s does not match its hash.', $e['f'] ) );
			}
			@chmod( $temp, (int) $e['p'] & 0777 ); // phpcs:ignore
			for ( $i = 0; ! ( $moved = @rename( $temp, $path ) ) && $i < 10; $i++ ) { // phpcs:ignore
				usleep( 100000 ); // Another program can have the file open for a moment, on Windows above all.
			}
			if ( ! $moved ) {
				throw new \RuntimeException( sprintf( 'The file %s could not be replaced.', $e['f'] ) );
			}
			@touch( $path, (int) $e['m'] ); // phpcs:ignore
			self::forget( $path );
		} finally {
			if ( $out ) {
				fclose( $out );
			}
			if ( is_file( $temp ) ) {
				unlink( $temp );
			}
		}
	}

	private static function forget( string $path ): void {
		clearstatcache( true, $path );
		if ( function_exists( 'opcache_invalidate' ) && str_ends_with( strtolower( $path ), '.php' ) ) {
			@opcache_invalidate( $path, true ); // phpcs:ignore
		}
	}

	/** Old and new tables change places in one statement, so no request ever sees a mix. */
	private function do_swap( Job $job, array $c ): array {
		$link = new Link( true );
		$have = $link->tables();
		$list = [];
		$i    = 0;
		foreach ( $c['loader']['done'] as $name => $d ) {
			$old = "alo_{$c['hex']}_$i";
			++$i;
			if ( ! isset( $have[ $d['temp'] ] ) ) {
				continue; // Swapped before the last slice was stopped.
			}
			if ( isset( $have[ $name ] ) ) {
				$list[] = Link::id( (string) $name ) . ' TO ' . Link::id( $old );
			}
			$list[] = Link::id( $d['temp'] ) . ' TO ' . Link::id( (string) $name );
		}
		if ( $list ) {
			$link->run( 'RENAME TABLE ' . implode( ', ', $list ) );
		}
		$c['swapped'] = true;
		$c['phase']   = 'proof';
		wp_cache_flush();
		return $c;
	}

	private function do_proof( Job $job, array $c, Budget $budget, array &$warnings ): array {
		foreach ( $this->changes( $c ) as [ $e, $after ] ) {
			$path = Store::target( $e['f'] ?? $e['d'] );
			if ( null === $path || ( isset( $e['d'] ) ? ! is_dir( $path ) : ! is_file( $path ) || hash_file( 'sha256', $path ) !== $e['h'] ) ) {
				throw new Damaged( sprintf( 'After the restore %s is not as in the backup.', $e['f'] ?? $e['d'] ) );
			}
			++$c['n'];
			$c['off'] = $after;
			if ( ! $budget->ok() ) {
				return $c;
			}
		}
		$equal = 0;
		if ( $c['loader'] ) {
			$link = new Link();
			foreach ( $c['loader']['done'] as $name => $d ) {
				if ( null === $d['sum'] ) {
					// ALASTOR and WordPress write into these two all the time, so only their size is compared.
					$rows = (int) $link->one( 'SELECT COUNT(*) FROM ' . Link::id( (string) $name ) );
					if ( $rows < $d['rows'] * 0.95 ) {
						throw new Damaged( sprintf( 'After the restore table %s has only %d of %d rows.', $name, $rows, $d['rows'] ) );
					}
					continue;
				}
				[ , $sum, $rows ] = ( new Table( $link, (string) $name ) )->check( null, [ 0, 0, 0, 0 ], 0, static fn() => true );
				if ( $rows !== $d['rows'] || Table::sum( $sum ) !== $d['sum'] ) {
					throw new Damaged( sprintf( 'After the restore table %s is not as in the backup.', $name ) );
				}
				++$equal;
			}
		}
		$c['proof'] = [ 'files' => $c['n'], 'tables' => count( $c['loader']['done'] ?? [] ), 'tables_equal' => $equal ];
		$c['phase'] = 'clean';
		return $c;
	}

	/** From here on the old tables are gone; the safety copy is the way back. */
	private function do_clean( Job $job, array $c, Budget $budget, array &$warnings ): array {
		if ( $c['loader'] ) {
			$link   = new Link( true );
			$tables = $this->reader( $c )->tables();
			foreach ( array_keys( array_keys( $c['loader']['done'] ) ) as $i ) {
				$link->run( 'DROP TABLE IF EXISTS ' . Link::id( "alo_{$c['hex']}_$i" ) );
			}
			foreach ( array_keys( $c['loader']['done'] ) as $name ) {
				$have = array_keys( ( new Table( $link, (string) $name ) )->triggers() );
				[ , $keys ] = ( new Table( $link, (string) $name ) )->create();
				foreach ( $tables[ $name ]['k'] as $k ) {
					try {
						if ( ! in_array( $k, $keys, true ) && preg_match( '/^CONSTRAINT `(?:[^`]|``)+` FOREIGN KEY /', $k ) ) {
							$link->run( 'ALTER TABLE ' . Link::id( (string) $name ) . " ADD $k" );
						}
					} catch ( \RuntimeException $e ) {
						/* translators: 1: table name, 2: error text. */
						$warnings[] = sprintf( __( 'A link between tables was not restored for %1$s: %2$s', 'alastor' ), $name, $e->getMessage() );
					}
				}
				foreach ( $tables[ $name ]['g'] as $trigger => $sql ) {
					try {
						if ( ! in_array( (string) $trigger, $have, true ) && preg_match( '/^CREATE\s+TRIGGER\s/i', $sql ) ) {
							$link->run( $sql );
						}
					} catch ( \RuntimeException $e ) {
						/* translators: 1: trigger name, 2: error text. */
						$warnings[] = sprintf( __( 'The trigger %1$s was not restored: %2$s', 'alastor' ), $trigger, $e->getMessage() );
					}
				}
			}
		}
		if ( $c['maintenance'] ) {
			Maintenance::off();
			$c['maintenance'] = false;
		}
		wp_cache_flush();
		$c['phase'] = null === $job->scope['paths'] ? 'added' : 'end';
		return $c;
	}

	/** The site is back. This only lists files that were added since the backup and are still there. */
	private function do_added( Job $job, array $c, Budget $budget, array &$warnings ): array {
		try {
			if ( $job->attempts > 1 ) {
				throw new \RuntimeException( 'The server stopped this step twice.' );
			}
			$c['added'] = GoBack::added( $this->reader( $c ), $c['added'] ?? GoBack::added_start(), $budget );
		} catch ( \Throwable $e ) {
			$warnings[] = __( 'The files that were added since the backup could not be listed. Run a full scan.', 'alastor' );
			$c['added'] = null;
		}
		if ( null === $c['added'] || $c['added']['end'] ) {
			$c['phase'] = 'end';
		}
		return $c;
	}

	/** Puts files and tables back. @return string[] What did not work. */
	private function undo( array $c ): array {
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 0 ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- A long job that the owner started.
		}
		$bad = [];
		if ( $c['loader'] ) {
			try {
				$link = new Link( true );
				$have = $link->tables();
				$list = [];
				$i    = 0;
				foreach ( $c['loader']['done'] as $name => $d ) {
					$old = "alo_{$c['hex']}_$i";
					++$i;
					$swapped = ! isset( $have[ $d['temp'] ] );
					if ( $swapped && isset( $have[ $name ] ) ) {
						$list[] = Link::id( (string) $name ) . ' TO ' . Link::id( $d['temp'] );
					}
					if ( isset( $have[ $old ] ) ) {
						$list[] = Link::id( $old ) . ' TO ' . Link::id( (string) $name );
					}
				}
				if ( $list ) {
					$link->run( 'RENAME TABLE ' . implode( ', ', $list ) );
				}
				Loader::drop( $c['loader'] );
			} catch ( \Throwable $e ) {
				$bad[] = $e->getMessage();
			}
		}
		try {
			$saved = $c['safety'] ? Reader::of( Store::get( $c['safety'] ) ) : null;
			$copy  = [];
			foreach ( $saved ? $saved->entries() : [] as $e ) {
				if ( isset( $e['f'] ) ) {
					$copy[ $e['f'] ] = $e;
				}
			}
			$dirs = [];
			foreach ( $this->changes( [ 'off' => 0 ] + $c ) as [ $e ] ) {
				$path = Store::target( $e['f'] ?? $e['d'] );
				if ( isset( $e['d'] ) ) {
					$dirs[] = $path;
				} elseif ( null !== $path && is_file( $path ) && hash_file( 'sha256', $path ) === $e['h'] ) {
					if ( null === $e['old'] ) {
						unlink( $path );
						self::forget( $path );
					} elseif ( isset( $copy[ $e['f'] ] ) ) {
						self::put( $saved, $copy[ $e['f'] ], $path );
					} else {
						$bad[] = $e['f'];
					}
				}
			}
			foreach ( array_reverse( array_filter( $dirs ) ) as $d ) {
				@rmdir( $d ); // phpcs:ignore -- only when it is empty.
			}
		} catch ( \Throwable $e ) {
			$bad[] = $e->getMessage();
		}
		Maintenance::off();
		wp_cache_flush();
		$this->remove_work( $c );
		return $bad;
	}

	private function remove_work( array $c ): void {
		$file = $this->changes_file( $c );
		if ( is_file( $file ) ) {
			unlink( $file );
		}
		@rmdir( dirname( $file ) ); // phpcs:ignore
	}

	/** After a cancel or a final failure: back to the state before, without leftovers. */
	public function cleanup( Job $job, array $c ): void {
		if ( 'undone' === $c['phase'] || ( 'end' === $c['phase'] && 'failed' === $job->state ) ) {
			return;
		}
		if ( in_array( $c['phase'], self::CHANGED, true ) ) {
			$this->undo( $c );
			return;
		}
		if ( in_array( $c['phase'], [ 'clean', 'added', 'end' ], true ) ) { // The site is restored and compared. Only the rest was stopped, or the stop came during the last step.
			if ( 'clean' === $c['phase'] ) {
				$w = [];
				try {
					$c = $this->do_clean( $job, $c, new Budget(), $w );
				} catch ( \Throwable $e ) {
					$w[] = $e->getMessage();
				}
				if ( $w ) {
					$job->warnings = array_merge( $job->warnings, $w );
					$GLOBALS['wpdb']->update( Db::table( 'jobs' ), [ 'warnings' => Db::encode( $job->warnings ) ], [ 'id' => $job->id ] ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Own table; the end of a stopped job does not save them.
				}
				Maintenance::off();
			}
			$job->summary = $this->finish( $job, ( 'end' === $c['phase'] ? [] : [ 'added' => null ] ) + $c );
			return;
		}
		if ( $c['loader'] && 'clean' !== $c['phase'] ) {
			Loader::drop( $c['loader'] );
		}
		if ( 'safety' === $c['phase'] && isset( $c['maker']['uid'] ) ) {
			Maker::abort( $c['maker'], 'The restore was stopped before this copy was complete.' );
		}
		Maintenance::off();
		$this->remove_work( $c );
	}

	public function finish( Job $job, array $c ): array {
		$this->remove_work( $c );
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- A name of WordPress itself, used the way WordPress does.
		$answer = wp_remote_get( home_url( '/' ), [ 'timeout' => 10, 'redirection' => 3, 'sslverify' => apply_filters( 'https_local_ssl_verify', false ) ] ); // The site's own address.
		$status = is_wp_error( $answer ) ? 0 : (int) wp_remote_retrieve_response_code( $answer );
		$row    = Store::get( $c['backup'] );
		if ( $c['safety'] ) {
			Store::prune();
		}
		Audit::log( 'backup.restored', $row['uid'] ?? 'backup:' . $c['backup'], 'success', [ 'files' => $c['changes'], 'tables' => $c['proof']['tables'] ?? 0, 'safety_copy' => $c['safety'] ], 'warning' );
		return [
			/* translators: 1: number of files and folders, 2: number of tables. */
			'text'         => sprintf( __( 'Restored and compared with the backup. Files and folders: %1$d, tables: %2$d.', 'alastor' ), $c['changes'], $c['proof']['tables'] ?? 0 ),
			'backup_id'    => $c['backup'],
			'files'        => $c['changes'],
			'files_new'    => $c['new'],
			'files_same'   => $c['same'],
			'tables'       => $c['proof']['tables'] ?? 0,
			'tables_equal' => $c['proof']['tables_equal'] ?? 0,
			'safety_id'    => $c['safety'],
			'home_status'  => $status,
			'added'        => isset( $c['added'] ) ? GoBack::added_result( $c['added'] ) : null,
			'unlisted'     => null === $job->scope['paths'] && ! isset( $c['added'] ),
			'scan'         => ! empty( $job->scope['scan'] ),
		];
	}
}
