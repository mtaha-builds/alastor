<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Host;
use Alastor\Core\Ip;
use Alastor\Core\Paths;
use Alastor\Core\Plugin;
use Alastor\Core\Recovery;
use Alastor\Core\Rules;
use Alastor\Core\Settings;
use Alastor\Hardening\Probe;

defined( 'ABSPATH' ) || exit;

/**
 * The start before WordPress: PHP loads alastor-start.php before every program file of this site.
 *
 * A line with the name of a missing file would stop the whole site. So there is never a bare line: .htaccess holds it
 * inside <IfFile>, which counts only while the file exists, and inside <If>, which counts only for files of this very
 * folder: a copy of the site next door could see the file but not be allowed to open it. And .user.ini holds only the name of a variable, which is
 * empty unless .htaccess sets it in the same way. A rehearsal in a folder of its own proves that on this server first.
 */
final class Early {

	public const FILE     = 'alastor-start.php';
	public const HOOK     = 'alastor_early_end';
	private const OPTION  = 'alastor_fw_early';
	private const LOCK    = 'alastor_fw_early_lock';
	private const TRIAL   = 15 * MINUTE_IN_SECONDS;
	private const VARS    = [ 'env' => 'ALASTOR_START', 'redirect' => 'REDIRECT_ALASTOR_START' ];
	private const BLOCK   = '~^[#;] BEGIN ALASTOR EARLY[ \t]*\R(?:(?![#;] (?:BEGIN|END) ALASTOR EARLY)[^\n]*\n)*+[#;] END ALASTOR EARLY[ \t]*(?:\R|\z)~m'; // Never over a second BEGIN: other lines could lie between.
	private const WATCHED = [ Settings::OPTION, 'alastor_fw_exceptions', 'alastor_fw_index', 'alastor_fw_lockdown', 'alastor_owner_ips', 'home', 'WPLANG' ];

	private static bool $dirty = false;

	/* --------------------------------------------------------------- state */

	/** @return array{state:string,method?:string,scope?:string,until?:int,dir?:string,root?:string,token?:string,ttl?:int,seen?:string,code?:string,at?:int} */
	private static function saved(): array {
		$s = get_option( self::OPTION, [] );
		return is_array( $s ) && self::sound( $s ) ? $s : [ 'state' => 'off' ];
	}

	/** These values go into settings files and into a program file. Whoever can write into the database must not get further with them. */
	private static function sound( array $s ): bool {
		$dir  = $s['dir'] ?? null;
		$seen = $s['seen'] ?? '';
		return in_array( $s['state'] ?? '', [ 'trial', 'on', 'leaving' ], true ) && is_int( $s['until'] ?? null )
			&& is_string( $dir ) && 1 === preg_match( '~/alastor-early-[0-9a-f]{16}\z~', $dir ) && ! self::odd( $dir ) && ! str_contains( $dir, '..' )
			&& in_array( $s['method'] ?? '', [ 'value', ...array_keys( self::VARS ) ], true ) && is_string( $seen ) && ! self::odd( $seen );
	}

	private static function save( array $s ): void {
		update_option( self::OPTION, $s, true );
	}

	/** Signs that mean something in the settings files of a server. */
	private static function odd( string $path ): bool {
		return ! mb_check_encoding( $path, 'UTF-8' ) || 1 === preg_match( '~[^\p{L}\p{N} /:._+@()-]~u', $path );
	}

	/** Straight from the database: has another request switched it off since this one began? */
	private static function still( array $s ): bool {
		global $wpdb;
		$now = maybe_unserialize( $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM $wpdb->options WHERE option_name = %s", self::OPTION ) ) );
		return is_array( $now ) && ( $now['dir'] ?? '' ) === $s['dir'] && in_array( $now['state'] ?? '', [ 'trial', 'on' ], true );
	}

	/** Real path of the WordPress folder, without a slash at the end. */
	private static function root(): string {
		return rtrim( str_replace( '\\', '/', (string) ( realpath( ABSPATH ) ?: ABSPATH ) ), '/' );
	}

	private static function dir( array $s ): string {
		return self::root() . '/' . $s['dir'];
	}

	/** For the screen and "wp alastor firewall early status". */
	public static function report(): array {
		$s     = self::saved();
		$state = $s['state'];
		$on    = in_array( $state, [ 'trial', 'on' ], true );
		if ( $on ) {
			$fault = self::fault( $s );
			$state = '' === $fault ? $state : 'broken';
		}
		return [
			'state'   => $state,
			'fault'   => $fault ?? '',
			'running' => $on && defined( 'ALASTOR_EARLY' ),
			'until'   => 'trial' === $s['state'] ? (int) $s['until'] : null,
			'scope'   => (string) ( $s['scope'] ?? '' ),
			'wait'    => 'trial' === $s['state'] && ! defined( 'ALASTOR_EARLY' ) ? (int) ( $s['ttl'] ?? 0 ) : 0,
			'refused' => $on ? '' : self::refusal(),
			'files'   => $on ? array_values( array_filter( [ self::FILE, $s['dir'] . '/', '.htaccess', 'value' === $s['method'] ? '' : '.user.ini' ] ) ) : [],
		];
	}

	/** Why an installed start does not work at the moment, or ''. The site itself is fine in every one of these cases. */
	private static function fault( array $s ): string {
		$root = self::root();
		if ( is_file( self::dir( $s ) . '/stopped.php' ) ) {
			return __( 'The early check had a fault and stopped itself. Requests are checked by the normal firewall. Switch it off here. Diagnostics can tell more.', 'alastor' );
		}
		if ( ! self::is_mine( "$root/" . self::FILE ) ) {
			return __( 'The file alastor-start.php is missing or was changed, so nothing starts early.', 'alastor' );
		}
		if ( ! is_file( self::dir( $s ) . '/data.php' ) ) {
			return __( 'The data of the early start is missing. ALASTOR writes it again at the next visit if the server lets it.', 'alastor' );
		}
		foreach ( self::blocks( $s['method'], self::seen( $s ) ) as $name => $block ) {
			if ( ! str_contains( self::unix( self::read( "$root/$name" ) ), $block ) ) {
				/* translators: %s: file name. */
				return sprintf( __( 'The lines of ALASTOR in %s are missing or were changed, so nothing starts early.', 'alastor' ), $name );
			}
		}
		return '';
	}

	/** Why this site cannot use it, or ''. Looks only; the rehearsal decides the rest. */
	public static function refusal(): string {
		$root = self::root();
		$host = Host::managed();
		$path = static fn( string $url ): string => rtrim( (string) wp_parse_url( $url, PHP_URL_PATH ), '/' );
		if ( Plugin::firewall_disabled() || 'off' === Config::mode() ) {
			return __( 'The firewall is off. Switch it on first.', 'alastor' );
		}
		if ( is_multisite() ) {
			return __( 'This is a network of sites. They share one folder but can have different settings, so ALASTOR does not start before WordPress here.', 'alastor' );
		}
		if ( $host ) {
			/* translators: %s: name of the hosting company. */
			return sprintf( __( '%s manages the server settings of this site and may replace or cache them. ALASTOR does not change them there.', 'alastor' ), $host['name'] );
		}
		if ( $path( home_url() ) !== $path( site_url() ) ) {
			return __( 'WordPress lies in a folder of its own, and the first page of the site starts outside of it. ALASTOR could cover only a part, so it does not start early here.', 'alastor' );
		}
		if ( ! str_starts_with( str_replace( '\\', '/', (string) realpath( WP_CONTENT_DIR ) ) . '/', $root . '/' ) || ! str_starts_with( str_replace( '\\', '/', ALASTOR_DIR ), $root . '/' ) ) {
			return __( 'The content folder or ALASTOR lies outside the WordPress folder. The early start needs both inside.', 'alastor' );
		}
		if ( self::odd( $root ) || self::odd( str_replace( '\\', '/', (string) realpath( WP_CONTENT_DIR ) ) ) ) {
			return __( 'The folder of this site has a sign in its name that server settings cannot hold safely.', 'alastor' );
		}
		if ( ! self::is_mine( "$root/" . self::FILE ) && ( file_exists( "$root/" . self::FILE ) || is_link( "$root/" . self::FILE ) ) && ! self::is_leftover( "$root/" . self::FILE ) ) {
			return __( 'A file alastor-start.php exists already and is not from ALASTOR, or was changed. Look at it and remove it yourself first.', 'alastor' );
		}
		if ( ! is_writable( $root ) || ! is_writable( WP_CONTENT_DIR ) ) {
			return __( 'PHP cannot write into the WordPress folder, so ALASTOR could not take the change back either.', 'alastor' );
		}
		foreach ( [ '.htaccess', '.user.ini', 'php.ini', 'wp-admin/.htaccess', 'wp-admin/.user.ini' ] as $name ) {
			$file = "$root/$name";
			if ( is_link( $file ) || ( is_file( $file ) && ( ! is_readable( $file ) || ( ! str_contains( $name, '/' ) && 'php.ini' !== $name && ! is_writable( $file ) ) ) ) ) {
				/* translators: %s: file name. */
				return sprintf( __( '%s is a link or cannot be written, so ALASTOR leaves it alone.', 'alastor' ), $name );
			}
			if ( preg_match( '/^(?!\s*[#;]).*auto_prepend_file/im', self::without( self::read( $file ) ) ) ) {
				/* translators: %s: file name. */
				return sprintf( __( '%s already loads another file before every request, probably for another firewall. Two of them do not fit together. Switch the other one off first.', 'alastor' ), $name );
			}
		}
		return '';
	}

	/* --------------------------------------------------------- the lines */

	/**
	 * @param string $seen Folder as the web server names it. Behind a link it differs from the real one.
	 * @return array<string,string> File name => block, with Unix line ends.
	 */
	private static function blocks( string $method, string $seen, ?string $start = null ): array {
		$start ??= self::root() . '/' . self::FILE;
		$line    = 'value' === $method ? "<IfModule mod_php.c>\nphp_value auto_prepend_file \"$start\"\n</IfModule>" : "<IfModule mod_env.c>\nSetEnv " . self::VARS['env'] . " \"$start\"\n</IfModule>";
		// LiteSpeed reads this file too, and nobody has shown that it knows <IfFile>. A site that moves there must not keep the line.
		$out     = [ '.htaccess' => "# BEGIN ALASTOR EARLY\n# Starts the ALASTOR firewall before WordPress. Without the file " . basename( $start ) . ", or in another folder, these lines do nothing.\n<IfModule !LiteSpeed>\n<IfModule mod_version.c>\n<IfVersion >= 2.4.34>\n<IfFile \"$start\">\n<If \"%{REQUEST_FILENAME} -strmatch '$seen/*'\">\n$line\n</If>\n</IfFile>\n</IfVersion>\n</IfModule>\n</IfModule>\n# END ALASTOR EARLY\n" ];
		if ( 'value' !== $method ) {
			// First this one, which does nothing alone.
			$out = [ '.user.ini' => "; BEGIN ALASTOR EARLY\n; The variable is empty, and nothing is loaded, unless .htaccess finds the file " . basename( $start ) . ".\nauto_prepend_file = \"\${" . self::VARS[ $method ] . "}\"\n; END ALASTOR EARLY\n" ] + $out;
		}
		return $out;
	}

	private static function seen( array $s ): string {
		return (string) ( $s['seen'] ?? self::root() );
	}

	/** Text of a settings file without the lines of ALASTOR. Everything else stays as it is, byte for byte. */
	public static function without( string $text ): string {
		return (string) ( preg_replace( self::BLOCK, '', $text ) ?? $text );
	}

	/** The same, with empty lines in place of the block, so line numbers stay right. Only for blocks that ALASTOR wrote for this site. */
	public static function hide( string $text ): string {
		$s = self::saved();
		if ( ! isset( $s['method'] ) ) {
			return $text;
		}
		$own = self::blocks( $s['method'], self::seen( $s ) );
		return preg_replace_callback( self::BLOCK, static fn( $m ) => in_array( self::unix( $m[0] ), $own, true ) ? str_repeat( "\n", substr_count( $m[0], "\n" ) ) : $m[0], $text ) ?? $text;
	}

	private static function unix( string $text ): string {
		return str_replace( "\r\n", "\n", $text );
	}

	private static function read( string $file ): string {
		return is_file( $file ) && is_readable( $file ) ? (string) file_get_contents( $file ) : '';
	}

	/** Replaces a file in one step and reads it back. An empty text removes it. */
	private static function put( string $file, string $text ): bool {
		clearstatcache( true, $file );
		if ( '' === $text ) {
			return ! file_exists( $file ) || @unlink( $file ); // phpcs:ignore
		}
		$perms = is_file( $file ) ? fileperms( $file ) & 0777 : 0644;
		$temp  = Paths::temp( $file );
		$done  = strlen( $text ) === @file_put_contents( $temp, $text ); // phpcs:ignore
		if ( $done ) {
			@chmod( $temp, $perms ); // phpcs:ignore
			$done = @rename( $temp, $file ); // phpcs:ignore
		}
		if ( is_file( $temp ) ) {
			@unlink( $temp ); // phpcs:ignore
		}
		clearstatcache( true, $file );
		return $done && self::read( $file ) === $text;
	}

	private static function has_lines(): bool {
		$root = self::root();
		return 1 === preg_match( self::BLOCK, self::read( "$root/.htaccess" ) . "\n" . self::read( "$root/.user.ini" ) );
	}

	/** Takes the lines out of both files. True when none is left. */
	private static function remove_lines(): bool {
		$ok = true;
		foreach ( [ '.htaccess', '.user.ini' ] as $name ) { // .htaccess first: without it the other one does nothing.
			$file = self::root() . "/$name";
			$old  = self::read( $file );
			$new  = self::without( $old );
			if ( $new !== $old ) {
				$ok = self::put( $file, $new ) && $ok;
			}
		}
		return $ok;
	}

	/* --------------------------------------------------- the start file */

	private static function start_text( array $s ): string {
		$text = self::unix( (string) file_get_contents( __DIR__ . '/loader/' . self::FILE ) );
		return str_replace( "\$home = '';", "\$home = '" . $s['dir'] . "';", $text );
	}

	/** An own start file of another folder, or of the site this one was copied from. It holds nothing but the known code. */
	private static function is_leftover( string $file ): bool {
		$plain = static fn( string $t ): string => (string) preg_replace( "/\\\$home = '[^'\n]*';/", "\$home = '';", self::unix( $t ) );
		return is_file( $file ) && ! is_link( $file ) && $plain( self::read( $file ) ) === $plain( (string) file_get_contents( __DIR__ . '/loader/' . self::FILE ) );
	}

	/** The start file as ALASTOR wrote it last, maybe before an update. Enough to replace or delete it, not enough to trust it. */
	private static function is_mine( string $file ): bool {
		$s = self::saved();
		return is_string( $s['file'] ?? null ) && is_file( $file ) && ! is_link( $file ) && hash_equals( $s['file'], hash( 'sha256', self::read( $file ) ) );
	}

	/** True for files of the early start with exactly the content ALASTOR gave them. Other checks use it, so they do not report ALASTOR to its owner. */
	public static function is_ours( string $path ): bool {
		$s    = self::saved();
		$path = str_replace( '\\', '/', $path );
		if ( ! isset( $s['dir'] ) || ! is_file( $path ) || is_link( $path ) ) {
			return false;
		}
		$path = str_replace( '\\', '/', (string) realpath( $path ) );
		$text = self::read( $path );
		if ( self::root() . '/' . self::FILE === $path ) {
			return self::start_text( $s ) === $text; // Compared with the plugin, not with a number from the database that a stranger could change.
		}
		if ( dirname( $path ) !== self::dir( $s ) ) {
			return false;
		}
		return match ( basename( $path ) ) {
			'index.php' => self::EMPTY === $text,
			'.htaccess' => self::DENY === $text,
			// Nothing runs after the first line, and no other PHP tag can follow, because "<" is always written as a code.
			'data.php', 'found.php', 'stopped.php' => str_starts_with( $text, EarlyCheck::LINE . "\n" ) && 1 === substr_count( $text, '<' ),
			default => false,
		};
	}

	private const EMPTY = "<?php\n// Nothing here.\n";
	private const DENY  = "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder deny,allow\nDeny from all\n</IfModule>\n";

	/* ------------------------------------------------------------- on and off */

	/** Rehearsal, then the trial run. Whatever goes wrong, everything is taken back. */
	public static function start(): true|\WP_Error {
		if ( in_array( self::saved()['state'], [ 'trial', 'on' ], true ) ) {
			return self::fail( __( 'The early start is on already.', 'alastor' ), 409 );
		}
		$no = self::refusal();
		if ( '' !== $no ) {
			return self::fail( $no );
		}
		if ( ! self::lock() ) {
			return self::fail( __( 'Another change is being tested right now. Try again in a minute.', 'alastor' ), 409 );
		}
		$sure = false;
		try {
			self::remove_lines(); // Of an old copy of the site. They would look like another firewall.
			$plan = self::rehearse();
			if ( is_wp_error( $plan ) ) {
				Audit::log( 'firewall.start_refused', self::FILE, 'failed', [ 'reason' => $plan->get_error_message() ] );
				return $plan;
			}
			$before = Probe::health();
			if ( empty( $before['home'] ) || $before['home'] >= 400 ) {
				return self::fail( __( 'ALASTOR cannot open the home page from this server, so it could not tell whether the change breaks the site. Nothing was changed.', 'alastor' ) );
			}
			self::clean_folders();
			$ttl = (int) $plan['ttl'];
			$s   = $plan + [
				'state' => 'trial',
				'until' => time() + max( self::TRIAL, 2 * $ttl ),
				'dir'   => ltrim( substr( str_replace( '\\', '/', (string) realpath( WP_CONTENT_DIR ) ), strlen( self::root() ) ), '/' ) . '/alastor-early-' . bin2hex( random_bytes( 8 ) ),
				'root'  => self::root(),
				'token' => bin2hex( random_bytes( 16 ) ),
				'at'    => time(),
			];
			$s['file'] = hash( 'sha256', self::start_text( $s ) );
			self::save( $s ); // Before the first file, so that a later request can tidy up.
			register_shutdown_function( static function () use ( &$sure ): void {
				if ( ! $sure ) {
					self::stop( 'failed' ); // PHP stopped in the middle.
				}
			} );
			$ok  = self::sync()
				&& self::put( self::root() . '/' . self::FILE, self::start_text( $s ) ) && self::write_lines( $s );
			$bad = $ok ? Probe::worse( $before, Probe::health() ) : [];
			if ( $bad ) {
				$bad = Probe::worse( $before, Probe::health() ); // One slow answer is no reason to go back.
			}
			$seen = $ok && ! $bad ? self::heard( $s, 6 ) : '';
			if ( ! $ok || $bad || ( ! $ttl && 'yes' !== $seen ) ) {
				$sure = true;
				self::stop( 'failed' );
				return self::fail( ! $ok
					? __( 'The files could not be written. Everything is as it was before.', 'alastor' )
					: ( $bad
						/* translators: %s: names of pages. */
						? sprintf( __( 'After the change some pages did not answer as before (%s). ALASTOR took everything back.', 'alastor' ), implode( ', ', $bad ) )
						: __( 'The start file did not run before the pages of this site. ALASTOR took everything back.', 'alastor' ) ), 409 );
			}
			$sure = true;
			wp_schedule_single_event( $s['until'] + 5, self::HOOK );
			Audit::log( 'firewall.start_trial', self::FILE, 'success', [ 'until' => $s['until'] ], 'notice' );
			return true;
		} finally {
			delete_option( self::LOCK );
		}
	}

	private static function write_lines( array $s ): bool {
		foreach ( self::blocks( $s['method'], self::seen( $s ) ) as $name => $block ) {
			$file = self::root() . "/$name";
			$text = self::without( self::read( $file ) );
			if ( ! self::put( $file, ( str_contains( $text, "\r\n" ) ? str_replace( "\n", "\r\n", $block ) : $block ) . $text ) ) {
				return false;
			}
		}
		return true;
	}

	/** Does the start file answer on the home page, the login page and an address that WordPress makes up? */
	private static function heard( array $s, int $timeout = 8 ): string {
		foreach ( [ home_url( '/' ), wp_login_url(), rest_url() ] as $url ) {
			$answer = Probe::get( add_query_arg( 'alastor_check', wp_rand(), $url ), [ 'max' => 1024, 'timeout' => $timeout, 'headers' => [ 'X-Alastor-Early' => $s['token'] ] ] );
			if ( 'running' !== ( $answer['headers']['x-alastor-early'] ?? '' ) ) {
				return 'no';
			}
		}
		return 'yes';
	}

	/** The owner has looked at the site and keeps it. The request itself must have passed through the start file. */
	public static function keep(): true|\WP_Error {
		$s = self::saved();
		if ( 'trial' !== $s['state'] || $s['until'] < time() ) {
			return self::fail( __( 'The trial run is over and everything was taken back. Start again if you like.', 'alastor' ), 409 );
		}
		if ( ! defined( 'ALASTOR_EARLY' ) && 'cli' !== PHP_SAPI ) {
			return self::fail( __( 'Your own request did not pass through the early start yet. Wait a few minutes and try again, or undo it.', 'alastor' ), 409 );
		}
		$fault = self::fault( $s );
		if ( '' !== $fault ) {
			return self::fail( $fault, 409 );
		}
		if ( 'yes' !== self::heard( $s ) ) {
			return self::fail( __( 'The start file does not run before all pages. Undo the trial, or wait a few minutes and try again.', 'alastor' ), 409 );
		}
		if ( ! self::still( $s ) ) {
			return self::fail( __( 'The start before WordPress was switched off in the meantime.', 'alastor' ), 409 );
		}
		$old        = $s;
		$s['state'] = 'on';
		$s['until'] = 0;
		self::save( $s );
		if ( ! self::sync() ) {
			self::save( $old );
			return self::fail( __( 'The data of the start file could not be written. The trial run goes on and ends by itself.', 'alastor' ), 500 );
		}
		wp_clear_scheduled_hook( self::HOOK );
		Audit::log( 'firewall.start_on', self::FILE, 'success', [], 'notice' );
		return true;
	}

	/**
	 * Takes everything back. The lines go first. Should one of them stay because the file cannot be written, it does
	 * nothing any more once the start file is gone.
	 *
	 * @return true|\WP_Error An error only when something is left over.
	 */
	public static function stop( string $why = 'owner' ): true|\WP_Error {
		$s     = self::saved();
		$known = isset( $s['dir'] );
		$file  = self::root() . '/' . self::FILE;
		if ( $known && is_dir( self::dir( $s ) ) ) {
			self::collect( true );
		}
		$lines = self::has_lines();
		$left  = self::remove_lines() ? [] : [ '.htaccess, .user.ini' ];
		$was   = $s['state'];
		$later = $known && ! empty( $s['ttl'] ) && is_file( $file ) && ( 'leaving' !== $was || $s['until'] > time() );
		if ( $later && 'leaving' !== $was ) {
			// PHP as FastCGI may go on asking for the file for some minutes. Until then it stays. Without its data it does nothing.
			$s = [ 'state' => 'leaving', 'until' => time() + 2 * (int) $s['ttl'] ] + $s;
			self::save( $s );
			'deactivate' === $why || wp_schedule_single_event( $s['until'] + 5, self::HOOK );
		}
		if ( $lines && ! $later ) {
			usleep( 100000 ); // A request that has read the lines just now may still open the start file.
		}
		if ( ! $later && file_exists( $file ) && ( self::is_leftover( $file ) || self::is_mine( $file ) ) && ! @unlink( $file ) ) { // phpcs:ignore
			$left[] = self::FILE;
		}
		self::clean_folders();
		if ( ! $later && ! $left ) {
			delete_option( self::OPTION );
			wp_clear_scheduled_hook( self::HOOK );
		} elseif ( ! $later && $known ) {
			self::save( [ 'state' => 'leaving', 'until' => time() + HOUR_IN_SECONDS, 'ttl' => 0 ] + $s ); // Tried again in an hour.
		}
		if ( $known && 'leaving' !== $was ) {
			Audit::log( 'firewall.start_off', self::FILE, $left ? 'failed' : 'success', [ 'reason' => $why ], 'owner' === $why ? 'notice' : 'warning' );
		}
		/* translators: %s: file names. */
		return $left ? self::fail( sprintf( __( 'The early start is off. The server did not let ALASTOR remove its part of %s. What is left does nothing. You can delete it over FTP.', 'alastor' ), implode( ', ', $left ) ), 500 ) : true;
	}

	/** Removes data folders and rehearsal folders. Only names that ALASTOR makes, and only files it puts there. */
	private static function clean_folders( string $kind = 'alastor-*-' ): void {
		foreach ( array_merge( glob( WP_CONTENT_DIR . "/$kind*", GLOB_ONLYDIR ) ?: [], glob( ABSPATH . "$kind*", GLOB_ONLYDIR ) ?: [] ) as $dir ) {
			if ( ! preg_match( '~/alastor-(?:early|try)-[0-9a-f]{16}$~', str_replace( '\\', '/', $dir ) ) || is_link( $dir ) ) {
				continue;
			}
			foreach ( [ "$dir/sub", $dir ] as $one ) {
				foreach ( is_dir( $one ) ? (array) scandir( $one ) : [] as $name ) {
					if ( in_array( $name, [ 'index.php', '.htaccess', '.user.ini', 'data.php', 'stopped.php', 'look.php', self::FILE ], true ) || preg_match( '/^found(?:-[0-9a-f]{8})?\.php$|^\.alastor-[0-9a-f]{16}\.tmp(?:\.php)?$/', (string) $name ) ) {
						@unlink( "$one/$name" ); // phpcs:ignore
					}
				}
				is_dir( $one ) && @rmdir( $one ); // phpcs:ignore
			}
		}
	}

	/** A start is being tested right now. A lock that stayed because PHP was stopped in the middle ends by itself. */
	private static function busy(): bool {
		return (int) get_option( self::LOCK ) > time();
	}

	private static function lock(): bool {
		global $wpdb;
		$until = (int) $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM $wpdb->options WHERE option_name = %s", self::LOCK ) );
		if ( $until && $until < time() ) {
			delete_option( self::LOCK );
		}
		return 1 === (int) $wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO $wpdb->options (option_name, option_value, autoload) VALUES (%s, %s, 'off')", self::LOCK, (string) ( time() + 180 ) ) );
	}

	private static function fail( string $text, int $status = 400 ): \WP_Error {
		return new \WP_Error( 'alastor_early', $text, [ 'status' => $status ] );
	}

	/* ------------------------------------------------------------ rehearsal */

	/**
	 * Tries the lines in a new folder, where no visitor comes: does the start file run, and does a page still answer
	 * after the start file is gone? Only a yes to both lets the real lines be written.
	 *
	 * @return array{method:string,scope:string,ttl:int,seen:string}|\WP_Error
	 */
	public static function rehearse(): array|\WP_Error {
		$key = bin2hex( random_bytes( 12 ) );
		$no  = __( 'The server does not let ALASTOR make a folder for the test. Nothing was changed.', 'alastor' );
		try {
			$one = self::stage( $key );
			if ( '' === $one ) {
				return self::fail( $no );
			}
			$base = self::ask( $one, $key );
			if ( ! $base ) {
				return self::fail( __( 'ALASTOR cannot open its own test page from this server, so it could not prove that the change is safe. A password on the site, a firewall of the host or a blocked connection can be the reason. Nothing was changed.', 'alastor' ) );
			}
			if ( '' !== $base['prepend'] && 'none' !== strtolower( $base['prepend'] ) ) {
				/* translators: %s: file name. */
				return self::fail( sprintf( __( 'PHP already loads another file before every request (%s), from your host or another firewall. ALASTOR does not replace it. Nothing was changed.', 'alastor' ), basename( str_replace( '\\', '/', $base['prepend'] ) ) ) );
			}
			if ( $base['php'] < 80200 || ! in_array( $base['sapi'], [ 'apache2handler', 'cgi-fcgi', 'fpm-fcgi' ], true ) ) {
				/* translators: %s: technical name of the way the server runs PHP. */
				return self::fail( sprintf( __( 'This server runs PHP in a way ALASTOR was not tested with (%s). A mistake there could stop the whole site, so ALASTOR does not start before WordPress here. The normal firewall goes on working.', 'alastor' ), $base['sapi'] ) );
			}
			$seen = str_ends_with( $base['at'], "/$one" ) ? substr( $base['at'], 0, -strlen( "/$one" ) ) : '';
			if ( '' === $seen || self::odd( $seen ) ) {
				return self::fail( __( 'The folder of this site has a sign in its name that server settings cannot hold safely.', 'alastor' ) );
			}
			$method = 'value';
			$ttl    = 0;
			if ( 'apache2handler' !== $base['sapi'] ) {
				if ( '.user.ini' !== $base['ini'] ) {
					return self::fail( __( 'Your host has switched off settings files for PHP. Nothing was changed.', 'alastor' ) );
				}
				// Only the variable for now, to see whether it arrives and under which name.
				if ( ! self::put( self::root() . "/$one/.htaccess", self::blocks( 'env', "$seen/$one", self::root() . "/$one/" . self::FILE )['.htaccess'] ) ) {
					return self::fail( $no );
				}
				$got    = self::ask( $one, $key );
				$method = ! $got ? '' : ( $got['env'] ? 'env' : ( $got['redirect'] ? 'redirect' : '' ) );
				if ( '' === $method ) {
					return self::fail( __( 'This server ignores .htaccess or does not know the condition "only if the file exists". Without it a leftover line could stop the whole site after a move. ALASTOR does not start before WordPress here. The normal firewall goes on working.', 'alastor' ) );
				}
				$ttl = $base['fcgi'] ? max( 0, (int) $base['ttl'] ) : 0;
				if ( $ttl && ! ( defined( 'ALASTOR_EARLY_FASTCGI' ) && ALASTOR_EARLY_FASTCGI ) ) {
					/* translators: %s: number of seconds. */
					return self::fail( sprintf( __( 'PHP on this server (FastCGI) remembers such settings for %s seconds. If the start file ever vanished suddenly, for example when a host puts back an old copy of the site, the site would be down for that long. So ALASTOR does not start before WordPress here. The normal firewall goes on working. If you accept that risk, the guide tells how to allow it.', 'alastor' ), number_format_i18n( $ttl ) ) );
				}
			}
			$two   = self::stage( $key ); // A new folder: PHP may have remembered that the first one has no .user.ini.
			$start = self::root() . "/$two/" . self::FILE;
			foreach ( '' === $two ? [] : self::blocks( $method, "$seen/$two", $start ) as $file => $block ) {
				$two = self::put( self::root() . "/$two/$file", $block ) ? $two : '';
			}
			if ( '' === $two ) {
				return self::fail( $no );
			}
			$with = self::ask( $two, $key );
			$deep = self::ask( "$two/sub", $key );
			if ( ! $with || ! $with['ran'] || ! $deep ) {
				return self::fail( __( 'In the test the start file did not run, or the page did not open. This server does not allow the setting. Nothing was changed.', 'alastor' ) );
			}
			if ( ! $ttl ) {
				unlink( $start );
				clearstatcache( true, $start );
				foreach ( [ $two, "$two/sub", $two ] as $place ) {
					$gone = self::ask( $place, $key );
					if ( ! $gone || $gone['ran'] ) {
						return self::fail( __( 'In the test a page stopped working when the start file was missing. After a move or a restore the whole site could be down. ALASTOR does not start before WordPress here. Nothing was changed.', 'alastor' ) );
					}
				}
			}
			return [ 'method' => $method, 'scope' => $deep['ran'] ? 'all' : 'main', 'ttl' => $ttl, 'seen' => $seen ];
		} finally {
			self::clean_folders( 'alastor-try-' );
		}
	}

	/** Makes a folder with a test page, one more page below it, and a start file. Returns its name, or ''. */
	private static function stage( string $key ): string {
		$name = 'alastor-try-' . bin2hex( random_bytes( 8 ) );
		$dir  = self::root() . "/$name";
		$look = "<?php\n// A test page of ALASTOR. It is deleted within seconds.\nif ( ( \$_GET['k'] ?? '' ) !== '$key' ) {\n\texit;\n}\nheader( 'Cache-Control: no-store' );\necho json_encode( [ 'key' => '$key', 'at' => dirname( str_replace( '\\\\', '/', \$_SERVER['SCRIPT_FILENAME'] ) ), 'sapi' => PHP_SAPI, 'php' => PHP_VERSION_ID, 'ran' => defined( 'ALASTOR_TRY' ), 'prepend' => (string) ini_get( 'auto_prepend_file' ), 'ini' => (string) ini_get( 'user_ini.filename' ), 'ttl' => (int) ini_get( 'user_ini.cache_ttl' ), 'fcgi' => isset( \$_SERVER['FCGI_ROLE'] ) || 'fpm-fcgi' === PHP_SAPI, 'env' => isset( \$_SERVER['" . self::VARS['env'] . "'] ), 'redirect' => isset( \$_SERVER['" . self::VARS['redirect'] . "'] ) ] );\n";
		return wp_mkdir_p( "$dir/sub" ) && self::put( "$dir/look.php", $look ) && self::put( "$dir/sub/look.php", $look )
			&& self::put( "$dir/" . self::FILE, "<?php\ndefined( 'ALASTOR_TRY' ) || define( 'ALASTOR_TRY', 1 );\n" ) ? $name : '';
	}

	/** The answer of a test page, or null when it did not open as it should. */
	private static function ask( string $place, string $key ): ?array {
		$answer = Probe::get( add_query_arg( [ 'k' => $key, 'n' => wp_rand() ], site_url( "/$place/look.php" ) ), [ 'max' => 4096 ] );
		$data   = 200 === $answer['status'] ? json_decode( $answer['body'], true ) : null;
		return is_array( $data ) && ( $data['key'] ?? '' ) === $key ? $data : null;
	}

	/* --------------------------------------------------- data for the check */

	/** Everything the check needs, as plain data. */
	public static function data( array $s ): array {
		$mode  = Config::mode();
		$modes = Config::rule_modes();
		$rules = [];
		foreach ( Rules::load( 'firewall/requests' ) as $id => $r ) {
			$own = (string) ( $modes[ $id ] ?? $mode );
			if ( 'off' !== $own ) {
				$rules[] = array_filter( [
					'id'       => $id,
					'title'    => $r['title'],
					'category' => $r['category'],
					'severity' => $r['severity'],
					'score'    => (int) $r['score'],
					'scores'   => $r['scores'] ?? null,
					'targets'  => $r['targets'],
					'name'     => isset( $r['name'] ) ? Rules::regex( $r['name'], 'i' ) : null,
					'regex'    => $r['regex'] ?? null,
					'raw'      => ! empty( $r['raw'] ) ? 1 : null,
					'mode'     => $own,
					'strict'   => isset( $modes[ $id ] ) ? 1 : null, // The owner chose what this rule does.
				], static fn( $v ) => null !== $v );
			}
		}
		$bans = [];
		foreach ( Bans::active( 2000 ) as $b ) {
			$bans[ $b['ip'] ] = $b['until'];
		}
		$owners = [];
		foreach ( (array) get_option( 'alastor_owner_ips', [] ) as $ip => $at ) {
			if ( Recovery::protects_ip( (string) $ip ) ) {
				$owners[ $ip ] = (int) $at + 12 * HOUR_IN_SECONDS;
			}
		}
		$title = __( 'This request was blocked', 'alastor' );
		$text  = __( 'The security rules of this site refused it. If you did nothing unusual, tell the owner of the site this reference number.', 'alastor' );
		$head  = (string) Settings::get( 'general.proxy_header', 'X-Forwarded-For' );
		return [
			'format'       => 1,
			'root'         => self::root(),
			'code'         => ltrim( substr( str_replace( '\\', '/', __DIR__ ), strlen( self::root() ) ), '/' ) . '/EarlyCheck.php',
			'sha256'       => (string) hash_file( 'sha256', __DIR__ . '/EarlyCheck.php' ),
			'until'        => 'trial' === $s['state'] ? (int) $s['until'] : 0, // The check ends by itself, even if WordPress never runs again.
			'token'        => $s['token'],
			'mode'         => $mode,
			'home'         => rtrim( (string) wp_parse_url( (string) get_option( 'home' ), PHP_URL_PATH ), '/' ),
			'content'      => dirname( $s['dir'] ),
			'config'       => (string) Paths::config(),
			'proxies'      => array_values( array_filter( (array) Settings::get( 'general.trusted_proxies', [] ), [ Ip::class, 'valid_range' ] ) ),
			'proxy_header' => 'HTTP_' . strtoupper( strtr( in_array( $head, Ip::HEADERS, true ) ? $head : 'X-Forwarded-For', '-', '_' ) ),
			'lists'        => (array) get_option( 'alastor_fw_index', [] ),
			'bans'         => $bans,
			'owners'       => $owners,
			'sessions'     => self::sessions(),
			'cookies'      => array_values( array_filter( array_map( static fn( $name ) => defined( $name ) ? (string) constant( $name ) : '', [ 'LOGGED_IN_COOKIE', 'AUTH_COOKIE', 'SECURE_AUTH_COOKIE' ] ) ) ),
			'exceptions'   => array_map( static fn( $e ) => [ $e['rule_id'], $e['path'], $e['field'], (int) $e['expires_at'] ], array_values( array_filter( Exceptions::all(), [ Config::class, 'alive' ] ) ) ),
			'texts'        => [
				'list'    => __( 'Address on your block list', 'alastor' ),
				'ban'     => __( 'Banned address', 'alastor' ),
				'part'    => __( 'Too large to check completely', 'alastor' ),
				'message' => "$title. $text",
				'page'    => Guard::html( $title, $text, '{ref}' ),
			],
			'rules'        => $rules,
		];
	}

	/**
	 * Who is signed in and may write posts: a fingerprint of each sign-in and its end, as WordPress itself keeps it. A
	 * file that is opened directly cannot ask WordPress, and the name of a cookie alone proves nothing.
	 *
	 * @return array<string,int>|null Null when this site keeps its sign-ins somewhere else.
	 */
	private static function sessions(): ?array {
		if ( 'WP_User_Meta_Session_Tokens' !== apply_filters( 'session_token_manager', 'WP_User_Meta_Session_Tokens' ) ) { // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- A filter of WordPress itself.
			return null;
		}
		$out = [];
		foreach ( get_users( [ 'capability' => 'edit_posts', 'meta_key' => 'session_tokens', 'number' => 500, 'fields' => 'ID', 'count_total' => false ] ) as $id ) { // phpcs:ignore WordPress.DB.SlowDBQuery
			foreach ( (array) get_user_meta( (int) $id, 'session_tokens', true ) as $hash => $one ) {
				$until = (int) ( is_array( $one ) ? ( $one['expiration'] ?? 0 ) : $one );
				if ( $until > time() && preg_match( '/^[0-9a-f]{64}$/', (string) $hash ) ) {
					$out[ $hash ] = $until;
				}
			}
		}
		return $out;
	}

	/** Writes the data when it changed. When that fails, the old data is taken away: no check is better than one with old bans. */
	public static function sync(): bool {
		self::$dirty = false;
		$s           = self::saved();
		if ( ! in_array( $s['state'], [ 'trial', 'on' ], true ) || $s['root'] !== self::root() || is_file( self::dir( $s ) . '/stopped.php' ) ) {
			return false;
		}
		if ( ! is_file( __DIR__ . '/EarlyCheck.php' ) ) {
			return false; // ALASTOR is being deleted or replaced right now.
		}
		$dir  = self::dir( $s );
		$file = "$dir/data.php";
		if ( ! is_file( "$dir/.htaccess" ) && ! ( wp_mkdir_p( $dir ) && self::put( "$dir/index.php", self::EMPTY ) && self::put( "$dir/.htaccess", self::DENY ) ) ) {
			return false;
		}
		$json = json_encode( self::data( $s ), JSON_HEX_TAG | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE );
		$text = EarlyCheck::LINE . "\n" . $json;
		$ok   = is_string( $json ) && ( self::read( $file ) === $text ? touch( $file ) : self::put( $file, $text ) );
		if ( ! $ok ) {
			@unlink( $file ) || @touch( $file, 1 ); // phpcs:ignore
		}
		foreach ( glob( "$dir/found-*.php" ) ?: [] as $old ) {
			if ( (int) @filemtime( $old ) < time() - HOUR_IN_SECONDS ) { // phpcs:ignore
				@unlink( $old ); // phpcs:ignore -- PHP was stopped while it moved these entries. They hold addresses.
			}
		}
		if ( ! self::still( $s ) ) {
			self::clean_folders( basename( $s['dir'] ) ); // Switched off while this request was writing.
			return false;
		}
		$code = self::code();
		if ( $ok && ( $s['code'] ?? '' ) !== $code ) {
			// After an update of ALASTOR. If the new start file cannot be written now, the old one goes on working.
			$path = self::root() . '/' . self::FILE;
			$text = self::start_text( $s );
			if ( self::is_mine( $path ) && self::read( $path ) !== $text && self::put( $path, $text ) ) {
				$s['file'] = hash( 'sha256', $text );
			}
			self::save( [ 'code' => $code ] + $s );
		}
		return $ok;
	}

	/** Changes with the version of ALASTOR and with the file of the check. */
	private static function code(): string {
		return ALASTOR_VERSION . '|' . (int) @filemtime( __DIR__ . '/EarlyCheck.php' ); // phpcs:ignore
	}

	/* ------------------------------------------------------- every request */

	public static function hooks(): void {
		add_action( self::HOOK, [ self::class, 'tend' ] );
		add_action( 'admin_init', [ self::class, 'leftover' ] );
		$s = self::saved();
		if ( 'off' === $s['state'] ) {
			return;
		}
		$mark = static function ( $name = '' ): void {
			self::$dirty = self::$dirty || in_array( $name, self::WATCHED, true );
		};
		add_action( 'updated_option', $mark );
		add_action( 'added_option', $mark );
		add_action( 'deleted_option', $mark );
		$sign = static function ( $id, $user, $key ): void {
			self::$dirty = self::$dirty || ( 'session_tokens' === $key && user_can( (int) $user, 'edit_posts' ) );
		};
		foreach ( [ 'added_user_meta', 'updated_user_meta', 'deleted_user_meta' ] as $hook ) {
			add_action( $hook, $sign, 10, 3 );
		}
		foreach ( [ 'alastor_ip_banned', 'alastor_ip_unbanned', 'alastor_unlock' ] as $hook ) {
			add_action( $hook, static function (): void {
				self::$dirty = true;
			} );
		}
		add_action( 'init', [ self::class, 'tend' ], 30 );
		add_action( 'shutdown', static function (): void {
			self::$dirty && Plugin::guard( 'early start', [ self::class, 'sync' ], false );
		}, 998 );
	}

	/** Ends a trial that nobody confirmed, keeps the data fresh and fetches what was found. Cheap: a few looks at files. */
	public static function tend(): void {
		$s = self::saved();
		if ( 'off' === $s['state'] || self::busy() ) {
			return;
		}
		if ( ( $s['root'] ?? '' ) !== self::root() ) {
			self::stop( 'moved' ); // The site was moved or this is a copy. Only files of this folder are touched.
			return;
		}
		$keeps = 'value' !== $s['method'] && ( 'fpm-fcgi' === PHP_SAPI || isset( $_SERVER['FCGI_ROLE'] ) ) ? (int) ini_get( 'user_ini.cache_ttl' ) : 0;
		if ( $keeps > 0 && 'leaving' !== $s['state'] && empty( $s['ttl'] ) ) {
			// The host runs PHP in another way now and remembers the setting. The lines go, and the start file outlives that memory.
			self::save( [ 'ttl' => $keeps ] + $s );
			self::stop( 'server' );
			return;
		}
		if ( 'on' !== $s['state'] ) {
			if ( $s['until'] < time() ) {
				self::stop( 'leaving' === $s['state'] ? 'leaving' : 'trial_over' );
				return;
			}
			if ( 'leaving' === $s['state'] ) {
				return;
			}
		}
		$file = self::dir( $s ) . '/data.php';
		$at   = is_file( $file ) ? (int) filemtime( $file ) : 0;
		if ( $at < time() - HOUR_IN_SECONDS || ( $s['code'] ?? '' ) !== self::code() ) {
			self::$dirty = true;
		}
		if ( is_file( self::dir( $s ) . '/found.php' ) ) {
			add_action( 'shutdown', static fn() => Plugin::guard( 'early start', [ self::class, 'collect' ], 0 ), 997 );
		}
	}

	/** Lines or a start file that came back with an old copy of the site, or came along from another one. */
	public static function leftover(): void {
		if ( 'off' !== self::saved()['state'] || wp_doing_ajax() || self::busy() ) {
			return;
		}
		$look = static fn(): bool => self::has_lines() || self::is_leftover( self::root() . '/' . self::FILE ) || glob( WP_CONTENT_DIR . '/alastor-early-*', GLOB_ONLYDIR ) || glob( self::root() . '/alastor-try-*', GLOB_ONLYDIR );
		if ( $look() ) {
			self::stop( 'leftover' );
			if ( ! $look() ) { // Otherwise the server does not allow it, and every page of the dashboard would write an entry.
				Audit::log( 'firewall.start_leftover', self::FILE, 'success', [], 'notice' );
			}
		}
	}

	/**
	 * Moves what the check has put aside into the request list, and counts refused requests for the automatic bans.
	 *
	 * @param bool $all Also right now, before the folder is deleted.
	 * @return int Number of entries.
	 */
	public static function collect( bool $all = false ): int {
		global $wpdb;
		$s    = self::saved();
		$file = isset( $s['dir'] ) ? self::dir( $s ) . '/found.php' : '';
		$mine = dirname( $file ) . '/found-' . bin2hex( random_bytes( 4 ) ) . '.php';
		if ( '' === $file || ! is_file( $file ) || ! @rename( $file, $mine ) ) { // phpcs:ignore -- one request takes it, the others find nothing.
			return 0;
		}
		$n     = 0;
		$tries = [];
		foreach ( array_slice( explode( "\n", self::read( $mine ) ), 1 ) as $line ) {
			$r = '' === $line ? null : json_decode( $line, true );
			if ( ! is_array( $r ) || ! isset( $r['same'], $r['ref'], $r['matches'][0]['id'], $r['at'] ) || ! in_array( $r['action'] ?? '', Log::ACTIONS, true ) || ! preg_match( '/^[0-9a-f]{32}$/', (string) $r['same'] ) ) {
				continue;
			}
			$top  = $r['matches'][0];
			$rows = array_map( static fn( $m ) => array_intersect_key( $m, array_flip( [ 'id', 'title', 'category', 'severity', 'score', 'where', 'field', 'value', 'mode' ] ) ), $r['matches'] );
			$at   = min( time(), (int) $r['at'] );
			$wpdb->query( $wpdb->prepare( // phpcs:ignore
				'INSERT INTO ' . Db::table( 'fw_events' ) . ' (same, ref, created_at, last_at, action, category, rule_id, title, score, matches, ip, method, path, agent, user_id, partial, hits) VALUES (%s, %s, %d, %d, %s, %s, %s, %s, %d, %s, %s, %s, %s, %s, 0, %d, 1) ON DUPLICATE KEY UPDATE hits = hits + 1, last_at = VALUES(last_at)', // phpcs:ignore
				$r['same'], substr( (string) $r['ref'], 0, 20 ), $at, $at, $r['action'], Db::text( (string) $top['category'], 20 ), Db::text( (string) $top['id'], 60 ), Db::text( (string) $top['title'], 200 ), min( 65000, (int) $r['score'] ), Db::encode( $rows ),
				Ip::normalize( (string) $r['ip'] ), Db::text( (string) $r['method'], 20 ), Db::text( (string) $r['path'], 500 ), Db::text( sanitize_text_field( (string) $r['agent'] ), 300 ), empty( $r['partial'] ) ? 0 : 1
			) );
			++$n;
			$ip = Ip::normalize( (string) $r['ip'] );
			if ( 'blocked' === $r['action'] && ! in_array( $top['id'], [ 'AL-FW-LIST', 'AL-FW-BAN' ], true ) && Config::get( 'bans' ) && Ip::is_public( $ip ) && $at > time() - 10 * MINUTE_IN_SECONDS && ! Bots::claimed( (string) $r['agent'] ) ) {
				$tries[ $ip ] = ( $tries[ $ip ] ?? 0 ) + 1;
				if ( $tries[ $ip ] <= 100 && Bans::hit( 'strike', $ip, 10 * MINUTE_IN_SECONDS ) === (int) Config::get( 'ban_after' ) ) {
					Bans::add( $ip, (string) $top['title'], (int) Config::get( 'ban_minutes' ) * MINUTE_IN_SECONDS, (string) $top['id'] );
				}
			}
		}
		@unlink( $mine ); // phpcs:ignore
		return $n;
	}
}
