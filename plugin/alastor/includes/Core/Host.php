<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

defined( 'ABSPATH' ) || exit;

/**
 * The hosting company: whether it manages this site, which files are its own,
 * and which jobs it already does.
 *
 * Names and constants only choose careful settings. Whether a file belongs to
 * the host is decided by what the code on this site cannot fake: the file has
 * another owner than PHP, and PHP can write neither the file nor its folders.
 */
final class Host {

	/** Set once, when the careful first settings were chosen. */
	private const PROFILE = 'alastor_host_profile';

	/** First folders that hold many different things, so sharing one of them proves nothing. */
	private const SHARED = [ 'usr', 'var', 'home', 'srv', 'opt', 'tmp', 'mnt', 'data', 'www', 'users', 'root', 'media', 'run', 'etc', 'private', 'volumes', 'app' ];

	/** Test seam: callable( string $path ): ?array{real:string,owner:?int,writable:bool,links?:int}. Null means the real disk. */
	public static ?\Closure $look = null;
	/** Test seam: number of the user PHP runs as. */
	public static ?int $me = null;

	/**
	 * Each sign was read in the documentation or in published code of the company itself, last on 2026-12-29:
	 * WordPress.com, WP Cloud and WordPress VIP in Jetpack (class Host), Pressable in its cache plugin, WP Engine and
	 * Pantheon in their support pages, Kinsta in its must-use plugin. A sign from memory or hearsay does not belong here.
	 *
	 * @return array{id:string,name:string}|null Null on a server that looks like any other.
	 */
	public static function managed(): ?array {
		$on    = static fn( string $c ): bool => defined( $c ) && (bool) constant( $c );
		$found = match ( true ) {
			$on( 'IS_WPCOM' ), $on( 'ATOMIC_SITE_ID' ) && $on( 'ATOMIC_CLIENT_ID' ) && $on( 'WPCOMSH__PLUGIN_FILE' ) => [ 'id' => 'wpcom', 'name' => 'WordPress.com' ],
			$on( 'WPCOM_IS_VIP_ENV' )                            => [ 'id' => 'vip', 'name' => 'WordPress VIP' ],
			$on( 'IS_PRESSABLE' )                                => [ 'id' => 'pressable', 'name' => 'Pressable' ],
			$on( 'ATOMIC_SITE_ID' ) && $on( 'ATOMIC_CLIENT_ID' ) => [ 'id' => 'atomic', 'name' => 'WP Cloud' ],
			function_exists( 'is_wpe' ) && is_wpe()              => [ 'id' => 'wpengine', 'name' => 'WP Engine' ],
			$on( 'KINSTAMU_VERSION' )                            => [ 'id' => 'kinsta', 'name' => 'Kinsta' ],
			'' !== (string) ( $_ENV['PANTHEON_ENVIRONMENT'] ?? getenv( 'PANTHEON_ENVIRONMENT' ) ) => [ 'id' => 'pantheon', 'name' => 'Pantheon' ], // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			self::shared_core()                                  => [ 'id' => 'other', 'name' => __( 'a managed host', 'alastor' ) ],
			default                                              => null,
		};
		/** Lets a host, or an owner on a host that is not recognised, say so: an array with id and name, or null. */
		$found = apply_filters( 'alastor_host', $found );
		return is_array( $found ) && is_string( $found['id'] ?? null ) && is_string( $found['name'] ?? null ) ? $found : null;
	}

	public static function is( string $id ): bool {
		return $id === ( self::managed()['id'] ?? '' );
	}

	/** True when PHP cannot write into the WordPress folder. Updates of WordPress and a restore are then not possible from here. */
	public static function core_is_read_only(): bool {
		$no = false;
		foreach ( [ ABSPATH, ABSPATH . WPINC ] as $dir ) {
			$here = self::look( $dir );
			$no   = $no || ( $here && ! $here['writable'] );
		}
		return (bool) apply_filters( 'alastor_core_read_only', $no );
	}

	/** Does the server obey .htaccess? Only Apache and LiteSpeed do. */
	public static function reads_htaccess(): bool {
		$yes = ! class_exists( \Alastor\Hardening\Htaccess::class ) || \Alastor\Hardening\Htaccess::supported()
			// On the command line, before the first test of the site, the server is not known. Then only a managed host counts as a no.
			|| ( empty( $_SERVER['SERVER_SOFTWARE'] ) && empty( get_option( \Alastor\Hardening\Checks::PROBES, [] )['data']['headers']['server'] ) && ! self::managed() );
		return (bool) apply_filters( 'alastor_reads_htaccess', $yes );
	}

	/**
	 * True for a file that the host put there and that nothing on this site can change. A link counts only when it
	 * leads into the same closed folder WordPress itself comes from. When in doubt the answer is no.
	 */
	public static function owns( string $path ): bool {
		$me      = self::me();
		$file    = self::look( $path );
		$core    = self::look( ABSPATH . 'wp-load.php' );
		$content = self::look( WP_CONTENT_DIR );
		$site    = self::look( dirname( WP_CONTENT_DIR ) );
		if ( ! $me || ! $file || ! $core || ! $content || ! $site || ! self::foreign( $file, $me ) ) {
			return false; // PHP as root (0) could have written anything.
		}
		$tree = self::tree( $core['real'], $site['real'] );
		if ( '' !== $tree && self::inside( $file['real'], $tree ) ) {
			// A link called x.php to a log or another text file: visitors can write code into a log. And whoever owns the
			// content too is the customer with an own folder for WordPress, not the host.
			return self::ending( $path ) === self::ending( $file['real'] ) && $file['owner'] !== $content['owner']
				&& in_array( $file['owner'], [ 0, $core['owner'] ], true ) && self::closed( dirname( $file['real'] ), dirname( $tree ), $me );
		}
		// A normal file between the files of the site, put there by the system itself. The owner of the other files can be
		// the customer, whose FTP password may be stolen. Its folder must be closed too: who can write there can give a log
		// of the server the name x.php. And it must lie where it seems to lie, so no link to such a log.
		$dir = self::look( dirname( $file['real'] ) );
		return null !== self::managed()
			&& self::in_place( $path, $file['real'], $content['real'], $site['real'] )
			&& 0 === $file['owner'] && 0 === $core['owner'] && 0 !== $content['owner']
			&& $dir && self::foreign( $dir, $me )
			&& ( $file['links'] ?? 1 ) < 2;
	}

	/** The same question for a file outside the site that PHP loads before every request because of a server setting. */
	public static function owns_outside( string $path ): bool {
		$me      = self::me();
		$file    = self::look( $path );
		$content = self::look( WP_CONTENT_DIR );
		$site    = self::look( dirname( WP_CONTENT_DIR ) );
		return $me && $file && $content && $site && null !== self::managed()
			&& 'php' === self::ending( $file['real'] ) // PHP would also run code that visitors wrote into a log of the server.
			&& self::foreign( $file, $me )
			&& $file['owner'] !== $content['owner']
			&& ! self::inside( $file['real'], $site['real'] ) && ! self::inside( $file['real'], $content['real'] )
			&& self::closed( dirname( $file['real'] ), '', $me );
	}

	/** Text for a file of the host, wherever one is listed. */
	public static function note(): string {
		return __( 'Managed by your host. This site cannot change the file, so ALASTOR lists it and leaves it alone. Ask your host if something about it looks wrong.', 'alastor' );
	}

	/** WordPress comes from a closed folder outside the site, as on hosts where many sites share one copy. */
	private static function shared_core(): bool {
		$me   = self::me();
		$core = self::look( ABSPATH . 'wp-load.php' );
		$site = self::look( dirname( WP_CONTENT_DIR ) );
		$own  = self::look( WP_CONTENT_DIR );
		$tree = $me && $core && $site && $own ? self::tree( $core['real'], $site['real'] ) : '';
		return '' !== $tree && self::foreign( $core, $me ) && $core['owner'] !== $own['owner'] && self::closed( dirname( $core['real'] ), dirname( $tree ), $me );
	}

	/** The closed folder of the host that WordPress comes from, or '' when WordPress lies in the site itself. */
	private static function tree( string $core, string $site ): string {
		$dir = dirname( $core );
		if ( self::inside( $dir, $site ) || self::inside( $site, $dir ) ) {
			return '';
		}
		$parts = explode( '/', ltrim( $dir, '/' ) );
		$top   = '/' . $parts[0];
		return count( $parts ) > 1 && str_starts_with( $dir, '/' ) && ! in_array( strtolower( $parts[0] ), self::SHARED, true ) && ! self::inside( $site, $top ) ? $top : $dir;
	}

	/** True when PHP can write neither this folder nor one above it, up to and including $last ('' or '/': all). */
	private static function closed( string $dir, string $last, int $me ): bool {
		for ( $i = 0; $i < 60; $i++ ) {
			$d = self::look( $dir );
			if ( ! $d || ! self::foreign( $d, $me ) ) {
				return false;
			}
			$up = dirname( $dir );
			if ( $dir === $last || $up === $dir ) {
				return true;
			}
			$dir = $up;
		}
		return false;
	}

	private static function foreign( array $f, int $me ): bool {
		return ! $f['writable'] && null !== $f['owner'] && $f['owner'] !== $me;
	}

	private static function ending( string $path ): string {
		return strtolower( pathinfo( $path, PATHINFO_EXTENSION ) );
	}

	/** True when a path of the site leads to the file with the same place in it, and not through a link to another one. */
	private static function in_place( string $path, string $real, string $content, string $site ): bool {
		$path = str_replace( '\\', '/', $path );
		foreach ( [ [ WP_CONTENT_DIR, $content ], [ dirname( WP_CONTENT_DIR ), $site ] ] as [ $dir, $to ] ) {
			$dir = rtrim( str_replace( '\\', '/', $dir ), '/' ) . '/';
			if ( str_starts_with( $path, $dir ) ) {
				return rtrim( $to, '/' ) . '/' . substr( $path, strlen( $dir ) ) === $real;
			}
		}
		return $path === $real && self::inside( $real, $site );
	}

	private static function inside( string $path, string $dir ): bool {
		return $path === $dir || str_starts_with( $path, rtrim( $dir, '/' ) . '/' );
	}

	private static function look( string $path ): ?array {
		if ( self::$look ) {
			return ( self::$look )( $path );
		}
		$real = @realpath( $path ); // phpcs:ignore -- open_basedir.
		if ( false === $real ) {
			return null;
		}
		$stat = @stat( $real ); // phpcs:ignore
		return [
			'real'     => '\\' === DIRECTORY_SEPARATOR ? str_replace( '\\', '/', $real ) : $real,
			'owner'    => $stat && '\\' !== DIRECTORY_SEPARATOR ? (int) $stat['uid'] : null, // Windows has no such numbers.
			'writable' => is_writable( $real ),
			'links'    => is_dir( $real ) ? 1 : (int) ( $stat['nlink'] ?? 1 ),
		];
	}

	/** Number of the user PHP runs as; 0 when it is not known. */
	private static function me(): int {
		if ( null !== self::$me ) {
			return self::$me;
		}
		static $id = null;
		if ( null === $id ) {
			$id = 0;
			if ( function_exists( 'posix_geteuid' ) ) {
				$id = (int) posix_geteuid();
			} elseif ( '\\' !== DIRECTORY_SEPARATOR && ( $f = @tmpfile() ) ) { // phpcs:ignore -- a new file belongs to whoever makes it.
				$id = (int) ( fstat( $f )['uid'] ?? 0 );
				fclose( $f );
			}
		}
		return $id;
	}

	/** Tells page caches not to keep the answer to this request. */
	public static function no_cache(): void {
		defined( 'DONOTCACHEPAGE' ) || define( 'DONOTCACHEPAGE', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- The name that cache plugins look for.
		if ( function_exists( 'batcache_cancel' ) ) {
			batcache_cancel();
		}
	}

	/** True when a page cache in front of PHP is known to be at work. */
	public static function page_cache(): bool {
		return function_exists( 'batcache_cancel' ) || ( defined( 'WP_CACHE' ) && WP_CACHE );
	}

	/** Lets pages from the cache be named for what they are. */
	public static function cache_note(): string {
		return self::page_cache() ? __( 'This site has a page cache. A page that comes from the cache is sent before WordPress starts, so firewall rules, bans and country rules do not see that visit.', 'alastor' ) : '';
	}

	/** What the host does already, and what ALASTOR leaves out here because of it. */
	public static function facts(): array {
		$host = self::managed();
		$core = self::core_is_read_only();
		$jobs = [];
		if ( 'wpcom' === ( $host['id'] ?? '' ) ) { // Each line is stated in the public documentation of WordPress.com.
			$jobs = [
				[ 'job' => __( 'Firewall in front of the site', 'alastor' ), 'text' => __( 'WordPress.com filters attacks and floods of traffic before they reach your site. The firewall of ALASTOR is a second look at what gets through.', 'alastor' ) ],
				[ 'job' => __( 'Malware scan', 'alastor' ), 'text' => __( 'On plans with scanning, WordPress.com checks plugins, themes and uploads daily. A scan by ALASTOR once a week is enough.', 'alastor' ) ],
				[ 'job' => __( 'Backups', 'alastor' ), 'text' => __( 'On plans with backups, WordPress.com makes them and can put them back. Check in its dashboard that yours has them.', 'alastor' ) ],
				[ 'job' => __( 'HTTPS', 'alastor' ), 'text' => __( 'WordPress.com provides the certificate and sends visitors to HTTPS.', 'alastor' ) ],
				[ 'job' => __( 'Updates of WordPress', 'alastor' ), 'text' => __( 'WordPress.com installs them. The files of WordPress cannot be changed from your site.', 'alastor' ) ],
				[ 'job' => __( 'Two-step login', 'alastor' ), 'text' => __( 'WordPress.com can ask for it when people sign in with their WordPress.com account. The password of an account on this site still works without it, unless the normal login form is switched off.', 'alastor' ) ],
			];
		} elseif ( $core ) {
			$jobs[] = [ 'job' => __( 'Updates of WordPress', 'alastor' ), 'text' => __( 'PHP cannot write into the WordPress folder, so updates of WordPress come from your host or whoever runs the server.', 'alastor' ) ];
		}
		$left = [];
		if ( $core ) {
			$left[] = [ 'job' => __( 'Backups', 'alastor' ), 'text' => self::no_backup() ];
		}
		if ( ! self::reads_htaccess() ) {
			$left[] = [ 'job' => __( 'Rules in .htaccess', 'alastor' ), 'text' => __( 'This server ignores such files, so ALASTOR writes none and places no decoy file.', 'alastor' ) ];
		}
		if ( self::keeps_login_address() ) {
			$left[] = [ 'job' => __( 'Own login address', 'alastor' ), 'text' => self::no_slug() ];
		}
		if ( Jetpack::connected() ) {
			$left[] = [ 'job' => __( 'Closing XML-RPC', 'alastor' ), 'text' => Jetpack::needs_xmlrpc() ];
		}
		return [
			'host'    => $host,
			'jobs'    => $jobs,
			'left'    => $left,
			'cache'   => self::cache_note(),
			'profile' => get_option( self::PROFILE, null ) ?: null,
		];
	}

	public static function no_backup(): string {
		return __( 'ALASTOR makes no backups here: PHP cannot write into the WordPress folder, so a restore would stop halfway. Use the backups of your host.', 'alastor' );
	}

	/** The sign-in of WordPress.com needs the normal address of the login page. */
	public static function keeps_login_address(): bool {
		return in_array( self::managed()['id'] ?? '', [ 'wpcom', 'vip', 'pressable', 'atomic' ], true );
	}

	public static function no_slug(): string {
		return __( 'The sign-in of your host uses the normal login page, so its address stays as it is.', 'alastor' );
	}

	/** Settings for the first days on a managed host. Everything else keeps its default. */
	public static function profile(): array {
		return [
			// Watching only: no request is refused until the owner has looked at the list.
			'firewall'  => [ 'mode' => 'monitor', 'bans' => false, 'rate_per_minute' => 0, 'xmlrpc' => 'allow', 'rest' => 'open', 'hide_users' => false, 'crawlers' => 'off', 'decoy_robots' => false ],
			'login'     => [ 'slug' => '' ],
			'backup'    => [ 'schedule' => 'off', 'before_update' => 'off' ],
			'scanner'   => [ 'schedule' => 'weekly', 'schedule_mode' => 'quick' ],
			'geo'       => [ 'mode' => 'off' ],
			'spam'      => [ 'mode' => 'watch' ],
			'tripwires' => [ 'file_on' => false, 'names_ban' => false, 'file_ban' => false, 'setting_ban' => false ],
		];
	}

	/** On the first activation only: a site that already has settings keeps them. */
	public static function first_profile(): void {
		$host = self::managed();
		if ( ! $host || get_option( self::PROFILE ) || get_option( Settings::OPTION ) ) {
			return;
		}
		$set = [];
		foreach ( self::profile() as $section => $values ) {
			$values = array_filter( $values, static fn( $v, $k ) => array_key_exists( $k, Settings::defaults( $section ) ) && Settings::defaults( $section )[ $k ] !== $v, ARRAY_FILTER_USE_BOTH );
			if ( $values ) {
				Plugin::guard( 'host profile', static function () use ( $section, $values, &$set ): void {
					Settings::update( $section, $values );
					$set[ $section ] = $values;
				}, null );
			}
		}
		update_option( self::PROFILE, [ 'id' => $host['id'], 'name' => $host['name'], 'at' => time(), 'set' => $set ], false );
		Audit::log( 'settings.host_profile', $host['name'], 'success', [ 'changed' => $set ], 'notice' );
	}
}
