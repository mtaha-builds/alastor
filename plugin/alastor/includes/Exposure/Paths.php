<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Exposure;

use Alastor\Core\Paths as Files;
use Alastor\Hardening\Probe;

defined( 'ABSPATH' ) || exit;

/**
 * Files that should not open in a browser. Only this site is asked. A file
 * counts as open when the answer has the expected form or equals the file on
 * the disk, so a friendly "not found" page is not mistaken for one.
 */
final class Paths {

	/** path => [ kind, pattern the first bytes must have, severity ]. */
	private static function known(): array {
		$sql  = '~(?:CREATE TABLE|INSERT INTO|DROP TABLE|-- (?:MySQL|MariaDB|phpMyAdmin|Dump))~i';
		$zip  = '~^(?:PK\x03\x04|\x1f\x8b|Rar!|7z\xBC\xAF)~';
		$conf = '~DB_(?:NAME|PASSWORD|USER)~';
		$out  = [
			'.env'                          => [ 'config', '~^\s*(?:#.*\s+)*[A-Z][A-Z0-9_]*\s*=~', 'high' ],
			'.git/HEAD'                     => [ 'code', '~^(?:ref: refs/|[a-f0-9]{40}\s*$)~', 'high' ],
			'.git/config'                   => [ 'code', '~\[core\]~', 'high' ],
			'.svn/entries'                  => [ 'code', '~^\d+\s*$~m', 'medium' ],
			'.htpasswd'                     => [ 'config', '~^[^:\s<]+:[$\w./{]+~', 'high' ],
			'.user.ini'                     => [ 'config', '~^\s*(?:;.*\s+)*[\w.]+\s*=~', 'low' ],
			'.vscode/sftp.json'             => [ 'config', '~"(?:host|password|username)"~', 'high' ],
			'sftp-config.json'              => [ 'config', '~"(?:host|password|user)"~', 'high' ],
			'wp-content/debug.log'          => [ 'log', '~^\[\d\d-\w{3}-\d{4}~', 'medium' ],
			'error_log'                     => [ 'log', '~^\[\d\d-\w{3}-\d{4}~', 'medium' ],
			'php_errorlog'                  => [ 'log', '~^\[\d\d-\w{3}-\d{4}~', 'medium' ],
			'installer-log.txt'             => [ 'log', '~install~i', 'medium' ],
			'readme.html'                   => [ 'version', '~WordPress~', 'info' ],
			'composer.lock'                 => [ 'version', '~"packages"~', 'low' ],
			'adminer.php'                   => [ 'tool', '~adminer~i', 'high' ],
			'phpmyadmin/'                   => [ 'tool', '~phpMyAdmin~', 'medium' ],
			'installer.php'                 => [ 'tool', '~(?:duplicator|installer)~i', 'high' ],
			'wp-admin/install.php?step=1'   => [ 'tool', '~name="(?:weblog_title|admin_password)"~', 'critical' ],
		];
		foreach ( [ 'phpinfo.php', 'info.php', 'php.php', 'test.php', 'i.php', 'pi.php' ] as $f ) {
			$out[ $f ] = [ 'phpinfo', '~<title>(?:PHP [\d.]+[^<]* - )?phpinfo\(\)~i', 'medium' ];
		}
		foreach ( [ 'bak', 'old', 'orig', 'save', 'txt', 'swp', 'dist' ] as $e ) {
			$out[ 'wp-config.php.' . $e ] = [ 'config', $conf, 'critical' ];
		}
		$out += [ 'wp-config.php~' => [ 'config', $conf, 'critical' ], 'wp-config.txt' => [ 'config', $conf, 'critical' ], 'wp-config.bak' => [ 'config', $conf, 'critical' ], '.wp-config.php.swp' => [ 'config', '~^b0VIM~', 'critical' ] ];
		$host = preg_replace( '/^www\./', '', (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		foreach ( array_unique( [ 'backup', 'dump', 'database', 'db', 'site', 'www', $host, strtok( $host, '.' ) ] ) as $n ) {
			$out[ $n . '.sql' ] = [ 'backup', $sql, 'critical' ];
			$out[ $n . '.zip' ] = [ 'backup', $zip, 'high' ];
		}
		$out['backup.tar.gz']  = [ 'backup', $zip, 'high' ];
		$out['backup.sql.gz']  = [ 'backup', $zip, 'critical' ];
		return $out;
	}

	/** Addresses to try: the known list, and files on the disk that look private. */
	public static function candidates(): array {
		$list = [];
		foreach ( self::known() as $path => $r ) {
			$list[] = [ $path, $r[0], $r[2], false ];
		}
		$known   = self::known();
		$uploads = Files::rel( (string) wp_upload_dir( null, false )['basedir'] );
		foreach ( [ '', 'wp-content', $uploads, 'wp-admin' ] as $dir ) {
			$full = Files::safe( '' === $dir ? Files::root() : Files::abs( $dir ) );
			foreach ( $full ? (array) @scandir( $full ) : [] as $name ) { // phpcs:ignore
				$name = (string) $name;
				$rel  = ltrim( $dir . '/' . $name, '/' );
				if ( isset( $known[ $rel ] ) || count( $list ) > 160 || ! preg_match( '/(?:\.(?:sql|sql\.gz|zip|tar|tgz|tar\.gz|rar|7z|bak|old|orig|save|swp|log|env|pem|key|ppk|sqlite|mdb)|~)$|^\.env\./i', $name ) || ! is_file( $full . '/' . $name ) ) {
					continue;
				}
				$ext    = strtolower( pathinfo( $name, PATHINFO_EXTENSION ) );
				$kind   = in_array( $ext, [ 'log' ], true ) ? 'log' : ( in_array( $ext, [ 'pem', 'key', 'ppk', 'env' ], true ) ? 'config' : 'backup' );
				$list[] = [ $rel, $kind, str_contains( strtolower( $name ), '.sql' ) || 'config' === $kind ? 'high' : 'medium', true ];
			}
		}
		foreach ( [ 'wp-content/backups/', 'wp-content/backup-db/', 'wp-content/updraft/', 'wp-content/ai1wm-backups/', 'wp-content/upgrade/', 'wp-content/' . basename( (string) wp_upload_dir( null, false )['basedir'] ) . '/' ] as $dir ) {
			if ( is_dir( Files::abs( rtrim( $dir, '/' ) ) ) ) {
				$list[] = [ $dir, 'listing', 'medium', true ];
			}
		}
		return $list;
	}

	/** What a path that surely does not exist looks like on this site. */
	public static function nothing(): array {
		$r = Probe::get( site_url( 'alastor-' . bin2hex( random_bytes( 6 ) ) . '.txt' ), [ 'max' => 4096 ] );
		return [ 'status' => $r['status'], 'error' => $r['error'] ];
	}

	private const ASK = [ 'max' => 4096, 'headers' => [ 'Range' => 'bytes=0-4095', 'Accept-Encoding' => 'identity' ] ];

	/** Tests several candidates at the same time. */
	public static function test_many( array $list ): array {
		$got = Probe::many( array_map( static fn( $c ) => self::url( $c[0] ), $list ), self::ASK );
		return array_map( static fn( $k ) => self::test( $list[ $k ], $got[ $k ] ), array_keys( $list ) );
	}

	/** @return array{path:string,url:string,kind:string,severity:string,state:string,status:int,on_disk:bool,size:?int,why:string} */
	public static function test( array $c, ?array $answer = null ): array {
		[ $path, $kind, $severity, $found ] = $c;
		$url  = self::url( $path );
		$disk = str_contains( $path, '?' ) ? '' : Files::abs( rtrim( $path, '/' ) );
		$here = '' !== $disk && file_exists( $disk );
		$r    = $answer ?? Probe::get( $url, self::ASK );
		$out  = [ 'path' => $path, 'url' => $url, 'kind' => $kind, 'severity' => $severity, 'state' => 'closed', 'status' => $r['status'], 'on_disk' => $here, 'size' => $here && is_file( $disk ) ? (int) filesize( $disk ) : null, 'why' => '' ];
		if ( 0 === $r['status'] ) {
			$out['state'] = 'unknown';
			$out['why']   = 'no_answer';
			return $out;
		}
		if ( ! in_array( $r['status'], [ 200, 206 ], true ) || '' === $r['body'] ) {
			return $out;
		}
		if ( 'listing' === $kind ) {
			$out['state'] = preg_match( '~<title>\s*Index of|Directory listing|Parent Directory~i', $r['body'] ) ? 'open' : 'closed';
			$out['why']   = 'listing';
			return $out;
		}
		$pattern = self::known()[ $path ][1] ?? '';
		$same    = $here && is_file( $disk ) && ! str_ends_with( $path, '.php' ) && self::head( $disk, strlen( $r['body'] ) ) === $r['body'];
		if ( $same || ( '' !== $pattern && preg_match( $pattern, $r['body'] ) ) ) {
			$out['state'] = 'open';
			$out['why']   = $same ? 'same' : 'form';
		}
		return $out;
	}

	public static function url( string $path ): string {
		return str_starts_with( $path, 'wp-content/' ) ? content_url( substr( $path, 11 ) ) : site_url( $path );
	}

	private static function head( string $file, int $bytes ): string {
		return (string) @file_get_contents( $file, false, null, 0, max( 1, min( 4096, $bytes ) ) ); // phpcs:ignore
	}
}
