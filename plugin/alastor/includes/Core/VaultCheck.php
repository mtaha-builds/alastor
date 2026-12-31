<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Hardening\Probe;

defined( 'ABSPATH' ) || exit;

/**
 * Asks the site itself, over HTTP, whether a file in the vault can be opened
 * from outside. A rule file in the folder proves nothing: some servers ignore it.
 */
final class VaultCheck {

	private const OPTION = 'alastor_vault_check';

	/** Test seam: callable( string $url ): array{status:int,body:string}. */
	public static ?\Closure $fetch = null;

	/** @return array{result:string,at:int} Result: outside, closed, open, unknown, or '' before the first test. */
	public static function last(): array {
		$s = get_option( self::OPTION, [] );
		return ( is_array( $s ) ? $s : [] ) + [ 'result' => '', 'at' => 0 ];
	}

	/** True when a backup without encryption would lie where only a rule the server ignores protects it. */
	public static function needs_encryption(): bool {
		return ! Vault::is_outside_web_root() && ( ! Host::reads_htaccess() || 'open' === self::last()['result'] );
	}

	/** Makes the test, keeps the result, and raises or closes the finding. */
	public static function run(): string {
		$result = self::test();
		// A test without an answer does not take back that the folder was found open.
		$keep = 'unknown' === $result && 'open' === self::last()['result'] ? 'open' : $result;
		update_option( self::OPTION, [ 'result' => $keep, 'at' => time() ], false );
		$found = [ 'module' => 'backup', 'type' => 'vault_open', 'status' => 'open', 'per_page' => 5 ];
		if ( 'open' === $result ) {
			$plain = self::plain_backups();
			Findings::upsert( [
				'module'         => 'backup',
				'type'           => 'vault_open',
				'rule_id'        => 'backup.vault_open',
				'rule_version'   => '1',
				'title'          => __( 'Files in the vault can be opened from the web', 'alastor' ),
				'severity'       => $plain ? 'high' : 'low',
				'confidence'     => 'confirmed',
				'method'         => 'configuration',
				'object_type'    => 'setting',
				'object'         => 'alastor_vault_dir',
				'reason'         => $plain
					? __( 'ALASTOR put a test file into the vault and could open it through its web address. Backups without encryption lie there too. Whoever learns the random name of the folder and of a backup can download it.', 'alastor' )
					: __( 'ALASTOR put a test file into the vault and could open it through its web address. The files in it are encrypted, so they stay unreadable, but the server does not protect the folder.', 'alastor' ),
				'evidence'       => [ 'plain_backups' => $plain ],
				'recommendation' => __( 'Set ALASTOR_VAULT_DIR in wp-config.php to a folder outside the web folder, or ask your host to refuse this folder. Until then keep encryption of backups on, and delete the backups made without it.', 'alastor' ),
				'limitation'     => __( 'The test goes from this server to its own address. A firewall in front of the site can answer other visitors differently.', 'alastor' ),
				'actions'        => [],
			] );
		} elseif ( 'unknown' !== $result ) {
			foreach ( Findings::query( $found )['items'] as $f ) {
				Findings::set_status( (int) $f['id'], 'resolved', __( 'The vault can no longer be opened from the web.', 'alastor' ) );
			}
		}
		return $result;
	}

	private static function test(): string {
		$dir = Vault::dir();
		if ( null === $dir ) {
			return 'unknown';
		}
		if ( Vault::is_outside_web_root() ) {
			return 'outside';
		}
		$url = self::url( $dir );
		if ( '' === $url ) {
			return 'unknown';
		}
		$name = bin2hex( random_bytes( 20 ) ) . '.alvault'; // Named like every file in the vault, so the same rules apply to it.
		$text = 'alastor-test-' . bin2hex( random_bytes( 16 ) );
		try {
			if ( strlen( $text ) !== @file_put_contents( "$dir/$name", $text ) ) { // phpcs:ignore
				return 'unknown';
			}
			$got = self::fetch( "$url/$name" );
		} finally {
			if ( is_file( "$dir/$name" ) ) {
				unlink( "$dir/$name" );
			}
		}
		$refused = in_array( (int) $got['status'], [ 401, 403, 404, 410 ], true );
		return match ( true ) {
			str_contains( (string) $got['body'], $text ) => 'open',
			// A firewall or a password for the whole site refuses every request of this server, which says nothing about the
			// folder. So a file that every visitor may read must open.
			$refused && 200 === (int) self::fetch( includes_url( 'css/buttons.min.css' ) )['status'] => 'closed',
			default                                      => 'unknown', // No answer, another page, a redirect, a limit or an error of the server.
		};
	}

	/** @return array{status:int,body:string} */
	private static function fetch( string $url ): array {
		return self::$fetch ? ( self::$fetch )( $url ) : ( class_exists( Probe::class ) ? Probe::get( $url, [ 'max' => 4096 ] ) : [ 'status' => 0, 'body' => '' ] );
	}

	private static function url( string $dir ): string {
		$dir     = str_replace( '\\', '/', $dir );
		$content = rtrim( str_replace( '\\', '/', WP_CONTENT_DIR ), '/' ) . '/';
		if ( str_starts_with( $dir, $content ) ) {
			return content_url( substr( $dir, strlen( $content ) ) );
		}
		return str_starts_with( $dir, Paths::root() ) ? site_url( substr( $dir, strlen( Paths::root() ) ) ) : '';
	}

	/** Number of complete backups on this server that are not encrypted. */
	private static function plain_backups(): int {
		if ( ! class_exists( \Alastor\Backup\Store::class ) ) {
			return 0;
		}
		return count( array_filter( \Alastor\Backup\Store::all( 5000 ), static fn( $r ) => $r['local'] && ! $r['encrypted'] ) );
	}
}
