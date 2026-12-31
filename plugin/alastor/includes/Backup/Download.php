<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Crypto;
use Alastor\Core\Plugin;

defined( 'ABSPATH' ) || exit;

/**
 * Downloads by a link that works for ten minutes, only for the person who
 * asked for it. "all" sends every file of the backup as one .tar file.
 */
final class Download {

	private const TTL = 10 * MINUTE_IN_SECONDS;

	public static function link( int $id, string $file ): array|\WP_Error {
		$row = Store::get( $id );
		if ( ! $row || ! $row['local'] || ( 'all' !== $file && ! in_array( $file, self::names( $row ), true ) ) ) {
			return new \WP_Error( 'alastor_not_found', __( 'This file is not on this server.', 'alastor' ), [ 'status' => 404 ] );
		}
		$token = bin2hex( random_bytes( 24 ) );
		set_transient( self::key( $token ), [ 'id' => $id, 'file' => $file, 'user' => get_current_user_id(), 'until' => time() + self::TTL ], self::TTL );
		\Alastor\Core\Audit::log( 'backup.download_link', $row['uid'], 'success', [ 'file' => $file ], 'notice' );
		return [ 'url' => add_query_arg( [ 'action' => 'alastor_backup_download', 't' => $token ], admin_url( 'admin-ajax.php' ) ), 'expires_at' => time() + self::TTL ];
	}

	private static function key( string $token ): string {
		return 'alastor_dl_' . substr( Crypto::hmac( $token, 'download' ), 0, 40 );
	}

	private static function names( array $row ): array {
		return array_merge( [ 'manifest.json' ], array_column( $row['meta']['parts'] ?? [], 'file' ), isset( $row['meta']['index'] ) ? [ $row['meta']['index']['file'] ] : [] );
	}

	/** Answers the link. */
	public static function serve(): void {
		$t    = get_transient( self::key( sanitize_key( wp_unslash( $_GET['t'] ?? '' ) ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- the token is the proof.
		$row  = is_array( $t ) && get_current_user_id() === $t['user'] && $t['until'] >= time() && current_user_can( Plugin::CAP ) ? Store::get( $t['id'] ) : null;
		if ( ! $row || ! $row['local'] ) {
			wp_die( esc_html__( 'This download link has expired or belongs to another user. Create a new one in ALASTOR under Backups.', 'alastor' ), '', [ 'response' => 403 ] );
		}
		$dir   = Store::dir( $row['uid'] );
		$parts = [];
		if ( 'all' === $t['file'] ) {
			$name = $row['uid'] . '.tar';
			foreach ( self::names( $row ) as $f ) {
				$size    = (int) filesize( "$dir/$f" );
				$parts[] = [ Maker::tar_head( $row['uid'] . '/' . $f, $size, $row['created_at'], 0600 ), null ];
				$parts[] = [ "$dir/$f", $size ];
				$parts[] = [ $size % 512 ? str_repeat( "\0", 512 - $size % 512 ) : '', null ];
			}
			$parts[] = [ str_repeat( "\0", 1024 ), null ];
		} else {
			$name    = $row['uid'] . '-' . $t['file'];
			$parts[] = [ $dir . '/' . $t['file'], (int) filesize( $dir . '/' . $t['file'] ) ];
		}
		$total = 0;
		foreach ( $parts as $p ) {
			$total += $p[1] ?? strlen( $p[0] );
		}
		$from = 0;
		$to   = $total - 1;
		while ( ob_get_level() ) {
			ob_end_clean();
		}
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 0 ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- A long job that the owner started.
		}
		if ( preg_match( '/^bytes=(\d+)-(\d*)$/', (string) wp_unslash( $_SERVER['HTTP_RANGE'] ?? '' ), $m ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			$from = (int) $m[1];
			$to   = '' === $m[2] ? $to : min( $to, (int) $m[2] );
			if ( $from > $to ) {
				status_header( 416 );
				header( "Content-Range: bytes */$total" );
				exit;
			}
			status_header( 206 );
			header( "Content-Range: bytes $from-$to/$total" );
		}
		nocache_headers();
		header( 'Content-Type: application/octet-stream' );
		header( 'Content-Disposition: attachment; filename="' . $name . '"' );
		header( 'Content-Length: ' . ( $to - $from + 1 ) );
		header( 'Accept-Ranges: bytes' );
		header( 'X-Content-Type-Options: nosniff' );
		if ( 'HEAD' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			self::stream( $parts, $from, $to - $from + 1 );
		}
		exit;
	}

	private static function stream( array $parts, int $skip, int $left ): void {
		foreach ( $parts as [ $what, $size ] ) {
			$len = $size ?? strlen( $what );
			if ( $skip >= $len ) {
				$skip -= $len;
				continue;
			}
			if ( null === $size ) {
				$text = substr( $what, $skip, $left );
				echo $text; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- a download, not a page.
				$left -= strlen( $text );
			} else {
				$h = fopen( $what, 'rb' );
				fseek( $h, $skip );
				while ( $left > 0 && ! feof( $h ) && ! connection_aborted() ) {
					$text = (string) fread( $h, min( 262144, $left ) );
					echo $text; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- A file to download, not a page.
					$left -= strlen( $text );
					flush();
				}
				fclose( $h );
			}
			$skip = 0;
			if ( $left <= 0 ) {
				return;
			}
		}
	}
}
