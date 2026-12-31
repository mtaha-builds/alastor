<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

use Alastor\Core\Http;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/** The storage from the settings. */
final class Targets {

	/** Null when none is chosen. */
	public static function current(): ?Target {
		$s = Settings::section( 'backup' );
		return match ( $s['destination'] ) {
			's3'    => new S3( [
				'endpoint' => $s['s3_endpoint'], 'region' => $s['s3_region'], 'bucket' => $s['s3_bucket'], 'prefix' => $s['s3_prefix'],
				'key' => (string) Settings::secret( 'backup.s3_key' ), 'secret' => Settings::secret( 'backup.s3_secret' ), 'path_style' => $s['s3_path_style'],
			] ),
			'ftps'  => new Ftps( [
				'host' => $s['ftps_host'], 'port' => $s['ftps_port'], 'user' => $s['ftps_user'], 'password' => Settings::secret( 'backup.ftps_password' ),
				'path' => $s['ftps_path'], 'implicit' => $s['ftps_implicit'],
			] ),
			'sftp'  => new Sftp( [
				'host' => $s['sftp_host'], 'port' => $s['sftp_port'], 'user' => $s['sftp_user'], 'password' => Settings::secret( 'backup.sftp_password' ),
				'path' => $s['sftp_path'], 'fingerprint' => $s['sftp_fingerprint'],
			] ),
			default => null,
		};
	}

	/** An unencrypted backup leaves this server only when the owner confirmed that. */
	public static function may_send( array $row ): bool {
		return ! empty( $row['encrypted'] ) || Settings::get( 'backup.send_plain', false );
	}

	/** Lets the privacy screen name the host. */
	public static function declare_host(): void {
		$s    = Settings::section( 'backup' );
		$host = match ( $s['destination'] ) {
			's3'    => (string) preg_replace( '~^https://|[:/].*$~i', '', $s['s3_endpoint'] ),
			'ftps'  => $s['ftps_host'],
			'sftp'  => $s['sftp_host'],
			default => '',
		};
		if ( '' !== $host ) {
			Http::allow( $host, __( 'Copies of your backups in your own storage', 'alastor' ), 'backup', __( 'The backup files. They are encrypted only when encryption is on in the backup settings.', 'alastor' ) );
		}
	}

	/** Writes a small file, reads it back and deletes it. @return array{ok:bool,message:string} */
	public static function test(): array {
		$text = 'ALASTOR connection test ' . bin2hex( random_bytes( 16 ) );
		$name = 'alastor-connection-test';
		$path = $name . '/' . bin2hex( random_bytes( 6 ) ) . '.txt';
		try {
			$t = self::current();
			if ( ! $t ) {
				return [ 'ok' => false, 'message' => __( 'No storage is chosen.', 'alastor' ) ];
			}
			$t->send( $path, $text, 0, strlen( $text ), [] );
			$back = $t->read( $path, 0, strlen( $text ) );
			$t->delete( $path );
			$t->remove_folder( $name );
			return $back === $text
				? [ 'ok' => true, 'message' => __( 'A test file was written, read back and deleted.', 'alastor' ) ]
				: [ 'ok' => false, 'message' => __( 'The test file came back changed.', 'alastor' ) ];
		} catch ( \Throwable $e ) {
			return [ 'ok' => false, 'message' => $e->getMessage() ];
		}
	}
}
