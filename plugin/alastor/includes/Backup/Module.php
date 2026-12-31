<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Audit;
use Alastor\Core\Cli;
use Alastor\Core\Db;
use Alastor\Core\Host;
use Alastor\Core\Job;
use Alastor\Core\Jobs;
use Alastor\Core\Rest;
use Alastor\Core\Settings;
use Alastor\Core\Vault;
use Alastor\Core\VaultCheck;

defined( 'ABSPATH' ) || exit;

/** Backup and recovery. */
final class Module extends \Alastor\Core\Module {

	/** Marks a backup whose copy to the storage has not started yet. */
	public const WAITING = 'waiting';

	public function id(): string {
		return 'backup';
	}

	public function label(): string {
		return __( 'Backups', 'alastor' );
	}

	public function defaults(): array {
		return [
			'schedule'            => 'off',
			'schedule_at'         => '03:00',
			'schedule_what'       => 'both',
			'check_new'           => true, // Reads the own backup on the own server; see AutoLook.
			'keep_scheduled'      => 7,
			'keep_update'         => 5,
			'keep_safety'         => 3,
			'keep_days'           => 0,
			'before_update'       => 'off',
			'update_needs_backup' => false,
			'exclude'             => [ 'wp-content/cache', 'wp-content/upgrade', 'wp-content/upgrade-temp-backup' ], // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
			'max_file_mb'         => 0,
			'part_mb'             => 100,
			'reserve_mb'          => 200,
			'encrypt'             => false,
			'passphrase'          => '',
			'destination'         => 'none',
			'send_plain'          => false,
			'keep_local'          => true,
			'read_back'           => true,
			's3_endpoint'         => '',
			's3_region'           => 'us-east-1',
			's3_bucket'           => '',
			's3_prefix'           => '',
			's3_path_style'       => false,
			's3_key'              => '',
			's3_secret'           => '',
			'ftps_host'           => '',
			'ftps_port'           => 21,
			'ftps_implicit'       => false,
			'ftps_user'           => '',
			'ftps_password'       => '',
			'ftps_path'           => '',
			'sftp_host'           => '',
			'sftp_port'           => 22,
			'sftp_user'           => '',
			'sftp_password'       => '',
			'sftp_path'           => '',
			'sftp_fingerprint'    => '',
		];
	}

	public function secrets(): array {
		return [ 'passphrase', 's3_key', 's3_secret', 'ftps_password', 'sftp_password' ];
	}

	public function sanitize( array $in, array $old ): array {
		$raw  = $in;
		$in   = Settings::coerce( $in, $this->defaults() );
		$pick = static fn( string $k, array $list ) => in_array( $in[ $k ], $list, true ) ? $in[ $k ] : $list[0];
		foreach ( $this->secrets() as $k ) {
			$in[ $k ] = is_string( $raw[ $k ] ?? null ) ? $raw[ $k ] : ''; // As typed: spaces and signs count.
		}
		$in['schedule']      = $pick( 'schedule', [ 'off', 'daily', 'weekly', 'alastor_monthly' ] );
		$in['schedule_at']   = preg_match( '/^([01]\d|2[0-3]):[0-5]\d$/', $in['schedule_at'] ) ? $in['schedule_at'] : '03:00';
		$in['schedule_what'] = $pick( 'schedule_what', [ 'both', 'db', 'files' ] );
		$in['before_update'] = $pick( 'before_update', [ 'off', 'files_only', 'with_database' ] );
		if ( Host::core_is_read_only() ) {
			foreach ( [ 'schedule', 'before_update' ] as $k ) {
				if ( 'off' !== $in[ $k ] && 'off' === ( $old[ $k ] ?? 'off' ) ) {
					throw new \InvalidArgumentException( Host::no_backup() );
				}
				$in[ $k ] = 'off';
			}
		}
		$in['destination']   = $pick( 'destination', [ 'none', 's3', 'ftps', 'sftp' ] );
		foreach ( [ 'keep_scheduled' => [ 1, 365 ], 'keep_update' => [ 1, 100 ], 'keep_safety' => [ 1, 100 ], 'keep_days' => [ 0, 3650 ], 'max_file_mb' => [ 0, 1048576 ], 'part_mb' => [ 10, 2000 ], 'reserve_mb' => [ 20, 102400 ], 'ftps_port' => [ 1, 65535 ], 'sftp_port' => [ 1, 65535 ] ] as $k => [ $min, $max ] ) {
			$in[ $k ] = max( $min, min( $max, $in[ $k ] ) );
		}
		$in['exclude'] = array_values( array_unique( array_filter( array_map( static fn( $p ) => trim( str_replace( '\\', '/', (string) $p ), " \t/" ), $in['exclude'] ), 'strlen' ) ) ); // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
		if ( '' !== $in['passphrase'] && mb_strlen( $in['passphrase'] ) < 12 ) {
			throw new \InvalidArgumentException( __( 'The passphrase needs at least 12 characters.', 'alastor' ) );
		}
		if ( $in['encrypt'] && '' === $in['passphrase'] && ! Settings::keeps( 'backup.passphrase' ) ) {
			throw new \InvalidArgumentException( __( 'Encryption needs a passphrase.', 'alastor' ) );
		}
		// The consent counts for this choice only. It is asked for again when a storage is switched on later.
		$in['send_plain'] = $in['send_plain'] && ! $in['encrypt'] && 'none' !== $in['destination'];
		if ( 'none' !== $in['destination'] && ! $in['encrypt'] && ! $in['send_plain'] ) {
			throw new \InvalidArgumentException( __( 'Backups hold everything on your site, including personal data and password hashes. Switch on encryption, or confirm that they may leave this server without it.', 'alastor' ) );
		}
		foreach ( [ 's3_endpoint', 's3_region', 's3_bucket', 's3_prefix', 's3_key', 'ftps_host', 'ftps_user', 'ftps_path', 'sftp_host', 'sftp_user', 'sftp_path' ] as $k ) {
			$in[ $k ] = trim( $in[ $k ] );
		}
		if ( 's3' === $in['destination'] ) {
			if ( '' === $in['s3_endpoint'] || '' === $in['s3_bucket'] || ( '' === $in['s3_key'] && ! Settings::keeps( 'backup.s3_key' ) ) ) {
				throw new \InvalidArgumentException( __( 'S3 storage needs an endpoint, a bucket and an access key.', 'alastor' ) );
			}
			$in['s3_endpoint'] = 'https://' . strtolower( rtrim( (string) preg_replace( '~^[a-z]+://~i', '', $in['s3_endpoint'] ), '/' ) );
			if ( ! preg_match( '~^https://[a-z0-9.-]+(:\d+)?$~', $in['s3_endpoint'] ) ) {
				throw new \InvalidArgumentException( __( 'The endpoint has to be a host name, for example s3.example.com.', 'alastor' ) );
			}
			if ( ! preg_match( '/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/', $in['s3_bucket'] ) ) {
				throw new \InvalidArgumentException( __( 'This is not a valid bucket name.', 'alastor' ) );
			}
		}
		foreach ( [ 'ftps', 'sftp' ] as $k ) {
			if ( $k === $in['destination'] ) {
				if ( ! preg_match( '/^[a-z0-9.-]+$/i', $in[ $k . '_host' ] ) || '' === $in[ $k . '_user' ] ) {
					throw new \InvalidArgumentException( __( 'The storage needs a host name and a user name.', 'alastor' ) );
				}
				Ftps::folder( $in[ $k . '_path' ] );
			}
		}
		if ( 'sftp' === $in['destination'] && ! Sftp::available() ) {
			throw new \InvalidArgumentException( __( 'SFTP needs the PHP extension ssh2, which this server does not have.', 'alastor' ) );
		}
		return $in;
	}

	public function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_backups (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  uid varchar(40) NOT NULL DEFAULT '',
  kind varchar(12) NOT NULL DEFAULT 'manual',
  state varchar(12) NOT NULL DEFAULT 'creating',
  what varchar(8) NOT NULL DEFAULT 'both',
  note varchar(255) NOT NULL DEFAULT '',
  job_id bigint(20) unsigned NOT NULL DEFAULT 0,
  created_by bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  finished_at bigint(20) unsigned NOT NULL DEFAULT 0,
  size bigint(20) unsigned NOT NULL DEFAULT 0,
  files bigint(20) unsigned NOT NULL DEFAULT 0,
  tables_n int(10) unsigned NOT NULL DEFAULT 0,
  rows_n bigint(20) unsigned NOT NULL DEFAULT 0,
  encrypted tinyint(1) unsigned NOT NULL DEFAULT 0,
  data_key varchar(255) NOT NULL DEFAULT '',
  manifest_sha varchar(64) NOT NULL DEFAULT '',
  verified_at bigint(20) unsigned NOT NULL DEFAULT 0,
  verify_error varchar(500) NOT NULL DEFAULT '',
  tested_at bigint(20) unsigned NOT NULL DEFAULT 0,
  test_error varchar(500) NOT NULL DEFAULT '',
  local tinyint(1) unsigned NOT NULL DEFAULT 0,
  remote varchar(250) NOT NULL DEFAULT '',
  remote_at bigint(20) unsigned NOT NULL DEFAULT 0,
  remote_ok_at bigint(20) unsigned NOT NULL DEFAULT 0,
  remote_error varchar(500) NOT NULL DEFAULT '',
  pinned tinyint(1) unsigned NOT NULL DEFAULT 0,
  meta longtext NULL,
  PRIMARY KEY  (id),
  UNIQUE KEY uid (uid),
  KEY created_at (created_at)
) $charset;",
		];
	}

	public function boot(): void {
		Settings::seal( 'backup', $this->secrets() );
		UpdateGuard::hooks();
		AutoLook::hooks();
		Targets::declare_host();
		add_action( 'wp_ajax_alastor_backup_download', [ Download::class, 'serve' ] );
		add_action( 'alastor_job_finished', [ $this, 'job_finished' ] );
		add_action( 'alastor_rekey', [ $this, 'rekey' ] );
		add_filter( 'alastor_backup_status', static fn( $found ) => is_array( $found ) ? $found : \Alastor\Core\Plugin::guard( 'backup status', [ Store::class, 'newest_full' ], null ) );
		add_filter( 'alastor_backup_part', static fn( $found ) => is_array( $found ) ? $found : \Alastor\Core\Plugin::guard( 'backup status', [ Store::class, 'newest_part' ], null ) );
	}

	public function jobs(): array {
		return [ new CreateJob(), new CheckJob( 'verify' ), new CheckJob( 'test' ), new CheckJob( 'scan' ), new AutoLook(), new CopyJob(), new RestoreJob() ];
	}

	public function cron(): array {
		return [
			'alastor_backup_run'    => [ 'interval' => (string) Settings::get( 'backup.schedule', 'off' ), 'at' => (string) Settings::get( 'backup.schedule_at', '03:00' ), 'callback' => [ $this, 'scheduled' ] ],
			'alastor_vault_check'   => [ 'interval' => 'daily', 'callback' => [ VaultCheck::class, 'run' ] ],
			'alastor_backup_look'   => [ 'interval' => AutoLook::on() ? 'alastor_15min' : 'off', 'callback' => [ AutoLook::class, 'tick' ] ],
			'alastor_backup_copies' => [ 'interval' => 'none' === Settings::get( 'backup.destination', 'none' ) ? 'off' : 'hourly', 'callback' => [ self::class, 'next_copy' ] ],
		];
	}

	public function scheduled(): void {
		$id = self::launch( 'backup.create', [ 'what' => Settings::get( 'backup.schedule_what', 'both' ), 'kind' => 'scheduled' ], 'schedule' );
		if ( is_wp_error( $id ) ) {
			Audit::log( 'backup.skipped', 'schedule', 'failed', [ 'cause' => $id->get_error_message() ], 'warning' );
		}
	}

	/** Starts a job unless another backup or restore is working. */
	public static function launch( string $type, array $scope, string $source = 'manual' ): int|\WP_Error {
		if ( in_array( $type, [ 'backup.create', 'backup.restore' ], true ) && Host::core_is_read_only() ) {
			return new \WP_Error( 'alastor_host_backup', Host::no_backup(), [ 'status' => 409 ] );
		}
		if ( in_array( $type, [ 'backup.create', 'backup.update' ], true ) && ! Settings::get( 'backup.encrypt' ) ) {
			if ( ! Vault::is_outside_web_root() && VaultCheck::last()['at'] < time() - DAY_IN_SECONDS ) {
				VaultCheck::run();
			}
			if ( VaultCheck::needs_encryption() ) {
				return new \WP_Error( 'alastor_backup_encrypt', __( 'The vault lies in the web folder, and this server does not protect it. A backup holds everything on your site, so ALASTOR makes none here without encryption. Switch encryption on in the backup settings, or set ALASTOR_VAULT_DIR to a folder outside the web folder.', 'alastor' ), [ 'status' => 409 ] );
			}
		}
		foreach ( Jobs::active() as $job ) {
			if ( str_starts_with( $job->type, 'backup.' ) ) {
				/* translators: %s: name of the job. */
				return new \WP_Error( 'alastor_job_active', sprintf( __( '"%s" is still running or paused. Wait for it or stop it first.', 'alastor' ), $job->type === $type ? Jobs::label( $type ) : Jobs::label( $job->type ) ), [ 'status' => 409, 'job_id' => $job->id ] );
			}
		}
		return Jobs::dispatch( $type, $scope, $source );
	}

	public static function next_copy(): void {
		if ( 'none' === Settings::get( 'backup.destination', 'none' ) ) {
			return;
		}
		foreach ( array_reverse( Store::all( 100 ) ) as $r ) {
			if ( self::WAITING === $r['remote_error'] && $r['local'] && 'ready' === $r['state'] && Targets::may_send( $r ) ) {
				self::launch( 'backup.copy', [ 'backup_id' => $r['id'], 'mode' => 'push' ], 'schedule' );
				return;
			}
		}
	}

	/** Cleans up after a job that failed for good and starts what waited for its end. */
	public function job_finished( ?Job $job ): void {
		if ( ! $job || ! str_starts_with( $job->type, 'backup.' ) ) {
			return;
		}
		if ( 'failed' === $job->state ) {
			$handler = Jobs::handlers()[ $job->type ] ?? null;
			if ( $handler && null !== $job->checkpoint ) {
				$handler->cleanup( $job, $job->checkpoint );
				if ( $job->summary ) { // The restore itself was complete; its page needs this.
					$GLOBALS['wpdb']->update( Db::table( 'jobs' ), [ 'summary' => Db::encode( $job->summary ) ], [ 'id' => $job->id ] ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Own table.
				}
			}
			$scheduled = 'schedule' === $job->source;
			Audit::log( 'backup.failed', $job->type, 'failed', [ 'job_id' => $job->id, 'cause' => $job->error ], $scheduled ? 'critical' : 'warning' );
		}
		// The page before the restore said that a full scan follows: a file added by an attacker is still there.
		if ( ! empty( $job->scope['scan'] ) && ( str_starts_with( $job->state, 'completed' ) || isset( $job->summary['safety_id'] ) ) && isset( Jobs::handlers()['scanner.scan'] ) ) {
			foreach ( Jobs::active( 'scanner.scan' ) as $old ) {
				Jobs::cancel( $old->id ); // It read the site as it was before, or it waits. The full scan covers it.
			}
			for ( $i = 0; $i < 24 && Jobs::active( 'scanner.scan' ); $i++ ) {
				usleep( 500000 ); // One that is at work ends after its current step. Until then no new one can start.
			}
			Jobs::dispatch( 'scanner.scan', [ 'mode' => 'full' ], 'restore' );
		}
		self::next_copy();
	}

	/** New salts: the data keys in the list have to be encrypted again. */
	public function rekey( callable $convert ): void {
		foreach ( Store::all( 5000 ) as $r ) {
			$new = '' === $r['data_key'] ? null : $convert( $r['data_key'] );
			if ( null !== $new ) {
				Store::update( $r['id'], [ 'data_key' => $new ] );
			}
		}
	}

	public function routes( Rest $r ): void {
		( new Api() )->register( $r );
	}

	public function overview(): array {
		if ( Host::core_is_read_only() ) {
			return [ 'state' => [ 'level' => 'unknown', 'text' => __( 'Left to your host: PHP cannot write into the WordPress folder, so ALASTOR makes no backups here.', 'alastor' ), 'checked_at' => null ] ];
		}
		$last     = null;
		$verified = null;
		foreach ( Store::all( 50 ) as $r ) {
			if ( 'ready' === $r['state'] && in_array( $r['kind'], [ 'manual', 'scheduled' ], true ) ) {
				$last ??= $r;
				if ( $r['verified_at'] ) {
					$verified ??= $r;
				}
			}
		}
		$link = '#/backups';
		if ( ! $verified ) {
			return [
				'state' => [ 'level' => 'attention', 'text' => __( 'No verified backup', 'alastor' ), 'checked_at' => $last['created_at'] ?? null ],
				'ahead' => [ [ 'label' => __( 'Verified backups', 'alastor' ), 'value' => 0, 'detail' => __( 'Nothing to go back to after a break-in or a mistake', 'alastor' ), 'link' => $link, 'level' => 'attention' ] ],
				'next'  => [ [ 'title' => __( 'Make a first backup', 'alastor' ), 'why' => __( 'It is the way back if an attack or an update breaks the site.', 'alastor' ), 'link' => $link, 'priority' => 2 ] ],
			];
		}
		$every = [ 'daily' => 1, 'weekly' => 7, 'alastor_monthly' => 30 ][ Settings::get( 'backup.schedule', 'off' ) ] ?? 0;
		$age   = time() - $verified['verified_at'];
		$late  = $age > ( $every ? $every * 2 : 30 ) * DAY_IN_SECONDS;
		$out   = [
			'state' => [
				'level'      => $late ? 'attention' : 'ok',
				/* translators: %s: time span, for example "2 days". */
				'text'       => sprintf( __( 'Last verified backup %s ago', 'alastor' ), human_time_diff( $verified['verified_at'] ) ),
				'checked_at' => $verified['verified_at'],
			],
			'back'  => [ [ 'label' => __( 'Last verified backup', 'alastor' ), 'value' => human_time_diff( $verified['verified_at'] ), 'detail' => size_format( $verified['size'], 1 ), 'link' => $link . '/' . $verified['id'] ] ],
			'next'  => [],
		];
		if ( $late ) {
			$out['next'][] = [ 'title' => __( 'Make a new backup', 'alastor' ), 'why' => __( 'The newest verified one is old, so newer content would be lost in a restore.', 'alastor' ), 'link' => $link, 'priority' => 3 ];
		} elseif ( ! $every ) {
			$out['next'][] = [ 'title' => __( 'Set a backup schedule', 'alastor' ), 'why' => __( 'Backups are only made by hand now.', 'alastor' ), 'link' => $link, 'priority' => 4 ];
		}
		return $out;
	}

	public function commands(): array {
		return [ 'backup' => [ $this, 'cli' ] ];
	}

	/** wp alastor backup create|list|verify|test|scan|copy|restore [id] [--what=] [--paths=a,b] [--tables=a,b] [--yes] */
	public function cli( array $args, array $assoc ): void {
		$do   = $args[0] ?? 'list';
		$id   = (int) ( $args[1] ?? 0 );
		$list = static fn( string $k ) => array_values( array_filter( array_map( 'trim', explode( ',', (string) ( $assoc[ $k ] ?? '' ) ) ), 'strlen' ) );
		if ( 'list' === $do ) {
			Cli::table( array_map( static fn( $r ) => [ 'id' => $r['id'], 'date' => gmdate( 'Y-m-d H:i', $r['created_at'] ), 'kind' => $r['kind'], 'what' => $r['what'], 'state' => $r['state'], 'size' => size_format( $r['size'] ) ?: '0 B', 'verified' => $r['verified_at'] ? 'yes' : 'no', 'harmful_code' => [ 'clean' => 'none found', 'problems' => 'problems' ][ $r['clean']['level'] ?? '' ] ?? 'not checked' ], Clean::review( Store::all() ) ), [ 'id', 'date', 'kind', 'what', 'state', 'size', 'verified', 'harmful_code' ], $assoc );
			return;
		}
		if ( 'create' === $do ) {
			$job = self::launch( 'backup.create', [ 'what' => $assoc['what'] ?? 'both', 'paths' => $list( 'paths' ), 'tables' => $list( 'tables' ), 'note' => (string) ( $assoc['note'] ?? '' ) ], 'cli' );
		} elseif ( 'restore' === $do ) {
			$scope = Api::restore_scope( $id, [ 'tables' => isset( $assoc['tables'] ) ? $list( 'tables' ) : null, 'paths' => isset( $assoc['paths'] ) ? $list( 'paths' ) : null, 'what' => $assoc['what'] ?? 'both', 'config' => isset( $assoc['config'] ) ] );
			if ( is_wp_error( $scope ) ) {
				Cli::error( $scope->get_error_message() );
			}
			$plan = Api::plan( $scope );
			Cli::line( $plan['summary'] );
			foreach ( array_merge( $plan['changes'], array_map( static fn( $n ) => sprintf( 'Newer than the backup: %s', $n['text'] ), $plan['newer'] ), $plan['warnings'] ) as $line ) {
				Cli::line( '- ' . $line );
			}
			if ( empty( $assoc['yes'] ) ) {
				Cli::error( 'Nothing was changed. Add --yes to restore.' );
			}
			$job = self::launch( 'backup.restore', $scope + [ 'ticket' => RestoreJob::ticket( $scope ) ], 'cli' );
		} elseif ( in_array( $do, [ 'verify', 'test', 'scan' ], true ) ) {
			$job = self::launch( 'backup.' . $do, [ 'backup_id' => $id ], 'cli' );
		} elseif ( 'copy' === $do ) {
			$job = self::launch( 'backup.copy', [ 'backup_id' => $id, 'mode' => 'push' ], 'cli' );
		} else {
			Cli::error( 'Use: create, list, verify, test, scan, copy or restore.' );
			return;
		}
		if ( is_wp_error( $job ) ) {
			Cli::error( $job->get_error_message() );
		}
		$end = Jobs::run_to_end( $job, DAY_IN_SECONDS );
		foreach ( $end->warnings as $w ) {
			Cli::line( 'Warning: ' . $w );
		}
		if ( ! str_starts_with( $end->state, 'completed' ) || false === ( $end->summary['ok'] ?? true ) ) {
			Cli::error( $end->error ?: (string) ( $end->summary['text'] ?? $end->state ) );
		}
		Cli::success( (string) ( $end->summary['text'] ?? $end->state ) );
	}

	public function privacy(): array {
		$remote = 'none' !== Settings::get( 'backup.destination', 'none' );
		return [ [
			'data'        => __( 'Backups of the database and files, which contain everything on the site, personal data of visitors and users included', 'alastor' ),
			'purpose'     => __( 'Going back after an attack or a mistake', 'alastor' ),
			'stored'      => $remote ? __( 'In the vault folder on this server, and in your own storage', 'alastor' ) : __( 'In the vault folder on this server', 'alastor' ),
			'retention'   => __( 'As set under Backups. Backups made by hand stay until you delete them.', 'alastor' ),
			'leaves_site' => $remote,
		] ];
	}

	public function uninstall(): void {
		foreach ( Store::all( 100000 ) as $r ) {
			Store::remove_local( $r['uid'] );
		}
		$base = Store::base();
		if ( null !== $base ) {
			@rmdir( $base ); // phpcs:ignore -- stays when somebody put other files there.
		}
	}
}
