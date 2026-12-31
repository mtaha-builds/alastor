<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SafeUpdate;

use Alastor\Backup\Module as Backups;
use Alastor\Core\Findings;
use Alastor\Core\Host;
use Alastor\Core\Jobs;
use Alastor\Core\Rest;
use Alastor\Core\Settings;
use Alastor\Vulnerability\Inventory;
use Alastor\Vulnerability\Versions;

defined( 'ABSPATH' ) || exit;

/** Routes, previews and the two actions: update with a copy, and go back. */
final class Api {

	public function register( Rest $r ): void {
		$r->get( '/safe-update', [ $this, 'index' ] );
		$r->get( '/safe-update/{key}', [ $this, 'show' ] );
		$r->post( '/safe-update/{key}/check', [ $this, 'check' ] );
		$r->confirmed( '/safe-update/run', static fn( $q ) => self::preview( (string) $q['component'], (bool) $q['database'] ), static fn( $q ) => self::job( self::run( (string) $q['component'], (bool) $q['database'] ) ), [
			'component' => [ 'type' => 'string', 'required' => true, 'maxLength' => 300 ],
			'database'  => [ 'type' => 'boolean', 'default' => false ],
		] );
		$r->confirmed( '/safe-update/{key}/undo', static fn( $q ) => self::undo_preview( (string) $q['key'] ), static fn( $q ) => self::job( self::undo( (string) $q['key'] ) ) );
	}

	private static function job( int|\WP_Error $id ): array|\WP_Error {
		return is_wp_error( $id ) ? $id : [ 'job' => Jobs::get( $id )->to_array(), 'message' => __( 'Started', 'alastor' ) ];
	}

	private static function gone(): \WP_Error {
		return new \WP_Error( 'alastor_not_found', __( 'This entry no longer exists.', 'alastor' ), [ 'status' => 404 ] );
	}

	public function index(): array {
		return [
			'items'   => Signs::waiting( true ),
			'records' => array_map( [ Records::class, 'shown' ], Records::all() ),
			'open'    => array_column( Records::open(), 'key' ),
			'shop'    => Shop::on(),
			'blocked' => Host::core_is_read_only() ? Host::no_backup() : '',
			'check'   => (bool) Settings::get( 'safe_update.check_after' ),
			'copy'    => 'off' !== Settings::get( 'backup.before_update', 'off' ),
			'looked'  => (int) ( get_site_transient( 'update_plugins' )->last_checked ?? 0 ) ?: null,
			'url'     => self_admin_url( 'update-core.php' ),
		];
	}

	public function show( \WP_REST_Request $q ): array|\WP_Error {
		$e = Records::get( (string) $q['key'] );
		return $e ? Records::shown( $e ) : self::gone();
	}

	/** Opens the pages again, for example after the owner has repaired something. */
	public function check( \WP_REST_Request $q ): array|\WP_Error {
		foreach ( Jobs::active() as $job ) {
			if ( str_starts_with( $job->type, 'backup.' ) ) {
				return new \WP_Error( 'alastor_job_active', __( 'An update, a backup or a restore is running. Check again when it has finished.', 'alastor' ), [ 'status' => 409 ] );
			}
		}
		$e = Watcher::later( (string) $q['key'] );
		return $e ? Records::shown( $e ) : self::gone();
	}

	public static function preview( string $id, bool $database ): array|\WP_Error {
		$u = Signs::one( $id, true );
		if ( ! $u ) {
			return new \WP_Error( 'alastor_no_update', __( 'WordPress knows no newer version of this part. The list may be out of date.', 'alastor' ), [ 'status' => 409 ] );
		}
		$no = self::refuse( $u );
		if ( $no ) {
			return $no;
		}
		$warn = array_column( array_filter( $u['signs'], static fn( $s ) => 'note' !== $s['level'] ), 'text' );
		if ( ! $u['signs'] ) {
			$warn[] = __( 'No warning signs does not mean that nothing can go wrong.', 'alastor' );
		}
		$steps = [
			$database ? __( 'Save the files of this part and the whole database', 'alastor' ) : __( 'Save the files of this part', 'alastor' ),
			Shop::on() ? __( 'Open the front page, the login, the shop, the cart and the checkout, with one product in the cart of a visitor who does not exist. No order is placed.', 'alastor' ) : __( 'Open the front page, the login and a post', 'alastor' ),
			[ 'label' => $u['name'], 'from' => $u['version'], 'to' => $u['update'] ],
			__( 'Open the same pages again and compare', 'alastor' ),
			__( 'If the login or the admin area no longer opens, go back by itself: you could not press a button then', 'alastor' ),
		];
		return [
			'summary'    => ( $u['holes'] ? $u['label'] . '. ' : '' ) . __( 'WordPress installs the update. ALASTOR saves the version before and looks at your site before and after it.', 'alastor' ),
			'changes'    => $steps,
			'reversible' => true,
			'undo'       => $database
				? __( 'You can go back to the version before. That puts the files back, not the database.', 'alastor' )
				: __( 'You can go back to the version before. That puts the files back. The database is not in this copy.', 'alastor' ),
			'warnings'   => $warn,
			'state'      => $u['version'] . '>' . $u['update'],
		];
	}

	private static function refuse( array $u ): ?\WP_Error {
		$no = Updater::refused( $u['kind'] );
		if ( $no ) {
			return $no;
		}
		if ( Host::core_is_read_only() ) {
			return new \WP_Error( 'alastor_host_backup', Host::no_backup(), [ 'status' => 409 ] ); // There would be no way back.
		}
		if ( $u['own'] ) {
			return new \WP_Error( 'alastor_own', __( 'ALASTOR cannot replace itself while it is working. Update it on the Plugins page of WordPress.', 'alastor' ), [ 'status' => 409 ] );
		}
		$stop = array_filter( $u['signs'], static fn( $s ) => 'stop' === $s['level'] );
		return $stop ? new \WP_Error( 'alastor_update_needs', implode( ' ', array_column( $stop, 'text' ) ), [ 'status' => 409 ] ) : null;
	}

	/** Starts the job after the owner has agreed. */
	public static function run( string $id, bool $database, string $source = 'manual' ): int|\WP_Error {
		$u = Signs::one( $id );
		if ( ! $u ) {
			return self::gone();
		}
		return self::refuse( $u ) ?? Backups::launch( UpdateJob::TYPE, [ 'kind' => $u['kind'], 'file' => 'core' === $u['kind'] ? '' : $u['file'], 'name' => $u['name'], 'from' => $u['version'], 'to' => $u['update'], 'database' => $database, 'holes' => $u['holes'] ], $source );
	}

	public static function undo_preview( string $key ): array|\WP_Error {
		$e = Records::get( $key );
		if ( ! $e ) {
			return self::gone();
		}
		$why = Records::no_way_back( $e );
		if ( '' !== $why ) {
			return new \WP_Error( 'alastor_no_way_back', $why, [ 'status' => 409 ] );
		}
		$no = Updater::refused( $e['kind'] );
		if ( $no ) {
			return $no;
		}
		$now   = Updater::installed( $e['kind'], $e['file'] );
		$row   = Records::copy( $e );
		$holes = self::holes( $e );
		$warn  = [];
		if ( $holes ) {
			/* translators: 1: version, 2: names of known holes. */
			$warn[] = sprintf( __( 'Version %1$s has a known hole: %2$s. Going back opens it again. Use this only until the cause is found, and then update.', 'alastor' ), $e['from'], implode( ', ', $holes ) );
		} else {
			$warn[] = __( 'The version before may have holes that the newer one closes.', 'alastor' );
		}
		$warn[] = __( 'The database is not put back. Some parts change their tables during an update. Then the version before may complain or not work completely.', 'alastor' );
		$warn[] = 'files' !== $row['what']
			? __( 'The copy also holds the database. You can restore it separately under Backups. That would delete everything written since then: orders, customers, comments and posts.', 'alastor' )
			: __( 'This copy holds no database.', 'alastor' );
		if ( 'core' === $e['kind'] ) {
			$warn[] = __( 'WordPress may ask to update the database when you open the admin area. New default themes stay.', 'alastor' );
		}
		return [
			/* translators: 1: name, 2: version, 3: version. */
			'summary'    => sprintf( __( '%1$s goes back from version %2$s to %3$s.', 'alastor' ), $e['name'], '' === $now ? '?' : $now, $e['from'] ),
			'changes'    => [
				__( 'Check the copy and save the version that is there now', 'alastor' ),
				[ 'label' => $e['name'], 'from' => '' === $now ? '?' : $now, 'to' => $e['from'] ],
				__( 'Files that only the newer version had are removed', 'alastor' ),
				__( 'Open the same pages again and show the result', 'alastor' ),
				__( 'WordPress no longer installs this version by itself. You can still install it yourself, and newer ones come as usual.', 'alastor' ),
			],
			'reversible' => true,
			'undo'       => __( 'You can update again at any time.', 'alastor' ),
			'warnings'   => $warn,
			'state'      => $now . '|' . $row['manifest_sha'],
		];
	}

	/** Known holes that the version before has and the present one has not. */
	private static function holes( array $e ): array {
		$slug = 'plugin' === $e['kind'] ? ( str_contains( $e['file'], '/' ) ? dirname( $e['file'] ) : basename( $e['file'], '.php' ) ) : ( 'core' === $e['kind'] ? 'wordpress' : $e['file'] );
		$id   = $e['kind'] . ':' . ( '' === $e['file'] ? 'wordpress' : $e['file'] );
		foreach ( Inventory::components() as $c ) {
			$slug = $id === $c['kind'] . ':' . ( $c['file'] ?: $c['slug'] ) ? $c['slug'] : $slug;
		}
		$list = Inventory::matches( $e['from'], Inventory::with_known( $e['kind'], sanitize_key( $slug ), Inventory::records( $e['kind'], sanitize_key( $slug ) ) ) );
		$now  = Updater::installed( $e['kind'], $e['file'] );
		$list = array_filter( $list, static fn( $m ) => '' === $now || ! Versions::affected( $now, $m['ranges'] ) );
		return array_values( array_unique( array_merge( array_column( $list, 'id' ), array_column( $e['holes'], 'id' ) ) ) );
	}

	public static function undo( string $key, string $how = 'button', string $source = 'manual' ): int|\WP_Error {
		$e = Records::get( $key );
		if ( ! $e ) {
			return self::gone();
		}
		return Updater::refused( $e['kind'] ) ?? Backups::launch( BackJob::TYPE, BackJob::scope( $e, $how ), $source );
	}

	/** The button on the page of the finding. */
	public static function action(): void {
		$with = static fn( array $f, callable $do ) => is_string( $f['evidence']['update'] ?? null ) ? $do( $f['evidence']['update'] ) : self::gone();
		Findings::register_action( 'safe_update.undo', [
			'label'       => static fn() => __( 'Go back to the version before', 'alastor' ),
			'description' => static fn() => __( 'Puts the files from before the update back and opens the pages again.', 'alastor' ),
			'danger'      => false,
			'preview'     => static fn( array $f ) => $with( $f, [ self::class, 'undo_preview' ] ),
			'run'         => static function ( array $f ) use ( $with ) {
				$id = $with( $f, static fn( $key ) => self::undo( $key ) );
				return is_wp_error( $id ) ? $id : [ 'ok' => true, 'message' => __( 'ALASTOR is going back to the version before. The result is shown under Vulnerabilities, Updates.', 'alastor' ), 'status' => 'investigating' ];
			},
		] );
	}
}
