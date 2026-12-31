<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Integrity;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Audit;
use Alastor\Core\Findings;
use Alastor\Core\Paths;
use Alastor\Core\Vault;

defined( 'ABSPATH' ) || exit;

/**
 * Comparison and repair of one file.
 */
final class Restorer {

	public const ACTION = 'integrity.restore';
	public const ACCEPT = 'integrity.accept';

	public static function register(): void {
		Findings::register_action( self::ACTION, [
			'label'       => static fn() => __( 'Put the expected version back', 'alastor' ),
			'description' => static fn() => __( 'Replaces the file with the official copy, or for a watched file with the stored one. The present file is kept in the vault.', 'alastor' ),
			'danger'      => true,
			'preview'     => static fn( array $f ) => self::with_item( $f, [ self::class, 'preview' ] ),
			'run'         => static fn( array $f ) => self::with_item( $f, [ self::class, 'run' ] ),
		] );
		Findings::register_action( self::ACCEPT, [
			'label'       => static fn() => __( 'Accept into the baseline', 'alastor' ),
			'description' => static fn() => __( 'The state of the last check counts as normal from now on.', 'alastor' ),
			'danger'      => false,
			'preview'     => static fn( array $f ) => self::accept_preview( ...self::target( $f ) ),
			'run'         => static function ( array $f ) {
				$done = self::accept( ...self::target( $f ) );
				return is_wp_error( $done ) ? $done : $done + [ 'status' => 'resolved' ];
			},
		] );
	}

	private static function with_item( array $finding, callable $do ): array|\WP_Error {
		$item = Store::item_by_finding( $finding['id'] );
		return $item ? $do( $item ) : self::gone();
	}

	/** @return array{0:int,1:string} Part and file of a finding. The file is empty for a finding about the whole part. */
	private static function target( array $finding ): array {
		$item = Store::item_by_finding( $finding['id'] );
		if ( $item ) {
			return [ $item['component_id'], $item['path'] ];
		}
		foreach ( Store::components() as $c ) {
			if ( $c['finding_id'] === $finding['id'] ) {
				return [ $c['id'], '' ];
			}
		}
		return [ 0, '' ];
	}

	private static function gone(): \WP_Error {
		return new \WP_Error( 'alastor_not_found', __( 'This difference is no longer listed. The file may be back to normal.', 'alastor' ), [ 'status' => 404 ] );
	}

	/** Can the expected text be fetched for this difference? No network. */
	public static function possible( array $item ): bool {
		if ( ! in_array( $item['state'], [ 'modified', 'missing' ], true ) ) {
			return false;
		}
		if ( 'local' !== $item['origin'] ) {
			return true;
		}
		return 'wp-config.php' !== basename( $item['path'] ) && self::stored( $item ) > 0;
	}

	/** Vault entry with the baseline text of a watched file, or 0. */
	private static function stored( array $item ): int {
		$c    = Store::by_id( $item['component_id'] );
		$base = $c && 'area:watch' === $c['ckey'] ? Store::base( $c['id'] ) : null;
		$def  = $base ? Targets::get( $c['ckey'] ) : null;
		return $def ? (int) ( $base['copies'][ Checker::inner( $def, Paths::abs( $item['path'] ) ) ] ?? 0 ) : 0;
	}

	/** Text the file should have. */
	private static function expected( array $item ): string|\WP_Error {
		if ( 'local' === $item['origin'] ) {
			$id = self::stored( $item );
			return $id ? Vault::read( $id ) : new \WP_Error( 'alastor_no_copy', __( 'A baseline keeps only the hash of this file, not its content. There is nothing to compare or put back.', 'alastor' ), [ 'status' => 404 ] );
		}
		$c   = Store::by_id( $item['component_id'] );
		$def = $c ? Targets::get( $c['ckey'] ) : null;
		if ( ! $def ) {
			return self::gone();
		}
		if ( $def['version'] !== $c['version'] ) {
			return new \WP_Error( 'alastor_version', __( 'The version changed since the last check. Check again first.', 'alastor' ), [ 'status' => 409 ] );
		}
		return Reference::copy( $def, Checker::inner( $def, Paths::abs( $item['path'] ) ) );
	}

	/** Text that is there now; an empty text for a missing file. */
	private static function present( array $item ): string|\WP_Error {
		$full = Paths::abs( $item['path'] );
		if ( ! file_exists( $full ) ) {
			return '';
		}
		$path = Paths::safe( $full );
		if ( null === $path || ! is_file( $path ) || Paths::is_link( $full ) ) {
			return new \WP_Error( 'alastor_path', __( 'This is not a plain file inside the site.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( filesize( $path ) > 10 * MB_IN_BYTES ) {
			return new \WP_Error( 'alastor_large', __( 'The file is too large to show.', 'alastor' ), [ 'status' => 413 ] );
		}
		$text = @file_get_contents( $path ); // phpcs:ignore -- reported.
		return false === $text ? new \WP_Error( 'alastor_unreadable', __( 'The file could not be read.', 'alastor' ), [ 'status' => 409 ] ) : $text;
	}

	/** Comparison for the screen: text, from, to, truncated, or a note why there is none. */
	public static function comparison( array $item ): array {
		$is = 'missing' === $item['state'] ? '' : self::present( $item );
		if ( is_wp_error( $is ) ) {
			return [ 'note' => $is->get_error_message() ];
		}
		$was = 'unexpected' === $item['state'] ? '' : self::expected( $item );
		if ( is_wp_error( $was ) ) {
			return [ 'note' => $was->get_error_message() ];
		}
		if ( $was === $is && 'unexpected' !== $item['state'] ) {
			return [ 'note' => __( 'The file is the same as the expected version now. Check again to update the list.', 'alastor' ) ];
		}
		$diff = Differ::compare( $was, $is );
		if ( ! $diff ) {
			return [ 'note' => __( 'This is not a text file, or it is too large to compare line by line.', 'alastor' ) ];
		}
		return $diff + [
			'from' => match ( true ) {
				'unexpected' === $item['state'] => __( 'nothing', 'alastor' ),
				'local' === $item['origin']     => __( 'baseline', 'alastor' ),
				default                         => __( 'official version', 'alastor' ),
			},
			'to'   => 'missing' === $item['state'] ? __( 'nothing', 'alastor' ) : __( 'on this site', 'alastor' ),
		];
	}

	public static function preview( array $item ): array|\WP_Error {
		$new = self::possible( $item ) ? self::expected( $item ) : new \WP_Error( 'alastor_no_restore', __( 'There is no expected version to put back.', 'alastor' ), [ 'status' => 409 ] );
		$old = is_wp_error( $new ) ? $new : self::present( $item );
		if ( is_wp_error( $old ) ) {
			return $old;
		}
		$full = Paths::abs( $item['path'] );
		$here = is_file( $full );
		if ( $here && $old === $new ) {
			return [
				'summary' => __( 'The file already matches the expected version, so there is nothing to put back. Check the files again to update the list.', 'alastor' ),
				'nothing' => true,
				'next'    => [ 'label' => __( 'Go to the file check', 'alastor' ), 'link' => '/integrity' ],
				'state'   => hash( 'sha256', $old ),
			];
		}
		$dir  = dirname( $full );
		while ( ! is_dir( $dir ) && dirname( $dir ) !== $dir ) {
			$dir = dirname( $dir );
		}
		$warnings = [];
		if ( $here ) {
			$warnings[] = __( 'Every change in this file is lost, your own edits included.', 'alastor' );
		}
		if ( ! is_writable( $here ? $full : $dir ) && ! is_writable( $dir ) ) {
			$warnings[] = __( 'The folder is not writable for the server, so this will probably fail and change nothing.', 'alastor' );
		}
		$c = Store::by_id( $item['component_id'] );
		if ( 'package' === $item['origin'] ) {
			$warnings[] = __( 'WordPress.org publishes no checksums for themes. The copy is compared with the official package instead.', 'alastor' );
		}
		return [
			'summary'    => 'local' === $item['origin']
				? __( 'The file gets the content it had when the baseline was made.', 'alastor' )
				/* translators: %s: plugin, theme or WordPress with version. */
				: sprintf( __( 'The file is replaced with the one from %s on WordPress.org.', 'alastor' ), $c['name'] . ' ' . $c['version'] ),
			'changes'    => array_values( array_filter( [
				$here ? __( 'The present file is stored encrypted in the vault first.', 'alastor' ) : null,
				[ 'label' => $here ? __( 'Replaced', 'alastor' ) : __( 'Created', 'alastor' ), 'path' => $item['path'], 'from' => $here ? size_format( strlen( $old ), 1 ) : __( 'missing', 'alastor' ), 'to' => size_format( strlen( $new ), 1 ) ?: '0 B' ],
				__( 'The hash of the new file is checked afterwards.', 'alastor' ),
			] ) ),
			'reversible' => true,
			'undo'       => $here ? __( 'You can restore the present file from the vault.', 'alastor' ) : __( 'You can delete the file again.', 'alastor' ),
			'warnings'   => $warnings,
			'diff'       => ( Differ::compare( $old, $new, 600 ) ?? [ 'text' => '', 'truncated' => false ] ) + [ 'path' => $item['path'] ],
			'state'      => hash( 'sha256', $here ? $old : 'none' ) . hash( 'sha256', $new ),
		];
	}

	public static function run( array $item ): array|\WP_Error {
		$new = self::possible( $item ) ? self::expected( $item ) : self::gone();
		$old = is_wp_error( $new ) ? $new : self::present( $item );
		if ( is_wp_error( $old ) ) {
			return $old;
		}
		$path = Paths::safe_new( Paths::abs( $item['path'] ) );
		if ( null === $path || is_dir( $path ) ) {
			return new \WP_Error( 'alastor_path', __( 'The place of this file is not available or no longer inside this site.', 'alastor' ), [ 'status' => 409 ] );
		}
		$here   = is_file( $path );
		if ( $here && $old === $new ) {
			return new \WP_Error( 'alastor_same', __( 'The file already matches the expected version. Nothing was changed.', 'alastor' ), [ 'status' => 409 ] );
		}
		$vault  = 0;
		$health = class_exists( \Alastor\Incident\Health::class ) ? \Alastor\Incident\Health::class : null;
		$before = $health ? $health::look() : [];
		if ( $here ) {
			$vault = Vault::put( $path, [ 'kind' => 'before_restore', 'finding_id' => $item['finding_id'], 'reason' => __( 'Replaced with the expected version.', 'alastor' ) ] );
			if ( is_wp_error( $vault ) ) {
				return $vault;
			}
		}
		$error = self::write( $path, $new, $here ? hash( 'sha256', $old ) : null );
		if ( null !== $error ) {
			Audit::log( 'integrity.restored', $item['path'], 'failed', [ 'vault_id' => $vault, 'error' => $error ], 'warning' );
			return new \WP_Error( 'alastor_write', $error, [ 'status' => 500 ] );
		}
		if ( $health && $health::broke( $before, $health::look() ) ) {
			$back = $here ? Vault::restore( $vault, [ 'overwrite' => true ] ) : unlink( $path );
			Audit::log( 'integrity.restored', $item['path'], 'failed', [ 'vault_id' => $vault, 'rolled_back' => true === $back ], 'warning' );
			return new \WP_Error( 'alastor_rolled_back', true === $back
				? __( 'The site stopped answering with the expected version, so ALASTOR undid the change.', 'alastor' )
				/* translators: %d: number of the vault entry. */
				: sprintf( __( 'The site stopped answering, and the change could not be undone. Restore entry %d from the vault.', 'alastor' ), $vault ), [ 'status' => 409 ] );
		}
		$sha = hash( 'sha256', $new );
		Audit::log( 'integrity.restored', $item['path'], 'success', [ 'vault_id' => $vault, 'from' => $here ? hash( 'sha256', $old ) : '', 'to' => $sha ], 'notice' );
		$text = $here
			/* translators: %d: number of the vault entry. */
			? sprintf( __( 'The expected version is back and its hash is right. The old file is entry %d in the vault.', 'alastor' ), $vault )
			: __( 'The missing file is back and its hash is right.', 'alastor' );
		Store::remove_item( $item, $text, 'restored' );
		self::recount( $item['component_id'] );
		return [ 'ok' => true, 'message' => $text, 'status' => 'resolved' ] + ( $vault ? [ 'undo_id' => $vault ] : [] );
	}

	public static function accept_preview( int $component_id, string $path = '' ): array|\WP_Error {
		$c    = $component_id ? Store::by_id( $component_id ) : null;
		$base = $c ? Store::base( $component_id ) : null;
		if ( ! $c || 'local' !== $c['origin'] || ! $base ) {
			return $c && 'local' !== $c['origin']
				? new \WP_Error( 'alastor_official', __( 'This part is compared with official data. It has no baseline to change.', 'alastor' ), [ 'status' => 409 ] )
				: self::gone();
		}
		$changes = [];
		$total   = 0;
		$words   = [ 'modified' => __( 'Changed', 'alastor' ), 'missing' => __( 'Removed', 'alastor' ), 'unexpected' => __( 'New', 'alastor' ) ];
		if ( '' !== $path ) {
			$item  = Store::item( $component_id, $path );
			$items = $item ? [ $item ] : [];
			$total = count( $items );
		} else {
			$set   = Store::items( [ 'component' => $component_id, 'state' => array_keys( $words ), 'per_page' => 30 ] );
			$items = $set['items'];
			$total = $set['total'];
		}
		foreach ( $items as $i ) {
			$changes[] = [ 'label' => $words[ $i['state'] ] ?? $i['state'], 'path' => $i['path'] ];
		}
		if ( $total > count( $items ) ) {
			/* translators: %d: number of files. */
			$changes[] = sprintf( __( 'and %d more, listed under Files', 'alastor' ), $total - count( $items ) );
		}
		if ( ! $total ) {
			$changes[] = __( 'No file differs. The baseline is marked as reviewed.', 'alastor' );
		}
		return [
			/* translators: 1: name of the part, 2: date and time. */
			'summary'    => sprintf( __( 'The state of "%1$s" at %2$s counts as normal from now on.', 'alastor' ), $c['name'], wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $c['snap_at'] ) ),
			'changes'    => $changes,
			'reversible' => false,
			'warnings'   => [
				__( 'If somebody already broke into this site, a new baseline keeps the bad state and ALASTOR stops reporting it. Continue only when you know where each change comes from.', 'alastor' ),
				__( 'A baseline shows later changes. It never proves that the files are safe.', 'alastor' ),
			],
			'state'      => $c['snap_at'] . ':' . $base['id'] . ':' . $total,
		];
	}

	public static function accept( int $component_id, string $path = '', string $note = '' ): array|\WP_Error {
		$done = Checker::accept( $component_id, $note, $path );
		return is_wp_error( $done ) ? $done : [ 'ok' => true, 'message' => __( 'The baseline was updated.', 'alastor' ) ];
	}

	/** Hands a checked official text to other parts of ALASTOR (filter "alastor_official_copy"). */
	public static function official( mixed $given, string $path ): mixed {
		if ( null !== $given ) {
			return $given;
		}
		foreach ( Targets::all() as $def ) {
			$full = Paths::abs( $path );
			$fit  = in_array( $full, $def['files'], true );
			foreach ( $def['dirs'] as $dir ) {
				$fit = $fit || 0 === strncasecmp( $full, $dir . '/', strlen( $dir ) + 1 );
			}
			if ( 'area' === $def['type'] || ! $fit ) {
				continue;
			}
			$row = Store::by_key( $def['key'] );
			if ( ! $row || ! in_array( $row['origin'], [ 'official', 'package' ], true ) || $row['version'] !== $def['version'] ) {
				return $given;
			}
			$text = Reference::copy( $def, Checker::inner( $def, $full ) );
			/* translators: 1: component name, 2: version. */
			return is_wp_error( $text ) ? $given : [ 'text' => $text, 'source' => sprintf( __( '%1$s %2$s on WordPress.org', 'alastor' ), $def['name'], $def['version'] ), 'checked' => 'official' === $row['origin'] ];
		}
		return $given;
	}

	/** Brings the state of a part up to date after one file was repaired. */
	private static function recount( int $component_id ): void {
		$left = Store::items( [ 'component' => $component_id, 'important' => true, 'per_page' => 1 ] )['total'];
		Store::update( $component_id, [ 'state' => $left ? 'changed' : 'ok' ] );
	}

	/** Writes next to the target and swaps, so nobody ever loads half a file. Returns an error text or null. */
	private static function write( string $path, string $text, ?string $expected ): ?string {
		if ( ! is_dir( dirname( $path ) ) && ! wp_mkdir_p( dirname( $path ) ) ) {
			return __( 'The folder could not be created. Nothing was changed.', 'alastor' );
		}
		$sha   = hash( 'sha256', $text );
		$perms = null === $expected ? ( defined( 'FS_CHMOD_FILE' ) ? FS_CHMOD_FILE : 0644 ) : fileperms( $path ) & 0777;
		$temp  = Paths::temp( $path );
		$drop  = static function () use ( $temp ): void {
			if ( is_file( $temp ) ) {
				unlink( $temp );
			}
		};
		if ( strlen( $text ) !== @file_put_contents( $temp, $text ) || hash_file( 'sha256', $temp ) !== $sha ) { // phpcs:ignore -- reported.
			$drop();
			return __( 'The new file could not be written. Check the free space and the permissions of the folder. Nothing was changed.', 'alastor' );
		}
		clearstatcache( true, $path );
		if ( null === $expected ? file_exists( $path ) : hash_file( 'sha256', $path ) !== $expected ) {
			$drop();
			return __( 'The file changed in the meantime. Nothing was changed; open the preview again.', 'alastor' );
		}
		@chmod( $temp, $perms ); // phpcs:ignore -- not supported everywhere.
		if ( ! @rename( $temp, $path ) ) { // phpcs:ignore -- reported.
			$drop();
			return __( 'The server does not let ALASTOR replace this file. Nothing was changed.', 'alastor' );
		}
		clearstatcache( true, $path );
		if ( function_exists( 'opcache_invalidate' ) ) {
			@opcache_invalidate( $path, true ); // phpcs:ignore -- may be restricted.
		}
		return hash_file( 'sha256', $path ) === $sha ? null : __( 'The file on disk does not have the expected hash. Something else writes to it. The old file is in the vault.', 'alastor' );
	}
}
