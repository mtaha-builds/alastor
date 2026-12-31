<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Host;
use Alastor\Core\Paths;
use Alastor\Core\Plugin;
use Alastor\Core\Vault;

defined( 'ABSPATH' ) || exit;

/**
 * What an owner can do with a file from its finding: quarantine it, remove
 * injected code from it, or delete the quarantined copy.
 */
final class FileActions {

	public const QUARANTINE = 'file.quarantine';
	public const CLEAN      = 'file.clean';
	public const DELETE     = 'file.delete';
	/** Belongs to the file integrity module: puts the expected version back. */
	public const RESTORE    = 'integrity.restore';

	public static function register(): void {
		Findings::register_action( self::QUARANTINE, [
			'label'       => static fn() => __( 'Move to quarantine', 'alastor' ),
			'description' => static fn() => __( 'Stores the file encrypted where it cannot run, then removes it from the site. You can restore it.', 'alastor' ),
			'danger'      => true,
			'types'       => [ 'file' ],
			'preview'     => [ self::class, 'preview_quarantine' ],
			'run'         => [ self::class, 'quarantine' ],
		] );
		Findings::register_action( self::CLEAN, [
			'label'       => static fn() => __( 'Remove injected code', 'alastor' ),
			'description' => static fn() => __( 'Puts back the official text, or takes out one exact block. You see every changed line first.', 'alastor' ),
			'danger'      => true,
			'types'       => [ 'file' ],
			'preview'     => [ self::class, 'preview_clean' ],
			'run'         => [ self::class, 'clean' ],
		] );
		Findings::register_action( self::DELETE, [
			'label'       => static fn() => __( 'Delete the quarantined copy', 'alastor' ),
			'description' => static fn() => __( 'Removes the stored file for good. The record of what it was stays.', 'alastor' ),
			'danger'      => true,
			'types'       => [ 'file' ],
			'preview'     => [ self::class, 'preview_delete' ],
			'run'         => [ self::class, 'delete' ],
		] );
	}

	/**
	 * What usable() and advice() both have to know about the file of a finding. A list looks once and hands it to both.
	 *
	 * @return array{here:bool,path:?string,no:?string,stored:?bool} stored is null when nobody has looked yet.
	 */
	public static function look( array $finding, ?bool $stored = null ): array {
		$path = Paths::safe( $finding['object'] );
		$here = null !== $path && is_file( $path );
		return [ 'here' => $here, 'path' => $path, 'no' => $here ? self::refuse( $path, $finding ) : null, 'stored' => $stored ];
	}

	/** Leaves out actions that cannot work at this moment. */
	public static function usable( array $finding, string $action, ?array $look = null ): bool {
		$here = static fn(): bool => $look ? $look['here'] : null !== ( $p = Paths::safe( $finding['object'] ) ) && is_file( $p );
		return match ( $action ) {
			self::QUARANTINE => $here() && null === ( $look ? $look['no'] : self::refuse( Paths::safe( $finding['object'] ), $finding ) ),
			// Both would put the same official text back. The integrity check knows the version it compared with, so it does it.
			self::CLEAN      => $here() && ! self::restores( $finding ) && Cleaner::possible( $finding ),
			self::DELETE     => $look['stored'] ?? null !== self::stored( $finding ),
			default          => true,
		};
	}

	/** True when the file integrity module offers its own button for the official text of this file. */
	private static function restores( array $finding ): bool {
		return in_array( self::RESTORE, $finding['actions'] ?? [], true ) && ! isset( $finding['evidence']['block'] ) && null !== Plugin::module( 'integrity' );
	}

	/** Reason why a file must not be removed, or null. The finding decides which button the text names. */
	public static function refuse( string $path, array $finding = [] ): ?string {
		$rel = Paths::rel( $path );
		if ( 'wp-config.php' === basename( $path ) && Paths::config() === $path ) {
			return __( 'wp-config.php holds the database connection. Without it the site stops, so ALASTOR never moves it. Edit it by hand.', 'alastor' );
		}
		if ( Host::owns( $path ) ) {
			return Host::note();
		}
		$own = rtrim( str_replace( '\\', '/', (string) realpath( ALASTOR_DIR ) ), '/' ) . '/';
		if ( 0 === strncasecmp( $path, $own, strlen( $own ) ) || str_starts_with( $rel, 'wp-content/plugins/alastor/' ) ) {
			return __( 'This file is part of ALASTOR. Reinstall ALASTOR from its original package instead.', 'alastor' );
		}
		if ( 'core' === ( Component::of( $path )['type'] ?? '' ) && false !== Official::is_core_file( $path ) ) {
			return self::restores( $finding )
				? __( 'This file belongs to WordPress and the site stops without it. Use "Put the expected version back", which puts the official text back.', 'alastor' )
				: __( 'This file belongs to WordPress and the site stops without it. Use "Remove injected code", which puts the official text back.', 'alastor' );
		}
		return null;
	}

	/** What to do about a finding. The rules advise quarantine, which is wrong for a file that is never moved. */
	public static function advice( array $finding, ?array $look = null ): string {
		if ( 'file' !== $finding['object_type'] ) {
			return (string) $finding['recommendation'];
		}
		$look ??= self::look( $finding );
		$path   = $look['path'];
		if ( ! $look['here'] || null === $look['no'] ) {
			return (string) $finding['recommendation'];
		}
		if ( 'wp-config.php' === basename( $path ) && Paths::config() === $path ) {
			return __( 'Save a copy of the file first. Compare it with a backup, take out only the lines nobody can explain, and leave the database lines as they are. Then change the database password and the security keys in it.', 'alastor' );
		}
		if ( Host::owns( $path ) ) {
			return __( 'Send your host the path of the file and the reason shown here, and ask them to check it.', 'alastor' );
		}
		if ( 'core' === ( Component::of( $path )['type'] ?? '' ) ) {
			return __( 'Put the official text of the file back and leave the file where it is. If no button is offered for that, reinstall WordPress under Dashboard, Updates. Then look for how the change came in.', 'alastor' );
		}
		return __( 'Upload the original package again under Plugins, Add New, and let WordPress replace the present version. Your settings and findings stay.', 'alastor' );
	}

	public static function preview_quarantine( array $finding ): array|\WP_Error {
		$path = self::path( $finding );
		if ( is_wp_error( $path ) ) {
			return $path;
		}
		$no = self::refuse( $path, $finding );
		if ( null !== $no ) {
			return new \WP_Error( 'alastor_protected', $no, [ 'status' => 409 ] );
		}
		$state    = Indicator::state( $finding );
		$warnings = [];
		$part     = Component::of( $path );
		$info     = $part ? Component::info( $part ) : null;
		if ( $info && $info['active'] ) {
			if ( 'plugin' === $part['type'] && WP_PLUGIN_DIR && str_ends_with( str_replace( '\\', '/', $path ), '/' . $info['file'] ) ) {
				/* translators: %s: plugin name. */
				$warnings[] = sprintf( __( 'This is the main file of the active plugin %s. The plugin stops working until it is reinstalled.', 'alastor' ), $info['name'] );
			} else {
				/* translators: %s: plugin or theme name. */
				$warnings[] = sprintf( __( 'The file is inside %s, which is active. If the plugin or theme needs it, that part of the site stops.', 'alastor' ), $info['name'] );
			}
		}
		if ( ! is_writable( dirname( $path ) ) ) {
			$warnings[] = __( 'The folder is not writable for the server, so this will probably fail and change nothing.', 'alastor' );
		}
		return [
			'summary'    => __( 'The file is copied to the encrypted vault, the copy is checked, and only then is the original removed.', 'alastor' ),
			'changes'    => [
				[ 'label' => __( 'Removed from the site', 'alastor' ), 'path' => Paths::rel( $path ), 'detail' => size_format( (int) $state['size'] ) ],
				__( 'ALASTOR opens the home page and the login page afterwards. If one of them stops working, the file goes back at once.', 'alastor' ),
			],
			'reversible' => true,
			'undo'       => __( 'You can restore it from Quarantine.', 'alastor' ),
			'warnings'   => $warnings,
			'state'      => (string) ( $state['sha256'] ?? '' ),
		];
	}

	public static function quarantine( array $finding ): array|\WP_Error {
		$path = self::path( $finding );
		if ( is_wp_error( $path ) ) {
			return $path;
		}
		$no = self::refuse( $path, $finding );
		if ( null !== $no ) {
			return new \WP_Error( 'alastor_protected', $no, [ 'status' => 409 ] );
		}
		$before = Health::look();
		$id     = Vault::quarantine( $path, [ 'finding_id' => $finding['id'], 'reason' => $finding['title'], 'rule_id' => $finding['rule_id'] ] );
		if ( is_wp_error( $id ) ) {
			return $id;
		}
		$after = Health::look();
		if ( Health::broke( $before, $after ) ) {
			return self::take_back( $id, $path, __( 'The site stopped answering without this file, so ALASTOR put it back. Something still loads it: look for the code that includes it first.', 'alastor' ) );
		}
		$text = __( 'Moved to quarantine.', 'alastor' );
		return [ 'ok' => true, 'message' => $text . self::unchecked( $before, $after ), 'undo_id' => $id, 'status' => 'resolved' ];
	}

	public static function preview_clean( array $finding ): array|\WP_Error {
		$plan = Cleaner::plan( $finding );
		if ( is_wp_error( $plan ) ) {
			return $plan;
		}
		$diff     = Cleaner::diff( $plan['before'], $plan['after'] );
		$warnings = [];
		if ( ! $plan['exact'] ) {
			$warnings[] = __( 'ALASTOR worked out this block from its position in the file. Read the comparison: only the lines marked as removed should be foreign.', 'alastor' );
		}
		if ( 'official' === $plan['how'] ) {
			$warnings[] = __( 'Every change to this file is lost, your own edits included. The present file is stored first.', 'alastor' );
			if ( ! $plan['checked'] ) {
				$warnings[] = __( 'WordPress.org publishes no checksum for this file. The copy came over a verified connection and was not checked further.', 'alastor' );
			}
		}
		if ( ! is_writable( $plan['path'] ) && ! is_writable( dirname( $plan['path'] ) ) ) {
			$warnings[] = __( 'The file is not writable for the server, so this will probably fail and change nothing.', 'alastor' );
		}
		return [
			/* translators: %s: where the clean text comes from. */
			'summary'    => sprintf( __( 'The file is changed using %s.', 'alastor' ), $plan['source'] ),
			'changes'    => [
				[ 'label' => __( 'Changed', 'alastor' ), 'path' => Paths::rel( $plan['path'] ), 'from' => size_format( strlen( $plan['before'] ), strlen( $plan['before'] ) < KB_IN_BYTES ? 0 : 1 ), 'to' => size_format( strlen( $plan['after'] ), strlen( $plan['after'] ) < KB_IN_BYTES ? 0 : 1 ) ],
				__( 'ALASTOR opens the home page and the login page afterwards. If one of them stops working, the old file goes back at once.', 'alastor' ),
			],
			'reversible' => true,
			'undo'       => __( 'The present file is stored in Quarantine and can be restored.', 'alastor' ),
			'warnings'   => $warnings,
			'diff'       => $diff + [ 'path' => Paths::rel( $plan['path'] ) ],
			'state'      => hash( 'sha256', $plan['before'] ) . hash( 'sha256', $plan['after'] ),
		];
	}

	public static function clean( array $finding ): array|\WP_Error {
		$plan = Cleaner::plan( $finding );
		if ( is_wp_error( $plan ) ) {
			return $plan;
		}
		$path   = $plan['path'];
		$before = Health::look();
		$id     = Vault::put( $path, [ 'kind' => 'before_clean', 'finding_id' => $finding['id'], 'reason' => $finding['title'], 'source' => $plan['how'] ] );
		if ( is_wp_error( $id ) ) {
			return $id;
		}
		$error = self::write( $path, $plan['after'], hash( 'sha256', $plan['before'] ) );
		if ( null !== $error ) {
			Audit::log( 'file.cleaned', Paths::rel( $path ), 'failed', [ 'vault_id' => $id, 'error' => $error ], 'warning' );
			return new \WP_Error( 'alastor_write', $error, [ 'status' => 500 ] );
		}
		$after = Health::look();
		if ( Health::broke( $before, $after ) ) {
			return self::take_back( $id, $path, __( 'The site stopped answering with the cleaned file, so ALASTOR put the old one back.', 'alastor' ), true );
		}
		Audit::log( 'file.cleaned', Paths::rel( $path ), 'success', [ 'vault_id' => $id, 'from' => hash( 'sha256', $plan['before'] ), 'to' => hash( 'sha256', $plan['after'] ), 'method' => $plan['how'] ], 'notice' );
		return [ 'ok' => true, 'message' => __( 'The injected code was removed.', 'alastor' ) . self::unchecked( $before, $after ), 'undo_id' => $id, 'status' => 'resolved' ];
	}

	public static function preview_delete( array $finding ): array|\WP_Error {
		$item = self::stored( $finding );
		if ( ! $item ) {
			return new \WP_Error( 'alastor_not_quarantined', __( 'There is no quarantined copy of this file. Move it to quarantine first.', 'alastor' ), [ 'status' => 409 ] );
		}
		return [
			'summary'    => __( 'The stored bytes are deleted. The path, hash and dates stay as a record.', 'alastor' ),
			'changes'    => [ [ 'label' => __( 'Deleted from the vault', 'alastor' ), 'path' => $item['path'], 'detail' => size_format( $item['size'] ) ] ],
			'reversible' => false,
			'state'      => (string) $item['id'],
		];
	}

	public static function delete( array $finding ): array|\WP_Error {
		$item = self::stored( $finding );
		$done = $item ? Vault::delete( $item['id'] ) : new \WP_Error( 'alastor_not_quarantined', __( 'There is no quarantined copy of this file.', 'alastor' ), [ 'status' => 409 ] );
		return is_wp_error( $done ) ? $done : [ 'ok' => true, 'message' => __( 'The quarantined copy was deleted.', 'alastor' ) ];
	}

	/** The file check compares watched files with these copies and deletes them itself. Without them it could no longer show changes. */
	public static function keeps( array $item ): bool {
		return 'baseline' === $item['kind'] && 'deleted' !== $item['state'];
	}

	public static function kept(): \WP_Error {
		return new \WP_Error( 'alastor_vault_baseline', __( 'The file check needs this copy to show changes in a watched file, so it cannot be deleted here. It goes when the file is no longer watched or its baseline is replaced.', 'alastor' ), [ 'status' => 409 ] );
	}

	/** Newest quarantined copy of a finding's file. */
	public static function stored( array $finding ): ?array {
		foreach ( [ 'quarantine', 'before_clean' ] as $kind ) {
			$list = Vault::list( [ 'finding_id' => $finding['id'], 'state' => 'stored', 'kind' => $kind, 'limit' => 1 ] );
			if ( $list ) {
				return $list[0];
			}
		}
		return null;
	}

	/**
	 * The findings of a list that have a stored copy, with one question to the database. The same rule as stored().
	 *
	 * @param int[] $ids
	 * @return array<int,true>
	 */
	public static function with_copy( array $ids ): array {
		global $wpdb;
		$ids = array_filter( array_map( 'intval', $ids ) );
		// phpcs:disable WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter -- An own table with a fixed name; the values are whole numbers.
		$have = $ids ? (array) $wpdb->get_col( 'SELECT DISTINCT finding_id FROM ' . Db::table( 'vault' ) . " WHERE state = 'stored' AND kind IN ('quarantine','before_clean') AND finding_id IN (" . implode( ',', $ids ) . ')' ) : [];
		// phpcs:enable WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter
		return array_fill_keys( array_map( 'intval', $have ), true );
	}

	private static function path( array $finding ): string|\WP_Error {
		$path = Paths::safe( $finding['object'] );
		return null !== $path && is_file( $path ) ? $path : new \WP_Error( 'alastor_gone', __( 'The file is no longer there.', 'alastor' ), [ 'status' => 404 ] );
	}

	/** Writes next to the file and swaps, so visitors never see half a file. */
	private static function write( string $path, string $text, string $expected ): ?string {
		$perms = fileperms( $path ) & 0777;
		$temp  = Paths::temp( $path );
		$ok    = @file_put_contents( $temp, $text ); // phpcs:ignore -- reported below.
		if ( strlen( $text ) !== $ok ) {
			if ( is_file( $temp ) ) {
				unlink( $temp );
			}
			return __( 'The new file could not be written. Check the free space and the permissions of the folder. Nothing was changed.', 'alastor' );
		}
		if ( hash_file( 'sha256', $path ) !== $expected ) {
			unlink( $temp );
			return __( 'The file changed in the meantime. Nothing was changed; open the preview again.', 'alastor' );
		}
		@chmod( $temp, $perms ); // phpcs:ignore
		if ( ! @rename( $temp, $path ) ) { // phpcs:ignore
			unlink( $temp );
			return __( 'The server does not let ALASTOR replace this file. Nothing was changed.', 'alastor' );
		}
		clearstatcache( true, $path );
		if ( function_exists( 'opcache_invalidate' ) ) {
			@opcache_invalidate( $path, true ); // phpcs:ignore
		}
		return null;
	}

	private static function take_back( int $vault_id, string $path, string $message, bool $overwrite = false ): \WP_Error {
		$back = Vault::restore( $vault_id, [ 'overwrite' => $overwrite ] );
		if ( is_wp_error( $back ) ) {
			/* translators: 1: path, 2: error message, 3: number of the vault entry. */
			$message = sprintf( __( 'The site stopped answering, and the file %1$s could not be put back: %2$s Restore entry %3$d from Quarantine or with "wp alastor quarantine restore".', 'alastor' ), Paths::rel( $path ), $back->get_error_message(), $vault_id );
		}
		Audit::log( 'file.rolled_back', Paths::rel( $path ), is_wp_error( $back ) ? 'failed' : 'success', [ 'vault_id' => $vault_id ], 'warning' );
		return new \WP_Error( 'alastor_rolled_back', $message, [ 'status' => 409, 'restored' => ! is_wp_error( $back ) ] );
	}

	private static function unchecked( array $before, array $after ): string {
		return Health::checked( $before, $after ) ? '' : ' ' . __( 'ALASTOR could not open the site to check it. Open it yourself now.', 'alastor' );
	}
}
