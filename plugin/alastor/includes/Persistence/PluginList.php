<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Persistence;

use Alastor\Core\Budget;
use Alastor\Core\Paths;

defined( 'ABSPATH' ) || exit;

final class PluginList extends Surface {

	public function id(): string {
		return 'plugins';
	}

	public function label(): string {
		return __( 'Plugins that hide or do not fit', 'alastor' );
	}

	public function group(): string {
		return 'files';
	}

	public function effect(): string {
		return 'request';
	}

	public function about(): array {
		return [
			'checks' => __( 'The stored list of active plugins against the files on disk and against what the Plugins page shows. Also folders in the plugins folder that WordPress does not recognise as a plugin.', 'alastor' ),
			'needs'  => __( 'Read access to the plugins folder and the options table.', 'alastor' ),
			'limits' => __( 'It does not judge what a known plugin does. The malware scanner and the file check do that.', 'alastor' ),
			'doubt'  => __( 'Agency tools sometimes hide a plugin on purpose. A deleted plugin can stay in the list for a while.', 'alastor' ),
			'fix'    => __( 'Files can go to quarantine from their finding. Remove a whole plugin on the Plugins page.', 'alastor' ),
		];
	}

	public function scan( array $state, Budget $budget ): array {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		wp_cache_delete( 'plugins', 'plugins' );
		$root   = str_replace( '\\', '/', WP_PLUGIN_DIR );
		$known  = get_plugins();
		$shown  = (array) apply_filters( 'all_plugins', $known ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- A name of WordPress itself, used the way WordPress does.
		$active = (array) Surfaces::plain( Surfaces::raw_option( 'active_plugins' ) );
		if ( is_multisite() ) {
			$active = array_merge( $active, array_keys( (array) get_site_option( 'active_sitewide_plugins', [] ) ) );
		}
		$active = array_values( array_unique( array_filter( $active, 'is_string' ) ) );
		$seen   = (array) get_option( 'active_plugins', [] );
		$items  = [];
		foreach ( array_unique( array_merge( array_keys( $known ), $active ) ) as $file ) {
			$on      = in_array( $file, $active, true );
			$path    = "$root/$file";
			$signals = [];
			if ( $on && ( str_contains( $file, '..' ) || ! preg_match( '/\.php$/i', $file ) || str_starts_with( $file, '/' ) || preg_match( '~^[a-z]:~i', $file ) ) ) {
				$signals[] = Surfaces::signal( 'path', __( 'The active plugin list points outside the plugins folder', 'alastor' ), 'critical', 'high', __( 'A normal entry is a PHP file inside the plugins folder.', 'alastor' ) );
			} elseif ( $on && ! is_file( $path ) ) {
				$signals[] = Surfaces::signal( 'missing', __( 'Active plugin without a file', 'alastor' ), 'medium', 'high', __( 'The list says the plugin is active, but its file is not on disk. A plugin that deletes or renames its file looks like this. So does a plugin removed over FTP.', 'alastor' ) );
			} elseif ( $on && ! isset( $known[ $file ] ) ) {
				$signals[] = Surfaces::signal( 'no_header', __( 'Active file without a plugin header', 'alastor' ), 'high', 'medium', __( 'WordPress runs this file, but the Plugins page cannot show it because it has no plugin name.', 'alastor' ) );
			}
			if ( isset( $known[ $file ] ) && ! isset( $shown[ $file ] ) ) {
				$signals[] = Surfaces::signal( 'hidden', __( 'Plugin hidden from the Plugins page', 'alastor' ), 'high', 'high', __( 'The plugin is on disk, and code on this site takes it out of the list.', 'alastor' ) );
			}
			if ( $on && ! is_multisite() && ! in_array( $file, $seen, true ) ) {
				$signals[] = Surfaces::signal( 'filtered', __( 'Active plugin that other code leaves out', 'alastor' ), 'medium', 'medium', __( 'The database says it is active; code on this site changes that answer.', 'alastor' ) );
			}
			$items[] = [
				'key'            => $file,
				'label'          => $known[ $file ]['Name'] ?? $file,
				'hash'           => $file,
				'object_type'    => 'plugin',
				'object'         => $file,
				'data'           => [ 'file' => 'wp-content/plugins/' . $file, 'active' => $on, 'version' => $known[ $file ]['Version'] ?? '', 'author' => wp_strip_all_tags( $known[ $file ]['Author'] ?? '' ) ],
				'signals'        => $signals,
				'new'            => Surfaces::signal( 'new', __( 'New plugin', 'alastor' ), 'low', 'low', __( 'It was installed after the snapshot.', 'alastor' ) ),
				'recommendation' => __( 'If you or your team installed it, mark it as known. If nobody knows it, deactivate it, check its files, and look in the activity log for who installed it.', 'alastor' ),
				'limitation'     => __( 'ALASTOR sees that the plugin is here, not why it was installed.', 'alastor' ),
			];
		}
		foreach ( (array) @scandir( $root ) as $name ) { // phpcs:ignore
			$path = "$root/$name";
			if ( ! is_string( $name ) || '.' === $name || '..' === $name || Paths::is_link( $path ) ) {
				continue;
			}
			$is_dir = is_dir( $path );
			if ( $is_dir ? array_filter( array_keys( $known ), static fn( $f ) => str_starts_with( $f, "$name/" ) ) : isset( $known[ $name ] ) ) {
				continue;
			}
			$php = $is_dir ? count( (array) glob( "$path/*.php" ) ) : (int) preg_match( '/\.(?:php\d?|phtml|phar)$/i', $name );
			if ( ! $php || ( ! $is_dir && 'empty' === Surfaces::kind_of_php( Surfaces::file( $path )['text'] ?? 'x' ) ) ) {
				continue;
			}
			$items[] = [
				'key'            => 'stray:' . $name,
				'label'          => $name,
				'hash'           => $is_dir ? $name : (string) hash_file( 'sha256', $path ),
				'object_type'    => $is_dir ? 'plugin' : 'file',
				'object'         => 'wp-content/plugins/' . $name,
				'data'           => [ 'php_files' => $php, 'folder' => $is_dir, 'modified' => gmdate( 'Y-m-d H:i:s', (int) filemtime( $path ) ) . ' UTC' ],
				'signals'        => [ Surfaces::signal( 'stray', $is_dir ? __( 'Folder with PHP files that is not a plugin', 'alastor' ) : __( 'PHP file that is not a plugin', 'alastor' ), 'medium', 'low', __( 'WordPress does not list it, so nobody sees it on the Plugins page. Its files can still be opened by address.', 'alastor' ) ) ],
				'new'            => Surfaces::signal( 'new', __( 'New unlisted code in the plugins folder', 'alastor' ), 'high', 'medium', __( 'It was not there when the snapshot was taken.', 'alastor' ) ),
				'recommendation' => __( 'Look at the files. Leftovers of an interrupted update are common; code nobody knows is not.', 'alastor' ),
				'limitation'     => __( 'Only the first level of the folder is counted here.', 'alastor' ),
			];
		}
		return self::all( $items );
	}
}
