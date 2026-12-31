<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Persistence;

use Alastor\Core\Budget;
use Alastor\Core\Paths;

defined( 'ABSPATH' ) || exit;

final class DropIns extends Surface {

	/** File name => constant that switches it on, or null when WordPress always loads it. */
	private const NAMES = [ 'advanced-cache.php' => 'WP_CACHE', 'db.php' => null, 'db-error.php' => null, 'object-cache.php' => null, 'install.php' => null, 'maintenance.php' => null, 'php-error.php' => null, 'fatal-error-handler.php' => null, 'sunrise.php' => 'SUNRISE', 'blog-deleted.php' => null, 'blog-inactive.php' => null, 'blog-suspended.php' => null ];

	public function id(): string {
		return 'dropins';
	}

	public function label(): string {
		return __( 'Drop-in files', 'alastor' );
	}

	public function group(): string {
		return 'files';
	}

	public function effect(): string {
		return 'request';
	}

	public function about(): array {
		return [
			'checks' => __( 'The twelve file names in wp-content that replace a part of WordPress, for example object-cache.php and db.php: content, and changes since the snapshot.', 'alastor' ),
			'needs'  => __( 'Read access to wp-content.', 'alastor' ),
			'limits' => __( 'Files that a drop-in loads from somewhere else are not followed.', 'alastor' ),
			'doubt'  => __( 'Cache plugins create and update these files themselves.', 'alastor' ),
			'fix'    => __( 'Move the file to quarantine. You can restore it.', 'alastor' ),
		];
	}

	public function scan( array $state, Budget $budget ): array {
		$items   = [];
		$problem = '';
		foreach ( self::NAMES as $name => $switch ) {
			$path = str_replace( '\\', '/', WP_CONTENT_DIR ) . '/' . $name;
			if ( ! is_file( $path ) ) {
				continue;
			}
			$file = Surfaces::file( $path );
			if ( ! $file ) {
				/* translators: %s: file name. */
				$problem = sprintf( __( '%s cannot be read.', 'alastor' ), $name );
				continue;
			}
			$head    = get_file_data( $path, [ 'name' => 'Plugin Name', 'description' => 'Description' ] );
			$used    = null === $switch || ( defined( $switch ) && constant( $switch ) );
			$items[] = Surfaces::hosted( [
				'key'            => $name,
				'label'          => $head['name'] ? "$name ({$head['name']})" : $name,
				'hash'           => $file['sha256'],
				'object_type'    => 'file',
				'object'         => Paths::rel( $path ),
				'data'           => [ 'plugin_name' => $head['name'], 'in_use' => $used, 'sha256' => $file['sha256'], 'size' => $file['size'], 'modified' => gmdate( 'Y-m-d H:i:s', $file['mtime'] ) . ' UTC' ],
				'signals'        => Surfaces::code( $file['text'], 'file' ),
				'new'            => Surfaces::signal( 'new', __( 'New drop-in file', 'alastor' ), 'medium', 'medium', __( 'This file was not there when the snapshot was taken. WordPress loads it before plugins.', 'alastor' ) ),
				'changed'        => Surfaces::signal( 'changed', __( 'Changed drop-in file', 'alastor' ), 'medium', 'medium', __( 'The content differs from the snapshot. WordPress loads it before plugins.', 'alastor' ) ),
				'actions'        => [ 'file_vault' ],
				'recommendation' => __( 'Check whether a cache or database plugin you use created this file. If not, move it to quarantine.', 'alastor' ),
				'limitation'     => __( 'A cache plugin that was updated also changes this file.', 'alastor' ),
			], $path );
		}
		return self::all( $items, $problem );
	}
}
