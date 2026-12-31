<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Persistence;

use Alastor\Core\Budget;
use Alastor\Core\Paths;

defined( 'ABSPATH' ) || exit;

final class MuPlugins extends Surface {

	public function id(): string {
		return 'mu_plugins';
	}

	public function label(): string {
		return __( 'Must-use plugins', 'alastor' );
	}

	public function group(): string {
		return 'files';
	}

	public function effect(): string {
		return 'request';
	}

	public function about(): array {
		return [
			'checks' => __( 'Every PHP file directly in the must-use folder: its content, and whether it is new or changed since the snapshot. WordPress runs these files on every request, and they cannot be switched off on the Plugins page.', 'alastor' ),
			'needs'  => __( 'Read access to wp-content/mu-plugins.', 'alastor' ),
			'limits' => __( 'Files in folders below it are counted, not read here. WordPress does not run them by itself.', 'alastor' ),
			'doubt'  => __( 'Hosting companies and some plugins put their own files here and update them without telling you.', 'alastor' ),
			'fix'    => __( 'Move the file to quarantine. You can restore it.', 'alastor' ),
		];
	}

	public function scan( array $state, Budget $budget ): array {
		$dir = str_replace( '\\', '/', WPMU_PLUGIN_DIR );
		if ( ! is_dir( $dir ) ) {
			return self::all( [] );
		}
		$names = @scandir( $dir ); // phpcs:ignore
		if ( false === $names ) {
			return self::all( [], __( 'The must-use folder cannot be read.', 'alastor' ) );
		}
		$items   = [];
		$problem = '';
		foreach ( $names as $name ) {
			$path = "$dir/$name";
			if ( ! is_file( $path ) || ! preg_match( '/\.php$/i', $name ) ) {
				continue;
			}
			$file = Surfaces::file( $path );
			if ( ! $file ) {
				/* translators: %s: file name. */
				$problem = sprintf( __( '%s cannot be read.', 'alastor' ), $name );
				continue;
			}
			if ( class_exists( \Alastor\Firewall\Loader::class ) && \Alastor\Firewall\Loader::is_ours( $path ) ) {
				$items[] = [
					'key'         => Paths::rel( $path ),
					'own'         => true,
					'label'       => "$name (ALASTOR)",
					'hash'        => $file['sha256'],
					'object_type' => 'file',
					'object'      => Paths::rel( $path ),
					'data'        => [ 'own' => true, 'note' => __( 'Early start of the ALASTOR firewall, identical to the file in the plugin. Switch it off under Firewall, Settings.', 'alastor' ), 'sha256' => $file['sha256'], 'size' => $file['size'] ],
				];
				continue;
			}
			$head    = get_file_data( $path, [ 'name' => 'Plugin Name', 'author' => 'Author', 'version' => 'Version' ] );
			$items[] = Surfaces::hosted( [
				'key'            => Paths::rel( $path ),
				'label'          => $head['name'] ? "$name ({$head['name']})" : $name,
				'hash'           => $file['sha256'],
				'object_type'    => 'file',
				'object'         => Paths::rel( $path ),
				'data'           => [ 'plugin_name' => $head['name'], 'author' => $head['author'], 'version' => $head['version'], 'sha256' => $file['sha256'], 'size' => $file['size'], 'modified' => gmdate( 'Y-m-d H:i:s', $file['mtime'] ) . ' UTC' ],
				'signals'        => 'empty' === Surfaces::kind_of_php( $file['text'] ) ? [] : Surfaces::code( $file['text'], 'file' ),
				'new'            => Surfaces::signal( 'new', __( 'New must-use plugin', 'alastor' ), 'high', 'medium', __( 'This file was not there when the snapshot was taken. It runs on every request.', 'alastor' ) ),
				'changed'        => Surfaces::signal( 'changed', __( 'Changed must-use plugin', 'alastor' ), 'high', 'medium', __( 'The content differs from the snapshot. It runs on every request.', 'alastor' ) ),
				'actions'        => [ 'file_vault' ],
				'recommendation' => __( 'Ask your host or developer whether they put this file here. If nobody knows it, move it to quarantine and check again: a file that comes back is written by something else on the site.', 'alastor' ),
				'limitation'     => __( 'ALASTOR cannot tell who wrote the file. Hosting companies use this folder for their own tools.', 'alastor' ),
			], $path );
		}
		return self::all( $items, $problem );
	}
}
