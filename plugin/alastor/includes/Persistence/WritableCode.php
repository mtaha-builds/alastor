<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Persistence;

use Alastor\Core\Budget;
use Alastor\Core\Paths;

defined( 'ABSPATH' ) || exit;

/**
 * PHP files and server settings in folders that WordPress writes to.
 */
final class WritableCode extends Surface {

	private const MAX_ITEMS = 3000;

	public function id(): string {
		return 'writable';
	}

	public function label(): string {
		return __( 'PHP in writable folders', 'alastor' );
	}

	public function group(): string {
		return 'files';
	}

	public function effect(): string {
		return 'visit';
	}

	public function quick(): bool {
		return false;
	}

	public function about(): array {
		return [
			'checks' => __( 'Everything in wp-content except plugins, themes and must-use plugins, and the uploads folder: PHP files, and .htaccess or .user.ini files that change how the server treats files.', 'alastor' ),
			'needs'  => __( 'Read access to these folders.', 'alastor' ),
			'limits' => __( 'Links to other folders are not followed. PHP hidden inside images is the job of the malware scanner.', 'alastor' ),
			'doubt'  => __( 'Some plugins keep generated PHP files in uploads. Empty index.php files and files that only return fixed values are not reported.', 'alastor' ),
			'fix'    => __( 'Move the file to quarantine. You can restore it.', 'alastor' ),
		];
	}

	/** @return string[] */
	private static function folders(): array {
		$norm = static fn( string $p ): string => rtrim( str_replace( '\\', '/', $p ), '/' );
		$list = [ $norm( WP_CONTENT_DIR ) ];
		$up   = wp_get_upload_dir();
		if ( ! empty( $up['basedir'] ) && 0 !== stripos( $norm( $up['basedir'] ) . '/', $list[0] . '/' ) && is_dir( $up['basedir'] ) ) {
			$list[] = $norm( $up['basedir'] );
		}
		return $list;
	}

	public function scan( array $state, Budget $budget ): array {
		$state  += [ 'folder' => 0, 'walk' => [], 'items' => 0 ];
		$folders = self::folders();
		$rel     = static fn( string $p ): string => Paths::rel( str_replace( '\\', '/', $p ) );
		$walk    = Paths::walk( $folders[ $state['folder'] ], $state['walk'], $budget, [ 'max' => 400, 'exclude' => [ $rel( WP_PLUGIN_DIR ), $rel( WPMU_PLUGIN_DIR ), $rel( get_theme_root() ) ] ] ); // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
		$uploads = rtrim( str_replace( '\\', '/', (string) wp_get_upload_dir()['basedir'] ), '/' ) . '/';
		$content = rtrim( str_replace( '\\', '/', WP_CONTENT_DIR ), '/' );
		$items   = [];
		$skipped = array_values( array_filter( $walk['skipped'], static fn( $s ) => 'excluded' !== $s['reason'] ) );
		foreach ( $walk['files'] as $path ) {
			$name = basename( $path );
			$php  = preg_match( '/\.(?:php\d?|phps|phtml|pht|phar)(?:\.|$)/i', $name );
			$conf = in_array( strtolower( $name ), [ '.htaccess', '.user.ini', 'php.ini' ], true );
			// Files directly in wp-content belong to the drop-in and server-file checks, except PHP that is no drop-in.
			$top = 0 === strcasecmp( dirname( $path ), $content );
			if ( ( ! $php && ! $conf ) || ( $top && ( $conf || in_array( $name, array_keys( _get_dropins() ), true ) ) ) ) {
				continue;
			}
			if ( class_exists( \Alastor\Firewall\Early::class ) && \Alastor\Firewall\Early::is_ours( $path ) ) {
				continue; // Data of the early start: it holds no program, and its content was checked just now.
			}
			$file = Surfaces::file( $path );
			if ( ! $file ) {
				$skipped[] = [ 'path' => $path, 'reason' => 'unreadable' ];
				continue;
			}
			$in_uploads = 0 === strncasecmp( $path, $uploads, strlen( $uploads ) );
			$object     = Paths::rel( $path );
			$item       = [
				'key'            => $object,
				'label'          => $object,
				'hash'           => $file['sha256'],
				'object_type'    => 'file',
				'object'         => $object,
				'data'           => [ 'sha256' => $file['sha256'], 'size' => $file['size'], 'modified' => gmdate( 'Y-m-d H:i:s', $file['mtime'] ) . ' UTC' ],
				'actions'        => [ 'file_vault' ],
				'recommendation' => __( 'Find out which plugin writes this file. If none does, move it to quarantine, then look for what put it there.', 'alastor' ),
				'limitation'     => __( 'ALASTOR cannot see whether your server runs PHP in this folder; many servers do.', 'alastor' ),
			];
			if ( $conf ) {
				$item['signals'] = ServerFiles::read( $file['text'], $path, true );
			} else {
				$kind                 = Surfaces::kind_of_php( $file['text'] );
				$item['data']['kind'] = $kind;
				$item['signals']      = 'code' === $kind ? Surfaces::code( $file['text'], 'file' ) : [];
				if ( 'code' === $kind && ( $in_uploads || $top ) ) {
					$item['signals'][] = Surfaces::signal( 'place', $in_uploads ? __( 'PHP file in the uploads folder', 'alastor' ) : __( 'PHP file directly in wp-content', 'alastor' ), 'high', 'medium', $in_uploads ? __( 'This folder is for images and documents. A PHP file here can often be opened by its address.', 'alastor' ) : __( 'WordPress keeps only drop-in files here, and this name is not one of them.', 'alastor' ) );
				}
			}
			if ( ! $item['signals'] && 'code' !== ( $item['data']['kind'] ?? '' ) ) {
				continue; // Harmless placeholders are not worth a row each.
			}
			$items[] = $item;
		}
		$state['walk']   = $walk['state'];
		$state['items'] += count( $items );
		$problem         = '';
		if ( $walk['done'] ) {
			++$state['folder'];
			$state['walk'] = [];
		}
		$done = $state['folder'] >= count( $folders );
		if ( $state['items'] > self::MAX_ITEMS ) {
			$done    = true;
			/* translators: %d: number of files. */
			$problem = sprintf( __( 'The check stopped after %d PHP files. The rest was not checked.', 'alastor' ), self::MAX_ITEMS );
		}
		return [ 'items' => $items, 'state' => $state, 'done' => $done, 'skipped' => $skipped, 'problem' => $problem ];
	}
}
