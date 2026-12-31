<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Persistence;

use Alastor\Core\Budget;
use Alastor\Core\Paths;

defined( 'ABSPATH' ) || exit;

final class ConfigFile extends Surface {

	public function id(): string {
		return 'config';
	}

	public function label(): string {
		return __( 'wp-config.php and start files', 'alastor' );
	}

	public function group(): string {
		return 'files';
	}

	public function effect(): string {
		return 'request';
	}

	public function about(): array {
		return [
			'checks' => __( 'wp-config.php and index.php: extra files they load, code that runs text, and changes since the snapshot.', 'alastor' ),
			'needs'  => __( 'Read access to wp-config.php.', 'alastor' ),
			'limits' => __( 'Passwords and keys in the file are never shown or stored; only a hash of the file is.', 'alastor' ),
			'doubt'  => __( 'Cache plugins and hosts add lines here. Changing the security keys changes the file.', 'alastor' ),
			'fix'    => __( 'ALASTOR does not edit wp-config.php here. The finding names the line, so you can remove it by hand.', 'alastor' ),
		];
	}

	public function scan( array $state, Budget $budget ): array {
		$items   = [];
		$problem = '';
		$root    = rtrim( str_replace( '\\', '/', ABSPATH ), '/' );
		$config  = Paths::config();
		if ( ! $config ) {
			$problem = __( 'wp-config.php was not found or cannot be read.', 'alastor' );
		}
		foreach ( array_filter( [ $config, "$root/index.php" ] ) as $path ) {
			$file = is_file( $path ) ? Surfaces::file( $path ) : null;
			if ( ! $file ) {
				/* translators: %s: file. */
				$problem = sprintf( __( '%s cannot be read.', 'alastor' ), basename( $path ) );
				continue;
			}
			$is_config = $path === $config;
			$items[]   = [
				'key'            => Paths::rel( $path ),
				'label'          => Paths::rel( $path ),
				'hash'           => $file['sha256'],
				'object_type'    => 'file',
				'object'         => Paths::rel( $path ),
				'data'           => [ 'size' => $file['size'], 'modified' => gmdate( 'Y-m-d H:i:s', $file['mtime'] ) . ' UTC' ],
				'signals'        => array_merge( self::loads( $file['text'] ), Surfaces::code( $file['text'], 'file' ) ),
				'new'            => null,
				'changed'        => Surfaces::signal( 'changed', $is_config ? __( 'wp-config.php changed', 'alastor' ) : __( 'index.php of WordPress changed', 'alastor' ), $is_config ? 'medium' : 'high', 'medium', __( 'The content differs from the snapshot. This file runs on every request.', 'alastor' ) ),
				'recommendation' => __( 'Open the file and compare it with a copy from a backup. Look at the first lines and at everything after "That\'s all, stop editing".', 'alastor' ),
				'limitation'     => __( 'ALASTOR keeps no copy of this file because it holds the database password, so it cannot show the changed lines.', 'alastor' ),
			];
		}
		return self::all( $items, $problem );
	}

	/** Include statements other than the ones WordPress has. */
	private static function loads( string $text ): array {
		$out    = [];
		$tokens = token_get_all( $text );
		foreach ( $tokens as $i => $t ) {
			if ( ! is_array( $t ) || ! in_array( $t[0], [ T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE ], true ) ) {
				continue;
			}
			$code = $t[1];
			for ( $j = $i + 1; isset( $tokens[ $j ] ) && ';' !== $tokens[ $j ] && $j < $i + 40; $j++ ) {
				$code .= is_array( $tokens[ $j ] ) ? $tokens[ $j ][1] : $tokens[ $j ];
			}
			if ( preg_match( '~wp-settings\.php|wp-blog-header\.php~', $code ) ) {
				continue;
			}
			$odd   = preg_match( '~uploads|/tmp|/\.|\.(?:ico|jpe?g|png|gif|txt|log)\b|chr\s*\(|\\\\x~i', $code );
			$out[] = Surfaces::signal( 'include', __( 'A start file of WordPress loads an extra file', 'alastor' ), $odd ? 'high' : 'medium', $odd ? 'high' : 'low', sprintf( /* translators: 1: line number, 2: short piece of code. */ __( 'Line %1$d: %2$s', 'alastor' ), $t[2], Surfaces::piece( $code, 0 ) ) );
		}
		return $out;
	}
}
