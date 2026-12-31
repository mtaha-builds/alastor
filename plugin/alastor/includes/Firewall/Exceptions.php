<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

defined( 'ABSPATH' ) || exit;

/**
 * "This was legitimate": one rule, one address of the site and one field.
 */
final class Exceptions {

	public const MAX = 300;

	/** @return array[] */
	public static function all(): array {
		return Config::rows( 'exceptions' );
	}

	public static function covers( Request $r, array $hit ): bool {
		foreach ( self::all() as $e ) {
			if ( $e['rule_id'] === $hit['id'] && Config::alive( $e )
				&& ( '' === $e['field'] || $e['field'] === $hit['field'] )
				&& self::path_fits( $r->path, $e['path'] ) ) {
				return true;
			}
		}
		return false;
	}

	/** @throws \InvalidArgumentException */
	public static function add( string $rule, string $path, string $field, int $days, string $note ): array {
		$known = isset( \Alastor\Core\Rules::load( 'firewall/requests' )[ $rule ] ) || isset( \Alastor\Core\Rules::load( 'firewall/patches' )[ $rule ] );
		if ( ! $known ) {
			throw new \InvalidArgumentException( __( 'There is no exception for this kind of entry. Change the rule or the list instead.', 'alastor' ) );
		}
		$path = '/' . ltrim( substr( $path, 0, 300 ), '/' );
		if ( str_contains( rtrim( $path, '*' ), '*' ) || '/*' === $path && '' === $field ) {
			throw new \InvalidArgumentException( __( 'Use a star only at the end of the address, and name the field when the exception covers the whole site.', 'alastor' ) );
		}
		$rows = array_values( array_filter( self::all(), [ Config::class, 'alive' ] ) );
		foreach ( $rows as $i => $e ) {
			if ( $e['rule_id'] === $rule && $e['path'] === $path && $e['field'] === $field ) {
				$rows[ $i ]['expires_at'] = Config::until( $days );
				Config::save_rows( 'exceptions', $rows );
				return $rows[ $i ];
			}
		}
		if ( count( $rows ) >= self::MAX ) {
			throw new \InvalidArgumentException( __( 'There are too many exceptions. Remove some, or set the rule to monitor.', 'alastor' ) );
		}
		$row    = [ 'id' => Config::new_id( $rows ), 'rule_id' => $rule, 'path' => $path, 'field' => $field, 'note' => $note, 'expires_at' => Config::until( $days ), 'created_at' => time(), 'by' => get_current_user_id() ];
		$rows[] = $row;
		Config::save_rows( 'exceptions', $rows );
		return $row;
	}

	public static function remove( int $id ): ?array {
		$rows = self::all();
		foreach ( $rows as $i => $e ) {
			if ( $e['id'] === $id ) {
				unset( $rows[ $i ] );
				Config::save_rows( 'exceptions', array_values( $rows ) );
				return $e;
			}
		}
		return null;
	}

	private static function path_fits( string $path, string $wanted ): bool {
		if ( str_ends_with( $wanted, '*' ) ) {
			return str_starts_with( $path, substr( $wanted, 0, -1 ) );
		}
		return rtrim( $path, '/' ) === rtrim( $wanted, '/' );
	}
}
