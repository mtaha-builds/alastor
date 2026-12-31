<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Ip;

defined( 'ABSPATH' ) || exit;

/**
 * Rules the owner writes. They compare text and never contain code or regular
 * expressions, so a mistake cannot slow the site down.
 */
final class Custom {

	public const MAX    = 50;
	public const FIELDS = [ 'path', 'query', 'body', 'any', 'method', 'ip', 'user_agent', 'referer' ];
	public const OPS    = [ 'contains', 'equals', 'starts', 'ends', 'pattern', 'not_contains' ];

	public static function all(): array {
		return Config::rows( 'custom' );
	}

	/** @return array[] */
	public static function match( Request $r ): array {
		$hits = [];
		foreach ( self::all() as $rule ) {
			$hit = empty( $rule['on'] ) ? null : self::test( $rule, $r );
			if ( $hit ) {
				$hits[] = $hit;
			}
		}
		return $hits;
	}

	/** One rule against one request. All conditions must be true. */
	public static function test( array $rule, Request $r ): ?array {
		$place = null;
		foreach ( $rule['conditions'] as $c ) {
			$found = self::check( $c, $r );
			if ( null === $found ) {
				return null;
			}
			$place ??= $found;
		}
		return null === $place ? null : [ 'mode' => $rule['action'] ] + Engine::hit( [ 'id' => 'CUSTOM-' . $rule['id'], 'title' => $rule['title'], 'category' => 'custom', 'severity' => 'medium', 'score' => Engine::LIMIT ], $place[0], $place[1], Text::snippet( $place[2], strtolower( $rule['conditions'][0]['value'] ), $place[1] ) );
	}

	/** @throws \InvalidArgumentException */
	public static function save( array $in ): array {
		$title = sanitize_text_field( (string) ( $in['title'] ?? '' ) );
		if ( '' === $title ) {
			throw new \InvalidArgumentException( __( 'Give the rule a name.', 'alastor' ) );
		}
		$conditions = [];
		foreach ( array_slice( (array) ( $in['conditions'] ?? [] ), 0, 6 ) as $c ) {
			$value = trim( mb_substr( (string) ( $c['value'] ?? '' ), 0, 300 ) );
			$field = (string) ( $c['field'] ?? '' );
			$op    = (string) ( $c['op'] ?? '' );
			if ( ! in_array( $field, self::FIELDS, true ) || ! in_array( $op, self::OPS, true ) || '' === trim( $value, " *" ) ) {
				throw new \InvalidArgumentException( __( 'Every condition needs a text to compare with.', 'alastor' ) );
			}
			if ( 'ip' === $field && ! Ip::valid_range( $value ) ) {
				throw new \InvalidArgumentException( __( 'Enter an IP address or a range such as 203.0.113.0/24.', 'alastor' ) );
			}
			$conditions[] = [ 'field' => $field, 'op' => 'ip' === $field ? 'equals' : $op, 'value' => $value ];
		}
		if ( ! array_filter( $conditions, static fn( $c ) => 'not_contains' !== $c['op'] ) ) {
			throw new \InvalidArgumentException( __( 'Add at least one condition that says what the request contains.', 'alastor' ) );
		}
		$rows = self::all();
		$id   = (int) ( $in['id'] ?? 0 );
		$row  = [ 'id' => $id ?: Config::new_id( $rows ), 'title' => mb_substr( $title, 0, 120 ), 'action' => 'block' === ( $in['action'] ?? '' ) ? 'block' : 'monitor', 'on' => ! isset( $in['on'] ) || (bool) $in['on'], 'conditions' => $conditions, 'created_at' => time() ];
		foreach ( [ '/', '/wp-login.php' ] as $uri ) {
			if ( 'block' === $row['action'] && self::test( $row, Request::make( [ 'uri' => $uri, 'ip' => '192.0.2.1', 'headers' => [ 'user-agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/140.0 Safari/537.36' ] ] ) ) ) {
				/* translators: %s: address. */
				throw new \InvalidArgumentException( sprintf( __( 'This rule would block every visitor of %s. Make it narrower.', 'alastor' ), $uri ) );
			}
		}
		foreach ( $rows as $i => $old ) {
			if ( $old['id'] === $id ) {
				$row['created_at'] = $old['created_at'];
				$rows[ $i ]        = $row;
				Config::save_rows( 'custom', $rows );
				return $row;
			}
		}
		if ( $id ) {
			throw new \InvalidArgumentException( __( 'This rule no longer exists.', 'alastor' ) );
		}
		if ( count( $rows ) >= self::MAX ) {
			throw new \InvalidArgumentException( __( 'You can have up to 50 own rules. Remove one first.', 'alastor' ) );
		}
		$rows[] = $row;
		Config::save_rows( 'custom', $rows );
		return $row;
	}

	public static function remove( int $id ): ?array {
		$rows = self::all();
		foreach ( $rows as $i => $row ) {
			if ( $row['id'] === $id ) {
				unset( $rows[ $i ] );
				Config::save_rows( 'custom', array_values( $rows ) );
				return $row;
			}
		}
		return null;
	}

	/** @return array{0:string,1:string,2:string}|null */
	private static function check( array $c, Request $r ): ?array {
		if ( 'ip' === $c['field'] ) {
			return Ip::in_range( $r->ip, $c['value'] ) ? [ 'ip', '', $r->ip ] : null;
		}
		$rows = match ( $c['field'] ) {
			'path'       => [ [ 'path', '', $r->path ] ],
			'method'     => [ [ 'method', '', $r->method ] ],
			'user_agent' => [ [ 'header', 'user-agent', $r->agent() ] ],
			'referer'    => [ [ 'header', 'referer', $r->header( 'referer' ) ] ],
			default      => array_filter( $r->values(), static fn( $v ) => 'any' === $c['field'] ? in_array( $v[0], [ 'query', 'body', 'path', 'cookie' ], true ) : $v[0] === $c['field'] ),
		};
		$want = strtolower( $c['value'] );
		foreach ( $rows as [ $where, $name, $raw ] ) {
			// "name=value" can be compared too.
			$texts = '' !== $name && 'header' !== $where ? [ strtolower( $raw ), strtolower( $name . '=' . $raw ) ] : [ strtolower( $raw ) ];
			foreach ( $texts as $text ) {
				$yes = match ( $c['op'] ) {
					'equals'  => $text === $want,
					'starts'  => str_starts_with( $text, $want ),
					'ends'    => str_ends_with( $text, $want ),
					'pattern' => self::wildcard( $want, $text ),
					default   => str_contains( $text, $want ),
				};
				if ( $yes ) {
					return 'not_contains' === $c['op'] ? null : [ $where, $name, $text ];
				}
			}
		}
		return 'not_contains' === $c['op'] ? [ $c['field'], '', '' ] : null;
	}

	/** "*" stands for any text. Runs in linear time. */
	private static function wildcard( string $pattern, string $text ): bool {
		$parts = explode( '*', $pattern );
		if ( 1 === count( $parts ) ) {
			return $pattern === $text;
		}
		$first = array_shift( $parts );
		$last  = array_pop( $parts );
		if ( ! str_starts_with( $text, $first ) || strlen( $text ) < strlen( $first ) + strlen( $last ) || ! str_ends_with( $text, $last ) ) {
			return false;
		}
		$at  = strlen( $first );
		$end = strlen( $text ) - strlen( $last );
		foreach ( $parts as $part ) {
			$pos = '' === $part ? $at : strpos( $text, $part, $at );
			if ( false === $pos || $pos + strlen( $part ) > $end ) {
				return false;
			}
			$at = $pos + strlen( $part );
		}
		return true;
	}
}
