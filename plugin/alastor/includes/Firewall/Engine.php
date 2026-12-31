<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

use Alastor\Core\Rules;

defined( 'ABSPATH' ) || exit;

/**
 * Compares a request with the rules and adds up the score. It changes nothing,
 * so the test tool uses exactly the same code as the firewall.
 */
final class Engine {

	/** A request is stopped, or reported in monitor mode, from this score on. */
	public const LIMIT = 10;

	/** Kinds of content that people who write posts may send. */
	private const CONTENT = [ 'sqli', 'xss', 'command', 'traversal' ];

	/** Seconds for one request. What is left then is not compared, and the request is marked as checked in part. */
	private const TIME = 1.5;

	/** Long texts are compared piece by piece. The pieces overlap, so nothing hides at a border. */
	private const PIECE   = 32768;
	private const OVERLAP = 2048;

	/** Field names that hold passwords. */
	private const PASSWORD = '/(?:^|[\[_-])(?:pwd|pass|pass[12]|password\w*|user_pass|passwd)\]?$/i';

	/**
	 * Groups of fields that hold an account, such as "account[password]". The sender chooses the names inside a
	 * group, but the group itself is fixed by the plugin that reads it. So "ids[pass]" is no password.
	 */
	private const ACCOUNT = '/^(?:\w*[_-])?(?:user|account|login|signin|signup|register|registration|customer|member|profile|auth|credentials|password)(?:[_-]?(?:data|form|info|details|fields|request|credentials))?\[/i';

	/**
	 * @param string $trust '' for visitors, 'editor' for people who may write posts, 'admin' for administrators.
	 * @return array[] Matches: id, title, category, severity, score, where, field, value.
	 */
	public static function inspect( Request $r, string $trust = '' ): array {
		if ( 'admin' === $trust ) {
			return [];
		}
		$rules = Rules::load( 'firewall/requests' );
		$modes = Config::rule_modes();
		$by    = [];
		foreach ( $rules as $id => $rule ) {
			if ( 'off' === ( $modes[ $id ] ?? '' ) ) {
				continue;
			}
			foreach ( $rule['targets'] as $target ) {
				$by[ $target ][] = $rule;
			}
		}
		$hits = [];
		$end  = microtime( true ) + self::TIME;
		foreach ( self::pieces( $r->values() ) as [ $target, $name, $raw ] ) {
			if ( empty( $by[ $target ] ) || ( 'body' === $target && in_array( $name, $r->free, true ) ) ) {
				continue;
			}
			if ( microtime( true ) > $end ) {
				$r->partial = true;
				break;
			}
			// A password is never compared or stored; only the name of its field is.
			$secret = 'body' === $target && self::is_password( $name );
			$plain  = $secret || Text::is_plain( $raw );
			$text   = $plain ? '' : Text::normal( $raw );
			foreach ( $by[ $target ] as $rule ) {
				if ( ( isset( $hits[ $rule['id'] ] ) && empty( $hits[ $rule['id'] ]['quote'] ) ) || ( 'body' === $target && 'editor' === $trust && in_array( $rule['category'], self::CONTENT, true ) ) || $secret ) {
					continue;
				}
				$named = isset( $rule['name'] );
				if ( $named && ! preg_match( Rules::regex( $rule['name'], 'i' ), $name ) ) {
					continue;
				}
				if ( $plain && ! $named && ! in_array( $target, [ 'method', 'path', 'header', 'file_name' ], true ) ) {
					continue;
				}
				$subject = ! empty( $rule['raw'] ) ? $raw : ( $plain ? strtolower( $raw ) : $text );
				$match   = [];
				if ( ! isset( $rule['regex'] ) && $named ) {
					$match = [ $subject ]; // The name of the field alone is enough, whatever it holds.
				} elseif ( ! isset( $rule['regex'] ) || ! preg_match( $rule['regex'], $subject, $match ) ) {
					continue;
				}
				// A question that quotes a line of code is only noted. A later field can still hold a real attack for the same rule.
				$quote = 'body' === $target && '(text)' !== $name && ! $r->partial && '' === ( $modes[ $rule['id'] ] ?? '' ) && EarlyCheck::quotes( $rule['id'], $raw, $text );
				if ( $quote && isset( $hits[ $rule['id'] ] ) ) {
					continue;
				}
				$hits[ $rule['id'] ] = self::hit( $rule, $target, $name, Text::snippet( $subject, $match[0], $name ), (int) ( $rule['scores'][ "$target:$name" ] ?? $rule['scores'][ $target ] ?? $rule['score'] ) ) + ( $quote ? [ 'quote' => true ] : [] );
			}
			// Attack text can also sit in the name of a field.
			if ( in_array( $target, [ 'query', 'body' ], true ) && 'editor' !== $trust && preg_match( '/[<\'"(;]/', $name ) ) {
				$label = Text::normal( $name );
				foreach ( $by[ $target ] as $rule ) {
					if ( ! isset( $rule['name'] ) && empty( $rule['raw'] ) && ( ! isset( $hits[ $rule['id'] ] ) || ! empty( $hits[ $rule['id'] ]['quote'] ) ) && preg_match( $rule['regex'], $label, $match ) ) {
						$hits[ $rule['id'] ] = self::hit( $rule, $target, '(field name)', Text::snippet( $label, $match[0], '' ), (int) $rule['score'] );
					}
				}
			}
		}
		foreach ( $by['file_content'] ?? [] as $rule ) {
			foreach ( $r->files as $file ) {
				if ( isset( $hits[ $rule['id'] ] ) || ! is_file( $file['tmp'] ) || ! is_readable( $file['tmp'] ) ) {
					continue;
				}
				$size = (int) filesize( $file['tmp'] );
				$text = (string) file_get_contents( $file['tmp'], false, null, 0, 131072 );
				if ( $size > 131072 ) {
					$text .= (string) file_get_contents( $file['tmp'], false, null, max( 131072, $size - 32768 ) );
				}
				if ( preg_match( $rule['regex'], $text ) ) {
					$hits[ $rule['id'] ] = self::hit( $rule, 'file', $file['field'], Text::snippet( $file['name'], $file['name'], '' ), (int) $rule['score'] );
				}
			}
		}
		foreach ( Patches::match( $r, $trust ) as $hit ) {
			$hits[ $hit['id'] ] = $hit;
		}
		foreach ( Custom::match( $r ) as $hit ) {
			$hits[ $hit['id'] ] = $hit;
		}
		if ( $r->partial && '' === $trust ) {
			// No points: a large request is no attack. But the owner should see that a part was not compared.
			$hits['AL-FW-PART'] = self::hit( [ 'id' => 'AL-FW-PART', 'title' => __( 'Too large to check completely', 'alastor' ), 'category' => 'size', 'severity' => 'info', 'score' => 0 ], 'request', '', '' );
		}
		return array_values( array_filter( $hits, static fn( $h ) => ! Exceptions::covers( $r, $h ) ) );
	}

	/** @return \Generator<array{0:string,1:string,2:string}> Values, long ones in pieces. */
	private static function pieces( array $values ): \Generator {
		foreach ( $values as $v ) {
			if ( strlen( $v[2] ) <= self::PIECE ) {
				yield $v;
				continue;
			}
			for ( $at = 0, $size = strlen( $v[2] ); $at < $size; $at += self::PIECE - self::OVERLAP ) {
				// The dot keeps rules for the start of a value from matching in the middle.
				yield [ $v[0], $v[1], ( $at ? '. ' : '' ) . substr( $v[2], $at, self::PIECE ) ];
				if ( $at + self::PIECE >= $size ) {
					break;
				}
			}
		}
	}

	private static function is_password( string $name ): bool {
		return preg_match( self::PASSWORD, $name ) && ( ! str_contains( $name, '[' ) || preg_match( self::ACCOUNT, $name ) );
	}

	/**
	 * What follows from the matches.
	 *
	 * @return array{action:string,score:int,matches:array}
	 */
	public static function decide( array $matches, string $mode ): array {
		$modes = Config::rule_modes();
		$total = 0;
		$block = 0;
		$quote = false;
		foreach ( $matches as $i => $m ) {
			if ( ! empty( $m['quote'] ) ) {
				// All quoted lines together count a little, so they matter only beside another reason.
				$m['score']   = $quote ? 0 : EarlyCheck::QUOTE;
				$matches[ $i ] = $m;
				$quote        = true;
			}
			$own                   = (string) ( $m['mode'] ?? $modes[ $m['id'] ] ?? '' );
			$matches[ $i ]['mode'] = '' !== $own ? $own : ( 'patch' === $m['category'] ? Config::patch_mode( $mode ) : $mode );
			if ( 'off' === $matches[ $i ]['mode'] ) {
				unset( $matches[ $i ] );
				continue;
			}
			$total += $m['score'];
			$block += 'block' === $matches[ $i ]['mode'] ? $m['score'] : 0;
		}
		usort( $matches, static fn( $a, $b ) => $b['score'] <=> $a['score'] );
		return [
			'action'  => ! $matches ? 'allowed' : ( $block >= self::LIMIT ? 'blocked' : ( $total >= self::LIMIT ? 'monitored' : 'noted' ) ),
			'score'   => $total,
			'matches' => $matches,
		];
	}

	/** One match in the form that is stored and shown. */
	public static function hit( array $rule, string $where, string $field, string $value, ?int $score = null ): array {
		return [
			'id'       => $rule['id'],
			'title'    => $rule['title'],
			'category' => $rule['category'],
			'severity' => $rule['severity'],
			'score'    => $score ?? (int) ( $rule['score'] ?? self::LIMIT ),
			'where'    => $where,
			'field'    => $field,
			'value'    => $value,
		];
	}
}
