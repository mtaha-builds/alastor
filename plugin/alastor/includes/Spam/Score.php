<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Spam;

use Alastor\Core\Rules;

defined( 'ABSPATH' ) || exit;

/**
 * Turns what is known about a message into points with a reason each. The class
 * only calculates; it reads no request and writes nothing.
 */
final class Score {

	/** From here on a message waits for a person. */
	public const HOLD = 50;
	/** From here on a comment goes to the spam folder. */
	public const SPAM = 100;

	/**
	 * @param array $in text, name, email, url, form (see Form::read()), pingback, seen, text_state, banned, listed, domain_ok.
	 * @return array{score:int,verdict:string,reasons:array<int,array{id:string,points:int,value:string}>}
	 */
	public static function of( array $in ): array {
		$reasons = [];
		$add     = static function ( string $id, int $points, string $value = '' ) use ( &$reasons ): void {
			$reasons[] = [ 'id' => $id, 'points' => $points, 'value' => $value ];
		};

		$form = $in['form'] ?? [];
		if ( ! empty( $form['trap'] ) ) {
			$add( 'trap', 80 );
		}
		match ( $form['time'] ?? '' ) {
			'fast'    => $add( 'fast', 60, (string) (int) $form['seconds'] ),
			'missing' => $add( 'missing', empty( $form['strict'] ) ? 30 : 60 ),
			'invalid' => $add( 'invalid', empty( $form['strict'] ) ? 30 : 60 ),
			'old'     => $add( 'old', 20, (string) intdiv( (int) $form['seconds'], DAY_IN_SECONDS ) ),
			default   => null,
		};

		$links = self::links( (string) ( $in['text'] ?? '' ) );
		if ( empty( $in['pingback'] ) && $links['count'] > 0 ) {
			$add( 'links', match ( true ) {
				$links['count'] >= 5 => 60,
				$links['count'] >= 3 => 40,
				2 === $links['count'] => 25,
				default => 10,
			}, (string) $links['count'] );
		}
		if ( $links['forum'] ) {
			$add( 'forum', 40 );
		}
		if ( $links['number'] ) {
			$add( 'number', 25 );
		}
		if ( empty( $in['pingback'] ) && preg_match( '~https?://|\bwww\.~i', (string) ( $in['name'] ?? '' ) ) ) {
			$add( 'name', 40 );
		}

		$domain = self::disposable( (string) ( $in['email'] ?? '' ) );
		if ( '' !== $domain && empty( $in['domain_ok'] ) ) {
			$add( 'disposable', empty( $in['register'] ) ? 40 : 60, $domain );
		}

		$seen = (int) ( $in['seen'] ?? 0 );
		if ( 'spam' === ( $in['text_state'] ?? '' ) ) {
			$add( 'known', 80 );
		} elseif ( 'ok' !== ( $in['text_state'] ?? '' ) && $seen > 0 ) {
			$add( 'repeated', $seen > 1 ? 60 : 30, (string) $seen );
		}
		if ( ! empty( $in['banned'] ) ) {
			$add( 'banned', 60 );
		}
		if ( ! empty( $in['listed'] ) ) {
			$add( 'listed', 100 );
		}

		$score = min( 999, array_sum( array_column( $reasons, 'points' ) ) );
		return [
			'score'   => $score,
			'verdict' => $score >= self::SPAM ? 'spam' : ( $score >= self::HOLD ? 'hold' : 'pass' ),
			'reasons' => $reasons,
		];
	}

	/**
	 * Different links to other sites, and signs that the text was made for another system.
	 *
	 * @return array{count:int,forum:bool,number:bool}
	 */
	public static function links( string $text ): array {
		$text  = html_entity_decode( substr( $text, 0, 65536 ), ENT_QUOTES | ENT_HTML5, 'UTF-8' );
		$own   = self::host( home_url() );
		$found = [];
		$ip    = false;
		if ( preg_match_all( '~(?:https?:)?//[^\s<>"\'\[\]()]{3,500}|\bwww\.[^\s<>"\'\[\]()]{3,500}~i', $text, $m ) ) {
			foreach ( $m[0] as $url ) {
				$url  = rtrim( $url, '.,;:!?/' );
				$host = self::host( str_starts_with( $url, '//' ) ? 'https:' . $url : ( stripos( $url, 'www.' ) === 0 ? 'https://' . $url : $url ) );
				if ( '' === $host || $host === $own || ( ! str_contains( $host, '.' ) && ! str_contains( $host, ':' ) ) ) {
					continue;
				}
				$found[ strtolower( preg_replace( '~^(?:https?:)?//(?:www\.)?|^www\.~i', '', $url ) ) ] = true;
				$ip = $ip || false !== filter_var( trim( $host, '[]' ), FILTER_VALIDATE_IP );
			}
		}
		return [ 'count' => count( $found ), 'forum' => (bool) preg_match( '~\[(?:url|link)\s*(?:=|\])~i', $text ), 'number' => $ip ];
	}

	private static function host( string $url ): string {
		return (string) preg_replace( '/^www\./', '', strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) ) );
	}

	public static function domain( string $email ): string {
		$at = strrpos( $email, '@' );
		return false === $at ? '' : strtolower( trim( substr( $email, $at + 1 ), " .\t\r\n" ) );
	}

	/** The entry of the list that covers the domain of an email address, or ''. */
	public static function disposable( string $email ): string {
		static $list = null;
		$list ??= array_flip( array_filter( (array) ( Rules::data( 'spam/domains' )['disposable'] ?? [] ), 'is_string' ) );
		$parts  = explode( '.', self::domain( $email ) );
		while ( count( $parts ) >= 2 ) {
			$name = implode( '.', $parts );
			if ( isset( $list[ $name ] ) ) {
				return $name;
			}
			array_shift( $parts );
		}
		return '';
	}

	/**
	 * The part of a text that stays the same when a sender changes links, numbers,
	 * spaces or capitals. '' when too little is left to compare.
	 */
	public static function plain( string $text ): string {
		$text = html_entity_decode( wp_strip_all_tags( substr( $text, 0, 65536 ) ), ENT_QUOTES | ENT_HTML5, 'UTF-8' );
		$text = wp_check_invalid_utf8( $text, true );
		$text = function_exists( 'mb_strtolower' ) ? mb_strtolower( $text ) : strtolower( $text );
		$text = (string) preg_replace( '~(?:https?://|www\.)\S+~u', '', $text );
		$text = (string) preg_replace( '~[^\p{L}\p{M}]+~u', '', $text );
		return mb_strlen( $text ) >= 30 ? $text : '';
	}

	/** One sentence per reason, for the person who decides. */
	public static function explain( array $reason ): string {
		$v = (string) ( $reason['value'] ?? '' );
		return match ( $reason['id'] ?? '' ) {
			'trap'       => __( 'A field that people cannot see was filled in.', 'alastor' ),
			/* translators: %s: number of seconds. */
			'fast'       => sprintf( _n( 'The form was sent %s second after the page was made.', 'The form was sent %s seconds after the page was made.', (int) $v, 'alastor' ), $v ),
			'missing'    => __( 'The form came without the time stamp that ALASTOR adds. It may not have been sent from the page.', 'alastor' ),
			'invalid'    => __( 'The time stamp in the form was changed, or belongs to another page.', 'alastor' ),
			/* translators: %s: number of days. */
			'old'        => sprintf( __( 'The form is %s days old. A page cache or a stored copy can be the cause.', 'alastor' ), $v ),
			/* translators: %s: number of links. */
			'links'      => sprintf( _n( 'The text has %s link to another site.', 'The text has %s links to other sites.', (int) $v, 'alastor' ), $v ),
			'forum'      => __( 'The text uses forum code for links, which WordPress does not show as a link.', 'alastor' ),
			'number'     => __( 'A link leads to an IP address in place of a name.', 'alastor' ),
			'name'       => __( 'The name of the author contains a web address.', 'alastor' ),
			/* translators: %s: domain name. */
			'disposable' => sprintf( __( 'The email address belongs to %s, a service for short-lived addresses.', 'alastor' ), $v ),
			/* translators: %s: number of times. */
			'repeated'   => sprintf( _n( 'The same text was sent %s time before.', 'The same text was sent %s times before.', (int) $v, 'alastor' ), $v ),
			'known'      => __( 'The same text was marked as spam before.', 'alastor' ),
			'banned'     => __( 'The firewall of ALASTOR has banned this IP address.', 'alastor' ),
			'listed'     => __( 'It matches "Disallowed Comment Keys" in the discussion settings of WordPress.', 'alastor' ),
			default      => __( 'Another reason', 'alastor' ),
		};
	}
}
