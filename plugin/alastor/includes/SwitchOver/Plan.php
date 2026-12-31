<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SwitchOver;

use Alastor\Core\Ip;
use Alastor\Core\Paths;
use Alastor\Core\Plugin;
use Alastor\Core\Settings;
use Alastor\Firewall\Lists;

defined( 'ABSPATH' ) || exit;

/**
 * Compares the values of another plugin with the settings of ALASTOR and says for
 * each one: can be taken over, is there already, or cannot be taken over and why.
 */
final class Plan {

	/** Most entries of one import. Run it again for the rest. */
	public const MAX = 500;

	/** Limits of the login settings: label and range ALASTOR accepts. */
	private const LOGIN = [ 'ip_fails' => [ 3, 100 ], 'user_fails' => [ 5, 500 ], 'window' => [ 1, 1440 ], 'lock' => [ 1, 1440 ] ];

	private array $items = [];

	/** @return array{items:array,not:array,more:int} */
	public static function build( string $source ): array {
		$found = Sources::read( $source );
		$plan  = new self();
		$plan->addresses( $found );
		$plan->login( $found['login'] );
		$plan->folders( $found['scan'], 'scanner' );
		$plan->folders( $found['files'], 'integrity' );
		$plan->mail( $found['mail'] );
		return [ 'items' => array_values( $plan->items ), 'not' => $found['not'], 'more' => $found['more'] ];
	}

	/** Items by id. */
	public static function by_id( array $plan ): array {
		return array_column( $plan['items'], null, 'id' );
	}

	private function add( string $kind, string $value, array $more ): void {
		$id = substr( sha1( $kind . '|' . $value ), 0, 16 );
		$this->items[ $id ] ??= $more + [ 'id' => $id, 'kind' => $kind, 'value' => $value, 'state' => 'take', 'why' => '', 'note' => '', 'selected' => 'take' === ( $more['state'] ?? 'take' ), 'do' => [] ];
	}

	private function no( string $kind, string $value, string $why ): void {
		$this->add( $kind, mb_substr( wp_check_invalid_utf8( $value, true ), 0, 200 ), [ 'state' => 'no', 'why' => $why, 'selected' => false ] );
	}

	private static function off( string $module ): string {
		return Plugin::module( $module ) ? '' : __( 'This part of ALASTOR is not running.', 'alastor' );
	}

	private function addresses( array $found ): void {
		$login = array_map( 'strval', (array) Settings::get( 'login.allow_ips', [] ) );
		$fw    = self::off( 'firewall' );
		$rows  = '' === $fw ? Lists::all() : [];
		$have  = [];
		foreach ( $rows as $r ) {
			if ( empty( $r['expires_at'] ) || $r['expires_at'] > time() ) {
				$have[ $r['kind'] ][] = $r['range'];
			}
		}
		$allow = $have['allow'] ?? [];

		foreach ( [ 'allow' => $found['allow'], 'login_allow' => $found['login_allow'] ] as $kind => $list ) {
			$off = 'allow' === $kind ? $fw : self::off( 'login' );
			foreach ( $list as $raw ) {
				$ranges = Ranges::parse( $raw );
				if ( ! $ranges || $off ) {
					$this->no( $kind, $raw, $off ?: __( 'Not an IP address or a range ALASTOR can read.', 'alastor' ) );
				}
				foreach ( $off ? [] : $ranges as $range ) {
					$why = Ranges::problem( $range, false );
					if ( $why ) {
						$this->no( $kind, $range, $why );
						continue;
					}
					if ( in_array( $range, 'allow' === $kind ? $have['allow'] ?? [] : $login, true ) ) {
						$this->add( $kind, $range, [ 'state' => 'have' ] );
						continue;
					}
					if ( 'allow' === $kind ) {
						$allow[] = $range;
						$this->add( $kind, $range, [ 'do' => [ 'type' => 'list', 'kind' => 'allow', 'until' => 0 ], 'note' => in_array( $range, $have['block'] ?? [], true ) ? __( 'ALASTOR blocks this address now. Allowed wins, so the block would no longer count.', 'alastor' ) : '' ] );
					} else {
						$this->add( $kind, $range, [ 'do' => [ 'type' => 'entry', 'section' => 'login', 'key' => 'allow_ips' ] ] );
					}
				}
			}
		}

		foreach ( $found['block'] as $row ) {
			$ranges = Ranges::parse( $row['ip'] );
			if ( ! $ranges || $fw ) {
				$this->no( 'block', $row['ip'], $fw ?: __( 'Not an IP address or a range ALASTOR can read.', 'alastor' ) );
				continue;
			}
			foreach ( $ranges as $range ) {
				$why = Ranges::problem( $range, true );
				if ( ! $why && in_array( $range, $allow, true ) ) {
					$why = __( 'The same address is on the list of allowed addresses, and allowed wins.', 'alastor' );
				}
				if ( $why ) {
					$this->no( 'block', $range, $why );
				} elseif ( in_array( $range, $have['block'] ?? [], true ) ) {
					$this->add( 'block', $range, [ 'state' => 'have' ] );
				} else {
					$this->add( 'block', $range, [
						'do'       => [ 'type' => 'list', 'kind' => 'block', 'until' => (int) $row['until'] ],
						'until'    => (int) $row['until'],
						'selected' => $row['everything'],
						'note'     => $row['everything'] ? '' : __( 'The other plugin only stops the login from here. ALASTOR would refuse every request.', 'alastor' ),
					] );
				}
			}
		}
	}

	private function login( array $limits ): void {
		if ( ! $limits ) {
			return;
		}
		$labels = [
			'limit'      => __( 'Limit failed logins', 'alastor' ),
			'ip_fails'   => __( 'Failed logins from one address before a lockout', 'alastor' ),
			'user_fails' => __( 'Failed logins for one account before a lockout', 'alastor' ),
			'window'     => __( 'Minutes in which they are counted', 'alastor' ),
			'lock'       => __( 'Minutes a lockout lasts', 'alastor' ),
		];
		$off = self::off( 'login' );
		if ( ! $off && ! Settings::get( 'login.limit' ) ) {
			$limits = [ 'limit' => true ] + $limits;
		}
		foreach ( $limits as $key => $new ) {
			if ( $off ) {
				$this->no( 'login', $labels[ $key ], $off );
				continue;
			}
			$old  = Settings::get( "login.$key" );
			$note = '';
			if ( 'limit' !== $key ) {
				[ $min, $max ] = self::LOGIN[ $key ];
				$fit           = max( $min, min( $max, $new ) );
				if ( $fit !== $new ) {
					/* translators: 1: value of the other plugin, 2: least, 3: most, 4: value used. */
					$note = sprintf( __( 'The other plugin uses %1$d. ALASTOR accepts %2$d to %3$d, so it would use %4$d.', 'alastor' ), $new, $min, $max, $fit );
				}
				$new = $fit;
			}
			$this->add( 'login', $labels[ $key ], $old === $new ? [ 'state' => 'have', 'to' => self::text( $new ) ] : [
				'from' => self::text( $old ),
				'to'   => self::text( $new ),
				'note' => $note,
				'do'   => [ 'type' => 'value', 'section' => 'login', 'key' => $key, 'new' => $new, 'old' => $old ],
			] );
		}
	}

	private static function text( mixed $v ): string {
		return is_bool( $v ) ? ( $v ? __( 'on', 'alastor' ) : __( 'off', 'alastor' ) ) : (string) $v;
	}

	/** Only folders and files that exist. Patterns could hide far more than the owner expects. */
	private function folders( array $list, string $section ): void {
		$kind = 'scanner' === $section ? 'scan' : 'files';
		$off  = self::off( $section );
		$have = array_map( 'strtolower', array_map( 'strval', (array) Settings::get( "$section.exclude", [] ) ) );
		foreach ( $list as $raw ) {
			$path = str_replace( '\\', '/', $raw );
			$path = (string) preg_replace( '~/\*{1,2}$~', '', $path );
			if ( $off || preg_match( '/[*?\[\]\x00-\x1f]/', $path ) ) {
				$this->no( $kind, $raw, $off ?: __( 'A pattern, not a folder. It could hide much more than you expect. Name the folder in the settings of ALASTOR if you still need it.', 'alastor' ) );
				continue;
			}
			$real = Paths::safe( $path ) ?? Paths::safe( ltrim( $path, '/' ) );
			$rel  = null === $real ? '' : trim( Paths::rel( $real ), '/' );
			if ( null === $real ) {
				$this->no( $kind, $raw, __( 'Not found inside this site.', 'alastor' ) );
			} elseif ( '' === $rel || '.' === $rel || preg_match( '~^(wp-admin|wp-includes|wp-content|wp-content/(plugins|themes|mu-plugins|uploads))$~i', $rel ) || preg_match( '~(^|/)(\.htaccess|\.user\.ini|[^/]*\.(ph(p\d?|tml?|ps|ar)|inc))$~i', $rel ) ) {
				$this->no( $kind, $raw, __( 'Leaving this out would hide too much from the check.', 'alastor' ) );
			} elseif ( sanitize_text_field( $rel ) !== $rel ) {
				$this->no( $kind, $raw, __( 'The name has characters that the settings of ALASTOR cannot hold.', 'alastor' ) );
			} elseif ( in_array( strtolower( $rel ), $have, true ) ) {
				$this->add( $kind, $rel, [ 'state' => 'have' ] );
			} else {
				$this->add( $kind, $rel, [ 'selected' => false, 'note' => __( 'ALASTOR would not check anything in here. Take it over only if you know why it is on the list.', 'alastor' ), 'do' => [ 'type' => 'entry', 'section' => $section, 'key' => 'exclude' ] ] );
			}
		}
	}

	private function mail( array $list ): void {
		$have  = array_map( 'strtolower', array_map( 'strval', (array) Settings::get( 'notifications.recipients', [] ) ) );
		$admin = (string) get_option( 'admin_email' );
		foreach ( array_unique( array_map( 'strtolower', $list ) ) as $mail ) {
			if ( ! is_email( $mail ) ) {
				$this->no( 'mail', $mail, __( 'Not an email address.', 'alastor' ) );
			} elseif ( in_array( $mail, $have, true ) || ( ! $have && strtolower( $admin ) === $mail ) ) {
				$this->add( 'mail', $mail, [ 'state' => 'have' ] );
			} else {
				$this->add( 'mail', $mail, [
					'do'   => [ 'type' => 'entry', 'section' => 'notifications', 'key' => 'recipients' ],
					/* translators: %s: email address. */
					'note' => $have ? '' : sprintf( __( 'ALASTOR writes to %s now. That address stays on the list.', 'alastor' ), $admin ),
				] );
			}
		}
	}

	/** Changes when a value here or in the other plugin changes. */
	public static function state( array $items ): string {
		return hash( 'sha256', (string) wp_json_encode( array_map( static fn( $i ) => [ $i['id'], $i['state'], $i['do'] ], $items ) ) );
	}
}
