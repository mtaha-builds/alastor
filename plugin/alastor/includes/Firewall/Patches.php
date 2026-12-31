<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

use Alastor\Core\Rules;

defined( 'ABSPATH' ) || exit;

/**
 * Virtual patches: a rule for one known hole in one component, used only while
 * an affected version is installed and active. Data only, no code.
 */
final class Patches {

	private const OPTION = 'alastor_fw_patches';

	public static function hooks(): void {
		$refresh = [ self::class, 'refresh' ];
		foreach ( [ 'activated_plugin', 'deactivated_plugin', 'switch_theme', 'upgrader_process_complete' ] as $hook ) {
			add_action( $hook, static fn() => self::refresh(), 99, 0 );
		}
		add_action( 'alastor_rules_changed', static fn() => self::refresh(), 99, 0 ); // A rule pack can bring patches for what is installed.
		add_action( 'admin_init', static function () use ( $refresh ): void {
			$s = get_option( self::OPTION, [] );
			if ( ! is_array( $s ) || ( $s['at'] ?? 0 ) < time() - HOUR_IN_SECONDS || ( $s['v'] ?? '' ) !== ALASTOR_VERSION ) {
				$refresh();
			}
		} );
	}

	/** Finds the components that need a patch. */
	public static function refresh(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		wp_clean_plugins_cache( false );
		$versions = [];
		foreach ( get_plugins() as $file => $data ) {
			if ( is_plugin_active( $file ) ) {
				$versions[ 'plugin:' . strtok( $file, '/' ) ] = (string) $data['Version'];
			}
		}
		foreach ( array_unique( [ get_stylesheet(), get_template() ] ) as $slug ) {
			$versions[ 'theme:' . $slug ] = (string) wp_get_theme( $slug )->get( 'Version' );
		}
		$on = self::applicable( $versions );
		update_option( self::OPTION, [ 'at' => time(), 'v' => ALASTOR_VERSION, 'on' => $on ], true );
		return $on;
	}

	/**
	 * @param array<string,string> $versions 'plugin:slug' or 'theme:slug' => version.
	 * @return array<string,string> Patch id => installed version.
	 */
	public static function applicable( array $versions ): array {
		$on = [];
		foreach ( Rules::load( 'firewall/patches' ) as $id => $p ) {
			$v = $versions[ $p['component'] ] ?? '';
			foreach ( '' === $v ? [] : $p['affected'] as [ $from, $before ] ) {
				if ( version_compare( $v, $from, '>=' ) && version_compare( $v, $before, '<' ) ) {
					$on[ $id ] = $v;
				}
			}
		}
		return $on;
	}

	/** @return array<string,string> */
	public static function active(): array {
		$s = get_option( self::OPTION, [] );
		return is_array( $s ) ? (array) ( $s['on'] ?? [] ) : [];
	}

	/** @return array[] */
	public static function match( Request $r, string $trust, ?array $active = null ): array {
		$active ??= self::active();
		if ( ! $active ) {
			return [];
		}
		$hits = [];
		foreach ( array_intersect_key( Rules::load( 'firewall/patches' ), $active ) as $p ) {
			$found = self::fits( $r, $p['when'], $trust );
			if ( null !== $found ) {
				$hits[] = Engine::hit( $p, $found[0], $found[1], $found[2] );
			}
		}
		return $hits;
	}

	/** The patches in use that help only when the firewall starts before other plugins. */
	public static function early(): array {
		$active = self::active();
		return $active ? array_intersect_key( $active, array_filter( Rules::load( 'firewall/patches' ), static fn( $p ) => ! empty( $p['early'] ) ) ) : [];
	}

	/**
	 * "when" is one set of conditions, or a list of sets of which one is enough. All conditions of a set must fit.
	 *
	 * @return array{0:string,1:string,2:string}|null Place, field and value of the match.
	 */
	private static function fits( Request $r, array $when, string $trust ): ?array {
		foreach ( array_is_list( $when ) ? $when : [ $when ] as $set ) {
			$found = is_array( $set ) ? self::set_fits( $r, $set, $trust ) : null;
			if ( $found ) {
				return $found;
			}
		}
		return null;
	}

	/**
	 * visitor: only people who may not write posts. route, path, uri: patterns for the REST route, the decoded path and
	 * the address as it was sent. header: a header that is present. headers: rows of name with "value" or "not", in
	 * exact case; a missing header is ''. cookies: names that are all present. cookie: patterns for name and value.
	 * field, value: one field of the form or the address. fields: rows of name and value that must all be
	 * found; with "clean" the value is also compared after the text cleaning of WordPress. A body whose fields
	 * could not be read fits when the route is given: a large body must not be a way around the patch.
	 */
	private static function set_fits( Request $r, array $when, string $trust ): ?array {
		// A rule with a condition from a later version would stop too much without it.
		if ( array_diff_key( $when, array_flip( [ 'visitor', 'route', 'path', 'uri', 'header', 'headers', 'cookies', 'cookie', 'field', 'value', 'fields' ] ) ) ) {
			return null;
		}
		if ( ! empty( $when['visitor'] ) && '' !== $trust ) {
			return null;
		}
		$found = null;
		if ( isset( $when['route'] ) ) {
			$route = array_values( array_filter( $r->rest_routes(), static fn( $one ) => self::is( $when['route'], $one ) ) )[0] ?? null;
			if ( null === $route ) {
				return null;
			}
			$found = [ 'path', '', $route ];
		}
		foreach ( [ 'path' => $r->path, 'uri' => $r->uri ] as $key => $text ) {
			if ( isset( $when[ $key ] ) ) {
				if ( ! self::is( $when[ $key ], $text ) ) {
					return null;
				}
				$found = [ 'path', '', Text::snippet( $r->path, $r->path, '' ) ];
			}
		}
		if ( isset( $when['header'] ) ) {
			if ( '' === $r->header( $when['header'] ) ) {
				return null;
			}
			$found = [ 'header', $when['header'], '' ];
		}
		foreach ( $when['headers'] ?? [] as $h ) {
			$text = $r->header( $h['name'] );
			// A pattern that does not work never counts as "not found".
			if ( isset( $h['value'] ) ? ! self::is( $h['value'], $text, '' ) : 0 !== preg_match( Rules::regex( $h['not'] ?? '' ), $text ) ) {
				return null;
			}
			$found = [ 'header', $h['name'], '' ];
		}
		foreach ( $when['cookies'] ?? [] as $name ) {
			if ( ! isset( $r->cookies[ $name ] ) ) {
				return null;
			}
			$found = [ 'cookie', $name, '' ];
		}
		if ( isset( $when['cookie'] ) ) {
			$hit = null;
			foreach ( $r->cookies as $name => $text ) {
				if ( is_string( $text ) && self::is( $when['cookie']['name'], (string) $name ) && self::is( $when['cookie']['value'] ?? '^', $text ) ) {
					$hit = [ 'cookie', substr( (string) $name, 0, 200 ), '' ];
					break;
				}
			}
			if ( ! $hit ) {
				return null;
			}
			$found = $hit;
		}
		$fields = $when['fields'] ?? [];
		if ( isset( $when['field'] ) ) {
			$fields[] = [ 'name' => $when['field'], 'value' => $when['value'] ?? null ];
		}
		foreach ( $fields as $f ) {
			$found = self::field( $r, $f ) ?? ( $r->unread && isset( $when['route'] ) ? [ 'body', '', '' ] : null );
			if ( ! $found ) {
				return null;
			}
		}
		return $found;
	}

	/** @return array{0:string,1:string,2:string}|null */
	private static function field( Request $r, array $f ): ?array {
		foreach ( $r->fields() as [ $target, $name, $raw ] ) {
			if ( ! self::is( $f['name'], $name ) ) {
				continue;
			}
			// As sent as well: what is a disguise for one plugin is a plain part of the text for another.
			if ( ! isset( $f['value'] ) || self::is( $f['value'], $raw ) || self::is( $f['value'], Text::normal( $raw ) ) || ( ! empty( $f['clean'] ) && self::is( $f['value'], self::clean( $raw ) ) ) ) {
				return [ $target, substr( $name, 0, 300 ), '' ];
			}
		}
		return null;
	}

	/** The text as a plugin gets it from the usual cleaning of WordPress. What is taken out there can be a disguise. */
	private static function clean( string $raw ): string {
		$t = str_replace( '\\', '', $raw );
		if ( ! strpbrk( $t, '<%' ) ) {
			return trim( $t );
		}
		if ( strlen( $t ) <= 16384 ) {
			return str_replace( '\\', '', sanitize_text_field( $t ) );
		}
		// The function of WordPress needs very long for a long text full of "<". This does nearly the same.
		$t = (string) preg_replace( [ '~<(script|style)[^<>]*+>.{0,2000}?</\1>~is', '~<[^<>]*+>~' ], '', $t );
		$i = 0;
		do {
			$t = (string) preg_replace( '/%[a-f0-9]{2}/i', '', $t, -1, $n );
		} while ( $n && ++$i < 10 );
		return trim( $t );
	}

	private static function is( string $pattern, string $text, string $flags = 'i' ): bool {
		return 1 === preg_match( Rules::regex( $pattern, $flags ), $text );
	}
}
