<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Persistence;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Findings;
use Alastor\Core\Host;
use Alastor\Core\Paths;
use Alastor\Core\Redact;
use Alastor\Core\Rules;

defined( 'ABSPATH' ) || exit;

/**
 * The list of surfaces, and what they share: reading code as text and naming where a file belongs.
 */
final class Surfaces {

	private const MAX_READ = 2097152;

	/** Capabilities that let someone take over or run code. */
	public const POWER = [ 'manage_options', 'create_users', 'edit_users', 'promote_users', 'delete_users', 'install_plugins', 'activate_plugins', 'edit_plugins', 'update_plugins', 'install_themes', 'edit_themes', 'switch_themes', 'update_core', 'edit_files', 'unfiltered_upload', 'alastor_manage' ];

	/** @return array<string,Surface> */
	public static function all(): array {
		$list = [ new MuPlugins(), new DropIns(), new PluginList(), new WritableCode(), new ServerFiles(), new ConfigFile(), new CronEvents(), new SiteSettings() ];
		$list = (array) apply_filters( 'alastor_persistence_surfaces', $list );
		$out  = [];
		foreach ( $list as $s ) {
			if ( $s instanceof Surface ) {
				$out[ $s->id() ] = $s;
			}
		}
		return $out;
	}

	public static function signal( string $rule, string $title, string $severity, string $confidence, string $text = '' ): array {
		return [ 'rule' => $rule, 'title' => $title, 'severity' => $severity, 'confidence' => $confidence, 'text' => $text ];
	}

	/**
	 * A file of the hosting company stays in the list, without alarm and without actions: this site can neither
	 * have changed it nor change it back. As soon as something else lies in its place, it is a change again.
	 */
	public static function hosted( array $item, string $path, bool $outside = false ): array {
		if ( ! ( $outside ? Host::owns_outside( $path ) : Host::owns( $path ) ) ) {
			return $item;
		}
		return [
			'hosted'         => true,
			'hash'           => 'host:' . basename( $path ),
			'data'           => [ 'host' => true, 'note' => Host::note() ] + $item['data'],
			'signals'        => [],
			'actions'        => [],
			'recommendation' => '',
			'limitation'     => '',
		] + $item;
	}

	/** Matches of the rule file in a text. $where is file, snippet, option or post. */
	public static function code( string $text, string $where ): array {
		$out = [];
		$old = ini_set( 'pcre.backtrack_limit', '400000' ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- A limit for one check, put back afterwards.
		foreach ( Rules::load( 'persistence/code' ) as $rule ) {
			if ( ! in_array( $where, (array) ( $rule['where'] ?? [] ), true ) ) {
				continue;
			}
			$at = null;
			foreach ( $rule['regexes'] ?? [ $rule['regex'] ?? '' ] as $regex ) {
				if ( '' === $regex || 1 !== @preg_match( $regex, $text, $m, PREG_OFFSET_CAPTURE ) ) { // phpcs:ignore
					$at = null;
					break;
				}
				$at ??= $m[0][1];
			}
			if ( null !== $at ) {
				$line  = substr_count( $text, "\n", 0, $at ) + 1;
				$out[] = self::signal( $rule['id'], $rule['title'], $rule['severity'], $rule['confidence'], sprintf( /* translators: 1: line number, 2: short piece of code. */ __( 'Line %1$d: %2$s', 'alastor' ), $line, self::piece( $text, $at ) ) );
			}
		}
		if ( false !== $old ) {
			ini_set( 'pcre.backtrack_limit', $old ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- A limit for one check, put back afterwards.
		}
		return $out;
	}

	/** Short, redacted piece of text around a position. */
	public static function piece( string $text, int $at, int $max = 140 ): string {
		$start = strrpos( substr( $text, 0, $at ), "\n" );
		$start = false === $start ? 0 : $start + 1;
		if ( $at - $start > 40 ) {
			$start = $at - 40;
		}
		$part = (string) preg_split( '/\R/', substr( $text, $start, $max * 3 ) )[0];
		$part = Redact::text( wp_check_invalid_utf8( $part, true ) );
		$part = trim( (string) preg_replace( '/\s+/', ' ', $part ) );
		return mb_strlen( $part ) > $max ? mb_substr( $part, 0, $max ) . '...' : $part;
	}

	/**
	 * Reads a file as text.
	 *
	 * @return array{text:string,sha256:string,size:int,mtime:int,cut:bool}|null Null when it cannot be read.
	 */
	public static function file( string $path ): ?array {
		$text = @file_get_contents( $path, false, null, 0, self::MAX_READ ); // phpcs:ignore
		$sha  = @hash_file( 'sha256', $path ); // phpcs:ignore
		if ( false === $text || false === $sha ) {
			return null;
		}
		$size = (int) filesize( $path );
		return [ 'text' => $text, 'sha256' => $sha, 'size' => $size, 'mtime' => (int) filemtime( $path ), 'cut' => $size > self::MAX_READ ];
	}

	/**
	 * What PHP text can do: "empty" (nothing but comments), "data" (only returns fixed values), or "code".
	 */
	public static function kind_of_php( string $text ): string {
		$kind   = 'empty';
		$tokens = token_get_all( $text );
		$count  = count( $tokens );
		for ( $i = 0; $i < $count; $i++ ) {
			$t  = $tokens[ $i ];
			$id = is_array( $t ) ? $t[0] : $t;
			if ( in_array( $id, [ T_OPEN_TAG, T_CLOSE_TAG, T_COMMENT, T_DOC_COMMENT, T_WHITESPACE ], true ) || ( T_INLINE_HTML === $id && '' === trim( $t[1] ) ) ) {
				continue;
			}
			if ( T_STRING === $id && in_array( strtolower( $t[1] ), [ 'true', 'false', 'null' ], true ) ) {
				continue;
			}
			// "if ( ! defined( 'ABSPATH' ) ) exit;" and "defined( 'ABSPATH' ) || exit;" do nothing else.
			if ( T_STRING === $id && 'defined' === strtolower( $t[1] ) || in_array( $id, [ T_IF, T_EXIT, T_BOOLEAN_OR, T_LOGICAL_OR, '!', '{', '}' ], true ) ) {
				continue;
			}
			if ( in_array( $id, [ T_RETURN, T_ARRAY, T_CONSTANT_ENCAPSED_STRING, T_LNUMBER, T_DNUMBER, T_DOUBLE_ARROW, '[', ']', '(', ')', ',', ';', '-', '.' ], true ) ) {
				if ( T_RETURN === $id ) {
					$kind = 'data';
				}
				continue;
			}
			return 'code';
		}
		return $kind;
	}

	/** Where a PHP callback was defined: file, line, and who owns it (core, plugin, theme, mu-plugin, writable, eval, outside, php). */
	public static function origin( mixed $callback ): array {
		$name = is_string( $callback ) ? $callback : ( is_array( $callback ) && isset( $callback[0], $callback[1] ) ? ( is_object( $callback[0] ) ? get_class( $callback[0] ) : (string) $callback[0] ) . '::' . ( is_string( $callback[1] ) ? $callback[1] : '?' ) : __( 'function without a name', 'alastor' ) );
		$name = (string) preg_replace( '/@anonymous.*/s', '@anonymous', $name );
		try {
			if ( is_array( $callback ) ) {
				$r = new \ReflectionMethod( $callback[0], $callback[1] );
			} elseif ( is_string( $callback ) && str_contains( $callback, '::' ) ) {
				$r = new \ReflectionMethod( ...explode( '::', $callback, 2 ) );
			} elseif ( is_object( $callback ) && ! $callback instanceof \Closure ) {
				$r = new \ReflectionMethod( $callback, '__invoke' );
			} else {
				$r = new \ReflectionFunction( $callback );
			}
			$file = $r->getFileName();
			return [ 'name' => $name, 'line' => (int) $r->getStartLine() ] + ( $file ? self::owner( $file ) : [ 'owner' => 'php', 'label' => 'PHP', 'path' => '' ] );
		} catch ( \Throwable ) {
			return [ 'name' => $name, 'line' => 0, 'owner' => 'missing', 'label' => __( 'not defined', 'alastor' ), 'path' => '' ];
		}
	}

	/** @return array{owner:string,label:string,path:string} */
	public static function owner( string $file ): array {
		if ( str_contains( $file, "eval()'d code" ) ) {
			return [ 'owner' => 'eval', 'label' => __( 'text that was run as code', 'alastor' ), 'path' => Paths::rel( (string) preg_replace( '/\(\d+\) : eval\(\)\'d code.*$/s', '', $file ) ) ];
		}
		$path = str_replace( '\\', '/', $file );
		$own  = rtrim( str_replace( '\\', '/', (string) realpath( ALASTOR_DIR ) ), '/' ) . '/';
		if ( 0 === strncasecmp( $path, $own, strlen( $own ) ) ) {
			return [ 'owner' => 'plugin', 'label' => 'ALASTOR', 'path' => 'wp-content/plugins/alastor/' . substr( $path, strlen( $own ) ) ];
		}
		$norm = static fn( string $p ): string => rtrim( str_replace( '\\', '/', $p ), '/' ) . '/';
		$rel  = Paths::rel( $path );
		foreach ( [ 'mu-plugin' => $norm( WPMU_PLUGIN_DIR ), 'plugin' => $norm( WP_PLUGIN_DIR ), 'theme' => $norm( get_theme_root() ) ] as $kind => $dir ) {
			if ( 0 === strncasecmp( $path, $dir, strlen( $dir ) ) ) {
				return [ 'owner' => $kind, 'label' => explode( '/', substr( $path, strlen( $dir ) ) )[0], 'path' => $rel ];
			}
		}
		if ( 0 === strncasecmp( $path, $norm( WP_CONTENT_DIR ), strlen( $norm( WP_CONTENT_DIR ) ) ) ) {
			$name = substr( $path, strlen( $norm( WP_CONTENT_DIR ) ) );
			return str_contains( $name, '/' ) ? [ 'owner' => 'writable', 'label' => __( 'a writable folder', 'alastor' ), 'path' => $rel ] : [ 'owner' => 'dropin', 'label' => $name, 'path' => $rel ];
		}
		if ( 0 === strncasecmp( $path, $norm( ABSPATH ), strlen( $norm( ABSPATH ) ) ) ) {
			return [ 'owner' => 'core', 'label' => 'WordPress', 'path' => $rel ];
		}
		return [ 'owner' => 'outside', 'label' => __( 'outside this site', 'alastor' ), 'path' => $path ];
	}

	/** Raw value of an option, past every filter that code on the site may have added. */
	public static function raw_option( string $name ): ?string {
		global $wpdb;
		$value = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM $wpdb->options WHERE option_name = %s", $name ) );
		return null === $value ? null : (string) $value;
	}

	/** Reads stored PHP data without creating any object. */
	public static function plain( ?string $value ): mixed {
		return is_string( $value ) && is_serialized( $value ) ? @unserialize( trim( $value ), [ 'allowed_classes' => false ] ) : $value; // phpcs:ignore
	}

	/** The strongest of several signals. */
	public static function top( array $signals ): ?array {
		usort( $signals, static fn( $a, $b ) => [ Findings::SEVERITIES[ $b['severity'] ], - array_search( $b['confidence'], Findings::CONFIDENCES, true ) ] <=> [ Findings::SEVERITIES[ $a['severity'] ], - array_search( $a['confidence'], Findings::CONFIDENCES, true ) ] );
		return $signals[0] ?? null;
	}
}
