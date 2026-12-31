<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Integrity;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Audit;
use Alastor\Core\Budget;
use Alastor\Core\Findings;
use Alastor\Core\Host;
use Alastor\Core\Paths;
use Alastor\Core\Settings;
use Alastor\Core\Vault;

defined( 'ABSPATH' ) || exit;

/**
 * Compares one part of the site with its list. Works in slices: open(),
 * advance() until it returns true, close().
 */
final class Checker {

	public const STATES = [ 'modified', 'missing', 'unexpected', 'unreadable', 'unchecked' ];

	/** Findings per part and run. Beyond this one finding speaks for the rest. */
	private const MAX_FINDINGS = 200;

	/** Stands behind the hash of a file that the first check saw and that is listed until somebody accepts it. */
	private const SEEN = '?';

	/** Reasons to list a file as information only. */
	private const KNOWN = [ 'keys', 'known' ];

	/** Files that are named without an alarm. They are counted apart, so many of them do not hide a real change. */
	private const NAMED = [ 'comments', 'first', 'keys', 'known' ];

	/** @var array<string,array> List of the last part, so a slice reads it once. */
	private static array $lists = [];

	/** @return array Small state that open(), advance() and close() share. */
	public static function open( array $def, int $run, bool $refresh = false ): array {
		$row = Store::component( $def );
		$id  = $row['id'];
		$ref = Reference::resolve( $def, $refresh );
		$at  = [
			'id'       => $id,
			'run'      => $run,
			'skip'     => false,
			'origin'   => $ref['origin'],
			'owner'    => $ref['owner'],
			'source'   => $ref['source'],
			'why'      => $ref['why'],
			'ref_at'   => $ref['at'],
			'base'     => 0,
			'moved'    => '',
			'lost'     => 'local' === $ref['origin'] && in_array( $row['origin'], [ 'official', 'package' ], true ),
			'new_part' => ! empty( $row['fresh'] ) && self::ran_before(),
			'dir'      => 0,
			'walk'     => [],
			'todo'     => $def['files'],
			'part'     => 0,
			'ok'       => 0,
			'other'    => 0,
			'excluded' => 0,
			'findings' => 0,
			'named'    => 0,
			'more'     => 0,
			'blind'    => [],
		];
		if ( 'unavailable' === $ref['origin'] ) {
			// Nothing is known now. What an earlier check found stays, marked as old.
			Store::update( $id, [ 'state' => 'unavailable', 'error' => $ref['error'] ] );
			return [ 'skip' => true ] + $at;
		}
		foreach ( $def['dirs'] as $dir ) {
			if ( in_array( $def['type'], [ 'plugin', 'theme' ], true ) && ( Paths::is_link( $dir ) || null === Paths::safe( $dir ) ) ) {
				$item = self::blank( 'unchecked', $ref['origin'], 'link' );
				Store::put_item( $id, Paths::rel( $dir ), $item, $run );
				Store::sweep( $id, $run, __( 'The folder is a link and is not checked.', 'alastor' ), '' );
				Store::update( $id, [ 'state' => 'unchecked', 'origin' => $ref['origin'], 'why' => 'link', 'source' => '', 'error' => '', 'version' => $def['version'], 'files' => 0, 'checked_at' => time() ] );
				return [ 'skip' => true ] + $at;
			}
		}
		if ( 'local' === $ref['origin'] ) {
			$base        = Store::base( $id );
			$at['base']  = $base['id'] ?? 0;
			$at['moved'] = $base && $base['version'] !== $def['version'] ? $base['version'] : '';
			Store::drop_list( 'work:' . $id );
		}
		return $at;
	}

	/** Reads files until the budget is used up. True when all were read. */
	public static function advance( array $def, array &$at, Budget $b ): bool {
		if ( $at['skip'] ) {
			return true;
		}
		$list = self::list_for( $at );
		$snap = [];
		$mine = Targets::excluded();
		$done = false;
		while ( true ) {
			while ( $at['todo'] ) {
				self::file( $def, $at, (string) array_shift( $at['todo'] ), $list, $snap );
				if ( ! $b->ok() ) {
					break 2;
				}
			}
			if ( ! isset( $def['dirs'][ $at['dir'] ] ) ) {
				$done = true;
				break;
			}
			$w          = Paths::walk( $def['dirs'][ $at['dir'] ], $at['walk'], $b, [ 'max' => 200, 'exclude' => array_merge( $mine, $def['exclude'] ) ] ); // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- A list of folders for the walk through the files, not a query for posts.
			$at['walk'] = $w['state'];
			$at['todo'] = $w['files'];
			foreach ( $w['skipped'] as $s ) {
				self::skipped( $def, $at, $s, $mine );
			}
			if ( $w['done'] ) {
				++$at['dir'];
				$at['walk'] = [];
			}
			if ( ! $b->ok() ) {
				break;
			}
		}
		if ( $snap ) {
			Store::put_part( 'work:' . $at['id'], $at['part']++, $snap );
		}
		return $done;
	}

	/** Finds missing files, closes what is no longer true and saves the result of the part. */
	public static function close( array $def, array $at ): void {
		if ( $at['skip'] ) {
			return;
		}
		$id   = $at['id'];
		$now  = time();
		$list = self::list_for( $at );
		$row  = Store::by_id( $id );
		$data = [];
		if ( 'local' === $at['origin'] ) {
			$snap = Store::get_list( 'work:' . $id ) ?? [];
			Store::put_list( 'snap:' . $id, $snap );
			Store::drop_list( 'work:' . $id );
			$data['snap_at'] = $now;
			if ( ! $at['base'] ) {
				// Code has no place among uploads, so what is there now is shown and not taken as normal.
				$first = 'area:uploads' === $def['key'] ? array_filter( $snap, static fn( $p ) => self::harmless( $def['base'] . '/' . $p ), ARRAY_FILTER_USE_KEY ) : $snap;
				foreach ( $first as $rel => $hashes ) {
					if ( self::stranger( $def, (string) $rel ) ) {
						$first[ $rel ][] = self::SEEN;
					}
				}
				Store::add_base( $id, $def['version'], $at['new_part'] ? 'new_part' : 'first_check', '', $first, $now, self::copies( $def, $first ) );
				Store::log( $id, 'baseline', '', '', '', __( 'First baseline, recorded by ALASTOR and not reviewed.', 'alastor' ) );
				$list = $first;
			}
		}
		foreach ( $list as $rel => $hashes ) {
			$full = self::full( $def, (string) $rel );
			if ( ! is_file( $full ) && ! Reference::may_miss( $hashes ) && ! in_array( self::SEEN, $hashes, true ) && ! self::blind( $at, $full ) && ! ( 'local' === $at['origin'] && ! empty( $snap[ $rel ] ) ) ) {
				self::put( $def, $at, $full, [ 'minor' => (int) self::minor( $def, 'missing', (string) $rel, $full, $at['origin'] ), 'expected' => (string) $hashes[0] ] + self::blank( 'missing', $at['origin'] ) );
			}
		}
		Store::sweep( $id, $at['run'], __( 'The newest check no longer finds a difference.', 'alastor' ) );
		$counts = Store::items( [ 'component' => $id, 'important' => true, 'per_page' => 1 ] )['total'];
		$data  += [
			'state'      => $counts ? 'changed' : 'ok',
			'origin'     => $at['origin'],
			'source'     => $at['source'],
			'why'        => $at['why'],
			'error'      => '',
			'version'    => $def['version'],
			'files'      => $at['ok'],
			'other'      => $at['other'],
			'excluded'   => $at['excluded'],
			'ref_at'     => $at['ref_at'],
			'checked_at' => $now,
		];
		if ( $row['version'] !== $def['version'] && $row['checked_at'] ) {
			/* translators: 1: old version, 2: new version. */
			Store::log( $id, 'version', '', '', '', sprintf( __( 'Version %1$s became %2$s.', 'alastor' ), $row['version'] ?: '?', $def['version'] ?: '?' ) );
		}
		$note = self::part_finding( $def, $at, $counts );
		$old  = (int) $row['finding_id'];
		if ( $old && $old !== $note ) {
			Store::resolve( $old, __( 'The newest check no longer finds this.', 'alastor' ) );
		}
		Store::update( $id, $data + [ 'finding_id' => $note ] );
	}

	/** Checks a small part at once, without a job. */
	public static function now( string $key ): bool {
		$def = Targets::get( $key );
		if ( ! $def ) {
			return false;
		}
		$at = self::open( $def, time() );
		$b  = new Budget( 20 );
		while ( ! self::advance( $def, $at, $b ) ) {
			if ( ! $b->ok() ) {
				return false;
			}
		}
		self::close( $def, $at );
		return true;
	}

	/** Full path of a file in a list. Watched files outside the folder keep their full path. */
	public static function full( array $def, string $rel ): string {
		return preg_match( '~^([A-Za-z]:)?/~', $rel ) ? $rel : $def['base'] . '/' . $rel;
	}

	public static function inner( array $def, string $full ): string {
		$base = $def['base'] . '/';
		return 0 === strncasecmp( $full, $base, strlen( $base ) ) ? substr( $full, strlen( $base ) ) : $full;
	}

	private static function file( array $def, array &$at, string $full, array $list, array &$snap ): void {
		$rel  = self::inner( $def, $full );
		$name = basename( $rel );
		if ( $def['code'] && ! preg_match( Targets::CODE, $name ) && ( 'area:uploads' === $def['key'] || ! preg_match( '/\.(m?js|html?)$/i', $name ) ) ) {
			++$at['other'];
			return;
		}
		clearstatcache( true, $full );
		$size = @filesize( $full ); // phpcs:ignore -- a vanished file is handled below.
		$base = self::blank( '', $at['origin'] );
		if ( false !== $size ) {
			$base = [ 'size' => $size, 'mtime' => (int) @filemtime( $full ), 'perms' => substr( sprintf( '%o', (int) @fileperms( $full ) ), -4 ) ] + $base; // phpcs:ignore
		}
		if ( $size > (int) Settings::get( 'integrity.max_mb', 200 ) * MB_IN_BYTES ) {
			$at['blind'][] = $full;
			self::put( $def, $at, $full, [ 'state' => 'unchecked', 'why' => 'too_large' ] + $base );
			return;
		}
		$have = [];
		$hash = static function ( string $algo ) use ( $full, &$have ): string {
			return $have[ $algo ] ??= (string) @hash_file( $algo, $full ); // phpcs:ignore -- unreadable files give an empty text.
		};
		if ( false === $size && ! file_exists( $full ) ) {
			return; // Gone since the folder was read; the missing check decides.
		}
		if ( '' === $hash( isset( $list[ $rel ] ) && 32 === strlen( $list[ $rel ][0] ) ? 'md5' : 'sha256' ) ) {
			$at['blind'][] = $full;
			self::put( $def, $at, $full, [ 'state' => 'unreadable' ] + $base );
			return;
		}
		if ( class_exists( \Alastor\Firewall\Early::class ) && \Alastor\Firewall\Early::is_ours( $full ) ) {
			return; // Files of the start before WordPress change all the time. A foreign change in them is still reported.
		}
		++$at['ok'];
		$local = 'local' === $at['origin'];
		$first = false;
		if ( $local ) {
			$snap[ $rel ] = [ $hash( 'sha256' ) ];
			$first        = ! $at['base'] && self::stranger( $def, $rel );
			if ( ! $at['base'] && ! $first && ( 'area:uploads' !== $def['key'] || self::harmless( $full ) ) ) {
				return;
			}
		}
		if ( isset( $list[ $rel ] ) ) {
			$same  = Reference::matches( $list[ $rel ], $hash );
			$first = $same && in_array( self::SEEN, $list[ $rel ], true );
			if ( $same && ! $first ) {
				return;
			}
			$state = $same ? 'unexpected' : 'modified';
		} else {
			$state = 'unexpected';
		}
		if ( Host::owns( $full ) ) { // Listed, but no alarm: the host changed it, and nobody on this site can.
			self::put( $def, $at, $full, [ 'state' => 'unchecked', 'why' => 'host' ] + $base );
			return;
		}
		$why = 'unexpected' === $state ? self::note( $def, $rel, $full, $local, $first ) : '';
		self::put( $def, $at, $full, [
			'state'    => $state,
			'why'      => $why,
			'minor'    => (int) ( '' === $why ? self::minor( $def, $state, $rel, $full, $at['origin'] ) : in_array( $why, self::KNOWN, true ) ),
			'expected' => 'unexpected' === $state ? '' : (string) $list[ $rel ][0],
			'hash'     => $hash( 'sha256' ),
		] + $base );
	}

	/** Answers the return watch: does the file have the content it should have? Without a match the general check decides. */
	public static function recheck( $result, $finding, $was ) {
		$want = is_array( $finding ) ? strtolower( (string) ( $finding['evidence']['expected'] ?? '' ) ) : '';
		$kind = [ 32 => 'md5', 64 => 'sha256' ][ strlen( $want ) ] ?? '';
		if ( null !== $result || '' === $kind || 'integrity' !== $finding['module'] || 'file' !== $finding['object_type'] ) {
			return $result;
		}
		$path = Paths::safe( $finding['object'] );
		if ( null === $path || ! is_file( $path ) || ! is_readable( $path ) || ! hash_equals( $want, (string) hash_file( $kind, $path ) ) ) {
			return $result;
		}
		return [ 'state' => 'clean', 'detail' => __( 'The file has the expected content.', 'alastor' ) ];
	}

	private static function skipped( array $def, array &$at, array $s, array $mine ): void {
		if ( 'gone' === $s['reason'] ) {
			return;
		}
		$at['blind'][] = $s['path'];
		if ( 'excluded' === $s['reason'] ) {
			$rel = Paths::rel( $s['path'] );
			foreach ( $def['exclude'] as $own ) {
				if ( 0 === strcasecmp( $own, $rel ) ) {
					return; // Another part covers it.
				}
			}
			++$at['excluded'];
			return;
		}
		self::put( $def, $at, $s['path'], self::blank( 'unreadable' === $s['reason'] ? 'unreadable' : 'unchecked', $at['origin'], $s['reason'] ) );
	}

	private static function put( array $def, array &$at, string $full, array $data ): void {
		$rel  = Paths::rel( $full );
		$item = Store::put_item( $at['id'], $rel, $data + [ 'minor' => 0, 'why' => '' ], $at['run'] );
		if ( ( $item['minor'] && ! in_array( $item['why'], self::KNOWN, true ) ) || 'unchecked' === $item['state'] ) {
			Store::set_finding( $item, 0 );
			return;
		}
		$named = 'unexpected' === $item['state'] && in_array( $item['why'], self::NAMED, true );
		$count = $named ? 'named' : 'findings';
		if ( '' !== $at['moved'] || ( $at[ $count ] ?? 0 ) >= self::MAX_FINDINGS ) {
			$at['more'] += $named ? 0 : 1;
			Store::set_finding( $item, 0 );
			return;
		}
		$at[ $count ] = ( $at[ $count ] ?? 0 ) + 1;
		Store::set_finding( $item, Findings::upsert( Texts::finding( $def, $item, $at['run'] ) ) );
	}

	/** One finding for the whole part, or 0. */
	private static function part_finding( array $def, array $at, int $counts ): int {
		$kind = match ( true ) {
			$at['lost']                              => 'unverifiable',
			'' !== $at['moved'] && $counts > 0       => 'version',
			$at['more'] > 0                          => 'many',
			$at['new_part'] && 'local' === $at['origin'] => 'new_part',
			default                                  => '',
		};
		if ( '' === $kind && 'local' === $at['origin'] ) {
			// A new part stays listed until somebody reviews its baseline.
			$base = Store::base( $at['id'] );
			$kind = 'new_part' === ( $base['source'] ?? '' ) ? 'new_part' : '';
			$row  = Store::by_id( $at['id'] );
			$old  = $row['finding_id'] ? Findings::get( $row['finding_id'] ) : null;
			if ( '' === $kind && $old && 'integrity.unverifiable' === $old['type'] && 'first_check' === ( $base['source'] ?? '' ) ) {
				$kind = 'unverifiable';
			}
		}
		return '' === $kind ? 0 : Findings::upsert( Texts::part( $def, $kind, 'new_part' === $kind ? $at + [ 'php' => self::php_files( $def, $at['id'] ) ] : $at, $counts ) );
	}

	/**
	 * PHP files in the first record of a part: files that do nothing last, then by depth. A large translation file
	 * comes before those, unread: this only sets the order, and reading many of them takes long.
	 *
	 * @return string[]
	 */
	private static function php_files( array $def, int $id ): array {
		$out = [];
		foreach ( array_keys( Store::get_list( 'base:' . ( Store::base( $id )['id'] ?? 0 ) ) ?? [] ) as $rel ) {
			if ( preg_match( Targets::PHP, (string) $rel ) ) {
				$full        = self::full( $def, (string) $rel );
				$large       = str_ends_with( strtolower( (string) $rel ), '.l10n.php' ) && @filesize( $full ) > 20000; // phpcs:ignore -- a vanished file is not large.
				$out[ $rel ] = [ $large ? 1 : 2 * (int) self::silent( $full ), substr_count( (string) $rel, '/' ), (string) $rel ];
			}
		}
		asort( $out );
		return array_map( 'strval', array_keys( $out ) );
	}

	/** True for a PHP file directly in the WordPress folder that WordPress does not bring. */
	private static function stranger( array $def, string $rel ): bool {
		return in_array( $def['key'], [ 'area:root', 'core' ], true ) && ! str_contains( $rel, '/' ) && preg_match( Targets::PHP, $rel ) && ! in_array( $rel, Targets::MAIN, true );
	}

	/**
	 * Why an unexpected PHP file is not an alarm but is still named: comments (it holds no code), first (it was in the main
	 * folder at the first check), known (a plugin on this site puts it there), keys (it only sets secret keys).
	 * Empty when the general rules decide.
	 */
	private static function note( array $def, string $rel, string $full, bool $local, bool $first ): string {
		$main = self::stranger( $def, $rel );
		if ( $main && self::only_keys( $full ) ) {
			return 'keys';
		}
		if ( $first ) {
			return isset( Targets::STARTS[ $rel ] ) && is_file( WP_PLUGIN_DIR . '/' . Targets::STARTS[ $rel ] ) ? 'known' : 'first';
		}
		// In a part without an official list the general rule stays: such a file is a minor difference.
		if ( ( $local && ! $main ) || ! preg_match( Targets::PHP, $rel ) || ! self::harmless( $full ) ) {
			return '';
		}
		return 'core' !== $def['type'] && self::silent( $full ) ? '' : 'comments';
	}

	/** True for the empty index.php that plugins and themes put into folders, and for a translation file that is plain data. */
	private static function silent( string $file ): bool {
		$name = strtolower( basename( $file ) );
		return ( str_ends_with( $name, '.l10n.php' ) || ( 'index.php' === $name && @filesize( $file ) <= 500 ) ) && self::harmless( $file ); // phpcs:ignore -- a vanished file is not harmless.
	}

	/** True for a PHP file that sets secret keys and does nothing else. Some hosts keep them in a file of their own beside wp-config.php. */
	private static function only_keys( string $file ): bool {
		if ( ! function_exists( 'token_get_all' ) || @filesize( $file ) > 20000 ) { // phpcs:ignore
			return false;
		}
		$text = '';
		try {
			foreach ( token_get_all( (string) @file_get_contents( $file ) ) as $t ) { // phpcs:ignore
				$text .= match ( is_array( $t ) ? $t[0] : 0 ) {
					T_COMMENT, T_DOC_COMMENT, T_WHITESPACE => '',
					T_CONSTANT_ENCAPSED_STRING             => preg_match( '/^.[A-Z_]+_(KEY|SALT).$/', $t[1] ) ? "\1" : "\2",
					default                                => trim( is_array( $t ) ? $t[1] : $t ),
				};
			}
		} catch ( \Throwable $e ) {
			return false;
		}
		return (bool) preg_match( '/^<\?php(define\(\x01,[\x01\x02]\);)+(\?>)?$/D', $text );
	}

	/** Differences that say little: documentation, system leftovers, plain data. They are listed without a finding. */
	private static function minor( array $def, string $state, string $rel, string $full, string $origin ): bool {
		$name = basename( $rel );
		if ( preg_match( '/^(\.DS_Store|Thumbs\.db|desktop\.ini)$/i', $name ) ) {
			return true;
		}
		$code = preg_match( Targets::CODE, $name );
		if ( ! $code && preg_match( '~^(readme|changelog|changes|license|licen[cs]e?|contributing|liesmich)[^/]*$~i', $name ) ) {
			return true;
		}
		if ( 'core' === $def['type'] && 'missing' === $state && 'wp-config-sample.php' === $rel ) {
			return true;
		}
		if ( $code && 'missing' !== $state && self::harmless( $full ) ) {
			return true;
		}
		$plain = ! $code && ! preg_match( Targets::SCRIPT, $name );
		return $plain && ( 'local' === $origin ? 'area:watch' !== $def['key'] : 'unexpected' === $state );
	}

	/** True for a PHP file that holds only comments or only a plain array, as translation files do. It is read, never run. */
	public static function harmless( string $file ): bool {
		$name = strtolower( basename( $file ) );
		if ( '.htaccess' === $name ) {
			$text = (string) @file_get_contents( $file, false, null, 0, 20000 ); // phpcs:ignore
			// Rules that only refuse a request, or hand it to this site's own index.php, change nothing else.
			$own  = preg_quote( (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH ), '~' );
			$text = (string) preg_replace( '~^\s*RewriteRule\s+\S+\s+("?' . $own . 'index\.php"?\s+\[L\]|-\s+\[(F|F,L|L,F)\])\s*$~mi', '', $text );
			return ! preg_match( '/php_value|php_flag|php_admin|sethandler|addhandler|addtype|forcetype|rewriterule|redirect|errordocument|action\s/i', $text );
		}
		if ( ! str_ends_with( $name, '.php' ) || ! function_exists( 'token_get_all' ) || @filesize( $file ) > 5 * MB_IN_BYTES ) { // phpcs:ignore
			return false;
		}
		$text = @file_get_contents( $file ); // phpcs:ignore
		if ( false === $text ) {
			return false;
		}
		if ( '' === trim( $text ) ) {
			return true;
		}
		$fine = [ T_OPEN_TAG, T_CLOSE_TAG, T_COMMENT, T_DOC_COMMENT, T_WHITESPACE ];
		if ( str_ends_with( $name, '.l10n.php' ) ) {
			$fine = array_merge( $fine, [ T_RETURN, T_ARRAY, T_DOUBLE_ARROW, T_CONSTANT_ENCAPSED_STRING, T_LNUMBER ] );
		} elseif ( strlen( $text ) > 20000 ) {
			return false;
		}
		try {
			foreach ( token_get_all( $text ) as $t ) {
				if ( is_array( $t ) ? ! in_array( $t[0], $fine, true ) && ! ( T_INLINE_HTML === $t[0] && '' === trim( $t[1] ) ) : ! str_contains( '[](),;.', $t ) ) {
					return false;
				}
			}
		} catch ( \Throwable $e ) {
			return false;
		}
		return true;
	}

	/**
	 * Takes the last seen state as the new baseline: the whole part, or one file.
	 *
	 * @return true|\WP_Error
	 */
	public static function accept( int $component_id, string $note = '', string $path = '' ): bool|\WP_Error {
		$row  = Store::by_id( $component_id );
		$def  = $row ? Targets::get( $row['ckey'] ) : null;
		$snap = $row ? Store::get_list( 'snap:' . $component_id ) : null;
		$base = $row ? Store::base( $component_id ) : null;
		if ( ! $def || 'local' !== $row['origin'] || null === $snap || ! $base ) {
			return new \WP_Error( 'alastor_no_baseline', __( 'This part has no baseline to update. Run a check first.', 'alastor' ), [ 'status' => 409 ] );
		}
		$files = $snap;
		if ( '' !== $path ) {
			$files = Store::get_list( 'base:' . $base['id'] ) ?? [];
			$rel   = self::inner( $def, Paths::abs( $path ) );
			if ( isset( $snap[ $rel ] ) ) {
				$files[ $rel ] = $snap[ $rel ];
			} else {
				unset( $files[ $rel ] );
			}
		}
		Store::add_base( $component_id, '' === $path ? $row['version'] : $base['version'], '' === $path ? 'accepted' : self::source( $base, 'accepted_file' ), $note, $files, $row['snap_at'], self::copies( $def, $files, $base['copies'] ) );
		$reason = __( 'Accepted as the new baseline.', 'alastor' );
		foreach ( '' === $path ? [ null ] : [ Store::item( $component_id, $path ) ] as $item ) {
			if ( $item ) {
				Store::remove_item( $item, $reason, 'accepted' );
			}
		}
		if ( '' === $path ) {
			// Unreadable and unchecked files stay listed.
			do {
				$set = Store::items( [ 'component' => $component_id, 'state' => [ 'modified', 'missing', 'unexpected' ], 'per_page' => 200 ] )['items'];
				foreach ( $set as $item ) {
					Store::remove_item( $item, $reason, 'accepted' );
				}
			} while ( $set );
			Store::resolve( $row['finding_id'], $reason );
			Store::update( $component_id, [ 'finding_id' => 0 ] );
			Store::log( $component_id, 'baseline', '', '', '', '' !== $note ? $note : $reason );
		}
		$left = Store::items( [ 'component' => $component_id, 'important' => true, 'per_page' => 1 ] )['total'];
		Store::update( $component_id, [ 'state' => $left ? 'changed' : 'ok' ] );
		Audit::log( 'integrity.baseline_accepted', '' === $path ? $row['name'] : $path, 'success', [ 'files' => count( $files ), 'note' => $note ], 'notice' );
		return true;
	}

	/** A small change to a baseline nobody reviewed does not make it a reviewed one. */
	private static function source( array $base, string $new ): string {
		return in_array( $base['source'], [ 'first_check', 'new_part' ], true ) ? $base['source'] : $new;
	}

	/** Takes files the owner just added to the watch list into its baseline, and drops the ones removed from it. */
	public static function rewatch(): void {
		$def  = Targets::get( 'area:watch' );
		$row  = Store::by_key( 'area:watch' );
		$base = $row ? Store::base( $row['id'] ) : null;
		if ( ! $def || ! $base ) {
			return; // The first check makes the baseline.
		}
		$old = Store::get_list( 'base:' . $base['id'] ) ?? [];
		$own = array_filter( array_map( static fn( $p ) => Paths::safe( (string) $p ), (array) Settings::get( 'integrity.watch', [] ) ) );
		$all = array_map( static fn( $f ) => self::inner( $def, $f ), $def['files'] );
		$new = array_filter( $old, static fn( $p ) => in_array( $p, $all, true ) || ! is_file( self::full( $def, $p ) ), ARRAY_FILTER_USE_KEY );
		foreach ( $own as $path ) {
			$rel         = self::inner( $def, $path );
			$new[ $rel ] ??= [ (string) hash_file( 'sha256', $path ) ];
		}
		if ( array_keys( $new ) !== array_keys( $old ) ) {
			Store::add_base( $row['id'], '', self::source( $base, 'watch_list' ), $base['note'], $new, time(), self::copies( $def, $new, $base['copies'] ) );
		}
	}

	/** Encrypted copies of the watched files, so their changes can be compared line by line. */
	private static function copies( array $def, array $files, array $old = [] ): array {
		$out = [];
		foreach ( 'area:watch' === $def['key'] ? $files : [] as $rel => $hashes ) {
			$full = self::full( $def, (string) $rel );
			$kept = isset( $old[ $rel ] ) ? Vault::get( (int) $old[ $rel ] ) : null;
			if ( $kept && 'deleted' !== $kept['state'] && $kept['sha256'] === $hashes[0] ) {
				$out[ $rel ] = (int) $old[ $rel ];
			} elseif ( is_file( $full ) && filesize( $full ) <= MB_IN_BYTES && hash_file( 'sha256', $full ) === $hashes[0] ) {
				$id = Vault::put( $full, [ 'kind' => 'baseline', 'reason' => __( 'Watched file, kept for comparison.', 'alastor' ) ] );
				if ( ! is_wp_error( $id ) ) {
					$out[ $rel ] = $id;
				}
			}
		}
		return $out;
	}

	private static function list_for( array $at ): array {
		$key = 'local' === $at['origin'] ? ( $at['base'] ? 'base:' . $at['base'] : '' ) : $at['owner'];
		if ( '' === $key ) {
			return [];
		}
		if ( ! isset( self::$lists[ $key ] ) ) {
			$list = Store::get_list( $key );
			if ( null === $list ) {
				throw new \RuntimeException( 'The stored file list is damaged or missing: ' . $key );
			}
			self::$lists = [ $key => $list ];
		}
		return self::$lists[ $key ];
	}

	/** Forgets the lists held in memory. */
	public static function reset(): void {
		self::$lists = [];
	}

	private static function blind( array $at, string $full ): bool {
		foreach ( $at['blind'] as $b ) {
			if ( 0 === strcasecmp( $full, $b ) || 0 === strncasecmp( $full, $b . '/', strlen( $b ) + 1 ) ) {
				return true;
			}
		}
		return false;
	}

	private static function blank( string $state, string $origin, string $why = '' ): array {
		return [ 'state' => $state, 'origin' => $origin, 'why' => $why, 'minor' => 0, 'expected' => '', 'hash' => '', 'size' => 0, 'mtime' => 0, 'perms' => '' ];
	}

	/** True after the first complete check. New parts are worth a note only then. */
	private static function ran_before(): bool {
		return null !== \Alastor\Core\Jobs::last_completed( CheckJob::TYPE );
	}
}
