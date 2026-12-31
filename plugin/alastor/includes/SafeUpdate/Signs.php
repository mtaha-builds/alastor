<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SafeUpdate;

use Alastor\Backup\Store as Copies;
use Alastor\Core\Budget;
use Alastor\Core\Host;
use Alastor\Core\Paths;
use Alastor\Core\Plugin;
use Alastor\Core\Settings;
use Alastor\Integrity\Store as Integrity;
use Alastor\Vulnerability\Inventory;
use Alastor\Vulnerability\Versions;

defined( 'ABSPATH' ) || exit;

/**
 * What can be said about a waiting update before it is installed. Only facts that this site has already: nobody
 * is asked. The result never says that an update is safe, and a known hole is never a reason to wait.
 */
final class Signs {

	private const RECENT = WEEK_IN_SECONDS;
	private const RANK   = [ 'critical' => 4, 'high' => 3, 'medium' => 2, 'low' => 1 ];

	private static ?array $parts = null;

	/** Every waiting update, worst first. @return array[] */
	public static function waiting( bool $sizes = false ): array {
		$out    = [];
		$budget = new Budget( 3 );
		foreach ( Inventory::report() as $c ) {
			if ( '' !== $c['update'] ) {
				$out[] = self::shown( $c, self::of( $c, $sizes ? $budget : null ) );
			}
		}
		$rank = [ 'soon' => 0, 'look' => 1, 'none' => 2 ];
		usort( $out, static fn( $a, $b ) => [ $rank[ $a['verdict'] ], strtolower( $a['name'] ) ] <=> [ $rank[ $b['verdict'] ], strtolower( $b['name'] ) ] );
		return $out;
	}

	public static function one( string $id, bool $sizes = false ): ?array {
		foreach ( Inventory::report() as $c ) {
			if ( $c['id'] === $id && '' !== $c['update'] ) {
				return self::shown( $c, self::of( $c, $sizes ? new Budget( 3 ) : null ) );
			}
		}
		return null;
	}

	private static function shown( array $c, array $s ): array {
		return array_intersect_key( $c, array_flip( [ 'id', 'kind', 'slug', 'file', 'name', 'version', 'update', 'active' ] ) ) + $s;
	}

	/**
	 * Level of a sign: stop (WordPress refuses it), look, or note (something that is not known; it does not count).
	 *
	 * @return array{verdict:string,label:string,signs:array<int,array{id:string,level:string,text:string}>,holes:array,left:string[],stopped:bool,own:bool}
	 */
	public static function of( array $c, ?Budget $sizes = null ): array {
		$signs = [];
		$add   = static function ( string $id, string $level, string $text ) use ( &$signs ): void {
			$signs[] = [ 'id' => $id, 'level' => $level, 'text' => $text ];
		};
		$offer = self::offer( $c );
		$wp    = (string) preg_replace( '/-.*$/', '', Inventory::core_version() );
		$own   = 'plugin' === $c['kind'] && plugin_basename( ALASTOR_FILE ) === $c['file'];

		if ( '' !== $offer['php'] && ! is_php_version_compatible( $offer['php'] ) ) {
			/* translators: 1: needed version, 2: present version. */
			$add( 'php', 'stop', sprintf( __( 'Needs PHP %1$s. This server has %2$s, so WordPress will not install it. Choose a newer PHP version in the panel of your host first.', 'alastor' ), $offer['php'], PHP_VERSION ) );
		}
		if ( '' !== $offer['wp'] && ! is_wp_version_compatible( $offer['wp'] ) ) {
			/* translators: 1: needed version, 2: present version. */
			$add( 'wp', 'stop', sprintf( __( 'Needs WordPress %1$s. This site has %2$s, so update WordPress first.', 'alastor' ), $offer['wp'], $wp ) );
		}
		if ( self::is_big( $c ) ) {
			/* translators: 1: version, 2: version. */
			$add( 'big', 'look', sprintf( __( 'A big step, from version %1$s to %2$s. Such versions often change how something works.', 'alastor' ), $c['version'], $c['update'] ) );
		}
		if ( 'plugin' === $c['kind'] ) {
			if ( '' === $offer['tested'] ) {
				$add( 'tested_unknown', 'note', __( 'Its author does not say with which version of WordPress it was tested.', 'alastor' ) );
			} elseif ( version_compare( self::branch( $offer['tested'] ), self::branch( $wp ), '<' ) ) {
				/* translators: 1: WordPress version, 2: WordPress version. */
				$add( 'tested', 'look', sprintf( __( 'Not marked as tested with WordPress %1$s, only up to %2$s.', 'alastor' ), self::branch( $wp ), $offer['tested'] ) );
			}
		}
		self::shop( $c, $add );
		self::edited( $c, $add );
		self::room( $c, $sizes, $add );

		$holes = array_values( array_filter( $c['matches'] ?? [], static fn( $m ) => ! Versions::affected( $c['update'], $m['ranges'] ) ) );
		$left  = array_values( array_column( array_filter( $c['matches'] ?? [], static fn( $m ) => Versions::affected( $c['update'], $m['ranges'] ) ), 'id' ) );
		if ( $left ) {
			/* translators: %s: names of known holes. */
			$add( 'left', 'note', sprintf( __( 'This version still has a known hole: %s.', 'alastor' ), implode( ', ', $left ) ) );
		}
		$worst = array_filter( $signs, static fn( $s ) => 'note' !== $s['level'] );
		$verdict = $holes ? 'soon' : ( $worst ? 'look' : 'none' );
		return [
			'verdict' => $verdict,
			'label'   => self::label( $verdict ),
			'signs'   => $signs,
			'holes'   => array_map( static fn( $m ) => [ 'id' => $m['id'], 'severity' => $m['severity'], 'exploited' => (bool) $m['exploited'] ], $holes ),
			'left'    => $left,
			'stopped' => in_array( 'stop', array_column( $signs, 'level' ), true ),
			'own'     => $own,
		];
	}

	public static function label( string $verdict ): string {
		return match ( $verdict ) {
			'soon'  => __( 'Update soon: this closes a known hole', 'alastor' ),
			'look'  => __( 'Look before you update', 'alastor' ),
			default => __( 'No warning signs', 'alastor' ),
		};
	}

	/** The highest severity in a list of holes, or ''. */
	public static function severity( array $holes ): string {
		usort( $holes, static fn( $a, $b ) => ( self::RANK[ $b['severity'] ] ?? 0 ) <=> ( self::RANK[ $a['severity'] ] ?? 0 ) );
		return isset( self::RANK[ $holes[0]['severity'] ?? '' ] ) ? $holes[0]['severity'] : '';
	}

	/** One short line for the lists of WordPress. */
	public static function line( array $u ): string {
		$n    = count( array_filter( $u['signs'], static fn( $s ) => 'note' !== $s['level'] ) );
		$word = [
			'critical' => __( 'critical', 'alastor' ),
			'high'     => __( 'high', 'alastor' ),
			'medium'   => __( 'medium', 'alastor' ),
			'low'      => __( 'low', 'alastor' ),
		][ self::severity( $u['holes'] ) ] ?? '';
		$text = $u['label'] . ( $u['holes'] && '' !== $word ? ' (' . $word . ')' : '' ) . '.';
		$stop = array_values( array_filter( $u['signs'], static fn( $s ) => 'stop' === $s['level'] ) )[0]['text'] ?? '';
		if ( '' !== $stop ) {
			return $text . ' ' . $stop;
		}
		if ( 'look' === $u['verdict'] && 1 === $n ) {
			return $text . ' ' . array_values( array_filter( $u['signs'], static fn( $s ) => 'look' === $s['level'] ) )[0]['text'];
		}
		/* translators: %s: number. */
		return $n ? $text . ' ' . sprintf( _n( '%s warning sign.', '%s warning signs.', $n, 'alastor' ), number_format_i18n( $n ) ) : $text;
	}

	/** @return array{php:string,wp:string,tested:string} What the source of the update says about it. */
	private static function offer( array $c ): array {
		if ( 'core' === $c['kind'] ) {
			foreach ( (array) ( get_site_transient( 'update_core' )->updates ?? [] ) as $u ) {
				if ( (string) ( $u->current ?? '' ) === $c['update'] ) {
					return [ 'php' => (string) ( $u->php_version ?? '' ), 'wp' => '', 'tested' => '' ];
				}
			}
			return [ 'php' => '', 'wp' => '', 'tested' => '' ];
		}
		$o = (object) ( get_site_transient( "update_{$c['kind']}s" )->response[ $c['file'] ] ?? [] );
		return array_map( static fn( $v ) => is_scalar( $v ) ? trim( (string) $v ) : '', [ 'php' => $o->requires_php ?? '', 'wp' => $o->requires ?? '', 'tested' => $o->tested ?? '' ] );
	}

	/** The first two numbers. For WordPress and WooCommerce they name a big version. */
	private static function branch( string $v ): string {
		return implode( '.', array_slice( explode( '.', (string) preg_replace( '/[^0-9.].*$/', '', $v ) . '.0' ), 0, 2 ) );
	}

	private static function is_big( array $c ): bool {
		$from = self::branch( $c['version'] );
		$to   = self::branch( $c['update'] );
		if ( 'core' === $c['kind'] ) {
			return $from !== $to;
		}
		return (int) $from < (int) $to && (int) $to < 1900; // A year as version number says nothing.
	}

	private static function shop( array $c, callable $add ): void {
		$now = Shop::version();
		if ( '' === $now || 'plugin' !== $c['kind'] ) {
			return;
		}
		if ( Shop::MAIN === $c['file'] ) {
			$add( 'shop', 'look', __( 'Your shop runs on it.', 'alastor' ) );
			$old = [];
			foreach ( get_plugins() as $file => $p ) {
				$t = $file === $c['file'] || ! is_plugin_active( $file ) ? '' : Shop::tested( $file );
				if ( '' !== $t && version_compare( self::branch( $t ), self::branch( $c['update'] ), '<' ) ) {
					$old[] = wp_strip_all_tags( $p['Name'] );
				}
			}
			if ( $old ) {
				/* translators: 1: version of WooCommerce, 2: names of plugins. */
				$add( 'shop_tested', 'look', sprintf( __( 'These extensions are not marked as tested with WooCommerce %1$s: %2$s.', 'alastor' ), self::branch( $c['update'] ), implode( ', ', array_slice( $old, 0, 8 ) ) . ( count( $old ) > 8 ? ' ...' : '' ) ) );
			}
			return;
		}
		if ( ! $c['active'] ) {
			return;
		}
		$brings = Shop::brings()[ dirname( $c['file'] ) ] ?? [];
		if ( ! empty( $brings['payment'] ) ) {
			/* translators: %s: names of payment methods. */
			$add( 'shop', 'look', sprintf( __( 'Your shop takes payments with it: %s.', 'alastor' ), implode( ', ', array_unique( $brings['payment'] ) ) ) );
		} elseif ( ! empty( $brings['shipping'] ) ) {
			/* translators: %s: names of shipping methods. */
			$add( 'shop', 'look', sprintf( __( 'Your shop calculates shipping with it: %s.', 'alastor' ), implode( ', ', array_unique( $brings['shipping'] ) ) ) );
		} elseif ( Shop::extends_it( $c['file'] ) ) {
			$add( 'shop', 'look', __( 'It is an extension of your shop.', 'alastor' ) );
		} else {
			return;
		}
		$t = Shop::tested( $c['file'] );
		if ( '' !== $t && version_compare( self::branch( $t ), self::branch( $now ), '<' ) ) {
			/* translators: 1: version of WooCommerce, 2: version of WooCommerce. */
			$add( 'shop_tested', 'look', sprintf( __( 'The installed version is marked as tested up to WooCommerce %1$s, and you have %2$s. What the new version says is known only after the update.', 'alastor' ), $t, $now ) );
		}
	}

	/** Result of the last file check. An update replaces the whole folder. */
	private static function edited( array $c, callable $add ): void {
		self::$parts ??= Plugin::guard( 'file check result', static fn() => array_column( Integrity::components(), null, 'ckey' ), [] );
		$key = match ( $c['kind'] ) {
			'core'  => 'core',
			'theme' => 'theme:' . $c['file'],
			default => 'plugin:' . ( str_contains( $c['file'], '/' ) ? dirname( $c['file'] ) : $c['file'] ),
		};
		$row = self::$parts[ $key ] ?? null;
		if ( ! $row || ! $row['checked_at'] || $row['version'] !== $c['version'] || in_array( $row['state'], [ 'unavailable', 'unchecked', 'waiting' ], true ) ) {
			$add( 'edited_unknown', 'note', __( 'Whether its files were changed by hand is not known: the file check has no result for this version.', 'alastor' ) );
			return;
		}
		$counts = (array) $row['counts'];
		$n      = (int) ( $counts['modified'] ?? 0 ) + (int) ( $counts['unexpected'] ?? 0 );
		if ( $n ) {
			/* translators: %s: number of files. */
			$add( 'edited', 'look', sprintf( _n( '%s file was changed or added by hand. The update replaces it.', '%s files were changed or added by hand. The update replaces them.', $n, 'alastor' ), number_format_i18n( $n ) ) );
		}
	}

	private static function room( array $c, ?Budget $sizes, callable $add ): void {
		if ( Host::core_is_read_only() ) {
			$add( 'no_copy', 'look', __( 'ALASTOR can make no copy on this server, so it cannot go back. Ask your host for its way back first.', 'alastor' ) );
			return;
		}
		$last = apply_filters( 'alastor_backup_status', null );
		if ( ! is_array( $last ) || $last['at'] < time() - self::RECENT ) {
			$add( 'backup', 'look', is_array( $last )
				/* translators: %s: time span, for example "3 weeks". */
				? sprintf( __( 'The last backup of the whole site is %s old.', 'alastor' ), human_time_diff( $last['at'] ) )
				: __( 'There is no backup of the whole site.', 'alastor' ) );
		}
		$free = Copies::free();
		$need = max( 20, (int) Settings::get( 'backup.reserve_mb', 200 ) ) * MB_IN_BYTES + ( $sizes ? self::size( $c, $sizes ) : 0 );
		if ( null !== $free && $free < $need ) {
			/* translators: 1: size, 2: size. */
			$add( 'space', 'look', sprintf( __( 'Not enough free disk space for a copy: it needs %1$s and %2$s are free.', 'alastor' ), size_format( $need, 1 ), size_format( $free, 1 ) ?: '0 B' ) );
		}
	}

	/** Bytes of the files an update replaces. Less when the time was up. */
	private static function size( array $c, Budget $budget ): int {
		$sum = 0;
		foreach ( Updater::paths( $c['kind'], $c['file'] ) as $name ) {
			$path  = Copies::target( $name );
			$state = [];
			if ( null !== $path && is_file( $path ) ) {
				$sum += (int) @filesize( $path ); // phpcs:ignore
			}
			while ( null !== $path && is_dir( $path ) && $budget->ok() ) {
				$w     = Paths::walk( $path, $state, $budget, [ 'max' => 2000 ] );
				$state = $w['state'];
				foreach ( $w['files'] as $f ) {
					$sum += (int) @filesize( $f ); // phpcs:ignore
				}
				if ( $w['done'] ) {
					break;
				}
			}
		}
		return $sum;
	}

	/** @internal After an update in the same request, and for tests. */
	public static function forget(): void {
		self::$parts = null;
	}
}
