<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

use Alastor\Core\Audit;
use Alastor\Core\Findings;
use Alastor\Core\Paths;
use Alastor\Core\Vault;

defined( 'ABSPATH' ) || exit;

/**
 * Finds things that may belong together and says why. A shared folder or time
 * is a hint, not proof, and is shown as one.
 */
final class Related {

	private const NEAR = 10 * MINUTE_IN_SECONDS;

	/** Related findings, vault entries and log entries of one finding. */
	public static function of( array $finding ): array {
		$out  = [];
		$mine = self::facts( $finding );
		$text = self::text( $finding );
		foreach ( Findings::query( [ 'per_page' => 500, 'orderby' => 'last_seen' ] )['items'] as $other ) {
			if ( $other['id'] === $finding['id'] ) {
				continue;
			}
			$why = self::why( $finding, $mine, $text, $other );
			if ( $why ) {
				$strong = in_array( true, array_column( $why, 'strong' ), true );
				$out[]  = [
					'kind'     => 'finding',
					'id'       => $other['id'],
					'title'    => $other['title'],
					'object'   => $other['object'],
					'type'     => $other['object_type'],
					'severity' => $other['severity'],
					'status'   => $other['status'],
					'why'      => array_column( $why, 'text' ),
					'strength' => $strong ? 'strong' : 'possible',
					'link'     => '/findings/' . $other['id'],
				];
			}
		}
		usort( $out, static fn( $a, $b ) => [ 'strong' === $b['strength'], count( $b['why'] ) ] <=> [ 'strong' === $a['strength'], count( $a['why'] ) ] );
		$out = array_slice( $out, 0, 30 );
		if ( 'file' === $finding['object_type'] ) {
			$rel = self::rel( $finding['object'] );
			foreach ( array_slice( array_filter( Vault::list( [ 'search' => basename( $rel ), 'limit' => 50 ] ), static fn( $v ) => $v['path'] === $rel ), 0, 10 ) as $v ) {
				$out[] = [
					'kind'     => 'vault',
					'id'       => $v['id'],
					'title'    => __( 'Stored copy of this file', 'alastor' ),
					'object'   => $v['path'],
					'type'     => 'file',
					'severity' => null,
					'status'   => $v['state'],
					'why'      => [ __( 'Same path', 'alastor' ) ],
					'strength' => 'strong',
					'link'     => '/quarantine?id=' . $v['id'],
				];
			}
		}
		return $out;
	}

	/** Log entries about the object itself. */
	public static function events( array $finding, int $limit = 50 ): array {
		$names = [ $finding['object'], 'finding:' . $finding['id'] ];
		if ( 'file' === $finding['object_type'] ) {
			$names[] = self::rel( $finding['object'] );
		} elseif ( 'user' === $finding['object_type'] ) {
			$user = Indicator::find_user( $finding['object'] );
			if ( $user ) {
				array_push( $names, $user->user_login, 'user:' . $user->ID, (string) $user->ID );
			}
		}
		return Audit::query( [ 'object' => array_values( array_unique( $names ) ), 'per_page' => $limit ] )['items'];
	}

	/**
	 * Groups of open findings that may be one incident.
	 *
	 * @return array[] key, title, finding_ids, findings, why, severity
	 */
	public static function suggest(): array {
		$busy  = Incidents::map();
		$items = array_values( array_filter( Findings::query( [ 'status' => 'open', 'per_page' => 1000 ] )['items'], static fn( $f ) => ! isset( $busy[ $f['id'] ] ) && ! in_array( $f['method'], [ 'configuration', 'vulnerability' ], true ) ) );
		$n     = count( $items );
		$up    = range( 0, max( 0, $n - 1 ) );
		$root  = static function ( int $i ) use ( &$up ): int {
			while ( $up[ $i ] !== $i ) {
				$up[ $i ] = $up[ $up[ $i ] ];
				$i        = $up[ $i ];
			}
			return $i;
		};
		$links = [];
		$join  = static function ( int $a, int $b, string $why ) use ( &$up, &$links, $root ): void {
			$x = $root( $a );
			$y = $root( $b );
			if ( $x !== $y ) {
				$up[ $y ] = $x;
			}
			$links[] = [ $a, $why ];
		};
		$buckets = [];
		$times   = [];
		foreach ( $items as $i => $f ) {
			$facts = self::facts( $f );
			$buckets[ 'object|' . $f['object_type'] . '|' . strtolower( $f['object'] ) ][] = [ $i, __( 'The same object was reported by different checks', 'alastor' ) ];
			if ( $facts['component'] ) {
				/* translators: %s: plugin or theme folder name. */
				$buckets[ 'part|' . $facts['component'] ][] = [ $i, sprintf( __( 'Files inside %s', 'alastor' ), explode( ':', $facts['component'] )[1] ) ];
			}
			if ( $facts['folder'] ) {
				/* translators: %s: folder. */
				$buckets[ 'dir|' . strtolower( $facts['folder'] ) ][] = [ $i, sprintf( __( 'Files in the folder %s', 'alastor' ), $facts['folder'] ) ];
			}
			if ( $facts['time'] ) {
				$times[] = [ $facts['time'], $i ];
			}
		}
		foreach ( $buckets as $list ) {
			for ( $k = 1, $c = count( $list ); $k < $c; $k++ ) {
				$join( $list[0][0], $list[ $k ][0], $list[0][1] );
			}
		}
		sort( $times );
		for ( $k = 1, $c = count( $times ); $k < $c; $k++ ) {
			if ( $times[ $k ][0] - $times[ $k - 1 ][0] <= self::NEAR ) {
				$join( $times[ $k - 1 ][1], $times[ $k ][1], __( 'Changed or created within 10 minutes of each other', 'alastor' ) );
			}
		}
		if ( $n <= 150 ) {
			$texts = array_map( [ self::class, 'text' ], $items );
			foreach ( $items as $i => $f ) {
				foreach ( self::names( $f ) as $name ) {
					foreach ( $texts as $k => $text ) {
						if ( $k !== $i && str_contains( $text, $name ) ) {
							$join( $i, $k, __( 'The evidence of one names the other', 'alastor' ) );
						}
					}
				}
			}
		}
		$groups = [];
		foreach ( $items as $i => $f ) {
			$groups[ $root( $i ) ]['findings'][] = $f;
		}
		foreach ( $links as [ $i, $why ] ) {
			$groups[ $root( $i ) ]['why'][ $why ] = true;
		}
		$out = [];
		foreach ( $groups as $g ) {
			if ( count( $g['findings'] ) < 2 ) {
				continue;
			}
			$ids   = array_column( $g['findings'], 'id' );
			$first = $g['findings'][0]; // The list is sorted by severity.
			$parts = array_unique( array_filter( array_map( [ Component::class, 'key' ], $g['findings'] ) ) );
			$out[] = [
				'key'         => md5( implode( ',', $ids ) ),
				'title'       => 1 === count( $parts )
					/* translators: 1: number of findings, 2: plugin or theme folder name. */
					? sprintf( __( '%1$d findings around %2$s', 'alastor' ), count( $ids ), explode( ':', reset( $parts ) )[1] )
					/* translators: 1: title of a finding, 2: number of other findings. */
					: sprintf( __( '%1$s and %2$d more', 'alastor' ), $first['title'], count( $ids ) - 1 ),
				'severity'    => $first['severity'],
				'finding_ids' => $ids,
				'findings'    => array_map( static fn( $f ) => array_intersect_key( $f, array_flip( [ 'id', 'title', 'severity', 'object', 'object_type' ] ) ), array_slice( $g['findings'], 0, 50 ) ),
				'why'         => array_keys( $g['why'] ?? [] ),
			];
		}
		usort( $out, static fn( $a, $b ) => Findings::SEVERITIES[ $b['severity'] ] <=> Findings::SEVERITIES[ $a['severity'] ] ?: count( $b['finding_ids'] ) <=> count( $a['finding_ids'] ) );
		return array_slice( $out, 0, 20 );
	}

	/** Folder, component and the time something happened to the object. A scan time says nothing, so it is not used. */
	public static function facts( array $f ): array {
		$folder = null;
		$time   = 0;
		if ( 'file' === $f['object_type'] ) {
			$rel    = self::rel( $f['object'] );
			$dir    = dirname( $rel );
			$folder = in_array( $dir, [ '.', '', 'wp-content', 'wp-content/plugins', 'wp-content/themes', 'wp-content/uploads' ], true ) ? null : $dir;
			$path   = Paths::safe( $f['object'] );
			$time   = null !== $path && is_file( $path ) ? (int) filemtime( $path ) : (int) ( Evidence::first( $f['id'] )['state']['mtime'] ?? 0 );
		} elseif ( 'user' === $f['object_type'] ) {
			$user = Indicator::find_user( $f['object'] );
			$time = $user ? (int) strtotime( $user->user_registered . ' UTC' ) : 0;
		} elseif ( 'post' === $f['object_type'] ) {
			$time = (int) ( Indicator::state( $f )['modified'] ?? 0 );
		}
		return [ 'folder' => $folder, 'component' => Component::key( $f ), 'time' => $time ];
	}

	/** @return array<array{text:string,strong:bool}> */
	private static function why( array $a, array $facts, string $text, array $b ): array {
		$why = [];
		if ( $a['object_type'] === $b['object_type'] && 0 === strcasecmp( $a['object'], $b['object'] ) ) {
			$why[] = [ 'text' => __( 'The same object', 'alastor' ), 'strong' => true ];
		}
		foreach ( self::names( $b ) as $name ) {
			if ( str_contains( $text, $name ) ) {
				$why[] = [ 'text' => __( 'The evidence of this finding names it', 'alastor' ), 'strong' => true ];
				break;
			}
		}
		$other = self::text( $b );
		foreach ( self::names( $a ) as $name ) {
			if ( str_contains( $other, $name ) ) {
				$why[] = [ 'text' => __( 'Its evidence names this object', 'alastor' ), 'strong' => true ];
				break;
			}
		}
		$hash = (string) ( $a['evidence']['sha256'] ?? '' );
		if ( 64 === strlen( $hash ) && ( $b['evidence']['sha256'] ?? '' ) === $hash && 0 !== strcasecmp( $a['object'], $b['object'] ) ) {
			$why[] = [ 'text' => __( 'The files have the same content', 'alastor' ), 'strong' => true ];
		}
		$theirs = self::facts( $b );
		if ( $facts['folder'] && $theirs['folder'] && 0 === strcasecmp( $facts['folder'], $theirs['folder'] ) ) {
			$why[] = [ 'text' => __( 'In the same folder', 'alastor' ), 'strong' => false ];
		} elseif ( $facts['component'] && $facts['component'] === $theirs['component'] ) {
			$why[] = [ 'text' => __( 'Part of the same plugin or theme', 'alastor' ), 'strong' => false ];
		}
		if ( $facts['time'] && $theirs['time'] && abs( $facts['time'] - $theirs['time'] ) <= self::NEAR ) {
			$gap = abs( $facts['time'] - $theirs['time'] );
			$why[] = [
				'text'   => $gap < 60
					? __( 'Changed or created within the same minute', 'alastor' )
					/* translators: %s: time span, for example "4 mins". */
					: sprintf( __( 'Changed or created %s apart', 'alastor' ), human_time_diff( 0, $gap ) ),
				'strong' => false,
			];
		}
		return $why;
	}

	private static function text( array $f ): string {
		return str_replace( '\\/', '/', (string) wp_json_encode( $f['evidence'], JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR ) ) . "\n" . $f['reason'];
	}

	/** Names distinctive enough to look for in other evidence. */
	private static function names( array $f ): array {
		$name = 'file' === $f['object_type'] ? self::rel( $f['object'] ) : $f['object'];
		return in_array( $f['object_type'], [ 'file', 'option', 'cron', 'user', 'url' ], true ) && strlen( $name ) >= 6 && ! ctype_digit( $name ) ? [ $name ] : [];
	}

	private static function rel( string $object ): string {
		return ltrim( Paths::rel( $object ), '/' );
	}
}
