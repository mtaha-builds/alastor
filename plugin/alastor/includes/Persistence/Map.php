<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Persistence;

use Alastor\Core\Findings;

defined( 'ABSPATH' ) || exit;

/**
 * Sorts open findings into ways in, what stays, and what it allows. It adds nothing that no check found.
 */
final class Map {

	private const DOORS = [ 'login', 'hardening', 'exposure', 'vulnerability', 'firewall' ];

	public static function effects(): array {
		return [
			'request'  => [ 'title' => __( 'Runs code on every request', 'alastor' ), 'text' => __( 'WordPress or PHP loads it with each page, before anyone signs in. It can put back everything you delete elsewhere.', 'alastor' ) ],
			'visit'    => [ 'title' => __( 'Runs when someone opens its address', 'alastor' ), 'text' => __( 'Nothing on the site needs to call it. Whoever knows the address can start it, unless the server refuses PHP there.', 'alastor' ) ],
			'schedule' => [ 'title' => __( 'Runs by itself later', 'alastor' ), 'text' => __( 'It needs no visitor and no sign-in, so it can act after a clean-up.', 'alastor' ) ],
			'access'   => [ 'title' => __( 'Signs in with administrative rights', 'alastor' ), 'text' => __( 'No malicious file is needed. The dashboard and the REST API are enough to install one again.', 'alastor' ) ],
			'visitors' => [ 'title' => __( 'Reaches your visitors', 'alastor' ), 'text' => __( 'It is part of the pages people see. It can redirect them or load something from another site.', 'alastor' ) ],
		];
	}

	public static function build(): array {
		$surfaces = Surfaces::all();
		$ways     = [];
		$groups   = [];
		$seen     = [];
		$rows     = Findings::query( [ 'status' => 'open', 'severity' => [ 'critical', 'high', 'medium', 'low' ], 'per_page' => 1000 ] );
		foreach ( $rows['items'] as $f ) {
			$row    = [ 'id' => $f['id'], 'title' => $f['title'], 'object' => $f['object'], 'severity' => $f['severity'], 'confidence' => $f['confidence'], 'returned' => $f['times_returned'], 'first_seen' => $f['first_seen'] ];
			$effect = null;
			if ( 'persistence' === $f['module'] ) {
				$id     = substr( $f['type'], strlen( 'persistence.' ) );
				$effect = isset( $surfaces[ $id ] ) ? $surfaces[ $id ]->effect() : null;
				if ( 'settings' === $id && in_array( $f['object'], [ 'siteurl', 'home', 'upload_url_path', 'template', 'stylesheet' ], true ) ) {
					$effect = 'visitors';
				}
				$row['place'] = isset( $surfaces[ $id ] ) ? $surfaces[ $id ]->label() : '';
			} elseif ( 'vulnerability' === $f['method'] || in_array( $f['module'], self::DOORS, true ) ) {
				if ( 'low' !== $f['severity'] ) {
					$ways[] = $row;
				}
				continue;
			} elseif ( 'file' === $f['object_type'] && in_array( $f['method'], [ 'signature', 'heuristic' ], true ) && in_array( $f['severity'], [ 'critical', 'high' ], true ) ) {
				$effect       = 'visit';
				$row['place'] = 'scanner' === $f['module'] ? __( 'Found by the malware scanner', 'alastor' ) : __( 'Found by another check', 'alastor' );
			}
			// The same file can have a finding here and one of the scanner. The first, more severe one stands for both.
			$key = 'file' === $f['object_type'] ? strtolower( str_replace( '\\', '/', $f['object'] ) ) : 'finding:' . $f['id'];
			if ( $effect && ! isset( $seen[ $key ] ) ) {
				$seen[ $key ]          = true;
				$groups[ $effect ][] = $row;
			}
		}
		$out = [];
		foreach ( self::effects() as $id => $e ) {
			if ( ! empty( $groups[ $id ] ) ) {
				$out[] = [ 'id' => $id ] + $e + [ 'footholds' => array_slice( $groups[ $id ], 0, 6 ), 'more' => max( 0, count( $groups[ $id ] ) - 6 ) ];
			}
		}
		return [ 'ways' => array_slice( $ways, 0, 12 ), 'ways_more' => max( 0, count( $ways ) - 12 ), 'groups' => $out, 'cut' => $rows['total'] > 1000 ];
	}
}
