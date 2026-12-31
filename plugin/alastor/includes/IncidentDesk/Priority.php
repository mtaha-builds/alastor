<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\IncidentDesk;

use Alastor\Core\Findings;

defined( 'ABSPATH' ) || exit;

/**
 * Proposes a priority by fixed rules and says which rule was used. The owner can choose another one.
 */
final class Priority {

	public const LEVELS = [ 3 => 'urgent', 2 => 'high', 1 => 'normal', 0 => 'low' ];

	public static function label( string $level ): string {
		return [
			'urgent' => __( 'Urgent', 'alastor' ),
			'high'   => __( 'High', 'alastor' ),
			'normal' => __( 'Normal', 'alastor' ),
			'low'    => __( 'Low', 'alastor' ),
		][ $level ] ?? $level;
	}

	/** What the owner can say about the damage. Each of these makes a ticket urgent. */
	public static function impacts(): array {
		return [
			'visitors' => __( 'Visitors see warnings, adverts or another site', 'alastor' ),
			'data'     => __( 'Payments or personal data may be affected', 'alastor' ),
			'access'   => __( 'Nobody can sign in, or the site is down', 'alastor' ),
			'ongoing'  => __( 'It is still going on: files or accounts change while you look', 'alastor' ),
		];
	}

	/** The rules in words, highest first. */
	public static function rules(): array {
		return [
			[ 'level' => 'urgent', 'label' => self::label( 'urgent' ), 'text' => __( 'You marked at least one kind of damage, or a critical finding with high confidence is open in the ticket.', 'alastor' ) ],
			[ 'level' => 'high', 'label' => self::label( 'high' ), 'text' => __( 'The ticket is about a hacked site, or a critical or high finding is open in it.', 'alastor' ) ],
			[ 'level' => 'normal', 'label' => self::label( 'normal' ), 'text' => __( 'A medium finding is open in it, or the ticket has no findings.', 'alastor' ) ],
			[ 'level' => 'low', 'label' => self::label( 'low' ), 'text' => __( 'Only low findings or notes are open, or all its findings are closed.', 'alastor' ) ],
		];
	}

	/** @return array{rank:int,level:string,why:string[]} */
	public static function suggest( string $kind, array $impact, array $findings ): array {
		$names = array_intersect_key( self::impacts(), array_flip( $impact ) );
		$open  = array_filter( $findings, static fn( $f ) => ! empty( $f['open'] ) );
		$sure  = count( array_filter( $open, static fn( $f ) => 'critical' === $f['severity'] && in_array( $f['confidence'], [ 'confirmed', 'high' ], true ) ) );
		$by    = array_count_values( array_column( $open, 'severity' ) );
		$grave = ( $by['critical'] ?? 0 ) + ( $by['high'] ?? 0 );
		$why   = array_values( $names );
		if ( $sure ) {
			/* translators: %d: number of findings. */
			$why[] = sprintf( _n( '%d critical finding with high confidence is open.', '%d critical findings with high confidence are open.', $sure, 'alastor' ), $sure );
		}
		if ( $why ) {
			return self::answer( 3, $why );
		}
		if ( 'hacked' === $kind ) {
			$why[] = __( 'The ticket is about a hacked site.', 'alastor' );
		}
		if ( $grave ) {
			/* translators: %d: number of findings. */
			$why[] = sprintf( _n( '%d critical or high finding is open.', '%d critical or high findings are open.', $grave, 'alastor' ), $grave );
		}
		if ( $why ) {
			return self::answer( 2, $why );
		}
		if ( ! $findings ) {
			return self::answer( 1, [ __( 'The ticket has no findings.', 'alastor' ) ] );
		}
		if ( ! empty( $by['medium'] ) ) {
			/* translators: %d: number of findings. */
			return self::answer( 1, [ sprintf( _n( '%d medium finding is open.', '%d medium findings are open.', $by['medium'], 'alastor' ), $by['medium'] ) ] );
		}
		return self::answer( 0, [ $open ? __( 'Only low findings or notes are open.', 'alastor' ) : __( 'All its findings are closed.', 'alastor' ) ] );
	}

	private static function answer( int $rank, array $why ): array {
		return [ 'rank' => $rank, 'level' => self::LEVELS[ $rank ], 'label' => self::label( self::LEVELS[ $rank ] ), 'why' => $why ];
	}
}
