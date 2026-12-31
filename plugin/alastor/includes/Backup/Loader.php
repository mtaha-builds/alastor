<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Backup;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Budget;

defined( 'ABSPATH' ) || exit;

/**
 * Loads tables from a backup into new tables with temporary names and
 * compares every row with the backup. The tables in use are not touched.
 */
final class Loader {

	/** @param string[] $names */
	public static function start( array $names, string $hex ): array {
		return [ 'names' => array_values( $names ), 'hex' => $hex, 'i' => 0, 'seg' => 0, 'mode' => 'load', 'at' => null, 'sum' => [ 0, 0, 0, 0 ], 'rows' => 0, 'done' => [], 'end' => false ];
	}

	public static function temp( string $hex, int $i ): string {
		return "alr_{$hex}_$i";
	}

	public static function step( Reader $r, array $l, Budget $budget ): array {
		$link    = new Link( true );
		$reading = new Link();
		$tables  = $r->tables();
		$first   = true;
		while ( $l['i'] < count( $l['names'] ) ) {
			$name = $l['names'][ $l['i'] ];
			$e    = $tables[ $name ] ?? null;
			$temp = self::temp( $l['hex'], $l['i'] );
			$id   = Link::id( $name );
			if ( ! $e ) {
				throw new Damaged( "Table $name is not in this backup." );
			}
			if ( 'load' === $l['mode'] ) {
				$segs = $e['s'];
				if ( $l['seg'] > 0 && $first ) {
					$l['seg'] = self::resume( $link, $temp, array_column( $segs, 3 ), (int) $l['seg'] );
				}
				$first = false;
				if ( 0 === $l['seg'] ) {
					if ( ! str_starts_with( $e['c'], "CREATE TABLE $id (" ) ) {
						throw new Damaged( "The structure of table $name is not valid." );
					}
					$link->run( 'DROP TABLE IF EXISTS ' . Link::id( $temp ) );
					$link->run( 'CREATE TABLE ' . Link::id( $temp ) . substr( $e['c'], strlen( "CREATE TABLE $id" ) ) );
				}
				while ( $l['seg'] < count( $segs ) ) {
					[ $part, $offset, $len ] = $segs[ $l['seg'] ];
					self::load( $link, $r->segment( $r->part_name( (int) $part ), (int) $offset, (int) $len ), $id, Link::id( $temp ) );
					++$l['seg'];
					if ( ! $budget->ok() ) {
						return $l;
					}
				}
				[ $l['mode'], $l['at'], $l['sum'], $l['rows'] ] = [ 'check', null, [ 0, 0, 0, 0 ], 0 ];
			}
			[ $l['at'], $l['sum'], $l['rows'], $end ] = ( new Table( $reading, $temp ) )->check( $l['at'], $l['sum'], $l['rows'], [ $budget, 'ok' ] );
			if ( ! $end ) {
				return $l;
			}
			if ( $l['rows'] !== $e['r'] || Table::sum( $l['sum'] ) !== $e['x'] ) {
				throw new Damaged( sprintf( 'Table %s does not have the same content after loading (%d of %d rows). Nothing on the site was changed.', $name, $l['rows'], $e['r'] ) );
			}
			$l['done'][ $name ] = [ 'temp' => $temp, 'rows' => $l['rows'], 'sum' => $e['x'] ];
			++$l['i'];
			[ $l['mode'], $l['seg'], $l['at'], $l['sum'], $l['rows'] ] = [ 'load', 0, null, [ 0, 0, 0, 0 ], 0 ];
			if ( ! $budget->ok() ) {
				break;
			}
		}
		$l['end'] = $l['i'] >= count( $l['names'] );
		return $l;
	}

	/**
	 * A slice that was stopped may have loaded more blocks than were saved. Each block is one
	 * transaction, so the number of rows shows where to go on. If it does not, the table starts again.
	 *
	 * @param int[] $rows Rows per block.
	 */
	private static function resume( Link $link, string $temp, array $rows, int $seg ): int {
		if ( ! isset( $link->tables()[ $temp ] ) ) {
			return 0;
		}
		$have = (int) $link->one( 'SELECT COUNT(*) FROM ' . Link::id( $temp ) );
		$sum  = 0;
		$fits = [];
		foreach ( [ 0, ...$rows ] as $i => $n ) {
			$sum += $n;
			if ( $sum === $have ) {
				$fits[] = $i;
			}
		}
		if ( in_array( $seg, $fits, true ) ) {
			return $seg;
		}
		return 1 === count( $fits ) ? $fits[0] : 0;
	}

	/** Runs the statements of one block. Only the two forms that ALASTOR writes are accepted. */
	private static function load( Link $link, string $sql, string $id, string $temp ): void {
		$forms = [ "INSERT INTO $id (" => "INSERT INTO $temp (", "UPDATE $id SET " => "UPDATE $temp SET " ];
		$link->run( 'START TRANSACTION' );
		for ( $o = 0, $n = strlen( $sql ); $o < $n; $o = $end + 2 ) {
			$end = strpos( $sql, ";\n", $o );
			if ( false === $end ) {
				throw new Damaged( 'The table data is incomplete.' );
			}
			$found = false;
			foreach ( $forms as $from => $to ) {
				if ( 0 === substr_compare( $sql, $from, $o, strlen( $from ) ) ) {
					$link->run( $to . substr( $sql, $o + strlen( $from ), $end - $o - strlen( $from ) ) );
					$found = true;
					break;
				}
			}
			if ( ! $found ) {
				throw new Damaged( 'The table data contains a statement that ALASTOR did not write.' );
			}
		}
		$link->run( 'COMMIT' );
	}

	public static function drop( array $l ): void {
		$link = new Link( true );
		foreach ( array_keys( $l['names'] ) as $i ) {
			$link->run( 'DROP TABLE IF EXISTS ' . Link::id( self::temp( $l['hex'], $i ) ) );
		}
	}
}
