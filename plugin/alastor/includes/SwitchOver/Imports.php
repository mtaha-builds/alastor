<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SwitchOver;

use Alastor\Core\Audit;
use Alastor\Core\Settings;
use Alastor\Firewall\Lists;

defined( 'ABSPATH' ) || exit;

/**
 * Takes chosen values over and keeps a record of each one, so that exactly these
 * can be undone later. The record is written before the first change.
 */
final class Imports {

	private const OPTION = 'alastor_switch_imports';
	private const KEEP   = 20;

	/** @return array[] Newest first. */
	public static function all(): array {
		$all = get_option( self::OPTION, [] );
		return is_array( $all ) ? array_reverse( array_values( $all ) ) : [];
	}

	public static function get( int $id ): ?array {
		foreach ( self::all() as $one ) {
			if ( $one['id'] === $id ) {
				return $one;
			}
		}
		return null;
	}

	private static function save( array $record ): void {
		$all = array_column( array_reverse( self::all() ), null, 'id' );
		$all[ $record['id'] ] = $record;
		update_option( self::OPTION, array_values( array_slice( $all, -self::KEEP, null, true ) ), false );
	}

	/**
	 * @param array[] $items Items of a plan with the state "take".
	 * @return array{id:int,done:int,failed:array}
	 */
	public static function run( string $source, array $items ): array {
		$ids  = array_column( self::all(), 'id' );
		$id   = $ids ? max( $ids ) + 1 : 1;
		$name = Sources::name( $source );
		/* translators: 1: name of a plugin, 2: number of the import. */
		$note = sprintf( __( 'From %1$s, import %2$d', 'alastor' ), $name, $id );
		$undo = [];
		foreach ( $items as $item ) {
			$undo[] = $item['do'] + [ 'value' => $item['value'], 'note' => $note ];
		}
		$mail = array_filter( $undo, static fn( $u ) => 'notifications' === ( $u['section'] ?? '' ) );
		if ( $mail && ! Settings::get( 'notifications.recipients', [] ) && is_email( (string) get_option( 'admin_email' ) ) ) {
			// An empty list means the administrator address. It must not drop out.
			array_unshift( $undo, [ 'type' => 'entry', 'section' => 'notifications', 'key' => 'recipients', 'value' => (string) get_option( 'admin_email' ), 'note' => $note, 'implied' => true ] );
		}
		$record = [ 'id' => $id, 'source' => $source, 'name' => $name, 'at' => time(), 'by' => get_current_user_id(), 'undone_at' => 0, 'count' => count( $items ), 'items' => $undo ];
		self::save( $record );

		$failed   = [];
		$sections = [];
		foreach ( $undo as $i => $u ) {
			if ( 'list' !== $u['type'] ) {
				$sections[ $u['section'] ][ $i ] = $u;
				continue;
			}
			try {
				$days = $u['until'] ? max( 1, (int) ceil( ( $u['until'] - time() ) / DAY_IN_SECONDS ) ) : 0;
				Lists::add( $u['kind'], $u['value'], $note, $days );
			} catch ( \InvalidArgumentException $e ) {
				$failed[] = [ 'value' => $u['value'], 'why' => $e->getMessage() ];
				unset( $record['items'][ $i ] );
			}
		}
		foreach ( $sections as $section => $changes ) {
			$values = [];
			foreach ( $changes as $u ) {
				if ( 'value' === $u['type'] ) {
					$values[ $u['key'] ] = $u['new'];
				} else {
					$values[ $u['key'] ] ??= (array) Settings::get( $section . '.' . $u['key'], [] );
					$values[ $u['key'] ][] = $u['value'];
				}
			}
			try {
				Settings::update( $section, $values );
			} catch ( \InvalidArgumentException $e ) {
				foreach ( $changes as $i => $u ) {
					$failed[] = [ 'value' => (string) $u['value'], 'why' => $e->getMessage() ];
					unset( $record['items'][ $i ] );
				}
				continue;
			}
			foreach ( $changes as $i => $u ) { // A settings list has a limit of its own and drops what is over it.
				if ( ! self::is_set( $u ) ) {
					$failed[] = [ 'value' => (string) $u['value'], 'why' => __( 'The settings did not accept it. The list there may be full.', 'alastor' ) ];
					unset( $record['items'][ $i ] );
				}
			}
		}
		$record['items'] = array_values( $record['items'] );
		$record['count'] = count( array_filter( $record['items'], static fn( $u ) => empty( $u['implied'] ) ) );
		self::save( $record );
		Audit::log( 'switch.imported', $name, $failed ? 'partial' : 'success', [ 'import' => $id, 'taken_over' => $record['count'], 'failed' => count( $failed ) ], 'notice' );
		return [ 'id' => $id, 'done' => $record['count'], 'failed' => $failed ];
	}

	/** Whether a setting still has the value of an import. */
	private static function is_set( array $u ): bool {
		$now = Settings::get( $u['section'] . '.' . $u['key'] );
		return 'value' === $u['type'] ? $now === $u['new'] : in_array( $u['value'], (array) $now, true );
	}

	/** What undoing would do now: values somebody changed since then are left alone. */
	public static function undoable( array $record ): array {
		$rows = [];
		if ( class_exists( Lists::class ) ) {
			foreach ( Lists::all() as $r ) {
				$rows[ $r['kind'] . '|' . $r['range'] ] = $r;
			}
		}
		$out = [ 'go' => [], 'left' => [] ];
		foreach ( $record['items'] as $u ) {
			if ( 'list' === $u['type'] ) {
				$row = $rows[ $u['kind'] . '|' . $u['value'] ] ?? null;
				$ok  = $row && $row['note'] === $u['note'];
				$u['row'] = $ok ? $row['id'] : 0;
			} else {
				$ok = self::is_set( $u );
			}
			$out[ $ok ? 'go' : 'left' ][] = $u;
		}
		// The administrator address was written down only so that it would not drop out.
		// It stays while other addresses are on the list.
		$gone = array_column( array_filter( $out['go'], static fn( $u ) => 'notifications' === ( $u['section'] ?? '' ) ), 'value' );
		$stay = array_diff( (array) Settings::get( 'notifications.recipients', [] ), $gone );
		foreach ( $out as $to => $rows ) {
			$out[ $to ] = array_values( array_filter( $rows, static fn( $u ) => empty( $u['implied'] ) || ( 'go' === $to && ! $stay ) ) );
		}
		return $out;
	}

	/** @return array{done:int,left:int}|\WP_Error */
	public static function undo( int $id ): array|\WP_Error {
		$record = self::get( $id );
		if ( ! $record || $record['undone_at'] ) {
			return new \WP_Error( 'alastor_switch_gone', __( 'This import was undone already or is no longer listed.', 'alastor' ), [ 'status' => 404 ] );
		}
		$plan     = self::undoable( $record );
		$sections = [];
		foreach ( $plan['go'] as $u ) {
			if ( 'list' === $u['type'] ) {
				Lists::remove( $u['row'] );
			} elseif ( 'value' === $u['type'] ) {
				$sections[ $u['section'] ][ $u['key'] ] = $u['old'];
			} else {
				$now = $sections[ $u['section'] ][ $u['key'] ] ?? (array) Settings::get( $u['section'] . '.' . $u['key'], [] );
				$sections[ $u['section'] ][ $u['key'] ] = array_values( array_filter( $now, static fn( $v ) => $v !== $u['value'] ) );
			}
		}
		try {
			foreach ( $sections as $section => $values ) {
				Settings::update( $section, $values );
			}
		} catch ( \InvalidArgumentException $e ) {
			Audit::log( 'switch.undone', $record['name'], 'failed', [ 'import' => $id, 'reason' => $e->getMessage() ], 'warning' );
			return new \WP_Error( 'alastor_switch_undo', $e->getMessage() );
		}
		$done                = count( array_filter( $plan['go'], static fn( $u ) => empty( $u['implied'] ) ) );
		$record['undone_at'] = time();
		self::save( $record );
		self::hand_over( $record );
		Audit::log( 'switch.undone', $record['name'], 'success', [ 'import' => $id, 'taken_back' => $done, 'left' => count( $plan['left'] ) ], 'notice' );
		return [ 'done' => $done, 'left' => count( $plan['left'] ) ];
	}

	/**
	 * A later import that replaced a number of this one would bring this one's number
	 * back when it is undone. It gets the number from before both.
	 */
	private static function hand_over( array $undone ): void {
		$before = [];
		foreach ( $undone['items'] as $u ) {
			if ( 'value' === $u['type'] ) {
				$before[ $u['section'] . '.' . $u['key'] ] = $u;
			}
		}
		foreach ( array_reverse( self::all() ) as $later ) {
			if ( $later['id'] <= $undone['id'] || $later['undone_at'] ) {
				continue;
			}
			$changed = false;
			foreach ( $later['items'] as $i => $u ) {
				$name  = ( $u['section'] ?? '' ) . '.' . ( $u['key'] ?? '' );
				$first = $before[ $name ] ?? null;
				if ( 'value' === $u['type'] && $first ) {
					unset( $before[ $name ] ); // Only the import that followed directly.
					if ( $u['old'] === $first['new'] ) {
						$later['items'][ $i ]['old'] = $first['old'];
						$changed                     = true;
					}
				}
			}
			if ( $changed ) {
				self::save( $later );
			}
		}
	}
}
