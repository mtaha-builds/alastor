<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

use Alastor\Activity\Labels;
use Alastor\Core\Audit;

defined( 'ABSPATH' ) || exit;

/**
 * Puts findings, file times, log entries and the work on the incident in one order.
 */
final class Timeline {

	private const EVENTS = [ 'login.', 'user.', 'plugin.', 'theme.', 'core.', 'file.', 'option.', 'cron.', 'integrity.', 'firewall.', 'lockdown.', 'recovery.', 'settings.', 'backup.', 'persistence.' ];
	private const MAX    = 600;

	/** @return array{items:array,from:int,to:int,cut:bool} Newest first. */
	public static function of( array $incident ): array {
		$items = [];
		$start = $incident['created_at'];
		$proof = [];
		foreach ( Evidence::list( [ 'incident_id' => $incident['id'] ] ) as $e ) {
			$proof[ $e['finding_id'] ] ??= $e;
		}
		foreach ( $incident['findings'] as $f ) {
			$start   = min( $start, $f['first_seen'] );
			$items[] = [ 'id' => 'f' . $f['id'], 'time' => $f['first_seen'], 'source' => 'finding', 'tone' => $f['severity'], 'title' => $f['title'], 'detail' => $f['object'], 'actor' => '', 'to' => '/findings/' . $f['id'], 'certain' => true ];
			$state   = $proof[ $f['id'] ]['state'] ?? [];
			if ( ! empty( $state['mtime'] ) ) {
				$items[] = [ 'id' => 'm' . $f['id'], 'time' => (int) $state['mtime'], 'source' => 'file', 'tone' => 'neutral', 'title' => __( 'File last changed', 'alastor' ), 'detail' => (string) ( $state['path'] ?? $f['object'] ), 'actor' => '', 'to' => '/findings/' . $f['id'], 'certain' => false ];
				if ( ! empty( $state['ctime'] ) && abs( $state['ctime'] - $state['mtime'] ) > DAY_IN_SECONDS && '\\' !== DIRECTORY_SEPARATOR ) {
					$items[] = [ 'id' => 'c' . $f['id'], 'time' => (int) $state['ctime'], 'source' => 'file', 'tone' => 'neutral', 'title' => __( 'File record changed on the server', 'alastor' ), 'detail' => __( 'This is more than a day away from the change time. A copied archive or a forged date can be the reason.', 'alastor' ) . ' ' . $f['object'], 'actor' => '', 'to' => '/findings/' . $f['id'], 'certain' => false ];
				}
				if ( $state['mtime'] > $start - 30 * DAY_IN_SECONDS ) {
					$start = min( $start, (int) $state['mtime'] );
				}
			}
			if ( ! empty( $state['registered'] ) ) {
				$items[] = [ 'id' => 'u' . $f['id'], 'time' => (int) $state['registered'], 'source' => 'user', 'tone' => 'neutral', 'title' => __( 'Account created', 'alastor' ), 'detail' => (string) $state['login'], 'actor' => '', 'to' => '/findings/' . $f['id'], 'certain' => false ];
			}
		}
		$from   = $start - DAY_IN_SECONDS;
		$to     = $incident['closed_at'] ?? time();
		$log    = Audit::query( [ 'action' => self::EVENTS, 'from' => $from, 'to' => $to, 'per_page' => self::MAX ] );
		$events = [];
		$words  = class_exists( Labels::class ); // The folder of a part can be missing.
		foreach ( $log['items'] as $e ) {
			// The same thing again and again (failed sign-ins, blocked requests) is one line per hour.
			$key = implode( '|', [ $e['action'], $e['outcome'], $e['object'], $e['actor'], $e['ip'], intdiv( $e['created_at'], HOUR_IN_SECONDS ) ] );
			if ( isset( $events[ $key ] ) ) {
				++$events[ $key ]['count'];
				continue;
			}
			[ $about, $link ] = $words ? Labels::object( $e['action'], $e['object'] ) : [ $e['object'], '' ];
			$events[ $key ]   = [
				'id'      => 'e' . $e['id'],
				'time'    => $e['created_at'],
				'source'  => 'event',
				'tone'    => [ 'critical' => 'critical', 'warning' => 'medium' ][ $e['level'] ] ?? 'neutral',
				'title'   => $words ? Labels::title( $e['action'] ) : $e['action'],
				'outcome' => $e['outcome'],
				'outcome_label' => $words ? Labels::outcome( $e['outcome'] ) : $e['outcome'],
				'detail'  => $about,
				'actor'   => trim( $e['actor'] . ( $e['ip'] ? ' ' . $e['ip'] : '' ) ),
				'to'      => $link,
				'certain' => true,
				'count'   => 1,
			];
		}
		foreach ( Incidents::entries( $incident['id'] ) as $e ) {
			$items[] = [ 'id' => 'l' . $e['id'], 'time' => $e['created_at'], 'source' => $e['kind'], 'tone' => 'watch' === $e['kind'] && ! empty( $e['data']['returned'] ) ? 'critical' : ( isset( $e['data']['ok'] ) && ! $e['data']['ok'] ? 'high' : 'neutral' ), 'title' => $e['title'], 'detail' => $e['detail'], 'actor' => $e['actor'], 'to' => '', 'certain' => true ];
		}
		/**
		 * Lets modules add what they recorded, for example file changes.
		 *
		 * @param array $items id, time, source, tone, title, detail, actor, to, certain.
		 */
		$items = (array) apply_filters( 'alastor_incident_timeline', array_merge( $items, array_values( $events ) ), $incident, $from, $to );
		usort( $items, static fn( $a, $b ) => $b['time'] <=> $a['time'] );
		return [ 'items' => $items, 'from' => $from, 'to' => $to, 'cut' => $log['total'] > count( $log['items'] ) ];
	}
}
