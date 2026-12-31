<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Persistence;

use Alastor\Core\Budget;
use Alastor\Core\Redact;

defined( 'ABSPATH' ) || exit;

final class CronEvents extends Surface {

	/** Tasks of WordPress itself. Some requests do not load the code behind them. */
	private const CORE = [ 'wp_version_check', 'wp_update_plugins', 'wp_update_themes', 'wp_scheduled_delete', 'wp_scheduled_auto_draft_delete', 'delete_expired_transients', 'wp_privacy_delete_old_export_files', 'wp_site_health_scheduled_check', 'recovery_mode_clean_expired_keys', 'wp_https_detection', 'wp_update_user_counts', 'wp_delete_temp_updater_backups', 'publish_future_post', 'do_pings', 'upgrader_scheduled_cleanup', 'importer_scheduled_cleanup', 'wp_split_shared_term_batch', 'update_network_counts', 'wp_maybe_auto_update', 'wp_update_comment_type_batch' ];

	public function id(): string {
		return 'cron';
	}

	public function label(): string {
		return __( 'Scheduled tasks of WordPress', 'alastor' );
	}

	public function group(): string {
		return 'schedule';
	}

	public function effect(): string {
		return 'schedule';
	}

	public function about(): array {
		return [
			'checks' => __( 'Every task in WP-Cron: its interval, its arguments, and which file holds the code it calls. Tasks whose code lies in a writable folder, or that no loaded code handles, are reported.', 'alastor' ),
			'needs'  => __( 'Nothing beyond WordPress itself.', 'alastor' ),
			'limits' => __( 'The cron jobs of the server (crontab, hosting panel) are outside WordPress. Look at them in your hosting account.', 'alastor' ),
			'doubt'  => __( 'A task left behind by a removed plugin has no code. Some plugins load their code only in the dashboard, so it can look the same.', 'alastor' ),
			'fix'    => __( 'Remove the task. A copy is kept so you can put it back.', 'alastor' ),
		];
	}

	/** Every event of one hook. */
	public static function events( string $hook ): array {
		$out = [];
		foreach ( (array) _get_cron_array() as $time => $hooks ) {
			foreach ( (array) ( $hooks[ $hook ] ?? [] ) as $e ) {
				$out[] = [ 'time' => (int) $time, 'schedule' => $e['schedule'] ?? false, 'interval' => (int) ( $e['interval'] ?? 0 ), 'args' => (array) ( $e['args'] ?? [] ) ];
			}
		}
		return $out;
	}

	public function scan( array $state, Budget $budget ): array {
		global $wp_filter;
		$hooks = [];
		foreach ( (array) _get_cron_array() as $list ) {
			foreach ( array_keys( (array) $list ) as $hook ) {
				$hooks[ (string) $hook ] = true;
			}
		}
		$items = [];
		foreach ( array_keys( $hooks ) as $hook ) {
			$hook    = (string) $hook;
			$events  = self::events( $hook );
			$callers = [];
			foreach ( $wp_filter[ $hook ]->callbacks ?? [] as $group ) {
				foreach ( $group as $cb ) {
					$callers[] = Surfaces::origin( $cb['function'] );
				}
			}
			$owners   = array_column( $callers, 'owner' );
			$args     = wp_json_encode( array_column( $events, 'args' ), JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR ) ?: '';
			$interval = min( array_map( static fn( $e ) => $e['interval'] ?: PHP_INT_MAX, $events ) );
			$signals  = [];
			foreach ( $callers as $c ) {
				if ( 'eval' === $c['owner'] || 'writable' === $c['owner'] ) {
					/* translators: %s: file. */
					$signals[] = Surfaces::signal( 'origin', __( 'Scheduled task runs code from an unusual place', 'alastor' ), 'critical', 'high', sprintf( __( 'The code is in %s.', 'alastor' ), $c['path'] ?: $c['label'] ) );
				} elseif ( 'outside' === $c['owner'] ) {
					/* translators: %s: file. */
					$signals[] = Surfaces::signal( 'origin', __( 'Scheduled task runs code from outside this site', 'alastor' ), 'medium', 'medium', sprintf( __( 'The code is in %s.', 'alastor' ), $c['path'] ) );
				}
			}
			$code = Surfaces::code( stripslashes( $args ), 'option' );
			foreach ( $code as $s ) {
				$signals[] = [ 'title' => __( 'Scheduled task carries code in its arguments', 'alastor' ), 'text' => $s['title'] ] + $s;
			}
			$core = in_array( $hook, self::CORE, true );
			if ( ! $callers && ! $core ) {
				$random = preg_match( '/^(?=.*\d)[a-f0-9]{8,}$|^[bcdfghjklmnpqrstvwxz]{7,}$/i', $hook );
				$url    = preg_match( '~https?://~i', $args );
				if ( $random || $url || $interval < 300 ) {
					$signals[] = Surfaces::signal( 'orphan', __( 'Unknown scheduled task', 'alastor' ), 'medium', 'medium', implode( ' ', array_filter( [ __( 'No loaded code handles it.', 'alastor' ), $random ? __( 'Its name looks random.', 'alastor' ) : '', $url ? __( 'Its arguments contain an address.', 'alastor' ) : '', $interval < 300 ? __( 'It runs more often than every 5 minutes.', 'alastor' ) : '' ] ) ) );
				} else {
					$signals[] = Surfaces::signal( 'orphan', __( 'Scheduled task without code', 'alastor' ), 'low', 'low', __( 'No loaded code handles it. Usually a removed plugin left it behind.', 'alastor' ) );
				}
			}
			$names = array_values( array_unique( array_map( static fn( $e ) => $e['schedule'] ? (string) $e['schedule'] : 'once', $events ) ) );
			sort( $names );
			$clear   = array_map( static fn( $e ) => [ 'next' => gmdate( 'Y-m-d H:i', $e['time'] ) . ' UTC', 'repeats' => $e['schedule'] ? (string) $e['schedule'] : 'once', 'arguments' => self::short( $e['args'] ) ], array_slice( $events, 0, 5 ) );
			$items[] = [
				'key'            => $hook,
				'label'          => $hook,
				'hash'           => $hook . '|' . implode( ',', $names ),
				'object_type'    => 'cron',
				'object'         => $hook,
				'data'           => [ 'events' => count( $events ), 'repeats' => implode( ', ', $names ), 'next' => $events[0]['time'] ?? 0, 'examples' => $clear, 'code' => array_map( static fn( $c ) => trim( $c['name'] . ' (' . ( $c['path'] ? $c['path'] . ':' . $c['line'] : $c['label'] ) . ')' ), array_slice( $callers, 0, 6 ) ), 'belongs_to' => implode( ', ', array_unique( array_merge( $core ? [ 'WordPress' ] : [], array_column( $callers, 'label' ) ) ) ) ],
				'signals'        => $signals,
				'new'            => $core || $callers && ! array_diff( $owners, [ 'core', 'plugin', 'theme', 'php' ] ) ? null : Surfaces::signal( 'new', __( 'New scheduled task', 'alastor' ), 'medium', 'medium', __( 'It was not there when the snapshot was taken, and no installed plugin, theme or WordPress itself handles it.', 'alastor' ) ),
				'actions'        => [ 'cron_remove' ],
				'recommendation' => __( 'Look for the task name in your plugins. If nothing uses it, remove it and check again later. A task that comes back is created by code that is still on the site.', 'alastor' ),
				'limitation'     => __( 'Code that a plugin loads only in the dashboard is not visible during this check, so a harmless task can look unknown.', 'alastor' ),
			];
		}
		return self::all( $items );
	}

	private static function short( array $args ): string {
		$text = $args ? (string) wp_json_encode( Redact::data( $args ), JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR ) : '';
		return mb_strlen( $text ) > 200 ? mb_substr( $text, 0, 200 ) . '...' : $text;
	}
}
