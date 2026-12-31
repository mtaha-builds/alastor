<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Checkup;

use Alastor\Core\Findings;
use Alastor\Core\Plugin;
use Alastor\Hardening\Fixes;
use Alastor\Incident\Plan;

defined( 'ABSPATH' ) || exit;

/**
 * One ordered list of what to do. The steps come from the clean-up plan, the hardening checks and the
 * backup state; this class only puts them in a fixed order and explains them.
 */
final class Advice {

	/** Settings that only ALASTOR itself applies, that change no file and that rarely disturb anything. They may be confirmed together. */
	public const TOGETHER = [ 'version', 'powered_by', 'user_names', 'pingback', 'header_nosniff', 'header_referrer' ];
	private const GROUP   = [ 'malware' => 'infection', 'changed' => 'infection', 'return' => 'return', 'holes' => 'holes', 'config' => 'settings' ];

	/** The order and its reason. */
	public static function groups(): array {
		return [
			'return'    => [ __( 'Ways back in', 'alastor' ), __( 'A hidden loader, a scheduled task or an unknown account can bring everything else back, so they go first.', 'alastor' ) ],
			'infection' => [ __( 'Active infection', 'alastor' ), __( 'Harmful or changed files can hurt visitors at this moment. With nothing left that restores them, they stay gone.', 'alastor' ) ],
			'holes'     => [ __( 'Open holes', 'alastor' ), __( 'Known holes are how most attackers get in. Closing them comes after the clean-up, so that an update does not hide traces.', 'alastor' ) ],
			'settings'  => [ __( 'Weak settings', 'alastor' ), __( 'They make an attack easier, but they are no sign that one happened.', 'alastor' ) ],
			'habits'    => [ __( 'Good habits', 'alastor' ), __( 'Nothing is wrong here now. These steps help you later.', 'alastor' ) ],
		];
	}

	public static function make(): array|\WP_Error {
		if ( ! Plugin::module( 'incident' ) || ! class_exists( Plan::class ) ) {
			return new \WP_Error( 'alastor_no_plan', __( 'The clean-up part of ALASTOR did not start, so there is no plan. Look at Diagnostics.', 'alastor' ), [ 'status' => 503 ] );
		}
		$plan   = Plan::make();
		$facts  = array_column( Findings::query( [ 'status' => 'open', 'per_page' => 200 ] )['items'], null, 'id' );
		$groups = [];
		foreach ( self::groups() as $id => $g ) {
			$groups[ $id ] = [ 'id' => $id, 'title' => $g[0], 'why' => $g[1], 'items' => [] ];
		}
		$checks = Plugin::module( 'hardening' ) ? array_column( Fixes::report()['items'], null, 'id' ) : [];
		$seen   = [];
		$grave  = false;
		foreach ( $plan['groups'] as $g ) {
			foreach ( $g['items'] as $i ) {
				$f     = $facts[ $i['id'] ] ?? [];
				$check = 'hardening' === ( $f['module'] ?? '' ) ? $i['object'] : '';
				$to    = self::GROUP[ $g['id'] ] ?? 'infection';
				if ( 'infection' === $to && in_array( $i['object_type'], [ 'request', 'url' ], true ) && in_array( $i['severity'], [ 'low', 'info' ], true ) ) {
					$to = 'settings'; // Somebody tried something; that is no infection.
				}
				$grave = $grave || ( 'infection' === $to && 'critical' === $i['severity'] && in_array( $i['confidence'], [ 'confirmed', 'high' ], true ) );
				if ( $check ) {
					$seen[ $check ] = true;
				}
				$main = array_column( $i['actions'], null, 'id' )[ $i['action'] ] ?? null;
				$groups[ $to ]['items'][] = [
					'key'        => 'finding:' . $i['id'],
					'finding_id' => $i['id'],
					'check'      => $check,
					'title'      => $i['title'],
					'object'     => $i['object'],
					'type'       => $i['object_type'],
					'severity'   => $i['severity'],
					'confidence' => $i['confidence'],
					'why'        => (string) ( $f['reason'] ?? '' ),
					'todo'       => $i['recommendation'],
					'action'     => $main,
					'path'       => $main ? '/incident/findings/' . $i['id'] . '/actions/' . $main['id'] : '',
					'together'   => $check && in_array( $check, self::TOGETHER, true ) && ! empty( $checks[ $check ]['can_apply'] ),
				] + self::effort( $main['id'] ?? '', $check );
			}
		}
		foreach ( $checks as $id => $c ) {
			if ( 'attention' !== $c['state'] || isset( $seen[ $id ] ) ) {
				continue;
			}
			$groups['habits']['items'][] = [
				'key'        => 'check:' . $id,
				'finding_id' => 0,
				'check'      => $id,
				/* translators: %s: how a setting should be, for example 'Pingbacks are off'. */
				'title'      => sprintf( __( 'Not yet the case: %s', 'alastor' ), $c['title'] ),
				'object'     => '',
				'type'       => 'setting',
				'severity'   => 'low',
				'confidence' => 'confirmed',
				'why'        => trim( $c['current'] . ' ' . $c['benefit'] ),
				'todo'       => $c['can_apply'] ? __( 'Apply the fix here. ALASTOR shows the change first.', 'alastor' ) : $c['manual'],
				'action'     => $c['can_apply'] ? [ 'id' => 'hardening', 'label' => __( 'Apply the fix', 'alastor' ), 'danger' => 'salts' === $id ] : null,
				'path'       => $c['can_apply'] ? "/hardening/$id/apply" : '',
				'link'       => '#/hardening',
				'together'   => $c['can_apply'] && in_array( $id, self::TOGETHER, true ),
			] + self::effort( $c['can_apply'] ? 'hardening.apply' : '', $id );
		}
		if ( 'ok' !== $plan['backup']['level'] ) {
			$groups['habits']['items'][] = self::note( 'backup', __( 'Have a fresh backup that was read back', 'alastor' ), $plan['backup']['text'], __( 'Create a backup, let ALASTOR verify it, and keep a copy outside this server.', 'alastor' ), '#/backups' );
		}
		$updates = Stages::updates();
		if ( $updates ) {
			/* translators: %d: number. */
			$groups['habits']['items'][] = self::note( 'updates', sprintf( _n( 'Install %d waiting update', 'Install %d waiting updates', $updates, 'alastor' ), $updates ), __( 'Updates often close holes before anyone writes about them.', 'alastor' ), __( 'Make a backup first, then update on the Updates page of WordPress.', 'alastor' ), self_admin_url( 'update-core.php' ) );
		}
		$shown = [];
		foreach ( array_filter( $groups, static fn( $g ) => (bool) $g['items'] ) as $g ) {
			$shown[] = [ 'title' => ( count( $shown ) + 1 ) . '. ' . $g['title'] ] + $g; // Numbered here, because empty groups are left out.
		}
		return [
			'groups' => $shown,
			'total'  => $plan['total'],
			'shown'  => $plan['shown'],
			'backup' => $plan['backup'],
			'max'    => Together::MAX,
			'people' => self::people( $grave, $checks ),
		];
	}

	private static function note( string $key, string $title, string $why, string $todo, string $link ): array {
		return [ 'key' => $key, 'finding_id' => 0, 'check' => '', 'title' => $title, 'object' => '', 'type' => 'setting', 'severity' => 'info', 'confidence' => 'confirmed', 'why' => $why, 'todo' => $todo, 'action' => null, 'path' => '', 'link' => $link, 'together' => false ] + self::effort( '', '' );
	}

	/** How long the site is affected, and whether the step can be undone. Fixed texts by kind of action; the preview has the last word. */
	private static function effort( string $action, string $check ): array {
		$page = __( 'The site stays open. The step takes a few seconds.', 'alastor' );
		return match ( true ) {
			'salts' === $check && '' !== $action => [ 'blocks' => __( 'The site stays open, but everyone has to sign in again.', 'alastor' ), 'undo' => 'no' ],
			in_array( $action, [ 'file.quarantine', 'file.clean' ], true ) => [ 'blocks' => $page, 'undo' => 'yes' ],
			'hardening.apply' === $action => [ 'blocks' => __( 'The site stays open. ALASTOR opens some pages before and after, which can take up to a minute.', 'alastor' ), 'undo' => 'yes' ],
			str_contains( $action, 'update' ) => [ 'blocks' => __( 'WordPress shows its maintenance page during an update, usually for less than a minute.', 'alastor' ), 'undo' => 'preview' ],
			'' !== $action => [ 'blocks' => $page, 'undo' => 'preview' ],
			default => [ 'blocks' => __( 'Depends on how you do it.', 'alastor' ), 'undo' => 'hand' ],
		};
	}

	/** What ALASTOR cannot do itself. */
	private static function people( bool $grave, array $checks ): array {
		$out = [];
		if ( $grave ) {
			$out[] = [ 'title' => __( 'A person who cleans hacked sites', 'alastor' ), 'text' => __( 'A critical finding is sure. If shop data, customer data or several sites are affected, or if it comes back after a clean-up, ask a specialist.', 'alastor' ), 'link' => Plugin::module( 'expert' ) || class_exists( \Alastor\ExpertHelp\Module::class ) ? '#/expert' : '' ];
		}
		$b      = Stages::newest_backup();
		$remote = $b && $b['remote_ok_at'];
		if ( ! $remote ) {
			$out[] = [ 'title' => __( 'A backup outside this server', 'alastor' ), 'text' => __( 'ALASTOR does not know of a checked copy elsewhere. It can send copies to a storage that you own, but you have to provide that storage.', 'alastor' ), 'link' => '#/backups' ];
		}
		$hand = array_filter( $checks, static fn( $c ) => in_array( $c['state'], [ 'problem', 'attention' ], true ) && ! $c['can_apply'] && '' !== $c['manual'] );
		if ( $hand ) {
			/* translators: %s: list of settings. */
			$out[] = [ 'title' => __( 'Settings of your host', 'alastor' ), 'text' => sprintf( __( 'ALASTOR cannot change these: %s. Do them by hand or ask your host.', 'alastor' ), implode( '; ', array_column( $hand, 'title' ) ) ), 'link' => '#/hardening' ];
		}
		$out[] = [ 'title' => __( 'Updates of paid plugins and themes', 'alastor' ), 'text' => __( 'They need the licence of their maker. ALASTOR cannot download them, and it cannot always tell that one is waiting. Look into your account there.', 'alastor' ), 'link' => '' ];
		return $out;
	}
}
