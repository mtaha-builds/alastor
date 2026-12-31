<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SwitchOver;

use Alastor\Core\Plugin;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Moving from another security plugin: shows what is stored, takes over what
 * ALASTOR has a setting for, and warns when two plugins do the same job. Nothing of
 * the other plugin is changed.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'switch';
	}

	public function label(): string {
		return __( 'Switch to ALASTOR', 'alastor' );
	}

	public function boot(): void {}

	public function privacy(): array {
		return [ [
			'data'        => __( 'List of the values taken over from another security plugin', 'alastor' ),
			'purpose'     => __( 'To undo an import', 'alastor' ),
			'stored'      => __( 'Option in the database', 'alastor' ),
			'retention'   => __( 'The last 20 imports', 'alastor' ),
			'leaves_site' => false,
		] ];
	}

	public function routes( Rest $r ): void {
		$r->get( '/switch', [ $this, 'found' ] );
		$r->get( '/switch/{source}', [ $this, 'plan' ] );
		$items = [ 'items' => [ 'type' => 'array', 'required' => true, 'minItems' => 1, 'maxItems' => Plan::MAX, 'items' => [ 'type' => 'string', 'pattern' => '^[0-9a-f]{16}$' ] ] ];
		$r->confirmed( '/switch/{source}/import', [ $this, 'preview' ], [ $this, 'import' ], $items );
		$r->confirmed( '/switch/imports/{id}/undo', [ $this, 'undo_preview' ], [ $this, 'undo' ] );
	}

	/** Plugins that are installed or left settings behind, and earlier imports. */
	public function found(): array {
		$plugins = array_values( array_filter( array_map( [ Sources::class, 'status' ], Sources::IDS ), static fn( $p ) => $p['installed'] || $p['settings'] || $p['active'] ) );
		$imports = array_map( static function ( array $i ): array {
			$user = get_userdata( (int) $i['by'] );
			return [ 'id' => $i['id'], 'source' => $i['source'], 'name' => $i['name'], 'at' => $i['at'], 'by' => $user ? $user->display_name : '', 'count' => $i['count'], 'undone_at' => $i['undone_at'] ];
		}, Imports::all() );
		return [
			'plugins'       => $plugins,
			'overlaps'      => self::overlaps( $plugins ),
			'imports'       => $imports,
			'plugins_url'   => admin_url( 'plugins.php' ),
			'firewall_mode' => Plugin::module( 'firewall' ) ? (string) Settings::get( 'firewall.mode' ) : 'off',
		];
	}

	/** Jobs that ALASTOR and another active plugin, or two others, do at the same time. */
	private static function overlaps( array $plugins ): array {
		$own = [
			'login'    => Plugin::module( 'login' ) && Settings::get( 'login.limit' ),
			'firewall' => Plugin::module( 'firewall' ) && 'off' !== Settings::get( 'firewall.mode' ),
		];
		$text = [
			'login'    => [ __( 'More than one plugin limits logins', 'alastor' ), __( 'A person can be locked out by one plugin while the other shows nothing. If that happens, look in both. Leave only one switched on.', 'alastor' ) ],
			'firewall' => [ __( 'More than one firewall is running', 'alastor' ), __( 'Every request is checked twice, and it is hard to see which one blocked a visitor. Keep the firewall of ALASTOR in monitor mode until the other one is off.', 'alastor' ) ],
		];
		$out = [];
		foreach ( $text as $job => [ $title, $detail ] ) {
			$who = array_column( array_filter( $plugins, static fn( $p ) => in_array( $job, $p['jobs'], true ) ), 'name' );
			if ( $own[ $job ] ) {
				$who[] = 'ALASTOR';
			}
			if ( count( $who ) > 1 ) {
				$out[] = [ 'job' => $job, 'title' => $title, 'detail' => $detail, 'who' => $who ];
			}
		}
		return $out;
	}

	private static function source( \WP_REST_Request $q ): string|\WP_Error {
		$id = (string) $q['source'];
		if ( ! in_array( $id, Sources::IDS, true ) || ! Sources::status( $id )['settings'] ) {
			return new \WP_Error( 'alastor_switch_none', __( 'No settings of this plugin were found on this site.', 'alastor' ), [ 'status' => 404 ] );
		}
		return $id;
	}

	public function plan( \WP_REST_Request $q ): array|\WP_Error {
		$id = self::source( $q );
		if ( is_wp_error( $id ) ) {
			return $id;
		}
		$plan          = Plan::build( $id );
		$plan['items'] = array_map( static fn( $i ) => array_diff_key( $i, [ 'do' => 1 ] ), $plan['items'] );
		return $plan + [ 'plugin' => Sources::status( $id ), 'max' => Plan::MAX ];
	}

	/** The chosen items, or an error when one of them cannot be taken over any more. */
	private static function chosen( \WP_REST_Request $q ): array|\WP_Error {
		$id = self::source( $q );
		if ( is_wp_error( $id ) ) {
			return $id;
		}
		$all = Plan::by_id( Plan::build( $id ) );
		$out = [];
		foreach ( array_unique( (array) $q['items'] ) as $item ) {
			if ( 'take' !== ( $all[ $item ]['state'] ?? '' ) ) {
				return new \WP_Error( 'alastor_changed', __( 'Something changed since the list was loaded. Load it again.', 'alastor' ), [ 'status' => 409 ] );
			}
			$out[] = $all[ $item ];
		}
		return $out;
	}

	public function preview( \WP_REST_Request $q ): array|\WP_Error {
		$items = self::chosen( $q );
		if ( is_wp_error( $items ) ) {
			return $items;
		}
		$labels  = self::labels();
		$changes = [];
		foreach ( array_slice( $items, 0, 100 ) as $i ) {
			$changes[] = 'login' === $i['kind'] ? [ 'label' => $i['value'], 'from' => $i['from'], 'to' => $i['to'] ] : [ 'label' => $labels[ $i['kind'] ], 'detail' => $i['value'] ];
		}
		if ( count( $items ) > 100 ) {
			/* translators: %s: number. */
			$changes[] = sprintf( __( 'and %s more', 'alastor' ), number_format_i18n( count( $items ) - 100 ) );
		}
		$warnings = [];
		$kinds    = array_column( $items, 'kind' );
		if ( in_array( 'block', $kinds, true ) ) {
			$warnings[] = 'off' === Settings::get( 'firewall.mode' )
				? __( 'The firewall of ALASTOR is off. Blocked addresses are refused as soon as you switch it on, in monitor mode too.', 'alastor' )
				: __( 'Blocked addresses are refused at once, in monitor mode too. An address can belong to many people.', 'alastor' );
		}
		if ( in_array( 'allow', $kinds, true ) ) {
			$warnings[] = __( 'Allowed addresses pass the firewall without a check. Take over only addresses you still know.', 'alastor' );
		}
		if ( array_intersect( [ 'scan', 'files' ], $kinds ) ) {
			$warnings[] = __( 'Folders that are left out are not checked. Malware can hide there.', 'alastor' );
		}
		return [
			/* translators: 1: number, 2: name of a plugin. */
			'summary'    => sprintf( _n( '%1$s value is taken over from %2$s. The other plugin is not changed.', '%1$s values are taken over from %2$s. The other plugin is not changed.', count( $items ), 'alastor' ), number_format_i18n( count( $items ) ), Sources::name( $q['source'] ) ),
			'changes'    => $changes,
			'reversible' => true,
			'warnings'   => $warnings,
			'state'      => Plan::state( $items ),
		];
	}

	public function import( \WP_REST_Request $q ): array|\WP_Error {
		$items = self::chosen( $q );
		if ( is_wp_error( $items ) ) {
			return $items;
		}
		$done = Imports::run( $q['source'], $items );
		/* translators: %s: number. */
		$text = sprintf( _n( '%s value taken over.', '%s values taken over.', $done['done'], 'alastor' ), number_format_i18n( $done['done'] ) );
		if ( $done['failed'] ) {
			/* translators: 1: number, 2: reason. */
			$text .= ' ' . sprintf( __( '%1$s could not be taken over. First reason: %2$s', 'alastor' ), number_format_i18n( count( $done['failed'] ) ), $done['failed'][0]['why'] );
		}
		return $done + [ 'message' => $text ];
	}

	public function undo_preview( \WP_REST_Request $q ): array|\WP_Error {
		$record = Imports::get( (int) $q['id'] );
		if ( ! $record || $record['undone_at'] ) {
			return new \WP_Error( 'alastor_switch_gone', __( 'This import was undone already or is no longer listed.', 'alastor' ), [ 'status' => 404 ] );
		}
		$plan = Imports::undoable( $record );
		$rows = [];
		foreach ( array_slice( $plan['go'], 0, 100 ) as $u ) {
			$rows[] = match ( true ) {
				! empty( $u['implied'] ) => [ 'label' => __( 'Alerts go only to the administrator address again', 'alastor' ), 'detail' => $u['value'] ],
				'value' === $u['type']   => [ 'label' => $u['value'], 'from' => self::text( $u['new'] ), 'to' => self::text( $u['old'] ) ],
				default                  => [ 'label' => __( 'Remove', 'alastor' ), 'detail' => $u['value'] ],
			};
		}
		if ( count( $plan['go'] ) > 100 ) {
			/* translators: %s: number. */
			$rows[] = sprintf( __( 'and %s more', 'alastor' ), number_format_i18n( count( $plan['go'] ) - 100 ) );
		}
		return [
			/* translators: %s: name of a plugin. */
			'summary'    => sprintf( __( 'Takes back what was imported from %s. Everything else in ALASTOR stays.', 'alastor' ), $record['name'] ),
			'changes'    => $rows,
			'reversible' => false,
			/* translators: %s: number. */
			'warnings'   => $plan['left'] ? [ sprintf( _n( '%s value was changed or removed after the import and is left as it is.', '%s values were changed or removed after the import and are left as they are.', count( $plan['left'] ), 'alastor' ), number_format_i18n( count( $plan['left'] ) ) ) ] : [],
			'state'      => hash( 'sha256', (string) wp_json_encode( $plan ) ),
		];
	}

	public function undo( \WP_REST_Request $q ): array|\WP_Error {
		$done = Imports::undo( (int) $q['id'] );
		/* translators: %s: number. */
		return is_wp_error( $done ) ? $done : $done + [ 'message' => sprintf( _n( '%s value taken back.', '%s values taken back.', $done['done'], 'alastor' ), number_format_i18n( $done['done'] ) ) ];
	}

	private static function text( mixed $v ): string {
		return is_bool( $v ) ? ( $v ? __( 'on', 'alastor' ) : __( 'off', 'alastor' ) ) : (string) $v;
	}

	private static function labels(): array {
		return [
			'allow'       => __( 'Pass the firewall', 'alastor' ),
			'login_allow' => __( 'No limit for failed logins', 'alastor' ),
			'block'       => __( 'Block in the firewall', 'alastor' ),
			'scan'        => __( 'Leave out of the malware scan', 'alastor' ),
			'files'       => __( 'Leave out of the file check', 'alastor' ),
			'mail'        => __( 'Send alerts to', 'alastor' ),
		];
	}

	public function overview(): array {
		$plugins = array_values( array_filter( array_map( [ Sources::class, 'status' ], Sources::IDS ), static fn( $p ) => $p['active'] ) );
		$twice   = self::overlaps( $plugins );
		if ( ! $twice ) {
			return [];
		}
		return [ 'next' => [ [ 'title' => $twice[0]['title'], 'why' => implode( ', ', $twice[0]['who'] ) . '. ' . __( 'See the safe order for switching.', 'alastor' ), 'link' => '#/switch', 'priority' => 2 ] ] ];
	}
}
