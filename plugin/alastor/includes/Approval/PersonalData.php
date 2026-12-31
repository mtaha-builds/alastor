<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Approval;

defined( 'ABSPATH' ) || exit;

/**
 * The mark of a waiting account in the export and erase tools of WordPress.
 */
final class PersonalData {

	public static function hooks(): void {
		add_filter( 'wp_privacy_personal_data_exporters', static function ( $list ) {
			$list['alastor-approval'] = [ 'exporter_friendly_name' => __( 'ALASTOR approval of new accounts', 'alastor' ), 'callback' => [ self::class, 'export' ] ];
			return $list;
		} );
		add_filter( 'wp_privacy_personal_data_erasers', static function ( $list ) {
			$list['alastor-approval'] = [ 'eraser_friendly_name' => __( 'ALASTOR approval of new accounts', 'alastor' ), 'callback' => [ self::class, 'erase' ] ];
			return $list;
		} );
	}

	public static function export( string $email, int $page = 1 ): array {
		$user            = get_user_by( 'email', $email );
		[ $state, $time ] = $user ? Holds::state( $user->ID ) : [ '', 0 ];
		return [
			'data' => '' === $state ? [] : [ [
				'group_id'    => 'alastor-approval',
				'group_label' => __( 'Approval of the account', 'alastor' ),
				'item_id'     => 'alastor-approval-' . $user->ID,
				'data'        => [
					[ 'name' => __( 'State', 'alastor' ), 'value' => 'refused' === $state ? __( 'Refused', 'alastor' ) : __( 'Waiting', 'alastor' ) ],
					[ 'name' => __( 'Since', 'alastor' ), 'value' => gmdate( 'c', $time ) ],
				],
			] ],
			'done' => true,
		];
	}

	/** The mark stays with the account: without it the account could log in. */
	public static function erase( string $email, int $page = 1 ): array {
		$user = get_user_by( 'email', $email );
		$has  = $user && '' !== Holds::state( $user->ID )[0];
		return [
			'items_removed'  => false,
			'items_retained' => $has,
			'messages'       => $has ? [ __( 'ALASTOR keeps the mark that this account waits or was refused, because the account could log in without it. It goes when the account is deleted.', 'alastor' ) ] : [],
			'done'           => true,
		];
	}
}
