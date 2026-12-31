<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Fleet;

defined( 'ABSPATH' ) || exit;

/**
 * What a site allows its hub. The site keeps the list and checks it itself, so
 * a hub cannot give itself more.
 */
final class Rights {

	public const ALL = [ 'status', 'checks', 'settings', 'files', 'reach' ];

	/** Known rights only. Reading the status is always part of a connection. */
	public static function clean( mixed $list ): array {
		$list = array_filter( (array) $list, 'is_string' );
		return array_values( array_filter( self::ALL, static fn( $r ) => 'status' === $r || in_array( $r, $list, true ) ) );
	}

	/** Names and exact meaning, for both screens. */
	public static function texts(): array {
		return [
			[
				'id'    => 'status',
				'label' => __( 'Read the state of this site', 'alastor' ),
				'help'  => __( 'Open findings with title and place, versions, installed plugins and themes, known holes, times of the last checks and backup, and the protection settings a template can hold. No names of users, no visitors, no content.', 'alastor' ),
				'fixed' => true,
			],
			[
				'id'    => 'checks',
				'label' => __( 'Start checks', 'alastor' ),
				'help'  => __( 'Malware scan, file check, check of the return paths and vulnerability check. They only read.', 'alastor' ),
				'fixed' => false,
			],
			[
				'id'    => 'settings',
				'label' => __( 'Raise protection settings', 'alastor' ),
				'help'  => __( 'Settings from a fixed list, only to a stricter value, never to a weaker one. Also rule packs that are signed with a key you trust on this site.', 'alastor' ),
				'fixed' => false,
			],
			[
				'id'    => 'files',
				'label' => __( 'Keep a file record', 'alastor' ),
				'help'  => __( 'Once a day this site sends the names, sizes and checksums of its code files. Their content is never sent.', 'alastor' ),
				'fixed' => false,
			],
			[
				'id'    => 'reach',
				'label' => __( 'Look whether this site answers', 'alastor' ),
				'help'  => __( 'The hub opens the home page of this site up to every 15 minutes, as a visitor does. It notes only whether the page answered and when the certificate ends.', 'alastor' ),
				'fixed' => false,
			],
		];
	}
}
