<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Accounts;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Budget;
use Alastor\Persistence\Surface;
use Alastor\Persistence\Surfaces;

defined( 'ABSPATH' ) || exit;

final class AppPasswords extends Surface {

	public function id(): string {
		return 'app_passwords';
	}

	public function label(): string {
		return __( 'Application passwords', 'alastor' );
	}

	public function group(): string {
		return 'accounts';
	}

	public function effect(): string {
		return 'access';
	}

	public function about(): array {
		return [
			'checks' => __( 'Every application password: whose it is, its name, when it was made and last used. They open the REST API without the normal password, and changing that password does not end them.', 'alastor' ),
			'needs'  => __( 'Nothing beyond WordPress itself.', 'alastor' ),
			'limits' => __( 'API keys that plugins store in their own way are not visible.', 'alastor' ),
			'doubt'  => __( 'The WordPress mobile app, backup services and shop tools use them.', 'alastor' ),
			'fix'    => __( 'Revoke the password. It can be put back.', 'alastor' ),
		];
	}

	public function scan( array $state, Budget $budget ): array {
		global $wpdb;
		$people = Accounts::privileged();
		$rows   = (array) $wpdb->get_results( $wpdb->prepare( "SELECT m.user_id, m.meta_value, u.user_login FROM $wpdb->usermeta m INNER JOIN $wpdb->users u ON u.ID = m.user_id WHERE m.meta_key = %s ORDER BY m.user_id LIMIT 2000", \WP_Application_Passwords::USERMETA_KEY_APPLICATION_PASSWORDS ), ARRAY_A );
		$items  = [];
		foreach ( $rows as $row ) {
			$id    = (int) $row['user_id'];
			$power = isset( $people[ $id ] );
			foreach ( (array) Surfaces::plain( $row['meta_value'] ) as $p ) {
				if ( ! is_array( $p ) || empty( $p['uuid'] ) ) {
					continue;
				}
				$name    = (string) ( $p['name'] ?? '' );
				$items[] = [
					'key'            => $id . ':' . $p['uuid'],
					'label'          => $row['user_login'] . ' / ' . $name,
					'hash'           => $p['uuid'] . '|' . $name . '|' . ( $p['created'] ?? 0 ),
					'object_type'    => 'user',
					'object'         => 'user:' . $id,
					'data'           => [ 'user_id' => $id, 'login' => $row['user_login'], 'name' => $name, 'uuid' => (string) $p['uuid'], 'administrator' => $power, 'created' => (int) ( $p['created'] ?? 0 ), 'last_used' => (int) ( $p['last_used'] ?? 0 ), 'last_ip' => (string) ( $p['last_ip'] ?? '' ) ],
					'signals'        => [],
					'new'            => $power
						? Surfaces::signal( 'new', __( 'New application password of an administrator', 'alastor' ), 'high', 'medium', __( 'It was made after the snapshot and gives full access through the REST API.', 'alastor' ) )
						: Surfaces::signal( 'new', __( 'New application password', 'alastor' ), 'low', 'medium', __( 'It was made after the snapshot.', 'alastor' ) ),
					'actions'        => [ 'app_revoke' ],
					'recommendation' => __( 'Ask the owner of the account whether they made it. If not, revoke it and change the normal password too.', 'alastor' ),
					'limitation'     => __( 'WordPress stores the last use only once a day.', 'alastor' ),
				];
			}
		}
		return self::all( $items );
	}
}
