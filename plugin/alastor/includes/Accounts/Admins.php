<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Accounts;

use Alastor\Core\Budget;
use Alastor\Persistence\Surface;
use Alastor\Persistence\Surfaces;

defined( 'ABSPATH' ) || exit;

final class Admins extends Surface {

	public function id(): string {
		return 'admins';
	}

	public function label(): string {
		return __( 'Accounts with administrative rights', 'alastor' );
	}

	public function group(): string {
		return 'accounts';
	}

	public function effect(): string {
		return 'access';
	}

	public function about(): array {
		return [
			'checks' => __( 'Every account that can manage settings, users, plugins or files, read directly from the database. Accounts that code hides from the Users page, rights given to one person outside a role, and new or changed accounts.', 'alastor' ),
			'needs'  => __( 'Nothing beyond WordPress itself.', 'alastor' ),
			'limits' => __( 'ALASTOR cannot tell whether the right person uses an account. Database and hosting accounts are not visible.', 'alastor' ),
			'doubt'  => __( 'Support staff, agencies and shop managers can have these rights on purpose.', 'alastor' ),
			'fix'    => __( 'Lock the account, take the rights away, or revoke its application passwords. Each can be undone. Never your own account or the last administrator.', 'alastor' ),
		];
	}

	public function scan( array $state, Budget $budget ): array {
		$people = Accounts::privileged();
		$ids    = array_keys( $people );
		$listed = $ids ? array_map( 'intval', get_users( [ 'include' => $ids, 'fields' => 'ID', 'number' => count( $ids ), 'blog_id' => 0 ] ) ) : [];
		$items  = [];
		foreach ( $people as $id => $p ) {
			$signals = [];
			if ( ! in_array( $id, $listed, true ) ) {
				$signals[] = Surfaces::signal( 'hidden', __( 'Account hidden from WordPress', 'alastor' ), 'critical', 'high', __( 'The account is in the database, and code on this site leaves it out when WordPress lists users.', 'alastor' ) );
			}
			if ( $p['direct'] ) {
				/* translators: %s: list of capabilities. */
				$signals[] = Surfaces::signal( 'direct', __( 'Administrative rights outside a role', 'alastor' ), 'high', 'medium', sprintf( __( 'The Users page shows only the role "%1$s". These rights were added to the account itself: %2$s.', 'alastor' ), implode( ', ', $p['roles'] ) ?: __( 'none', 'alastor' ), implode( ', ', $p['direct'] ) ) );
			}
			$registered = strtotime( $p['registered'] . ' UTC' );
			if ( ! $registered || $registered < 1041379200 || $registered > time() + DAY_IN_SECONDS ) {
				$signals[] = Surfaces::signal( 'date', __( 'Administrator without a real registration date', 'alastor' ), 'medium', 'medium', __( 'WordPress always stores a date. An account written straight into the database often has none.', 'alastor' ) );
			}
			$items[] = [
				'key'            => 'user:' . $id,
				'label'          => $p['login'],
				'hash'           => implode( '|', [ $p['login'], $p['email'], implode( ',', $p['roles'] ), implode( ',', $p['direct'] ), $p['super'] ? 'super' : '' ] ),
				'object_type'    => 'user',
				'object'         => 'user:' . $id,
				'data'           => [ 'user_id' => $id, 'login' => $p['login'], 'email' => $p['email'], 'roles' => implode( ', ', $p['roles'] ), 'extra_rights' => implode( ', ', $p['direct'] ), 'registered' => $p['registered'], 'locked' => $p['locked'], 'network_admin' => $p['super'] ],
				'signals'        => $signals,
				'new'            => Surfaces::signal( 'new', __( 'New account with administrative rights', 'alastor' ), 'high', 'medium', __( 'It did not have these rights when the snapshot was taken.', 'alastor' ) ),
				'changed'        => static function ( array $known ) use ( $p ): array {
					$text = [];
					foreach ( [ 'login' => $p['login'], 'email' => $p['email'], 'roles' => implode( ', ', $p['roles'] ), 'extra_rights' => implode( ', ', $p['direct'] ) ] as $k => $v ) {
						if ( ( $known[ $k ] ?? '' ) !== $v ) {
							$text[] = sprintf( '%s: %s -> %s', $k, ( $known[ $k ] ?? '' ) ?: '-', $v ?: '-' );
						}
					}
					return Surfaces::signal( 'changed', __( 'Changed account with administrative rights', 'alastor' ), 'medium', 'medium', implode( '; ', $text ) );
				},
				'actions'        => [ 'user_lock', 'user_demote', 'user_revoke' ],
				'recommendation' => __( 'Ask the people who manage this site whether they know the account. If nobody does, lock it first; that signs it out everywhere and can be undone. Then look in the activity log for who created it.', 'alastor' ),
				'limitation'     => __( 'ALASTOR does not know who should have access.', 'alastor' ),
			];
		}
		return self::all( $items, $people ? '' : __( 'No administrator was found in the database. The user tables could not be read as expected.', 'alastor' ) );
	}
}
