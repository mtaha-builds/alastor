<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Accounts;

use Alastor\Core\Budget;
use Alastor\Persistence\Surface;
use Alastor\Persistence\Surfaces;

defined( 'ABSPATH' ) || exit;

final class Roles extends Surface {

	private const LOW = [ 'subscriber', 'contributor', 'author', 'editor', 'customer' ];

	public function id(): string {
		return 'roles';
	}

	public function label(): string {
		return __( 'Roles and their rights', 'alastor' );
	}

	public function group(): string {
		return 'accounts';
	}

	public function effect(): string {
		return 'access';
	}

	public function about(): array {
		return [
			'checks' => __( 'The stored list of roles: ordinary roles that have administrative rights, and rights that were added since the snapshot.', 'alastor' ),
			'needs'  => __( 'Nothing beyond WordPress itself.', 'alastor' ),
			'limits' => __( 'Rights that a plugin grants only while it runs are not stored and are not visible here.', 'alastor' ),
			'doubt'  => __( 'Shop, membership and role editor plugins add roles and rights.', 'alastor' ),
			'fix'    => __( 'Put back the rights from the snapshot. The present ones are kept, so you can undo it.', 'alastor' ),
		];
	}

	public function scan( array $state, Budget $budget ): array {
		$items = [];
		$roles = Accounts::roles();
		foreach ( $roles as $slug => $role ) {
			$caps = array_keys( array_filter( (array) ( $role['capabilities'] ?? [] ) ) );
			sort( $caps );
			$power   = array_values( array_intersect( $caps, Surfaces::POWER ) );
			$signals = [];
			if ( $power && in_array( $slug, self::LOW, true ) ) {
				/* translators: 1: role, 2: list of capabilities. */
				$signals[] = Surfaces::signal( 'power', __( 'Ordinary role with administrative rights', 'alastor' ), 'high', 'high', sprintf( __( 'Everyone with the role "%1$s" can: %2$s.', 'alastor' ), $slug, implode( ', ', $power ) ) );
			}
			$items[] = [
				'key'            => (string) $slug,
				'label'          => (string) ( $role['name'] ?? $slug ),
				'hash'           => implode( ',', $caps ),
				'object_type'    => 'option',
				'object'         => 'role:' . $slug,
				'data'           => [ 'role' => (string) $slug, 'rights' => count( $caps ), 'administrative_rights' => implode( ', ', $power ), 'all_rights' => implode( ', ', $caps ) ],
				'keep'           => wp_json_encode( $role ),
				'signals'        => $signals,
				'new'            => $power ? Surfaces::signal( 'new', __( 'New role with administrative rights', 'alastor' ), 'medium', 'medium', implode( ', ', $power ) ) : null,
				'changed'        => static function ( array $known ) use ( $caps, $slug ): ?array {
					$added = array_values( array_diff( $caps, explode( ', ', (string) ( $known['all_rights'] ?? '' ) ) ) );
					$power = array_values( array_intersect( $added, Surfaces::POWER ) );
					// A plugin that adds its own rights to a role is normal. Administrative ones for others are not.
					return $power && 'administrator' !== $slug ? Surfaces::signal( 'changed', __( 'Role received administrative rights', 'alastor' ), 'high', 'medium', implode( ', ', $power ) ) : null;
				},
				'actions'        => [ 'role_restore' ],
				'recommendation' => __( 'Check whether a plugin you installed changed this role. If not, put the rights from the snapshot back and look at the accounts that have the role.', 'alastor' ),
				'limitation'     => __( 'ALASTOR knows the rights from its snapshot, not whether they were right at that time.', 'alastor' ),
			];
		}
		return self::all( $items, $roles ? '' : __( 'The stored list of roles cannot be read.', 'alastor' ) );
	}
}
