<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Accounts;

defined( 'ABSPATH' ) || exit;

/**
 * Accounts, roles and application passwords as return paths, and the account lock.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'accounts';
	}

	public function label(): string {
		return __( 'Accounts', 'alastor' );
	}

	public function boot(): void {
		Accounts::hooks();
		self::surfaces();
	}

	public function routes( \Alastor\Core\Rest $r ): void {
		self::surfaces();
	}

	private static function surfaces(): void {
		if ( class_exists( \Alastor\Persistence\Surfaces::class ) && ! has_filter( 'alastor_persistence_surfaces', [ self::class, 'add' ] ) ) {
			add_filter( 'alastor_persistence_surfaces', [ self::class, 'add' ] );
		}
	}

	public static function add( array $list ): array {
		return array_merge( $list, [ new Admins(), new Roles(), new AppPasswords() ] );
	}

	public function privacy(): array {
		return [
			[ 'data' => __( 'Accounts with administrative rights: name, email address, role', 'alastor' ), 'purpose' => __( 'Shows new and changed administrators', 'alastor' ), 'stored' => __( 'Database of this site', 'alastor' ), 'retention' => __( 'Until ALASTOR is removed', 'alastor' ), 'leaves_site' => false ],
			[ 'data' => __( 'Lock mark of an account', 'alastor' ), 'purpose' => __( 'Keeps a locked account from signing in', 'alastor' ), 'stored' => __( 'User profile', 'alastor' ), 'retention' => __( 'Until you unlock it', 'alastor' ), 'leaves_site' => false ],
		];
	}
}
