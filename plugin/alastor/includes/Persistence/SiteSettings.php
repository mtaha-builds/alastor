<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Persistence;

use Alastor\Core\Budget;

defined( 'ABSPATH' ) || exit;

final class SiteSettings extends Surface {

	/** Option => severity when it differs from the snapshot. Only these can be restored. */
	public const WATCHED = [ 'siteurl' => 'high', 'home' => 'high', 'default_role' => 'high', 'users_can_register' => 'medium', 'admin_email' => 'medium', 'template' => 'medium', 'stylesheet' => 'medium', 'upload_path' => 'medium', 'upload_url_path' => 'medium' ];

	public static function names(): array {
		return [
			'siteurl'            => __( 'WordPress address', 'alastor' ),
			'home'               => __( 'Site address', 'alastor' ),
			'default_role'       => __( 'Role of new users', 'alastor' ),
			'users_can_register' => __( 'Anyone can register', 'alastor' ),
			'admin_email'        => __( 'Administration email', 'alastor' ),
			'template'           => __( 'Active theme (parent)', 'alastor' ),
			'stylesheet'         => __( 'Active theme', 'alastor' ),
			'upload_path'        => __( 'Uploads folder', 'alastor' ),
			'upload_url_path'    => __( 'Uploads address', 'alastor' ),
		];
	}

	public function id(): string {
		return 'settings';
	}

	public function label(): string {
		return __( 'Important site settings', 'alastor' );
	}

	public function group(): string {
		return 'database';
	}

	public function effect(): string {
		return 'access';
	}

	public function about(): array {
		return [
			'checks' => __( 'The stored site addresses, the role new users get, open registration, the administration email, the active theme and the uploads folder: odd values, and changes since the snapshot.', 'alastor' ),
			'needs'  => __( 'Nothing beyond WordPress itself.', 'alastor' ),
			'limits' => __( 'Values set in wp-config.php win over the stored ones.', 'alastor' ),
			'doubt'  => __( 'You change these settings yourself from time to time. Mark the new value as known then.', 'alastor' ),
			'fix'    => __( 'Put back the value from the snapshot. The present value is kept, so you can undo it.', 'alastor' ),
		];
	}

	public function scan( array $state, Budget $budget ): array {
		$items = [];
		$raw   = [];
		foreach ( self::names() as $name => $label ) {
			$raw[ $name ] = Surfaces::raw_option( $name );
		}
		$host = static fn( ?string $u ) => strtolower( (string) preg_replace( '/^www\./', '', (string) wp_parse_url( (string) $u, PHP_URL_HOST ) ) );
		foreach ( self::names() as $name => $label ) {
			$value = $raw[ $name ];
			if ( null === $value ) {
				continue;
			}
			$signals = [];
			if ( in_array( $name, [ 'siteurl', 'home', 'upload_url_path' ], true ) && ( preg_match( '/[<>"\'\s]/', $value ) || ( '' !== $value && '' === $host( $value ) ) ) ) {
				$signals[] = Surfaces::signal( 'value', __( 'A site address is not a valid address', 'alastor' ), 'critical', 'high', __( 'It contains characters that do not belong in an address. Injected code in this setting reaches every page.', 'alastor' ) );
			} elseif ( 'siteurl' === $name && $host( $value ) !== $host( $raw['home'] ) ) {
				$signals[] = Surfaces::signal( 'value', __( 'The two site addresses point to different sites', 'alastor' ), 'medium', 'medium', sprintf( '%s / %s', $value, (string) $raw['home'] ) );
			} elseif ( 'default_role' === $name ) {
				$roles = (array) Surfaces::plain( Surfaces::raw_option( $GLOBALS['wpdb']->get_blog_prefix() . 'user_roles' ) );
				$power = array_intersect( array_keys( array_filter( (array) ( $roles[ $value ]['capabilities'] ?? [] ) ) ), Surfaces::POWER );
				if ( $power ) {
					$open      = '1' === (string) $raw['users_can_register'];
					$signals[] = Surfaces::signal( 'value', $open ? __( 'Anyone can register and gets administrative rights', 'alastor' ) : __( 'New users get administrative rights', 'alastor' ), $open ? 'critical' : 'high', 'confirmed', sprintf( /* translators: %s: role. */ __( 'New users get the role "%s".', 'alastor' ), $value ) );
				}
			}
			$items[] = [
				'key'            => $name,
				'label'          => $label,
				'hash'           => $value,
				'object_type'    => 'option',
				'object'         => $name,
				'method'         => 'configuration',
				'data'           => [ 'value' => mb_substr( $value, 0, 300 ) ],
				'keep'           => $value,
				'signals'        => $signals,
				'changed'        => static fn( array $known ) => Surfaces::signal( 'changed', sprintf( /* translators: %s: setting. */ __( 'Setting changed: %s', 'alastor' ), $label ), self::WATCHED[ $name ], 'medium', sprintf( /* translators: 1: old value, 2: new value. */ __( 'It was "%1$s" and is now "%2$s".', 'alastor' ), (string) ( $known['value'] ?? '' ), mb_substr( $value, 0, 200 ) ) ),
				'actions'        => [ 'option_restore' ],
				'recommendation' => __( 'If you or your team changed it, mark it as known. If not, put the old value back and find out who changed it in the activity log.', 'alastor' ),
				'limitation'     => __( 'ALASTOR knows the values from its snapshot, not whether they were right at that time.', 'alastor' ),
			];
		}
		return self::all( $items );
	}
}
