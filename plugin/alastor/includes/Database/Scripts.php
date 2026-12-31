<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Database;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Budget;
use Alastor\Persistence\Surface;
use Alastor\Persistence\Surfaces;

defined( 'ABSPATH' ) || exit;

/**
 * Addresses of scripts from other websites in settings and widgets. Most of them are wanted, so a new one is
 * information, not an alarm. Nothing is loaded from these addresses.
 */
final class Scripts extends Surface {

	private const MOST = 100; // Addresses of one setting.

	public function id(): string {
		return 'scripts';
	}

	public function label(): string {
		return __( 'Scripts from other websites', 'alastor' );
	}

	public function group(): string {
		return 'database';
	}

	public function effect(): string {
		return 'visitors';
	}

	public function quick(): bool {
		return false;
	}

	public function about(): array {
		return [
			'checks' => __( 'The addresses of scripts from other websites in settings and widgets. The first check makes a list. After that, a new address is shown as information.', 'alastor' ),
			'needs'  => __( 'Nothing beyond WordPress itself.', 'alastor' ),
			'limits' => __( 'Only settings and widgets are read, not posts, files or temporary values, and only the first 500,000 characters and 100 addresses of each. Encoded addresses are not seen. Scripts from before the first check are in the list, but are not reported.', 'alastor' ),
			'doubt'  => __( 'Statistics, chat, maps, adverts and payment services work this way.', 'alastor' ),
			'fix'    => __( 'Remove the script in the settings of the plugin or widget it belongs to.', 'alastor' ),
		];
	}

	public function scan( array $state, Budget $budget ): array {
		global $wpdb;
		$last  = (int) ( $state['last'] ?? 0 );
		$cut   = (int) ( $state['cut'] ?? 0 );
		$items = [];
		do {
			$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT option_id, option_name, SUBSTRING(option_value, 1, 500000) AS v FROM $wpdb->options WHERE option_id > %d AND option_name NOT LIKE %s AND option_name NOT LIKE %s ORDER BY option_id LIMIT 60", $last, $wpdb->esc_like( '_transient_' ) . '%', $wpdb->esc_like( '_site_transient_' ) . '%' ), ARRAY_A );
			if ( $wpdb->last_error ) {
				return self::all( $items, __( 'The options table cannot be read.', 'alastor' ) );
			}
			foreach ( $rows as $r ) {
				$last = (int) $r['option_id'];
				$name = (string) $r['option_name'];
				$list = self::addresses( stripslashes( (string) $r['v'] ) );
				$cut += null === $list ? 1 : 0;
				foreach ( array_slice( $list ?? [], 0, self::MOST ) as $address ) {
					$items[] = [
						'key'            => $name . '|' . $address,
						'label'          => $address,
						'hash'           => $address,
						'object_type'    => 'option',
						'object'         => $name,
						'data'           => [ 'address' => $address, 'widget' => str_starts_with( $name, 'widget_' ) ],
						'signals'        => [],
						/* translators: %s: name of a setting. */
						'new'            => Surfaces::signal( 'new', __( 'New script from another website', 'alastor' ), 'info', 'medium', sprintf( __( 'It was not in the setting "%s" at the check before.', 'alastor' ), $name ) ),
						'recommendation' => __( 'If you added this service, mark it as known. If nobody knows the address, look at this setting and remove the script.', 'alastor' ),
						'limitation'     => __( 'ALASTOR only compares addresses. It does not load the script and cannot say what it does.', 'alastor' ),
					];
				}
			}
		} while ( count( $rows ) === 60 && $budget->ok() );
		/* translators: %d: number of settings. */
		$problem = $cut ? sprintf( _n( '%d setting could not be read to the end.', '%d settings could not be read to the end.', $cut, 'alastor' ), $cut ) : '';
		return [ 'items' => $items, 'state' => [ 'last' => $last, 'cut' => $cut ], 'done' => count( $rows ) < 60, 'problem' => $problem ];
	}

	/**
	 * Addresses of scripts on other websites, without what follows a question mark: it may hold a key.
	 *
	 * @return string[]|null Null when the text could not be read to the end.
	 */
	public static function addresses( string $text ): ?array {
		if ( ! str_contains( $text, '//' ) ) {
			return [];
		}
		$find = [ '~<script\b[^<>]{0,500}?[\s/"\']src\s*=\s*["\']?\s*((?:https?:)?//[^\s"\'<>]{3,500})~i', '~(?<![^"\'\s])((?:https?:)?//[^\s"\'<>?#]{3,400}\.m?js(?:[?#][^\s"\'<>]{0,400})?)(?![^"\'\s])~i' ];
		if ( preg_match( '~createElement\(\s*["\']script["\']~i', $text ) ) {
			$find[] = '~\.src\s*=\s*["\']((?:https?:)?//[^\s"\'<>]{3,500})~i';
		}
		$own = [];
		foreach ( [ home_url(), site_url(), content_url(), plugins_url() ] as $url ) {
			$own[ self::host( $url ) ] = true;
		}
		$out = [];
		foreach ( $find as $regex ) {
			if ( false === preg_match_all( $regex, $text, $m ) ) {
				return null;
			}
			foreach ( $m[1] as $url ) {
				$url  = (string) preg_replace( '~[?#].*$~s', '', str_starts_with( $url, '//' ) ? 'https:' . $url : $url );
				$host = self::host( $url );
				if ( str_contains( $host, '.' ) && ! isset( $own[ $host ] ) && ! preg_match( '~\.(?:png|jpe?g|gif|svg|webp|avif)$~i', $url ) ) {
					$path                 = (string) wp_parse_url( $url, PHP_URL_PATH );
					$out[ $host . $path ] = true;
				}
			}
		}
		return array_map( 'strval', array_keys( $out ) );
	}

	private static function host( string $url ): string {
		return (string) preg_replace( '/^www\./', '', strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) ) );
	}
}
