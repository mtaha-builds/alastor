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

final class Options extends Surface {

	public function id(): string {
		return 'options';
	}

	public function label(): string {
		return __( 'Code stored in options', 'alastor' );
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
			'checks' => __( 'The value of every option, widgets and temporary values included: encoded PHP, code that makes administrators, hidden frames, and scripts that unpack themselves.', 'alastor' ),
			'needs'  => __( 'Nothing beyond WordPress itself.', 'alastor' ),
			'limits' => __( 'Only the first 500,000 characters of a value are read. Encrypted values cannot be judged.', 'alastor' ),
			'doubt'  => __( 'Header and footer plugins store scripts here on purpose.', 'alastor' ),
			'fix'    => __( 'Remove the option. An encrypted copy is kept, so you can put it back.', 'alastor' ),
		];
	}

	public function scan( array $state, Budget $budget ): array {
		global $wpdb;
		$last  = (int) ( $state['last'] ?? 0 );
		$items = [];
		do {
			$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT option_id, option_name, autoload, LENGTH(option_value) AS size, SUBSTRING(option_value, 1, 500000) AS v FROM $wpdb->options WHERE option_id > %d ORDER BY option_id LIMIT 60", $last ), ARRAY_A );
			if ( $wpdb->last_error ) {
				return self::all( $items, __( 'The options table cannot be read.', 'alastor' ) );
			}
			foreach ( $rows as $r ) {
				$last = (int) $r['option_id'];
				$name = (string) $r['option_name'];
				if ( strlen( $r['v'] ) < 20 ) {
					continue;
				}
				$signals = Surfaces::code( stripslashes( $r['v'] ), 'option' );
				if ( ! $signals ) {
					continue;
				}
				$items[] = [
					'key'            => $name,
					'label'          => $name,
					'hash'           => $r['v'],
					'object_type'    => 'option',
					'object'         => $name,
					'data'           => [ 'size' => (int) $r['size'], 'autoload' => (string) $r['autoload'] ],
					'signals'        => $signals,
					'changed'        => Surfaces::signal( 'changed', __( 'Stored code changed', 'alastor' ), 'medium', 'medium', __( 'The value differs from the snapshot.', 'alastor' ) ),
					'new'            => Surfaces::signal( 'new', __( 'New code in an option', 'alastor' ), 'medium', 'medium', __( 'It was not there when the snapshot was taken.', 'alastor' ) ),
					'actions'        => [ 'option_delete' ],
					'recommendation' => __( 'Find the plugin or theme the option belongs to and look at the text in its settings. If nothing uses it, remove the option.', 'alastor' ),
					'limitation'     => __( 'ALASTOR compares text with known patterns. It does not run the code.', 'alastor' ),
				];
			}
		} while ( count( $rows ) === 60 && $budget->ok() );
		return [ 'items' => $items, 'state' => [ 'last' => $last ], 'done' => count( $rows ) < 60 ];
	}
}
