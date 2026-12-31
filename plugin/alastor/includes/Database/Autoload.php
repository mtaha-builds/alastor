<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Database;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Budget;
use Alastor\Persistence\Surface;

defined( 'ABSPATH' ) || exit;

final class Autoload extends Surface {

	public const VALUES = [ 'yes', 'on', 'auto', 'auto-on' ];

	public function id(): string {
		return 'autoload';
	}

	public function label(): string {
		return __( 'Options loaded on every request', 'alastor' );
	}

	public function group(): string {
		return 'database';
	}

	public function effect(): string {
		return 'request';
	}

	public function about(): array {
		return [
			'checks' => __( 'The names of all options WordPress loads on every request. New names are listed under Changes. They become a finding only when the value contains suspicious code.', 'alastor' ),
			'needs'  => __( 'Nothing beyond WordPress itself.', 'alastor' ),
			'limits' => __( 'A name does not say which plugin made the option.', 'alastor' ),
			'doubt'  => __( 'Every new plugin adds some.', 'alastor' ),
			'fix'    => __( 'Nothing here. Use the finding about the stored code.', 'alastor' ),
		];
	}

	public function scan( array $state, Budget $budget ): array {
		global $wpdb;
		$in    = implode( ',', array_fill( 0, count( self::VALUES ), '%s' ) );
		$rows  = (array) $wpdb->get_results( $wpdb->prepare( "SELECT option_name, LENGTH(option_value) AS size FROM $wpdb->options WHERE autoload IN ($in) AND option_name NOT LIKE %s AND option_name NOT LIKE %s ORDER BY option_id LIMIT 5000", array_merge( self::VALUES, [ $wpdb->esc_like( '_transient_' ) . '%', $wpdb->esc_like( '_site_transient_' ) . '%' ] ) ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- The placeholders are made to fit the number of values. Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$items = [];
		foreach ( $rows as $r ) {
			$items[] = [ 'key' => (string) $r['option_name'], 'label' => (string) $r['option_name'], 'hash' => (string) $r['option_name'], 'object_type' => 'option', 'object' => (string) $r['option_name'], 'data' => [ 'size' => (int) $r['size'] ] ];
		}
		return self::all( $items );
	}
}
