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

final class Content extends Surface {

	public function id(): string {
		return 'content';
	}

	public function label(): string {
		return __( 'Code injected into posts and pages', 'alastor' );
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
			'checks' => __( 'The text of every post, page and custom entry except revisions and the trash: scripts that unpack themselves, invisible frames, groups of hidden links, and PHP that runs hidden code.', 'alastor' ),
			'needs'  => __( 'Nothing beyond WordPress itself.', 'alastor' ),
			'limits' => __( 'The data of page builders in post fields, comments and tables of other plugins are not read.', 'alastor' ),
			'doubt'  => __( 'Articles about programming can contain such text as an example.', 'alastor' ),
			'fix'    => __( 'Edit the entry, or restore an older revision in WordPress. ALASTOR does not change your texts.', 'alastor' ),
		];
	}

	public function scan( array $state, Budget $budget ): array {
		global $wpdb;
		$last  = (int) ( $state['last'] ?? 0 );
		$items = [];
		do {
			$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT ID, post_title, post_type, post_status, post_author, post_modified_gmt, SUBSTRING(post_content, 1, 500000) AS v FROM $wpdb->posts WHERE ID > %d AND post_type NOT IN ('revision','wpcode','wbcr-snippets','custom-css-js') AND post_status NOT IN ('trash','auto-draft') AND (post_content LIKE '%%<script%%' OR post_content LIKE '%%<iframe%%' OR post_content LIKE '%%<?php%%' OR post_content LIKE '%%display%%none%%' OR post_content LIKE '%%:%%-%%px%%') ORDER BY ID LIMIT 50", $last ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.LikeWildcardsInQuery -- The placeholders are made to fit the number of values.
			if ( $wpdb->last_error ) {
				return self::all( $items, __( 'The posts table cannot be read.', 'alastor' ) );
			}
			foreach ( $rows as $r ) {
				$last    = (int) $r['ID'];
				$signals = Surfaces::code( $r['v'], 'post' );
				if ( ! $signals ) {
					continue;
				}
				$items[] = [
					'key'            => 'post:' . $last,
					'label'          => $r['post_title'] ?: '#' . $last,
					'hash'           => $r['v'],
					'object_type'    => 'post',
					'object'         => (string) $last,
					'data'           => [ 'post_type' => $r['post_type'], 'status' => $r['post_status'], 'modified' => $r['post_modified_gmt'] . ' UTC', 'author' => (string) ( get_userdata( (int) $r['post_author'] )->user_login ?? '' ) ],
					'signals'        => $signals,
					'recommendation' => __( 'Open the entry in the code editor and look at the named line. Compare it with an older revision, and check who edited it last.', 'alastor' ),
					'limitation'     => __( 'ALASTOR compares text with known patterns. It does not run the code.', 'alastor' ),
				];
			}
		} while ( count( $rows ) === 50 && $budget->ok() );
		return [ 'items' => $items, 'state' => [ 'last' => $last ], 'done' => count( $rows ) < 50 ];
	}
}
