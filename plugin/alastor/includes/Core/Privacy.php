<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

defined( 'ABSPATH' ) || exit;

/**
 * What ALASTOR stores, who it contacts, and the WordPress export and erase tools.
 */
final class Privacy {

	private const STEP   = 200;
	private const ERASED = '[erased]';

	public static function hooks(): void {
		add_filter( 'wp_privacy_personal_data_exporters', static function ( $list ) {
			$list['alastor'] = [ 'exporter_friendly_name' => 'ALASTOR', 'callback' => [ self::class, 'export' ] ];
			return $list;
		} );
		add_filter( 'wp_privacy_personal_data_erasers', static function ( $list ) {
			$list['alastor'] = [ 'eraser_friendly_name' => 'ALASTOR', 'callback' => [ self::class, 'erase' ] ];
			return $list;
		} );
		add_action( 'admin_init', static function () {
			wp_add_privacy_policy_content( 'ALASTOR', self::policy_text() );
		} );
	}

	/** Suggested text for the privacy policy of the site, with the times that are set now. */
	public static function policy_text(): string {
		$out = [ sprintf(
			/* translators: %d: number of days. */
			__( 'To protect this site we record security events, such as logins, failed logins and changes made by users: what was done, the time, the user name and the IP address. We keep these records for %d days on this server.', 'alastor' ),
			(int) Settings::get( 'general.event_retention_days', 90 )
		) ];
		if ( Plugin::module( 'login' ) ) {
			$out[] = sprintf(
				/* translators: %d: number of days. */
				__( 'When somebody logs in or tries to, we record the user name, the IP address, the browser, the time and the result. We use this to stop people who guess passwords and keep it for %d days.', 'alastor' ),
				(int) Settings::get( 'login.log_days', 30 )
			);
			$out[] = __( 'For each user we also remember up to 20 devices, with browser, IP address and the time of the first and last login, for one year after the last login. This lets us warn about an unknown device. For this we set a cookie when you log in. Its name starts with "alastor_device_" and it lasts one year.', 'alastor' );
		}
		$guard = Settings::section( 'session_guard' );
		if ( Plugin::module( 'session_guard' ) && ( 'off' !== ( $guard['mode'] ?? 'off' ) || 'off' !== ( $guard['actions_mode'] ?? 'off' ) ) ) {
			$out[] = sprintf(
				/* translators: %d: number of days. */
				__( 'To notice when somebody else uses a login, we record for sessions of users who work on this site the browser, the operating system, the last IP address, the country and the network. This ends with the session. If something changes suddenly, we keep a record of it for %d days. For this we set a cookie with a random value when you use the site while you are logged in. Its name starts with "alastor_browser_" and it lasts one year.', 'alastor' ),
				(int) ( $guard['keep_days'] ?? 30 )
			);
		}
		if ( Plugin::module( 'firewall' ) && 'off' !== Settings::get( 'firewall.mode' ) ) {
			$out[] = sprintf(
				/* translators: %d: number of days. */
				__( 'We check requests to this site for attacks. If a request looks like an attack, or is too large to check completely, we record the IP address, the page, the browser and, where there is one, a short part of the suspicious text. We may block the address. We keep these records for %d days.', 'alastor' ),
				(int) Settings::get( 'firewall.keep_days', 30 )
			) . ( self::live() ? '' : ' ' . __( 'Normal visits are not recorded.', 'alastor' ) );
		}
		if ( Plugin::module( 'geo' ) && 'off' !== Settings::get( 'geo.mode', 'off' ) ) {
			$out[] = sprintf(
				/* translators: %d: number of days. */
				__( 'We work out the country of a visitor from the IP address, on our own server, to apply our access rules. If a rule applies, we record the IP address, the country, the page and the time for %d days.', 'alastor' ),
				(int) Settings::get( 'geo.keep_days', 14 )
			);
		}
		if ( self::live() ) {
			$out[] = __( 'At times we watch the requests to this site as they arrive, to find faults and attacks. For this we record the time, the page, the answer, a shortened IP address and the name of the browser. We keep these records for at most 24 hours.', 'alastor' );
		}
		if ( Plugin::module( 'login' ) && 'off' !== Settings::get( 'login.email_step', 'off' ) ) {
			$out[] = __( 'If you choose a code by email as the second step of your login, we send the code to the email address of your account. The message names the IP address from which somebody signs in.', 'alastor' );
		}
		if ( Plugin::module( 'approval' ) && 'on' === Settings::get( 'approval.mode', 'off' ) ) {
			$out[] = __( 'If you create an account yourself, an administrator looks at your user name and email address before you can log in. We note that the account waits, and since when.', 'alastor' );
		}
		return implode( '', array_map( static fn( $p ) => '<p>' . esc_html( $p ) . '</p>', $out ) );
	}

	private static function live(): bool {
		return Plugin::module( 'live' ) && \Alastor\Live\State::on();
	}

	/** Categories of stored data. */
	public static function inventory(): array {
		$days = (int) Settings::get( 'general.event_retention_days', 90 );
		$keep = (int) Settings::get( 'general.finding_retention_days', 180 );
		/* translators: %d: number of days. */
		$for  = static fn( $n ) => sprintf( __( '%d days', 'alastor' ), $n );
		$rows = [
			[ 'data' => __( 'Activity log: action, user name, IP address, time', 'alastor' ), 'purpose' => __( 'Shows who did what and what was blocked', 'alastor' ), 'stored' => __( 'Database of this site', 'alastor' ), 'retention' => $for( $days ), 'leaves_site' => false ],
			[ 'data' => __( 'Findings: file paths, names of options and users, redacted excerpts', 'alastor' ), 'purpose' => __( 'Lets you review what the checks found', 'alastor' ), 'stored' => __( 'Database of this site', 'alastor' ), 'retention' => __( 'Open findings and your dismissals stay. Resolved findings, and dismissed ones that no check sees any more:', 'alastor' ) . ' ' . $for( $keep ), 'leaves_site' => false ],
			[ 'data' => __( 'Vault: encrypted copies of quarantined or changed files', 'alastor' ), 'purpose' => __( 'Lets you undo a clean-up', 'alastor' ), 'stored' => Vault::is_outside_web_root() ? __( 'Folder outside this site\'s web folder', 'alastor' ) : __( 'Closed folder in wp-content', 'alastor' ), 'retention' => __( 'Until you delete them', 'alastor' ), 'leaves_site' => false ],
			[ 'data' => __( 'IP addresses of logged-in administrators', 'alastor' ), 'purpose' => __( 'Keeps ALASTOR from blocking you', 'alastor' ), 'stored' => __( 'Database of this site', 'alastor' ), 'retention' => __( '12 hours or until logout', 'alastor' ), 'leaves_site' => false ],
			[ 'data' => __( 'Notification emails: titles of findings, paths, events', 'alastor' ), 'purpose' => __( 'Tells you about new findings', 'alastor' ), 'stored' => __( 'Your mail provider', 'alastor' ), 'retention' => __( 'Set by your mail provider', 'alastor' ), 'leaves_site' => (bool) Settings::get( 'notifications.enabled' ) ],
		];
		$rows = array_map( static fn( $r ) => $r + [ 'module' => 'core' ], $rows );
		if ( Plugin::module( 'checkup' ) ) {
			$rows[] = [ 'module' => 'checkup', 'data' => __( 'The address of this site, the names and versions of WordPress, plugins and themes, the language, the versions of PHP and the database, and the number of users', 'alastor' ), 'purpose' => __( 'The full check-up asks WordPress to look for updates, if you allowed it. WordPress sends this to WordPress.org.', 'alastor' ), 'stored' => 'WordPress.org', 'retention' => __( 'Set by WordPress.org', 'alastor' ), 'leaves_site' => General::may_ask_wporg() ];
		}
		foreach ( Plugin::modules() as $id => $module ) {
			foreach ( (array) Plugin::guard( $id . ' privacy', static fn() => $module->privacy(), [] ) as $row ) {
				$rows[] = (array) $row + [ 'data' => '', 'purpose' => '', 'stored' => '', 'retention' => '', 'leaves_site' => false, 'module' => $id ];
			}
		}
		return $rows;
	}

	/** Entries about a person: what they did, and what was done to their account. */
	private static function about( \WP_User $user ): string {
		global $wpdb;
		return $wpdb->prepare(
			"(actor_id = %d OR BINARY object IN (%s, %s) OR (BINARY object = %s AND action REGEXP '^(user|login|session|twofactor|passkey|recovery|lockdown|persistence)[.]'))",
			$user->ID, 'user:' . $user->ID, $user->user_email, $user->user_login
		);
	}

	/** @return int[] Ids of the next entries that erase() changes. */
	public static function ids( \WP_User $user ): array {
		global $wpdb;
		return array_map( 'intval', (array) $wpdb->get_col( 'SELECT id FROM ' . Db::table( 'events' ) . ' WHERE ' . self::about( $user ) . ' ORDER BY id LIMIT ' . self::STEP ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function export( string $email, int $page = 1 ): array {
		global $wpdb;
		$user = get_user_by( 'email', $email );
		$data = [];
		$rows = $user ? (array) $wpdb->get_results( 'SELECT * FROM ' . Db::table( 'events' ) . ' WHERE ' . self::about( $user ) . $wpdb->prepare( ' ORDER BY id LIMIT %d OFFSET %d', self::STEP, ( max( 1, $page ) - 1 ) * self::STEP ), ARRAY_A ) : []; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		foreach ( $rows as $row ) {
			$e      = Audit::shape( $row );
			$other  = $e['actor_id'] && $e['actor_id'] !== $user->ID;
			$data[] = [
				'group_id'    => 'alastor-events',
				'group_label' => __( 'Security events', 'alastor' ),
				'item_id'     => 'alastor-event-' . $e['id'],
				'data'        => [
					[ 'name' => __( 'Time', 'alastor' ), 'value' => gmdate( 'c', $e['created_at'] ) ],
					[ 'name' => __( 'Action', 'alastor' ), 'value' => $e['action'] ],
					[ 'name' => __( 'Object', 'alastor' ), 'value' => $e['object'] ],
					// The address of somebody else who changed the account is not theirs to get.
					[ 'name' => __( 'IP address', 'alastor' ), 'value' => $other ? __( 'of another user', 'alastor' ) : $e['ip'] ],
				],
			];
		}
		return [ 'data' => $data, 'done' => count( $rows ) < self::STEP ];
	}

	/** Removes name, number and address of the person; what happened stays. */
	public static function erase( string $email, int $page = 1 ): array {
		global $wpdb;
		$user = get_user_by( 'email', $email );
		if ( ! $user ) {
			return [ 'items_removed' => false, 'items_retained' => false, 'messages' => [], 'done' => true ];
		}
		$table = Db::table( 'events' );
		$names = [ $user->user_login, $user->user_email, 'user:' . $user->ID ];
		$ids   = self::ids( $user );
		foreach ( $ids as $id ) {
			$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $table WHERE id = %d", $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$set = [];
			if ( in_array( (int) $row['actor_id'], [ 0, $user->ID ], true ) ) {
				$set = [ 'actor_id' => 0, 'actor_label' => '', 'ip' => '' ];
			}
			if ( in_array( $row['object'], $names, true ) ) {
				$set['object']  = self::ERASED;
				$set['context'] = Db::encode( array_diff_key( Db::decode( $row['context'] ) ?? [], array_flip( [ 'user_id', 'ip', 'device', 'name', 'email' ] ) ) );
			}
			$wpdb->update( $table, $set, [ 'id' => $id ] ); // phpcs:ignore
		}
		$done = count( $ids ) < self::STEP;
		return [
			'items_removed'  => (bool) $ids,
			'items_retained' => $done,
			'messages'       => $done ? [ __( 'ALASTOR does not search findings, incidents, reports, exported files, messages that were sent and backups. They are kept for the security of the site for the time shown on the Privacy screen, and can contain the user name or the IP address.', 'alastor' ) ] : [],
			'done'           => $done,
		];
	}
}
