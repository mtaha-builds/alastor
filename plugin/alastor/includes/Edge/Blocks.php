<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Edge;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Ip;
use Alastor\Core\Plugin;
use Alastor\Core\Recovery;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * IP Access Rules that ALASTOR made at Cloudflare. ALASTOR changes and removes only
 * rules whose id it stored here, never the owner's own rules.
 */
final class Blocks {

	public const LIMIT = 1000;    // ALASTOR's own limit. Cloudflare allows 50,000 for each account.
	private const BATCH = 25;     // Changes in one run, far below Cloudflare's 1,200 requests in five minutes.

	private static function table(): string {
		return Db::table( 'edge_blocks' );
	}

	public static function count_active(): int {
		global $wpdb;
		return (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . self::table() . " WHERE state = 'active'" ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function query( array $a ): array {
		global $wpdb;
		$per   = max( 1, min( 100, (int) ( $a['per_page'] ?? 25 ) ) );
		$page  = max( 1, (int) ( $a['page'] ?? 1 ) );
		$like  = '%' . $wpdb->esc_like( (string) ( $a['search'] ?? '' ) ) . '%';
		$order = in_array( $a['orderby'] ?? '', [ 'ip', 'created_at', 'expires_at' ], true ) ? $a['orderby'] : 'created_at';
		$dir   = 'asc' === strtolower( (string) ( $a['order'] ?? '' ) ) ? 'ASC' : 'DESC';
		$t     = self::table();
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT id, ip, mode, source, note, created_at, expires_at FROM $t WHERE state = 'active' AND ip LIKE %s ORDER BY $order $dir, id DESC LIMIT %d OFFSET %d", $like, $per, ( $page - 1 ) * $per ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$total = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $t WHERE state = 'active' AND ip LIKE %s", $like ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return [ 'items' => array_map( static fn( $r ) => [ 'id' => (int) $r['id'], 'created_at' => (int) $r['created_at'], 'expires_at' => (int) $r['expires_at'] ?: null ] + $r, $rows ?: [] ), 'total' => $total ];
	}

	/** Why this address must not be blocked, or an empty text. */
	public static function refusal( string $ip ): string {
		if ( '' === $ip || ! Ip::is_public( $ip ) ) {
			return __( 'Enter one public IP address, such as 198.51.100.7. Ranges and private addresses are not accepted.', 'alastor' );
		}
		if ( Ip::client() === $ip || Recovery::protects_ip( $ip ) ) {
			return __( 'An administrator used this address in the last 12 hours. Blocking it could lock you out.', 'alastor' );
		}
		if ( Ip::normalize( (string) ( $_SERVER['SERVER_ADDR'] ?? '' ) ) === $ip ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			return __( 'This is the address of your own server.', 'alastor' );
		}
		$ranges = Cloudflare::ranges();
		if ( ! $ranges ) {
			return __( 'ALASTOR could not load the list of Cloudflare\'s own addresses, so it cannot make sure that this block is safe. Try again later.', 'alastor' );
		}
		if ( Ip::in_any( $ip, $ranges ) ) {
			return __( 'This address belongs to Cloudflare itself. It appears when ALASTOR does not see the real visitor address. Add Cloudflare as a trusted proxy in the settings.', 'alastor' );
		}
		return '';
	}

	/** @param int $until Unix time, or 0 for no end. */
	public static function add( string $ip, int $until, string $source, string $note = '' ): array|\WP_Error {
		global $wpdb;
		if ( ! Edge::connected() ) {
			return Edge::not_connected();
		}
		$ip  = Ip::normalize( trim( $ip ) );
		$why = self::refusal( $ip );
		if ( $why ) {
			return new \WP_Error( 'alastor_invalid', $why, [ 'status' => 400, 'fields' => [ 'ip' => $why ] ] );
		}
		if ( $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM ' . self::table() . " WHERE ip = %s AND state = 'active'", $ip ) ) ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			return new \WP_Error( 'alastor_edge_exists', __( 'ALASTOR blocks this address at Cloudflare already.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( self::count_active() >= self::LIMIT ) {
			/* translators: %d: number of rules. */
			return new \WP_Error( 'alastor_edge_full', sprintf( __( 'ALASTOR keeps at most %d blocks at Cloudflare. Remove some first.', 'alastor' ), self::LIMIT ), [ 'status' => 409 ] );
		}
		$mode = Settings::get( 'edge.mode', 'block' );
		$made = Cloudflare::call( 'POST', Edge::zone( '/firewall/access_rules/rules' ), [
			'mode'          => $mode,
			'configuration' => [ 'target' => str_contains( $ip, ':' ) ? 'ip6' : 'ip', 'value' => $ip ],
			'notes'         => 'ALASTOR: ' . ( 'ban' === $source ? 'automatic block' : 'added by an administrator' ),
		] );
		$id   = is_wp_error( $made ) ? '' : (string) ( $made['result']['id'] ?? '' );
		if ( ! preg_match( '/^[A-Za-z0-9]{1,64}$/', $id ) ) {
			Audit::log( 'edge.block_added', $ip, 'failed', [ 'source' => $source ], 'warning' );
			return is_wp_error( $made ) ? $made : new \WP_Error( 'alastor_edge_answer', __( 'Cloudflare did not confirm the block. Look at the list in the Cloudflare dashboard.', 'alastor' ), [ 'status' => 502 ] );
		}
		$wpdb->insert( self::table(), [
			'remote_id'  => $id,
			'ip'         => $ip,
			'mode'       => $mode,
			'source'     => $source,
			'note'       => mb_substr( sanitize_text_field( $note ), 0, 200 ),
			'created_at' => time(),
			'expires_at' => max( 0, $until ),
			'state'      => 'active',
		] );
		$row = (int) $wpdb->insert_id; // Before the log writes its own row.
		Audit::log( 'edge.block_added', $ip, 'success', [ 'source' => $source, 'mode' => $mode, 'until' => $until ] );
		return [ 'ok' => true, 'id' => $row, 'message' => __( 'The address is blocked at Cloudflare.', 'alastor' ) ];
	}

	/** Removes one rule. A rule that is gone at Cloudflare counts as removed. */
	public static function remove( int $id, string $why = 'admin' ): array|\WP_Error {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . self::table() . " WHERE id = %d AND state = 'active'", $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( ! $row ) {
			return new \WP_Error( 'alastor_missing', __( 'This block does not exist any more.', 'alastor' ), [ 'status' => 404 ] );
		}
		$gone = Cloudflare::call( 'DELETE', Edge::zone( '/firewall/access_rules/rules/' . $row['remote_id'] ) );
		if ( is_wp_error( $gone ) && 404 !== ( $gone->get_error_data()['http_status'] ?? 0 ) ) {
			Audit::log( 'edge.block_removed', $row['ip'], 'failed', [ 'why' => $why ], 'warning' );
			return $gone;
		}
		$wpdb->update( self::table(), [ 'state' => 'removed', 'removed_at' => time() ], [ 'id' => $id ] );
		Audit::log( 'edge.block_removed', $row['ip'], 'success', [ 'why' => $why ] );
		return [ 'ok' => true, 'message' => __( 'The block is removed at Cloudflare.', 'alastor' ) ];
	}

	/** @return int Number of rules that could not be removed. */
	public static function remove_all( string $ip = '' ): int {
		global $wpdb;
		$left = 0;
		$bad  = 0;
		$sql  = 'SELECT id FROM ' . self::table() . " WHERE state = 'active'";
		foreach ( $wpdb->get_col( '' === $ip ? $sql : $wpdb->prepare( $sql . ' AND ip = %s', $ip ) ) as $id ) { // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$bad = $bad >= 3 || is_wp_error( self::remove( (int) $id ) ) ? $bad + 1 : 0; // Three failures in a row: Cloudflare is not reachable.
			$left += $bad ? 1 : 0;
		}
		return $left;
	}

	public static function forget(): void {
		global $wpdb;
		$wpdb->query( 'DELETE FROM ' . self::table() ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/**
	 * Addresses that ALASTOR blocks on this site right now.
	 *
	 * @return array<array{ip:string,until:int,reason:string}>
	 */
	public static function bans(): array {
		/** Other modules answer with a list of [ 'ip', 'until' (Unix time or 0), 'reason' ]. */
		return array_filter( (array) apply_filters( 'alastor_edge_bans', [] ), static fn( $b ) => is_array( $b ) && is_string( $b['ip'] ?? null ) );
	}

	/** Filter alastor_edge_bans: the bans of the ALASTOR firewall on this site. */
	public static function from_firewall( mixed $list ): array {
		$list = (array) $list;
		if ( Plugin::firewall_disabled() ) {
			return $list;
		}
		foreach ( \Alastor\Firewall\Bans::active( self::LIMIT ) as $b ) {
			$b      = (array) $b;
			$list[] = [ 'ip' => (string) ( $b['ip'] ?? '' ), 'until' => (int) ( $b['until'] ?? 0 ), 'reason' => (string) ( $b['reason'] ?? '' ) ];
		}
		return $list;
	}

	/** Removes blocks whose time is over and, if the owner chose that, sends current bans. */
	public static function sync(): array {
		global $wpdb;
		$out = [ 'added' => 0, 'removed' => 0, 'failed' => 0, 'waiting' => 0 ];
		if ( ! Edge::connected() ) {
			return $out;
		}
		$n = 0;
		foreach ( $wpdb->get_col( $wpdb->prepare( 'SELECT id FROM ' . self::table() . " WHERE state = 'active' AND expires_at > 0 AND expires_at <= %d LIMIT %d", time(), self::BATCH ) ) as $id ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			++$n;
			++$out[ is_wp_error( self::remove( (int) $id, 'expired' ) ) ? 'failed' : 'removed' ];
		}
		if ( Settings::get( 'edge.auto_push', false ) ) {
			if ( has_filter( 'alastor_edge_bans' ) ) { // A ban that was lifted here must not go on there.
				$now = array_map( static fn( $b ) => Ip::normalize( $b['ip'] ), self::bans() );
				foreach ( $wpdb->get_results( 'SELECT id, ip FROM ' . self::table() . " WHERE state = 'active' AND source = 'ban'" ) as $row ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
					if ( $n < self::BATCH && ! in_array( $row->ip, $now, true ) ) {
						++$n;
						++$out[ is_wp_error( self::remove( (int) $row->id, 'lifted' ) ) ? 'failed' : 'removed' ];
					}
				}
			}
			$have = array_flip( $wpdb->get_col( 'SELECT ip FROM ' . self::table() . " WHERE state = 'active'" ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			foreach ( self::bans() as $ban ) {
				$ip = Ip::normalize( $ban['ip'] );
				if ( isset( $have[ $ip ] ) || '' === $ip || '' !== self::refusal( $ip ) || ( ! empty( $ban['until'] ) && $ban['until'] <= time() ) ) {
					continue;
				}
				if ( $n >= self::BATCH || $out['failed'] >= 3 ) {
					++$out['waiting'];
					continue;
				}
				++$n;
				$have[ $ip ] = true;
				// A ban without an end still ends at Cloudflare after 30 days, so old rules do not pile up. It is sent again if it still stands.
				$until = (int) ( $ban['until'] ?? 0 ) ?: time() + 30 * DAY_IN_SECONDS;
				++$out[ is_wp_error( self::add( $ip, $until, 'ban', (string) ( $ban['reason'] ?? '' ) ) ) ? 'failed' : 'added' ];
			}
		}
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . self::table() . " WHERE state = 'removed' AND removed_at < %d", time() - 30 * DAY_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $out;
	}
}
