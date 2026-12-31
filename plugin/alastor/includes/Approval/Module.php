<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Approval;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Cli;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The owner approves new accounts before their first login. Off at the start.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'approval';
	}

	public function label(): string {
		return __( 'New accounts', 'alastor' );
	}

	public function defaults(): array {
		return [ 'mode' => 'off', 'shop' => false, 'tell' => true ];
	}

	public function sanitize( array $in, array $old ): array {
		$in = Settings::coerce( $in, $this->defaults() );
		$in['mode'] = 'on' === $in['mode'] ? 'on' : 'off';
		if ( 'on' === $in['mode'] && is_multisite() ) {
			throw new \InvalidArgumentException( __( 'In a WordPress network this is not available. The network has its own sign-up with confirmation.', 'alastor' ) );
		}
		return $in;
	}

	public function boot(): void {
		Holds::hooks();
		PersonalData::hooks();
	}

	public function routes( Rest $r ): void {
		$ids = [ 'ids' => [ 'type' => 'array', 'required' => true, 'minItems' => 1, 'maxItems' => 100, 'items' => [ 'type' => 'integer', 'minimum' => 1 ] ] ];
		$r->get( '/approval', static fn(): array => [
			'settings'     => Settings::section( 'approval' ),
			'on'           => Holds::on(),
			'counts'       => Holds::counts(),
			'multisite'    => is_multisite(),
			'registration' => (bool) get_option( 'users_can_register' ),
			'shop'         => class_exists( 'WooCommerce' ),
		] );
		$r->get( '/approval/accounts', static fn( $q ) => Holds::list( (string) $q['state'], max( 1, (int) $q['page'] ), min( 100, max( 1, (int) $q['per_page'] ) ) ), [
			'state'    => [ 'type' => 'string', 'default' => 'waiting', 'enum' => [ 'waiting', 'refused' ] ],
			'page'     => [ 'type' => 'integer', 'default' => 1 ],
			'per_page' => [ 'type' => 'integer', 'default' => 25 ],
		] );
		$r->confirmed( '/approval/mode', [ $this, 'mode_preview' ], static function ( $q ): array {
			Settings::update( 'approval', [ 'mode' => $q['mode'] ] );
			return [ 'ok' => true, 'message' => 'on' === $q['mode'] ? __( 'New accounts wait for your approval.', 'alastor' ) : __( 'New accounts can log in at once.', 'alastor' ) ];
		}, [ 'mode' => [ 'type' => 'string', 'required' => true, 'enum' => [ 'on', 'off' ] ] ] );
		$r->post( '/approval/decide', [ $this, 'decide' ], $ids + [ 'do' => [ 'type' => 'string', 'required' => true, 'enum' => [ 'approve', 'refuse' ] ] ] );
		$r->confirmed( '/approval/delete', [ $this, 'delete_preview' ], [ $this, 'delete' ], $ids );
	}

	public function mode_preview( \WP_REST_Request $q ): array|\WP_Error {
		$n = array_sum( Holds::counts() );
		if ( 'on' === $q['mode'] ) {
			if ( is_multisite() ) {
				return new \WP_Error( 'alastor_network', __( 'In a WordPress network this is not available. The network has its own sign-up with confirmation.', 'alastor' ), [ 'status' => 409 ] );
			}
			return [
				'summary'    => __( 'People who create an account themselves have to wait for your approval.', 'alastor' ),
				'changes'    => [
					__( 'The account is created as before, but nobody can log in to it until you approve it.', 'alastor' ),
					__( 'Accounts that exist now, and accounts that you or your team create, are not affected.', 'alastor' ),
					__( 'Accounts made while buying in a WooCommerce shop never wait, so orders go on as before.', 'alastor' ),
				],
				'reversible' => true,
				'warnings'   => array_merge(
					class_exists( 'WooCommerce' ) && ! Settings::get( 'approval.shop' ) ? [ __( 'Accounts from the account page of your shop do not wait either. You can change that under Settings.', 'alastor' ) ] : [],
					[ __( 'If you sell memberships or courses with another plugin, make a test purchase afterwards.', 'alastor' ) ]
				),
			];
		}
		return [
			'summary'    => __( 'New accounts can log in at once, as WordPress does it by itself.', 'alastor' ),
			'changes'    => $n
				/* translators: %d: number of accounts. */
				? [ sprintf( _n( '%d account that waits or was refused can log in too.', '%d accounts that wait or were refused can log in too.', $n, 'alastor' ), $n ) ]
				: [ __( 'No account is waiting.', 'alastor' ) ],
			'reversible' => true,
			'warnings'   => $n ? [ __( 'Delete accounts you do not want before you switch this off.', 'alastor' ) ] : [],
		];
	}

	public function decide( \WP_REST_Request $q ): array|\WP_Error {
		$done = 0;
		foreach ( array_unique( array_map( 'intval', $q['ids'] ) ) as $id ) {
			$user = get_userdata( $id );
			if ( ! $user || '' === Holds::state( $id )[0] || ! current_user_can( 'edit_user', $id ) || ( 'refuse' === $q['do'] && 'refused' === Holds::state( $id )[0] ) ) {
				continue;
			}
			'approve' === $q['do'] ? Holds::approve( $user ) : Holds::refuse( $user );
			++$done;
		}
		if ( ! $done ) {
			return new \WP_Error( 'alastor_gone', __( 'These accounts were decided already or no longer exist.', 'alastor' ), [ 'status' => 409 ] );
		}
		return [
			'ok'      => true,
			'message' => 'approve' === $q['do']
				/* translators: %d: number of accounts. */
				? sprintf( _n( '%d account approved.', '%d accounts approved.', $done, 'alastor' ), $done )
				/* translators: %d: number of accounts. */
				: sprintf( _n( '%d account refused.', '%d accounts refused.', $done, 'alastor' ), $done ),
		];
	}

	/** @return array{0:\WP_User[],1:string[]} Accounts to delete, and lines about the ones that stay. */
	private static function sort_out( array $ids ): array {
		$go   = [];
		$stay = [];
		foreach ( array_unique( array_map( 'intval', $ids ) ) as $id ) {
			$user = get_userdata( $id );
			if ( ! $user ) {
				continue;
			}
			$why = Holds::keeps( $user );
			if ( '' === $why ) {
				$go[] = $user;
			} else {
				$stay[] = $user->user_login . ': ' . $why;
			}
		}
		return [ $go, $stay ];
	}

	public function delete_preview( \WP_REST_Request $q ): array|\WP_Error {
		[ $go, $stay ] = self::sort_out( $q['ids'] );
		if ( ! $go ) {
			return new \WP_Error( 'alastor_none', $stay[0] ?? __( 'These accounts no longer exist.', 'alastor' ), [ 'status' => 409 ] );
		}
		$names = array_map( static fn( $u ) => $u->user_login, $go );
		return [
			/* translators: %d: number of accounts. */
			'summary'    => sprintf( _n( 'Delete %d account.', 'Delete %d accounts.', count( $go ), 'alastor' ), count( $go ) ),
			'changes'    => array_merge( array_slice( $names, 0, 20 ), count( $names ) > 20 ? [ '…' ] : [] ),
			'reversible' => false,
			'warnings'   => $stay,
			'state'      => md5( implode( ',', $names ) ),
		];
	}

	public function delete( \WP_REST_Request $q ): array {
		require_once ABSPATH . 'wp-admin/includes/user.php';
		$n = 0;
		foreach ( self::sort_out( $q['ids'] )[0] as $user ) {
			$n += wp_delete_user( $user->ID ) ? 1 : 0;
		}
		/* translators: %d: number of accounts. */
		return [ 'ok' => true, 'message' => sprintf( _n( '%d account deleted.', '%d accounts deleted.', $n, 'alastor' ), $n ) ];
	}

	public function overview(): array {
		if ( ! Holds::on() ) {
			return [ 'state' => [ 'level' => 'off', 'text' => __( 'New accounts do not wait for approval.', 'alastor' ), 'checked_at' => null ] ];
		}
		$n   = Holds::counts()['waiting'];
		/* translators: %d: number of accounts. */
		$say = sprintf( _n( '%d new account waits for you.', '%d new accounts wait for you.', $n, 'alastor' ), $n );
		return [
			'state' => [ 'level' => $n ? 'attention' : 'ok', 'text' => $n ? $say : __( 'No new account is waiting.', 'alastor' ), 'checked_at' => time() ],
			'next'  => $n ? [ [ 'title' => $say, 'why' => __( 'These people cannot log in until you decide.', 'alastor' ), 'link' => '#/approval', 'priority' => 3 ] ] : [],
		];
	}

	public function commands(): array {
		$find = static fn( array $args ) => get_user_by( 'login', (string) ( $args[0] ?? '' ) ) ?: get_user_by( 'email', (string) ( $args[0] ?? '' ) );
		return [
			'approvals' => static function (): void {
				$rows = array_map( static fn( $r ) => [ 'user' => $r['login'], 'email' => $r['email'], 'role' => $r['role'], 'since' => gmdate( 'Y-m-d H:i', $r['since'] ) . ' UTC' ], Holds::list( 'waiting', 1, 100 )['items'] );
				Cli::table( $rows, [ 'user', 'email', 'role', 'since' ], [] );
			},
			'approve'   => static function ( array $args ) use ( $find ): void {
				$user = $find( $args );
				if ( ! $user || '' === Holds::state( $user->ID )[0] ) {
					Cli::error( 'Usage: wp alastor approve <user name or email>. The account must be waiting or refused.' );
					return;
				}
				Holds::approve( $user );
				Cli::success( sprintf( '%s can log in now.', $user->user_login ) );
			},
		];
	}

	public function privacy(): array {
		return [ [
			'data'        => __( 'Mark on a new account: waits or was refused, and since when. The message about the approval goes to the email address of the account.', 'alastor' ),
			'purpose'     => __( 'Lets you approve new accounts before the first login', 'alastor' ),
			'stored'      => __( 'User data of this site', 'alastor' ),
			'retention'   => __( 'Until you approve or delete the account', 'alastor' ),
			'leaves_site' => (bool) Settings::get( 'approval.tell' ) && 'on' === Settings::get( 'approval.mode' ),
		] ];
	}
}
