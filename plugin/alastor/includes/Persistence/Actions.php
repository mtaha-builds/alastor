<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Persistence;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Accounts\Accounts;
use Alastor\Core\Audit;
use Alastor\Core\Crypto;
use Alastor\Core\Findings;

defined( 'ABSPATH' ) || exit;

/**
 * What an owner can change from here. Every action keeps an encrypted copy first, and undo() uses it.
 */
final class Actions {

	/** Options WordPress or ALASTOR cannot work without. */
	private const KEEP = [ 'siteurl', 'home', 'blogname', 'active_plugins', 'template', 'stylesheet', 'cron', 'admin_email', 'default_role', 'db_version', 'initial_db_version', 'sidebars_widgets', 'permalink_structure', 'users_can_register', 'WPLANG' ];

	/** @return array<string,array{label:string,description:string,danger:bool}> */
	public static function all(): array {
		return [
			'accept'         => [ 'label' => __( 'Mark as known', 'alastor' ), 'description' => __( 'Takes the present state into the snapshot. Signs of suspicious code stay reported.', 'alastor' ), 'danger' => false ],
			'cron_remove'    => [ 'label' => __( 'Remove the task', 'alastor' ), 'description' => __( 'Removes every event of this task from WP-Cron. A copy is kept.', 'alastor' ), 'danger' => true ],
			'user_lock'      => [ 'label' => __( 'Lock the account', 'alastor' ), 'description' => __( 'Signs the person out everywhere and refuses every sign-in. Nothing in the account changes.', 'alastor' ), 'danger' => true ],
			'user_unlock'    => [ 'label' => __( 'Unlock the account', 'alastor' ), 'description' => __( 'The person can sign in again.', 'alastor' ), 'danger' => false ],
			'user_demote'    => [ 'label' => __( 'Take administrative rights away', 'alastor' ), 'description' => __( 'Makes the account a subscriber and signs it out. The old rights are kept for undo.', 'alastor' ), 'danger' => true ],
			'user_revoke'    => [ 'label' => __( 'Revoke application passwords', 'alastor' ), 'description' => __( 'Ends every application password of this account.', 'alastor' ), 'danger' => true ],
			'app_revoke'     => [ 'label' => __( 'Revoke this application password', 'alastor' ), 'description' => __( 'Apps and services that use it lose access.', 'alastor' ), 'danger' => true ],
			'option_restore' => [ 'label' => __( 'Put the old value back', 'alastor' ), 'description' => __( 'Writes the value from the snapshot. The present value is kept.', 'alastor' ), 'danger' => true ],
			'option_delete'  => [ 'label' => __( 'Remove the option', 'alastor' ), 'description' => __( 'Deletes this option from the database. An encrypted copy is kept.', 'alastor' ), 'danger' => true ],
			'role_restore'   => [ 'label' => __( 'Put the old rights back', 'alastor' ), 'description' => __( 'Gives the role the rights from the snapshot.', 'alastor' ), 'danger' => true ],
			'file_vault'     => [ 'label' => __( 'Move to quarantine', 'alastor' ), 'description' => __( 'Stores the file encrypted where it cannot run, then removes it from the site.', 'alastor' ), 'danger' => true ],
		];
	}

	/** Buttons on the finding page. Files have the quarantine action of the clean-up area there. */
	public static function register(): void {
		foreach ( array_keys( self::all() ) as $id ) {
			if ( 'file_vault' === $id ) {
				continue;
			}
			Findings::register_action( 'persistence.' . $id, [
				'label'       => static fn() => self::all()[ $id ]['label'],
				'description' => static fn() => self::all()[ $id ]['description'],
				'danger'      => 'accept' !== $id && 'user_unlock' !== $id,
				'types'       => [],
				'preview'     => static function ( array $f ) use ( $id ) {
					$item = Store::by_finding( $f['id'] );
					return $item ? self::preview( $id, $item ) : self::outdated();
				},
				'run'         => static function ( array $f ) use ( $id ) {
					$item = Store::by_finding( $f['id'] );
					return $item ? self::run( $id, $item ) : self::outdated();
				},
			] );
		}
	}

	private static function outdated(): \WP_Error {
		return new \WP_Error( 'alastor_outdated', __( 'This finding belongs to an older state. Run the check again.', 'alastor' ), [ 'status' => 409 ] );
	}

	/** Actions this item offers now, with their texts. */
	public static function offered( array $item ): array {
		$ids = 'gone' === $item['state'] ? [] : $item['actions'];
		$out = [];
		if ( 'known' !== $item['state'] ) {
			array_unshift( $ids, 'accept' );
		}
		foreach ( $ids as $id ) {
			$id = 'user_lock' === $id && class_exists( Accounts::class ) && Accounts::is_locked( (int) ( $item['data']['user_id'] ?? 0 ) ) ? 'user_unlock' : $id;
			if ( ! isset( self::all()[ $id ] )
				|| ( in_array( $id, [ 'option_restore', 'role_restore' ], true ) && ( 'changed' !== $item['state'] ) )
				|| ( 'file_vault' === $id && ! class_exists( \Alastor\Incident\FileActions::class ) )
				|| ( 'user_revoke' === $id && ! self::app_passwords( (int) $item['data']['user_id'] ) )
				|| ( in_array( $id, [ 'user_lock', 'user_demote' ], true ) && (int) $item['data']['user_id'] === get_current_user_id() ) ) {
				continue;
			}
			$out[] = [ 'id' => $id ] + self::all()[ $id ];
		}
		return $out;
	}

	/** Preview with "state", so that a change in between is noticed. */
	public static function preview( string $id, array $item ): array|\WP_Error {
		$d    = $item['data'];
		$user = (int) ( $d['user_id'] ?? 0 );
		if ( ! in_array( $id, array_merge( [ 'accept', 'user_unlock' ], $item['actions'] ), true ) ) {
			return new \WP_Error( 'alastor_no_action', __( 'This action is not available here.', 'alastor' ), [ 'status' => 400 ] );
		}
		if ( $user && ! get_userdata( $user ) ) {
			return self::gone();
		}
		$ok = [ 'reversible' => true, 'undo' => __( 'You can put it back under Return paths, Copies.', 'alastor' ), 'warnings' => [] ];
		switch ( $id ) {
			case 'accept':
				return [ 'reversible' => false, 'summary' => __( 'ALASTOR compares with the present state from now on.', 'alastor' ), 'changes' => [ [ 'label' => $item['label'], 'detail' => 'gone' === $item['state'] ? __( 'It is taken off the list.', 'alastor' ) : __( 'The site itself does not change.', 'alastor' ) ] ], 'warnings' => [] ];

			case 'cron_remove':
				$events = CronEvents::events( $item['object'] );
				if ( ! $events ) {
					return self::gone();
				}
				return [
					'summary'  => __( 'The task no longer runs. The code it calls stays where it is.', 'alastor' ),
					/* translators: %d: number of events. */
					'changes'  => array_merge( [ [ 'label' => $item['object'], 'detail' => sprintf( _n( '%d event is removed', '%d events are removed', count( $events ), 'alastor' ), count( $events ) ) ] ], array_map( static fn( $e ) => sprintf( '%s, %s', wp_date( 'Y-m-d H:i', $e['time'] ), $e['schedule'] ?: __( 'once', 'alastor' ) ), array_slice( $events, 0, 5 ) ) ),
					'warnings' => ! empty( $d['belongs_to'] ) ? [ sprintf( /* translators: %s: plugin name. */ __( 'It belongs to: %s. That part may create the task again by itself, or stop doing its regular work.', 'alastor' ), $d['belongs_to'] ) ] : [],
					'state'    => md5( serialize( array_map( static fn( $e ) => [ $e['schedule'], $e['args'] ], $events ) ) ), // phpcs:ignore
				] + $ok;

			case 'user_lock':
			case 'user_demote':
				$no = Accounts::refuse( $user );
				if ( null !== $no ) {
					return new \WP_Error( 'alastor_protected', $no, [ 'status' => 409 ] );
				}
				$now = implode( ', ', get_userdata( $user )->roles );
				return 'user_lock' === $id
					? [ 'summary' => __( 'The person is signed out everywhere and cannot sign in, not with the password, an application password or a reset link.', 'alastor' ), 'changes' => [ [ 'label' => $d['login'], 'from' => __( 'can sign in', 'alastor' ), 'to' => __( 'locked', 'alastor' ) ] ], 'warnings' => [ __( 'The lock works while ALASTOR is active.', 'alastor' ) ], 'undo' => __( 'You can unlock the account at any time.', 'alastor' ) ] + $ok
					: [ 'summary' => __( 'The account stays, with its content, but can no longer manage the site.', 'alastor' ), 'changes' => [ [ 'label' => $d['login'], 'from' => trim( $now . ' ' . ( $d['extra_rights'] ?? '' ) ), 'to' => 'subscriber' ], __( 'It is signed out everywhere.', 'alastor' ) ], 'state' => md5( $now ) ] + $ok;

			case 'user_unlock':
				return [ 'summary' => __( 'The person can sign in again with the same password.', 'alastor' ), 'changes' => [ [ 'label' => $d['login'], 'from' => __( 'locked', 'alastor' ), 'to' => __( 'can sign in', 'alastor' ) ] ], 'undo' => __( 'You can lock the account again.', 'alastor' ) ] + $ok;

			case 'user_revoke':
			case 'app_revoke':
				$list = self::app_passwords( $user, 'app_revoke' === $id ? (string) $d['uuid'] : '' );
				if ( ! $list ) {
					return self::gone();
				}
				return [ 'summary' => __( 'Apps and services that use these passwords lose access at once.', 'alastor' ), 'changes' => array_map( static fn( $p ) => [ 'label' => (string) $p['name'], 'detail' => $p['last_used'] ? sprintf( /* translators: %s: date. */ __( 'last used %s', 'alastor' ), wp_date( 'Y-m-d', (int) $p['last_used'] ) ) : __( 'never used', 'alastor' ) ], $list ), 'state' => md5( implode( ',', array_column( $list, 'uuid' ) ) ) ] + $ok;

			case 'option_restore':
				$now = Surfaces::raw_option( $item['object'] );
				$old = self::known( $item );
				if ( null === $old || ! isset( SiteSettings::WATCHED[ $item['object'] ] ) ) {
					return new \WP_Error( 'alastor_no_value', __( 'The old value is not available. The security keys may have changed since the snapshot.', 'alastor' ), [ 'status' => 409 ] );
				}
				return [ 'summary' => __( 'The value from the snapshot is written to the database.', 'alastor' ), 'changes' => [ [ 'label' => $item['label'], 'from' => (string) $now, 'to' => $old ] ], 'warnings' => in_array( $item['object'], [ 'siteurl', 'home' ], true ) ? [ __( 'If the site moved to a new address on purpose, the old address makes it unreachable.', 'alastor' ) ] : [], 'state' => md5( (string) $now ) ] + $ok;

			case 'option_delete':
				$name = $item['object'];
				if ( in_array( $name, self::KEEP, true ) || str_starts_with( $name, 'alastor_' ) || str_ends_with( $name, 'user_roles' ) ) {
					return new \WP_Error( 'alastor_protected', __( 'WordPress or ALASTOR needs this option, so it cannot be removed here. Edit its value by hand.', 'alastor' ), [ 'status' => 409 ] );
				}
				$now = Surfaces::raw_option( $name );
				if ( null === $now ) {
					return self::gone();
				}
				return [ 'summary' => __( 'The option and its value are deleted. The plugin that uses it falls back to its default.', 'alastor' ), 'changes' => [ [ 'label' => $name, 'detail' => (string) size_format( strlen( $now ) ) ] ], 'state' => md5( $now ) ] + $ok;

			case 'role_restore':
				$role = json_decode( (string) self::known( $item ), true );
				$slug = (string) $d['role'];
				$now  = Accounts::roles()[ $slug ]['capabilities'] ?? [];
				if ( ! is_array( $role ) ) {
					return new \WP_Error( 'alastor_no_value', __( 'The old value is not available. The security keys may have changed since the snapshot.', 'alastor' ), [ 'status' => 409 ] );
				}
				$old  = array_keys( array_filter( $role['capabilities'] ?? [] ) );
				$have = array_keys( array_filter( $now ) );
				return [ 'summary' => __( 'Everyone with this role gets exactly the rights from the snapshot.', 'alastor' ), 'changes' => array_values( array_filter( [ ( $x = array_diff( $have, $old ) ) ? [ 'label' => __( 'Rights taken away', 'alastor' ), 'detail' => implode( ', ', $x ) ] : null, ( $x = array_diff( $old, $have ) ) ? [ 'label' => __( 'Rights given back', 'alastor' ), 'detail' => implode( ', ', $x ) ] : null ] ) ), 'warnings' => 'administrator' === $slug ? [ __( 'This is the administrator role. Plugins that added rights to it since the snapshot may stop showing their pages.', 'alastor' ) ] : [], 'state' => md5( (string) wp_json_encode( $now ) ) ] + $ok;

			case 'file_vault':
				return class_exists( \Alastor\Incident\FileActions::class ) ? \Alastor\Incident\FileActions::preview_quarantine( self::as_finding( $item ) ) : self::gone();
		}
		return self::gone();
	}

	/** @return array{ok:bool,message:string,undo_id?:int,status?:string}|\WP_Error */
	public static function run( string $id, array $item ): array|\WP_Error {
		$check = self::preview( $id, $item );
		if ( is_wp_error( $check ) ) {
			return $check;
		}
		$user   = (int) ( $item['data']['user_id'] ?? 0 );
		$result = match ( $id ) {
			'accept'         => self::accept( $item ),
			'cron_remove'    => self::cron_remove( $item ),
			'user_lock'      => self::lock( $item, $user ),
			'user_unlock'    => self::unlock( $user ),
			'user_demote'    => self::demote( $item, $user ),
			'user_revoke'    => self::revoke( $item, $user, '' ),
			'app_revoke'     => self::revoke( $item, $user, (string) $item['data']['uuid'] ),
			'option_restore' => self::option_restore( $item ),
			'option_delete'  => self::option_delete( $item ),
			'role_restore'   => self::role_restore( $item ),
			'file_vault'     => self::vault( $item ),
		};
		if ( 'accept' !== $id ) {
			$error = is_wp_error( $result ) ? $result->get_error_message() : null;
			Audit::log( 'persistence.' . $id, $item['object'], null === $error ? 'success' : 'failed', array_filter( [ 'name' => $item['label'], 'copy' => is_array( $result ) ? $result['undo_id'] ?? null : null, 'error' => $error ] ), 'warning' );
		}
		return $result;
	}

	private static function accept( array $item ): array {
		Store::accept( [ $item['id'] ] );
		Audit::log( 'persistence.accepted', $item['object'], 'success', [ 'name' => $item['label'], 'surface' => $item['surface'] ], 'notice' );
		$left = Store::get( $item['id'] )['finding_id'] ?? 0;
		return [ 'ok' => true, 'message' => $left ? __( 'Marked as known. The signs of suspicious code are still there, so the finding stays open.', 'alastor' ) : __( 'Marked as known.', 'alastor' ), 'status' => $left ? '' : 'resolved' ];
	}

	private static function cron_remove( array $item ): array|\WP_Error {
		$copy = Store::copy( 'cron', $item, [ 'hook' => $item['object'], 'events' => CronEvents::events( $item['object'] ) ] );
		if ( is_wp_error( $copy ) ) {
			return $copy;
		}
		$done = wp_unschedule_hook( $item['object'], true );
		if ( is_wp_error( $done ) || CronEvents::events( $item['object'] ) ) {
			return new \WP_Error( 'alastor_cron', __( 'WordPress did not remove the task. Another plugin may manage the scheduled tasks of this site.', 'alastor' ), [ 'status' => 500 ] );
		}
		return self::did( $item, $copy, __( 'The task was removed. The next checks tell you if it comes back.', 'alastor' ) );
	}

	private static function lock( array $item, int $user ): array {
		Accounts::lock( $user );
		self::mark_lock( $item['id'], true );
		return [ 'ok' => true, 'message' => __( 'The account is locked and signed out everywhere.', 'alastor' ), 'status' => 'investigating' ];
	}

	private static function unlock( int $user ): array {
		Accounts::unlock( $user );
		return [ 'ok' => true, 'message' => __( 'The account can sign in again.', 'alastor' ) ];
	}

	private static function mark_lock( int $id, bool $locked ): void {
		global $wpdb;
		$item = Store::get( $id );
		if ( $item ) {
			$wpdb->update( \Alastor\Core\Db::table( 'persistence_items' ), [ 'data' => \Alastor\Core\Db::encode( [ 'locked' => $locked ] + $item['data'] ) ], [ 'id' => $id ] );
		}
	}

	private static function demote( array $item, int $user ): array|\WP_Error {
		global $wpdb;
		$key  = $wpdb->get_blog_prefix();
		$copy = Store::copy( 'rights', $item, [ 'user' => $user, 'capabilities' => get_user_meta( $user, $key . 'capabilities', true ), 'level' => get_user_meta( $user, $key . 'user_level', true ) ] );
		if ( is_wp_error( $copy ) ) {
			return $copy;
		}
		$u = new \WP_User( $user );
		$u->remove_all_caps();
		$u->set_role( 'subscriber' );
		\WP_Session_Tokens::get_instance( $user )->destroy_all();
		clean_user_cache( $user );
		if ( isset( Accounts::privileged()[ $user ] ) ) {
			return new \WP_Error( 'alastor_rights', __( 'The account still has administrative rights. Something on this site gives them back; look at the other return paths first.', 'alastor' ), [ 'status' => 500 ] );
		}
		return self::did( $item, $copy, __( 'The account is a subscriber now and was signed out.', 'alastor' ) );
	}

	private static function app_passwords( int $user, string $uuid = '' ): array {
		$list = get_user_meta( $user, \WP_Application_Passwords::USERMETA_KEY_APPLICATION_PASSWORDS, true );
		return array_values( array_filter( is_array( $list ) ? $list : [], static fn( $p ) => is_array( $p ) && ( '' === $uuid || $uuid === ( $p['uuid'] ?? '' ) ) ) );
	}

	private static function revoke( array $item, int $user, string $uuid ): array|\WP_Error {
		$list = self::app_passwords( $user, $uuid );
		$copy = Store::copy( 'app_passwords', $item, [ 'user' => $user, 'list' => $list ] );
		if ( is_wp_error( $copy ) ) {
			return $copy;
		}
		foreach ( $list as $p ) {
			$done = \WP_Application_Passwords::delete_application_password( $user, $p['uuid'] );
			if ( is_wp_error( $done ) ) {
				return $done;
			}
		}
		/* translators: %d: number of passwords. */
		$text = sprintf( _n( '%d application password was revoked.', '%d application passwords were revoked.', count( $list ), 'alastor' ), count( $list ) );
		return '' === $uuid ? [ 'ok' => true, 'message' => $text, 'undo_id' => $copy ] : self::did( $item, $copy, $text );
	}

	/** Value from the snapshot, or null. */
	private static function known( array $item ): ?string {
		return $item['known_value'] ? Crypto::decrypt( $item['known_value'] ) : null;
	}

	/** Writes the exact stored text, so nothing on the site can change it on the way. */
	private static function write_option( string $name, ?string $raw, string $autoload = 'yes' ): bool {
		global $wpdb;
		if ( null === $raw ) {
			$wpdb->delete( $wpdb->options, [ 'option_name' => $name ] );
		} elseif ( null === Surfaces::raw_option( $name ) ) {
			$wpdb->insert( $wpdb->options, [ 'option_name' => $name, 'option_value' => $raw, 'autoload' => $autoload ] );
		} else {
			$wpdb->update( $wpdb->options, [ 'option_value' => $raw ], [ 'option_name' => $name ] );
		}
		foreach ( [ $name, 'alloptions', 'notoptions' ] as $key ) {
			wp_cache_delete( $key, 'options' );
		}
		return $raw === Surfaces::raw_option( $name );
	}

	private static function copy_option( array $item, string $name ): int|\WP_Error {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT option_value, autoload FROM $wpdb->options WHERE option_name = %s", $name ), ARRAY_A );
		return $row ? Store::copy( 'option', $item, [ 'name' => $name, 'value' => $row['option_value'], 'autoload' => $row['autoload'] ] ) : self::gone();
	}

	private static function option_restore( array $item ): array|\WP_Error {
		$copy = self::copy_option( $item, $item['object'] );
		if ( is_wp_error( $copy ) ) {
			return $copy;
		}
		if ( ! self::write_option( $item['object'], self::known( $item ) ) ) {
			return self::not_written();
		}
		self::back_to_known( $item['id'] );
		return [ 'ok' => true, 'message' => __( 'The old value is back.', 'alastor' ), 'undo_id' => $copy, 'status' => 'resolved' ];
	}

	private static function option_delete( array $item ): array|\WP_Error {
		$copy = self::copy_option( $item, $item['object'] );
		if ( is_wp_error( $copy ) ) {
			return $copy;
		}
		return self::write_option( $item['object'], null ) ? self::did( $item, $copy, __( 'The option was removed. The next checks tell you if it comes back.', 'alastor' ) ) : self::not_written();
	}

	private static function role_restore( array $item ): array|\WP_Error {
		global $wpdb;
		$name = $wpdb->get_blog_prefix() . 'user_roles';
		$copy = self::copy_option( $item, $name );
		if ( is_wp_error( $copy ) ) {
			return $copy;
		}
		$roles                                    = Accounts::roles();
		$roles[ (string) $item['data']['role'] ] = json_decode( (string) self::known( $item ), true );
		if ( ! self::write_option( $name, serialize( $roles ) ) ) { // phpcs:ignore -- the format WordPress uses.
			return self::not_written();
		}
		wp_roles()->for_site();
		self::back_to_known( $item['id'] );
		return [ 'ok' => true, 'message' => __( 'The role has its old rights again.', 'alastor' ), 'undo_id' => $copy, 'status' => 'resolved' ];
	}

	private static function vault( array $item ): array|\WP_Error {
		$done = \Alastor\Incident\FileActions::quarantine( self::as_finding( $item ) );
		if ( is_array( $done ) && $done['ok'] ) {
			Store::removed( $item['id'] );
			if ( $item['finding_id'] ) {
				Findings::set_status( $item['finding_id'], 'resolved', $done['message'] );
			}
		}
		return $done;
	}

	private static function as_finding( array $item ): array {
		return [ 'id' => $item['finding_id'], 'object_type' => 'file', 'object' => $item['object'], 'title' => $item['label'], 'rule_id' => 'persistence.' . $item['surface'] ];
	}

	private static function back_to_known( int $id ): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . \Alastor\Core\Db::table( 'persistence_items' ) . " SET state = 'known', hash = known_hash, data = known_data, keep_value = known_value, signals = '', finding_id = 0, changed_at = %d WHERE id = %d", time(), $id ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	private static function did( array $item, int $copy, string $text ): array {
		Store::removed( $item['id'] );
		return [ 'ok' => true, 'message' => $text, 'undo_id' => $copy, 'status' => 'resolved' ];
	}

	private static function not_written(): \WP_Error {
		return new \WP_Error( 'alastor_write', __( 'The database did not take the change.', 'alastor' ), [ 'status' => 500 ] );
	}

	private static function gone(): \WP_Error {
		return new \WP_Error( 'alastor_gone', __( 'It is no longer there. Run the check again.', 'alastor' ), [ 'status' => 404 ] );
	}

	// Undo.

	public static function preview_undo( int $id ): array|\WP_Error {
		$copy = Store::get_copy( $id );
		if ( ! $copy ) {
			return new \WP_Error( 'alastor_not_found', __( 'This copy no longer exists.', 'alastor' ), [ 'status' => 404 ] );
		}
		if ( null === $copy['data'] ) {
			return new \WP_Error( 'alastor_copy_locked', __( 'This copy cannot be opened. The security keys of WordPress changed after it was made.', 'alastor' ), [ 'status' => 409 ] );
		}
		$text = match ( $copy['kind'] ) {
			'cron'          => __( 'The scheduled task is created again with the same times and arguments.', 'alastor' ),
			'rights'        => __( 'The account gets back exactly the rights it had.', 'alastor' ),
			'app_passwords' => __( 'The revoked application passwords work again.', 'alastor' ),
			default         => __( 'The value that was stored before is written back. The value there now is replaced.', 'alastor' ),
		};
		return [ 'summary' => $text, 'changes' => [ [ 'label' => $copy['label'], 'detail' => sprintf( /* translators: %s: date and time. */ __( 'copy from %s', 'alastor' ), wp_date( 'Y-m-d H:i', (int) $copy['created_at'] ) ) ] ], 'reversible' => true, 'undo' => __( 'You can do the same action again.', 'alastor' ), 'warnings' => (int) $copy['restored_at'] ? [ __( 'This copy was put back before.', 'alastor' ) ] : [] ];
	}

	public static function undo( int $id ): array|\WP_Error {
		$check = self::preview_undo( $id );
		if ( is_wp_error( $check ) ) {
			return $check;
		}
		$copy = Store::get_copy( $id );
		$d    = $copy['data'];
		$ok   = true;
		switch ( $copy['kind'] ) {
			case 'cron':
				foreach ( $d['events'] as $e ) {
					$time = max( time() + 60, (int) $e['time'] );
					$have = wp_next_scheduled( $d['hook'], $e['args'] );
					$done = $have ? true : ( $e['schedule'] && isset( wp_get_schedules()[ $e['schedule'] ] ) ? wp_schedule_event( $time, $e['schedule'], $d['hook'], $e['args'] ) : wp_schedule_single_event( $time, $d['hook'], $e['args'] ) );
					$ok   = $ok && true === $done;
				}
				break;
			case 'rights':
				global $wpdb;
				if ( ! get_userdata( $d['user'] ) ) {
					return self::gone();
				}
				update_user_meta( $d['user'], $wpdb->get_blog_prefix() . 'capabilities', $d['capabilities'] );
				update_user_meta( $d['user'], $wpdb->get_blog_prefix() . 'user_level', $d['level'] );
				clean_user_cache( $d['user'] );
				break;
			case 'app_passwords':
				if ( ! get_userdata( $d['user'] ) ) {
					return self::gone();
				}
				$now = self::app_passwords( $d['user'] );
				$add = array_filter( $d['list'], static fn( $p ) => ! in_array( $p['uuid'], array_column( $now, 'uuid' ), true ) );
				update_user_meta( $d['user'], \WP_Application_Passwords::USERMETA_KEY_APPLICATION_PASSWORDS, array_merge( $now, array_values( $add ) ) );
				break;
			case 'option':
				$ok = self::write_option( $d['name'], $d['value'], $d['autoload'] );
				if ( str_ends_with( $d['name'], 'user_roles' ) ) {
					wp_roles()->for_site();
				}
				break;
			default:
				$ok = false;
		}
		Audit::log( 'persistence.undone', $copy['object'], $ok ? 'success' : 'failed', [ 'name' => $copy['label'], 'copy' => (int) $id ], 'warning' );
		if ( ! $ok ) {
			return self::not_written();
		}
		Store::restored( $copy );
		return [ 'ok' => true, 'message' => __( 'It is back as it was.', 'alastor' ) ];
	}
}
