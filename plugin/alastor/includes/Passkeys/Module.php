<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Passkeys;

use Alastor\Core\Audit;
use Alastor\Core\Cli;
use Alastor\Core\Findings;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Signing in with a passkey (W3C Web Authentication). The password and
 * two-step login stay as they are, so a lost device locks nobody out.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'passkeys';
	}

	public function label(): string {
		return __( 'Passkeys', 'alastor' );
	}

	public function defaults(): array {
		return [ 'enabled' => true ];
	}

	public function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_passkeys (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  id_hash char(64) NOT NULL DEFAULT '',
  credential_id text NOT NULL,
  alg int(11) NOT NULL DEFAULT 0,
  public_key text NOT NULL,
  sign_count bigint(20) unsigned NOT NULL DEFAULT 0,
  eligible tinyint(1) unsigned NOT NULL DEFAULT 0,
  synced tinyint(1) unsigned NOT NULL DEFAULT 0,
  transports varchar(60) NOT NULL DEFAULT '',
  name varchar(60) NOT NULL DEFAULT '',
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  last_used_at bigint(20) unsigned NOT NULL DEFAULT 0,
  last_ip varchar(45) NOT NULL DEFAULT '',
  uses bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY id_hash (id_hash),
  KEY user_id (user_id)
) $charset;",
			"CREATE TABLE {$prefix}alastor_passkey_challenges (
  hash char(64) NOT NULL DEFAULT '',
  kind varchar(10) NOT NULL DEFAULT '',
  holder char(64) NOT NULL DEFAULT '',
  ip varchar(45) NOT NULL DEFAULT '',
  expires_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (hash),
  KEY expires_at (expires_at),
  KEY ip (ip)
) $charset;",
		];
	}

	public function boot(): void {
		add_action( 'deleted_user', static fn( $id ) => Store::delete_user( (int) $id ) );
		add_action( 'wpmu_delete_user', static fn( $id ) => Store::delete_user( (int) $id ) );
		add_action( 'init', [ self::class, 'finding_action' ] );
		if ( Settings::get( 'passkeys.enabled', true ) ) {
			LoginPage::hooks();
			Profile::hooks();
		}
	}

	public function routes( Rest $r ): void {
		( new Api() )->routes( $r );
	}

	/** Prints the script with the addresses and texts it needs. */
	public static function script( array $data ): void {
		$file = __DIR__ . '/passkeys.js';
		wp_enqueue_script( 'alastor-passkeys', plugins_url( 'includes/Passkeys/passkeys.js', ALASTOR_FILE ), [], (string) filemtime( $file ), true );
		$data['text'] = [
			'cancelled' => __( 'Nothing was done. The request was cancelled or took too long.', 'alastor' ),
			'known'     => __( 'This device already has a passkey for your account.', 'alastor' ),
			'failed'    => __( 'This did not work. Try again.', 'alastor' ),
			'password'  => __( 'Enter your current password first.', 'alastor' ),
			'waiting'   => __( 'Follow the instructions of your browser.', 'alastor' ),
			'added'     => __( 'Passkey added.', 'alastor' ),
			'removed'   => __( 'Passkey removed.', 'alastor' ),
			'none'      => __( 'None yet.', 'alastor' ),
			'remove'    => __( 'Remove', 'alastor' ),
			/* translators: %s: name of the passkey. */
			'removeOf'  => __( 'Remove the passkey "%s"', 'alastor' ),
			/* translators: %s: name of the passkey. */
			'sure'      => __( 'Remove the passkey "%s"? It will no longer sign you in.', 'alastor' ),
		];
		wp_add_inline_script( 'alastor-passkeys', 'window.alastorPasskeys = ' . wp_json_encode( $data, JSON_HEX_TAG | JSON_HEX_AMP ) . ';', 'before' );
	}

	public static function finding_action(): void {
		$find = static function ( array $f ): ?\WP_User {
			$id = (int) ( $f['evidence']['user_id'] ?? 0 );
			return ( $id ? get_userdata( $id ) : false ) ?: ( get_user_by( 'login', (string) preg_replace( '/^user:/', '', (string) $f['object'] ) ) ?: null );
		};
		$gone = static fn() => new \WP_Error( 'alastor_gone', __( 'This account no longer exists.', 'alastor' ) );
		Findings::register_action( 'passkeys_remove', [
			'label'       => static fn() => __( 'Remove the user\'s passkeys', 'alastor' ),
			'description' => static fn() => __( 'Deletes all passkeys of this account. The password stays the same.', 'alastor' ),
			'danger'      => true,
			'types'       => [ 'user' ],
			'preview'     => static function ( array $f ) use ( $find, $gone ): array|\WP_Error {
				$user = $find( $f );
				if ( ! $user ) {
					return $gone();
				}
				$mine = Store::of( $user->ID );
				return [
					/* translators: 1: number of passkeys, 2: user name. */
					'summary'    => sprintf( __( 'Passkeys that will be removed: %1$d. Account: %2$s.', 'alastor' ), count( $mine ), $user->user_login ),
					'changes'    => array_column( $mine, 'name' ),
					'reversible' => false,
					'warnings'   => [ __( 'Sessions that are open now stay open.', 'alastor' ) ],
				];
			},
			'run'         => static function ( array $f ) use ( $find, $gone ): array|\WP_Error {
				$user = $find( $f );
				if ( ! $user ) {
					return $gone();
				}
				$count = Store::delete_user( $user->ID );
				Audit::log( 'passkey.removed', $user->user_login, 'success', [ 'user_id' => $user->ID, 'count' => $count ], 'warning' );
				/* translators: %d: number of passkeys. */
				return [ 'ok' => true, 'message' => sprintf( __( 'Passkeys removed: %d.', 'alastor' ), $count ), 'status' => $f['status'] ];
			},
		] );
	}

	public function overview(): array {
		$n = Store::totals();
		if ( ! Settings::get( 'passkeys.enabled', true ) || '' !== Ceremony::obstacle() ) {
			$text = '' !== Ceremony::obstacle() ? Ceremony::obstacle() : __( 'Passkeys are switched off.', 'alastor' );
			return $n['keys'] ? [ 'state' => [ 'level' => 'attention', 'text' => $text . ' ' . __( 'Users sign in with their password.', 'alastor' ), 'checked_at' => time() ] ] : [];
		}
		/* translators: %d: number of users. */
		return $n['keys'] ? [ 'state' => [ 'level' => 'ok', 'text' => sprintf( _n( '%d user can sign in with a passkey.', '%d users can sign in with a passkey.', $n['users'], 'alastor' ), $n['users'] ), 'checked_at' => time() ] ] : [];
	}

	public function commands(): array {
		return [
			'passkeys' => static function ( array $args, array $assoc ): void {
				$rows = array_map( static fn( $r ) => [ 'id' => $r['id'], 'user' => $r['user'], 'name' => $r['name'], 'added' => gmdate( 'Y-m-d H:i', $r['created_at'] ), 'last_used' => $r['last_used_at'] ? gmdate( 'Y-m-d H:i', $r['last_used_at'] ) : 'never' ], Store::query( [ 'per_page' => 100 ] )['items'] );
				Cli::table( $rows, [ 'id', 'user', 'name', 'added', 'last_used' ], $assoc );
			},
		];
	}

	public function privacy(): array {
		return [ [
			'data'        => __( 'Passkeys: a public key, its ID, the name the user gave it, the sign-in counter, the times of adding and last use, and the last IP address. No fingerprint or face data ever reaches the site.', 'alastor' ),
			'purpose'     => __( 'Checks a sign-in with a passkey', 'alastor' ),
			'stored'      => __( 'Database of this site', 'alastor' ),
			'retention'   => __( 'Until the passkey or the user is removed', 'alastor' ),
			'leaves_site' => false,
		] ];
	}
}
