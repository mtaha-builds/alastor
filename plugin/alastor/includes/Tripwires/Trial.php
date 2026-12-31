<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Tripwires;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Crypto;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * "Test this tripwire": does the real thing and looks whether it was noticed.
 * A test makes no alarm, no finding and no ban, and puts everything back.
 */
final class Trial {

	private const HEADER = 'X-Alastor-Tripwire';

	/** @return array{ok:bool,steps:array[]}|\WP_Error */
	public static function run( string $wire ): array|\WP_Error {
		if ( ! Settings::get( "tripwires.{$wire}_on" ) ) {
			return new \WP_Error( 'alastor_tripwire_off', __( 'This tripwire is off. Switch it on first.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( 'names' !== $wire ) {
			if ( Decoys::held() ) {
				return new \WP_Error( 'alastor_tripwire_busy', __( 'A test is running already. Try again in a minute.', 'alastor' ), [ 'status' => 409 ] );
			}
			Decoys::sync();
			$s = Decoys::state( $wire );
			if ( ! $s ) {
				return new \WP_Error( 'alastor_tripwire_missing', Decoys::checked( $wire )['problem'], [ 'status' => 409 ] );
			}
			if ( $s['tripped'] ) {
				return new \WP_Error( 'alastor_tripwire_tripped', __( 'This tripwire has been set off. Look at the finding, then place a new decoy.', 'alastor' ), [ 'status' => 409 ] );
			}
			$look = Decoys::look( $wire );
			if ( '' !== $look['how'] ) {
				Decoys::check_one( $wire ); // A real alarm, found just now.
				return new \WP_Error( 'alastor_tripwire_tripped', __( 'The decoy differs from the one ALASTOR made. This is a real alarm and was reported.', 'alastor' ), [ 'status' => 409 ] );
			}
			if ( '' !== $look['problem'] ) {
				return new \WP_Error( 'alastor_tripwire_unread', $look['problem'], [ 'status' => 409 ] );
			}
		}
		$steps = match ( $wire ) {
			'names'   => self::names(),
			'file'    => self::file(),
			'setting' => self::setting(),
		};
		$ok = ! in_array( false, array_column( $steps, 'ok' ), true );
		Audit::log( 'tripwire.tested', $wire, $ok ? 'success' : 'failed', [ 'steps' => count( $steps ) ] );
		return [ 'ok' => $ok, 'steps' => $steps ];
	}

	private static function step( bool $ok, string $label, string $text ): array {
		return [ 'ok' => $ok, 'label' => $label, 'text' => $text ];
	}

	/** Runs a real sign-in through WordPress. Other listeners rest meanwhile, so no counter moves. */
	private static function names(): array {
		global $wp_filter;
		$label = __( 'Sign in with a decoy name', 'alastor' );
		$names = array_filter( (array) Settings::get( 'tripwires.names', [] ), static fn( $n ) => ! get_user_by( 'login', $n ) && ! get_user_by( 'email', $n ) );
		if ( ! $names ) {
			return [ self::step( false, $label, __( 'There is no decoy name, or every one of them has an account now. Add another name.', 'alastor' ) ) ];
		}
		if ( false === has_action( 'wp_login_failed', [ Watch::class, 'login' ] ) ) {
			return [ self::step( false, $label, __( 'The watch is not active in WordPress. Reload the page and try again.', 'alastor' ) ) ];
		}
		$name = (string) reset( $names );
		$keep = $wp_filter['wp_login_failed'];
		try {
			unset( $wp_filter['wp_login_failed'] );
			add_action( 'wp_login_failed', [ Watch::class, 'login' ], 20 );
			Watch::$trial = [];
			wp_authenticate( $name, wp_generate_password( 24 ) );
			$seen = Watch::$trial;
		} finally {
			Watch::$trial                 = null;
			$wp_filter['wp_login_failed'] = $keep; // phpcs:ignore -- put back as it was.
		}
		return [
			in_array( $name, $seen, true )
				/* translators: %s: user name. */
				? self::step( true, $label, sprintf( __( 'ALASTOR tried to sign in as "%s". The try was refused and noticed.', 'alastor' ), $name ) )
				/* translators: %s: user name. */
				: self::step( false, $label, sprintf( __( 'ALASTOR tried to sign in as "%s", and the try was not noticed. Another plugin may replace the login of WordPress.', 'alastor' ), $name ) ),
		];
	}

	private static function file(): array {
		$s    = Decoys::state( 'file' );
		$path = Decoys::path( $s );
		$text = (string) file_get_contents( $path );
		if ( ! hash_equals( $s['sha256'], hash( 'sha256', $text ) ) ) { // Never write back something ALASTOR did not make.
			return [ self::step( false, __( 'Change the file', 'alastor' ), __( 'The file changed while the test began. Select "Check now".', 'alastor' ) ) ];
		}
		Decoys::hold( true );
		try {
			$wrote = false !== @file_put_contents( $path, 'test', FILE_APPEND ); // phpcs:ignore
			$how   = Decoys::look( 'file' )['how'];
		} finally {
			$back = strlen( $text ) === @file_put_contents( $path, $text ); // phpcs:ignore
			clearstatcache();
			Decoys::hold( false );
		}
		$steps = [ self::step( $wrote && $back && 'file_changed' === $how && '' === Decoys::look( 'file' )['how'], __( 'Change the file', 'alastor' ), $wrote
			? ( 'file_changed' === $how ? __( 'ALASTOR added four letters to the file, saw the change, and put the file back.', 'alastor' ) : __( 'The file was changed and ALASTOR did not see it.', 'alastor' ) )
			: __( 'ALASTOR cannot write to its own file any more, so the change could not be tried.', 'alastor' ) ) ];
		$label   = __( 'Open the file over the web', 'alastor' );
		$got     = self::ask( 'file', content_url( $s['dir'] . '/' . $s['name'] ) );
		if ( $got['seen'] || $got['status'] ) { // No answer says nothing about visitors.
			Decoys::web( $got['seen'] );
		}
		$steps[] = match ( true ) {
			$got['seen']           => self::step( true, $label, __( 'ALASTOR opened the address of the file like a visitor, and the request was noticed.', 'alastor' ) ),
			0 === $got['status']   => self::step( false, $label, __( 'This site could not open its own address, so this part is not tested.', 'alastor' ) . ' ' . $got['error'] ),
			200 === $got['status'] => self::step( false, $label, __( 'The server hands out the file without asking WordPress, so opening it is not noticed. That is usual with nginx. Changes and deletion are still noticed.', 'alastor' ) ),
			/* translators: %d: HTTP status. */
			default                => self::step( false, $label, sprintf( __( 'The server answered with status %d before WordPress was asked. The file is closed to visitors, so opening it is not noticed.', 'alastor' ), $got['status'] ) ),
		};
		return $steps;
	}

	private static function setting(): array {
		global $wpdb;
		$s     = Decoys::state( 'setting' );
		$value = (string) Decoys::raw( $s['name'] );
		$write = static fn( string $v ) => $wpdb->update( $wpdb->options, [ 'option_value' => $v ], [ 'option_name' => $s['name'] ] );
		Decoys::hold( true );
		try {
			$wrote = 1 === $write( 'test' );
			$how   = Decoys::look( 'setting' )['how'];
		} finally {
			$write( $value );
			Decoys::hold( false );
		}
		$ok    = $wrote && 'setting_changed' === $how && '' === Decoys::look( 'setting' )['how'];
		$steps = [ self::step( $ok, __( 'Change the setting in the database', 'alastor' ), $ok ? __( 'ALASTOR changed the value past WordPress, saw the change, and put the value back.', 'alastor' ) : __( 'The value was changed and ALASTOR did not see it, or could not write to the database.', 'alastor' ) ) ];
		$label   = __( 'Send the value to this site', 'alastor' );
		$got     = self::ask( 'setting', home_url( '/' ), [ 'key' => $value ] );
		$steps[] = match ( true ) {
			$got['seen']         => self::step( true, $label, __( 'ALASTOR sent the value like a stranger would, and the request was noticed.', 'alastor' ) ),
			0 === $got['status'] => self::step( false, $label, __( 'This site could not open its own address, so this part is not tested.', 'alastor' ) . ' ' . $got['error'] ),
			/* translators: %d: HTTP status. */
			default              => self::step( false, $label, sprintf( __( 'The site answered with status %d and the value was not noticed. A cache or another firewall may answer before WordPress.', 'alastor' ), $got['status'] ) ),
		};
		return $steps;
	}

	/** Opens an address of this site with a signed mark that only this server can make. */
	private static function ask( string $wire, string $url, ?array $body = null ): array {
		$mark = time() . ':' . bin2hex( random_bytes( 8 ) );
		$a    = wp_remote_request( $url, [
			'method'              => null === $body ? 'GET' : 'POST',
			'body'                => $body,
			'timeout'             => 12,
			'redirection'         => 0,
			'sslverify'           => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- A name of WordPress itself, used the way WordPress does.
			'headers'             => [ self::HEADER => $mark . ':' . Crypto::hmac( $wire . $mark, 'tripwire-test' ) ],
			'limit_response_size' => 4096,
			'cookies'             => [],
		] );
		$key  = 'alastor_tw_' . md5( $wire . $mark );
		wp_cache_delete( '_transient_' . $key, 'options' );
		wp_cache_delete( 'notoptions', 'options' );
		$seen = (bool) get_transient( $key );
		delete_transient( $key );
		return [ 'seen' => $seen, 'status' => is_wp_error( $a ) ? 0 : (int) wp_remote_retrieve_response_code( $a ), 'error' => is_wp_error( $a ) ? $a->get_error_message() : '' ];
	}

	/** In the asked request: true when it is a test of this server, which then only leaves a note. */
	public static function noticed( string $wire ): bool {
		$p = explode( ':', (string) ( $_SERVER['HTTP_X_ALASTOR_TRIPWIRE'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		if ( 3 !== count( $p ) || ! ctype_digit( $p[0] ) || abs( time() - (int) $p[0] ) > 120 || ! hash_equals( Crypto::hmac( $wire . $p[0] . ':' . $p[1], 'tripwire-test' ), $p[2] ) ) {
			return false;
		}
		set_transient( 'alastor_tw_' . md5( $wire . $p[0] . ':' . $p[1] ), 1, 2 * MINUTE_IN_SECONDS );
		return true;
	}
}
