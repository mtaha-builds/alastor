<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

use Alastor\Core\{Db, Settings};

/**
 * Users, settings, requests over HTTP and the mail those requests send, for tests of the login. Requests get an
 * address from the documentation range. Mail is caught by a small file in mu-plugins that is removed afterwards.
 */
trait SignsIn {

	private static string $pass    = 'correct horse 42 battery';
	private static mixed $before   = null;
	private static array $made     = [];
	private static array $want     = [];
	private static int $next       = 10;
	private static string $catcher = '';
	private static string $box     = '';
	private string $ip             = '';
	private array $jar             = [];

	private static function open_lab(): void {
		self::$before  = get_option( Settings::OPTION, null );
		self::$box     = str_replace( '\\', '/', get_temp_dir() ) . 'alastor-test-mail-' . bin2hex( random_bytes( 6 ) );
		self::$catcher = WPMU_PLUGIN_DIR . '/alastor-test-mail.php';
		wp_mkdir_p( WPMU_PLUGIN_DIR );
		file_put_contents( self::$catcher, '<?php add_filter( "pre_wp_mail", static function ( $done, $mail ) { $box = ' . var_export( self::$box, true ) . '; if ( is_file( $box . "-fail" ) ) { return false; } file_put_contents( $box, wp_json_encode( [ $mail["to"], $mail["subject"], $mail["message"] ] ) . "\n", FILE_APPEND | LOCK_EX ); return true; }, 99, 2 );' );
		self::section( 'general', [ 'trusted_proxies' => [ '127.0.0.1', '::1' ], 'proxy_header' => 'X-Forwarded-For' ] );
	}

	private static function close_lab(): void {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/user.php';
		foreach ( self::$made as $id ) {
			wp_delete_user( $id );
		}
		foreach ( [ self::$catcher, self::$box, self::$box . '-fail' ] as $file ) {
			is_file( $file ) && unlink( $file );
		}
		null === self::$before ? delete_option( Settings::OPTION ) : update_option( Settings::OPTION, self::$before, true );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'login_log' ) . " WHERE ip LIKE '203.0.113.%' OR name LIKE 'alp%'" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'login_locks' ) . " WHERE subject LIKE '203.0.113.%' OR kind IN ('mail','ecode','try')" );
		$wpdb->query( 'DELETE FROM ' . Db::table( 'events' ) . " WHERE ip LIKE '203.0.113.%' OR object LIKE 'alp%'" );
	}

	/** Writes a section without the checks and hooks of a normal save. */
	private static function section( string $id, array $values ): void {
		self::$want[ $id ] = $values;
		wp_cache_delete( 'alloptions', 'options' );
		$all        = (array) get_option( Settings::OPTION, [] );
		$all[ $id ] = $values;
		update_option( Settings::OPTION, $all, true );
	}

	private function new_visitor(): void {
		$this->ip  = '203.0.113.' . self::$next++;
		$this->jar = [];
	}

	private function user( string $role = 'editor' ): WP_User {
		$name = 'alp' . strtolower( wp_generate_password( 8, false ) );
		$id   = wp_insert_user( [ 'user_login' => $name, 'user_pass' => self::$pass, 'user_email' => $name . '@example.test', 'role' => $role ] );
		$this->assertIsInt( $id );
		self::$made[] = $id;
		return get_userdata( $id );
	}

	/** @return array{0:int,1:string,2:string} Status, body, Location. */
	private function http( string $path, ?array $post = null, array $headers = [] ): array {
		$answer = wp_remote_request( str_starts_with( $path, 'http' ) ? $path : site_url( $path ), [
			'method'      => null === $post ? 'GET' : 'POST',
			'body'        => $post,
			'redirection' => 0,
			'timeout'     => 30,
			'user-agent'  => 'Mozilla/5.0 (Windows NT 10.0) Firefox/130.0',
			'headers'     => $headers + [ 'X-Forwarded-For' => $this->ip, 'Cookie' => implode( '; ', array_map( static fn( $k, $v ) => "$k=$v", array_keys( $this->jar ), $this->jar ) ) ],
		] );
		$this->assertFalse( is_wp_error( $answer ), is_wp_error( $answer ) ? $answer->get_error_message() : '' );
		foreach ( wp_remote_retrieve_cookies( $answer ) as $c ) {
			if ( null !== $c->expires && $c->expires < time() ) {
				unset( $this->jar[ $c->name ] );
			} else {
				$this->jar[ $c->name ] = rawurlencode( $c->value );
			}
		}
		return [ (int) wp_remote_retrieve_response_code( $answer ), (string) wp_remote_retrieve_body( $answer ), (string) wp_remote_retrieve_header( $answer, 'location' ) ];
	}

	private function login( string $name, ?string $pass = null ): array {
		$this->jar[ TEST_COOKIE ] = 'WP+Cookie+check';
		return $this->http( 'wp-login.php', [ 'log' => $name, 'pwd' => $pass ?? self::$pass, 'testcookie' => 1 ] );
	}

	private function signed_in(): bool {
		return (bool) preg_grep( '/^wordpress_logged_in_/', array_keys( $this->jar ) );
	}

	/** Messages to an address since the last call. @return array<int,array{0:string,1:string,2:string}> */
	private function mail( string $to ): array {
		$all = is_file( self::$box ) ? array_map( static fn( $l ) => json_decode( $l, true ), file( self::$box, FILE_IGNORE_NEW_LINES ) ) : [];
		is_file( self::$box ) && unlink( self::$box );
		return array_values( array_filter( $all, static fn( $m ) => in_array( $to, (array) $m[0], true ) ) );
	}

	private function fresh( int $id ): void {
		clean_user_cache( $id );
		wp_cache_delete( $id, 'user_meta' );
	}

	private function call( string $method, string $path, array $args = [] ): WP_REST_Response {
		$q = new WP_REST_Request( $method, '/alastor/v1' . $path );
		$q->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
		foreach ( $args as $k => $v ) {
			$q->set_param( $k, $v );
		}
		return rest_get_server()->dispatch( $q );
	}

	private static function admin(): int {
		return (int) get_users( [ 'role' => 'administrator', 'number' => 1, 'orderby' => 'ID', 'fields' => 'ID' ] )[0];
	}
}
