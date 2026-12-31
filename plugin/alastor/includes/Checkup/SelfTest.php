<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Checkup;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Ip;
use Alastor\Core\Notifier;
use Alastor\Core\Plugin;
use Alastor\Core\Recovery;
use Alastor\Core\Rules;
use Alastor\Core\Settings;
use Alastor\Firewall\Config;
use Alastor\Firewall\Lists;
use Alastor\Hardening\Probe;
use Alastor\Login\Guard as LoginGuard;
use Alastor\Login\Store as Login;

defined( 'ABSPATH' ) || exit;

/**
 * Harmless tests of the protection. The site sends requests to itself and removes what they leave behind.
 * No request switches a protection off or makes an address trusted. Whoever copies one gains nothing here.
 */
final class SelfTest {

	private const RESULTS = 'alastor_checkup_tests';

	public static function all(): array {
		return [
			'firewall' => [ __( 'Firewall recognises an attack pattern', 'alastor' ), __( 'Sends one request with a harmless text that looks like an attack.', 'alastor' ) ],
			'login'    => [ __( 'Login limit counts wrong passwords', 'alastor' ), __( 'Tries one sign-in with an invented name.', 'alastor' ) ],
			'decoy'    => [ __( 'Decoy addresses answer', 'alastor' ), __( 'Opens an address that only attackers look for.', 'alastor' ) ],
			'uploads'  => [ __( 'Uploads folder does not run PHP', 'alastor' ), __( 'Puts a file there that only prints a random word, opens it and deletes it at once.', 'alastor' ) ],
			'headers'  => [ __( 'Security headers are sent', 'alastor' ), __( 'Opens the home page like a visitor.', 'alastor' ) ],
			'email'    => [ __( 'Alert email leaves this site', 'alastor' ), __( 'Sends one test message to your alert addresses.', 'alastor' ) ],
			'backup'   => [ __( 'Backup can be read back', 'alastor' ), __( 'Reads the newest backup on this server and compares its hashes.', 'alastor' ) ],
			'recovery' => [ __( 'Recovery link opens', 'alastor' ), __( 'Creates a link, opens its page without using it, and deletes it.', 'alastor' ) ],
		];
	}

	/** Addresses under which this server may see its own requests. */
	private static function addresses(): array {
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$list = [ (string) ( $_SERVER['SERVER_ADDR'] ?? '' ), '127.0.0.1', '::1', '' === $host ? '' : (string) gethostbyname( $host ) ]; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
		return array_values( array_unique( array_filter( array_map( [ Ip::class, 'normalize' ], $list ) ) ) );
	}

	/** The firewall lets everything from an address on the allowlist through, so nothing can be tested then. */
	private static function allowed(): bool {
		return (bool) array_filter( self::addresses(), static fn( $ip ) => 'allow' === Lists::find( $ip ) );
	}

	public static function run( string $id ): array|\WP_Error {
		if ( ! isset( self::all()[ $id ] ) ) {
			return new \WP_Error( 'alastor_not_found', __( 'This test does not exist.', 'alastor' ), [ 'status' => 404 ] );
		}
		try {
			[ $state, $text ] = Plugin::disabled() && 'email' !== $id ? [ 'untested', __( 'ALASTOR_DISABLE is set, so all protection is off.', 'alastor' ) ] : self::$id();
		} catch ( \Throwable $e ) {
			[ $state, $text ] = [ 'untested', \Alastor\Core\Redact::paths( $e->getMessage() ) ];
		}
		$row        = [ 'state' => $state, 'text' => $text, 'at' => time() ];
		$all        = (array) get_option( self::RESULTS, [] );
		$all[ $id ] = $row;
		update_option( self::RESULTS, $all, false );
		Audit::log( 'checkup.self_test', $id, 'works' === $state ? 'success' : ( 'fails' === $state ? 'failed' : 'info' ), [ 'result' => $text ] );
		return self::shown( $id, $row );
	}

	public static function results(): array {
		$all = (array) get_option( self::RESULTS, [] );
		return array_map( static fn( $id ) => self::shown( $id, $all[ $id ] ?? null ), array_keys( self::all() ) );
	}

	private static function shown( string $id, ?array $row ): array {
		[ $title, $how ] = self::all()[ $id ];
		return [ 'id' => $id, 'title' => $title, 'how' => $how, 'state' => $row['state'] ?? 'never', 'text' => $row['text'] ?? '', 'at' => $row['at'] ?? null ];
	}

	private static function unreachable( string $error ): array {
		/* translators: %s: error text. */
		return [ 'untested', sprintf( __( 'The site could not open its own address. %s', 'alastor' ), $error ) ];
	}

	private static function on_allowlist(): array {
		return [ 'untested', __( 'The address of this server is on the allowlist of the firewall, which lets all its requests through. So nothing could be tested.', 'alastor' ) ];
	}

	/** @return array{0:string,1:string} */
	private static function firewall(): array {
		if ( ! Plugin::module( 'firewall' ) || ! class_exists( Probe::class ) ) {
			return [ 'untested', __( 'The firewall did not start.', 'alastor' ) ];
		}
		if ( Plugin::firewall_disabled() || 'off' === Config::mode() ) {
			return [ 'fails', __( 'The firewall is off.', 'alastor' ) ];
		}
		global $wpdb;
		$t     = Db::table( 'fw_events' );
		$token = 'alastor-selftest-' . bin2hex( random_bytes( 6 ) );
		$a     = Probe::get( home_url( "/$token.txt?file=" . rawurlencode( '../../../../etc/passwd' ) ), [ 'max' => 4096 ] );
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT id, rule_id FROM $t WHERE created_at > %d AND path LIKE %s", time() - 120, '%' . $token . '%' ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$wpdb->query( $wpdb->prepare( "DELETE FROM $t WHERE created_at > %d AND path LIKE %s", time() - 120, '%' . $token . '%' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( $row && in_array( $row['rule_id'], [ 'AL-FW-BAN', 'AL-FW-LIST' ], true ) ) {
			return [ 'untested', __( 'The address of this server is banned or on your block list, so the request was refused before the rules were asked. Look under Firewall.', 'alastor' ) ];
		}
		if ( $row ) {
			return [ 'works', 'block' === Config::mode()
				/* translators: %s: rule number. */
				? sprintf( __( 'The request was recognised by rule %s. For this test it was only recorded; the same request from a stranger is refused.', 'alastor' ), $row['rule_id'] )
				/* translators: %s: rule number. */
				: sprintf( __( 'The request was recognised by rule %s. The firewall only records at the moment and refuses nothing.', 'alastor' ), $row['rule_id'] ) ];
		}
		if ( ! $a['status'] ) {
			return self::unreachable( $a['error'] );
		}
		if ( self::allowed() ) {
			return self::on_allowlist();
		}
		/* translators: %d: HTTP status. */
		return in_array( $a['status'], [ 403, 406 ], true ) ? [ 'untested', sprintf( __( 'Something in front of WordPress refused the request (status %d), so it never reached ALASTOR.', 'alastor' ), $a['status'] ) ] : [ 'fails', sprintf( __( 'The request was answered with status %d and the firewall recorded nothing. It may never have reached WordPress.', 'alastor' ), $a['status'] ) ];
	}

	private static function login(): array {
		if ( ! Plugin::module( 'login' ) || ! class_exists( Probe::class ) ) {
			return [ 'untested', __( 'The login protection did not start.', 'alastor' ) ];
		}
		if ( ! Settings::get( 'login.limit' ) ) {
			return [ 'fails', __( 'The login limit is off.', 'alastor' ) ];
		}
		global $wpdb;
		$locks = Db::table( 'login_locks' );
		$log   = Db::table( 'login_log' );
		$name  = 'alastor-selftest-' . bin2hex( random_bytes( 8 ) );
		$from  = time();
		$url   = wp_login_url();
		if ( ! Probe::own( $url ) ) {
			return [ 'untested', __( 'The login page has another address than this site.', 'alastor' ) ];
		}
		// One more wrong password must not lock the address of this server.
		foreach ( self::addresses() as $ip ) {
			$has = Login::row( 'ip', Login::ip_subject( $ip ) );
			if ( LoginGuard::blocked( $ip ) || ( $has && $has['fails'] + 1 >= (int) Settings::get( 'login.ip_fails' ) ) ) {
				/* translators: %s: IP address. */
				return [ 'untested', sprintf( __( 'Wrong sign-ins from the address of this server (%s) were counted recently, so one more could lock it. Try again later.', 'alastor' ), $ip ) ];
			}
		}
		$a         = wp_remote_post( $url, [ 'timeout' => 15, 'redirection' => 0, 'sslverify' => apply_filters( 'https_local_ssl_verify', false ), 'user-agent' => $name, 'body' => [ 'log' => $name, 'pwd' => bin2hex( random_bytes( 12 ) ), 'wp-submit' => 'Log In' ] ] ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- A name of WordPress itself, used the way WordPress does.
		[ $subject ] = Login::user_subject( $name );
		$row       = Login::row( 'user', $subject );
		$entry     = $wpdb->get_row( $wpdb->prepare( "SELECT ip, reason FROM $log WHERE created_at >= %d AND agent = %s", $from, $name ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		// Only this one attempt is taken back; attempts of others in the same second stay counted.
		Login::clear( 'user', $subject );
		$wpdb->delete( $log, [ 'agent' => $name ] );
		if ( $row && $entry && '' !== $entry['ip'] ) {
			self::take_back( $locks, Login::ip_subject( $entry['ip'] ), $from );
		}
		if ( $row && $row['fails'] >= 1 ) {
			/* translators: 1: number of attempts for an address, 2: number of attempts for an account. */
			return [ 'works', sprintf( __( 'The wrong sign-in was counted. The limit is %1$d for one address and %2$d for one account. The test entry was removed again.', 'alastor' ), (int) Settings::get( 'login.ip_fails' ), (int) Settings::get( 'login.user_fails' ) ) ];
		}
		if ( is_wp_error( $a ) ) {
			return self::unreachable( $a->get_error_message() );
		}
		if ( $entry && str_starts_with( $entry['reason'], 'alastor_' ) ) {
			return [ 'untested', __( 'The sign-in was refused before the password was looked at, for example by the CAPTCHA or a waiting time. So the counter could not be tested.', 'alastor' ) ];
		}
		/* translators: %d: HTTP status. */
		return 200 === wp_remote_retrieve_response_code( $a ) ? [ 'fails', __( 'The login page answered, but the wrong sign-in was not counted.', 'alastor' ) ] : [ 'untested', sprintf( __( 'The login page answered with status %d.', 'alastor' ), (int) wp_remote_retrieve_response_code( $a ) ) ];
	}

	/** Takes one counted attempt of an address back, and a lock that this attempt caused. */
	private static function take_back( string $table, string $subject, int $from ): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( "UPDATE $table SET fails = %d, times = GREATEST(times, 1) - 1, locked_until = 0 WHERE kind = 'ip' AND subject = %s AND fails = 0 AND since >= %d AND locked_until > %d", max( 0, (int) Settings::get( 'login.ip_fails' ) ), $subject, $from, $from ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$wpdb->query( $wpdb->prepare( "UPDATE $table SET fails = fails - 1, wait_until = 0 WHERE kind = 'ip' AND subject = %s AND fails > 0", $subject ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$wpdb->query( $wpdb->prepare( "DELETE FROM $table WHERE kind = 'ip' AND subject = %s AND fails = 0 AND times = 0 AND locked_until = 0", $subject ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	private static function decoy(): array {
		if ( ! Plugin::module( 'firewall' ) || ! class_exists( Probe::class ) ) {
			return [ 'untested', __( 'The firewall did not start.', 'alastor' ) ];
		}
		if ( Plugin::firewall_disabled() || 'off' === Config::mode() || ! Config::get( 'decoys' ) ) {
			return [ 'fails', __( 'Decoy addresses are off.', 'alastor' ) ];
		}
		$path = (string) ( Rules::data( 'firewall/lists' )['decoys'][0] ?? '' );
		if ( '' === $path ) {
			return [ 'untested', __( 'The list of decoy addresses could not be read.', 'alastor' ) ];
		}
		global $wpdb;
		$t     = Db::table( 'fw_events' );
		$count = static fn(): array => array_map( 'intval', array_column( (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, hits FROM $t WHERE rule_id = 'AL-FW-DECOY' AND last_at > %d", time() - HOUR_IN_SECONDS ), ARRAY_A ), 'hits', 'id' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$old   = $count();
		$a     = Probe::get( home_url( '/' . ltrim( $path, '/' ) ), [ 'max' => 4096, 'agent' => 'alastor-selftest' ] );
		$seen  = false;
		foreach ( $count() as $id => $hits ) {
			if ( ! isset( $old[ $id ] ) ) {
				$seen = 1 === $wpdb->query( $wpdb->prepare( "DELETE FROM $t WHERE id = %d AND agent = 'alastor-selftest'", $id ) ) || $seen; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			} elseif ( $hits > $old[ $id ] ) {
				$seen = true;
				$wpdb->update( $t, [ 'hits' => $old[ $id ] ], [ 'id' => $id ] );
			}
		}
		if ( $seen ) {
			return [ 'works', 'block' === Config::mode() && Config::get( 'bans' ) ? __( 'The visit was noticed. A stranger who opens this address is banned; this site was not.', 'alastor' ) : __( 'The visit was noticed and would be recorded. Bans are off or the firewall only records.', 'alastor' ) ];
		}
		if ( $a['status'] && self::allowed() ) {
			return self::on_allowlist();
		}
		/* translators: 1: address, 2: HTTP status. */
		return $a['status'] ? [ 'fails', sprintf( __( '%1$s answered with status %2$d and nothing was noticed. The server may answer it without WordPress.', 'alastor' ), $path, $a['status'] ) ] : self::unreachable( $a['error'] );
	}

	private static function uploads(): array {
		$up = wp_upload_dir( null, false );
		if ( ! empty( $up['error'] ) || ! class_exists( Probe::class ) || ! wp_is_writable( $up['basedir'] ) ) {
			return [ 'untested', __( 'The uploads folder is not writable, or the hardening part did not start.', 'alastor' ) ];
		}
		self::sweep( $up['basedir'] );
		$word = 'alastor' . bin2hex( random_bytes( 8 ) );
		$name = 'alastor-test-' . bin2hex( random_bytes( 8 ) ) . '.php';
		$file = $up['basedir'] . '/' . $name;
		$url  = set_url_scheme( $up['baseurl'], wp_parse_url( home_url(), PHP_URL_SCHEME ) ) . '/' . $name;
		if ( ! Probe::own( $url ) ) {
			return [ 'untested', __( 'Uploads are served from another address, which this test does not touch.', 'alastor' ) ];
		}
		register_shutdown_function( static fn() => is_file( $file ) && unlink( $file ) ); // Also when PHP stops in between.
		try {
			if ( false === file_put_contents( $file, "<?php echo '$word';" ) ) {
				return [ 'untested', __( 'The test file could not be written.', 'alastor' ) ];
			}
			$a = Probe::get( $url, [ 'max' => 4096 ] );
		} finally {
			$left = is_file( $file ) && ! unlink( $file );
		}
		$note = $left ? ' ' . sprintf( /* translators: %s: file name. */ __( 'The test file %s could not be deleted. It only prints a word; delete it by hand.', 'alastor' ), $name ) : '';
		if ( ! $a['status'] ) {
			return [ 'untested', self::unreachable( $a['error'] )[1] . $note ];
		}
		if ( trim( $a['body'] ) === $word ) {
			return [ 'fails', __( 'The server ran a PHP file in the uploads folder. Close this under Hardening.', 'alastor' ) . $note ];
		}
		if ( str_contains( $a['body'], $word ) ) {
			return [ 'works', __( 'The server showed the file as text and did not run it.', 'alastor' ) . $note ];
		}
		/* translators: %d: HTTP status. */
		return in_array( $a['status'], [ 401, 403, 404, 405, 406, 410 ], true ) ? [ 'works', sprintf( __( 'The server refused to open the file (status %d).', 'alastor' ), $a['status'] ) . $note ] : [ 'untested', sprintf( __( 'The server gave an unclear answer (status %d).', 'alastor' ), $a['status'] ) . $note ];
	}

	/** Deletes test files of a run that the server killed. Only files with exactly the content that this test writes. */
	private static function sweep( string $dir ): void {
		foreach ( glob( addcslashes( $dir, '[]*?{}' ) . '/alastor-test-*.php' ) ?: [] as $f ) {
			if ( ! is_link( $f ) && filesize( $f ) < 64 && filemtime( $f ) < time() - 300 && preg_match( '/^<\?php echo \'alastor[a-f0-9]{16}\';$/D', (string) file_get_contents( $f ) ) ) {
				unlink( $f );
			}
		}
	}

	private static function headers(): array {
		if ( ! class_exists( Probe::class ) ) {
			return [ 'untested', __( 'The hardening part did not start.', 'alastor' ) ];
		}
		$a = Probe::get( add_query_arg( 'alastor_check', wp_rand(), home_url( '/' ) ), [ 'max' => 2048 ] );
		if ( ! $a['status'] ) {
			return self::unreachable( $a['error'] );
		}
		if ( $a['status'] >= 400 ) {
			/* translators: %d: HTTP status. */
			return [ 'untested', sprintf( __( 'The home page answered with status %d.', 'alastor' ), $a['status'] ) ];
		}
		$none = self::headers_missing( $a['headers'] );
		/* translators: %s: names of headers. */
		return $none ? [ 'fails', sprintf( __( 'Missing: %s. Turn them on under Hardening.', 'alastor' ), implode( ', ', $none ) ) ] : [ 'works', __( 'X-Content-Type-Options, protection against framing and Referrer-Policy are sent.', 'alastor' ) ];
	}

	/** Names of the headers that are not sent. */
	public static function headers_missing( array $h ): array {
		$csp = $h['content-security-policy'] ?? '';
		return array_keys( array_filter( [
			'X-Content-Type-Options' => ! str_contains( strtolower( $h['x-content-type-options'] ?? '' ), 'nosniff' ),
			'X-Frame-Options'        => empty( $h['x-frame-options'] ) && ! str_contains( $csp, 'frame-ancestors' ),
			'Referrer-Policy'        => empty( $h['referrer-policy'] ),
		] ) );
	}

	private static function email(): array {
		if ( ! in_array( 'email', array_column( Notifier::channels(), 'id' ), true ) ) {
			return [ 'untested', __( 'The email channel does not exist.', 'alastor' ) ];
		}
		$r  = Notifier::test( 'email' );
		$to = count( Notifier::recipients() );
		if ( is_wp_error( $r ) || true !== $r ) {
			return [ 'fails', is_wp_error( $r ) ? $r->get_error_message() : __( 'The mail system did not accept the message.', 'alastor' ) ];
		}
		/* translators: %d: number of addresses. */
		$text = sprintf( _n( 'The mail system accepted a message for %d address. Look whether it arrives; ALASTOR cannot see that.', 'The mail system accepted a message for %d addresses. Look whether it arrives; ALASTOR cannot see that.', $to, 'alastor' ), $to );
		return [ 'works', Settings::get( 'notifications.enabled' ) ? $text : $text . ' ' . __( 'Alerts are switched off at the moment.', 'alastor' ) ];
	}

	private static function backup(): array {
		$b = Stages::newest_backup();
		if ( ! $b ) {
			return [ 'untested', __( 'There is no finished backup on this server that ALASTOR can open.', 'alastor' ) ];
		}
		$reader = \Alastor\Backup\Reader::of( $b );
		unset( $reader ); // Opening it proves that the list of contents can be read.
		$dir   = \Alastor\Backup\Store::dir( $b['uid'] );
		$parts = (array) ( $b['meta']['parts'] ?? [] );
		$end   = microtime( true ) + 15;
		$n     = 0;
		foreach ( $parts as $p ) {
			$file = $dir . '/' . basename( (string) $p['file'] );
			if ( ! is_file( $file ) ) {
				/* translators: %s: file name. */
				return [ 'fails', sprintf( __( 'A part of the backup is missing: %s', 'alastor' ), basename( $file ) ) ];
			}
			$h  = hash_init( 'sha256' );
			$in = fopen( $file, 'rb' );
			while ( $in && ! feof( $in ) && microtime( true ) < $end ) {
				hash_update( $h, (string) fread( $in, 1048576 ) );
			}
			$whole = $in && feof( $in );
			$in && fclose( $in );
			if ( ! $whole ) {
				break;
			}
			if ( ! hash_equals( (string) $p['sha256'], hash_final( $h ) ) ) {
				/* translators: %s: file name. */
				return [ 'fails', sprintf( __( 'A part of the backup was changed or damaged: %s', 'alastor' ), basename( $file ) ) ];
			}
			++$n;
		}
		$age = human_time_diff( $b['created_at'] );
		if ( ! $parts || $n < count( $parts ) ) {
			/* translators: 1: number of parts read, 2: number of all parts. */
			return [ 'untested', sprintf( __( '%1$d of %2$d parts were read and match. There was no time for the rest; use "Verify" under Backups.', 'alastor' ), $n, count( $parts ) ) ];
		}
		/* translators: 1: number of parts, 2: time span. */
		return [ 'works', sprintf( _n( '%1$d part of the backup from %2$s ago was read back and its hash matches.', 'All %1$d parts of the backup from %2$s ago were read back and their hashes match.', $n, 'alastor' ), $n, $age ) ];
	}

	private static function recovery(): array {
		if ( ! class_exists( Probe::class ) ) {
			return [ 'untested', __( 'The hardening part did not start.', 'alastor' ) ];
		}
		global $wpdb;
		$user = get_current_user_id() ?: (int) ( get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] )[0] ?? 0 );
		$like = $wpdb->esc_like( 'alastor_recovery_' ) . '%';
		$old  = (array) $wpdb->get_results( $wpdb->prepare( "SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name LIKE %s", $like ), ARRAY_A );
		$link = Recovery::create_link( $user );
		// A new link pushes out the oldest one. Only that one comes back; a link that its owner uses meanwhile stays used.
		$out  = array_filter( $old, static fn( $o ) => ! $wpdb->get_var( $wpdb->prepare( "SELECT 1 FROM {$wpdb->options} WHERE option_name = %s", $o['option_name'] ) ) );
		wp_parse_str( (string) wp_parse_url( $link, PHP_URL_QUERY ), $q );
		$mine = 'alastor_recovery_' . substr( hash( 'sha256', (string) ( $q['alastor_key'] ?? '' ) ), 0, 40 );
		register_shutdown_function( static fn() => delete_option( $mine ) ); // Also when PHP stops in between.
		try {
			$a = Probe::get( $link, [ 'max' => 65536 ] );
		} finally {
			delete_option( $mine );
			foreach ( $out as $o ) {
				add_option( $o['option_name'], maybe_unserialize( $o['option_value'] ), '', false );
			}
		}
		if ( ! $a['status'] ) {
			return self::unreachable( $a['error'] );
		}
		return 200 === $a['status'] && str_contains( $a['body'], '<button' ) && preg_match( '~<form[^>]+method=["\']?post~i', $a['body'] )
			? [ 'works', __( 'The page of a new link opened. The link was not used and is deleted again. Whether the email with a link arrives depends on the email test.', 'alastor' ) ]
			/* translators: %d: HTTP status. */
			: [ 'fails', sprintf( __( 'The page of a new link did not open as expected (status %d). Keep access to wp-config.php, where ALASTOR_DISABLE switches ALASTOR off.', 'alastor' ), $a['status'] ) ];
	}
}
