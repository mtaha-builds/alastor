<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\LogExport;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Backup\S3;
use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Http;
use Alastor\Core\Ip;
use Alastor\Core\Plugin;
use Alastor\Notifications\Channels;

defined( 'ABSPATH' ) || exit;

/**
 * Empties the queue, in order, one place after the other. It works after the
 * visitor has the page (PHP-FPM and LiteSpeed) or in WP-Cron, never before.
 */
final class Sender {

	public const SOON  = 'alastor_logexport_send';
	public const WAITS = [ 60, 120, 300, 900, 1800, 3600, 10800, 21600 ]; // Seconds after the first, second, ... failure in a row.

	private const BATCH = [ 'slack' => 10, 'discord' => 10, 'teams' => 10, 'email' => 1, 'storage' => 500 ];
	private const CHAT  = [ 'slack', 'discord', 'teams' ];
	private const TRIES = 3; // A single entry that a place calls wrong this often is set aside.
	private const WRONG = [ 400, 413, 422 ];
	private const BLOCK = [ 403, 406, 500, 501 ]; // Also what a filter or a crash at the place answers to one bad text.

	private static bool $due = false;

	public static function hooks(): void {
		add_action( 'alastor_event', static function (): void {
			if ( ! self::$due && Targets::any() ) {
				self::$due = true;
				add_action( 'shutdown', [ self::class, 'after_request' ], 1100 ); // The seal is written at 1000.
			}
		} );
		add_action( self::SOON, static fn() => Plugin::guard( 'log export', static fn() => self::run( 20 ), null ) );
	}

	/** @internal */
	public static function after_request(): void {
		self::$due = false;
		if ( wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			Plugin::guard( 'log export', static fn() => self::run( 15 ), null );
			return;
		}
		$finish = function_exists( 'fastcgi_finish_request' ) ? 'fastcgi_finish_request' : ( function_exists( 'litespeed_finish_request' ) ? 'litespeed_finish_request' : '' );
		if ( '' !== $finish ) {
			$finish();
			Plugin::guard( 'log export', static fn() => self::run( 8 ), null );
			return;
		}
		// This server cannot answer first and work later, so WP-Cron does it.
		if ( ! wp_next_scheduled( self::SOON ) ) {
			wp_schedule_single_event( time(), self::SOON );
		}
		if ( 'GET' !== ( $_SERVER['REQUEST_METHOD'] ?? 'GET' ) && ! ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			spawn_cron();
		}
	}

	/**
	 * Sends what is waiting.
	 *
	 * @param int  $only  One place, 0 for all.
	 * @param bool $force Do not wait for the end of a pause after a failure.
	 * @return array{busy:bool,sent:int,errors:array<int,string>}
	 */
	public static function run( float $seconds = 20, int $only = 0, bool $force = false ): array {
		$out = [ 'busy' => false, 'sent' => 0, 'errors' => [] ];
		$end = microtime( true ) + $seconds;
		if ( ! self::lock() ) {
			return [ 'busy' => true ] + $out;
		}
		try {
			Targets::allow_hosts();
			$all = Targets::all( true );
			// The one that waited longest is first, so a slow place cannot use up the time of the others for ever.
			usort( $all, static fn( $a, $b ) => max( $a['last_ok_at'], $a['last_error_at'] ) <=> max( $b['last_ok_at'], $b['last_error_at'] ) );
			foreach ( $all as $t ) {
				if ( $only && $only !== $t['id'] ) {
					continue;
				}
				do {
					$t = Queue::fill( Targets::get( $t['id'] ) ?? $t );
					if ( ! $force && $t['next_try'] > time() ) {
						break;
					}
					$result       = Plugin::guard( 'log export ' . $t['type'], static fn() => self::empty( $t, $end ), [ 0, __( 'ALASTOR stopped with an error. See Diagnostics.', 'alastor' ) ] );
					$out['sent'] += $result[0];
					if ( '' !== $result[1] ) {
						$out['errors'][ $t['id'] ] = $result[1];
					}
					// Entries may have been written meanwhile, and a long backlog is read in parts.
				} while ( $result[0] > 0 && '' === $result[1] && microtime( true ) < $end && ! in_array( $t['type'], self::CHAT, true ) );
				if ( microtime( true ) >= $end ) {
					break;
				}
			}
		} finally {
			self::unlock();
		}
		return $out;
	}

	/** @return array{0:int,1:string} Number sent, error text. */
	private static function empty( array $t, float $end ): array {
		$full  = self::BATCH[ $t['type'] ] ?? 100;
		$batch = $t['batch'] > 0 ? min( $t['batch'], $full ) : $full;
		$sent  = 0;
		$turn  = 0;
		$works = false; // A test entry just arrived although the real ones were turned away.
		$lost  = __( 'The database did not store what was sent. Open Diagnostics to see why.', 'alastor' );
		while ( $rows = Queue::next( $t['id'], $batch ) ) {
			if ( in_array( $t['type'], self::CHAT, true ) && $turn > 0 ) {
				if ( $turn >= 5 ) {
					break; // Chat services limit the number of messages in a minute.
				}
				usleep( 1100000 );
			}
			++$turn;
			$result = self::deliver( $t, $rows );
			if ( true === $result ) {
				$kept   = Queue::mark( $rows, 'sent' );
				$sent  += count( $rows );
				$batch  = min( $full, $batch * 2 );
				$broken = $t['fails'] >= 3;
				$t      = [ 'fails' => 0, 'sent_total' => $t['sent_total'] + count( $rows ) ] + $t;
				Targets::set( $t['id'], [ 'fails' => 0, 'next_try' => 0, 'batch' => $batch, 'last_ok_at' => time(), 'last_error' => '', 'sent_total' => $t['sent_total'] ] );
				if ( $broken ) {
					Audit::log( 'logexport.recovered', $t['name'], 'success', [ 'target' => $t['id'] ], 'notice' );
				}
				if ( ! $kept ) {
					return [ $sent, $lost ];
				}
			} else {
				$data = (array) $result->get_error_data();
				$code = (int) ( $data['http_status'] ?? 0 );
				$text = Db::text( $result->get_error_message(), 300 );
				if ( ! $works && $t['fails'] >= 2 && in_array( $code, self::BLOCK, true ) && 'email' !== $t['type'] ) {
					$works = true === self::test( $t );
				}
				if ( in_array( $code, self::WRONG, true ) || ( $works && in_array( $code, self::BLOCK, true ) ) ) {
					// The place dislikes the content. Find the one entry it does not take, so that the rest can go.
					if ( count( $rows ) > 1 ) {
						$batch = max( 1, intdiv( count( $rows ), 2 ) );
						Targets::set( $t['id'], [ 'batch' => $batch ] );
						if ( microtime( true ) < $end ) {
							continue;
						}
						return [ $sent, $text ];
					}
					if ( $works || (int) $rows[0]['tries'] + 1 >= self::TRIES ) {
						if ( ! Queue::mark( $rows, 'refused', $text ) ) {
							return [ $sent, $lost ];
						}
						if ( ! get_transient( 'alastor_log_refused_' . $t['id'] ) ) {
							set_transient( 'alastor_log_refused_' . $t['id'], 1, DAY_IN_SECONDS );
							Audit::log( 'logexport.refused', $t['name'], 'failed', [ 'target' => $t['id'], 'entry' => (int) $rows[0]['event_id'], 'error' => $text ], 'warning' );
						}
						if ( microtime( true ) >= $end ) {
							return [ $sent, '' ];
						}
						continue;
					}
				}
				Queue::mark( $rows, 'waiting', $text );
				$fails = $t['fails'] + 1;
				$wait  = self::WAITS[ min( $fails, count( self::WAITS ) ) - 1 ];
				$wait  = max( $wait, min( DAY_IN_SECONDS, (int) ( $data['retry_after'] ?? 0 ) ) );
				Targets::set( $t['id'], [ 'fails' => $fails, 'next_try' => time() + $wait, 'last_error' => $text, 'last_error_at' => time() ] );
				if ( 3 === $fails ) {
					Audit::log( 'logexport.failing', $t['name'], 'failed', [ 'target' => $t['id'], 'error' => $text ], 'critical' ); // Critical events are always mailed.
				}
				return [ $sent, $text ];
			}
			if ( microtime( true ) >= $end ) {
				break;
			}
		}
		return [ $sent, '' ];
	}

	/** One attempt for a few rows. */
	public static function deliver( array $t, array $rows ): bool|\WP_Error {
		if ( 'email' === $t['type'] ) {
			return self::mail( $t, Db::decode( $rows[0]['data'] ) ?? [] );
		}
		return self::send( $t, Queue::docs( $rows, $t['people'] ) );
	}

	/** Sends documents to one place. */
	public static function send( array $t, array $docs ): bool|\WP_Error {
		$secrets = Targets::secrets( $t );
		if ( null === $secrets ) {
			return new \WP_Error( 'alastor_not_set_up', __( 'The saved address or key can no longer be read, because the security keys in wp-config.php changed. Enter it again.', 'alastor' ), [ 'status' => 400 ] );
		}
		if ( 'syslog' === $t['type'] ) {
			return Tls::send( $t['config'], self::lines( $t, $docs ) );
		}
		if ( 'hub' === $t['type'] ) {
			$hub = Targets::hub();
			if ( ! $hub ) {
				return new \WP_Error( 'alastor_hub', __( 'This site is not connected to a hub site at the moment.', 'alastor' ), [ 'status' => 502 ] );
			}
			if ( $hub['id'] !== ( $t['config']['id'] ?? '' ) ) {
				return new \WP_Error( 'alastor_hub', __( 'This site is connected to another hub now, or was connected again. Open the settings of this copy and save them to allow the new connection.', 'alastor' ), [ 'status' => 409 ] );
			}
			$answer = ( $hub['send'] )( $docs );
			return true === $answer || is_wp_error( $answer ) ? $answer : new \WP_Error( 'alastor_hub', __( 'The hub site did not confirm the entries.', 'alastor' ), [ 'status' => 502 ] );
		}
		$r      = self::request( $t, $secrets, $docs );
		$opts   = [ 'headers' => $r['headers'], 'redirects' => 0, 'timeout' => 10, 'max_bytes' => 65536 ];
		$answer = 'PUT' === $r['method'] ? Http::call( 'PUT', $r['url'], $r['body'], $opts ) : Http::post( $r['url'], $r['body'], $opts );
		if ( is_wp_error( $answer ) ) {
			return self::explain( $t['type'], $answer );
		}
		if ( $answer['status'] >= 300 ) {
			/* translators: %d: HTTP status code. */
			return new \WP_Error( 'alastor_answer', sprintf( __( 'The place answered with status %d, which does not say that it took the entries.', 'alastor' ), $answer['status'] ), [ 'status' => 502, 'http_status' => $answer['status'] ] );
		}
		if ( 'site' === $t['type'] && ( $answer['json']['stored'] ?? null ) !== count( $docs ) ) {
			return new \WP_Error( 'alastor_site', __( 'The other site answered, but did not confirm every entry. Check that ALASTOR is active there.', 'alastor' ), [ 'status' => 502 ] );
		}
		return true;
	}

	/** @return array{method:string,url:string,headers:array,body:string} */
	public static function request( array $t, array $secrets, array $docs ): array {
		$c    = $t['config'];
		$json = [ 'Content-Type' => 'application/json; charset=utf-8' ];
		$sign = static function ( string $body, array $headers ) use ( $secrets ): array {
			$uid  = wp_generate_uuid4();
			$time = (string) time();
			return $headers + [ 'X-Alastor-Id' => $uid, 'X-Alastor-Timestamp' => $time, 'X-Alastor-Signature' => Targets::sign( (string) $secrets['secret'], $uid, $time, $body ) ];
		};
		switch ( $t['type'] ) {
			case 'site':
				$body = (string) wp_json_encode( [ 'version' => 1, 'count' => count( $docs ), 'data' => Inbox::pack( $docs ) ] );
				return [ 'method' => 'POST', 'url' => $c['url'], 'headers' => $sign( $body, $json ), 'body' => $body ];
			case 'webhook':
				$body    = self::body( $t, $docs );
				$headers = $sign( $body, [ 'Content-Type' => [ 'ndjson' => 'application/x-ndjson; charset=utf-8', 'cef' => 'text/plain; charset=utf-8' ][ $c['format'] ] ?? $json['Content-Type'] ] );
				if ( '' !== (string) ( $secrets['auth'] ?? '' ) ) {
					$headers['Authorization'] = $secrets['auth'];
				}
				return [ 'method' => 'POST', 'url' => $secrets['url'], 'headers' => $headers, 'body' => $body ];
			case 'storage':
				$body = self::body( $t, $docs );
				$ids  = array_filter( array_map( static fn( $d ) => $d['alastor']['entry']['id'] ?? 0, $docs ) );
				$key  = ( '' === $c['prefix'] ? '' : $c['prefix'] . '/' ) . gmdate( 'Y/m/d/His' ) . '-' . ( $ids ? min( $ids ) . '-' . max( $ids ) : 'note' ) . '-' . bin2hex( random_bytes( 4 ) ) . '.ndjson';
				$host = Targets::storage_host( $c );
				$uri  = ( $host === $c['endpoint'] ? '/' . $c['bucket'] : '' ) . '/' . implode( '/', array_map( 'rawurlencode', explode( '/', $key ) ) );
				// Buckets with write protection ask for a checksum of the content.
				$s = S3::sign( 'PUT', $host, $uri, [], [ 'content-md5' => base64_encode( md5( $body, true ) ), 'content-type' => 'application/x-ndjson' ], hash( 'sha256', $body ), gmdate( 'Ymd\THis\Z' ), $c['region'], $secrets['key'], $secrets['secret'] );
				unset( $s['headers']['host'] );
				return [ 'method' => 'PUT', 'url' => 'https://' . $host . $uri, 'headers' => $s['headers'], 'body' => $body ];
			default:
				$url = $secrets['url'];
				return [ 'method' => 'POST', 'url' => 'discord' === $t['type'] ? add_query_arg( 'wait', 'true', $url ) : $url, 'headers' => $json, 'body' => self::body( $t, $docs ) ];
		}
	}

	/** The text as it leaves the site. */
	public static function body( array $t, array $docs ): string {
		$format = $t['config']['format'] ?? '';
		return match ( $t['type'] ) {
			'syslog'  => implode( "\n", self::lines( $t, $docs ) ),
			'slack'   => (string) wp_json_encode( Channels::slack_body( Format::message( $docs ) ) ),
			'discord' => (string) wp_json_encode( Channels::discord_body( Format::message( $docs ) ) ),
			'teams'   => (string) wp_json_encode( Channels::teams_body( Format::message( $docs ) ) ),
			'webhook' => match ( $format ) {
				'cef'    => implode( "\n", array_map( [ Format::class, 'cef' ], $docs ) ) . "\n",
				'ndjson' => implode( "\n", array_map( [ Format::class, 'json' ], $docs ) ) . "\n",
				default  => Format::json( [ 'version' => 1, 'kind' => 'alastor.log', 'site' => home_url( '/' ), 'sent_at' => gmdate( 'c' ), 'count' => count( $docs ), 'events' => $docs ] ),
			},
			default   => implode( "\n", array_map( [ Format::class, 'json' ], $docs ) ) . "\n",
		};
	}

	/** @return string[] */
	private static function lines( array $t, array $docs ): array {
		return array_map( static fn( $d ) => Format::syslog( $d, $t['config']['format'] ), $docs );
	}

	private static function mail( array $t, array $seal ): bool|\WP_Error {
		if ( ! $seal ) {
			return new \WP_Error( 'alastor_mail', __( 'The seal of this day could not be read.', 'alastor' ), [ 'status' => 500, 'http_status' => 422 ] );
		}
		$mail   = Seal::mail( $seal, $t );
		$attach = $t['config']['attach'] ?? 'list';
		$files  = [];
		$tmp    = '';
		if ( 'none' !== $attach && $seal['entries'] ) {
			$tmp = (string) tempnam( get_temp_dir(), 'allog' );
			if ( '' === $tmp || false === file_put_contents( $tmp, Seal::file( $seal, $attach, $t['people'] ) ) ) { // phpcs:ignore
				return new \WP_Error( 'alastor_mail', __( 'The attachment could not be written to the temporary folder of this server.', 'alastor' ), [ 'status' => 502 ] );
			}
			$files = [ $mail['name'] => $tmp ];
		}
		$why   = '';
		$catch = static function ( \WP_Error $e ) use ( &$why ): void {
			$why = $e->get_error_message();
		};
		add_action( 'wp_mail_failed', $catch );
		try {
			$ok = wp_mail( Targets::recipients( $t ), $mail['subject'], $mail['text'], [ 'Content-Type: text/plain; charset=UTF-8' ], $files );
		} finally {
			remove_action( 'wp_mail_failed', $catch );
			if ( '' !== $tmp ) {
				unlink( $tmp );
			}
		}
		return $ok ? true : new \WP_Error( 'alastor_mail', $why ?: __( 'WordPress could not send the email. Check the mail setup of this server.', 'alastor' ), [ 'status' => 502 ] );
	}

	/**
	 * Tells a place that its copy ends, past the queue. An intruder may turn it off, so the owner should
	 * see at the other place that it was no accident, and which account did it. An unreachable place does
	 * not stop the owner, but he is told.
	 *
	 * @return bool Did the place take the note?
	 */
	public static function farewell( array $t, string $why ): bool {
		if ( ! $t['enabled'] ) {
			return true;
		}
		Targets::allow_hosts();
		return Plugin::guard( 'log export', static function () use ( $t, $why ): bool {
			$user = wp_get_current_user();
			if ( 'email' !== $t['type'] ) {
				$who = [ 'actor_id' => (int) $user->ID, 'actor_label' => $user->ID ? $user->user_login : '', 'ip' => Ip::client(), 'source' => $user->ID ? 'web' : 'cron' ];
				return true === self::send( $t, [ Format::ecs( $who + Format::own( 'log.copy_stopped', $t['name'], [ 'reason' => $why ], 'critical' ), $t['people'] ) ] );
			}
			return wp_mail( Targets::recipients( $t ), sprintf( /* translators: %s: site name. */ __( 'The daily log seal of %s was turned off', 'alastor' ), Format::host() ), sprintf( /* translators: 1: site name, 2: user name, 3: date and time. */ __( 'The daily seal of the ALASTOR activity log on %1$s no longer comes to this address. It was turned off, changed or removed by %2$s on %3$s.', 'alastor' ), Format::host(), $user->ID ? $user->user_login : __( 'nobody who was signed in', 'alastor' ), wp_date( 'Y-m-d H:i' ) ) . "\n\n" . __( 'If that was not you or a person you trust, someone else can use an administrator account of this site.', 'alastor' ) . "\n", [ 'Content-Type: text/plain; charset=UTF-8' ] );
		}, false );
	}

	/** Sends one test entry past the queue. */
	public static function test( array $t ): bool|\WP_Error {
		Targets::allow_hosts();
		if ( 'email' === $t['type'] ) {
			return self::mail( $t, Seal::today() );
		}
		return self::send( $t, [ Format::ecs( Format::own( 'log.test', __( 'If you can read this, copies of the log arrive here.', 'alastor' ) ), $t['people'] ) ] );
	}

	private static function explain( string $type, \WP_Error $e ): \WP_Error {
		$data = (array) $e->get_error_data();
		$code = (int) ( $data['http_status'] ?? 0 );
		$hint = match ( true ) {
			401 === $code && 'site' === $type       => __( 'The other site does not accept the connection code, or the clocks of the two servers differ by more than five minutes.', 'alastor' ),
			507 === $code && 'site' === $type       => __( 'The other site has no room left for this log. Raise its limit there.', 'alastor' ),
			in_array( $code, [ 401, 403 ], true )   => __( 'The service refused the key or address. It may have been revoked.', 'alastor' ),
			in_array( $code, [ 404, 410 ], true )   => __( 'The address does not exist any more.', 'alastor' ),
			429 === $code                           => __( 'The service asked to slow down.', 'alastor' ),
			default                                 => '',
		};
		return new \WP_Error( $e->get_error_code(), trim( $e->get_error_message() . ' ' . $hint ), [ 'status' => 502, 'http_status' => $code, 'retry_after' => (int) ( $data['retry_after'] ?? 0 ) ] );
	}

	private static function lock(): bool {
		global $wpdb;
		return '1' === (string) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 0)', self::lock_name() ) );
	}

	private static function unlock(): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', self::lock_name() ) );
	}

	private static function lock_name(): string {
		global $wpdb;
		return 'alastor_logout_' . substr( md5( DB_NAME . $wpdb->prefix ), 0, 16 );
	}
}
