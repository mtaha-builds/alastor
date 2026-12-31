<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\LogExport;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Crypto;
use Alastor\Core\Db;
use Alastor\Core\Http;
use Alastor\Core\Notifier;
use Alastor\Notifications\Channels;

defined( 'ABSPATH' ) || exit;

/**
 * The places that get a copy of the log. All of them belong to the owner. An
 * address or token is stored encrypted and never goes back to the browser.
 */
final class Targets {

	/** Autoloaded number of places that are on, so a request without any costs no query. */
	public const ACTIVE = 'alastor_export_active';
	public const LEVELS = [ 'info', 'notice', 'warning', 'critical' ];
	public const LIMIT  = 10;

	private const SECRETS = [
		'site'    => [ 'secret' ],
		'webhook' => [ 'url', 'secret', 'auth' ],
		'slack'   => [ 'url' ],
		'discord' => [ 'url' ],
		'teams'   => [ 'url' ],
		'storage' => [ 'key', 'secret' ],
	];

	public static function types(): array {
		$out = [
			'site'    => __( 'Second WordPress site of yours', 'alastor' ),
			'email'   => __( 'Daily seal by email', 'alastor' ),
			'webhook' => __( 'Webhook', 'alastor' ),
			'syslog'  => __( 'Syslog server', 'alastor' ),
			'slack'   => 'Slack',
			'discord' => 'Discord',
			'teams'   => 'Microsoft Teams',
			'storage' => __( 'Object storage (S3)', 'alastor' ),
		];
		if ( ! class_exists( \Alastor\Backup\S3::class ) ) {
			unset( $out['storage'] );
		}
		$hub = self::hub();
		if ( ! class_exists( Channels::class ) ) {
			unset( $out['slack'], $out['discord'], $out['teams'] );
		}
		return $hub ? [ 'hub' => sprintf( /* translators: %s: name of the owner's hub site. */ __( 'Your hub site: %s', 'alastor' ), $hub['label'] ) ] + $out : $out;
	}

	/** The owner's hub, from the filter "alastor_log_sink" (form: Hub::sink). "fetch" is optional. */
	public static function hub(): ?array {
		$hub = apply_filters( 'alastor_log_sink', null );
		return is_array( $hub ) && is_callable( $hub['send'] ?? null ) && is_string( $hub['id'] ?? null ) && '' !== $hub['id'] ? [ 'label' => Db::text( (string) ( $hub['label'] ?? '' ), 100 ) ] + $hub : null;
	}

	/** @return array[] Rows with "config" decoded; secrets stay encrypted. */
	public static function all( bool $enabled = false ): array {
		global $wpdb;
		$rows = (array) $wpdb->get_results( 'SELECT * FROM ' . Db::table( 'export_targets' ) . ( $enabled ? ' WHERE enabled = 1' : '' ) . ' ORDER BY id', ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return array_map( [ self::class, 'read' ], $rows );
	}

	public static function get( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Db::table( 'export_targets' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::read( $row ) : null;
	}

	private static function read( array $row ): array {
		foreach ( [ 'id', 'enabled', 'started_at', 'start_id', 'read_to', 'sealed_to', 'fails', 'next_try', 'batch', 'last_ok_at', 'last_error_at', 'sent_total', 'created_at', 'updated_at' ] as $k ) {
			$row[ $k ] = (int) $row[ $k ];
		}
		$row['config'] = Db::decode( $row['config'] ) ?? [];
		$row['areas']  = array_values( array_filter( explode( ',', $row['areas'] ) ) );
		return $row;
	}

	/** Secrets in plain text, or null when they can no longer be read. */
	public static function secrets( array $t ): ?array {
		if ( '' === (string) $t['secret'] ) {
			return [];
		}
		$data = json_decode( (string) Crypto::decrypt( $t['secret'] ), true );
		return is_array( $data ) ? $data : null;
	}

	/** What the browser may see. */
	public static function visible( array $t ): array {
		$s   = self::secrets( $t );
		$out = array_diff_key( $t, [ 'secret' => 1, 'start_id' => 1, 'read_to' => 1, 'sealed_to' => 1, 'map' => 1, 'batch' => 1 ] );
		$out['enabled']    = (bool) $t['enabled'];
		$out['type_label'] = self::types()[ $t['type'] ] ?? $t['type'];
		$out['where']      = self::where( $t, $s ?? [] );
		$out['readable']   = null !== $s;
		$out['can_fetch']  = 'site' === $t['type'] || ( 'hub' === $t['type'] && is_callable( self::hub()['fetch'] ?? null ) );
		foreach ( self::SECRETS[ $t['type'] ] ?? [] as $k ) {
			$out['config'][ $k ] = [ 'set' => '' !== (string) ( $s[ $k ] ?? '' ) ];
		}
		return $out + Queue::numbers( $t );
	}

	/** Host or address, without anything secret. */
	public static function where( array $t, array $secrets ): string {
		$c = $t['config'];
		return match ( $t['type'] ) {
			'webhook', 'slack', 'discord', 'teams' => (string) wp_parse_url( (string) ( $secrets['url'] ?? '' ), PHP_URL_HOST ),
			'site'    => (string) preg_replace( '~^https://|/(wp-json|index\.php|\?).*$~', '', (string) ( $c['url'] ?? '' ) ),
			'syslog'  => ( $c['host'] ?? '' ) . ':' . ( $c['port'] ?? 6514 ),
			'email'   => implode( ', ', self::recipients( $t ) ),
			'storage' => ( $c['bucket'] ?? '' ) . ' (' . ( $c['endpoint'] ?? '' ) . ')',
			'hub'     => (string) ( $c['label'] ?? '' ),
			default   => '',
		};
	}

	public static function recipients( array $t ): array {
		return (array) ( $t['config']['to'] ?? [] ) ?: Notifier::recipients();
	}

	/**
	 * Creates or changes a place. A change of what is sent, or where to, switches
	 * it off until the owner has seen the text again.
	 *
	 * @param callable|null $before Runs before such a change is stored while the place is on.
	 * @throws \InvalidArgumentException With a sentence for the user.
	 */
	public static function save( array $in, ?array $old = null, ?callable $before = null ): array {
		global $wpdb;
		$type = $old ? $old['type'] : (string) ( $in['type'] ?? '' );
		if ( ! isset( self::types()[ $type ] ) ) {
			throw new \InvalidArgumentException( __( 'Choose where the copy should go.', 'alastor' ) );
		}
		if ( ! $old && count( self::all() ) >= self::LIMIT ) {
			/* translators: %d: number. */
			throw new \InvalidArgumentException( sprintf( __( 'There can be at most %d places.', 'alastor' ), self::LIMIT ) );
		}
		$secrets = $old ? self::secrets( $old ) ?? [] : [];
		$given   = (array) ( $in['config'] ?? [] );
		foreach ( self::SECRETS[ $type ] ?? [] as $k ) {
			if ( is_string( $given[ $k ] ?? null ) ) {
				$secrets[ $k ] = trim( $given[ $k ] );
			} elseif ( ! empty( $given[ $k ]['clear'] ) ) {
				$secrets[ $k ] = '';
			}
		}
		if ( 'webhook' === $type && $old && '' !== (string) ( $secrets['auth'] ?? '' ) && ! is_string( $given['auth'] ?? null ) && self::host( $secrets['url'] ?? '' ) !== self::host( ( self::secrets( $old ) ?? [] )['url'] ?? '' ) ) {
			// Otherwise whoever takes over an account could have the stored value sent to a server of his own and read it there.
			throw new \InvalidArgumentException( __( 'The address is on another server now. Enter the Authorization header again, or remove it, so that the stored one is not sent to the wrong place.', 'alastor' ) );
		}
		$config = array_replace( $old['config'] ?? [], array_diff_key( $given, array_flip( self::SECRETS[ $type ] ?? [] ) ) );
		[ $config, $secrets ] = self::check( $type, $config, $secrets, (string) ( $given['code'] ?? '' ) );

		$known = array_column( Format::areas(), 'id' );
		$areas = array_key_exists( 'areas', $in ) ? array_values( array_intersect( $known, (array) $in['areas'] ) ) : ( $old['areas'] ?? [] );
		$level = (string) ( $in['min_level'] ?? $old['min_level'] ?? 'info' );
		$name  = Db::text( sanitize_text_field( (string) ( $in['name'] ?? $old['name'] ?? '' ) ), 80 );
		$new   = [
			'name'       => '' !== $name ? $name : Db::text( self::types()[ $type ], 80 ),
			'type'       => $type,
			'config'     => Db::encode( $config ),
			'areas'      => $known && count( $areas ) === count( $known ) ? '' : implode( ',', $areas ), // Empty means every area.
			'min_level'  => in_array( $level, self::LEVELS, true ) ? $level : 'info',
			'people'     => 'full' === ( $in['people'] ?? $old['people'] ?? 'masked' ) ? 'full' : 'masked',
			'updated_at' => time(),
		];
		$same = $old && Db::encode( $old['config'] ) === $new['config'] && implode( ',', $old['areas'] ) === $new['areas']
			&& $old['min_level'] === $new['min_level'] && $old['people'] === $new['people'] && ( self::secrets( $old ) ?? [] ) == $secrets; // phpcs:ignore -- order does not matter.
		if ( ! $same ) {
			$new['enabled'] = 0;
			$new['fails']   = $new['next_try'] = 0;
			$new['secret']  = $secrets ? Crypto::encrypt( (string) wp_json_encode( $secrets ) ) : '';
			if ( $before && $old && $old['enabled'] ) {
				$before();
				$old = self::get( $old['id'] ) ?? $old; // It sent something, so the counters moved on.
			}
		}
		$where = static fn( array $c ) => [ $c['url'] ?? '', $c['id'] ?? '' ];
		if ( $old && ( implode( ',', $old['areas'] ) !== $new['areas'] || $old['min_level'] !== $new['min_level'] || $where( $old['config'] ) !== $where( $config ) ) ) {
			// The entries so far were chosen by other rules or are at another place, so a comparison starts here.
			$new['start_id'] = $old['read_to'];
			$new['map']      = '';
		}
		$t = Db::table( 'export_targets' );
		if ( $old ) {
			$wpdb->update( $t, $new, [ 'id' => $old['id'] ] );
			$id = $old['id'];
		} else {
			$wpdb->insert( $t, $new + [ 'created_at' => time() ] );
			$id = (int) $wpdb->insert_id;
		}
		self::count();
		$row = self::get( $id );
		if ( ! $row ) {
			throw new \InvalidArgumentException( __( 'The database did not store this. Open Diagnostics to see why.', 'alastor' ) );
		}
		self::allow_hosts();
		return $row;
	}

	/** @return array{0:array,1:array} Checked config and secrets. */
	private static function check( string $type, array $c, array $s, string $code ): array {
		$bad = static fn( string $text ) => throw new \InvalidArgumentException( $text );
		$str = static fn( string $k, string $default = '' ) => trim( is_scalar( $c[ $k ] ?? null ) ? (string) $c[ $k ] : $default );
		switch ( $type ) {
			case 'webhook':
			case 'slack':
			case 'discord':
			case 'teams':
				$problem = self::url_problem( $type, (string) ( $s['url'] ?? '' ) );
				if ( $problem ) {
					$bad( $problem );
				}
				if ( 'webhook' !== $type ) {
					return [ [], [ 'url' => $s['url'] ] ];
				}
				if ( preg_match( '/[\r\n\0]/', (string) ( $s['auth'] ?? '' ) ) || strlen( (string) ( $s['auth'] ?? '' ) ) > 2000 ) {
					$bad( __( 'The value for the Authorization header must be one line.', 'alastor' ) );
				}
				if ( strlen( (string) ( $s['secret'] ?? '' ) ) < 16 ) {
					$bad( __( 'A signing secret needs at least 16 characters.', 'alastor' ) );
				}
				return [ [ 'format' => in_array( $str( 'format' ), [ 'json', 'ndjson', 'cef' ], true ) ? $str( 'format' ) : 'json' ], $s ];
			case 'site':
				if ( '' !== $code ) {
					$data = str_starts_with( trim( $code ), 'alastor-log:' ) ? json_decode( (string) base64_decode( strtr( substr( trim( $code ), strlen( 'alastor-log:' ) ), '-_', '+/' ), true ), true ) : null;
					if ( ! is_array( $data ) || ! is_string( $data['u'] ?? null ) || ! preg_match( '/^[a-f0-9]{16}$/', (string) ( $data['k'] ?? '' ) ) || strlen( (string) ( $data['s'] ?? '' ) ) < 32 ) {
						$bad( __( 'This is not a complete connection code. Copy it again from the other site.', 'alastor' ) );
					}
					$c = [ 'url' => $data['u'], 'key' => $data['k'] ];
					$s = [ 'secret' => $data['s'] ];
				}
				if ( empty( $s['secret'] ) || ! is_string( $c['url'] ?? null ) || '' === $c['url'] || ! is_string( $c['key'] ?? null ) ) {
					$bad( __( 'Enter the connection code that the other site shows.', 'alastor' ) );
				}
				if ( self::url_problem( 'webhook', $c['url'] ) ) {
					$bad( __( 'The other site needs a public address that starts with https://.', 'alastor' ) );
				}
				if ( strtolower( (string) wp_parse_url( $c['url'], PHP_URL_HOST ) ) === strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) && str_starts_with( $c['url'], home_url( '/' ) ) ) {
					$bad( __( 'This code is from this site. Create it on the other site.', 'alastor' ) );
				}
				return [ [ 'url' => $c['url'], 'key' => $c['key'] ], $s ];
			case 'syslog':
				$host = strtolower( $str( 'host' ) );
				$port = (int) $str( 'port', '6514' );
				$ca   = str_replace( "\r\n", "\n", $str( 'ca' ) );
				if ( ! preg_match( '/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]*[a-z0-9])?$/', $host ) || strlen( $host ) > 253 ) {
					$bad( __( 'Enter the host name of the syslog server, for example logs.example.org.', 'alastor' ) );
				}
				if ( $port < 1 || $port > 65535 ) {
					$bad( __( 'The port must be a number from 1 to 65535. Syslog over TLS normally uses 6514.', 'alastor' ) );
				}
				if ( '' !== $ca && ( strlen( $ca ) > 40000 || str_contains( $ca, 'PRIVATE KEY' ) || ! function_exists( 'openssl_x509_read' ) || ! @openssl_x509_read( $ca ) ) ) { // phpcs:ignore
					$bad( __( 'The certificate could not be read. It must start with BEGIN CERTIFICATE. Never paste a private key here.', 'alastor' ) );
				}
				return [ [ 'host' => $host, 'port' => $port, 'ca' => $ca, 'format' => 'cef' === $str( 'format' ) ? 'cef' : 'json' ], [] ];
			case 'email':
				$to = [];
				foreach ( (array) ( $c['to'] ?? [] ) as $mail ) {
					$mail = is_scalar( $mail ) ? trim( (string) $mail ) : '?';
					if ( '' === $mail ) {
						continue;
					}
					if ( ! is_email( $mail ) ) {
						/* translators: %s: text the user entered. */
						$bad( sprintf( __( '"%s" is not an email address.', 'alastor' ), $mail ) );
					}
					$to[] = $mail;
				}
				// Written down here, so that a later change of the general addresses does not silently move the seal elsewhere.
				$to = $to ?: Notifier::recipients();
				return [ [ 'to' => array_slice( array_values( array_unique( $to ) ), 0, 10 ), 'attach' => in_array( $str( 'attach' ), [ 'none', 'list', 'entries' ], true ) ? $str( 'attach' ) : 'list' ], [] ];
			case 'storage':
				$endpoint = strtolower( (string) preg_replace( '~^[a-z]+://|/+$~i', '', $str( 'endpoint' ) ) );
				$bucket   = $str( 'bucket' );
				$prefix   = trim( $str( 'prefix', 'alastor-log' ), '/' );
				$region   = $str( 'region', 'us-east-1' );
				if ( ! preg_match( '/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*$/', $endpoint ) ) {
					$bad( __( 'The endpoint has to be a public host name, for example s3.example.com.', 'alastor' ) );
				}
				if ( ! preg_match( '/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/', $bucket ) || ! preg_match( '~^[A-Za-z0-9_./-]{0,200}$~', $prefix ) || ! preg_match( '/^[a-z0-9-]{1,40}$/', $region ) ) {
					$bad( __( 'The bucket, region or folder is not valid.', 'alastor' ) );
				}
				if ( '' === (string) ( $s['key'] ?? '' ) || '' === (string) ( $s['secret'] ?? '' ) || preg_match( '/[\s,]/', $s['key'] ) ) {
					$bad( __( 'The storage needs an access key and a secret key.', 'alastor' ) );
				}
				return [ [ 'endpoint' => $endpoint, 'region' => $region, 'bucket' => $bucket, 'prefix' => $prefix, 'path_style' => ! empty( $c['path_style'] ) ], $s ];
			case 'hub':
				$hub = self::hub();
				if ( ! $hub ) {
					$bad( __( 'This site is not connected to a hub site at the moment.', 'alastor' ) );
				}
				return [ [ 'id' => $hub['id'], 'label' => $hub['label'] ], [] ];
			default:
				return [ [], [] ];
		}
	}

	private static function host( string $url ): string {
		return strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
	}

	/** The rules of the notification channels, or for an own address the same rule when that module is missing. */
	private static function url_problem( string $type, string $url ): string {
		if ( class_exists( Channels::class ) ) {
			return Channels::url_problem( $type, $url );
		}
		return strlen( $url ) <= 2000 && preg_match( '~^https://([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*(:443)?([/?#][^\s\\\\]*)?$~iD', $url ) ? '' : __( 'The address must start with https:// and have a public host name.', 'alastor' );
	}

	/** "v1=" and the hex HMAC-SHA-256 of "id.timestamp.body", as in the notification channels. */
	public static function sign( string $secret, string $uid, string $time, string $body ): string {
		return 'v1=' . hash_hmac( 'sha256', $uid . '.' . $time . '.' . $body, $secret );
	}

	public static function random(): string {
		return rtrim( strtr( base64_encode( random_bytes( 32 ) ), '+/', '-_' ), '=' );
	}

	/**
	 * Turns a place on. The first time it starts with entries from now on, or with everything that is in
	 * the log. After a pause it goes on where it stopped.
	 */
	public static function enable( array $t, bool $everything ): void {
		global $wpdb;
		$set = [ 'enabled' => 1, 'fails' => 0, 'next_try' => 0, 'last_error' => '', 'last_error_at' => 0, 'updated_at' => time() ];
		if ( ! $t['started_at'] ) {
			$from = $everything ? 0 : (int) $wpdb->get_var( 'SELECT MAX(id) FROM ' . Db::table( 'events' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			$set += [ 'started_at' => time(), 'start_id' => $from, 'read_to' => $from ];
		}
		$wpdb->update( Db::table( 'export_targets' ), $set, [ 'id' => $t['id'] ] );
		self::count();
	}

	public static function disable( array $t ): void {
		self::set( $t['id'], [ 'enabled' => 0, 'updated_at' => time() ] );
		self::count();
	}

	public static function delete( array $t ): void {
		global $wpdb;
		$wpdb->delete( Db::table( 'export_queue' ), [ 'target_id' => $t['id'] ] );
		$wpdb->delete( Db::table( 'export_targets' ), [ 'id' => $t['id'] ] );
		self::count();
	}

	public static function set( int $id, array $values ): void {
		global $wpdb;
		$wpdb->update( Db::table( 'export_targets' ), $values, [ 'id' => $id ] );
	}

	private static function count(): void {
		global $wpdb;
		update_option( self::ACTIVE, (string) (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Db::table( 'export_targets' ) . ' WHERE enabled = 1' ), true ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	public static function any(): bool {
		return (int) get_option( self::ACTIVE, 0 ) > 0;
	}

	/** Puts the hosts of all places on the list that the core lets ALASTOR contact, and that the Privacy screen shows. */
	public static function allow_hosts(): void {
		foreach ( self::all() as $t ) {
			$s    = in_array( $t['type'], [ 'webhook', 'slack', 'discord', 'teams' ], true ) ? self::secrets( $t ) ?? [] : [];
			$host = match ( $t['type'] ) {
				'webhook', 'slack', 'discord', 'teams' => (string) wp_parse_url( (string) ( $s['url'] ?? '' ), PHP_URL_HOST ),
				'site'    => (string) wp_parse_url( $t['config']['url'], PHP_URL_HOST ),
				'storage' => self::storage_host( $t['config'] ),
				default   => '',
			};
			if ( '' !== $host ) {
				Http::allow( $host, __( 'Copy of the activity log outside this site', 'alastor' ), 'logexport', 'full' === $t['people']
					? __( 'Entries of the activity log with user names and IP addresses', 'alastor' )
					: __( 'Entries of the activity log with user numbers but without user names; IP addresses are shortened', 'alastor' ) );
			}
		}
	}

	/** Buckets with a dot do not fit the certificate of the storage, so they go into the path. */
	public static function storage_host( array $c ): string {
		return ! empty( $c['path_style'] ) || str_contains( $c['bucket'], '.' ) ? $c['endpoint'] : $c['bucket'] . '.' . $c['endpoint'];
	}

	/** The WordPress salts change. */
	public static function rekey( callable $convert ): void {
		global $wpdb;
		foreach ( [ 'export_targets', 'export_sources' ] as $name ) {
			$table = Db::table( $name );
			foreach ( (array) $wpdb->get_results( "SELECT id, secret FROM $table WHERE secret <> ''", ARRAY_A ) as $row ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
				$now = $convert( $row['secret'] );
				if ( null !== $now ) {
					$wpdb->update( $table, [ 'secret' => $now ], [ 'id' => $row['id'] ] );
				}
			}
		}
	}
}
