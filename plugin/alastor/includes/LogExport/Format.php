<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\LogExport;

use Alastor\Activity\Chain;
use Alastor\Activity\Labels;
use Alastor\Core\Crypto;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Redact;

defined( 'ABSPATH' ) || exit;

/**
 * Turns one entry of the activity log into the text that leaves the site. The
 * core removed passwords, tokens and keys before the entry was stored; this
 * class applies the same rules once more and can hide names and addresses.
 */
final class Format {

	public const ECS = '8.17.0';

	private const FIELDS = [ 'id', 'created_at', 'level', 'action', 'object', 'outcome', 'actor_id', 'actor_label', 'ip', 'source', 'context' ];
	private const LEVELS = [ 'info' => [ 2, 6 ], 'notice' => [ 4, 5 ], 'warning' => [ 7, 4 ], 'critical' => [ 10, 2 ] ]; // CEF severity, syslog severity.
	private const MAX    = 8000; // Bytes of one syslog message. Many receivers cut longer ones.

	/**
	 * A keyed hash of the entry as it is stored. It travels with every copy, so
	 * a later change is noticed even where the copy hides names. The key is not
	 * secret from this site; it only stops a reader of the copy from guessing
	 * what was hidden.
	 */
	public static function fingerprint( array $row ): string {
		$parts = [];
		foreach ( self::FIELDS as $k ) {
			$v       = (string) ( $row[ $k ] ?? '' );
			$parts[] = strlen( $v ) . ':' . $v;
		}
		return hash_hmac( 'sha256', implode( '|', $parts ), self::key() );
	}

	/** Changes only when the key was lost. Copies made with another key cannot be compared by fingerprint. */
	public static function key_id(): string {
		return substr( hash( 'sha256', 'alastor-log-key' . self::key() ), 0, 12 );
	}

	private static function key(): string {
		return Crypto::stored_key( 'alastor_export_key' );
	}

	/** An entry that ALASTOR makes only for the copy: a test, a daily summary, a missing entry. It has no number in the log. */
	public static function own( string $action, string $object, array $context = [], string $level = 'info', int $time = 0 ): array {
		return [
			'id'          => 0,
			'created_at'  => $time ?: time(),
			'level'       => $level,
			'action'      => $action,
			'object'      => $object,
			'outcome'     => 'info',
			'actor_id'    => 0,
			'actor_label' => '',
			'ip'          => '',
			'source'      => 'cron',
			'context'     => Db::encode( $context ),
		];
	}

	/**
	 * The entry with the names of the Elastic Common Schema where they fit, and the rest under "alastor".
	 *
	 * @param array  $row    Row of the events table.
	 * @param string $people "full" keeps names and addresses, "masked" hides them.
	 */
	public static function ecs( array $row, string $people = 'masked' ): array {
		$id      = (int) $row['id'];
		$real    = $row;
		$details = Redact::data( Db::decode( $row['context'] ) ?? [] );
		$object  = Redact::text( (string) $row['object'] );
		$ip      = (string) $row['ip'];
		if ( 'full' !== $people ) {
			$name    = (string) $row['actor_label'];
			$person  = preg_match( '/^(login|user|session|twofactor|passkey|recovery|desk)\./', $row['action'] );
			$object  = $person && '' !== $object ? '[hidden]' : self::mask( $object, $name );
			if ( isset( $details['name'] ) && $person ) {
				$details['name'] = '[hidden]';
			}
			if ( isset( $details['title'] ) && self::about_a_user( (string) $row['object'] ) ) {
				$details['title'] = '[hidden]';
			}
			$details = self::mask_all( $details, $name );
			$ip      = '' === $ip ? '' : wp_privacy_anonymize_ip( $ip );
		}
		[ $category, $type ] = self::classify( (string) $row['action'] );
		$host                = self::host();
		$doc                 = [
			'@timestamp' => gmdate( 'Y-m-d\TH:i:s\Z', (int) $row['created_at'] ),
			'ecs'        => [ 'version' => self::ECS ],
			'message'    => trim( self::title( (string) $row['action'] ) . ( '' !== $object ? ': ' . $object : '' ) ),
			'event'      => array_filter( [
				'id'       => $id ? $host . ':' . $id : null,
				'sequence' => $id ?: null,
				'kind'     => $id ? 'event' : 'state',
				'module'   => 'alastor',
				'dataset'  => 'alastor.activity',
				'provider' => 'alastor',
				'action'   => $row['action'],
				'category' => $category,
				'type'     => $type,
				'outcome'  => [ 'success' => 'success', 'failed' => 'failure', 'blocked' => 'failure', 'denied' => 'failure' ][ $row['outcome'] ] ?? 'unknown',
				'severity' => self::LEVELS[ $row['level'] ][0] ?? 2,
			], static fn( $v ) => null !== $v && [] !== $v ),
			'log'        => [ 'level' => $row['level'] ],
			'host'       => [ 'name' => $host ],
			'observer'   => [ 'vendor' => 'ALASTOR', 'product' => 'ALASTOR', 'version' => ALASTOR_VERSION ],
		];
		if ( (int) $row['actor_id'] ) {
			$doc['user'] = [ 'id' => (string) (int) $row['actor_id'] ] + ( 'full' === $people && '' !== $row['actor_label'] ? [ 'name' => $row['actor_label'] ] : [] );
		}
		if ( '' !== $ip ) {
			$doc['source'] = [ 'ip' => $ip ];
		}
		$doc['alastor'] = [
			'site'    => home_url( '/' ),
			'object'  => $object,
			'outcome' => $row['outcome'],
			'source'  => $row['source'],
			'people'  => 'full' === $people ? 'full' : 'masked',
			'details' => $details ?: new \stdClass(),
		];
		if ( $id ) {
			$doc['alastor']['entry'] = [ 'id' => $id, 'fingerprint' => self::fingerprint( $real ), 'key_id' => self::key_id() ];
			$seal                  = self::seal( $real );
			if ( $seal ) {
				$doc['alastor']['seal'] = $seal;
			}
		}
		return $doc;
	}

	/** The title of a finding about an account names it. A finding that is gone may have been one. */
	private static function about_a_user( string $object ): bool {
		if ( ! preg_match( '/^finding:(\d+)$/', $object, $m ) ) {
			return false;
		}
		$f = Findings::get( (int) $m[1] );
		return ! $f || 'user' === $f['object_type'];
	}

	public static function json( array $doc ): string {
		return (string) wp_json_encode( $doc, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE );
	}

	/** ArcSight Common Event Format, one line. */
	public static function cef( array $doc ): string {
		$head = static fn( string $t ) => str_replace( [ '\\', '|' ], [ '\\\\', '\\|' ], self::line( $t ) );
		// Line ends become "\n" as the format asks. Other control characters can cut a line at the receiver.
		$body = static fn( string $t ) => str_replace( [ '\\', '=', "\r\n", "\n", "\r", "\u{85}", "\u{2028}", "\u{2029}" ], [ '\\\\', '\\=', '\\n', '\\n', '\\n', '\\n', '\\n', '\\n' ], (string) preg_replace( '/[\x00-\x09\x0b\x0c\x0e-\x1f\x7f]/', ' ', $t ) );
		$e    = $doc['event'];
		$j    = $doc['alastor'];
		$ip   = $doc['source']['ip'] ?? '';
		$ext  = [
			'rt'         => (string) ( strtotime( $doc['@timestamp'] ) * 1000 ),
			'dvchost'    => $doc['host']['name'],
			'externalId' => (string) ( $e['sequence'] ?? '' ),
			'act'        => $e['action'],
			'outcome'    => $j['outcome'],
			'suid'       => $doc['user']['id'] ?? '',
			'suser'      => $doc['user']['name'] ?? '',
		];
		if ( str_contains( $ip, ':' ) ) {
			$ext += [ 'c6a2' => $ip, 'c6a2Label' => 'Source IPv6 Address' ];
		} else {
			$ext['src'] = $ip;
		}
		$details = self::json( (array) $j['details'] );
		foreach ( [
			'cs1' => [ 'Object', $j['object'] ],
			'cs2' => [ 'AlastorFingerprint', $j['entry']['fingerprint'] ?? '' ],
			'cs3' => [ 'AlastorSeal', isset( $j['seal']['hash'] ) ? $j['seal']['number'] . ':' . $j['seal']['hash'] : '' ],
			'cs4' => [ 'AlastorKey', $j['entry']['key_id'] ?? '' ],
			'cs5' => [ 'Details', '[]' === $details || '{}' === $details ? '' : mb_strcut( $details, 0, 3000, 'UTF-8' ) ],
		] as $key => [ $label, $value ] ) {
			if ( '' !== $value ) {
				$ext[ $key ]           = $value;
				$ext[ $key . 'Label' ] = $label;
			}
		}
		$ext['msg'] = $doc['message'];
		$out        = [];
		foreach ( $ext as $k => $v ) {
			if ( '' !== $v ) {
				$out[] = $k . '=' . $body( $v );
			}
		}
		return sprintf( 'CEF:0|ALASTOR|ALASTOR|%s|%s|%s|%d|%s', $head( ALASTOR_VERSION ), $head( $e['action'] ), $head( self::title( $e['action'] ) ), $e['severity'], implode( ' ', $out ) );
	}

	/**
	 * RFC 5424. Facility 13 (log audit). The only structured data is the registered element "meta";
	 * ALASTOR has no enterprise number of its own, so everything else is in the message.
	 */
	public static function syslog( array $doc, string $body = 'json' ): string {
		$pri  = 13 * 8 + ( self::LEVELS[ $doc['log']['level'] ][1] ?? 6 );
		$host = substr( (string) preg_replace( '/[^\x21-\x7e]/', '', $doc['host']['name'] ), 0, 255 ) ?: '-';
		$id   = substr( (string) preg_replace( '/[^\x21-\x7e]/', '', $doc['event']['action'] ), 0, 32 ) ?: '-';
		$n    = (int) ( $doc['event']['sequence'] ?? 0 );
		$meta = $n ? '[meta sequenceId="' . ( ( $n - 1 ) % 2147483647 + 1 ) . '"]' : '-';
		$msg  = 'cef' === $body ? self::cef( $doc ) : self::json( $doc );
		if ( strlen( $msg ) > self::MAX ) {
			$doc['alastor']['details'] = [ 'note' => 'Left out: the entry is longer than a syslog message may be.' ];
			$msg                     = 'cef' === $body ? self::cef( $doc ) : self::json( $doc );
		}
		return "<$pri>1 {$doc['@timestamp']} $host alastor - $id $meta " . $msg;
	}

	/** The form that the notification channels expect, so Slack, Discord and Teams texts are made in one place. */
	public static function message( array $docs ): array {
		$rank = [ 'critical' => 'critical', 'warning' => 'high', 'notice' => 'low', 'info' => 'info' ];
		$link = admin_url( 'admin.php?page=alastor' ) . '#/activity';
		return [
			'kind'    => 'log',
			/* translators: %s: site name. */
			'subject' => sprintf( __( 'Activity log of %s', 'alastor' ), self::host() ),
			'intro'   => '',
			'link'    => $link,
			'site'    => self::host(),
			'items'   => array_map( static function ( array $d ) use ( $rank, $link ): array {
				$who = $d['user']['name'] ?? ( isset( $d['user']['id'] ) ? '#' . $d['user']['id'] : '' );
				$id  = $d['alastor']['entry']['id'] ?? 0;
				return [
					'title'    => self::title( $d['event']['action'] ),
					'detail'   => implode( ' | ', array_filter( [ $d['alastor']['object'], $who, $d['source']['ip'] ?? '', $d['@timestamp'], $id ? "#$id " . substr( $d['alastor']['entry']['fingerprint'], 0, 16 ) : '' ], 'strlen' ) ),
					'severity' => $rank[ $d['log']['level'] ] ?? 'info',
					'time'     => strtotime( $d['@timestamp'] ),
					'link'     => $link,
				];
			}, $docs ),
		];
	}

	public static function title( string $action ): string {
		return [
			'log.summary'       => __( 'Daily seal of the log', 'alastor' ),
			'log.entry_missing' => __( 'Entry was gone before it could be sent', 'alastor' ),
			'log.test'          => __( 'Test entry', 'alastor' ),
			'log.copy_stopped'  => __( 'This copy of the log was turned off', 'alastor' ),
			'logexport.created' => __( 'Copy of the log set up', 'alastor' ),
			'logexport.changed' => __( 'Copy of the log changed', 'alastor' ),
			'logexport.enabled' => __( 'Copy of the log turned on', 'alastor' ),
			'logexport.disabled' => __( 'Copy of the log turned off', 'alastor' ),
			'logexport.deleted' => __( 'Copy of the log removed', 'alastor' ),
			'logexport.tested'  => __( 'Copy of the log tested', 'alastor' ),
			'logexport.failing' => __( 'The log does not reach its copy', 'alastor' ),
			'logexport.refused' => __( 'A place did not accept an entry of the log', 'alastor' ),
			'logexport.hub_leaving' => __( 'The hub that gets a copy of the log is being disconnected', 'alastor' ),
			'logexport.stopped_there' => __( 'Another site turned off the copy of its log', 'alastor' ),
			'logexport.recovered' => __( 'The log reaches its copy again', 'alastor' ),
			'logexport.compared' => __( 'Log compared with a copy', 'alastor' ),
			'logexport.seal_downloaded' => __( 'Seal of the log downloaded', 'alastor' ),
			'logexport.source_added' => __( 'Log of another site connected', 'alastor' ),
			'logexport.source_deleted' => __( 'Log of another site deleted here', 'alastor' ),
			'logexport.second_version' => __( 'Another site sent a second version of an entry', 'alastor' ),
			'logexport.silent'  => __( 'Another site stopped sending its log', 'alastor' ),
			'logexport.full'    => __( 'No room left for the log of another site', 'alastor' ),
		][ $action ] ?? ( class_exists( Labels::class ) ? Labels::title( $action ) : $action );
	}

	/** Areas of the activity log. Without that module there are none to choose from. @return array<int,array{id:string,label:string}> */
	public static function areas(): array {
		return class_exists( Labels::class ) ? Labels::areas() : [];
	}

	public static function host(): string {
		return (string) wp_parse_url( home_url(), PHP_URL_HOST ) . rtrim( (string) wp_parse_url( home_url(), PHP_URL_PATH ), '/' );
	}

	private static function seal( array $row ): ?array {
		if ( ! class_exists( Chain::class ) ) {
			return null;
		}
		$s = Chain::state_of( $row );
		return isset( $s['hash'] ) ? [ 'state' => $s['state'], 'number' => $s['seq'], 'hash' => $s['hash'] ] : ( 'off' === $s['state'] ? null : [ 'state' => $s['state'] ] );
	}

	/** Hides email addresses, IP addresses and the name of the acting user in a text. */
	private static function mask( string $text, string $name ): string {
		if ( mb_strlen( $name ) > 2 ) {
			$text = (string) preg_replace( '/(?<![\p{L}\p{N}])' . preg_quote( $name, '/' ) . '(?![\p{L}\p{N}])/iu', '[hidden]', $text ) ?: ( '' === $text ? '' : '[hidden]' );
		}
		$text = (string) preg_replace( '/[^\s@<>"\',;:()]+@[^\s@<>"\',;:()]+\.[^\s@<>"\',;:()]+/', '[hidden]', $text );
		$text = (string) preg_replace( '/(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}(?![\d.])/', '$1.0', $text );
		return (string) preg_replace_callback( '/(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f:])/i', static fn( $m ) => filter_var( $m[0], FILTER_VALIDATE_IP ) ? wp_privacy_anonymize_ip( $m[0] ) : $m[0], $text );
	}

	private static function mask_all( array $data, string $name ): array {
		$out = [];
		foreach ( $data as $k => $v ) {
			$who       = is_string( $k ) && preg_match( '/(^|_)(login|user_?name|display_?name|e?mail|moved_to)$/i', $k );
			$out[ $k ] = is_array( $v ) ? self::mask_all( $v, $name ) : ( is_string( $v ) && '' !== $v ? ( $who ? '[hidden]' : self::mask( $v, $name ) ) : $v );
		}
		return $out;
	}

	private static function line( string $t ): string {
		return trim( (string) preg_replace( '/[\x00-\x1f\x7f]+/', ' ', $t ) );
	}

	/** Categories and types that the schema allows. Actions that fit none stay without. */
	private static function classify( string $action ): array {
		$area = strtok( $action, '.' );
		$verb = (string) strstr( $action, '.' );
		$type = match ( true ) {
			(bool) preg_match( '/(created|uploaded|added|granted)$/', $verb )                      => 'creation',
			(bool) preg_match( '/(deleted|removed|revoked)$/', $verb )                            => 'deletion',
			(bool) preg_match( '/(changed|updated|edited|activated|deactivated|restored|reset|customized|saved)$/', $verb ) => 'change',
			default                                                                               => 'info',
		};
		return match ( $area ) {
			'login', 'session', 'twofactor', 'passkey', 'recovery' => [ [ 'authentication' ], [ str_ends_with( $verb, 'logout' ) ? 'end' : ( preg_match( '/(success|failed|new_device|used)$/', $verb ) ? 'start' : 'info' ) ] ],
			'user', 'role'                                          => [ [ 'iam' ], array_values( array_unique( [ 'user' === $area ? 'user' : 'admin', $type ] ) ) ],
			'plugin', 'theme', 'core', 'translation', 'component'   => [ [ 'package' ], [ str_ends_with( $verb, 'installed' ) ? 'installation' : ( 'creation' === $type ? 'info' : $type ) ] ],
			'option', 'settings'                                    => [ [ 'configuration' ], [ $type ] ],
			'file', 'vault', 'upload', 'media'                      => [ [ 'file' ], [ $type ] ],
			'firewall', 'request', 'bot', 'ip', 'geo', 'edge'       => [ [ 'intrusion_detection' ], [ 'info' ] ],
			default                                                 => [ [], [] ],
		};
	}
}
