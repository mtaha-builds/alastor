<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Notifications;

use Alastor\Core\Findings;
use Alastor\Core\Http;
use Alastor\Core\Notifier;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Turns an ALASTOR message into the format of each service and sends it. Only the
 * addresses and tokens the site owner entered are used.
 */
final class Channels {

	public const IDS = [ 'webhook', 'slack', 'teams', 'discord', 'telegram' ];

	private const HOSTS = [
		'slack'    => [ 'hooks.slack.com' ],
		'teams'    => [ '*.api.powerplatform.com', '*.logic.azure.com', '*.webhook.office.com' ],
		'discord'  => [ 'discord.com', 'discordapp.com' ],
		'telegram' => [ 'api.telegram.org' ],
	];

	public static function label( string $id ): string {
		return [
			'email'    => __( 'Email', 'alastor' ),
			'webhook'  => __( 'Webhook', 'alastor' ),
			'slack'    => 'Slack',
			'teams'    => 'Microsoft Teams',
			'discord'  => 'Discord',
			'telegram' => 'Telegram',
		][ $id ] ?? $id;
	}

	/** Only services that are set up get on the list of hosts ALASTOR may contact. */
	public static function allow_hosts(): void {
		$sends = __( 'Site name, title, severity, affected object and time of the findings and events in the message', 'alastor' );
		foreach ( self::IDS as $id ) {
			if ( ! self::configured( $id ) ) {
				continue;
			}
			$hosts = 'webhook' === $id ? [ (string) wp_parse_url( (string) Settings::secret( 'channels.webhook_url' ), PHP_URL_HOST ) ] : self::HOSTS[ $id ];
			foreach ( array_filter( $hosts ) as $host ) {
				/* translators: %s: name of a service, for example Slack. */
				Http::allow( $host, sprintf( __( 'Notifications through %s', 'alastor' ), self::label( $id ) ), 'channels', $sends );
			}
		}
	}

	/** An address or token is stored, whether or not the channel is switched on. */
	public static function configured( string $id ): bool {
		$s = Settings::section( 'channels' );
		return match ( $id ) {
			'webhook'  => '' !== $s['webhook_url'],
			'telegram' => '' !== $s['telegram_token'] && '' !== $s['telegram_chat'],
			'slack', 'teams', 'discord' => '' !== $s[ $id . '_url' ],
			default    => false,
		};
	}

	public static function ready( string $id ): bool {
		return (bool) Settings::get( "channels.{$id}_enabled" ) && self::configured( $id );
	}

	/** A sentence for the user, or an empty string when the address fits the service. */
	public static function url_problem( string $id, string $url ): string {
		$p    = wp_parse_url( $url );
		$host = strtolower( (string) ( $p['host'] ?? '' ) );
		if ( ! $p || 'https' !== strtolower( $p['scheme'] ?? '' ) || '' === $host || isset( $p['user'] ) || ( $p['port'] ?? 443 ) !== 443 || preg_match( '/[\s\\\\]/', $url ) || strlen( $url ) > 2000 ) {
			/* translators: %s: name of a service. */
			return sprintf( __( 'The address for %s must start with https:// and use the standard port.', 'alastor' ), self::label( $id ) );
		}
		if ( 'webhook' === $id ) {
			return preg_match( '/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*$/', $host ) ? '' : __( 'The webhook needs a public host name, not an IP address or a local name.', 'alastor' );
		}
		foreach ( self::HOSTS[ $id ] as $known ) {
			if ( $known === $host || ( str_starts_with( $known, '*.' ) && str_ends_with( $host, substr( $known, 1 ) ) ) ) {
				return '';
			}
		}
		/* translators: 1: name of a service, 2: host names. */
		return sprintf( __( 'This is not a %1$s webhook address. It should be on %2$s.', 'alastor' ), self::label( $id ), implode( ', ', self::HOSTS[ $id ] ) );
	}

	/** Called by the notifier. Applies the rules of the channel, sends, and writes the delivery log. "skipped" when a rule left it out. */
	public static function deliver( string $id, array $message ): bool|string|\WP_Error {
		if ( 'digest' === $message['kind'] && ! Settings::get( "channels.{$id}_digest" ) ) {
			return 'skipped';
		}
		if ( 'alert' === $message['kind'] ) {
			$min              = Findings::SEVERITIES[ Settings::get( "channels.{$id}_min", 'info' ) ] ?? 1;
			$message['items'] = array_values( array_filter( $message['items'], static fn( $i ) => ( Findings::SEVERITIES[ $i['severity'] ] ?? 1 ) >= $min ) );
			if ( ! $message['items'] ) {
				Log::add( $id, $message, 'skipped', null );
				return 'skipped';
			}
			$message = isset( $message['items'][0]['todo'] ) ? Notifier::head( $message['items'] ) + $message : $message;
		}
		$result = self::send( $id, $message );
		Log::add( $id, $message, true === $result ? 'accepted' : 'failed', is_wp_error( $result ) ? $result : null );
		return $result;
	}

	/** One attempt. */
	public static function send( string $id, array $m ): bool|\WP_Error {
		$request = self::request( $id, $m );
		if ( is_wp_error( $request ) ) {
			return $request;
		}
		$answer = Http::post( $request['url'], $request['body'], [ 'headers' => $request['headers'], 'redirects' => 0, 'timeout' => 12, 'max_bytes' => 65536 ] );
		if ( is_wp_error( $answer ) ) {
			return self::explain( $id, $answer );
		}
		if ( 'telegram' === $id && empty( $answer['json']['ok'] ) ) {
			return new \WP_Error( 'alastor_channel', __( 'Telegram did not accept the message.', 'alastor' ), [ 'status' => 502 ] );
		}
		return true;
	}

	/** @return array{url:string,body:array|string,headers:array}|\WP_Error */
	public static function request( string $id, array $m ): array|\WP_Error {
		$missing = new \WP_Error( 'alastor_not_set_up', __( 'The address or token of this channel is missing or can no longer be read. Enter it again.', 'alastor' ), [ 'status' => 400 ] );
		$headers = [ 'Content-Type' => 'application/json; charset=utf-8' ];
		switch ( $id ) {
			case 'webhook':
				$url = Settings::secret( 'channels.webhook_url' );
				if ( ! $url ) {
					return $missing;
				}
				$body   = (string) wp_json_encode( self::webhook_body( $m ), JSON_UNESCAPED_SLASHES );
				$secret = Settings::secret( 'channels.webhook_secret' );
				$uid    = wp_generate_uuid4();
				$time   = (string) time();
				$headers += [ 'X-Alastor-Id' => $uid, 'X-Alastor-Timestamp' => $time ];
				if ( $secret ) {
					$headers['X-Alastor-Signature'] = self::sign( $secret, $uid, $time, $body );
				}
				return [ 'url' => $url, 'body' => $body, 'headers' => $headers ];
			case 'slack':
				$url  = Settings::secret( 'channels.slack_url' );
				$body = self::slack_body( $m );
				break;
			case 'teams':
				$url  = Settings::secret( 'channels.teams_url' );
				$body = self::teams_body( $m );
				break;
			case 'discord':
				$url  = Settings::secret( 'channels.discord_url' );
				$url  = $url ? add_query_arg( 'wait', 'true', $url ) : $url;
				$body = self::discord_body( $m );
				break;
			case 'telegram':
				$token = Settings::secret( 'channels.telegram_token' );
				$url   = $token ? 'https://api.telegram.org/bot' . $token . '/sendMessage' : null;
				$body  = self::telegram_body( $m, (string) Settings::get( 'channels.telegram_chat', '' ) );
				break;
			default:
				return $missing;
		}
		return $url ? [ 'url' => $url, 'body' => (string) wp_json_encode( $body ), 'headers' => $headers ] : $missing;
	}

	/** "v1=" and the hex HMAC-SHA-256 of "id.timestamp.body". */
	public static function sign( string $secret, string $uid, string $time, string $body ): string {
		return 'v1=' . hash_hmac( 'sha256', $uid . '.' . $time . '.' . $body, $secret );
	}

	public static function webhook_body( array $m ): array {
		return [
			'version' => 1,
			'source'  => 'alastor',
			'site'    => home_url( '/' ),
			'kind'    => $m['kind'],
			'subject' => $m['subject'],
			'text'    => $m['intro'],
			'link'    => $m['link'],
			'sent_at' => gmdate( 'c' ),
			'items'   => array_map( static fn( $i ) => [
				'title'    => $i['title'],
				'object'   => $i['object'] ?? $i['detail'],
				'severity' => $i['severity'],
				'time'     => gmdate( 'c', (int) $i['time'] ),
				'link'     => $i['link'],
			], array_slice( $m['items'], 0, 100 ) ),
			'total'   => count( $m['items'] ),
		];
	}

	public static function slack_body( array $m ): array {
		$e      = static fn( string $t, int $max ) => str_replace( [ '&', '<', '>' ], [ '&amp;', '&lt;', '&gt;' ], self::cut( $t, $max ) );
		$blocks = [
			[ 'type' => 'header', 'text' => [ 'type' => 'plain_text', 'text' => self::cut( $m['subject'], 150 ), 'emoji' => false ] ],
			[ 'type' => 'section', 'text' => [ 'type' => 'mrkdwn', 'text' => $e( '' !== $m['intro'] ? $m['intro'] : $m['subject'], 2500 ) ] ],
		];
		foreach ( array_slice( $m['items'], 0, 10 ) as $i ) {
			$blocks[] = [ 'type' => 'section', 'text' => [ 'type' => 'mrkdwn', 'text' => '*' . $e( self::severity( $i['severity'] ), 20 ) . '* <' . esc_url_raw( $i['link'] ) . '|' . str_replace( '|', '/', $e( $i['title'], 200 ) ) . ">\n" . $e( $i['detail'], 600 ) ] ];
		}
		$more     = self::more( $m, 10 );
		$blocks[] = [ 'type' => 'section', 'text' => [ 'type' => 'mrkdwn', 'text' => ( $more ? $e( $more, 200 ) . ' ' : '' ) . '<' . esc_url_raw( $m['link'] ) . '|' . $e( __( 'Open ALASTOR', 'alastor' ), 60 ) . '>' ] ];
		return [ 'text' => $e( $m['subject'], 300 ), 'blocks' => $blocks ];
	}

	/** An Adaptive Card in the envelope that the Teams "webhook request received" workflow expects. */
	public static function teams_body( array $m ): array {
		$body = [
			[ 'type' => 'TextBlock', 'text' => self::plain_card( $m['subject'], 200 ), 'weight' => 'Bolder', 'size' => 'Medium', 'wrap' => true ],
		];
		if ( '' !== $m['intro'] ) {
			$body[] = [ 'type' => 'TextBlock', 'text' => self::plain_card( $m['intro'], 1500 ), 'wrap' => true ];
		}
		foreach ( array_slice( $m['items'], 0, 10 ) as $i ) {
			$body[] = [
				'type'      => 'Container',
				'separator' => true,
				'items'     => [
					[ 'type' => 'TextBlock', 'text' => self::plain_card( self::severity( $i['severity'] ) . ': ' . $i['title'], 250 ), 'weight' => 'Bolder', 'wrap' => true ],
					[ 'type' => 'TextBlock', 'text' => self::plain_card( $i['detail'], 500 ), 'isSubtle' => true, 'wrap' => true, 'spacing' => 'None' ],
				],
			];
		}
		$more = self::more( $m, 10 );
		if ( $more ) {
			$body[] = [ 'type' => 'TextBlock', 'text' => $more, 'wrap' => true ];
		}
		return [
			'type'        => 'message',
			'attachments' => [ [
				'contentType' => 'application/vnd.microsoft.card.adaptive',
				'contentUrl'  => null,
				'content'     => [
					'$schema' => 'http://adaptivecards.io/schemas/adaptive-card.json',
					'type'    => 'AdaptiveCard',
					'version' => '1.4',
					'body'    => $body,
					'actions' => [ [ 'type' => 'Action.OpenUrl', 'title' => __( 'Open ALASTOR', 'alastor' ), 'url' => $m['link'] ] ],
				],
			] ],
		];
	}

	public static function discord_body( array $m ): array {
		$e      = static fn( string $t, int $max ) => (string) preg_replace( '/([\\\\*_~`|>#\[\]()@<])/u', '\\\\$1', self::cut( $t, $max ) );
		$fields = [];
		foreach ( array_slice( $m['items'], 0, 10 ) as $i ) {
			$fields[] = [
				'name'  => self::cut( $e( self::severity( $i['severity'] ) . ': ' . $i['title'], 110 ), 250 ),
				'value' => self::cut( $e( '' !== $i['detail'] ? $i['detail'] : '-', 180 ), 380 ),
			];
		}
		$more = self::more( $m, 10 );
		return [
			'username'         => 'ALASTOR',
			'allowed_mentions' => [ 'parse' => [] ],
			'embeds'           => [ [
				'title'       => self::cut( $m['subject'], 250 ),
				'url'         => $m['link'],
				'description' => self::cut( $e( $m['intro'], 700 ) . ( $more ? "\n" . $more : '' ), 1500 ),
				'fields'      => $fields,
				'timestamp'   => gmdate( 'c' ),
			] ],
		];
	}

	public static function telegram_body( array $m, string $chat ): array {
		$e    = static fn( string $t, int $max ) => htmlspecialchars( self::cut( $t, $max ), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' );
		$text = '<b>' . $e( $m['subject'], 250 ) . "</b>\n" . $e( $m['intro'], 700 ) . "\n";
		$used = 0;
		foreach ( $m['items'] as $i ) {
			$next = "\n<b>" . $e( self::severity( $i['severity'] ), 20 ) . '</b> ' . $e( $i['title'], 160 ) . "\n<code>" . $e( $i['detail'], 200 ) . '</code>';
			if ( $used >= 10 || strlen( $text . $next ) > 3500 ) {
				break;
			}
			$text .= $next;
			$used++;
		}
		$more  = self::more( $m, $used );
		$text .= ( $more ? "\n\n" . $e( $more, 200 ) : '' ) . "\n\n<a href=\"" . htmlspecialchars( $m['link'], ENT_QUOTES, 'UTF-8' ) . '">' . $e( __( 'Open ALASTOR', 'alastor' ), 60 ) . '</a>';
		return [ 'chat_id' => $chat, 'text' => $text, 'parse_mode' => 'HTML', 'link_preview_options' => [ 'is_disabled' => true ] ];
	}

	public static function severity( string $level ): string {
		return [
			'critical' => __( 'Critical', 'alastor' ),
			'high'     => __( 'High', 'alastor' ),
			'medium'   => __( 'Medium', 'alastor' ),
			'low'      => __( 'Low', 'alastor' ),
			'info'     => __( 'Info', 'alastor' ),
		][ $level ] ?? $level;
	}

	private static function more( array $m, int $shown ): string {
		$n = count( $m['items'] ) - $shown;
		/* translators: %d: number of items that are not listed. */
		return $n > 0 ? sprintf( _n( '%d more is listed in ALASTOR.', '%d more are listed in ALASTOR.', $n, 'alastor' ), $n ) : '';
	}

	private static function cut( string $text, int $max ): string {
		$text = trim( $text );
		return mb_strlen( $text ) > $max ? mb_substr( $text, 0, $max - 1 ) . "\u{2026}" : $text;
	}

	/** Adaptive Cards read a small part of Markdown; links and emphasis are made plain. */
	private static function plain_card( string $text, int $max ): string {
		return (string) preg_replace( '/([\\\\*_\[\]])/u', '\\\\$1', self::cut( $text, $max ) );
	}

	/** Adds what the status code means for this service, in words that help. */
	private static function explain( string $id, \WP_Error $e ): \WP_Error {
		$data = (array) $e->get_error_data();
		$code = (int) ( $data['http_status'] ?? 0 );
		$hint = match ( true ) {
			in_array( $code, [ 401, 403 ], true )      => __( 'The service refused it. The address or token may have been revoked.', 'alastor' ),
			in_array( $code, [ 404, 410 ], true )      => __( 'The address no longer exists. Create a new one in the service and enter it here.', 'alastor' ),
			400 === $code && 'telegram' === $id        => __( 'Telegram does not know this chat. Send the bot a message first, or add it to the group, and check the chat number.', 'alastor' ),
			429 === $code                              => __( 'The service asked to slow down. ALASTOR tries again later.', 'alastor' ),
			$code >= 500                               => __( 'The service has a problem. ALASTOR tries again later.', 'alastor' ),
			default                                    => '',
		};
		return new \WP_Error( 'alastor_channel', trim( $e->get_error_message() . ' ' . $hint ), [
			'status'      => 502,
			'http_status' => $code,
			'retry_after' => (int) ( $data['retry_after'] ?? 0 ),
		] );
	}
}
