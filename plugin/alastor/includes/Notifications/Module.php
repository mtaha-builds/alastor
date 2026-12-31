<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Notifications;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Audit;
use Alastor\Core\Crypto;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Http;
use Alastor\Core\Notifier;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Notification channels next to email, and the delivery log. The rules for
 * what is worth a message belong to the core ("notifications" section).
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'channels';
	}

	public function label(): string {
		return __( 'Notification channels', 'alastor' );
	}

	public function defaults(): array {
		$out = [
			'webhook_url'    => '',
			'webhook_secret' => '',
			'slack_url'      => '',
			'teams_url'      => '',
			'discord_url'    => '',
			'telegram_token' => '',
			'telegram_chat'  => '',
			'log_days'       => 60,
		];
		foreach ( Channels::IDS as $id ) {
			$out[ $id . '_enabled' ] = false;
			$out[ $id . '_min' ]     = 'info';
			$out[ $id . '_digest' ]  = false;
		}
		return $out;
	}

	/** The addresses let anyone who has them post, so they are secrets too. */
	public function secrets(): array {
		return [ 'webhook_url', 'webhook_secret', 'slack_url', 'teams_url', 'discord_url', 'telegram_token' ];
	}

	public function sanitize( array $in, array $old ): array {
		$raw = $in;
		$in  = Settings::coerce( $in, $this->defaults() );
		foreach ( [ 'webhook_url', 'slack_url', 'teams_url', 'discord_url' ] as $key ) {
			$url        = trim( is_string( $raw[ $key ] ?? '' ) ? (string) ( $raw[ $key ] ?? '' ) : '' );
			$in[ $key ] = $url;
			if ( '' === $url || Crypto::is_encrypted( $url ) ) {
				continue;
			}
			$problem = Channels::url_problem( strtok( $key, '_' ), $url );
			if ( $problem ) {
				throw new \InvalidArgumentException( $problem );
			}
		}
		$token = trim( is_string( $raw['telegram_token'] ?? '' ) ? (string) ( $raw['telegram_token'] ?? '' ) : '' );
		if ( '' !== $token && ! Crypto::is_encrypted( $token ) && ! preg_match( '/^\d{5,20}:[A-Za-z0-9_-]{30,80}$/', $token ) ) {
			throw new \InvalidArgumentException( __( 'This does not look like a Telegram bot token. BotFather shows it as numbers, a colon and a long text.', 'alastor' ) );
		}
		$in['telegram_token'] = $token;
		$in['telegram_chat']  = trim( $in['telegram_chat'] );
		if ( '' !== $in['telegram_chat'] && ! preg_match( '/^(-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{3,40})$/', $in['telegram_chat'] ) ) {
			throw new \InvalidArgumentException( __( 'The Telegram chat must be a number such as -1001234567890, or a public name such as @mychannel.', 'alastor' ) );
		}
		foreach ( Channels::IDS as $id ) {
			$in[ $id . '_min' ] = isset( Findings::SEVERITIES[ $in[ $id . '_min' ] ] ) ? $in[ $id . '_min' ] : 'info';
		}
		$in['log_days'] = max( 7, min( 365, $in['log_days'] ) );
		return $in;
	}

	public function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_deliveries (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  updated_at bigint(20) unsigned NOT NULL DEFAULT 0,
  channel varchar(20) NOT NULL DEFAULT '',
  kind varchar(20) NOT NULL DEFAULT '',
  subject varchar(255) NOT NULL DEFAULT '',
  items int(10) unsigned NOT NULL DEFAULT 0,
  state varchar(12) NOT NULL DEFAULT '',
  attempts int(10) unsigned NOT NULL DEFAULT 0,
  http_status int(10) unsigned NOT NULL DEFAULT 0,
  error text NULL,
  next_try bigint(20) unsigned NOT NULL DEFAULT 0,
  payload longtext NULL,
  PRIMARY KEY  (id),
  KEY created_at (created_at),
  KEY state_next (state,next_try)
) $charset;",
		];
	}

	public function boot(): void {
		Settings::seal( 'channels', $this->secrets() );
		Channels::allow_hosts();
		foreach ( Channels::IDS as $id ) {
			Notifier::register_channel( $id, Channels::label( $id ), static fn( array $m ) => Channels::deliver( $id, $m ), static fn() => Channels::ready( $id ) );
		}
		add_action( 'alastor_event', [ Log::class, 'on_event' ] );
		add_action( 'alastor_settings_saved', static function ( string $section ): void {
			if ( 'channels' === $section ) {
				Channels::allow_hosts();
			}
		} );
		add_action( 'alastor_rekey', [ Log::class, 'rekey' ] );
		add_action( Log::RETRY, [ Log::class, 'run_due' ] );
	}

	public function cron(): array {
		return [ 'alastor_channels_daily' => [ 'interval' => 'daily', 'callback' => [ Log::class, 'daily' ] ] ];
	}

	public function routes( Rest $r ): void {
		$r->get( '/channels', [ $this, 'overview_route' ] );
		$r->post( '/channels/test', [ $this, 'test' ], [ 'channel' => [ 'type' => 'string', 'required' => true ] ] );
		$r->post( '/channels/digest', [ $this, 'digest' ] );
		$r->post( '/channels/secret', [ $this, 'new_secret' ] );
		$r->get( '/channels/deliveries', static fn( \WP_REST_Request $q ) => Log::query( $q->get_params() ), [
			'page'     => 'integer',
			'per_page' => 'integer',
			'channel'  => 'string',
			'state'    => 'string',
		] );
		$r->post( '/channels/deliveries/{id}/retry', static fn( \WP_REST_Request $q ) => Log::retry( (int) $q['id'] ) );
	}

	public function overview_route(): array {
		$out = [];
		foreach ( Notifier::channels() as $c ) {
			$last  = Log::query( [ 'channel' => $c['id'], 'per_page' => 1 ] )['items'][0] ?? null;
			$out[] = $c + [ 'last' => $last, 'configured' => 'email' === $c['id'] || Channels::configured( $c['id'] ) ];
		}
		return [
			'channels'   => $out,
			'recipients' => Notifier::recipients(),
			'fallback'   => ! Settings::get( 'notifications.recipients', [] ),
			'next_flush' => wp_next_scheduled( 'alastor_notify_flush' ) ?: null,
			'waiting'    => Log::waiting(),
		];
	}

	public function test( \WP_REST_Request $q ): array|\WP_Error {
		$id = (string) $q['channel'];
		if ( 'email' !== $id && in_array( $id, Channels::IDS, true ) && ! Channels::configured( $id ) ) {
			return new \WP_Error( 'alastor_not_set_up', __( 'Enter and save the address of this channel first.', 'alastor' ), [ 'status' => 400 ] );
		}
		$ok = Notifier::test( $id );
		if ( is_wp_error( $ok ) ) {
			return 'email' === $id
				/* translators: %s: error text of the mail system. */
				? new \WP_Error( $ok->get_error_code(), sprintf( __( 'This server could not send the email: %s', 'alastor' ), $ok->get_error_message() ), $ok->get_error_data() )
				: $ok;
		}
		return [
			'ok'      => $ok,
			'message' => 'email' === $id
				? __( 'WordPress handed the email to the mail server. That does not prove it arrived, so look in the inbox and the spam folder.', 'alastor' )
				: __( 'The service accepted the message. Check that it shows up in the channel.', 'alastor' ),
		];
	}

	public function digest(): array {
		Notifier::digest( true );
		return [ 'ok' => true, 'message' => __( 'The summary was handed to every channel that takes summaries. The delivery log shows the result of each one.', 'alastor' ) ];
	}

	/** Makes a new signing secret. It is shown once; afterwards only that one is set. */
	public function new_secret(): array {
		$secret = 'alwh_' . bin2hex( random_bytes( 24 ) );
		Settings::update( 'channels', [ 'webhook_secret' => $secret ] );
		Audit::log( 'notification.key_changed', 'webhook', 'success', [], 'notice' );
		return [ 'value' => $secret ];
	}

	public function overview(): array {
		$bad = Log::failed_since( time() - 3 * DAY_IN_SECONDS );
		if ( ! $bad ) {
			return [];
		}
		return [
			'ahead' => [ [
				'label'  => __( 'Messages that did not go out', 'alastor' ),
				'value'  => $bad,
				'detail' => __( 'In the last 3 days. You may miss a warning.', 'alastor' ),
				'link'   => '#/notifications/log?state=failed',
				'level'  => 'attention',
			] ],
			'next'  => [ [
				'title'    => __( 'Repair the notifications', 'alastor' ),
				'why'      => __( 'ALASTOR could not send every message in the last 3 days, so a warning may not reach you.', 'alastor' ),
				'link'     => '#/notifications/log?state=failed',
				'priority' => 4,
			] ],
		];
	}

	public function privacy(): array {
		return [ [
			'data'        => __( 'Delivery log of notifications', 'alastor' ),
			'purpose'     => __( 'Shows whether warnings went out. It holds the subject and result. A message that still has to be sent again is kept until then, encrypted.', 'alastor' ),
			'stored'      => __( 'Database of this site', 'alastor' ),
			/* translators: %d: number of days. */
			'retention'   => sprintf( __( '%d days', 'alastor' ), (int) Settings::get( 'channels.log_days', 60 ) ),
			'leaves_site' => (bool) array_filter( Channels::IDS, [ Channels::class, 'ready' ] ),
		] ];
	}
}
