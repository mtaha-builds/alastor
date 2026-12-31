<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\LogExport;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Jobs;
use Alastor\Core\Plugin;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Sends a copy of the activity log to places that belong to the owner, so that
 * someone who breaks into this site cannot erase what was written before. The
 * copy makes the log tamper-evident: a later change shows in a comparison.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'logexport';
	}

	public function label(): string {
		return __( 'Log copies', 'alastor' );
	}

	public function defaults(): array {
		return [
			'compare'      => 'weekly',
			'inbox_days'   => 365,
			'inbox_max'    => 200000,
			'silent_hours' => 48,
		];
	}

	public function sanitize( array $in, array $old ): array {
		$in                 = Settings::coerce( $in, $this->defaults() );
		$in['compare']      = in_array( $in['compare'], [ 'off', 'daily', 'weekly' ], true ) ? $in['compare'] : 'weekly';
		$in['inbox_days']   = max( 30, min( 3650, $in['inbox_days'] ) );
		$in['inbox_max']    = max( 1000, min( 2000000, $in['inbox_max'] ) );
		$in['silent_hours'] = max( 26, min( 720, $in['silent_hours'] ) ); // The daily seal needs a day, and WP-Cron may be late.
		return $in;
	}

	public function schema( string $charset, string $prefix ): array {
		return [
			"CREATE TABLE {$prefix}alastor_export_targets (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  name varchar(80) NOT NULL DEFAULT '',
  type varchar(20) NOT NULL DEFAULT '',
  enabled tinyint(1) unsigned NOT NULL DEFAULT 0,
  config longtext NULL,
  secret longtext NULL,
  areas varchar(255) NOT NULL DEFAULT '',
  min_level varchar(10) NOT NULL DEFAULT 'info',
  people varchar(10) NOT NULL DEFAULT 'masked',
  started_at bigint(20) unsigned NOT NULL DEFAULT 0,
  start_id bigint(20) unsigned NOT NULL DEFAULT 0,
  read_to bigint(20) unsigned NOT NULL DEFAULT 0,
  sealed_to int(10) unsigned NOT NULL DEFAULT 0,
  map char(8) NOT NULL DEFAULT '',
  fails int(10) unsigned NOT NULL DEFAULT 0,
  next_try bigint(20) unsigned NOT NULL DEFAULT 0,
  batch int(10) unsigned NOT NULL DEFAULT 0,
  last_ok_at bigint(20) unsigned NOT NULL DEFAULT 0,
  last_error text NULL,
  last_error_at bigint(20) unsigned NOT NULL DEFAULT 0,
  sent_total bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  updated_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY enabled (enabled)
) $charset;",
			"CREATE TABLE {$prefix}alastor_export_queue (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  target_id bigint(20) unsigned NOT NULL DEFAULT 0,
  kind varchar(10) NOT NULL DEFAULT 'event',
  event_id bigint(20) unsigned NOT NULL DEFAULT 0,
  state varchar(10) NOT NULL DEFAULT 'waiting',
  tries int(10) unsigned NOT NULL DEFAULT 0,
  queued_at bigint(20) unsigned NOT NULL DEFAULT 0,
  sent_at bigint(20) unsigned NOT NULL DEFAULT 0,
  error text NULL,
  data text NULL,
  PRIMARY KEY  (id),
  UNIQUE KEY entry (target_id,kind,event_id),
  KEY waiting (target_id,state,id),
  KEY state_sent (state,sent_at)
) $charset;",
			"CREATE TABLE {$prefix}alastor_export_sources (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  key_id char(16) NOT NULL DEFAULT '',
  name varchar(80) NOT NULL DEFAULT '',
  secret longtext NULL,
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  last_at bigint(20) unsigned NOT NULL DEFAULT 0,
  alerted_at bigint(20) unsigned NOT NULL DEFAULT 0,
  conflicts bigint(20) unsigned NOT NULL DEFAULT 0,
  bytes bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY key_id (key_id)
) $charset;",
			"CREATE TABLE {$prefix}alastor_export_inbox (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  source_id bigint(20) unsigned NOT NULL DEFAULT 0,
  event_id bigint(20) unsigned NOT NULL DEFAULT 0,
  fingerprint char(64) NOT NULL DEFAULT '',
  created_at bigint(20) unsigned NOT NULL DEFAULT 0,
  received_at bigint(20) unsigned NOT NULL DEFAULT 0,
  action varchar(80) NOT NULL DEFAULT '',
  record longtext NULL,
  PRIMARY KEY  (id),
  UNIQUE KEY entry (source_id,event_id,fingerprint),
  KEY source_row (source_id,id),
  KEY received_at (received_at)
) $charset;",
		];
	}

	public function boot(): void {
		Sender::hooks();
		Hub::hooks();
		add_action( 'alastor_rekey', [ Targets::class, 'rekey' ] );
		add_filter( 'rest_authentication_errors', [ Inbox::class, 'keep_open' ], 210 );
		add_filter( 'rest_request_before_callbacks', [ $this, 'before_leaving' ], 10, 3 );
	}

	/** The hub that gets the copy hears about it before this site disconnects from it. Afterwards it would not listen. */
	public function before_leaving( mixed $result, mixed $handler, \WP_REST_Request $q ): mixed {
		if ( ! is_wp_error( $result ) && 'DELETE' === $q->get_method() && '/' . Rest::NS . '/fleet/link' === strtolower( untrailingslashit( $q->get_route() ) ) && true === Rest::allowed( $q ) && Targets::any() ) {
			foreach ( Targets::all( true ) as $t ) {
				if ( 'hub' === $t['type'] ) {
					Plugin::guard( 'log export', fn() => $this->goodbye( $t, 'hub_leaving' ), null );
				}
			}
		}
		return $result;
	}

	public function jobs(): array {
		return [ new CompareJob() ];
	}

	public function cron(): array {
		return [
			'alastor_logexport_tick'    => [ 'interval' => 'alastor_5min', 'callback' => [ self::class, 'tick' ] ],
			'alastor_logexport_daily'   => [ 'interval' => 'daily', 'callback' => [ self::class, 'daily' ] ],
			'alastor_logexport_compare' => [ 'interval' => Settings::get( 'logexport.compare', 'weekly' ), 'callback' => static function (): void {
				if ( CompareJob::targets() ) {
					Jobs::dispatch( CompareJob::TYPE, [ 'target_id' => 0 ], 'schedule' );
				}
			} ],
		];
	}

	public static function tick(): void {
		if ( Targets::any() ) {
			Sender::run( 20 );
		}
		Inbox::watch();
	}

	public static function daily(): void {
		Queue::prune();
		Inbox::daily();
	}

	/** The last entries still go, also the one that says ALASTOR was switched off. */
	public function deactivate(): void {
		if ( Targets::any() ) {
			add_action( 'shutdown', static function (): void {
				Plugin::guard( 'log export', static fn() => Sender::run( 5, 0, true ), null );
				wp_clear_scheduled_hook( Sender::SOON ); // The entry about the switch-off made an appointment that nobody would keep.
			}, 1101 );
		}
	}

	public function routes( Rest $r ): void {
		Targets::allow_hosts();
		if ( ! Plugin::disabled() ) {
			Inbox::routes();
			Hub::routes();
		}
		$page = [ 'page' => 'integer', 'per_page' => 'integer', 'search' => 'string' ];
		$body = [
			'name'      => 'string',
			'type'      => 'string',
			'config'    => 'object',
			'areas'     => [ 'type' => 'array', 'items' => [ 'type' => 'string' ] ],
			'min_level' => [ 'type' => 'string', 'enum' => Targets::LEVELS ],
			'people'    => [ 'type' => 'string', 'enum' => [ 'full', 'masked' ] ],
		];
		$r->get( '/logexport', [ $this, 'show' ] );
		$r->post( '/logexport/targets', fn( \WP_REST_Request $q ) => $this->save( $q, null ), $body );
		$r->post( '/logexport/targets/{id}', fn( \WP_REST_Request $q ) => $this->with( $q, fn( $t ) => $this->save( $q, $t ) ), $body );
		$r->get( '/logexport/targets/{id}/sample', fn( \WP_REST_Request $q ) => $this->with( $q, [ self::class, 'sample' ] ) );
		$r->post( '/logexport/targets/{id}/test', fn( \WP_REST_Request $q ) => $this->with( $q, [ $this, 'test' ] ) );
		$r->post( '/logexport/targets/{id}/send', fn( \WP_REST_Request $q ) => $this->with( $q, [ $this, 'send_now' ] ) );
		$r->confirmed( '/logexport/targets/{id}/enable', fn( \WP_REST_Request $q ) => $this->with( $q, fn( $t ) => $this->enable_preview( $t, (bool) $q['everything'] ) ), fn( \WP_REST_Request $q ) => $this->with( $q, fn( $t ) => $this->enable( $t, (bool) $q['everything'] ) ), [ 'everything' => 'boolean' ] );
		$r->confirmed( '/logexport/targets/{id}/disable', fn( \WP_REST_Request $q ) => $this->with( $q, static fn( $t ) => [
			/* translators: %s: name of the place. */
			'summary'    => sprintf( __( 'New entries are no longer copied to "%s".', 'alastor' ), $t['name'] ),
			'changes'    => [ __( 'A last entry tells the other place that the copy was turned off.', 'alastor' ), __( 'What was copied before stays there.', 'alastor' ) ],
			'reversible' => true,
			'warnings'   => [ __( 'Until you turn it on again, someone who breaks in could erase new entries without a trace outside.', 'alastor' ) ],
		] ), fn( \WP_REST_Request $q ) => $this->with( $q, fn( $t ) => $this->disable( $t ) ) );
		$r->confirmed( '/logexport/targets/{id}/delete', fn( \WP_REST_Request $q ) => $this->with( $q, static fn( $t ) => [
			/* translators: %s: name of the place. */
			'summary'    => sprintf( __( '"%s" is removed from this list, with its address and keys.', 'alastor' ), $t['name'] ),
			/* translators: %s: number of entries. */
			'changes'    => [ sprintf( __( 'Entries that still wait and will not be sent: %s', 'alastor' ), number_format_i18n( Queue::waiting( $t['id'] ) ) ), __( 'What was copied before stays at the other place. You can still compare it as a file.', 'alastor' ) ],
			'reversible' => false,
			'warnings'   => [],
		] ), fn( \WP_REST_Request $q ) => $this->with( $q, function ( $t ) {
			$told = $this->goodbye( $t, 'deleted' );
			Targets::delete( $t );
			return [ 'ok' => true, 'message' => __( 'Removed.', 'alastor' ) . self::untold( $told ) ];
		} ) );
		$r->get( '/logexport/queue', static fn( \WP_REST_Request $q ) => Queue::query( $q->get_params() ), $page + [ 'target_id' => 'integer', 'state' => [ 'type' => 'string', 'enum' => [ '', 'waiting', 'sent', 'refused' ] ] ] );
		$r->post( '/logexport/queue/{id}/retry', static fn( \WP_REST_Request $q ) => Queue::again( (int) $q['id'] ) ? [ 'ok' => true, 'message' => __( 'It is back in the queue and goes out with the next run.', 'alastor' ) ] : new \WP_Error( 'alastor_conflict', __( 'This entry does not need another attempt.', 'alastor' ), [ 'status' => 409 ] ) );
		$r->post( '/logexport/targets/{id}/retry', fn( \WP_REST_Request $q ) => $this->with( $q, static function ( $t ) {
			$n = Queue::again_all( $t['id'] );
			/* translators: %s: number of entries. */
			return [ 'ok' => true, 'message' => sprintf( _n( '%s entry is back in the queue.', '%s entries are back in the queue.', $n, 'alastor' ), number_format_i18n( $n ) ) ];
		} ) );
		$r->post( '/logexport/compare', [ $this, 'compare' ], [ 'text' => 'string' ] );
		$r->get( '/logexport/compare/last', static function (): array {
			$job = Jobs::last_completed( CompareJob::TYPE );
			return [ 'at' => $job?->finished_at, 'summary' => $job?->summary, 'places' => array_map( static fn( $t ) => [ 'id' => $t['id'], 'name' => $t['name'] ], CompareJob::targets() ) ];
		} );
		$r->get( '/logexport/seal', [ $this, 'seal_now' ] );
		$r->post( '/logexport/sources', static fn( \WP_REST_Request $q ) => Inbox::add( (string) $q['name'] ), [ 'name' => [ 'type' => 'string', 'required' => true ] ] );
		$r->get( '/logexport/sources/{id}/entries', static fn( \WP_REST_Request $q ) => Inbox::entries( (int) $q['id'], $q->get_params() ), $page );
		$r->confirmed( '/logexport/sources/{id}/delete', static function ( \WP_REST_Request $q ): array|\WP_Error {
			$s = Inbox::source( (int) $q['id'] );
			return ! $s ? self::gone() : [
				/* translators: %s: name of a site. */
				'summary'    => sprintf( __( 'The copy of the log of "%s" is deleted from this site.', 'alastor' ), $s['name'] ),
				/* translators: %s: number of entries. */
				'changes'    => [ sprintf( __( 'Entries that are deleted: %s', 'alastor' ), number_format_i18n( Inbox::entries( (int) $s['id'], [ 'per_page' => 1 ] )['total'] ) ), '' === (string) $s['secret'] ? __( 'As long as the copy is on at that site, new entries arrive here and start a new list. Turn it off there first.', 'alastor' ) : __( 'The connection code stops working at once.', 'alastor' ) ],
				'reversible' => false,
				'warnings'   => [ __( 'If you may still need these entries as evidence, keep them.', 'alastor' ) ],
			];
		}, static function ( \WP_REST_Request $q ): array|\WP_Error {
			$s = Inbox::source( (int) $q['id'] );
			if ( ! $s ) {
				return self::gone();
			}
			Inbox::remove( (int) $s['id'] );
			Audit::log( 'logexport.source_deleted', $s['name'], 'success', [], 'warning' );
			return [ 'ok' => true, 'message' => __( 'Deleted.', 'alastor' ) ];
		} );
	}

	private static function gone(): \WP_Error {
		return new \WP_Error( 'alastor_not_found', __( 'This entry no longer exists. Reload the page.', 'alastor' ), [ 'status' => 404 ] );
	}

	private function with( \WP_REST_Request $q, callable $do ): array|\WP_Error {
		$t = Targets::get( (int) $q['id'] );
		return $t ? $do( $t ) : self::gone();
	}

	public function show(): array {
		$types = [];
		foreach ( Targets::types() as $id => $label ) {
			$types[] = [ 'id' => $id, 'label' => $label ];
		}
		return [
			'targets'    => array_map( [ Targets::class, 'visible' ], Targets::all() ),
			'types'      => $types,
			'areas'      => Format::areas(),
			'sources'    => Inbox::sources(),
			'recipients' => \Alastor\Core\Notifier::recipients(),
			'sealed'     => (bool) Settings::get( 'activity.chain', false ),
			'https'      => 'https' === wp_parse_url( rest_url(), PHP_URL_SCHEME ),
			'at_once'    => function_exists( 'fastcgi_finish_request' ) || function_exists( 'litespeed_finish_request' ),
			'now'        => time(),
		];
	}

	private function save( \WP_REST_Request $q, ?array $old ): array {
		$in = array_intersect_key( $q->get_params(), array_flip( [ 'name', 'type', 'config', 'areas', 'min_level', 'people' ] ) );
		$off = false;
		$t  = Targets::save( $in, $old, function () use ( $old, &$off ): void {
			$off = true;
			$this->goodbye( $old, 'changed' ); // First, and to the old address with the old key.
		} );
		if ( ! $off ) {
			Audit::log( $old ? 'logexport.changed' : 'logexport.created', $t['name'], 'success', [ 'target' => $t['id'], 'type' => $t['type'] ], 'notice' );
		}
		return Targets::visible( $t );
	}

	/** The text that would leave the site, made from the newest entries that fit. */
	public static function sample( array $t ): array {
		global $wpdb;
		if ( 'email' === $t['type'] ) {
			$seal = Seal::today();
			$mail = Seal::mail( $seal, $t );
			$file = 'none' === ( $t['config']['attach'] ?? 'list' ) ? '' : Seal::file( $seal, $t['config']['attach'], $t['people'] );
			$rows = explode( "\n", $file );
			return [
				'real'  => true,
				'where' => Targets::where( $t, [] ),
				'parts' => array_values( array_filter( [
					[ 'label' => $mail['subject'], 'text' => $mail['text'] ],
					'' !== $file ? [ 'label' => $mail['name'], 'text' => implode( "\n", array_slice( $rows, 0, 6 ) ) . ( count( $rows ) > 7 ? "\n..." : '' ) ] : null,
				] ) ),
			];
		}
		$found = [];
		foreach ( (array) $wpdb->get_results( 'SELECT * FROM ' . Db::table( 'events' ) . ' ORDER BY id DESC LIMIT 500', ARRAY_A ) as $row ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			if ( Queue::matches( $row, $t ) ) {
				array_unshift( $found, $row );
				if ( count( $found ) >= 2 ) {
					break;
				}
			}
		}
		$docs = array_map( static fn( $row ) => Format::ecs( $row, $t['people'] ), $found ?: [ Format::own( 'log.test', __( 'If you can read this, copies of the log arrive here.', 'alastor' ) ) ] );
		$text = Sender::body( $t, $docs );
		if ( str_starts_with( $text, '{' ) && ! str_contains( rtrim( $text ), "\n" ) ) {
			$text = (string) wp_json_encode( json_decode( $text ), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
		}
		return [ 'real' => (bool) $found, 'where' => Targets::where( $t, Targets::secrets( $t ) ?? [] ), 'parts' => [ [ 'label' => __( 'Text that is sent', 'alastor' ), 'text' => $text ] ] ];
	}

	private function test( array $t ): array|\WP_Error {
		$ok = Sender::test( $t );
		Audit::log( 'logexport.tested', $t['name'], true === $ok ? 'success' : 'failed', [ 'target' => $t['id'] ] + ( is_wp_error( $ok ) ? [ 'error' => $ok->get_error_message() ] : [] ) );
		if ( is_wp_error( $ok ) ) {
			return new \WP_Error( $ok->get_error_code(), $ok->get_error_message(), [ 'status' => 502 ] );
		}
		return [ 'ok' => true, 'message' => match ( $t['type'] ) {
			'syslog' => __( 'The connection took the test entry. Syslog gives no receipt, so check on the server that it arrived.', 'alastor' ),
			'email'  => __( 'The mail server took the seal of today so far. Check that it is in your mailbox and not in the spam folder.', 'alastor' ),
			'site'   => __( 'The other site confirmed the test entry.', 'alastor' ),
			default  => __( 'The service accepted the test entry.', 'alastor' ),
		} ];
	}

	private function send_now( array $t ): array|\WP_Error {
		if ( ! $t['enabled'] ) {
			return new \WP_Error( 'alastor_conflict', __( 'Turn this copy on first.', 'alastor' ), [ 'status' => 409 ] );
		}
		$r = Sender::run( 15, $t['id'], true );
		if ( $r['busy'] ) {
			return [ 'ok' => true, 'message' => __( 'Entries are being sent right now.', 'alastor' ) ];
		}
		if ( $r['errors'] ) {
			return new \WP_Error( 'alastor_send', reset( $r['errors'] ), [ 'status' => 502 ] );
		}
		$left = Queue::waiting( $t['id'] );
		/* translators: %s: number of entries. */
		$text = $r['sent'] ? sprintf( _n( '%s entry sent.', '%s entries sent.', $r['sent'], 'alastor' ), number_format_i18n( $r['sent'] ) ) : __( 'Nothing was waiting.', 'alastor' );
		/* translators: %s: number of entries. */
		return [ 'ok' => true, 'message' => $left ? $text . ' ' . sprintf( __( 'Still waiting: %s. They follow in the background.', 'alastor' ), number_format_i18n( $left ) ) : $text ];
	}

	private function enable_preview( array $t, bool $everything ): array|\WP_Error {
		$secrets = Targets::secrets( $t );
		if ( null === $secrets ) {
			return new \WP_Error( 'alastor_not_set_up', __( 'The saved address or key can no longer be read. Enter it again.', 'alastor' ), [ 'status' => 409 ] );
		}
		$first   = ! $t['started_at'];
		$changes = [
			/* translators: %s: host name or address. */
			sprintf( __( 'Goes to: %s', 'alastor' ), Targets::where( $t, $secrets ) ),
			'email' === $t['type'] ? __( 'One message a day, shortly after midnight.', 'alastor' ) : ( ! $first ? __( 'It goes on where it stopped. Entries written since then are sent too.', 'alastor' ) : ( $everything ? __( 'Starts with everything that is in the log now.', 'alastor' ) : __( 'Starts with the next new entry.', 'alastor' ) ) ),
			'full' === $t['people'] ? __( 'User names and IP addresses are included.', 'alastor' ) : __( 'User names and email addresses are left out, and IP addresses are shortened. The number of the user account stays.', 'alastor' ),
			__( 'Passwords, tokens and keys are replaced by [redacted].', 'alastor' ),
		];
		$warn    = [];
		if ( 'full' === $t['people'] ) {
			$warn[] = __( 'Names and IP addresses are personal data. Mention this copy in your privacy policy if the law where you live asks for it.', 'alastor' );
		}
		if ( 'site' === $t['type'] ) {
			$warn[] = __( 'Best on another hosting account. If both sites share one account, someone who breaks into it reaches both.', 'alastor' );
		}
		if ( ! Settings::get( 'activity.chain' ) ) {
			$warn[] = __( 'The seal of the activity log is off, so the copy holds no chain hashes. You can turn it on in the settings of the activity log.', 'alastor' );
		}
		return [
			/* translators: %s: name of the place. */
			'summary'    => sprintf( __( 'New entries of the activity log are copied to "%s".', 'alastor' ), $t['name'] ),
			'changes'    => $changes,
			'reversible' => true,
			'warnings'   => $warn,
			'state'      => (string) $t['updated_at'],
		];
	}

	private function enable( array $t, bool $everything ): array {
		Targets::enable( $t, $everything );
		Audit::log( 'logexport.enabled', $t['name'], 'success', [ 'target' => $t['id'], 'type' => $t['type'], 'names' => $t['people'] ], 'notice' );
		return [ 'ok' => true, 'message' => __( 'The copy is on.', 'alastor' ) ];
	}

	private function disable( array $t ): array {
		$told = $this->goodbye( $t, 'disabled' );
		Targets::disable( $t );
		return [ 'ok' => true, 'message' => __( 'The copy is off.', 'alastor' ) . self::untold( $told ) ];
	}

	private static function untold( bool $told ): string {
		return $told ? '' : ' ' . __( 'The other place could not be told.', 'alastor' );
	}

	/** Sends what still waits and tells the other place before it goes quiet. */
	private function goodbye( array $t, string $what ): bool {
		Audit::log( 'logexport.' . $what, $t['name'], 'success', [ 'target' => $t['id'], 'type' => $t['type'], 'turned_off' => (bool) $t['enabled'] ], 'warning' );
		if ( ! $t['enabled'] ) {
			return true;
		}
		ignore_user_abort( true ); // Closing the connection does not stop the message.
		if ( 'email' !== $t['type'] ) {
			if ( class_exists( \Alastor\Activity\Chain::class ) && Settings::get( 'activity.chain' ) ) {
				\Alastor\Activity\Chain::seal();
			}
			for ( $i = 0; $i < 4 && Sender::run( 5, $t['id'], true )['busy']; $i++ ) {
				usleep( 500000 );
			}
		}
		return Sender::farewell( $t, $what );
	}

	public function compare( \WP_REST_Request $q ): array|\WP_Error {
		wp_raise_memory_limit( 'admin' );
		$text = (string) $q['text'];
		$file = $q->get_file_params()['file'] ?? null;
		$big  = new \WP_Error( 'alastor_too_large', __( 'The file is larger than 10 MB. Split it, or compare one day at a time.', 'alastor' ), [ 'status' => 413 ] );
		if ( is_array( $file ) ) {
			if ( in_array( (int) ( $file['error'] ?? 0 ), [ UPLOAD_ERR_INI_SIZE, UPLOAD_ERR_FORM_SIZE ], true ) || (int) ( $file['size'] ?? 0 ) > Compare::MAX_BYTES ) {
				return $big;
			}
			if ( ! empty( $file['error'] ) || ! is_uploaded_file( (string) $file['tmp_name'] ) ) {
				return new \WP_Error( 'alastor_upload', __( 'The file did not arrive. Try again.', 'alastor' ), [ 'status' => 400 ] );
			}
			$text .= "\n" . file_get_contents( $file['tmp_name'] ); // phpcs:ignore -- a local upload.
			$text  = ltrim( $text );
		}
		return strlen( $text ) > Compare::MAX_BYTES + MB_IN_BYTES ? $big : self::compare_text( $text );
	}

	public static function compare_text( string $text ): array|\WP_Error {
		$copy = Compare::parse( $text );
		if ( ! $copy['records'] && ! $copy['seals'] ) {
			return new \WP_Error( 'alastor_unreadable', __( 'No entries or seals of an ALASTOR log were found in this text. Use the line from the daily email, its attachment, or an export of the copied entries.', 'alastor' ), [ 'status' => 400 ] );
		}
		$sites = array_unique( array_filter( array_merge( array_column( $copy['records'], 'site' ), array_column( $copy['seals'], 'site' ) ) ) );
		if ( $sites && ! in_array( Format::host(), $sites, true ) ) {
			/* translators: %s: name of a site. */
			return new \WP_Error( 'alastor_other_site', sprintf( __( 'This copy is from %s. Compare it on that site.', 'alastor' ), implode( ', ', array_slice( $sites, 0, 3 ) ) ), [ 'status' => 400 ] );
		}
		$records = array_values( array_filter( $copy['records'], static fn( $r ) => '' === $r['site'] || Format::host() === $r['site'] ) );
		usort( $records, static fn( $a, $b ) => $a['id'] <=> $b['id'] );
		$s = Compare::begin();
		foreach ( array_chunk( $records, 1000 ) as $i => $part ) {
			$s = Compare::add( $s, $part, null, $copy['whole'] );
		}
		$seals  = array_map( [ Compare::class, 'seal' ], array_values( array_filter( $copy['seals'], static fn( $x ) => Format::host() === $x['site'] ) ) );
		$result = $records ? Compare::finish( $s ) : null;
		$differ = ( $result['differ'] ?? 0 ) + count( array_filter( $seals, static fn( $x ) => 'differs' === $x['state'] ) );
		Audit::log( 'logexport.compared', 'alastor_events', $differ ? 'failed' : 'success', [ 'entries' => count( $records ), 'seals' => count( $seals ), 'differences' => $differ ], $differ ? 'warning' : 'info' );
		return [ 'entries' => $result, 'seals' => $seals, 'differ' => $differ, 'cut' => $copy['cut'] ];
	}

	/** Everything that is in the log now, as a file for a safe place. Needs no setup at all. */
	public function seal_now(): \WP_REST_Response {
		if ( class_exists( \Alastor\Activity\Chain::class ) && Settings::get( 'activity.chain' ) ) {
			\Alastor\Activity\Chain::seal( 5000 );
		}
		if ( function_exists( 'set_time_limit' ) ) {
			// phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- A long job that the owner started.
			set_time_limit( 180 ); // A log with half a million entries takes a while.
		}
		$from = (int) $GLOBALS['wpdb']->get_var( 'SELECT MIN(created_at) FROM ' . Db::table( 'events' ) ); // phpcs:ignore
		$to   = time();
		$seal = [ 'day' => 'now', 'from' => $from, 'to' => $to ] + Seal::between( $from, $to );
		Audit::log( 'logexport.seal_downloaded', 'alastor_events', 'success', [ 'entries' => $seal['entries'] ] );
		return Rest::file( 'alastor-log-seal-' . wp_date( 'Y-m-d-His' ) . '.txt', Seal::file( $seal, 'list', 'masked' ) );
	}

	public function overview(): array {
		$on  = Targets::any() ? Targets::all( true ) : [];
		$bad = array_filter( $on, static fn( $t ) => $t['fails'] >= 3 );
		if ( $bad ) {
			$t = reset( $bad );
			return [
				/* translators: %s: name of the place. */
				'state' => [ 'level' => 'problem', 'text' => sprintf( __( 'The log is not reaching "%s".', 'alastor' ), $t['name'] ), 'checked_at' => $t['last_error_at'] ],
				'next'  => [ [ 'title' => __( 'Repair the copy of the activity log', 'alastor' ), 'why' => (string) $t['last_error'], 'link' => '#/logexport', 'priority' => 2 ] ],
			];
		}
		if ( $on ) {
			$last = max( array_column( $on, 'last_ok_at' ) );
			return [ 'state' => [ 'level' => $last ? 'ok' : 'unknown', 'text' => $last ? __( 'The activity log is copied to a place outside this site.', 'alastor' ) : __( 'The copy of the activity log is on. Nothing was sent yet.', 'alastor' ), 'checked_at' => $last ?: null ] ];
		}
		return [
			'state' => [ 'level' => 'unknown', 'text' => __( 'There is no copy of the activity log outside this site.', 'alastor' ), 'checked_at' => null ],
			'next'  => [ [ 'title' => __( 'Keep a copy of the log outside this site', 'alastor' ), 'why' => __( 'Someone who breaks in can delete the log here, but not a copy in your mailbox or on another site of yours.', 'alastor' ), 'link' => '#/logexport', 'priority' => 4 ] ],
		];
	}

	public function commands(): array {
		return [
			'log-send' => static function (): void {
				$r = Sender::run( 50, 0, true );
				if ( $r['busy'] ) {
					\Alastor\Core\Cli::error( 'Another process is sending right now.' );
				}
				if ( $r['errors'] ) {
					\Alastor\Core\Cli::error( implode( "\n", $r['errors'] ) );
				}
				\Alastor\Core\Cli::success( sprintf( '%d entries sent.', $r['sent'] ) );
			},
		];
	}

	public function privacy(): array {
		$rows = [];
		$all  = Targets::all();
		if ( $all ) {
			$rows[] = [
				'data'        => __( 'Places for the copy, with address and encrypted key, and which entry was sent when', 'alastor' ),
				'purpose'     => __( 'Sends each entry once, in order, and shows what is missing', 'alastor' ),
				'stored'      => __( 'Database of this site', 'alastor' ),
				'retention'   => __( 'Places until you remove them. Sent entries 7 days, refused ones 30 days, waiting ones until they are sent', 'alastor' ),
				'leaves_site' => false,
			];
		}
		foreach ( $all as $t ) {
			$seals  = 'email' === $t['type'] && 'entries' !== ( $t['config']['attach'] ?? '' );
			$rows[] = [
				'data'        => $seals ? __( 'Daily number of log entries with their checksums, times and actions, without user names or addresses', 'alastor' ) : ( 'full' === $t['people'] ? __( 'Copy of the activity log with user names and IP addresses', 'alastor' ) : __( 'Copy of the activity log with user numbers but without user names; IP addresses are shortened', 'alastor' ) ),
				'purpose'     => __( 'Keeps the log readable and comparable after a break-in', 'alastor' ),
				'stored'      => $t['name'] . ' (' . Targets::where( $t, Targets::secrets( $t ) ?? [] ) . ')',
				'retention'   => __( 'Set by that place', 'alastor' ),
				'leaves_site' => (bool) $t['enabled'],
			];
		}
		if ( Inbox::sources() ) {
			$rows[] = [
				'data'        => __( 'Copies of the activity logs of your other sites, with names and addresses if you chose that there', 'alastor' ),
				'purpose'     => __( 'Keeps them out of reach of someone who breaks into those sites', 'alastor' ),
				'stored'      => __( 'Database of this site', 'alastor' ),
				/* translators: %d: number of days. */
				'retention'   => sprintf( __( '%d days', 'alastor' ), (int) Settings::get( 'logexport.inbox_days', 365 ) ),
				'leaves_site' => false,
			];
		}
		return $rows;
	}
}
