<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Persistence;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Audit;
use Alastor\Core\Cli;
use Alastor\Core\Findings;
use Alastor\Core\Jobs;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Return paths: how an attacker could stay on this site or come back.
 */
final class Module extends \Alastor\Core\Module {

	private const SOON = 'alastor_persistence_soon';

	public function id(): string {
		return 'persistence';
	}

	public function label(): string {
		return __( 'Return paths', 'alastor' );
	}

	public function defaults(): array {
		return [ 'schedule' => 'daily', 'quick' => true ];
	}

	public function sanitize( array $in, array $old ): array {
		$out = Settings::coerce( $in, $this->defaults() );
		if ( ! in_array( $out['schedule'], [ 'off', 'daily', 'weekly' ], true ) ) {
			throw new \InvalidArgumentException( __( 'Choose off, every day or every week.', 'alastor' ) );
		}
		return $out;
	}

	public function schema( string $charset, string $prefix ): array {
		return Store::schema( $charset, $prefix );
	}

	public function jobs(): array {
		return [ new CheckJob() ];
	}

	public function cron(): array {
		return [
			'alastor_persistence_full'  => [ 'interval' => Settings::get( 'persistence.schedule', 'daily' ), 'at' => '04:10', 'callback' => static fn() => Jobs::dispatch( CheckJob::TYPE, [], 'schedule' ) ],
			'alastor_persistence_quick' => [ 'interval' => Settings::get( 'persistence.quick', true ) ? 'hourly' : 'off', 'callback' => [ self::class, 'quick' ] ],
		];
	}

	public static function quick(): void {
		Jobs::dispatch( CheckJob::TYPE, [ 'quick' => true ], 'schedule' );
	}

	public function boot(): void {
		Actions::register();
		add_action( 'alastor_rekey', [ Store::class, 'rekey' ] );
		add_action( self::SOON, [ self::class, 'quick' ] );
		// A new administrator or application password should not wait an hour.
		foreach ( [ 'user_register', 'set_user_role', 'add_user_role', 'wp_create_application_password', 'granted_super_admin', 'activated_plugin' ] as $hook ) {
			add_action( $hook, static function (): void {
				if ( Settings::get( 'persistence.quick', true ) && Store::states() && ! wp_next_scheduled( self::SOON ) ) {
					wp_schedule_single_event( time() + 60, self::SOON );
				}
			} );
		}
		// A file that was moved to quarantine from its finding counts as removed.
		add_action( 'alastor_finding_status', static function ( ?array $f, string $from, string $to ): void {
			if ( $f && 'resolved' === $to && 'persistence' === $f['module'] && 'file' === $f['object_type'] && null === \Alastor\Core\Paths::safe( $f['object'] ) ) {
				$item = Store::by_finding( $f['id'] );
				if ( $item && 'gone' !== $item['state'] ) {
					Store::removed( $item['id'] );
				}
			}
		}, 10, 3 );
	}

	public function deactivate(): void {
		wp_clear_scheduled_hook( self::SOON );
	}

	public function routes( \Alastor\Core\Rest $r ): void {
		$r->get( '/persistence', [ $this, 'summary' ] );
		$r->get( '/persistence/map', static fn() => Map::build() );
		$r->get( '/persistence/items', static function ( \WP_REST_Request $q ): array {
			$out          = Store::query( $q->get_params() );
			$out['items'] = array_map( static fn( $i ) => $i + [ 'offered' => Actions::offered( $i ) ], $out['items'] );
			return $out;
		}, [ 'surface' => [ 'type' => 'array', 'items' => [ 'type' => 'string' ] ], 'state' => [ 'type' => 'array', 'items' => [ 'type' => 'string', 'enum' => [ 'known', 'new', 'changed', 'gone' ] ] ], 'search' => 'string', 'page' => 'integer', 'per_page' => 'integer', 'orderby' => 'string', 'order' => 'string' ] );
		$r->post( '/persistence/accept', static function ( \WP_REST_Request $q ): array {
			$n = Store::accept( (array) $q->get_param( 'ids' ) ?: [ -1 ] );
			Audit::log( 'persistence.accepted', 'persistence', 'success', [ 'count' => $n ], 'notice' );
			return [ 'accepted' => $n ];
		}, [ 'ids' => [ 'type' => 'array', 'required' => true, 'minItems' => 1, 'maxItems' => 500, 'items' => [ 'type' => 'integer', 'minimum' => 1 ] ] ] );
		$r->confirmed( '/persistence/snapshot', static function (): array {
			$n = Store::query( [ 'state' => [ 'new', 'changed', 'gone' ], 'per_page' => 1 ] )['total'];
			return [
				'summary'    => __( 'Everything as it is now becomes the state ALASTOR compares with.', 'alastor' ),
				/* translators: %d: number of entries. */
				'changes'    => [ sprintf( _n( '%d change is marked as known', '%d changes are marked as known', $n, 'alastor' ), $n ) ],
				'warnings'   => [ __( 'Do this only after you looked at the changes. What an attacker added would count as known too. Signs of suspicious code stay reported.', 'alastor' ) ],
				'reversible' => false,
				'state'      => (string) $n,
			];
		}, static function (): array {
			$n = Store::accept( [] );
			Audit::log( 'persistence.snapshot', 'persistence', 'success', [ 'count' => $n ], 'warning' );
			/* translators: %d: number of entries. */
			return [ 'ok' => true, 'message' => sprintf( _n( '%d change marked as known.', '%d changes marked as known.', $n, 'alastor' ), $n ) ];
		} );
		$with = static function ( callable $do ): callable {
			return static function ( \WP_REST_Request $q ) use ( $do ) {
				$item = Store::get( (int) $q['id'] );
				return $item ? $do( (string) $q['action'], $item ) : new \WP_Error( 'alastor_not_found', __( 'This entry no longer exists.', 'alastor' ), [ 'status' => 404 ] );
			};
		};
		$r->confirmed( '/persistence/items/{id}/{action}', $with( [ Actions::class, 'preview' ] ), $with( static function ( string $action, array $item ) {
			$done = Actions::run( $action, $item );
			if ( is_array( $done ) && $done['ok'] && ! empty( $done['status'] ) && $item['finding_id'] && 'file_vault' !== $action ) {
				$f = Findings::get( $item['finding_id'] );
				if ( $f && $f['open'] ) {
					Findings::set_status( $f['id'], $done['status'], $done['message'] );
				}
			}
			return $done;
		} ) );
		$r->get( '/persistence/copies', static fn() => [ 'items' => Store::copies() ] );
		$r->confirmed( '/persistence/copies/{id}/restore', static fn( $q ) => Actions::preview_undo( (int) $q['id'] ), static fn( $q ) => Actions::undo( (int) $q['id'] ) );
	}

	public function summary(): array {
		$states = Store::states();
		$counts = Store::counts();
		$open   = Findings::counts( 'type', [ 'module' => 'persistence', 'status' => 'open' ] );
		$list   = [];
		$known  = Surfaces::all();
		foreach ( $known as $id => $s ) {
			$st     = $states[ $id ] ?? [];
			$n      = $counts[ $id ] ?? [];
			$list[] = [
				'id'          => $id,
				'label'       => $s->label(),
				'group'       => $s->group(),
				'about'       => $s->about(),
				'often'       => $s->quick() && Settings::get( 'persistence.quick', true ) ? 'hourly' : Settings::get( 'persistence.schedule', 'daily' ),
				'snapshot_at' => $st['snapshot_at'] ?? null,
				'checked_at'  => $st['checked_at'] ?? null,
				'complete'    => (bool) ( $st['complete'] ?? false ),
				'problem'     => (string) ( $st['problem'] ?? '' ),
				'skipped'     => $st['skipped'] ?? [],
				'skipped_more' => (int) ( $st['skipped_more'] ?? 0 ),
				'items'       => ( $n['known'] ?? 0 ) + ( $n['new'] ?? 0 ) + ( $n['changed'] ?? 0 ),
				'changes'     => ( $n['new'] ?? 0 ) + ( $n['changed'] ?? 0 ) + ( $n['gone'] ?? 0 ),
				'open'        => $open[ 'persistence.' . $id ] ?? 0,
			];
		}
		$snap = array_filter( array_column( $list, 'snapshot_at' ) );
		$seen = array_filter( array_column( $list, 'checked_at' ) );
		return [
			'surfaces'    => $list,
			'open'        => array_sum( $open ),
			'returned'    => count( array_filter( Findings::query( [ 'module' => 'persistence', 'status' => 'open', 'per_page' => 500 ] )['items'], static fn( $f ) => $f['times_returned'] > 0 || str_ends_with( $f['rule_id'], '.back' ) ) ),
			'changes'     => array_sum( array_column( $list, 'changes' ) ),
			'snapshot_at' => $snap ? min( $snap ) : null,
			'checked_at'  => count( $seen ) === count( $list ) ? min( $seen ) : null,
			'unchecked'   => count( $list ) - count( $seen ),
			'schedule'    => Settings::get( 'persistence.schedule', 'daily' ),
			'outside'     => self::outside(),
		];
	}

	/** What no WordPress plugin can see. */
	private static function outside(): array {
		return [
			[ 'what' => __( 'Cron jobs of the server', 'alastor' ), 'where' => __( 'Hosting panel, "Cron jobs", or crontab -l over SSH', 'alastor' ) ],
			[ 'what' => __( 'FTP, SSH and hosting panel accounts', 'alastor' ), 'where' => __( 'Hosting panel; change those passwords too, and look at the authorized_keys file', 'alastor' ) ],
			[ 'what' => __( 'Database users and other databases', 'alastor' ), 'where' => __( 'Hosting panel, "Databases"', 'alastor' ) ],
			[ 'what' => __( 'Other sites in the same hosting account', 'alastor' ), 'where' => __( 'Check each of them. One infected site can infect the others again.', 'alastor' ) ],
			[ 'what' => __( 'Running processes and the main server configuration', 'alastor' ), 'where' => __( 'Ask your host', 'alastor' ) ],
			[ 'what' => __( 'DNS records and the domain account', 'alastor' ), 'where' => __( 'The company where the domain is registered', 'alastor' ) ],
			[ 'what' => __( 'Computers and email accounts of the people who manage the site', 'alastor' ), 'where' => __( 'Check them for malware. A stolen password opens a clean site again.', 'alastor' ) ],
		];
	}

	public function overview(): array {
		$states = Store::states();
		if ( ! $states ) {
			return [
				'state' => [ 'level' => 'unknown', 'text' => __( 'The return paths were not checked yet.', 'alastor' ), 'checked_at' => null ],
				'next'  => [ [ 'title' => __( 'Check the return paths', 'alastor' ), 'why' => __( 'The first check also takes the snapshot that later checks compare with.', 'alastor' ), 'link' => '#/persistence', 'priority' => 2 ] ],
			];
		}
		$by    = Findings::counts( 'severity', [ 'module' => 'persistence', 'status' => 'open' ] );
		$bad   = ( $by['critical'] ?? 0 ) + ( $by['high'] ?? 0 );
		$open  = $bad + ( $by['medium'] ?? 0 );
		$times = array_filter( array_column( $states, 'checked_at' ) );
		$out   = [
			/* translators: %d: number of findings. */
			'state' => [ 'level' => $bad ? 'problem' : ( $open ? 'attention' : 'ok' ), 'text' => $open ? sprintf( _n( '%d possible return path needs a look.', '%d possible return paths need a look.', $open, 'alastor' ), $open ) : __( 'No return path of medium or higher severity was found in the places ALASTOR can see.', 'alastor' ), 'checked_at' => $times ? min( $times ) : null ],
			'ahead' => [ [ 'label' => __( 'Possible return paths', 'alastor' ), 'value' => $open, 'detail' => __( 'Code or access that could let someone stay or come back', 'alastor' ), 'link' => '#/persistence', 'level' => $bad ? 'problem' : ( $open ? 'attention' : 'ok' ) ] ],
		];
		if ( $bad ) {
			$out['next'] = [ [ 'title' => __( 'Look at the return paths', 'alastor' ), 'why' => __( 'Close these before you clean anything else. Otherwise it can come back.', 'alastor' ), 'link' => '#/persistence', 'priority' => 1 ] ];
		}
		return $out;
	}

	public function commands(): array {
		return [
			// wp alastor return-paths [--quick]
			'return-paths' => static function ( array $args, array $assoc ): void {
				$id = Jobs::dispatch( CheckJob::TYPE, isset( $assoc['quick'] ) ? [ 'quick' => true ] : [], 'cli' );
				if ( is_wp_error( $id ) ) {
					Cli::error( $id->get_error_message() );
				}
				$job  = Jobs::run_to_end( $id );
				$rows = array_map( static fn( $f ) => [ 'id' => $f['id'], 'severity' => $f['severity'], 'finding' => $f['title'] ], Findings::query( [ 'module' => 'persistence', 'status' => 'open', 'per_page' => 200 ] )['items'] );
				if ( $rows ) {
					Cli::table( $rows, [ 'id', 'severity', 'finding' ], $assoc );
				}
				Cli::success( sprintf( '%d places checked (%s), %d open findings.', $job->summary['places'] ?? 0, $job->state, count( $rows ) ) );
			},
		];
	}

	public function privacy(): array {
		return [
			[ 'data' => __( 'Snapshot of the places where code or access can stay: file names and hashes, task names, accounts with administrative rights, some settings', 'alastor' ), 'purpose' => __( 'Shows what is new or changed', 'alastor' ), 'stored' => __( 'Database of this site', 'alastor' ), 'retention' => __( 'Until ALASTOR is removed', 'alastor' ), 'leaves_site' => false ],
			[ 'data' => __( 'Encrypted copies of tasks, options, rights and application password records that were removed', 'alastor' ), 'purpose' => __( 'Undo', 'alastor' ), 'stored' => __( 'Database of this site', 'alastor' ), 'retention' => __( 'Until ALASTOR is removed', 'alastor' ), 'leaves_site' => false ],
		];
	}
}
