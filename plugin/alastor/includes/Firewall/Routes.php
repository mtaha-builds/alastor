<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Firewall;

use Alastor\Core\Audit;
use Alastor\Core\Findings;
use Alastor\Core\Ip;
use Alastor\Core\Plugin;
use Alastor\Core\Rest;
use Alastor\Core\Rules;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/** REST routes of the firewall screen. */
final class Routes {

	public function register( Rest $r ): void {
		$days = [ 'type' => 'integer', 'minimum' => 0, 'maximum' => 3650, 'default' => 0 ];
		$note = [ 'type' => 'string', 'default' => '', 'maxLength' => 300, 'sanitize_callback' => 'sanitize_text_field' ];

		$r->get( '/firewall/summary', [ $this, 'summary' ] );
		$r->get( '/firewall/events', static fn( $q ) => Log::query( $q->get_params() ) );
		$r->get( '/firewall/events/export', [ $this, 'export' ] );
		$r->get( '/firewall/events/{id}', [ $this, 'event' ] );
		$r->post( '/firewall/events/{id}/legit', [ $this, 'legit' ], [ 'days' => [ 'default' => 365 ] + $days, 'wide' => 'boolean', 'note' => $note ] );
		$r->post( '/firewall/events/{id}/attack', [ $this, 'attack' ] );

		$r->get( '/firewall/rules', [ $this, 'rules' ] );
		$r->post( '/firewall/rules/{rule}', [ $this, 'rule_mode' ], [ 'mode' => [ 'type' => 'string', 'enum' => [ 'default', 'off', 'monitor', 'block' ], 'required' => true ] ] );
		$r->post( '/firewall/custom', [ $this, 'save_custom' ], [ 'title' => 'string', 'action' => 'string', 'on' => 'boolean', 'conditions' => [ 'type' => 'array' ], 'custom_id' => 'integer' ] );
		$r->delete( '/firewall/custom/{id}', fn( $q ) => $this->removed( Custom::remove( (int) $q['id'] ), 'firewall.rule_removed', 'title' ) );

		$r->get( '/firewall/addresses', fn() => [ 'items' => array_map( [ $this, 'named' ], Lists::all() ), 'bans' => Bans::active(), 'mine' => Ip::client() ] );
		$r->post( '/firewall/addresses', [ $this, 'add_address' ], [ 'kind' => [ 'type' => 'string', 'enum' => [ 'allow', 'block' ], 'required' => true ], 'range' => [ 'type' => 'string', 'required' => true ], 'days' => $days, 'note' => $note ] );
		$r->delete( '/firewall/addresses/{id}', fn( $q ) => $this->removed( Lists::remove( (int) $q['id'] ), 'firewall.address_removed', 'range' ) );
		$r->delete( '/firewall/bans/{id}', [ $this, 'unban' ] );

		$r->get( '/firewall/exceptions', fn() => [ 'items' => array_map( fn( $e ) => $this->named( $e ) + [ 'title' => $this->title( $e['rule_id'] ) ], Exceptions::all() ) ] );
		$r->delete( '/firewall/exceptions/{id}', fn( $q ) => $this->removed( Exceptions::remove( (int) $q['id'] ), 'firewall.exception_removed', 'rule_id' ) );

		$r->post( '/firewall/test', [ $this, 'test' ], [ 'method' => 'string', 'uri' => [ 'type' => 'string', 'maxLength' => 4000 ], 'body' => [ 'type' => 'string', 'maxLength' => 100000 ], 'agent' => [ 'type' => 'string', 'maxLength' => 1000 ], 'ip' => 'string', 'rule' => [ 'type' => 'object' ] ] );

		$mode = [ 'mode' => [ 'type' => 'string', 'enum' => [ 'off', 'monitor', 'block' ], 'required' => true ] ];
		$r->confirmed( '/firewall/mode', [ $this, 'mode_preview' ], [ $this, 'mode_run' ], $mode );
		$r->post( '/firewall/suggestion/hide', static function (): array {
			Ready::hide();
			return [ 'ok' => true ];
		} );
		$on = [ 'on' => [ 'type' => 'boolean', 'required' => true ] ];
		$r->confirmed( '/firewall/loader', [ $this, 'loader_preview' ], [ $this, 'loader_run' ], $on );
		$r->get( '/firewall/early', static fn() => Early::report() );
		$r->confirmed( '/firewall/early', [ $this, 'early_preview' ], [ $this, 'early_run' ], $on );
		$r->post( '/firewall/early/keep', [ $this, 'early_keep' ] );
	}

	public function summary(): array {
		$rules = Rules::load( 'firewall/requests' );
		return Log::summary( 14 ) + [
			'mode'      => (string) Config::get( 'mode' ),
			'effective' => Config::mode(),
			'lockdown'  => Config::in_lockdown(),
			'disabled'  => Plugin::firewall_disabled(),
			'bans'      => Bans::count(),
			'lists'     => count( Lists::all() ),
			'exceptions' => count( Exceptions::all() ),
			'rules'     => count( $rules ),
			'patches'   => count( Patches::active() ),
			'version'   => Rules::versions( 'firewall/requests' )[0]['version'] ?? '',
			'proxy'     => Proxy::seen(),
			'loader'    => Loader::state(),
			'suggest'   => Ready::state(),
		];
	}

	public function export( \WP_REST_Request $q ): \WP_REST_Response {
		$rows = [ [ 'Reference', 'First time (UTC)', 'Last time (UTC)', 'Result', 'Rule', 'Reason', 'Score', 'Times', 'IP address', 'Method', 'Address', 'Browser' ] ];
		foreach ( range( 1, 25 ) as $page ) {
			$items = Log::query( [ 'page' => $page, 'per_page' => 200 ] + $q->get_params() )['items'];
			foreach ( $items as $e ) {
				$rows[] = [ $e['ref'], gmdate( 'Y-m-d H:i:s', $e['created_at'] ), gmdate( 'Y-m-d H:i:s', $e['last_at'] ), $e['action'], $e['rule_id'], $e['title'], $e['score'], $e['hits'], $e['ip'], $e['method'], $e['path'], $e['agent'] ];
			}
			if ( count( $items ) < 200 ) {
				break;
			}
		}
		return Rest::file( 'alastor-firewall-' . gmdate( 'Y-m-d' ) . '.csv', Rest::csv( $rows ), 'text/csv; charset=utf-8' );
	}

	public function event( \WP_REST_Request $q ): array|\WP_Error {
		$e = Log::get( (int) $q['id'] );
		if ( ! $e ) {
			return $this->gone();
		}
		$rules = Rules::load( 'firewall/requests' );
		foreach ( $e['matches'] as $i => $m ) {
			$e['matches'][ $i ]['description'] = (string) ( $rules[ $m['id'] ]['description'] ?? '' );
		}
		return $e + [
			'user'      => $e['user_id'] ? Findings::user_name( $e['user_id'] ) : '',
			'list'      => Lists::find( $e['ip'] ),
			'can_allow' => [] !== $this->allowable( $e ),
		];
	}

	/** One click: exceptions for exactly these rules, this address of the site and these fields. */
	public function legit( \WP_REST_Request $q ): array|\WP_Error {
		$e = Log::get( (int) $q['id'] );
		if ( ! $e ) {
			return $this->gone();
		}
		$matches = $this->allowable( $e );
		if ( ! $matches ) {
			return new \WP_Error( 'alastor_no_exception', __( 'This request was stopped by a list, a limit or your own rule. Change that instead.', 'alastor' ), [ 'status' => 409 ] );
		}
		$path = $q['wide'] ? '/*' : $e['path'];
		foreach ( $matches as $m ) {
			Exceptions::add( $m['id'], $path, $m['field'], (int) $q['days'], (string) $q['note'] );
		}
		Log::review( $e['id'], 'legit' );
		Ready::restart();
		if ( 'blocked' === $e['action'] ) {
			Bans::lift( $e['ip'] );
		}
		Audit::log( 'firewall.exception_added', $path, 'success', [ 'rules' => array_column( $matches, 'id' ), 'event' => $e['ref'], 'days' => (int) $q['days'] ], 'notice' );
		/* translators: %s: address of the site. */
		return [ 'ok' => true, 'message' => sprintf( __( 'Requests like this one to %s are allowed from now on.', 'alastor' ), $path ) ];
	}

	public function attack( \WP_REST_Request $q ): array|\WP_Error {
		$e = Log::get( (int) $q['id'] );
		if ( ! $e ) {
			return $this->gone();
		}
		Log::review( $e['id'], 'attack' );
		return [ 'ok' => true ];
	}

	public function rules(): array {
		$modes   = Config::rule_modes();
		$pick    = static fn( array $r ) => array_intersect_key( $r, array_flip( [ 'id', 'version', 'title', 'description', 'category', 'severity', 'confidence', 'score', 'targets' ] ) ) + [ 'mode' => $modes[ $r['id'] ] ?? 'default' ];
		$active  = Patches::active();
		$early   = 'on' === Loader::state();
		$patches = [];
		foreach ( Rules::load( 'firewall/patches' ) as $id => $p ) {
			$patches[] = [ 'id' => $id, 'title' => $p['title'], 'cve' => $p['cve'], 'name' => $p['name'], 'fixed' => $p['fixed'], 'effect' => $p['effect'], 'cves' => array_merge( [ $p['cve'] ], $p['also'] ?? [] ), 'source' => $p['source'] ?? '', 'waits' => ! empty( $p['early'] ) && ! $early, 'installed' => $active[ $id ] ?? '', 'mode' => $modes[ $id ] ?? 'default' ];
		}
		usort( $patches, static fn( $a, $b ) => ( '' === $a['installed'] ) <=> ( '' === $b['installed'] ) );
		return [ 'rules' => array_values( array_map( $pick, Rules::load( 'firewall/requests' ) ) ), 'patches' => $patches, 'custom' => Custom::all(), 'mode' => Config::mode(), 'patch_mode' => Config::patch_mode( Config::mode() ) ];
	}

	public function rule_mode( \WP_REST_Request $q ): array|\WP_Error {
		$id = (string) $q['rule'];
		if ( ! isset( Rules::load( 'firewall/requests' )[ $id ] ) && ! isset( Rules::load( 'firewall/patches' )[ $id ] ) ) {
			return $this->gone();
		}
		$modes = Config::rule_modes();
		unset( $modes[ $id ] );
		if ( 'default' !== $q['mode'] ) {
			$modes[ $id ] = $q['mode'];
		}
		Settings::update( 'firewall', [ 'rule_modes' => $modes ] );
		Audit::log( 'firewall.rule_mode', $id, 'success', [ 'mode' => $q['mode'] ], 'notice' );
		return [ 'ok' => true, 'mode' => $q['mode'] ];
	}

	public function save_custom( \WP_REST_Request $q ): array {
		$row = Custom::save( [ 'id' => (int) $q['custom_id'] ] + $q->get_params() );
		Audit::log( 'firewall.rule_saved', $row['title'], 'success', [ 'action' => $row['action'], 'on' => $row['on'] ], 'notice' );
		return $row;
	}

	public function add_address( \WP_REST_Request $q ): array {
		$row = Lists::add( $q['kind'], (string) $q['range'], (string) $q['note'], (int) $q['days'] );
		if ( 'allow' === $row['kind'] ) {
			foreach ( Bans::active() as $ban ) {
				if ( Ip::in_range( $ban['ip'], $row['range'] ) ) {
					Bans::lift( $ban['ip'] );
				}
			}
		}
		Audit::log( 'firewall.address_added', $row['range'], 'success', [ 'list' => $row['kind'] ], 'notice' );
		return $this->named( $row );
	}

	public function unban( \WP_REST_Request $q ): array|\WP_Error {
		$ban = Bans::get( (int) $q['id'] );
		if ( ! $ban ) {
			return $this->gone();
		}
		Bans::lift( $ban['ip'] );
		Audit::log( 'firewall.ban_lifted', $ban['ip'], 'success', [], 'notice' );
		return [ 'ok' => true ];
	}

	/** Runs the engine on a request that is only described, never sent. */
	public function test( \WP_REST_Request $q ): array {
		$body = (string) $q['body'];
		$json = str_starts_with( ltrim( $body ), '{' ) || str_starts_with( ltrim( $body ), '[' );
		$uri  = (string) ( $q['uri'] ?: '/' );
		$uri  = (string) preg_replace( '~^' . preg_quote( untrailingslashit( home_url() ), '~' ) . '~i', '', $uri );
		$ip   = Ip::normalize( (string) $q['ip'] );
		$data = [ 'method' => (string) ( $q['method'] ?: 'GET' ), 'uri' => $uri, 'ip' => $ip, 'headers' => [ 'user-agent' => (string) $q['agent'], 'content-type' => $json ? 'application/json' : 'application/x-www-form-urlencoded' ] ];
		if ( '' !== $body ) {
			$data['raw'] = $body;
		}
		$request = Request::make( $data );
		if ( is_array( $q['rule'] ) && $q['rule'] ) {
			$rule = [ 'id' => 0, 'title' => (string) ( $q['rule']['title'] ?? '' ), 'action' => 'block', 'conditions' => array_filter( (array) ( $q['rule']['conditions'] ?? [] ), static fn( $c ) => is_array( $c ) && '' !== trim( (string) ( $c['value'] ?? '' ) ) && in_array( $c['field'] ?? '', Custom::FIELDS, true ) && in_array( $c['op'] ?? '', Custom::OPS, true ) ) ];
			return [ 'fits' => (bool) $rule['conditions'] && null !== Custom::test( [ 'conditions' => array_values( $rule['conditions'] ) ] + $rule, $request ) ];
		}
		$start = hrtime( true );
		$found = Engine::inspect( $request );
		$took  = ( hrtime( true ) - $start ) / 1e6;
		return [
			'now'     => Engine::decide( $found, 'off' === Config::mode() ? 'monitor' : Config::mode() ),
			'block'   => Engine::decide( $found, 'block' )['action'],
			'list'    => Lists::find( $ip ),
			'partial' => $request->partial,
			'limit'   => Engine::LIMIT,
			'ms'      => round( $took, 2 ),
		];
	}

	public function mode_preview( \WP_REST_Request $q ): array {
		$from = time() - WEEK_IN_SECONDS;
		$n    = Log::count( 'monitored', $from );
		return match ( $q['mode'] ) {
			'block' => [
				'summary'    => __( 'Requests that look like attacks are refused from now on. Visitors then see a page with a reference number.', 'alastor' ),
				'changes'    => [
					/* translators: %s: number of requests. */
					$n ? sprintf( _n( '%s request of the last 7 days would have been blocked.', '%s requests of the last 7 days would have been blocked.', $n, 'alastor' ), number_format_i18n( $n ) ) : __( 'No request of the last 7 days would have been blocked.', 'alastor' ),
					/* translators: 1: number of requests, 2: minutes. */
					Config::get( 'bans' ) ? sprintf( __( 'An address is banned for %2$d minutes after %1$d blocked requests.', 'alastor' ), Config::get( 'ban_after' ), Config::get( 'ban_minutes' ) ) : __( 'Automatic bans are off.', 'alastor' ),
					__( 'Signed-in administrators are never blocked.', 'alastor' ),
				],
				'reversible' => true,
				'warnings'   => array_values( array_filter( [
					Log::query( [ 'action' => 'monitored', 'review' => 'new', 'per_page' => 1 ] )['total'] ? __( 'There are entries you have not looked at. If one of them is a real customer, mark it as legitimate first.', 'alastor' ) : null,
					__( 'Place a test order and send your forms afterwards.', 'alastor' ),
				] ) ),
			],
			'monitor' => [ 'summary' => __( 'Attacks are recorded but no longer blocked by rules. Addresses on your block list stay blocked.', 'alastor' ), 'changes' => [ __( 'Requests that are blocked now reach your plugins again.', 'alastor' ) ], 'reversible' => true, 'warnings' => [] ],
			default => [ 'summary' => __( 'No request is checked and nothing is recorded.', 'alastor' ), 'changes' => [ __( 'Block list, bans, limits, XML-RPC, REST and user-name controls stop too.', 'alastor' ) ], 'reversible' => true, 'warnings' => [ __( 'Monitor mode shows the same requests to your visitors as Off, and you still see attacks.', 'alastor' ) ] ],
		};
	}

	public function mode_run( \WP_REST_Request $q ): array {
		$old = (string) Config::get( 'mode' );
		Settings::update( 'firewall', [ 'mode' => $q['mode'] ] );
		Audit::log( 'firewall.mode_changed', (string) $q['mode'], 'success', [ 'from' => $old ], 'off' === $q['mode'] ? 'warning' : 'notice' );
		return [ 'ok' => true, 'message' => match ( $q['mode'] ) {
			'block'   => __( 'Blocking is on.', 'alastor' ),
			'monitor' => __( 'The firewall only records now.', 'alastor' ),
			default   => __( 'The firewall is off.', 'alastor' ),
		} ];
	}

	public function loader_preview( \WP_REST_Request $q ): array {
		return $q['on'] ? [
			'summary'    => __( 'The firewall checks visitors before any other plugin runs.', 'alastor' ),
			'changes'    => [ [ 'label' => __( 'New file', 'alastor' ), 'path' => 'wp-content/mu-plugins/alastor-firewall.php' ] ],
			'reversible' => true,
			'warnings'   => [ __( 'Requests from people who are signed in are checked a moment later, when WordPress knows who they are.', 'alastor' ) ],
		] : [
			'summary'    => __( 'The firewall starts together with the other plugins again.', 'alastor' ),
			'changes'    => [ [ 'label' => __( 'Deleted file', 'alastor' ), 'path' => 'wp-content/mu-plugins/alastor-firewall.php' ] ],
			'reversible' => true,
			'warnings'   => [],
		];
	}

	public function loader_run( \WP_REST_Request $q ): array|\WP_Error {
		$done = $q['on'] ? Loader::install() : Loader::remove();
		return is_wp_error( $done ) ? $done : [ 'ok' => true, 'message' => $q['on'] ? __( 'The firewall starts early from the next request on.', 'alastor' ) : __( 'The early start is off.', 'alastor' ) ];
	}

	public function early_preview( \WP_REST_Request $q ): array|\WP_Error {
		$files = static fn( string $label, array $names ): array => array_map( static fn( $n ) => [ 'label' => $label, 'path' => $n ], $names );
		if ( ! $q['on'] ) {
			return [
				'summary'    => __( 'The firewall starts inside WordPress again.', 'alastor' ),
				'changes'    => $files( __( 'Removed, or only the lines of ALASTOR removed', 'alastor' ), Early::report()['files'] ),
				'reversible' => true,
				'warnings'   => [],
			];
		}
		$no = Early::refusal();
		return '' !== $no ? new \WP_Error( 'alastor_early', $no, [ 'status' => 409 ] ) : [
			'summary'    => __( 'ALASTOR first tests the change in a folder of its own. Then a trial run of 15 minutes begins. If you do not confirm it, everything is taken back.', 'alastor' ),
			'changes'    => array_merge(
				$files( __( 'New file', 'alastor' ), [ Early::FILE, 'wp-content/alastor-early-.../' ] ),
				$files( __( 'A few lines at the top', 'alastor' ), [ '.htaccess' ] ),
				$files( __( 'A few lines at the top, only if your server needs them', 'alastor' ), [ '.user.ini' ] )
			),
			'reversible' => true,
			'warnings'   => [
				__( 'Write this down: if your site should ever not open, delete the file alastor-start.php in the main folder over FTP. Then nothing starts early any more.', 'alastor' ),
				__( 'If you use another security plugin with an own early start, leave this off.', 'alastor' ),
			],
		];
	}

	public function early_run( \WP_REST_Request $q ): array|\WP_Error {
		$done = $q['on'] ? Early::start() : Early::stop();
		return is_wp_error( $done ) ? $done : [ 'ok' => true, 'message' => $q['on'] ? __( 'The trial run has begun. Look at your site, then keep it.', 'alastor' ) : __( 'The start before WordPress is off.', 'alastor' ) ];
	}

	public function early_keep(): array|\WP_Error {
		$done = Early::keep();
		return is_wp_error( $done ) ? $done : [ 'ok' => true, 'message' => __( 'The firewall starts before WordPress from now on.', 'alastor' ) ];
	}

	/** Matches of an event that an exception can cover. */
	private function allowable( array $e ): array {
		$known = Rules::load( 'firewall/requests' ) + Rules::load( 'firewall/patches' );
		return array_values( array_filter( $e['matches'], static fn( $m ) => isset( $known[ $m['id'] ] ) ) );
	}

	private function title( string $id ): string {
		return (string) ( Rules::load( 'firewall/requests' )[ $id ]['title'] ?? Rules::load( 'firewall/patches' )[ $id ]['title'] ?? $id );
	}

	private function named( array $row ): array {
		return $row + [ 'user' => $row['by'] ? Findings::user_name( (int) $row['by'] ) : '', 'expired' => ! Config::alive( $row ) ];
	}

	private function removed( ?array $row, string $action, string $label ): array|\WP_Error {
		if ( ! $row ) {
			return $this->gone();
		}
		Audit::log( $action, (string) $row[ $label ], 'success', [], 'notice' );
		return [ 'ok' => true ];
	}

	private function gone(): \WP_Error {
		return new \WP_Error( 'alastor_gone', __( 'This entry no longer exists. Reload the list.', 'alastor' ), [ 'status' => 404 ] );
	}
}
