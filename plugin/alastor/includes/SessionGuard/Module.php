<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\SessionGuard;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Audit;
use Alastor\Core\Cli;
use Alastor\Core\Plugin;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Notices when a login cookie is used by somebody else, and asks again before
 * changes that an intruder needs. Both parts only watch until the owner decides.
 */
final class Module extends \Alastor\Core\Module {

	/** Part that a confirmed request switches to "enforce" right now. */
	private static string $confirmed = '';

	private const PARTS = [ 'sessions' => 'mode', 'actions' => 'actions_mode' ];

	public function id(): string {
		return 'session_guard';
	}

	public function label(): string {
		return __( 'Session guard', 'alastor' );
	}

	public function defaults(): array {
		return [
			'mode'         => 'watch', // off, watch, enforce
			'level'        => 'balanced', // careful, balanced, relaxed
			'who'          => 'staff', // admins, staff, all
			'actions_mode' => 'watch',
			'actions'      => array_keys( Actions::all() ),
			'minutes'      => 15,
			'keep_days'    => 30,
		];
	}

	public function sanitize( array $in, array $old ): array {
		$in  = Settings::coerce( $in, $this->defaults() );
		$one = static fn( string $key, array $allowed ): string => in_array( $in[ $key ], $allowed, true ) ? $in[ $key ] : $old[ $key ];
		$out = [
			'mode'         => $one( 'mode', [ 'off', 'watch', 'enforce' ] ),
			'level'        => $one( 'level', array_keys( Score::LIMITS ) ),
			'who'          => $one( 'who', [ 'admins', 'staff', 'all' ] ),
			'actions_mode' => $one( 'actions_mode', [ 'off', 'watch', 'enforce' ] ),
			'actions'      => array_values( array_intersect( array_keys( Actions::all() ), $in['actions'] ) ),
			'minutes'      => max( 5, min( 120, $in['minutes'] ) ),
			'keep_days'    => max( 1, min( 180, $in['keep_days'] ) ),
		];
		foreach ( self::PARTS as $part => $key ) {
			if ( 'enforce' === $out[ $key ] && 'enforce' !== ( $old[ $key ] ?? '' ) && self::$confirmed !== $part ) {
				throw new \InvalidArgumentException( __( 'Start asking with the button on the Session guard page. It shows first how often people would have been asked.', 'alastor' ) );
			}
		}
		return $out;
	}

	public function schema( string $charset, string $prefix ): array {
		return Store::schema( $charset, $prefix );
	}

	public function boot(): void {
		Guard::hooks();
		Actions::hooks();
	}

	public function cron(): array {
		return [ 'alastor_session_guard_daily' => [ 'interval' => 'daily', 'callback' => static fn() => Store::prune( (int) Settings::get( 'session_guard.keep_days', 30 ) ) ] ];
	}

	public function routes( Rest $r ): void {
		$part    = [ 'part' => [ 'type' => 'string', 'enum' => array_keys( self::PARTS ), 'required' => true ] ];
		$session = [ 'session' => [ 'type' => 'string', 'pattern' => '^[0-9a-f]{24}$', 'required' => true ] ];
		$r->get( '/session-guard', [ $this, 'status' ] );
		$r->post( '/session-guard/mode', [ $this, 'set_mode' ], $part + [ 'mode' => [ 'type' => 'string', 'enum' => [ 'off', 'watch' ], 'required' => true ] ] );
		$r->confirmed( '/session-guard/enforce', [ $this, 'preview_enforce' ], [ $this, 'enforce' ], $part );
		$r->get( '/session-guard/sessions', [ $this, 'sessions' ] );
		$r->confirmed( '/session-guard/sessions/end', [ $this, 'preview_end' ], [ $this, 'end' ], $session );
		$r->confirmed( '/session-guard/release', [ $this, 'preview_release' ], [ $this, 'release' ], $session );
		$r->post( '/session-guard/confirm', [ $this, 'confirm' ], [ 'answer' => [ 'type' => 'string', 'required' => true ] ] );
		$r->get( '/session-guard/log', static fn( \WP_REST_Request $q ) => Store::query( $q->get_params() ), [ 'outcome' => [ 'type' => 'array', 'items' => [ 'type' => 'string' ] ], 'search' => 'string', 'page' => 'integer', 'per_page' => 'integer', 'orderby' => 'string', 'order' => 'string' ] );
		$r->confirmed( '/session-guard/log/clear',
			static fn() => [ 'summary' => __( 'All entries of the record are deleted. Sessions and settings stay as they are.', 'alastor' ), 'changes' => [], 'reversible' => false, 'warnings' => [] ],
			static function () {
				$n = Store::clear_log();
				Audit::log( 'session.record_cleared', 'session_guard', 'success', [ 'entries' => $n ], 'notice' );
				return [ 'ok' => true, 'message' => __( 'The record was deleted.', 'alastor' ) ];
			}
		);
	}

	public function status(): array {
		$at  = Guard::current();
		$row = $at ? Store::get( $at['id'] ) : null;
		$end = $row ? $row['confirmed_at'] + Actions::minutes() * MINUTE_IN_SECONDS : 0;
		$all = [];
		foreach ( Actions::all() as $id => [ $label, $about ] ) {
			$all[] = [ 'id' => $id, 'label' => $label, 'about' => $about ];
		}
		return [
			'settings' => Settings::section( 'session_guard' ),
			'actions'  => $all,
			'limits'   => Score::LIMITS,
			'since'    => Store::first() ?: null,
			'week'     => Store::totals( time() - WEEK_IN_SECONDS ),
			'paused'   => Store::paused(),
			'knows'    => [
				'country' => class_exists( \Alastor\Geo\Data::class ) && \Alastor\Geo\Data::ready(),
				'network' => class_exists( \Alastor\Networks\Data::class ) && \Alastor\Networks\Data::ready(),
				'https'   => is_ssl(),
			],
			'you'      => $at ? [ 'covered' => Guard::covers( $at['user'] ), 'confirmed_until' => $end > time() ? $end : null, 'kind' => Confirm::kind( $at['user'] ), 'url' => Answer::url() ] : null,
			'proxy'    => class_exists( \Alastor\Geo\Module::class ) ? \Alastor\Geo\Module::unknown_proxy() : '',
			'disabled' => Plugin::disabled(),
		];
	}

	/** Watched sessions, without those that ended in the meantime. */
	public function sessions(): array {
		$mine = Guard::current()['id'] ?? '';
		$out  = [];
		foreach ( Store::sessions() as $row ) {
			$user = get_userdata( $row['user_id'] );
			if ( ! $user || ! Store::alive( $row ) ) {
				Store::delete( $row['id'] );
				continue;
			}
			$place = array_column( $row['state']['places'], null, 'key' )[ $row['state']['last'] ] ?? null;
			$out[] = [
				'id'           => $row['id'],
				'user'         => $user->user_login,
				'role'         => implode( ', ', array_map( static fn( $r ) => translate_user_role( wp_roles()->role_names[ $r ] ?? $r ), $user->roles ) ),
				'browser'      => $row['state']['browsers'] ? Signals::name( $row['state']['pending']['browser'] ?? $row['state']['browsers'][0] ) : '',
				'ip'           => $row['ip'],
				'country'      => $place['country'] ?? '',
				'network'      => $place && $place['asn'] && class_exists( \Alastor\Networks\Data::class ) ? \Alastor\Networks\Data::label( $place['asn'] ) : '',
				'browsers'     => count( $row['state']['browsers'] ),
				'places'       => count( array_filter( $row['state']['places'], static fn( $p ) => $p['ok'] ) ),
				'paused_at'    => $row['paused_at'] ?: null,
				'score'        => $row['score'],
				'reasons'      => $row['paused_at'] ? Store::explain( $row['reasons'] ) : [],
				'confirmed_at' => $row['confirmed_at'] ?: null,
				'created_at'   => $row['created_at'],
				'seen_at'      => $row['seen_at'],
				'current'      => $row['id'] === $mine,
			];
		}
		return [ 'items' => $out, 'total' => count( $out ) ];
	}

	public function set_mode( \WP_REST_Request $q ): array {
		$key  = self::PARTS[ $q->get_param( 'part' ) ];
		$mode = $q->get_param( 'mode' );
		$old  = Settings::get( 'session_guard.' . $key );
		Settings::update( 'session_guard', [ $key => $mode ] );
		if ( 'mode' === $key && 'enforce' === $old ) {
			Store::release(); // Nobody is left waiting for a question that is no longer asked.
		}
		if ( $mode !== $old ) {
			Audit::log( 'session.guard_mode', $q->get_param( 'part' ), 'success', [ 'from' => $old, 'to' => $mode ], 'enforce' === $old ? 'warning' : 'notice' );
		}
		return $this->status();
	}

	public function preview_enforce( \WP_REST_Request $q ): array|\WP_Error {
		$part = $q->get_param( 'part' );
		$mode = Settings::get( 'session_guard.' . self::PARTS[ $part ] );
		if ( 'watch' !== $mode ) {
			return new \WP_Error( 'alastor_session_mode', 'enforce' === $mode ? __( 'This is on already.', 'alastor' ) : __( 'Watch first, then start asking.', 'alastor' ), [ 'status' => 409 ] );
		}
		$week     = Store::totals( time() - WEEK_IN_SECONDS )[ 'sessions' === $part ? 'would_ask' : 'would_confirm' ];
		$first    = Store::first();
		$warnings = [];
		if ( ! $first || $first > time() - 3 * DAY_IN_SECONDS ) {
			$warnings[] = __( 'The record covers less than three days, so it may not show everything that is normal here.', 'alastor' );
		}
		if ( 'sessions' === $part && class_exists( \Alastor\Geo\Module::class ) && '' !== \Alastor\Geo\Module::unknown_proxy() ) {
			$warnings[] = __( 'The site seems to be behind a proxy that is not entered in the general settings. Until then, only the browser is compared, not the place.', 'alastor' );
		}
		$warnings[] = __( 'Everybody who is asked needs the password, or the code of the two-step login. People who sign in only through another service can sign in again there instead.', 'alastor' );
		return [
			'summary'    => 'sessions' === $part
				? __( 'When a session suddenly looks very different, it is paused until its user confirms the password or second step. Other sessions go on.', 'alastor' )
				/* translators: %d: number of minutes. */
				: sprintf( _n( 'The chosen actions need a confirmation or sign-in from the last %d minute.', 'The chosen actions need a confirmation or sign-in from the last %d minutes.', Actions::minutes(), 'alastor' ), Actions::minutes() ),
			'changes'    => [
				[
					'label'  => __( 'Last 7 days', 'alastor' ),
					/* translators: 1: number of times, 2: number of users. */
					'detail' => sprintf( __( 'Would have asked: %1$s. Different users: %2$s.', 'alastor' ), number_format_i18n( $week['times'] ), number_format_i18n( $week['users'] ) ),
				],
				[ 'label' => __( 'Not affected', 'alastor' ), 'detail' => __( 'Visitors, application passwords, scheduled tasks and WP-CLI.', 'alastor' ) ],
			],
			'reversible' => true,
			'warnings'   => $warnings,
			'state'      => $mode,
		];
	}

	public function enforce( \WP_REST_Request $q ): array {
		$part            = $q->get_param( 'part' );
		self::$confirmed = $part;
		try {
			Settings::update( 'session_guard', [ self::PARTS[ $part ] => 'enforce' ] );
		} finally {
			self::$confirmed = '';
		}
		Audit::log( 'session.guard_mode', $part, 'success', [ 'from' => 'watch', 'to' => 'enforce' ], 'notice' );
		return [ 'ok' => true, 'message' => 'sessions' === $part ? __( 'Sessions that suddenly change are paused from now on.', 'alastor' ) : __( 'Important actions need a confirmation from now on.', 'alastor' ) ];
	}

	private static function row( \WP_REST_Request $q ): array|\WP_Error {
		$row  = Store::get( (string) $q->get_param( 'session' ) );
		$user = $row ? get_userdata( $row['user_id'] ) : false;
		return $user ? [ $row, $user ] : new \WP_Error( 'alastor_missing', __( 'This session has ended.', 'alastor' ), [ 'status' => 404 ] );
	}

	public function preview_end( \WP_REST_Request $q ): array|\WP_Error {
		$got = self::row( $q );
		if ( is_wp_error( $got ) ) {
			return $got;
		}
		[ $row, $user ] = $got;
		return [
			/* translators: %s: user name. */
			'summary'    => sprintf( __( 'This session of "%s" ends at once. The user has to sign in again in that browser.', 'alastor' ), $user->user_login ),
			'changes'    => [],
			'reversible' => false,
			'warnings'   => ( Guard::current()['id'] ?? '' ) === $row['id'] ? [ __( 'This is the session you are using now.', 'alastor' ) ] : [],
		];
	}

	public function end( \WP_REST_Request $q ): array|\WP_Error {
		$got = self::row( $q );
		if ( is_wp_error( $got ) ) {
			return $got;
		}
		[ $row, $user ] = $got;
		if ( ! class_exists( \Alastor\Login\Sessions::class ) || ! \Alastor\Login\Sessions::supported() ) {
			return new \WP_Error( 'alastor_sessions', __( 'This site keeps its sessions in a place of its own, so ALASTOR cannot end a single one.', 'alastor' ), [ 'status' => 409 ] );
		}
		\Alastor\Login\Sessions::end( $user->ID, $row['id'] );
		Store::delete( $row['id'] );
		return [ 'ok' => true, 'message' => __( 'The session was ended.', 'alastor' ) ];
	}

	public function preview_release( \WP_REST_Request $q ): array|\WP_Error {
		$got = self::row( $q );
		if ( is_wp_error( $got ) || ! $got[0]['paused_at'] ) {
			return is_wp_error( $got ) ? $got : new \WP_Error( 'alastor_session_free', __( 'This session is not paused.', 'alastor' ), [ 'status' => 409 ] );
		}
		return [
			/* translators: %s: user name. */
			'summary'    => sprintf( __( 'The session of "%s" goes on without a confirmation, in the browser and place that led to the pause.', 'alastor' ), $got[1]->user_login ),
			'changes'    => [],
			'reversible' => true,
			'warnings'   => [ __( 'Ask the user first, by phone or in person. If it was not the user, this lets the intruder back in. End the session instead.', 'alastor' ) ],
		];
	}

	public function release( \WP_REST_Request $q ): array|\WP_Error {
		$got = self::row( $q );
		if ( is_wp_error( $got ) ) {
			return $got;
		}
		Store::let_go( $got[0] );
		Guard::settled( $got[1], __( 'An administrator let the session go on.', 'alastor' ) );
		Audit::log( 'session.released', $got[1]->user_login, 'success', [ 'user_id' => $got[1]->ID ], 'warning' );
		return [ 'ok' => true, 'message' => __( 'The session goes on.', 'alastor' ) ];
	}

	/** The question inside the ALASTOR page. A paused session is asked on the login page. */
	public function confirm( \WP_REST_Request $q ): array|\WP_Error {
		$at = Guard::current();
		if ( ! $at ) {
			return new \WP_Error( 'alastor_session_none', __( 'This request has no session that could be confirmed.', 'alastor' ), [ 'status' => 409 ] );
		}
		$answer = (string) $q->get_param( 'answer' );
		$result = Confirm::check( $at['user'], $answer );
		if ( true === $result ) {
			Guard::confirmed( $at );
			return [ 'ok' => true, 'until' => time() + Actions::minutes() * MINUTE_IN_SECONDS ];
		}
		$ended = Confirm::counts( $result, $answer ) && Guard::wrong( $at );
		return new \WP_Error( $result->get_error_code(), $ended ? __( 'Too many wrong answers. This session has ended. Sign in again.', 'alastor' ) : wp_strip_all_tags( $result->get_error_message() ), [ 'status' => 400, 'ended' => $ended ] );
	}

	public function overview(): array {
		$set    = Settings::section( 'session_guard' );
		$week   = Store::totals( time() - WEEK_IN_SECONDS );
		$paused = 'enforce' === $set['mode'] ? Store::paused() : 0;
		$out    = [
			'state' => match ( true ) {
				/* translators: %d: number of sessions. */
				$paused > 0              => [ 'level' => 'attention', 'text' => sprintf( _n( '%d session is paused until its user confirms.', '%d sessions are paused until their users confirm.', $paused, 'alastor' ), $paused ) ],
				'enforce' === $set['mode'] => [ 'level' => 'ok', 'text' => __( 'Sessions that suddenly change are paused.', 'alastor' ) ],
				'watch' === $set['mode'] => [ 'level' => 'ok', 'text' => __( 'Sessions are watched. Nobody is asked yet.', 'alastor' ) ],
				default                  => [ 'level' => 'attention', 'text' => __( 'Sessions are not watched.', 'alastor' ) ],
			},
		];
		$hits = $week['asked']['times'] + $week['would_ask']['times'];
		if ( $hits ) {
			$out['back'] = [ [ 'label' => __( 'Sessions that suddenly changed, 7 days', 'alastor' ), 'value' => $hits, 'detail' => 'enforce' === $set['mode'] ? __( 'Paused until confirmed', 'alastor' ) : __( 'Recorded only', 'alastor' ), 'link' => '#/session-guard/record' ] ];
		}
		$first = Store::first();
		if ( 'watch' === $set['mode'] && $first && $first < time() - WEEK_IN_SECONDS ) {
			$out['next'] = [ [ 'title' => __( 'Decide about the session guard', 'alastor' ), 'why' => __( 'It has watched for a week. The record shows how often people would have been asked.', 'alastor' ), 'link' => '#/session-guard', 'priority' => 4 ] ];
		}
		return $out;
	}

	public function commands(): array {
		return [ 'session-guard' => [ $this, 'cli' ] ];
	}

	/** wp alastor session-guard [watch|off|release]. */
	public function cli( array $args, array $assoc ): void {
		$do = (string) ( $args[0] ?? '' );
		if ( in_array( $do, [ 'watch', 'off' ], true ) ) {
			Settings::update( 'session_guard', [ 'mode' => $do, 'actions_mode' => $do ] );
			Store::release();
			Audit::log( 'session.guard_mode', 'all', 'success', [ 'to' => $do ], 'warning' );
			Cli::success( 'watch' === $do ? __( 'The guard only watches now. All pauses have ended.', 'alastor' ) : __( 'The guard is off. All pauses have ended.', 'alastor' ) );
		} elseif ( 'release' === $do ) {
			/* translators: %d: number of sessions. */
			Cli::success( sprintf( __( 'Pauses ended: %d.', 'alastor' ), Store::release() ) );
		} elseif ( '' === $do ) {
			$s = Settings::section( 'session_guard' );
			Cli::line( sprintf( 'sessions: %s, actions: %s, paused now: %d', $s['mode'], $s['actions_mode'], Store::paused() ) );
		} else {
			Cli::error( 'Usage: wp alastor session-guard [watch|off|release]' );
		}
	}

	public function privacy(): array {
		$who  = [ 'admins' => __( 'administrators', 'alastor' ), 'all' => __( 'all users', 'alastor' ) ][ Settings::get( 'session_guard.who', 'staff' ) ] ?? __( 'users who can edit content or manage the site', 'alastor' );
		$days = (int) Settings::get( 'session_guard.keep_days', 30 );
		return [
			[
				/* translators: %s: a group of users. */
				'data'        => sprintf( __( 'For each session of %s: browser and version, operating system, last IP address, country and network of the last places, and a keyed hash of a browser cookie. No pages that were visited and no login token.', 'alastor' ), $who ),
				'purpose'     => __( 'Notices when somebody else uses a login cookie', 'alastor' ),
				'stored'      => __( 'In the database of this site', 'alastor' ),
				'retention'   => __( 'Until the session ends or expires', 'alastor' ),
				'leaves_site' => false,
			],
			[
				'data'        => __( 'Record of unusual sessions and confirmations: user name, IP address, browser, country, network, reasons and time', 'alastor' ),
				'purpose'     => __( 'Shows how often and why people were asked, or would have been', 'alastor' ),
				'stored'      => __( 'In the database of this site', 'alastor' ),
				/* translators: %d: number of days. */
				'retention'   => sprintf( _n( '%d day', '%d days', $days, 'alastor' ), $days ),
				'leaves_site' => false,
			],
			[
				'data'        => __( 'A cookie with a random value, "alastor_browser_…". It contains nothing about the user and is not used on other sites.', 'alastor' ),
				'purpose'     => __( 'Recognises the browser in which a session began', 'alastor' ),
				'stored'      => __( 'In the browser of the user', 'alastor' ),
				'retention'   => __( 'One year', 'alastor' ),
				'leaves_site' => false,
			],
		];
	}
}
