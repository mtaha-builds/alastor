<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Spam;

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception texts are not output. The place that shows a message escapes it.

use Alastor\Core\Audit;
use Alastor\Core\Plugin;
use Alastor\Core\Rest;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Finds spam in comments and registrations on this server, without an outside
 * service, a puzzle or a cookie.
 */
final class Module extends \Alastor\Core\Module {

	public function id(): string {
		return 'spam';
	}

	public function label(): string {
		return __( 'Spam check', 'alastor' );
	}

	public function defaults(): array {
		return [ 'mode' => 'watch', 'comments' => true, 'registration' => true, 'forms' => [], 'form_cf7' => 'watch', 'form_wpforms' => 'watch', 'form_woo' => 'watch', 'min_seconds' => 3, 'max_days' => 60, 'keep_days' => 60 ];
	}

	public function sanitize( array $in, array $old ): array {
		$mode = static fn( string $key ): string => in_array( $in[ $key ] ?? '', [ 'off', 'watch', 'on' ], true ) ? $in[ $key ] : 'watch';
		return [
			'mode'         => in_array( $in['mode'], [ 'off', 'watch', 'on' ], true ) ? $in['mode'] : 'watch',
			'comments'     => (bool) $in['comments'],
			'registration' => (bool) $in['registration'],
			'forms'        => self::actions( $in['forms'] ?? [] ),
			'form_cf7'     => $mode( 'form_cf7' ),
			'form_wpforms' => $mode( 'form_wpforms' ),
			'form_woo'     => $mode( 'form_woo' ),
			'min_seconds'  => max( 1, min( 30, (int) $in['min_seconds'] ) ),
			'max_days'     => max( 7, min( 365, (int) $in['max_days'] ) ),
			'keep_days'    => max( 7, min( 365, (int) $in['keep_days'] ) ),
		];
	}

	/** Names of form actions, as they appear in the address or the field "action". */
	private static function actions( mixed $names ): array {
		$out = [];
		foreach ( is_array( $names ) ? $names : [] as $name ) {
			$name = is_scalar( $name ) ? trim( (string) $name ) : '';
			if ( '' === $name ) {
				continue;
			}
			if ( ! preg_match( '/^[A-Za-z0-9_.:-]{2,100}$/D', $name ) ) {
				/* translators: %s: what the user entered. */
				throw new \InvalidArgumentException( sprintf( __( '"%s" is not the name of a form action. It has only letters, digits and the signs _ - . :', 'alastor' ), mb_substr( $name, 0, 60 ) ) );
			}
			$out[] = $name;
		}
		return array_slice( array_values( array_unique( $out ) ), 0, 20 );
	}

	public function schema( string $charset, string $prefix ): array {
		return [ ...Log::schema( $charset, $prefix ), Allowed::schema( $charset, $prefix ) ];
	}

	public function boot(): void {
		Check::hooks();
		add_filter( 'wp_privacy_personal_data_exporters', static fn( $list ) => (array) $list + [ 'alastor-spam' => [ 'exporter_friendly_name' => __( 'ALASTOR spam check', 'alastor' ), 'callback' => [ self::class, 'export' ] ] ] );
		// First in the list: WordPress removes the email address from the comments, and then they cannot be found any more.
		add_filter( 'wp_privacy_personal_data_erasers', static fn( $list ) => [ 'alastor-spam' => [ 'eraser_friendly_name' => __( 'ALASTOR spam check', 'alastor' ), 'callback' => [ self::class, 'erase' ] ] ] + (array) $list, 99 );
		add_action( 'admin_init', static function (): void {
			if ( function_exists( 'wp_add_privacy_policy_content' ) ) {
				wp_add_privacy_policy_content( __( 'ALASTOR spam check', 'alastor' ), '<p>' . esc_html__( 'Comments, registrations and messages from forms are checked for spam on this server. Nothing is sent to another service and no cookie is set. For comments that look like spam we store the result of the check with its reasons. For forms and registrations we store only how often that happened and why, not who sent it or what it said. To recognise repeated messages we store a keyed hash of the text. If we confirm that a comment is not spam, we store a keyed hash and a shortened form of the email address, so that later comments are accepted.', 'alastor' ) . '</p>' );
			}
		} );
	}

	public function cron(): array {
		return [ 'alastor_spam_daily' => [ 'interval' => 'daily', 'callback' => static fn() => Log::prune( (int) Settings::get( 'spam.keep_days', 60 ) ) ] ];
	}

	public function routes( Rest $r ): void {
		$list = [ 'type' => 'array', 'items' => [ 'type' => 'string' ] ];
		$r->get( '/spam', [ $this, 'status' ] );
		$r->post( '/spam/mode', fn( \WP_REST_Request $q ) => $this->set_mode( (string) $q['mode'] ), [ 'mode' => [ 'type' => 'string', 'enum' => [ 'off', 'watch' ], 'required' => true ] ] );
		$r->confirmed( '/spam/on', [ $this, 'preview_on' ], fn() => $this->set_mode( 'on' ) + [ 'ok' => true, 'message' => __( 'The spam check is on.', 'alastor' ) ] );
		$r->get( '/spam/log', static fn( \WP_REST_Request $q ) => Log::query( $q->get_params() ), [ 'kind' => $list, 'verdict' => $list, 'page' => 'integer', 'per_page' => 'integer', 'orderby' => 'string', 'order' => 'string' ] );
		$r->confirmed( '/spam/log/{id}/allow', fn( \WP_REST_Request $q ) => $this->preview( (int) $q['id'], 'not_spam' ), fn( \WP_REST_Request $q ) => $this->decide( (int) $q['id'], 'not_spam' ) );
		$r->confirmed( '/spam/log/{id}/spam', fn( \WP_REST_Request $q ) => $this->preview( (int) $q['id'], 'spam' ), fn( \WP_REST_Request $q ) => $this->decide( (int) $q['id'], 'spam' ) );
		$r->get( '/spam/allowed', static fn( \WP_REST_Request $q ) => Allowed::query( (int) ( $q['page'] ?? 1 ), (int) ( $q['per_page'] ?? 25 ) ), [ 'page' => 'integer', 'per_page' => 'integer' ] );
		$r->post( '/spam/allowed', static function ( \WP_REST_Request $q ) {
			$done = Allowed::add( (string) $q['value'] );
			if ( true === $done ) {
				Audit::log( 'spam.allowed_added', 'spam', 'success', [ 'entry' => str_contains( (string) $q['value'], '@' ) ? Allowed::mask( strtolower( trim( (string) $q['value'] ) ) ) : strtolower( trim( (string) $q['value'] ) ) ] );
			}
			return true === $done ? [ 'ok' => true ] : $done;
		}, [ 'value' => [ 'type' => 'string', 'required' => true ] ] );
		$r->delete( '/spam/allowed/{id}', static function ( \WP_REST_Request $q ) {
			if ( ! Allowed::remove( (int) $q['id'] ) ) {
				return new \WP_Error( 'alastor_missing', __( 'This entry does not exist any more.', 'alastor' ), [ 'status' => 404 ] );
			}
			Audit::log( 'spam.allowed_removed', 'spam', 'success', [ 'id' => (int) $q['id'] ] );
			return [ 'ok' => true ];
		} );
	}

	public function status(): array {
		return [
			'settings'     => Settings::section( 'spam' ),
			'hold'         => Score::HOLD,
			'spam'         => Score::SPAM,
			'week'         => Log::totals( time() - WEEK_IN_SECONDS ),
			'disabled'     => Plugin::disabled(),
			'registration' => (bool) get_option( 'users_can_register' ),
			'multisite'    => is_multisite(),
			'allowed'      => Allowed::count(),
			'plugins'      => array_keys( Forms::active() ),
		];
	}

	private function set_mode( string $mode ): array {
		$old = Settings::get( 'spam.mode', 'watch' );
		Settings::update( 'spam', [ 'mode' => $mode ] );
		if ( $old !== $mode ) {
			Audit::log( 'spam.mode', 'spam', 'success', [ 'from' => $old, 'to' => $mode ], 'notice' );
		}
		return $this->status();
	}

	public function preview_on(): array {
		$t       = Log::totals( time() - 30 * DAY_IN_SECONDS, [ 'note', ...Forms::watched() ] );
		$changes = [
			/* translators: %d: number of points. */
			sprintf( __( 'Comments with %d points or more wait for your decision.', 'alastor' ), Score::HOLD ),
			/* translators: %d: number of points. */
			sprintf( __( 'Comments with %d points or more go to the spam folder of WordPress. They are not deleted.', 'alastor' ), Score::SPAM ),
			/* translators: %d: number of points. */
			sprintf( __( 'Registrations with %d points or more are refused with a message that says what to do.', 'alastor' ), Score::HOLD ),
		];
		$names = Forms::active();
		$quiet = array_intersect_key( $names, array_flip( Forms::watched() ) );
		$acts  = array_diff_key( $names, $quiet );
		if ( $acts ) {
			/* translators: %s: names of plugins. */
			$changes[] = sprintf( __( 'Forms of these plugins are refused when the way they were sent is suspicious, and the visitor is told what to do: %s.', 'alastor' ), implode( ', ', $acts ) );
		}
		if ( $quiet ) {
			/* translators: %s: names of plugins. */
			$changes[] = sprintf( __( 'Forms of these plugins are never refused, as set in the settings: %s.', 'alastor' ), implode( ', ', $quiet ) );
		}
		$warnings = [];
		if ( 0 === $t['watched'] ) {
			$warnings[] = __( 'Nothing was recorded in the last 30 days, so there is nothing yet by which to judge the check on your site.', 'alastor' );
		} else {
			/* translators: %d: number of messages. */
			$changes[] = sprintf( _n( 'In the last 30 days this would have affected %d message. It is in the log.', 'In the last 30 days this would have affected %d messages. They are in the log.', $t['watched'], 'alastor' ), $t['watched'] );
		}
		if ( $t['wrong_watched'] > 0 ) {
			/* translators: %d: number of messages. */
			$warnings[] = sprintf( _n( 'You marked %d of them as "not spam".', 'You marked %d of them as "not spam".', $t['wrong_watched'], 'alastor' ), $t['wrong_watched'] );
		}
		return [ 'summary' => __( 'From now on the check acts on what it finds. You can go back to watching at any time.', 'alastor' ), 'changes' => $changes, 'reversible' => true, 'warnings' => $warnings ];
	}

	/** @return array{0:array,1:?\WP_Comment}|\WP_Error */
	private function entry( int $id, string $state ): array|\WP_Error {
		$entry   = Log::get( $id );
		$comment = $entry && $entry['comment_id'] ? get_comment( $entry['comment_id'] ) : null;
		if ( ! $entry || ( $entry['comment_id'] && ! $comment ) ) {
			return new \WP_Error( 'alastor_missing', __( 'This entry or its comment does not exist any more.', 'alastor' ), [ 'status' => 404 ] );
		}
		if ( ! $comment && ( 'spam' === $state || '' === $entry['domain'] ) ) {
			return new \WP_Error( 'alastor_nothing', __( 'There is nothing to change for this entry. The person can send the form again.', 'alastor' ), [ 'status' => 409 ] );
		}
		return [ $entry, $comment ];
	}

	public function preview( int $id, string $state ): array|\WP_Error {
		$found = $this->entry( $id, $state );
		if ( is_wp_error( $found ) ) {
			return $found;
		}
		[ $entry, $comment ] = $found;
		$changes = [];
		if ( ! $comment ) {
			/* translators: %s: domain name. */
			$changes[] = sprintf( __( 'Email addresses at %s no longer count as short-lived.', 'alastor' ), $entry['domain'] );
		} elseif ( 'spam' === $state ) {
			$changes[] = __( 'The comment goes to the spam folder of WordPress.', 'alastor' );
			$changes[] = __( 'The same text counts as known spam from now on.', 'alastor' );
			$changes[] = __( 'If the email address of the author is on the allowed list, it is removed from it.', 'alastor' );
		} else {
			if ( 'approved' !== wp_get_comment_status( $comment ) ) {
				$changes[] = __( 'The comment is published.', 'alastor' );
			}
			if ( is_email( $comment->comment_author_email ) ) {
				/* translators: %s: shortened email address. */
				$changes[] = sprintf( __( 'Comments with the email address %s pass without a check from now on.', 'alastor' ), Allowed::mask( $comment->comment_author_email ) );
			}
			$changes[] = __( 'The same text no longer counts as repeated.', 'alastor' );
		}
		return [ 'summary' => '', 'changes' => $changes, 'reversible' => true, 'warnings' => [], 'state' => md5( $entry['state'] . ( $comment ? $comment->comment_approved . $comment->comment_content : '' ) ) ];
	}

	public function decide( int $id, string $state ): array|\WP_Error {
		$found = $this->entry( $id, $state );
		if ( is_wp_error( $found ) ) {
			return $found;
		}
		[ $entry, $comment ] = $found;
		if ( ! $comment ) {
			$done = Allowed::add( $entry['domain'], in_array( $entry['kind'], [ 'register', 'woo' ], true ) ? 'register' : 'form' );
			if ( is_wp_error( $done ) ) {
				return $done;
			}
			Log::decide( $id, $state );
			Audit::log( 'spam.allowed_added', 'spam', 'success', [ 'entry' => $entry['domain'] ] );
			return [ 'ok' => true, 'message' => __( 'The domain is allowed from now on.', 'alastor' ) ];
		}
		$cid = (int) $comment->comment_ID;
		if ( 'spam' === $state ) {
			if ( 'spam' !== wp_get_comment_status( $cid ) && ! wp_spam_comment( $cid ) ) {
				return new \WP_Error( 'alastor_failed', __( 'WordPress could not change the comment.', 'alastor' ), [ 'status' => 500 ] );
			}
		} else {
			match ( wp_get_comment_status( $cid ) ) {
				'trash' => wp_untrash_comment( $cid ),
				'spam'  => wp_unspam_comment( $cid ),
				default => null,
			};
			if ( 'approved' !== wp_get_comment_status( $cid ) && true !== wp_set_comment_status( $cid, 'approve' ) ) {
				return new \WP_Error( 'alastor_failed', __( 'WordPress could not change the comment.', 'alastor' ), [ 'status' => 500 ] );
			}
		}
		Check::learn( $comment, $state );
		return [ 'ok' => true, 'message' => 'spam' === $state ? __( 'The comment is in the spam folder.', 'alastor' ) : __( 'The comment is published and its author is allowed.', 'alastor' ) ];
	}

	/** Exporter of WordPress for personal data. */
	public static function export( string $email, int $page = 1 ): array {
		$items = [];
		$rows  = Log::of_email( $email, $page );
		foreach ( $rows as $row ) {
			$items[] = [
				'group_id'    => 'alastor-spam',
				'group_label' => __( 'Spam check of comments', 'alastor' ),
				'item_id'     => 'alastor-spam-' . $row['id'],
				'data'        => [
					[ 'name' => __( 'Comment', 'alastor' ), 'value' => (string) $row['comment_id'] ],
					[ 'name' => __( 'Date', 'alastor' ), 'value' => wp_date( 'Y-m-d H:i:s', $row['at'] ) ],
					[ 'name' => __( 'Reasons', 'alastor' ), 'value' => implode( ' ', array_column( $row['reasons'], 'text' ) ) ],
				],
			];
		}
		if ( 1 === $page && Allowed::has( 'email', $email ) ) {
			$items[] = [ 'group_id' => 'alastor-spam', 'group_label' => __( 'Spam check of comments', 'alastor' ), 'item_id' => 'alastor-spam-allowed', 'data' => [ [ 'name' => __( 'Allowed list', 'alastor' ), 'value' => __( 'Comments with this email address are accepted without a check.', 'alastor' ) ] ] ];
		}
		return [ 'data' => $items, 'done' => count( $rows ) < 100 ];
	}

	/** Eraser of WordPress for personal data. */
	public static function erase( string $email, int $page = 1 ): array {
		$rows = Log::of_email( $email, 1 );
		foreach ( $rows as $row ) {
			Log::forget_comment( $row['comment_id'] );
		}
		$gone = count( $rows ) + Allowed::forget( 'email', $email );
		return [ 'items_removed' => $gone > 0, 'items_retained' => false, 'messages' => [], 'done' => count( $rows ) < 100 ];
	}

	public function overview(): array {
		$mode = Check::mode();
		if ( 'off' === $mode ) {
			return [ 'state' => [ 'level' => 'off', 'text' => __( 'The spam check is off.', 'alastor' ), 'checked_at' => null ] ];
		}
		$week = Log::totals( time() - WEEK_IN_SECONDS );
		$text = 'on' === $mode ? __( 'The spam check is on.', 'alastor' ) : __( 'The spam check only records what it would do. It holds nothing.', 'alastor' );
		$only = 'on' === $mode ? array_intersect_key( Forms::active(), array_flip( Forms::watched() ) ) : [];
		if ( $only ) {
			/* translators: %s: names of form plugins. */
			$text .= ' ' . sprintf( __( 'Nothing is refused yet in: %s.', 'alastor' ), implode( ', ', $only ) );
		}
		$out = [ 'state' => [ 'level' => 'ok', 'text' => $text, 'checked_at' => null ], 'back' => [ 'on' === $mode
			? [ 'label' => __( 'Spam held or refused in 7 days', 'alastor' ), 'value' => $week['acted'], 'link' => '#/spam' ]
			: [ 'label' => __( 'Possible spam in 7 days', 'alastor' ), 'value' => $week['watched'], 'detail' => __( 'only recorded', 'alastor' ), 'link' => '#/spam', 'only_seen' => true ],
		] ];
		if ( 'watch' === $mode && $week['watched'] > 0 ) {
			$out['next'] = [ [ 'title' => __( 'Look through the spam log and switch the check on', 'alastor' ), 'why' => __( 'The spam check records what it would do, but does not hold anything yet.', 'alastor' ), 'link' => '#/spam', 'priority' => 4 ] ];
		}
		return $out;
	}

	public function privacy(): array {
		/* translators: %d: number of days. */
		$days = sprintf( __( '%d days', 'alastor' ), (int) Settings::get( 'spam.keep_days', 60 ) );
		return [
			[ 'data' => __( 'Number, score and reasons of comments that look like spam. For registrations and forms only the reasons and a short-lived email domain, counted per day.', 'alastor' ), 'purpose' => __( 'Shows why something was held, so that mistakes can be corrected', 'alastor' ), 'stored' => __( 'In the database of this site', 'alastor' ), 'retention' => $days, 'leaves_site' => false ],
			[ 'data' => __( 'A keyed hash of the text of comments and form messages', 'alastor' ), 'purpose' => __( 'Recognises the same text when it is sent again', 'alastor' ), 'stored' => __( 'In the database of this site', 'alastor' ), 'retention' => $days, 'leaves_site' => false ],
			[ 'data' => __( 'A keyed hash and a shortened form of allowed email addresses', 'alastor' ), 'purpose' => __( 'Accepts comments of these people without a check', 'alastor' ), 'stored' => __( 'In the database of this site', 'alastor' ), 'retention' => __( 'Until you remove the entry', 'alastor' ), 'leaves_site' => false ],
		];
	}
}
