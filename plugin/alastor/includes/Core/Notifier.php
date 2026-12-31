<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

defined( 'ABSPATH' ) || exit;

/**
 * Tells the owner about new findings and chosen events. Several are put in one
 * message. Email is built in; modules can add channels.
 */
final class Notifier {

	private const FLUSH = 'alastor_notify_flush';
	private const LAST  = 'alastor_notify_last';
	private const DIGEST = 'alastor_notify_digest';
	private const FAILED = 'alastor_notify_failed';
	private const AGAIN  = 'again'; // Instead of the day of the last summary: that one reached nobody.

	/** @var array<string,array{label:string,send:callable,ready:?callable}> */
	private static array $channels = [];
	private static bool $busy = false;

	public static function hooks(): void {
		self::$channels = [ 'email' => [ 'label' => 'Email', 'send' => [ self::class, 'send_email' ], 'ready' => null ] ] + self::$channels;
		add_action( 'alastor_finding_created', [ self::class, 'on_finding' ] );
		add_action( 'alastor_finding_reopened', [ self::class, 'on_finding' ] );
		add_action( 'alastor_event', [ self::class, 'on_event' ] );
		add_action( self::FLUSH, [ self::class, 'flush' ] );
		add_action( 'alastor_core_daily', [ self::class, 'digest' ], 20 );
	}

	/**
	 * @param callable      $send  fn( array $message ): true|'skipped'|\WP_Error. "skipped" means that a rule of the channel left
	 *                             the message out. Message: kind (alert|digest|test), subject, intro, items (title, detail,
	 *                             severity, time, link), link, site.
	 * @param callable|null $ready fn(): bool, false when the channel is not set up.
	 */
	public static function register_channel( string $id, string $label, callable $send, ?callable $ready = null ): void {
		self::$channels[ $id ] = [ 'label' => $label, 'send' => $send, 'ready' => $ready ];
	}

	public static function channels(): array {
		$out = [];
		foreach ( self::$channels as $id => $c ) {
			$out[] = [ 'id' => $id, 'label' => $c['label'], 'ready' => ! $c['ready'] || (bool) $c['ready']() ];
		}
		return $out;
	}

	/** Addresses that get mail: the ones in the settings, else the site's admin address. */
	public static function recipients(): array {
		return Settings::get( 'notifications.recipients', [] ) ?: [ (string) get_option( 'admin_email' ) ];
	}

	/**
	 * Why warnings by email do not reach anybody, as far as this site can know. Null when nothing is wrong or when the owner wants none.
	 *
	 * @return array{why:string,at:int,error:string}|null
	 */
	public static function email_problem(): ?array {
		if ( ! Settings::get( 'notifications.enabled' ) || self::own_computer() ) {
			return null;
		}
		if ( ! array_filter( self::recipients(), 'is_email' ) ) {
			return [ 'why' => 'address', 'at' => 0, 'error' => '' ];
		}
		$last = get_option( self::FAILED );
		return is_array( $last ) ? [ 'why' => 'failed', 'at' => (int) ( $last['at'] ?? 0 ), 'error' => (string) ( $last['error'] ?? '' ) ] : null;
	}

	/** Only the tests set this. Null: ask WordPress. */
	private static ?string $environment = null;

	/** WordPress on the owner's own computer normally cannot send email, and that is no fault. The list of messages still says what did not go out. */
	private static function own_computer(): bool {
		$host = strtolower( trim( (string) wp_parse_url( home_url(), PHP_URL_HOST ), '[]' ) );
		if ( '::1' === $host || preg_match( '/^127\.\d+\.\d+\.\d+$|(?:^|\.)localhost$|\.test$/', $host ) ) {
			return true;
		}
		// A site that was moved to a real server can still say "local" in its wp-config.php. So the address must look private too.
		$private = filter_var( $host, FILTER_VALIDATE_IP ) ? ! filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) : ( ! str_contains( $host, '.' ) || preg_match( '/\.(?:local|lan|internal|home\.arpa|ddev\.site|lndo\.site)$/', $host ) );
		return $private && 'local' === ( self::$environment ?? wp_get_environment_type() );
	}

	/** @internal Audit asks this before it stores an event. */
	public static function wants_event( array $event ): bool {
		if ( str_starts_with( $event['action'], 'notification.' ) || ! Settings::get( 'notifications.enabled' ) ) {
			return false;
		}
		// A plugin that takes the place of an installed one counts as an installation: it can bring foreign code in.
		$also = 'plugin.updated' === $event['action'] && 'uploaded' === ( $event['context']['how'] ?? '' ) ? 'plugin.installed' : $event['action'];
		foreach ( (array) Settings::get( 'notifications.events', [] ) as $want ) {
			if ( in_array( $want, [ $event['action'], $also ], true ) || ( str_ends_with( $want, '.*' ) && str_starts_with( $event['action'], substr( $want, 0, -1 ) ) ) ) {
				return true;
			}
		}
		// Whoever was told that a site is gone is told when it is back. A certificate that ends soon needs somebody too.
		return 'critical' === $event['level'] || in_array( $event['action'], [ 'fleet.back', 'fleet.certificate' ], true );
	}

	public static function on_event( array $event ): void {
		if ( self::wants_event( $event ) ) {
			self::soon();
		}
	}

	public static function on_finding( ?array $finding ): void {
		if ( $finding && Settings::get( 'notifications.enabled' ) && Findings::SEVERITIES[ $finding['severity'] ] >= self::rank() ) {
			self::soon();
		}
	}

	/** Sends everything that waits. $now ignores quiet hours and the pause between messages. */
	public static function flush( bool $now = false ): void {
		if ( ! self::$busy && Settings::get( 'notifications.enabled' ) ) {
			// WordPress can start the same scheduled task twice. Whoever comes second has nothing to send.
			Db::locked( 'notify', static fn() => self::flush_waiting( $now ), $now ? 10 : 0, ! $now );
			if ( self::AGAIN === get_option( self::DIGEST ) ) {
				$quiet = self::quiet_seconds();
				$quiet ? self::soon( $quiet ) : self::digest();
			}
		}
	}

	private static function flush_waiting( bool $now ): void {
		global $wpdb;
		$f    = Db::table( 'findings' );
		$e    = Db::table( 'events' );
		$rank = self::rank();
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $f WHERE notified_at = 0 AND severity_rank >= %d AND status IN ('new','reopened') ORDER BY severity_rank DESC, id DESC LIMIT 1000", $rank ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$logs = (array) $wpdb->get_results( "SELECT * FROM $e WHERE notify = 1 ORDER BY id DESC LIMIT 200", ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( ! $rows && ! $logs ) {
			return;
		}
		$top  = $rows ? (int) $rows[0]['severity_rank'] : 0;
		$wait = $top < 5 ? self::quiet_seconds() : 0;
		$gap  = (int) get_option( self::LAST, 0 ) + MINUTE_IN_SECONDS * (int) Settings::get( 'notifications.gap_minutes', 10 ) - time();
		$wait = max( $wait, $gap );
		if ( $wait > 0 && ! $now ) {
			self::soon( $wait );
			return;
		}
		[ $new, $happened ] = self::once( $rows, $logs );
		$items = array_merge( array_map( [ Alerts::class, 'finding' ], $new ), array_map( static fn( $row ) => Alerts::event( $row, self::event_title( $row ) ), $happened ) );
		$sent  = ! $items;
		if ( $items ) {
			$sent = self::tell( $items, 'alert', $rows ? '#/findings' : '#/activity' );
			update_option( self::LAST, time(), false );
		}
		if ( $sent ) {
			foreach ( array_chunk( array_map( 'intval', array_column( $rows, 'id' ) ), 200 ) as $ids ) {
				$wpdb->query( $wpdb->prepare( "UPDATE $f SET notified_at = %d WHERE id IN (" . implode( ',', $ids ) . ')', time() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			}
			if ( count( $logs ) >= 200 || count( $rows ) >= 1000 ) {
				self::soon(); // More is waiting than one message takes. The rest follows after the pause.
			}
			if ( $logs ) {
				$wpdb->query( "UPDATE $e SET notify = 2 WHERE notify = 1 AND id IN (" . implode( ',', array_map( 'intval', array_column( $logs, 'id' ) ) ) . ')' ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			}
		} else {
			self::soon( 30 * MINUTE_IN_SECONDS );
		}
	}

	/** Sends items of Alerts as one message, the most serious one first. */
	public static function tell( array $items, string $kind, string $hash ): bool {
		usort( $items, static fn( $a, $b ) => $b['rank'] <=> $a['rank'] );
		return self::send( self::head( $items ) + [ 'kind' => $kind, 'link' => 1 === count( $items ) ? $items[0]['link'] : self::link( $hash ) ] );
	}

	/** Subject and first lines for a list of such items. A channel that leaves some out asks again. */
	public static function head( array $items ): array {
		$n = count( $items );
		return [
			/* translators: 1: site name, 2: what happened. */
			'subject' => sprintf( __( '%1$s: %2$s', 'alastor' ), self::site(), 1 === $n ? ( $items[0]['subject'] ?? $items[0]['title'] ) : sprintf( /* translators: %d: number of events and findings. */ _n( '%d thing to look at', '%d things to look at', $n, 'alastor' ), $n ) ),
			'intro'   => ( 1 === $n ? '' : sprintf( /* translators: %s: what happened. */ __( 'Start with this one: %s', 'alastor' ), $items[0]['title'] ) . "\n" ) . Alerts::words( $items[0] ),
			'items'   => $items,
		];
	}

	/**
	 * One thing that happened is told once, also when two checks saw it. What is left out here counts as told; it stays open in ALASTOR.
	 *
	 * @return array{0:array,1:array} Findings and events for the message.
	 */
	private static function once( array $rows, array $logs ): array {
		global $wpdb;
		$f     = Db::table( 'findings' );
		$e     = Db::table( 'events' );
		$admin = []; // Told now or in the last week: number of the account => name.
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( "SELECT object, context FROM $e WHERE action = 'user.admin_created' AND notify > 0 AND created_at > %d ORDER BY id DESC LIMIT 200", time() - WEEK_IN_SECONDS ), ARRAY_A ) as $row ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables come from fixed lists in the code; values are prepared.
			$admin[ 'user:' . (int) ( ( Db::decode( $row['context'] ) ?? [] )['user_id'] ?? 0 ) ] = $row['object'];
		}
		$logs  = array_filter( $logs, static fn( $row ) => ! self::told_better( $row, $logs, $admin ) );
		$told  = []; // File or page => what was told about it => the highest severity that was told and is still open.
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( "SELECT object_type, object, module, rule_id, MAX(severity_rank) AS top FROM $f WHERE object_type IN ('file','post') AND status IN ('new','reopened') AND notified_at > %d GROUP BY object_type, object, module, rule_id", time() - 3 * DAY_IN_SECONDS ), ARRAY_A ) as $row ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables come from fixed lists in the code; values are prepared.
			$key                    = $row['object_type'] . ' ' . $row['object'];
			$about                  = self::about( $row );
			$told[ $key ][ $about ] = max( $told[ $key ][ $about ] ?? 0, (int) $row['top'] );
		}
		// The most serious ones come first, and what is inside a file comes before the news that the file changed.
		usort( $rows, static fn( $a, $b ) => [ (int) $b['severity_rank'], 'change' !== self::about( $b ) ] <=> [ (int) $a['severity_rank'], 'change' !== self::about( $a ) ] );
		$rows = array_filter( $rows, static function ( $row ) use ( $admin, &$told ): bool { // The most serious ones come first.
			if ( 'persistence.admins' === $row['type'] ) {
				return ! isset( $admin[ $row['object'] ] ) || (int) $row['severity_rank'] > 4 || 'new' !== ( ( Db::decode( $row['evidence'] ) ?? [] )['state'] ?? '' );
			}
			if ( ! in_array( $row['object_type'], [ 'file', 'post' ], true ) || '' === (string) $row['object'] ) {
				return true;
			}
			$key          = $row['object_type'] . ' ' . $row['object'];
			$about        = self::about( $row );
			$known        = max( $told[ $key ][ $about ] ?? 0, 'change' === $about ? max( $told[ $key ]['code'] ?? 0, $told[ $key ]['sends'] ?? 0 ) : 0 );
			$told[ $key ][ $about ] = max( $known, (int) $row['severity_rank'] );
			return (int) $row['severity_rank'] > $known;
		} );
		return [ array_values( $rows ), array_values( $logs ) ];
	}

	/**
	 * What a finding says about a file or page: "change" (it is new or different), "code" (what is wrong inside it),
	 * "sends" (it sends visitors to another site) or the module that says something else. Only the same news, or news that says more, makes another message needless.
	 */
	private static function about( array $row ): string {
		return match ( $row['module'] ) {
			'scanner'     => 'AL-SRV-423' === $row['rule_id'] ? 'sends' : 'code',
			'integrity'   => 'change',
			'persistence' => match ( 1 ) {
				preg_match( '/\.(?:new|changed|place|stray)$/', (string) $row['rule_id'] ) => 'change',
				preg_match( '/\.(?:sends|redirect)$/', (string) $row['rule_id'] )          => 'sends',
				default                                                                   => 'code',
			},
			default       => (string) $row['module'],
		};
	}

	/** Whether another event says the same as this one and more. */
	private static function told_better( array $row, array $logs, array $admin ): bool {
		$c = Db::decode( $row['context'] ) ?? [];
		if ( 'user.role_changed' === $row['action'] ) {
			// Only the change that made this administrator. A later one to another role is news.
			return in_array( $row['object'], $admin, true ) && 'administrator' === ( $c['to'] ?? $c['added'] ?? '' );
		}
		// Somebody got in after the guessing, and that message holds the number of wrong passwords.
		return 'login.admin_guessing' === $row['action'] && (bool) array_filter( $logs, static fn( $r ) => 'login.new_device' === $r['action'] && $r['object'] === $row['object'] && (int) $r['id'] > (int) $row['id'] && (int) ( ( Db::decode( $r['context'] ) ?? [] )['failed'] ?? 0 ) >= Alerts::GUESSES );
	}

	/** Regular summary, called once a day. */
	public static function digest( bool $force = false ): void {
		$mode = Settings::get( 'notifications.digest', 'off' );
		if ( ! $force && ( ! Settings::get( 'notifications.enabled' ) || 'off' === $mode || ( 'weekly' === $mode && '1' !== wp_date( 'N' ) && self::AGAIN !== get_option( self::DIGEST ) ) ) ) {
			return;
		}
		$again = self::AGAIN === get_option( self::DIGEST );
		if ( ! $force ) {
			// Once a day, also when WordPress starts the daily task twice at the same moment.
			$mine = Db::locked( 'digest', static function (): bool {
				global $wpdb;
				$last = (string) $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", self::DIGEST ) );
				$day  = wp_date( 'Y-m-d' );
				if ( $last === $day ) {
					return false;
				}
				wp_cache_delete( self::DIGEST, 'options' );
				update_option( self::DIGEST, $day, false );
				return true;
			} );
			if ( ! $mine ) {
				return;
			}
		}
		$open  = Findings::query( [ 'status' => 'open', 'per_page' => 20 ] );
		$count = Findings::counts( 'severity', [ 'status' => 'open' ] );
		$days  = 'daily' === $mode ? 1 : 7;
		$new   = Findings::query( [ 'status' => 'open', 'from' => time() - $days * DAY_IN_SECONDS, 'per_page' => 1 ] )['total'];
		$parts = [];
		foreach ( array_keys( Findings::SEVERITIES ) as $s ) {
			if ( ! empty( $count[ $s ] ) ) {
				$parts[] = $count[ $s ] . ' ' . self::weight( $s );
			}
		}
		$scans = [];
		foreach ( Jobs::history( '', 200 ) as $job ) {
			if ( in_array( $job->state, [ 'completed', 'completed_with_warnings' ], true ) && ! isset( $scans[ $job->type ] ) ) {
				$scans[ $job->type ] = Jobs::label( $job->type ) . ': ' . wp_date( get_option( 'date_format' ) . ' H:i', $job->finished_at );
			}
		}
		$sent = self::send( [
			'kind'    => 'digest',
			/* translators: %s: site name. */
			'subject' => sprintf( __( 'ALASTOR summary for %s', 'alastor' ), self::site() ),
			'intro'   => ( $parts
				/* translators: 1: for example "2 important, 1 not urgent", 2: number of findings seen in the period, 3: number of days. */
				? sprintf( __( 'Open findings: %1$s. Seen in the last %3$d day(s): %2$d.', 'alastor' ), implode( ', ', $parts ), $new, $days )
				: __( 'No open findings from the checks that ran.', 'alastor' ) )
				. "\n" . ( $scans ? __( 'Last completed:', 'alastor' ) . ' ' . implode( '; ', array_slice( $scans, 0, 8 ) ) . '.' : __( 'No check has completed yet.', 'alastor' ) ),
			'items'   => array_map( static fn( $f ) => [ 'title' => $f['title'], 'detail' => $f['object'], 'severity' => $f['severity'], 'time' => $f['last_seen'], 'link' => self::link( '#/findings/' . $f['id'] ) ], $open['items'] ),
			'link'    => self::link( '#/overview' ),
		] );
		if ( ! $sent && ! $force ) {
			update_option( self::DIGEST, self::AGAIN, false );
			self::soon( $again ? 6 * HOUR_IN_SECONDS : 30 * MINUTE_IN_SECONDS ); // Once soon, then only now and then.
		}
	}

	/** Test message to one channel. */
	public static function test( string $channel ): bool|\WP_Error {
		if ( ! isset( self::$channels[ $channel ] ) ) {
			return new \WP_Error( 'alastor_not_found', __( 'This channel does not exist.', 'alastor' ), [ 'status' => 404 ] );
		}
		$result = self::deliver( $channel, self::complete( [
			'kind'    => 'test',
			/* translators: %s: site name. */
			'subject' => sprintf( __( 'Test message from ALASTOR on %s', 'alastor' ), self::site() ),
			'intro'   => __( 'If you can read this, notifications work.', 'alastor' ),
			'items'   => [],
			'link'    => self::link( '#/overview' ),
		] ) );
		return is_wp_error( $result ) ? $result : true === $result;
	}

	/** Sends to every channel that is set up. True when at least one accepted it, or when the rules of all channels left it out. */
	public static function send( array $message ): bool {
		self::$busy = true;
		Plugin::modules(); // They bring the other channels.
		$message    = self::complete( $message );
		$results    = [];
		foreach ( self::$channels as $id => $c ) {
			if ( ! $c['ready'] || $c['ready']() ) {
				$results[] = self::deliver( $id, $message );
			}
		}
		self::$busy = false;
		return in_array( true, $results, true ) || ( $results && ! array_filter( $results, static fn( $r ) => 'skipped' !== $r ) );
	}

	/** Short word for a severity, for people who do not know the scale. */
	private static function weight( string $severity ): string {
		return [ 'critical' => __( 'serious', 'alastor' ), 'high' => __( 'important', 'alastor' ), 'medium' => __( 'can wait', 'alastor' ), 'low' => __( 'minor', 'alastor' ) ][ $severity ] ?? __( 'note', 'alastor' );
	}

	/** @internal */
	public static function send_email( array $m ): bool|\WP_Error {
		$rows  = '';
		$alert = isset( $m['items'][0]['todo'] );
		$one   = $alert && 1 === count( $m['items'] );
		/* translators: 1: site name, 2: what happened. */
		$head  = $one ? sprintf( __( '%1$s: %2$s', 'alastor' ), $m['site'], $m['items'][0]['title'] ) : $m['subject']; // The subject leaves the name of an account out, because others can read it on a locked phone.
		$text  = $head . "\n\n" . ( $alert || '' === $m['intro'] ? '' : $m['intro'] . "\n\n" );
		foreach ( array_slice( $m['items'], 0, 25 ) as $at => $i ) {
			$when = wp_date( get_option( 'date_format' ) . ' H:i', $i['time'] );
			if ( isset( $i['todo'] ) ) {
				// The first three with everything to do; the rest as short lines, so that the message stays readable.
				$full  = $at < 3;
				$facts = $i['detail'] . ( '' !== $i['detail'] ? "\n" : '' ) . __( 'Time', 'alastor' ) . ': ' . $when;
				$text .= ( $one ? '' : ( $at + 1 ) . '. ' . $i['title'] . "\n" ) . $i['how'] . "\n" . ( $full ? "\n" . __( 'What to do now:', 'alastor' ) . "\n- " . implode( "\n- ", $i['todo'] ) . "\n\n" . $i['link'] . "\n\n" . $facts . "\n\n" : $i['link'] . "\n\n" );
				$rows .= '<tr><td style="padding:16px 0;border-top:1px solid #dcdad6">' . ( $one ? '' : '<strong style="font-size:16px"><a href="' . esc_url( $i['link'] ) . '" style="color:#17171a;text-decoration:none">' . esc_html( $i['title'] ) . '</a></strong><br>' ) . '<span>' . esc_html( $i['how'] ) . '</span>'
					. ( $full ? '<p style="margin:14px 0 4px"><strong>' . esc_html__( 'What to do now', 'alastor' ) . '</strong></p><ol style="margin:0;padding-left:20px"><li style="margin:0 0 6px">' . implode( '</li><li style="margin:0 0 6px">', array_map( 'esc_html', $i['todo'] ) ) . '</li></ol><p style="margin:12px 0 0;font-size:13px;color:#63605b;word-break:break-word">' . nl2br( esc_html( $facts ) ) . '</p>' : '' ) . '</td></tr>';
				continue;
			}
			$text .= '- ' . $i['title'] . ' (' . self::weight( $i['severity'] ) . ")\n  " . $i['detail'] . "\n  " . $when . "\n";
			$rows .= '<tr><td style="padding:12px 0;border-top:1px solid #dcdad6"><strong><a href="' . esc_url( $i['link'] ) . '" style="color:#17171a;text-decoration:none">' . esc_html( $i['title'] ) . '</a></strong><br><span style="font-family:Consolas,Menlo,monospace;font-size:13px;color:#4a4843;word-break:break-all">' . esc_html( $i['detail'] ) . '</span><br><span style="font-size:13px;color:#63605b">' . esc_html( ucfirst( self::weight( $i['severity'] ) ) . ', ' . $when ) . '</span></td></tr>';
		}
		$more = count( $m['items'] ) - 25;
		if ( $more > 0 ) {
			/* translators: %d: number of items that are not listed. */
			$line  = sprintf( _n( '%d more is listed in ALASTOR.', '%d more are listed in ALASTOR.', $more, 'alastor' ), $more );
			$text .= $line . "\n";
			$rows .= '<tr><td style="padding:12px 0;border-top:1px solid #dcdad6">' . esc_html( $line ) . '</td></tr>';
		}
		$calm  = $alert ? __( 'This is a sign to check. It does not prove that somebody broke in.', 'alastor' ) : '';
		$text .= $one ? $calm . "\n" : "\n" . $m['link'] . "\n" . ( $alert ? "\n" . $calm . "\n" : '' );
		$html  = '<div style="background:#f3f2f0;padding:24px 12px;font:15px/1.5 -apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#17171a"><table role="presentation" width="100%" style="max-width:600px;margin:0 auto;background:#fff;border:1px solid #dcdad6;border-radius:10px"><tr><td style="padding:28px"><p style="margin:0 0 20px;font-size:13px;color:#63605b">ALASTOR / ' . esc_html( $m['site'] ) . '</p><h1 style="margin:0 0 12px;font-size:20px;line-height:1.3">' . esc_html( $head ) . '</h1>' . ( $alert || '' === $m['intro'] ? '' : '<p style="margin:0 0 20px">' . nl2br( esc_html( $m['intro'] ) ) . '</p>' ) . '<table role="presentation" width="100%" cellspacing="0">' . $rows . '</table><p style="margin:24px 0 0"><a href="' . esc_url( $m['link'] ) . '" style="display:inline-block;background:#17171a;color:#fff;padding:10px 18px;border-radius:6px;text-decoration:none">' . ( $one ? esc_html__( 'Look at it', 'alastor' ) : esc_html__( 'Open ALASTOR', 'alastor' ) ) . '</a></p>' . ( $calm ? '<p style="margin:20px 0 0;font-size:13px;color:#63605b">' . esc_html( $calm ) . '</p>' : '' ) . '</td></tr></table></div>';
		$plain = static function ( $mailer ) use ( $text ): void {
			$mailer->AltBody = $text; // phpcs:ignore
		};
		$why   = '';
		$catch = static function ( \WP_Error $e ) use ( &$why ): void {
			$why = $e->get_error_message();
		};
		add_action( 'phpmailer_init', $plain );
		add_action( 'wp_mail_failed', $catch );
		$ok = wp_mail( self::recipients(), $m['subject'], $html, [ 'Content-Type: text/html; charset=UTF-8' ] );
		remove_action( 'phpmailer_init', $plain );
		remove_action( 'wp_mail_failed', $catch );
		return $ok ? true : new \WP_Error( 'alastor_mail', $why ?: __( 'WordPress could not send the email. Check the mail setup of this server.', 'alastor' ), [ 'status' => 502 ] );
	}

	private static function deliver( string $id, array $message ): bool|string|\WP_Error {
		$result = Plugin::guard( 'notify ' . $id, static fn() => ( self::$channels[ $id ]['send'] )( $message ), new \WP_Error( 'alastor_notify', __( 'The channel stopped with an error. See Diagnostics.', 'alastor' ), [ 'status' => 500 ] ) );
		$state  = true === $result ? 'sent' : ( 'skipped' === $result ? 'skipped' : 'failed' );
		if ( 'email' === $id && 'failed' === $state ) {
			update_option( self::FAILED, [ 'at' => time(), 'error' => is_wp_error( $result ) ? Db::text( $result->get_error_message(), 300 ) : '' ], false );
		} elseif ( 'email' === $id && 'sent' === $state ) {
			delete_option( self::FAILED );
		}
		Audit::log(
			'notification.' . $state,
			$id,
			[ 'sent' => 'success', 'skipped' => 'info', 'failed' => 'failed' ][ $state ],
			[ 'kind' => $message['kind'], 'subject' => $message['subject'], 'items' => count( $message['items'] ) ] + ( is_wp_error( $result ) ? [ 'error' => $result->get_error_message() ] : [] ),
			'failed' === $state ? 'warning' : 'info'
		);
		return is_wp_error( $result ) || 'skipped' === $result ? $result : 'sent' === $state;
	}

	private static function complete( array $m ): array {
		return $m + [ 'site' => self::site(), 'items' => [], 'intro' => '', 'link' => self::link( '#/overview' ) ];
	}

	private static function soon( int $seconds = 60 ): void {
		$next = wp_next_scheduled( self::FLUSH );
		if ( $next && $next <= time() + $seconds ) {
			return;
		}
		if ( $next ) {
			wp_unschedule_event( $next, self::FLUSH ); // It waits for the end of the quiet hours; flush() decides whether this one may wait too.
		}
		wp_schedule_single_event( time() + $seconds, self::FLUSH );
	}

	private static function rank(): int {
		return Findings::SEVERITIES[ Settings::get( 'notifications.min_severity', 'high' ) ] ?? 4;
	}

	/** Seconds until quiet hours end, 0 when it is not quiet now. */
	private static function quiet_seconds(): int {
		$from = (string) Settings::get( 'notifications.quiet_from', '' );
		$to   = (string) Settings::get( 'notifications.quiet_to', '' );
		$now  = wp_date( 'H:i' );
		if ( '' === $from || '' === $to || $from === $to || ! ( $from < $to ? $now >= $from && $now < $to : $now >= $from || $now < $to ) ) {
			return 0;
		}
		$end = new \DateTimeImmutable( 'today ' . $to, wp_timezone() );
		$end = $end->getTimestamp() <= time() ? $end->modify( '+1 day' ) : $end;
		return $end->getTimestamp() - time();
	}

	private static function link( string $hash ): string {
		return admin_url( 'admin.php?page=alastor' ) . $hash;
	}

	private static function site(): string {
		return (string) wp_parse_url( home_url(), PHP_URL_HOST ) . rtrim( (string) wp_parse_url( home_url(), PHP_URL_PATH ), '/' );
	}

	/** @param array $event Row of the activity log. */
	private static function event_title( array $event ): string {
		$action = $event['action'];
		if ( 'plugin.deactivated' === $action ) {
			return match ( true ) {
				'success' !== $event['outcome']                                => __( 'A plugin could not be switched off', 'alastor' ),
				! empty( ( Db::decode( $event['context'] ) ?? [] )['self'] ) => __( 'ALASTOR was switched off', 'alastor' ),
				default                                                        => __( 'A plugin was switched off', 'alastor' ),
			};
		}
		$known = [
			'login.new_device'             => __( 'Login from a new device', 'alastor' ),
			'login.admin_guessing'         => __( 'Many wrong passwords for an administrator', 'alastor' ),
			'user.admin_created'           => __( 'New administrator account', 'alastor' ),
			'recovery.used'                => __( 'The recovery link was used', 'alastor' ),
			'backup.failed'                => __( 'A backup failed', 'alastor' ),
			'twofactor.disabled'           => __( 'Two-step login was turned off for an account', 'alastor' ),
			'twofactor.recovery_code_used' => __( 'A recovery code was used to sign in', 'alastor' ),
			'user.waiting'                 => __( 'A new account waits for your approval', 'alastor' ),
			'rules.waiting'                => __( 'New detection rules wait for you', 'alastor' ),
		];
		/** Lets the activity module name the rest. */
		return $known[ $action ] ?? (string) apply_filters( 'alastor_event_title', ucfirst( str_replace( [ '.', '_' ], [ ': ', ' ' ], $action ) ), $action );
	}
}
