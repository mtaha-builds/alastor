<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\IncidentDesk;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.
// phpcs:disable WordPress.WP.AlternativeFunctions -- Files are read and written in parts, with exact rights, and also where WP_Filesystem would ask for a password.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Redact;
use Alastor\ExpertHelp\CaseFile;
use Alastor\ExpertHelp\CaseView;

defined( 'ABSPATH' ) || exit;

/**
 * Invitations for a helper from outside. An invitation is a link and a code for one
 * ticket, for a few days. It opens the case file that the owner has read before, and
 * a form for answers. It is no WordPress account and gives no other right.
 */
final class Invites {

	public const MAX_DAYS = 14;
	public const ANSWERS  = 60;
	private const TRIES   = 10;
	private const SESSION = 8 * HOUR_IN_SECONDS;
	private const VISITS  = 500;
	private const LETTERS = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';

	/** The parts of the case file module that may be shared, without whole files. */
	public static function parts(): array {
		return class_exists( CaseFile::class ) ? CaseFile::parts() : [];
	}

	/**
	 * First step: the case file is made and stored, and the owner reads it. Nobody else can open it yet.
	 *
	 * @param array $in name, email, days, may_answer, parts[], message.
	 * @return array|\WP_Error invite and the page as the helper will see it.
	 */
	public static function draft( int $ticket, array $in ): array|\WP_Error {
		global $wpdb;
		$t = Tickets::row( $ticket );
		if ( ! $t || 'closed' === $t['status'] ) {
			return $t ? Tickets::closed() : Tickets::missing();
		}
		if ( ! class_exists( CaseFile::class ) ) {
			return new \WP_Error( 'alastor_no_case', __( 'The part of ALASTOR that makes case files is not available.', 'alastor' ), [ 'status' => 409 ] );
		}
		$name  = Db::text( sanitize_text_field( (string) ( $in['name'] ?? '' ) ), 100 );
		$email = trim( (string) ( $in['email'] ?? '' ) );
		if ( '' === $name ) {
			return Tickets::invalid( 'name', __( 'Write who the helper is.', 'alastor' ) );
		}
		if ( '' !== $email && ! is_email( $email ) ) {
			return Tickets::invalid( 'email', __( 'This is not an email address.', 'alastor' ) );
		}
		$case = CaseFile::build( array_map( 'strval', (array) ( $in['parts'] ?? [] ) ), Redact::text( (string) ( $in['message'] ?? '' ) ) );
		$html = CaseView::html( $case['data'] );
		foreach ( self::of( $ticket ) as $old ) {
			if ( 'draft' === $old['state'] ) {
				$wpdb->delete( Db::table( 'desk_invites' ), [ 'id' => $old['id'] ] );
			}
		}
		$ok = $wpdb->insert( Db::table( 'desk_invites' ), [
			'ticket_id'   => $ticket,
			'state'       => 'draft',
			'name'        => $name,
			'email'       => $email,
			'may_answer'  => (int) ( $in['may_answer'] ?? true ),
			'days'        => max( 1, min( self::MAX_DAYS, (int) ( $in['days'] ?? 3 ) ) ),
			'case_html'   => $html,
			'case_sha256' => hash( 'sha256', $html ),
			'case_parts'  => Db::encode( array_column( $case['data']['sections'], 'title' ) ),
			'created_by'  => get_current_user_id(),
			'created_at'  => time(),
		] );
		if ( ! $ok ) {
			return new \WP_Error( 'alastor_invite_store', __( 'The case file could not be saved. It may be too large for the database: choose fewer parts.', 'alastor' ), [ 'status' => 500 ] );
		}
		return [
			'invite'   => self::get( (int) $wpdb->insert_id ),
			'html'     => $html,
			'warnings' => $case['warnings'],
			'left_out' => $case['data']['left_out'],
			'title'    => $t['title'],
		];
	}

	/** Second step: makes the link and the code. Both are shown once, because only their hashes are kept. */
	public static function open( int $id ): array|\WP_Error {
		global $wpdb;
		$i = self::get( $id );
		$t = $i ? Tickets::row( $i['ticket_id'] ) : null;
		if ( ! $t ) {
			return Tickets::missing();
		}
		if ( \Alastor\Core\Plugin::disabled() ) { // The page of the helper does not exist then.
			return new \WP_Error( 'alastor_off', __( 'ALASTOR is switched off on this site, so the link would not work.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( 'draft' !== $i['state'] || 'closed' === $t['status'] ) {
			return new \WP_Error( 'alastor_invite_state', __( 'This invitation cannot be opened any more. Make a new one.', 'alastor' ), [ 'status' => 409 ] );
		}
		$token = bin2hex( random_bytes( 24 ) );
		$code  = '';
		for ( $n = 0; $n < 8; $n++ ) {
			$code .= self::LETTERS[ random_int( 0, strlen( self::LETTERS ) - 1 ) ];
		}
		$until = time() + $i['days'] * DAY_IN_SECONDS;
		$done = $wpdb->update( Db::table( 'desk_invites' ), [ 'state' => 'active', 'token_hash' => hash( 'sha256', $token ), 'code_hash' => self::code_hash( $id, $code ), 'expires_at' => $until ], [ 'id' => $id, 'state' => 'draft' ] );
		if ( ! $done ) { // Another request was first, or the database refused: this link would never work.
			return new \WP_Error( 'alastor_invite_state', __( 'This invitation cannot be opened any more. Make a new one.', 'alastor' ), [ 'status' => 409 ] );
		}
		/* translators: 1: name of the helper, 2: date and time. */
		History::add( $t['id'], 'invite', sprintf( __( '%1$s was invited until %2$s', 'alastor' ), $i['name'], History::when( $until ) ), implode( "\n", $i['parts'] ), [ 'may_answer' => $i['may_answer'] ], $id );
		Audit::log( 'desk.helper_invited', 'ticket:' . $t['id'], 'success', [ 'invite_id' => $id, 'days' => $i['days'] ], 'warning' );
		$link = home_url( '/?' . HelperPage::QUERY . '=' . $id . '-' . $token );
		$mail = null;
		if ( '' !== $i['email'] ) {
			$mail = Mail::send( $t['id'], [ $i['email'] ], __( 'You are asked for help with a website', 'alastor' ), array_filter( [
				/* translators: 1: person, 2: site address. */
				sprintf( __( '%1$s asks for your help with %2$s.', 'alastor' ), \Alastor\Core\Findings::user_name( get_current_user_id() ), home_url( '/' ) ),
				__( 'With this link you can read a case file about the site and answer:', 'alastor' ),
				$link,
				/* translators: %s: date and time. */
				sprintf( __( 'You also need a code, which you get from the same person in another way. The link works until %s.', 'alastor' ), wp_date( 'Y-m-d H:i T', $until ) ),
				__( 'Every visit is recorded with the time, your IP address and your browser. If you do not know this person, ignore this message.', 'alastor' ),
			] ), $id );
		}
		return [ 'link' => $link, 'code' => substr( $code, 0, 4 ) . '-' . substr( $code, 4 ), 'expires_at' => $until, 'mailed' => $mail, 'invite' => self::get( $id ) ];
	}

	/** Takes an invitation back. The page closes at once, also for a helper who is reading. */
	public static function revoke( int $id, string $state = 'revoked' ): bool|\WP_Error {
		global $wpdb;
		$i = self::get( $id );
		if ( ! $i ) {
			return Tickets::missing();
		}
		if ( 'draft' === $i['state'] ) {
			$wpdb->delete( Db::table( 'desk_invites' ), [ 'id' => $id ] );
			return true;
		}
		$set = [ 'state' => $state, 'ended_at' => time(), 'token_hash' => '', 'code_hash' => '', 'session_hash' => '', 'session_until' => 0, 'case_html' => null ];
		// The row decides: get() already calls an active invitation "expired" when its time is over.
		if ( $wpdb->update( Db::table( 'desk_invites' ), $set, [ 'id' => $id, 'state' => 'active' ] ) ) {
			$text = [
				/* translators: %s: name. */
				'revoked' => __( 'Invitation of %s taken back', 'alastor' ),
				/* translators: %s: name. */
				'expired' => __( 'Invitation of %s ended, its time is over', 'alastor' ),
				/* translators: %s: name. */
				'locked'  => __( 'Invitation of %s ended after ten wrong codes', 'alastor' ),
			][ $state ];
			History::add( $i['ticket_id'], 'invite', sprintf( $text, $i['name'] ), __( 'Its case file was deleted.', 'alastor' ), [], $id );
			Audit::log( 'desk.helper_ended', 'ticket:' . $i['ticket_id'], 'success', [ 'invite_id' => $id, 'why' => $state ], 'locked' === $state ? 'warning' : 'notice' );
		}
		return true;
	}

	public static function expire(): void {
		global $wpdb;
		$t = Db::table( 'desk_invites' );
		foreach ( (array) $wpdb->get_col( $wpdb->prepare( "SELECT id FROM $t WHERE state = 'active' AND expires_at <= %d", time() ) ) as $id ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			self::revoke( (int) $id, 'expired' );
		}
		$wpdb->query( $wpdb->prepare( "DELETE FROM $t WHERE state = 'draft' AND created_at < %d", time() - DAY_IN_SECONDS ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/** A message to the helper. It appears on the helper's page and goes out by email when an address is known. */
	public static function message( int $id, string $text ): bool|\WP_Error {
		$i    = self::get( $id );
		$text = trim( Redact::text( Db::text( $text, 8000 ) ) );
		if ( ! $i || 'active' !== $i['state'] || $i['expires_at'] <= time() ) {
			return $i ? new \WP_Error( 'alastor_invite_state', __( 'This invitation has ended.', 'alastor' ), [ 'status' => 409 ] ) : Tickets::missing();
		}
		if ( '' === $text ) {
			return Tickets::invalid( 'text', __( 'Write something first.', 'alastor' ) );
		}
		/* translators: %s: name. */
		History::add( $i['ticket_id'], 'message', sprintf( __( 'Message to %s', 'alastor' ), $i['name'] ), $text, [], $id );
		if ( '' !== $i['email'] ) {
			Mail::send( $i['ticket_id'], [ $i['email'] ], __( 'New message about the website you are helping with', 'alastor' ), [ $text, '', __( 'To answer, open the link from the invitation again.', 'alastor' ) ], $id );
		}
		return true;
	}

	/** What sending the case file by email means. */
	public static function mail_preview( int $id ): array|\WP_Error {
		$i = self::get( $id );
		if ( ! $i || 'active' !== $i['state'] ) {
			return $i ? new \WP_Error( 'alastor_invite_state', __( 'This invitation has ended.', 'alastor' ), [ 'status' => 409 ] ) : Tickets::missing();
		}
		if ( '' === $i['email'] ) {
			return new \WP_Error( 'alastor_invite_mail', __( 'This invitation has no email address.', 'alastor' ), [ 'status' => 409 ] );
		}
		return [
			/* translators: %s: email address. */
			'summary'    => sprintf( __( 'The case file that you read goes to %s as an attachment.', 'alastor' ), $i['email'] ),
			'changes'    => $i['parts'],
			'reversible' => false,
			'undo'       => __( 'A copy in a mailbox cannot be taken back, also not by ending the invitation.', 'alastor' ),
			'warnings'   => [ __( 'Email is usually stored by several providers. The link with the code is the safer way.', 'alastor' ) ],
		];
	}

	/** Sends the stored case file as an attachment. */
	public static function mail_case( int $id ): array|\WP_Error {
		$ok = self::mail_preview( $id );
		if ( is_wp_error( $ok ) ) {
			return $ok;
		}
		$i    = self::get( $id );
		require_once ABSPATH . 'wp-admin/includes/file.php';
		$path = wp_tempnam( 'alastor-case' );
		try {
			if ( ! $path || false === file_put_contents( $path, self::case_html( $id ) ) ) { // phpcs:ignore -- deleted below.
				return new \WP_Error( 'alastor_temp', __( 'The server has no folder for the attachment.', 'alastor' ), [ 'status' => 500 ] );
			}
			$sent = Mail::send( $i['ticket_id'], [ $i['email'] ], __( 'Case file about a website', 'alastor' ), [
				/* translators: 1: person, 2: site address. */
				sprintf( __( '%1$s sends you a case file about %2$s. It is attached as a page that opens in any browser.', 'alastor' ), \Alastor\Core\Findings::user_name( get_current_user_id() ), home_url( '/' ) ),
				'SHA-256: ' . $i['case_sha256'],
				'',
				__( 'It can hold details that are not meant for others. Delete it when you no longer need it.', 'alastor' ),
			], $id, [ 'case-file.html' => $path ] );
		} finally {
			if ( $path && is_file( $path ) ) {
				unlink( $path ); // phpcs:ignore
			}
		}
		Audit::log( 'desk.case_mailed', 'ticket:' . $i['ticket_id'], $sent ? 'success' : 'failed', [ 'invite_id' => $id ], 'warning' );
		return $sent ? [ 'ok' => true, 'message' => __( 'The case file was handed to the mail system.', 'alastor' ) ] : new \WP_Error( 'alastor_mail', __( 'WordPress could not send the email. Check the mail setup of this server.', 'alastor' ), [ 'status' => 502 ] );
	}

	/** IP addresses and browsers of visits are deleted after 90 days. Who came and when stays. */
	public static function forget_addresses(): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'desk_history' ) . " SET data = '{\"what\":\"old\"}' WHERE kind = 'visit' AND created_at < %d AND data LIKE %s", time() - 90 * DAY_IN_SECONDS, '%"ip"%' ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	/* The helper's side. */

	/** The active invitation of a link, or null. */
	public static function by_token( string $given ): ?array {
		if ( ! preg_match( '/^(\d{1,18})-([0-9a-f]{48})$/D', $given, $m ) ) {
			return null;
		}
		$i = self::raw( (int) $m[1] );
		return $i && self::live( $i ) && hash_equals( $i['token_hash'], hash( 'sha256', $m[2] ) ) ? $i : null;
	}

	/** Compares the code. Every try is counted before the comparison. @return string|null New session. */
	public static function enter( array $i, string $code ): ?string {
		global $wpdb;
		$t    = Db::table( 'desk_invites' );
		$id   = (int) $i['id'];
		$free = $wpdb->query( $wpdb->prepare( "UPDATE $t SET tries = tries + 1 WHERE id = %d AND state = 'active' AND tries < %d", $id, self::TRIES ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		$code = strtoupper( (string) preg_replace( '/[^A-Za-z0-9]/', '', $code ) );
		if ( ! $free || ! hash_equals( $i['code_hash'], self::code_hash( $id, $code ) ) ) {
			if ( ! $free || (int) $i['tries'] + 1 >= self::TRIES ) {
				self::revoke( $id, 'locked' );
			}
			self::visit( $i, 'wrong_code' );
			return null;
		}
		$session = bin2hex( random_bytes( 24 ) );
		$wpdb->update( $t, [ 'tries' => 0, 'session_hash' => hash( 'sha256', $session ), 'session_until' => min( (int) $i['expires_at'], time() + self::SESSION ) ], [ 'id' => $id ] );
		self::visit( $i, 'signed_in' );
		Audit::log( 'desk.helper_entered', 'ticket:' . $i['ticket_id'], 'success', [ 'invite_id' => $id ], 'notice' );
		return $id . '-' . $session;
	}

	/** The active invitation of a session cookie, or null. */
	public static function by_session( string $given ): ?array {
		if ( ! preg_match( '/^(\d{1,18})-([0-9a-f]{48})$/D', $given, $m ) ) {
			return null;
		}
		$i = self::raw( (int) $m[1] );
		return $i && self::live( $i ) && (int) $i['session_until'] > time() && hash_equals( $i['session_hash'], hash( 'sha256', $m[2] ) ) ? $i : null;
	}

	public static function leave( array $i ): void {
		global $wpdb;
		$wpdb->update( Db::table( 'desk_invites' ), [ 'session_hash' => '', 'session_until' => 0 ], [ 'id' => $i['id'] ] );
	}

	/** Binds the form to this session. */
	public static function form_key( array $i ): string {
		return History::mac( 'form|' . $i['id'] . '|' . $i['session_hash'] );
	}

	/** Stores an answer. Its text stays as written, because advice can hold code; it is only ever shown as text. */
	public static function answer( array $i, string $text ): bool|\WP_Error {
		global $wpdb;
		$text = trim( Db::text( $text ) );
		if ( ! $i['may_answer'] ) {
			return new \WP_Error( 'alastor_read_only', __( 'You can read, but not answer.', 'alastor' ) );
		}
		if ( '' === $text ) {
			return new \WP_Error( 'alastor_empty', __( 'Write something first.', 'alastor' ) );
		}
		if ( mb_strlen( $text ) > 8000 ) {
			return new \WP_Error( 'alastor_long', __( 'An answer can have 8,000 characters. Split it into two.', 'alastor' ) );
		}
		if ( ! $wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'desk_invites' ) . ' SET answers = answers + 1 WHERE id = %d AND answers < %d', $i['id'], self::ANSWERS ) ) ) { // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
			return new \WP_Error( 'alastor_limit', __( 'This invitation has reached its limit of 60 answers. Ask the owner for a new one.', 'alastor' ) );
		}
		$ticket = (int) $i['ticket_id'];
		/* translators: %s: name. */
		History::add( $ticket, 'answer', sprintf( __( 'Answer from %s', 'alastor' ), $i['name'] ), $text, [], (int) $i['id'], $i['name'], false );
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'desk_tickets' ) . " SET unread = unread + 1, status = IF( status = 'waiting', 'working', status ) WHERE id = %d", $ticket ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		Audit::log( 'desk.helper_answered', 'ticket:' . $ticket, 'success', [ 'invite_id' => (int) $i['id'] ], 'notice' );
		$t = Tickets::row( $ticket );
		/* translators: 1: name, 2: ticket number. */
		Mail::person( $t, sprintf( __( '%1$s answered in ticket %2$d', 'alastor' ), $i['name'], $ticket ), [ $text, '', __( 'Check advice before you follow it. Nobody who helps you needs your password by email.', 'alastor' ) ] );
		return true;
	}

	/** Writes down one visit. After 500 lines only the number goes on. */
	public static function visit( array $i, string $what ): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . Db::table( 'desk_invites' ) . ' SET visits = visits + 1, last_visit = %d WHERE id = %d', time(), $i['id'] ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		if ( (int) $i['visits'] >= self::VISITS ) {
			return;
		}
		$text = [
			'link'       => __( 'opened the link', 'alastor' ),
			'wrong_code' => __( 'entered a wrong code', 'alastor' ),
			'signed_in'  => __( 'entered the right code', 'alastor' ),
			'ticket'     => __( 'opened the ticket', 'alastor' ),
			'case'       => __( 'opened the case file', 'alastor' ),
			'left'       => __( 'signed out', 'alastor' ),
		][ $what ];
		$before = in_array( $what, [ 'link', 'wrong_code' ], true );
		/* translators: 1: name of the helper, 2: what happened, for example "opened the case file". */
		$line = sprintf( $before ? __( 'Somebody with the link of %1$s %2$s', 'alastor' ) : __( '%1$s %2$s', 'alastor' ), $i['name'], $text );
		History::add( (int) $i['ticket_id'], 'visit', $line, '', [ 'what' => $what, 'ip' => \Alastor\Core\Ip::client(), 'browser' => Db::text( sanitize_text_field( (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ) ), 200 ) ], (int) $i['id'], $i['name'] ); // phpcs:ignore
	}

	/* Reading. */

	/** Without the case file and without hashes. */
	public static function of( int $ticket ): array {
		global $wpdb;
		$rows = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT ' . self::COLUMNS . ' FROM ' . Db::table( 'desk_invites' ) . ' WHERE ticket_id = %d ORDER BY id DESC', $ticket ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return array_map( [ self::class, 'shape' ], $rows );
	}

	public static function get( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT ' . self::COLUMNS . ' FROM ' . Db::table( 'desk_invites' ) . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
		return $row ? self::shape( $row ) : null;
	}

	/** The case file as the helper sees it. Empty after the invitation ended. */
	public static function case_html( int $id ): string {
		global $wpdb;
		return (string) $wpdb->get_var( $wpdb->prepare( 'SELECT case_html FROM ' . Db::table( 'desk_invites' ) . ' WHERE id = %d', $id ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	private const COLUMNS = 'id, ticket_id, state, name, email, may_answer, days, case_sha256, case_parts, visits, answers, last_visit, created_at, expires_at, ended_at';

	private static function shape( array $r ): array {
		$state = 'active' === $r['state'] && (int) $r['expires_at'] <= time() ? 'expired' : $r['state'];
		return [
			'id'          => (int) $r['id'],
			'ticket_id'   => (int) $r['ticket_id'],
			'state'       => $state,
			'name'        => $r['name'],
			'email'       => $r['email'],
			'may_answer'  => (bool) $r['may_answer'],
			'days'        => (int) $r['days'],
			'case_sha256' => $r['case_sha256'],
			'parts'       => Db::decode( $r['case_parts'] ) ?? [],
			'visits'      => (int) $r['visits'],
			'answers'     => (int) $r['answers'],
			'last_visit'  => (int) $r['last_visit'] ?: null,
			'created_at'  => (int) $r['created_at'],
			'expires_at'  => (int) $r['expires_at'] ?: null,
			'ended_at'    => (int) $r['ended_at'] ?: null,
		];
	}

	private static function raw( int $id ): ?array {
		global $wpdb;
		return $wpdb->get_row( $wpdb->prepare( 'SELECT id, ticket_id, state, name, may_answer, token_hash, code_hash, tries, session_hash, session_until, visits, expires_at FROM ' . Db::table( 'desk_invites' ) . ' WHERE id = %d', $id ), ARRAY_A ) ?: null; // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.NotPrepared -- Names of tables and columns come from fixed lists in the code; values are prepared or whole numbers.
	}

	private static function live( array $i ): bool {
		return 'active' === $i['state'] && (int) $i['expires_at'] > time() && '' !== $i['token_hash'];
	}

	private static function code_hash( int $id, string $code ): string {
		return History::mac( 'code|' . $id . '|' . $code );
	}
}
