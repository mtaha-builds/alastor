<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\IncidentDesk;

use Alastor\Core\Notifier;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Plain text mails to one person: the person in charge or an invited helper.
 * The general notifications of ALASTOR go to a fixed list, so they do not fit here.
 */
final class Mail {

	/** To the person in charge, else to the one who opened the ticket, else to the ALASTOR recipients. */
	public static function person( array $ticket, string $subject, array $lines ): bool {
		if ( ! Settings::get( 'desk.mail_people', true ) ) {
			return false;
		}
		$user = get_userdata( $ticket['assignee_id'] ) ?: get_userdata( $ticket['creator_id'] );
		$to   = $user && user_can( $user, \Alastor\Core\Plugin::CAP ) ? [ $user->user_email ] : Notifier::recipients();
		return self::send( $ticket['id'], $to, $subject, array_merge( $lines, [ '', self::link( $ticket['id'] ) ] ) );
	}

	public static function assigned( array $ticket ): bool {
		/* translators: 1: ticket number, 2: title. */
		return self::person( $ticket, sprintf( __( 'You are in charge of ticket %1$d: %2$s', 'alastor' ), $ticket['id'], $ticket['title'] ), [
			/* translators: %s: priority. */
			sprintf( __( 'Priority: %s', 'alastor' ), $ticket['priority_label'] ),
			/* translators: %s: date and time. */
			$ticket['due_at'] ? sprintf( __( 'Due: %s', 'alastor' ), History::when( $ticket['due_at'] ) ) : __( 'No due time is set.', 'alastor' ),
		] );
	}

	/**
	 * @param string[]             $to
	 * @param array<string,string> $files Name in the mail => path.
	 */
	public static function send( int $ticket, array $to, string $subject, array $lines, int $invite = 0, array $files = [] ): bool {
		$to = array_values( array_filter( $to, 'is_email' ) );
		if ( ! $to ) {
			return false;
		}
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$ok   = wp_mail( $to, '[' . $host . '] ' . str_replace( [ "\r", "\n" ], ' ', $subject ), $subject . "\n\n" . implode( "\n", $lines ) . "\n", '', $files );
		History::add( $ticket, 'mail', $ok
			/* translators: %s: email address. */
			? sprintf( __( 'Email handed to the mail system for %s', 'alastor' ), implode( ', ', $to ) )
			/* translators: %s: email address. */
			: sprintf( __( 'Email to %s could not be sent', 'alastor' ), implode( ', ', $to ) ), $subject, [ 'ok' => $ok ], $invite );
		return $ok;
	}

	public static function link( int $ticket ): string {
		return admin_url( 'admin.php?page=alastor#/desk/' . $ticket );
	}
}
