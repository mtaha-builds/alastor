<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Incident;

use Alastor\Core\Audit;
use Alastor\Core\Findings;
use Alastor\Core\Plugin;

defined( 'ABSPATH' ) || exit;

/**
 * Answers one question before a clean-up: is there a way back for the whole site?
 */
final class Backups {

	private const OPTION = 'alastor_backup_confirmed';
	private const FRESH  = 7 * DAY_IN_SECONDS;

	/** @return array{level:string,text:string,at:?int,own:bool,link:string,source:string} level: ok, attention or problem. */
	public static function status(): array {
		$link = Plugin::module( 'backup' ) ? '/backups' : '';
		/**
		 * The backup module answers with its newest finished backup.
		 *
		 * @param array|null $backup at (Unix time), verified (bool), label.
		 */
		$found = apply_filters( 'alastor_backup_status', null );
		if ( is_array( $found ) && ! empty( $found['at'] ) ) {
			$age   = time() - (int) $found['at'];
			$fresh = $age <= self::FRESH;
			$text  = ! empty( $found['verified'] )
				/* translators: %s: time span. */
				? sprintf( __( 'The newest ALASTOR backup is %s old and its files passed the integrity check.', 'alastor' ), human_time_diff( (int) $found['at'] ) )
				/* translators: %s: time span. */
				: sprintf( __( 'The newest ALASTOR backup is %s old. Its files were not checked.', 'alastor' ), human_time_diff( (int) $found['at'] ) );
			if ( ! $fresh ) {
				$text .= ' ' . __( 'Make a new one before you change anything.', 'alastor' );
			}
			return [ 'level' => $fresh && ! empty( $found['verified'] ) ? 'ok' : 'attention', 'text' => $text, 'at' => (int) $found['at'], 'own' => true, 'link' => $link, 'source' => 'alastor' ];
		}
		$said = get_option( self::OPTION, [] );
		if ( is_array( $said ) && ! empty( $said['at'] ) && $said['at'] > time() - DAY_IN_SECONDS ) {
			/* translators: 1: person, 2: what they wrote. */
			return [ 'level' => 'attention', 'text' => sprintf( __( '%1$s confirmed another backup: %2$s. ALASTOR cannot check it.', 'alastor' ), Findings::user_name( (int) $said['by'] ), $said['note'] ), 'at' => (int) $said['at'], 'own' => false, 'link' => $link, 'source' => 'owner' ];
		}
		$text = __( 'ALASTOR knows of no complete backup.', 'alastor' ) . self::part() . ' ' . __( 'Every step below keeps a copy of the file it changes, but not of the whole site.', 'alastor' );
		return [ 'level' => 'problem', 'text' => $text, 'at' => null, 'own' => false, 'link' => $link, 'source' => 'none' ];
	}

	/** Names a backup of one part, so nobody wonders where it went. It cannot bring the whole site back. */
	private static function part(): string {
		/**
		 * The backup module answers with its newest finished backup that holds only a part of the site.
		 *
		 * @param array|null $part at (Unix time), verified (bool), what (db, files or some).
		 */
		$part = apply_filters( 'alastor_backup_part', null );
		if ( ! is_array( $part ) || empty( $part['at'] ) ) {
			return '';
		}
		$age  = human_time_diff( (int) $part['at'] );
		$text = match ( $part['what'] ?? '' ) {
			/* translators: %s: time span. */
			'db'    => sprintf( __( 'The newest backup is %s old and holds only the database.', 'alastor' ), $age ),
			/* translators: %s: time span. */
			'files' => sprintf( __( 'The newest backup is %s old and holds only the files.', 'alastor' ), $age ),
			/* translators: %s: time span. */
			default => sprintf( __( 'The newest backup is %s old and holds only a part of the site.', 'alastor' ), $age ),
		};
		return ' ' . $text . ( ! empty( $part['verified'] ) ? ' ' . __( 'It passed the integrity check.', 'alastor' ) : '' );
	}

	/** The owner has a backup elsewhere. Valid for one day. */
	public static function confirm( string $note ): bool|\WP_Error {
		$note = sanitize_text_field( $note );
		if ( '' === $note ) {
			return new \WP_Error( 'alastor_note', __( 'Write where the backup is and how old it is.', 'alastor' ), [ 'status' => 400 ] );
		}
		update_option( self::OPTION, [ 'at' => time(), 'by' => get_current_user_id(), 'note' => mb_substr( $note, 0, 200 ) ], false );
		Audit::log( 'backup.confirmed', 'site', 'success', [ 'note' => $note ] );
		return true;
	}
}
