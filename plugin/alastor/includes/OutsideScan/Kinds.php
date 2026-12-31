<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\OutsideScan;

defined( 'ABSPATH' ) || exit;

/**
 * What the outside scan finds by itself, next to the rules of the malware scanner. Used by the command line
 * file, which runs without WordPress, and by the import. It must not call WordPress.
 */
final class Kinds {

	public const FORMAT = 'alastor-outside-scan';
	public const SCHEMA = 1;
	/** Findings one result may hold. */
	public const MAX = 1000;
	/** Entries per list of files to look at. */
	public const LISTED = 200;
	public const LISTS  = [ 'must_use', 'drop_ins', 'uploads_php', 'recent' ];
	/** Why a file or folder was not read. */
	public const UNREAD = [ 'unreadable', 'too_large', 'partial', 'link', 'gone', 'time', 'special', 'too_deep', 'error', 'outside' ];

	public static function all(): array {
		return [
			'OS-CORE-CHANGED' => [
				'type'           => 'outside.core_changed',
				'title'          => 'WordPress file differs from the official one',
				'severity'       => 'high',
				'confidence'     => 'high',
				'reason'         => 'The checksum of this file is not the one WordPress.org publishes for the installed version.',
				'recommendation' => 'Compare the file with the official one under File integrity and put the official file back, unless you know who changed it.',
				'limitation'     => 'Some hosts change a WordPress file on purpose. A checksum does not say what was changed.',
			],
			'OS-CORE-MISSING' => [
				'type'           => 'outside.core_missing',
				'title'          => 'WordPress file is missing',
				'severity'       => 'medium',
				'confidence'     => 'high',
				'reason'         => 'WordPress.org lists this file for the installed version, but it is not there.',
				'recommendation' => 'Put the official file back, or reinstall WordPress from the Updates page.',
				'limitation'     => '',
			],
			'OS-CORE-UNKNOWN' => [
				'type'           => 'outside.core_unknown',
				'title'          => 'Unknown file in a WordPress folder',
				'severity'       => 'medium',
				'confidence'     => 'medium',
				'reason'         => 'This folder belongs to WordPress, and the file is not part of the installed version.',
				'recommendation' => 'Open the file and find out where it comes from. If nobody knows it, move it to quarantine.',
				'limitation'     => 'Files left over from an older WordPress version also appear here.',
			],
			'OS-ALASTOR-CHANGED' => [
				'type'           => 'outside.alastor_changed',
				'title'          => 'ALASTOR file on the site differs from the file list',
				'severity'       => 'high',
				'confidence'     => 'high',
				'reason'         => 'The copy of ALASTOR inside the site is not the one this scan knows for the same version. Somebody may have changed it to hide something.',
				'recommendation' => 'Delete the ALASTOR folder and install a fresh copy. Settings and findings stay in the database.',
				'limitation'     => 'The file list is only as trustworthy as the place you got it from.',
			],
		];
	}

	/** Whether the target of a link lies in a folder. Both are resolved paths with /. @param bool $fold Upper and lower case are the same, as on Windows. */
	public static function inside( string $target, string $folder, bool $fold ): bool {
		$target = rtrim( $target, '/' ) . '/';
		$folder = rtrim( $folder, '/' ) . '/';
		return $fold ? str_starts_with( strtolower( $target ), strtolower( $folder ) ) : str_starts_with( $target, $folder );
	}

	/**
	 * A relative path in the form of the result, the same as in ALASTOR: bytes that are not UTF-8 as %80 to %FF. Characters
	 * that path() refuses are written in the same way, so that a strange file name cannot make the whole result useless.
	 */
	public static function name( string $n ): string {
		$n = (string) preg_replace( '/%(?=25|[89A-F][0-9A-F])/', '%25', $n );
		$n = (string) preg_replace_callback( '/[\x00-\x1F\x7F\\\\]|(?<=^[A-Za-z]):/', static fn( $m ) => sprintf( '%%%02X', ord( $m[0] ) ), $n );
		if ( ! mb_check_encoding( $n, 'UTF-8' ) ) {
			$n = (string) preg_replace_callback( '/[\x80-\xFF]/', static fn( $m ) => sprintf( '%%%02X', ord( $m[0] ) ), $n );
		}
		return strlen( $n ) <= 2000 ? $n : mb_strcut( $n, 0, 1900, 'UTF-8' ) . '...' . substr( sha1( $n ), 0, 12 );
	}

	/** A path as the scan writes it: relative, with /, without steps upwards or control characters. */
	public static function path( mixed $p ): bool {
		return is_string( $p ) && '' !== $p && strlen( $p ) <= 2000 && mb_check_encoding( $p, 'UTF-8' )
			&& ! preg_match( '~[\x00-\x1F\x7F\\\\]|^/|^[A-Za-z]:|(?:^|/)\.{1,2}(?:/|$)|//~', $p );
	}
}
