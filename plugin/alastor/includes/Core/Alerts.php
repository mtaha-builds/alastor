<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * The words of a warning: what happened, how serious it is and what to do now.
 * The technical facts come last.
 */
final class Alerts {

	/** Events that come first in a message. The choice "Only serious" on the screen sends the same ones. */
	private const SERIOUS = [ 'user.admin_created', 'recovery.used', 'twofactor.disabled' ];
	/** So many wrong passwords before a sign-in are worth a word. */
	public const GUESSES = 5;

	/**
	 * One entry of the activity log as part of a message.
	 *
	 * @param array  $row   Row of the log.
	 * @param string $title Name of the event, used when there are no better words for it.
	 * @return array{title:string,detail:string,severity:string,time:int,link:string,how:string,todo:string[],rank:int}
	 */
	public static function event( array $row, string $title ): array {
		$c    = Db::decode( $row['context'] ) ?? [];
		$who  = (string) $row['object'];
		$by   = (string) $row['actor_label'];
		$tries = (int) ( $c['failed'] ?? 0 );
		$pass = __( 'If not, change the password of this account now.', 'alastor' );
		$own  = __( 'If not, change your own password now.', 'alastor' );
		$out  = __( 'Then open the profile of the account and choose "Log Out Everywhere". In your own profile it is "Log Out Everywhere Else".', 'alastor' );
		$mine = __( 'Then change your own password.', 'alastor' );
		$look = __( 'Then start a full check, because somebody who gets this far can change files too.', 'alastor' );
		$fine = __( 'Was this you, or somebody you trust? Then there is nothing to do.', 'alastor' );
		$say  = match ( $row['action'] ) {
			'login.new_device' => $tries >= self::GUESSES
				/* translators: 1: user name, 2: number. */
				? [ sprintf( _n( 'Somebody signed in as %1$s after %2$d wrong password', 'Somebody signed in as %1$s after %2$d wrong passwords', $tries, 'alastor' ), $who, $tries ), 'you', [ __( 'Was this you, on a new device and with a few mistakes? Then there is nothing to do.', 'alastor' ), $pass, $out ] ]
				/* translators: %s: user name. */
				: [ sprintf( __( 'Somebody signed in as %s from a new device', 'alastor' ), $who ), 'you', [ $fine, $pass, $out ] ],
			/* translators: %s: user name. */
			'login.admin_guessing' => [ sprintf( __( 'Somebody is trying to guess the password of %s', 'alastor' ), $who ), 'soon', [
				__( 'None of these attempts worked up to that moment. ALASTOR makes them wait after a few tries.', 'alastor' ),
				__( 'Make sure that this account has a long password that you use nowhere else.', 'alastor' ),
				...( empty( $c['two_step'] ) ? [ __( 'Switch on two-step login for this account, in its profile. Then a guessed password is not enough.', 'alastor' ) ] : [] ),
			] ],
			/* translators: %s: user name. */
			'user.admin_created' => [ sprintf( __( 'There is a new administrator: %s', 'alastor' ), $who ), 'you', [ $fine, __( 'If not, open Users in WordPress and take the administrator role away from this account.', 'alastor' ), __( 'Then change your own password and start a full check.', 'alastor' ) ] ],
			/* translators: %s: user name. */
			'user.role_changed' => [ sprintf( __( 'The role of %s was changed', 'alastor' ), $who ), 'you', [ $fine, __( 'If not, open Users in WordPress and set the old role again.', 'alastor' ), $mine ] ],
			/* translators: %s: user name. */
			'user.app_password_created' => [ sprintf( __( 'A program can now sign in as %s', 'alastor' ), $who ), 'you', [ $fine, __( 'If not, open the profile of the account and remove the new application password.', 'alastor' ), __( 'Then change the password of this account.', 'alastor' ) ] ],
			/* translators: %s: user name. */
			'user.waiting' => [ sprintf( __( 'A new account waits for your approval: %s', 'alastor' ), $who ), 'time', [ __( 'Open New accounts in ALASTOR and say yes or no.', 'alastor' ) ] ],
			'plugin.deactivated' => match ( true ) {
				/* translators: %s: name of a plugin. */
				'success' !== $row['outcome'] => [ sprintf( __( 'A plugin could not be switched off: %s', 'alastor' ), $who ), 'time', [ __( 'Open Plugins in WordPress and try again.', 'alastor' ) ] ],
				! empty( $c['self'] )         => [ __( 'ALASTOR was switched off', 'alastor' ), 'you', [ $fine, __( 'If not, open Plugins in WordPress and switch it on again. Until then nothing of it protects your site.', 'alastor' ), $mine ] ],
				/* translators: %s: name of a plugin. */
				default                       => [ sprintf( __( 'A plugin was switched off: %s', 'alastor' ), $who ), 'you', [ $fine, __( 'If not, open Plugins in WordPress and switch it on again.', 'alastor' ), $mine ] ],
			},
			/* translators: %s: name of a plugin. */
			'plugin.updated' => 'uploaded' === ( $c['how'] ?? '' )
				/* translators: %s: name of a plugin. */
				? [ sprintf( __( 'A plugin was replaced by another copy: %s', 'alastor' ), $who ), 'you', [ $fine, __( 'If not, open Plugins in WordPress and switch it off. Then install it again from its author.', 'alastor' ), $mine ] ]
				: [ $title . ': ' . $who, 'time', [ __( 'Open the entry in ALASTOR. It shows what happened, when, and who did it.', 'alastor' ) ] ],
			/* translators: %s: name of a plugin. */
			'plugin.installed' => 'success' !== $row['outcome'] ? [ sprintf( __( 'A plugin could not be installed: %s', 'alastor' ), $who ), 'you', [ __( 'Was this you? Then open Plugins in WordPress and try again.', 'alastor' ), $own ] ] : [ sprintf( __( 'A plugin was installed: %s', 'alastor' ), $who ), 'you', [ $fine, __( 'If not, open Plugins in WordPress, switch it off and delete it.', 'alastor' ), $mine ] ],
			/* translators: %s: name of a plugin. */
			'plugin.activated' => [ sprintf( __( 'A plugin was switched on: %s', 'alastor' ), $who ), 'you', [ $fine, __( 'If not, open Plugins in WordPress and switch it off.', 'alastor' ), $mine ] ],
			/* translators: %s: name of a theme. */
			'theme.activated' => [ sprintf( __( 'Your site has a new theme: %s', 'alastor' ), $who ), 'you', [ $fine, __( 'If not, open Appearance in WordPress and choose the old theme again.', 'alastor' ), $mine ] ],
			/* translators: %s: name of a file. */
			'file.edited' => [ sprintf( __( 'A file was changed in the dashboard: %s', 'alastor' ), basename( $who ) ), 'you', [ $fine, $own, $look ] ],
			'recovery.used' => [ __( 'The recovery link was used to get into your site', 'alastor' ), 'you', [ __( 'Did you ask for this link? Then there is nothing to do.', 'alastor' ), __( 'If not, change your own password and the password of your email account now.', 'alastor' ), $look ] ],
			/* translators: %s: user name. */
			'twofactor.disabled' => [ sprintf( __( 'Two-step login was switched off for %s', 'alastor' ), $who ), 'you', [ __( 'Was this you? Then switch it on again when you can.', 'alastor' ), $pass, $out ] ],
			/* translators: %s: user name. */
			'twofactor.recovery_code_used' => [ sprintf( __( 'Somebody signed in as %s with a recovery code', 'alastor' ), $who ), 'you', [ __( 'Was this you? Each code works once, so make new ones when only a few are left.', 'alastor' ), $pass, $out ] ],
			'backup.failed' => [ __( 'A backup could not be made', 'alastor' ), 'soon', [ __( 'Open Backups in ALASTOR. It shows the reason.', 'alastor' ), __( 'Often the disk is full. Then delete old backups or ask your host for more space.', 'alastor' ), __( 'Start a new backup.', 'alastor' ) ] ],
			/* translators: %s: name of a plugin or theme. */
			'component.auto_updated' => [ sprintf( __( '%s was updated by itself, because the old version had a known security hole', 'alastor' ), $who ), 'time', [ __( 'Open your site and see whether everything looks right.', 'alastor' ) ] ],
			/* translators: %s: name of a plugin or theme. */
			'component.auto_update_failed' => [ sprintf( __( '%s has a known security hole and could not be updated by itself', 'alastor' ), $who ), 'soon', [ __( 'Make a backup.', 'alastor' ), __( 'Open Updates in WordPress and update it by hand.', 'alastor' ), __( 'If that fails too, switch it off until there is a version that works.', 'alastor' ) ] ],
			'component.home_error' => [ __( 'Your home page shows an error after an update', 'alastor' ), 'now', [ __( 'Open your site and see for yourself.', 'alastor' ), __( 'If it is broken, switch off what was updated last under Plugins in WordPress.', 'alastor' ), __( 'If that does not help, restore the newest backup.', 'alastor' ) ] ],
			'rules.waiting' => [ __( 'New rules that find harmful code wait for you', 'alastor' ), 'time', [ __( 'Open Rule updates in ALASTOR and allow them.', 'alastor' ) ] ],
			default => [ '' !== $who && ! str_contains( $title, $who ) ? $title . ': ' . $who : $title, 'critical' === $row['level'] ? 'now' : 'time', [ __( 'Open the entry in ALASTOR. It shows what happened, when, and who did it.', 'alastor' ) ] ],
		};
		$facts = [
			__( 'Done by', 'alastor' ) => $by !== $who ? $by : '',
			__( 'Device', 'alastor' )  => (string) ( $c['device'] ?? '' ),
			__( 'Address', 'alastor' ) => 'cron' === $row['source'] ? '' : (string) $row['ip'],
		];
		return self::item( $say, self::facts( $facts ), 'critical' === $row['level'] ? 'critical' : ( in_array( $row['action'], self::SERIOUS, true ) || $tries >= self::GUESSES ? 'high' : 'info' ), (int) $row['created_at'], '#/activity/' . (int) $row['id'], in_array( $row['action'], self::SERIOUS, true ) || 'critical' === $row['level'] || $tries >= self::GUESSES ? 5 : 3 ) + [ 'object' => $who, 'subject' => self::subject( $row, $title, $tries ) ?? $say[0] ];
	}

	/** The same without the name of an account, for the subject of an email. Null when there is no such name in it. */
	private static function subject( array $row, string $title, int $tries ): ?string {
		return match ( $row['action'] ) {
			'login.new_device' => $tries >= self::GUESSES
				/* translators: %d: number. */
				? sprintf( _n( 'Somebody signed in as an administrator after %d wrong password', 'Somebody signed in as an administrator after %d wrong passwords', $tries, 'alastor' ), $tries )
				: __( 'Somebody signed in as an administrator from a new device', 'alastor' ),
			'login.admin_guessing'         => __( 'Somebody is trying to guess the password of an administrator', 'alastor' ),
			'user.admin_created'           => __( 'There is a new administrator', 'alastor' ),
			'user.role_changed'            => __( 'The role of a user was changed', 'alastor' ),
			'user.app_password_created'    => __( 'A program can now sign in with an account of your site', 'alastor' ),
			'user.waiting'                 => __( 'A new account waits for your approval', 'alastor' ),
			'twofactor.disabled'           => __( 'Two-step login was switched off for an account', 'alastor' ),
			'twofactor.recovery_code_used' => __( 'Somebody signed in with a recovery code', 'alastor' ),
			default                        => preg_match( '/^(?:user|login|twofactor|passkey|session|account|lockdown\.admin)/', $row['action'] ) ? $title : null,
		};
	}

	/** The same item in words for a channel that shows plain text above its list. */
	public static function words( array $item ): string {
		$out = [ $item['how'], __( 'What to do now:', 'alastor' ) ];
		foreach ( $item['todo'] as $i => $step ) {
			$out[] = ( $i + 1 ) . '. ' . $step;
		}
		return implode( "\n", $out );
	}

	/** One finding as part of a message. Takes a row of the table. */
	public static function finding( array $row ): array {
		$object = (string) $row['object'];
		$file   = basename( str_replace( '\\', '/', $object ) );
		$facts  = Db::decode( $row['evidence'] ) ?? [];
		$open   = __( 'Open the finding. It shows what stands out and what you can do.', 'alastor' );
		$known  = __( 'Did you, your developer or an update do this? Then there is nothing to do.', 'alastor' );
		$back   = __( 'If not, open the finding. It shows how to put the original back.', 'alastor' );
		$away   = __( 'If nobody knows it, move it to quarantine there. You can undo that.', 'alastor' );
		$after  = __( 'Then change your password and start a full check.', 'alastor' );
		$kind   = $row['module'] . '.' . preg_replace( '/^' . preg_quote( $row['module'], '/' ) . '\./', '', $row['type'] );
		$say    = null;
		if ( 'file' === $row['object_type'] ) {
			$media = (bool) preg_match( '~(^|/)uploads/~', $object );
			$whose = match ( true ) {
				'wp-config.php' === $file, '.htaccess' === $file, '.user.ini' === $file => 'settings',
				(bool) preg_match( '~(^|/)wp-(admin|includes)/~', $object ) || ! str_contains( $object, '/' ) => 'core',
				(bool) preg_match( '~(^|/)plugins/~', $object )  => 'plugin',
				(bool) preg_match( '~(^|/)themes/~', $object )   => 'theme',
				default                                         => '',
			};
			$say   = match ( true ) {
				/* translators: %s: name of a file. */
				'scanner' === $row['module'] => [ sprintf( __( 'A file with suspicious code was found: %s', 'alastor' ), $file ), [ $open, $away, $after ] ],
				$media && 'settings' !== $whose && in_array( $kind, [ 'integrity.unexpected', 'persistence.writable' ], true )
					/* translators: %s: name of a file. */
					=> [ sprintf( __( 'There is a program file in the folder for your pictures: %s', 'alastor' ), $file ), [ __( 'Open the finding. Do you or your developer know this file? Then there is nothing to do.', 'alastor' ), $away, $after ] ],
				'integrity.modified' === $kind, 'persistence' === $row['module'] && 'settings' === $whose => [ sprintf( match ( $whose ) {
					/* translators: %s: name of a file. */
					'settings' => __( 'A settings file of your site was changed: %s', 'alastor' ),
					/* translators: %s: name of a file. */
					'core'     => __( 'A file of WordPress itself was changed: %s', 'alastor' ),
					/* translators: %s: name of a file. */
					'plugin'   => __( 'A file of a plugin was changed: %s', 'alastor' ),
					/* translators: %s: name of a file. */
					'theme'    => __( 'A file of your theme was changed: %s', 'alastor' ),
					/* translators: %s: name of a file. */
					default    => __( 'A file of your site was changed: %s', 'alastor' ),
				}, $file ), [ $known, 'settings' === $whose ? __( 'If not, ask your host or developer to put the old version back.', 'alastor' ) : $back, $after ] ],
				/* translators: %s: name of a file. */
				'integrity.missing' === $kind => [ sprintf( __( 'A file of your site is gone: %s', 'alastor' ), $file ), [ $known, $back ] ],
				/* translators: %s: name of a file. */
				'integrity.unexpected' === $kind, 'persistence.writable' === $kind => [ sprintf( __( 'There is a new file that nobody expects: %s', 'alastor' ), $file ), [ $open, $away, $after ] ],
				default => null,
			};
			if ( str_ends_with( (string) ( $row['rule_id'] ?? '' ), '.sends' ) ) {
				/* translators: %s: address of another site. */
				$say = [ sprintf( __( 'Your site now sends visitors to another site: %s', 'alastor' ), (string) ( $facts['sends_to'] ?? $file ) ), [ __( 'Did you or your developer set up this redirect? Then there is nothing to do.', 'alastor' ), __( 'If not, open the finding. It shows the line in the file that does it. Ask your host or developer to remove it.', 'alastor' ), $after ] ];
			} elseif ( 'persistence' === $row['module'] && ( $place = self::place( $row, $facts, $file, $media, [ $known, $open, $away, $after ] ) ) ) {
				$say = $place;
			} elseif ( ! $say && 'persistence' === $row['module'] ) {
				/* translators: %s: name of a file. */
				$say = [ sprintf( __( 'A file that runs on every page is new or was changed: %s', 'alastor' ), $file ), [ $known, __( 'If not, open the finding and follow the advice there.', 'alastor' ), $after ] ];
			}
		}
		$say ??= match ( $kind ) {
			/* translators: %s: user name. */
			'persistence.admins' => [ sprintf( __( 'Look at this account with administrator rights: %s', 'alastor' ), (string) ( $facts['login'] ?? $object ) ), [ __( 'Do you know this account, and should it have these rights? Then there is nothing to do.', 'alastor' ), __( 'If not, open the finding and lock the account there. That signs it out at once, and you can undo it.', 'alastor' ), $after ] ],
			'persistence.scripts' => [ __( 'Suspicious code was found in the database of your site', 'alastor' ), [ $open, $after ] ],
			/* translators: %s: title of a post. */
			'persistence.content' => [ sprintf( __( 'A page of your site holds hidden links or foreign code: %s', 'alastor' ), self::post( $row ) ), [ __( 'Open the page in WordPress and look for text or links that are not yours.', 'alastor' ), __( 'Restore an older revision of the page if there is one.', 'alastor' ), $after ] ],
			'persistence.settings' => [ __( 'An important setting of your site was changed', 'alastor' ), [ __( 'Did you change it? Then there is nothing to do.', 'alastor' ), __( 'If not, open Settings in WordPress and set the old value again.', 'alastor' ), $after ] ],
			'exposure.cloaking' => [ __( 'Search engines see a different page than your visitors', 'alastor' ), [ __( 'Hacked sites often do this. Start a full check.', 'alastor' ), __( 'Open the finding. It shows what is different.', 'alastor' ) ] ],
			'vulnerability.vulnerable_plugin', 'vulnerability.vulnerable_theme', 'vulnerability.vulnerable_core' => [
				/* translators: %s: name of a plugin or theme, or WordPress. */
				sprintf( __( '%s has a known security hole', 'alastor' ), self::component( $row, $facts ) ),
				! empty( $facts['fixed_in'] )
					/* translators: %s: version number. */
					? [ __( 'Make a backup.', 'alastor' ), sprintf( __( 'Open Updates in WordPress and update it to version %s or newer.', 'alastor' ), (string) $facts['fixed_in'] ) ]
					: [ __( 'Open Updates in WordPress and see whether there is a newer version.', 'alastor' ), __( 'If there is none, switch it off until its author has closed the hole.', 'alastor' ) ],
			],
			default => null,
		};
		if ( ! $say && 'scanner' === $row['module'] ) {
			$say = 'post' === $row['object_type']
				/* translators: %s: title of a post. */
				? [ sprintf( __( 'A page of your site holds hidden links or foreign code: %s', 'alastor' ), self::post( $row ) ), [ __( 'Open the page in WordPress and look for text or links that are not yours.', 'alastor' ), __( 'Restore an older revision of the page if there is one.', 'alastor' ), $after ] ]
				: [ __( 'Suspicious code was found in the database of your site', 'alastor' ), [ $open, $after ] ];
		}
		$say ??= [ (string) $row['title'], array_values( array_filter( [ $open, (string) $row['recommendation'] ] ) ) ];
		$how   = [ 'critical' => 'now', 'high' => 'soon' ][ $row['severity'] ] ?? 'time';
		$named = $say[0] === $row['title'] ? '' : (string) $row['title'];
		return self::item( [ $say[0], $how, $say[1] ], self::facts( [ __( 'Finding', 'alastor' ) => $named, 'file' === $row['object_type'] ? __( 'File', 'alastor' ) : __( 'Place', 'alastor' ) => $object ] ), $row['severity'], (int) $row['last_seen'], '#/findings/' . (int) $row['id'], (int) $row['severity_rank'] ) + [ 'object' => $object, 'subject' => match ( true ) { // Without the name of an account.
			'persistence.admins' === $kind => __( 'Look at an account with administrator rights', 'alastor' ),
			'user' === $row['object_type'] => __( 'Look at one of the accounts of your site', 'alastor' ),
			default                        => $say[0],
		} ];
	}

	/**
	 * Words for a file that the check of the ways back in reports, where "is new" or "was changed" would not be true or
	 * would leave out the main thing. Null when the usual words fit.
	 *
	 * @param string[] $steps Known, open, away and after, as in finding().
	 */
	private static function place( array $row, array $facts, string $file, bool $media, array $steps ): ?array {
		[ $known, $open, $away, $after ] = $steps;
		$rule  = (string) ( $row['rule_id'] ?? '' );
		$last  = (string) substr( (string) strrchr( $rule, '.' ), 1 );
		$state = (string) ( $facts['state'] ?? '' );
		return match ( true ) {
			/* translators: %s: name of a file. */
			'back' === $last => [ sprintf( __( 'A file that was removed is back: %s', 'alastor' ), $file ), [ __( 'Did you or your developer put it back? Then there is nothing to do.', 'alastor' ), $away, $after ] ],
			/* translators: %s: address of another site, or name of a file. */
			'redirect' === $last => [ sprintf( __( 'Your site sends visitors to another site: %s', 'alastor' ), (string) ( $facts['sends_to'] ?? '' ) ?: $file ), [ __( 'Did you or your developer set up this redirect? Then there is nothing to do.', 'alastor' ), __( 'If not, open the finding. It shows the line in the file that does it. Ask your host or developer to remove it.', 'alastor' ), $after ] ],
			/* translators: %s: name of a file. */
			in_array( $last, [ 'handler', 'prepend' ], true ) => [ sprintf( __( 'A settings file of your site has an unusual line: %s', 'alastor' ), $file ), [ $open, __( 'If nobody knows this line, ask your host or developer to remove it.', 'alastor' ), $after ] ],
			/* translators: %s: name of a file. */
			str_starts_with( $rule, 'AL-' ) => [ sprintf( __( 'A file with suspicious code was found: %s', 'alastor' ), $file ), [ $open, $away, $after ] ],
			/* translators: %s: name of a file. */
			'new' === $last && 'persistence.server_files' === $row['type'], 'php.ini' === strtolower( $file ) => [ sprintf( __( 'A settings file of your site is new or was changed: %s', 'alastor' ), $file ), [ $known, __( 'If not, ask your host or developer about it.', 'alastor' ), $after ] ],
			/* translators: %s: name of a file. */
			'persistence.plugins' === $row['type'], 'persistence.writable' === $row['type'] && ! $media && in_array( $state, [ 'known', 'changed' ], true ) => [ sprintf( __( 'There is a program file in an unusual place: %s', 'alastor' ), $file ), [ $open, $away, $after ] ],
			/* translators: %s: name of a file. */
			'known' === $state && 'persistence.writable' !== $row['type'] => [ sprintf( __( 'Look at this file, which runs on every page: %s', 'alastor' ), $file ), [ $open, $after ] ],
			default => null,
		};
	}

	/** A planned check that ended worse than before, for a message about the check-up. */
	public static function check( string $label, bool $ran, int $time ): array {
		return self::item( $ran
			/* translators: %s: name of a check. */
			? [ sprintf( __( 'This check now shows a problem: %s', 'alastor' ), $label ), 'soon', [ __( 'Open the check-up. It lists what to do first.', 'alastor' ) ] ]
			/* translators: %s: name of a check. */
			: [ sprintf( __( 'This check could not run: %s', 'alastor' ), $label ), 'time', [ __( 'Open the check-up and start it again.', 'alastor' ), __( 'If it fails again, open Diagnostics in ALASTOR. It shows what is in the way.', 'alastor' ) ] ],
			'', $ran ? 'medium' : 'info', $time, '#/checkup', $ran ? 3 : 1 );
	}

	private static function item( array $say, string $detail, string $severity, int $time, string $hash, int $rank ): array {
		return [
			'title'    => $say[0],
			'detail'   => $detail,
			'severity' => $severity,
			'time'     => $time,
			'link'     => admin_url( 'admin.php?page=alastor' ) . $hash,
			'how'      => match ( $say[1] ) {
				'now'  => __( 'Serious. Look at it now.', 'alastor' ),
				'soon' => __( 'Important. Look at it today.', 'alastor' ),
				'you'  => __( 'Harmless if you know about it. Serious if you do not.', 'alastor' ),
				default => __( 'Not urgent. Look at it when you have time.', 'alastor' ),
			},
			'todo'     => $say[2],
			'rank'     => $rank,
		];
	}

	/** One line for each fact, such as "Address: 203.0.113.7". */
	private static function facts( array $facts ): string {
		$out = [];
		foreach ( array_filter( $facts, 'strlen' ) as $name => $value ) {
			$out[] = $name . ': ' . $value;
		}
		return implode( "\n", $out );
	}

	private static function post( array $row ): string {
		return 'post' === $row['object_type'] ? ( wp_strip_all_tags( get_the_title( (int) preg_replace( '/\D/', '', (string) $row['object'] ) ) ) ?: '#' . preg_replace( '/\D/', '', (string) $row['object'] ) ) : (string) $row['object'];
	}

	private static function component( array $row, array $facts ): string {
		if ( 'core' === $row['object_type'] ) {
			return 'WordPress';
		}
		$file = WP_PLUGIN_DIR . '/' . ( $facts['component'] ?? '' );
		$name = 'plugin' === $row['object_type'] && ! empty( $facts['component'] ) && 0 === validate_file( $facts['component'] ) && is_file( $file ) ? get_file_data( $file, [ 'Name' => 'Plugin Name' ] )['Name'] : ( 'theme' === $row['object_type'] ? (string) wp_get_theme( $row['object'] )->get( 'Name' ) : '' );
		return '' !== $name ? $name : (string) $row['object'];
	}
}
