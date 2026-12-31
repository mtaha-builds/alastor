<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\ExpertHelp;

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Redact;
use Alastor\Core\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The path for an owner whose site was hacked. A step counts as seen by ALASTOR
 * only when a stored fact proves it; everything else is ticked by the owner,
 * and the two are never mixed up.
 */
final class Guide {

	public const OPTION = 'alastor_expert';

	/** @return array{started_at:int,noticed_at:int,by:int,steps:array,keys:array,notes:string}|null */
	public static function saved(): ?array {
		$s = get_option( self::OPTION, [] );
		return is_array( $s ) && ! empty( $s['started_at'] ) ? $s + [ 'noticed_at' => $s['started_at'], 'by' => 0, 'steps' => [], 'keys' => [], 'notes' => '' ] : null;
	}

	/** Facts count as proof from this moment on. */
	public static function since(): int {
		$s = self::saved();
		return $s ? min( $s['noticed_at'], $s['started_at'] ) : 0;
	}

	public static function start( ?int $noticed ): array|\WP_Error {
		if ( self::saved() ) {
			return new \WP_Error( 'alastor_started', __( 'The guide is already open.', 'alastor' ), [ 'status' => 409 ] );
		}
		$now = time();
		if ( null !== $noticed && $noticed > $now + MINUTE_IN_SECONDS ) {
			return new \WP_Error( 'alastor_date', __( 'This time is in the future.', 'alastor' ), [ 'status' => 400, 'fields' => [ 'noticed' => __( 'Choose a time that has passed.', 'alastor' ) ] ] );
		}
		if ( null !== $noticed && $noticed < $now - YEAR_IN_SECONDS ) {
			return new \WP_Error( 'alastor_date', __( 'This time is more than a year ago.', 'alastor' ), [ 'status' => 400, 'fields' => [ 'noticed' => __( 'Choose a time within the last year.', 'alastor' ) ] ] );
		}
		update_option( self::OPTION, [ 'started_at' => $now, 'noticed_at' => min( $now, $noticed ?? $now ), 'by' => get_current_user_id(), 'steps' => [], 'keys' => Facts::keys(), 'notes' => '' ], false );
		Audit::log( 'expert.guide_started', 'site', 'success', [], 'notice' );
		return self::view();
	}

	public static function mark( string $id, bool $done ): array|\WP_Error {
		$s = self::saved();
		if ( ! $s ) {
			return self::closed();
		}
		$step = array_column( self::steps( $s ), null, 'id' )[ $id ] ?? null;
		if ( ! $step ) {
			return new \WP_Error( 'alastor_not_found', __( 'This step does not exist.', 'alastor' ), [ 'status' => 404 ] );
		}
		if ( $done && ! $step['manual'] ) {
			return new \WP_Error( 'alastor_step', __( 'ALASTOR checks this step itself, so it cannot be ticked by hand.', 'alastor' ), [ 'status' => 409 ] );
		}
		if ( $done ) {
			$s['steps'][ $id ] = [ 'at' => time(), 'by' => get_current_user_id() ];
		} else {
			unset( $s['steps'][ $id ] );
		}
		update_option( self::OPTION, $s, false );
		Audit::log( $done ? 'expert.step_done' : 'expert.step_undone', $id, 'success', [ 'title' => $step['title'] ] );
		return self::view();
	}

	public static function notes( string $text ): array|\WP_Error {
		$s = self::saved();
		if ( ! $s ) {
			return self::closed();
		}
		$s['notes'] = Db::text( Redact::text( sanitize_textarea_field( $text ) ), 8000 );
		update_option( self::OPTION, $s, false );
		return self::view();
	}

	public static function end_preview(): array|\WP_Error {
		$s = self::saved();
		if ( ! $s ) {
			return self::closed();
		}
		$left = array_filter( self::steps( $s ), static fn( $x ) => 'done' !== $x['state'] && ! $x['optional'] );
		$warn = [];
		if ( $left ) {
			/* translators: 1: number of steps, 2: names of steps. */
			$warn[] = sprintf( _n( '%1$d step is not done: %2$s', '%1$d steps are not done: %2$s', count( $left ), 'alastor' ), count( $left ), implode( ', ', array_column( $left, 'title' ) ) );
		}
		return [
			'summary'    => __( 'The guide closes. Findings, incidents, backups and the activity log stay as they are.', 'alastor' ),
			'changes'    => array_values( array_filter( [
				$s['steps'] ? __( 'The steps you ticked are deleted.', 'alastor' ) : '',
				'' !== $s['notes'] ? __( 'Your notes are deleted.', 'alastor' ) : '',
			] ) ),
			'reversible' => false,
			'undo'       => __( 'This cannot be undone. Make a case file first if you want to keep a record.', 'alastor' ),
			'warnings'   => $warn,
		];
	}

	public static function end(): array|\WP_Error {
		$s = self::saved();
		if ( ! $s ) {
			return self::closed();
		}
		$steps = self::steps( $s );
		delete_option( self::OPTION );
		Audit::log( 'expert.guide_ended', 'site', 'success', [ 'done' => count( array_filter( $steps, static fn( $x ) => 'done' === $x['state'] ) ), 'steps' => count( $steps ), 'open_since' => $s['started_at'] ], 'notice' );
		return [ 'ok' => true, 'message' => __( 'The guide is closed.', 'alastor' ) ];
	}

	/** Everything the screen shows. */
	public static function view(): array {
		$s     = self::saved();
		$steps = self::steps( $s );
		$count = static fn( callable $f ) => count( array_filter( $steps, $f ) );
		$scan  = Facts::scan( 0 );
		return [
			'started'    => null !== $s,
			'started_at' => $s['started_at'] ?? null,
			'noticed_at' => $s['noticed_at'] ?? null,
			'notes'      => $s['notes'] ?? '',
			'now'        => [
				'urgent'      => Facts::urgent(),
				'open'        => array_sum( Findings::counts( 'severity', [ 'status' => 'open' ] ) ),
				'scan_at'     => $scan ? $scan->finished_at : null,
				'has_scanner' => null !== Facts::part( 'Scanner' ),
			],
			'phases'     => self::phases(),
			'steps'      => $steps,
			'counts'     => [
				'needed' => $count( static fn( $x ) => ! $x['optional'] ),
				'done'   => $count( static fn( $x ) => ! $x['optional'] && 'done' === $x['state'] ),
				'seen'   => $count( static fn( $x ) => ! $x['optional'] && 'done' === $x['state'] && 'alastor' === $x['proof'] ),
			],
			'people'     => Facts::people(),
			'host'       => self::host_message( $s ),
		];
	}

	public static function phases(): array {
		return [
			[ 'id' => 'now', 'title' => __( 'Right now', 'alastor' ), 'text' => __( 'Keep a copy of what happened before anything is changed. Deleting files first also deletes the traces that show how somebody got in.', 'alastor' ) ],
			[ 'id' => 'host', 'title' => __( 'Ask your host', 'alastor' ), 'text' => __( 'Your hosting provider sees things that WordPress and ALASTOR cannot see: the server logs, other sites in the same account, and older backups.', 'alastor' ) ],
			[ 'id' => 'clean', 'title' => __( 'Find and clean', 'alastor' ), 'text' => __( 'Look at every finding before you act. Each repair in ALASTOR shows what it will change first.', 'alastor' ) ],
			[ 'id' => 'keys', 'title' => __( 'Change passwords and keys', 'alastor' ), 'text' => __( 'Do this after the cleaning. Code that is still on the site could read the new passwords. If you cannot wait, change them now and once more after the cleaning.', 'alastor' ) ],
			[ 'id' => 'people', 'title' => __( 'Customers and the law', 'alastor' ), 'text' => __( 'ALASTOR cannot tell which laws apply to you, and nothing here is legal advice. These steps help you ask the right people in time.', 'alastor' ) ],
			[ 'id' => 'check', 'title' => __( 'Check and keep watching', 'alastor' ), 'text' => __( 'Hidden code often comes back. No tool can prove that a site is clean, so look more than once.', 'alastor' ) ],
		];
	}

	/** All steps with what is known about each of them. */
	public static function steps( ?array $s ): array {
		$since   = $s ? min( $s['noticed_at'], $s['started_at'] ) : 0;
		$opened  = $s['started_at'] ?? 0;
		$when    = static fn( int $t ) => (string) wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $t );
		$link    = static fn( string $part, string $to, string $label ) => Facts::part( $part ) ? [ 'link' => $to, 'link_label' => $label ] : [];
		$out     = [];
		$add     = static function ( string $phase, string $id, string $title, string $why, array $how, array $more = [] ) use ( &$out ): void {
			$out[] = $more + [ 'id' => $id, 'phase' => $phase, 'title' => $title, 'why' => $why, 'how' => $how, 'state' => 'todo', 'proof' => '', 'text' => '', 'manual' => true, 'optional' => false, 'link' => '', 'link_label' => '', 'done_at' => null, 'done_by' => '', 'accounts' => [] ];
		};
		// What ALASTOR can prove. Without a start date nothing is proven.
		$seen = static fn( bool $yes, string $text, bool $manual = false ) => $yes && $since
			? [ 'state' => 'done', 'proof' => 'alastor', 'text' => $text, 'manual' => false ]
			: [ 'text' => $text, 'manual' => $manual ];

		/* Right now. */

		$add( 'now', 'record', __( 'Write down what you saw', 'alastor' ),
			__( 'You will need the times later, for your host, a specialist or an authority. They are easy to forget.', 'alastor' ),
			[ __( 'What looked wrong, on which page, and when. Take screenshots.', 'alastor' ), __( 'What was changed shortly before: updates, new plugins, new accounts.', 'alastor' ), __( 'Every step you take from now on, with the time. The notes on this page are a good place.', 'alastor' ) ] );

		$backups = Facts::backups( $since );
		$mine    = $backups ? array_values( array_filter( $backups, static fn( $b ) => $opened && $b['created_at'] >= $opened && 'both' === $b['what'] ) ) : [];
		$add( 'now', 'copy', __( 'Make a copy of the site as it is', 'alastor' ),
			__( 'It is the evidence, and a way back if a repair goes wrong.', 'alastor' ),
			[ __( 'This copy can contain the harmful code. Note that on it, and do not restore it to a public site.', 'alastor' ), __( 'Keep older backups too. One of them may be from before the attack.', 'alastor' ) ],
			( null === $backups
				? $seen( false, __( 'The backup part of ALASTOR is not available, so make this copy with your host or another tool.', 'alastor' ), true )
				: $seen( (bool) $mine, $mine
					/* translators: %s: date and time. */
					? sprintf( __( 'A backup was made on %s.', 'alastor' ), $when( $mine[0]['created_at'] ) )
					: __( 'No ALASTOR backup of files and database was made since you opened this guide.', 'alastor' ), true ) ) + $link( 'Backup', '/backups', __( 'Open Backups', 'alastor' ) ) );

		$lock = Facts::lockdown();
		if ( $lock ) {
			$used = $lock['on'] || $since && self::logged( 'lockdown.on', $since );
			$add( 'now', 'lockdown', __( 'Close the site for everyone but you', 'alastor' ),
				__( 'Useful when somebody unknown is signed in or files change while you look. Customers cannot sign in while it is on.', 'alastor' ), [],
				$seen( $used, $lock['on'] ? __( 'The lockdown is on.', 'alastor' ) : ( $used ? __( 'The lockdown was used and has ended.', 'alastor' ) : __( 'The lockdown is off.', 'alastor' ) ) )
				+ [ 'optional' => true, 'link' => '/incidents/lockdown', 'link_label' => __( 'Open the lockdown', 'alastor' ) ] );
		}

		$add( 'now', 'computer', __( 'Check the computers used for this site', 'alastor' ),
			__( 'Passwords are often stolen from a computer, not from the site. New passwords typed on that computer would be stolen again.', 'alastor' ),
			[ __( 'Update the system and the browser, and run a full check with an antivirus program.', 'alastor' ), __( 'Do this on every computer of a person who can manage the site.', 'alastor' ) ] );

		/* Host. */

		$add( 'host', 'host_ask', __( 'Send your host these questions', 'alastor' ),
			__( 'Many hosts delete log files after a few days, so ask today.', 'alastor' ),
			[ __( 'Use the support form or phone number inside your hosting account, not one from an email you received.', 'alastor' ), __( 'Never send a password. A real support team does not ask for it.', 'alastor' ) ] );
		$add( 'host', 'host_access', __( 'Look for unknown access in the hosting account', 'alastor' ),
			__( 'An attacker can keep a way in outside WordPress, where ALASTOR cannot look.', 'alastor' ),
			[ __( 'SFTP, FTP and SSH accounts and SSH keys that nobody knows.', 'alastor' ), __( 'Scheduled tasks (cron jobs), mail forwards, databases and subdomains that nobody created.', 'alastor' ), __( 'Other sites in the same account. If one of them is infected, this one can be infected again.', 'alastor' ) ] );

		/* Clean. */

		$scan    = $since ? Facts::scan( $since ) : null;
		$urgent  = Facts::urgent();
		$has     = null !== Facts::part( 'Scanner' );
		$partial = $scan && 'completed_with_warnings' === $scan->state ? ' ' . __( 'It had warnings: read them, because something was not checked.', 'alastor' ) : '';
		$add( 'clean', 'scan', __( 'Run a full scan', 'alastor' ),
			__( 'It shows where to look. It finds what its rules know, so a scan without findings does not prove that nothing is there.', 'alastor' ), [],
			( $has
				/* translators: %s: date and time. */
				? $seen( (bool) $scan, $scan ? sprintf( __( 'A full scan finished on %s.', 'alastor' ), $when( $scan->finished_at ) ) . $partial : ( $since && Facts::scan( $since, true ) ? __( 'Only a quick or partial scan has finished since you noticed the problem.', 'alastor' ) : __( 'No scan has finished since you noticed the problem.', 'alastor' ) ) )
				: $seen( false, __( 'The scanner of ALASTOR is not available, so ALASTOR cannot see this.', 'alastor' ), true ) ) + $link( 'Scanner', '/scanner', __( 'Open the scanner', 'alastor' ) ) );
		$add( 'clean', 'findings', __( 'Handle every critical and high finding', 'alastor' ),
			__( 'Look at the evidence, then quarantine, repair or dismiss it with a reason. Group what belongs together in an incident.', 'alastor' ),
			[ __( 'If you are not sure about a file, do not delete it. Quarantine keeps a copy that you can put back.', 'alastor' ) ],
			( $urgent
				/* translators: %d: number of findings. */
				? $seen( false, sprintf( _n( '%d is still open.', '%d are still open.', $urgent, 'alastor' ), $urgent ) )
				: ( Facts::checks( $since ?: PHP_INT_MAX )
					? $seen( true, __( 'No critical or high finding is open.', 'alastor' ) )
					: [ 'state' => 'unknown', 'text' => __( 'None is open, but no check has finished since you noticed the problem. That does not mean the site is clean.', 'alastor' ), 'manual' => false ] ) )
			+ [ 'link' => '/findings', 'link_label' => __( 'Open Findings', 'alastor' ) ] );
		$updates = Facts::updates();
		$add( 'clean', 'updates', __( 'Install waiting updates', 'alastor' ),
			__( 'An old plugin or theme with a known hole is a common way in.', 'alastor' ), [],
			( null === $updates
				? [ 'state' => 'unknown', 'text' => __( 'WordPress has not looked for updates in the last two days. Open the page and check again.', 'alastor' ), 'manual' => false ]
				/* translators: %d: number of updates. */
				: $seen( 0 === $updates, $updates ? sprintf( _n( '%d update is waiting.', '%d updates are waiting.', $updates, 'alastor' ), $updates ) : __( 'WordPress reports no waiting updates. Paid plugins may need a look on the page of their maker.', 'alastor' ) ) )
			+ [ 'link' => admin_url( 'update-core.php' ), 'link_label' => __( 'Open updates', 'alastor' ) ] );

		$add( 'clean', 'unused', __( 'Remove plugins and themes you do not use', 'alastor' ),
			__( 'A plugin that is only switched off can still be attacked.', 'alastor' ),
			[ __( 'Keep one standard WordPress theme as a reserve.', 'alastor' ), __( 'Replace a plugin or theme that came from an unofficial download with the original.', 'alastor' ) ],
			[ 'link' => admin_url( 'plugins.php' ), 'link_label' => __( 'Open plugins', 'alastor' ) ] );

		/* Passwords and keys. */

		$admins = Facts::admins( $since );
		$new    = count( array_filter( $admins, static fn( $a ) => $a['new'] ) );
		$people = [ 'link' => admin_url( 'users.php?role=administrator' ), 'link_label' => __( 'Open administrators', 'alastor' ) ];
		$add( 'keys', 'admins', __( 'Check every administrator account', 'alastor' ),
			__( 'An extra administrator is an easy way back in.', 'alastor' ),
			[ __( 'Ask each person whether the account is theirs. Remove the ones nobody knows, and the ones nobody needs.', 'alastor' ), __( 'Look at the email address too. A changed address lets somebody else reset the password.', 'alastor' ) ],
			/* translators: %d: number of accounts. */
			[ 'text' => sprintf( _n( '%d account can manage this site.', '%d accounts can manage this site.', count( $admins ), 'alastor' ), count( $admins ) )
				/* translators: %d: number of accounts. */
				. ( $new ? ' ' . sprintf( _n( '%d of them was created since you noticed the problem.', '%d of them were created since you noticed the problem.', $new, 'alastor' ), $new ) : '' ),
				'accounts' => $admins ] + $people );
		$waiting = count( array_filter( $admins, static fn( $a ) => ! $a['changed_at'] ) );
		$add( 'keys', 'passwords', __( 'Give every administrator a new password', 'alastor' ),
			__( 'Assume that the old ones are known to somebody else.', 'alastor' ),
			[ __( 'Use a new, long password for each account, one that is used nowhere else. A password manager helps.', 'alastor' ) ],
			( Facts::records_users()
				? $seen( $admins && 0 === $waiting, $waiting
					/* translators: 1: number of accounts, 2: total. */
					? sprintf( __( 'The activity log has no password change for %1$d of %2$d accounts since you noticed the problem.', 'alastor' ), $waiting, count( $admins ) )
					: __( 'The activity log shows a new password for every administrator.', 'alastor' ), true )
				: [ 'state' => 'unknown', 'text' => __( 'The activity log does not record changes to users, so ALASTOR cannot see this.', 'alastor' ) ] ) + $people );
		if ( $admins && null !== $admins[0]['two_factor'] ) {
			$without = count( array_filter( $admins, static fn( $a ) => ! $a['two_factor'] ) );
			$add( 'keys', 'two_factor', __( 'Turn on two-step sign-in for every administrator', 'alastor' ),
				__( 'A stolen password alone is then not enough.', 'alastor' ), [],
				$seen( 0 === $without, $without
					/* translators: 1: number of accounts, 2: total. */
					? sprintf( __( '%1$d of %2$d administrators do not use the two-step sign-in of ALASTOR.', 'alastor' ), $without, count( $admins ) )
					: __( 'Every administrator uses two-step sign-in.', 'alastor' ), true ) + [ 'link' => '/login', 'link_label' => __( 'Open Login', 'alastor' ) ] );
		}
		$apps = array_sum( array_column( $admins, 'app_passwords' ) );
		$add( 'keys', 'app_passwords', __( 'Remove application passwords you do not know', 'alastor' ),
			__( 'They let other programs sign in, and they keep working after the normal password is changed.', 'alastor' ),
			[ __( 'They are listed at the bottom of each profile page.', 'alastor' ) ],
			( $apps
				/* translators: %d: number of passwords. */
				? $seen( false, sprintf( _n( 'Administrators have %d application password.', 'Administrators have %d application passwords.', $apps, 'alastor' ), $apps ), true )
				: $seen( true, __( 'No administrator has an application password.', 'alastor' ) ) ) + $people );
		$now  = Facts::keys();
		$same = $s ? count( array_intersect_assoc( $now, $s['keys'] ) ) : 4;
		$add( 'keys', 'salts', __( 'Replace the WordPress security keys', 'alastor' ),
			__( 'New keys sign everybody out, also somebody who stole a session. You have to sign in again too.', 'alastor' ),
			[ __( 'They are the eight lines from AUTH_KEY to NONCE_SALT in wp-config.php.', 'alastor' ), __( 'If a cloud, mail or backup password is stored in ALASTOR, use the Hardening screen where it is available. Changing the file by hand makes those stored passwords unreadable.', 'alastor' ) ],
			$seen( $s && 0 === $same, 0 === $same ? __( 'The keys are not the ones from when you opened this guide.', 'alastor' ) : ( $same < 4 ? __( 'Only some of the keys were replaced since you opened this guide.', 'alastor' ) : __( 'The keys are still the ones from when you opened this guide.', 'alastor' ) ), (bool) $s ) + $link( 'Hardening', '/hardening', __( 'Open Hardening', 'alastor' ) ) );
		$add( 'keys', 'outside', __( 'Change the passwords outside WordPress', 'alastor' ),
			__( 'WordPress stores the database password in a file. Whoever could read that file has it.', 'alastor' ),
			[ __( 'First the mailbox that receives your password reset links.', 'alastor' ), __( 'The hosting account, SFTP, FTP and SSH.', 'alastor' ), __( 'The database. Put the new password into wp-config.php straight away, because the site stops without it.', 'alastor' ), __( 'Turn on two-step sign-in wherever it is offered.', 'alastor' ) ] );
		$add( 'keys', 'services', __( 'Replace the keys of connected services', 'alastor' ),
			__( 'Plugins keep keys for payment, mail, newsletters, maps or storage in the database. They can be used from anywhere.', 'alastor' ),
			[ __( 'Create a new key at each service, enter it on the site, then delete the old key.', 'alastor' ), __( 'Look at the recent use in each service for things you did not do.', 'alastor' ) ] );

		/* Customers and the law. */

		$add( 'people', 'data', __( 'Find out which personal data was at risk', 'alastor' ),
			__( 'You need this to decide whom to tell. ALASTOR can count records, but it cannot see whether somebody copied them.', 'alastor' ),
			[ __( 'Think of form entries, newsletter lists, bookings and uploaded documents too.', 'alastor' ), __( 'Write down what you know, what you assume, and what you cannot find out.', 'alastor' ) ] );
		$add( 'people', 'law', __( 'Ask which legal duties you have', 'alastor' ),
			__( 'Many countries have rules about telling an authority or the people affected, and some of them set a short time limit that starts when you learn of the problem.', 'alastor' ),
			[ __( 'Ask the data protection authority of your country, or a lawyer. Where your customers live can matter too.', 'alastor' ), __( 'Example: for a personal data breach under the EU General Data Protection Regulation, Article 33 names 72 hours for telling the authority, with exceptions.', 'alastor' ), __( 'Read your contracts as well: with clients, insurers and payment providers.', 'alastor' ), __( 'Consider a report to the police. Keep the copy and your notes for it.', 'alastor' ) ],
			[ 'link' => 'https://eur-lex.europa.eu/eli/reg/2016/679/oj', 'link_label' => __( 'Read the EU regulation', 'alastor' ) ] );
		$add( 'people', 'payment', __( 'Tell your payment provider, if you take payments', 'alastor' ),
			__( 'Harmful code on a checkout page can copy card details while they are typed, even when your site never stores them.', 'alastor' ),
			[ __( 'Ask what they need from you, and whether they saw unusual payments.', 'alastor' ) ], [ 'optional' => true ] );
		$add( 'people', 'customers', __( 'Tell the people who are affected', 'alastor' ),
			__( 'They can protect themselves only if they know. Ask first whether an authority or a lawyer has to see the message.', 'alastor' ),
			[ __( 'Say what happened, when, and which data it was about.', 'alastor' ), __( 'Say what you have done, and what they should do now, for example change a password they use elsewhere too.', 'alastor' ), __( 'Say what you do not know yet. Do not promise that nothing was taken if you cannot prove it.', 'alastor' ), __( 'Give one way to reach you.', 'alastor' ) ], [ 'optional' => true ] );

		/* Check. */

		$repair = max( $since, Facts::last_repair() );
		$again  = $since ? Facts::scan( $repair ) : null;
		$add( 'check', 'rescan', __( 'Scan again after the last repair', 'alastor' ),
			__( 'It shows whether something was missed or has already come back.', 'alastor' ), [],
			( $has
				? $seen( $again && 0 === $urgent, $again
					? ( $urgent ? __( 'A scan finished after the last repair, but critical or high findings are still open.', 'alastor' )
						/* translators: %s: date and time. */
						: sprintf( __( 'The scan of %s began after the last repair, and no critical or high finding is open.', 'alastor' ), $when( $again->started_at ) ) )
					: __( 'No full scan has begun and finished since the last repair.', 'alastor' ) )
				: $seen( false, __( 'The scanner of ALASTOR is not available, so ALASTOR cannot see this.', 'alastor' ), true ) ) + $link( 'Scanner', '/scanner', __( 'Open the scanner', 'alastor' ) ) );
		$watches = Facts::watches();
		if ( null !== $watches ) {
			$live = array_values( array_filter( $watches, static fn( $w ) => $since && $w['started_at'] >= $since && in_array( $w['state'], [ 'active', 'done' ], true ) ) );
			$add( 'check', 'watch', __( 'Start the return watch', 'alastor' ),
				__( 'ALASTOR looks at the cleaned places again after 1 hour, 1 day and 7 days. It belongs to an incident.', 'alastor' ), [],
				$seen( (bool) $live, $live ? ( 'active' === $live[0]['state'] ? __( 'The return watch is running.', 'alastor' ) : __( 'The return watch made all its checks. Read the results in the incident.', 'alastor' ) ) : __( 'No return watch was started.', 'alastor' ) )
				+ [ 'link' => '/incidents/watch', 'link_label' => __( 'Open the return watch', 'alastor' ) ] );
		}
		$add( 'check', 'visit', __( 'Use the site like a visitor', 'alastor' ),
			__( 'Some harmful code shows itself only to visitors who are not signed in, or only on a phone, or only to people who come from a search engine.', 'alastor' ),
			[ __( 'Open it signed out, in a private window and on a phone with mobile data.', 'alastor' ), __( 'Go to it from a search result as well. Look for titles and pages you did not write.', 'alastor' ), __( 'Send a form and place a test order, if you have them.', 'alastor' ) ],
			[ 'link' => home_url( '/' ), 'link_label' => __( 'Open the site', 'alastor' ) ] );
		$add( 'check', 'warnings', __( 'Check for browser and search warnings', 'alastor' ),
			__( 'Browsers and search engines can keep warning people after the site is repaired, until you ask for a new check.', 'alastor' ),
			[ __( 'Sign in to the webmaster page of each search engine you use, read its security messages and ask for a review.', 'alastor' ), __( 'If your mail no longer arrives, ask your host whether the server address is on a blocklist.', 'alastor' ) ],
			$link( 'Reputation', '/reputation', __( 'Open Reputation', 'alastor' ) ) );
		$fresh = $again && $backups ? array_values( array_filter( $backups, static fn( $b ) => $b['created_at'] >= $again->finished_at && $b['verified_at'] ) ) : [];
		$add( 'check', 'fresh', __( 'Make a new backup after the last scan', 'alastor' ),
			__( 'It is your new way back. Keep it apart from the copy you made at the start.', 'alastor' ), [],
			( null === $backups
				? $seen( false, __( 'The backup part of ALASTOR is not available, so make this copy with your host or another tool.', 'alastor' ), true )
				: $seen( $fresh && 0 === $urgent, $fresh
					/* translators: %s: date and time. */
					? sprintf( __( 'The backup of %s was made after the last scan, and its files passed the integrity check.', 'alastor' ), $when( $fresh[0]['created_at'] ) ) . ( $urgent ? ' ' . __( 'Critical or high findings are still open, so make another one after they are handled.', 'alastor' ) : '' )
					: __( 'There is no checked ALASTOR backup from after the last scan.', 'alastor' ), true ) ) + $link( 'Backup', '/backups', __( 'Open Backups', 'alastor' ) ) );

		// Ticks of the owner, only where ALASTOR has no proof of its own.
		foreach ( $out as &$step ) {
			$mark = $s['steps'][ $step['id'] ] ?? null;
			if ( $mark && 'done' !== $step['state'] && $step['manual'] ) {
				$step['state']   = 'done';
				$step['proof']   = 'owner';
				$step['done_at'] = (int) $mark['at'];
				$step['done_by'] = Findings::user_name( (int) $mark['by'] );
			}
			$step['manual'] = $s && $step['manual'];
		}
		return $out;
	}

	/** A message the owner can copy. It holds only the address of the site and the time. */
	public static function host_message( ?array $s ): string {
		$t = $s['noticed_at'] ?? time();
		return implode( "\n", [
			__( 'Hello,', 'alastor' ),
			'',
			/* translators: 1: site address, 2: date and time with time zone. */
			sprintf( __( 'I believe that my site %1$s was hacked. I noticed it on %2$s.', 'alastor' ), home_url( '/' ), wp_date( 'Y-m-d H:i T', $t ) ),
			'',
			__( 'Please help me with these points:', 'alastor' ),
			__( '1. Please keep the log files of this account (web access, errors, FTP, SFTP, SSH and mail) and tell me how I can get a copy. Which days are still there?', 'alastor' ),
			__( '2. Did you see unusual sign-ins, uploads, mail or traffic in this account in the last 30 days?', 'alastor' ),
			__( '3. Are other sites in my account or on the same server affected?', 'alastor' ),
			__( '4. Which backups do you have, and from which days? Please do not delete the older ones now.', 'alastor' ),
			__( '5. Which FTP, SFTP and SSH accounts, SSH keys and scheduled tasks exist in my account?', 'alastor' ),
			__( '6. Have you limited or blocked anything, such as mail or the site itself? What do you need from me to lift it?', 'alastor' ),
			'',
			__( 'Thank you.', 'alastor' ),
		] );
	}

	private static function logged( string $action, int $since ): bool {
		return Audit::query( [ 'action' => $action, 'from' => $since, 'per_page' => 1 ] )['total'] > 0;
	}

	private static function closed(): \WP_Error {
		return new \WP_Error( 'alastor_not_started', __( 'Open the guide first.', 'alastor' ), [ 'status' => 409 ] );
	}
}
