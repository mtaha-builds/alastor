<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\IncidentDesk;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Job;
use Alastor\Core\Jobs;
use Alastor\Core\Plugin;
use Alastor\Core\Redact;
use Alastor\Core\Settings;
use Alastor\ExpertHelp\Facts;

defined( 'ABSPATH' ) || exit;

/**
 * The checks that have to pass before a statement can say so. It reads results that other
 * parts of ALASTOR stored, and what a person confirmed. It scans nothing itself.
 *
 * A result counts only if the check began after the last repair.
 */
final class Checks {

	/** Entries of the activity log that mean: something was repaired or put back. */
	private const REPAIRS = [ 'file.cleaned', 'file.quarantined', 'file.restored', 'file.rolled_back', 'integrity.restored', 'backup.restored', 'backup.restore_undone', 'persistence.undone', 'persistence.cron_remove', 'persistence.option_*', 'persistence.role_restore', 'persistence.file_vault', 'component.updated', 'component.auto_updated' ];

	/** Ways to report harmful code or a way back in. Settings that could be stricter are not part of it. */
	private const HARM = [ 'signature', 'heuristic', 'integrity', 'persistence', 'behaviour' ];

	/** What a person can confirm, with the words for the statement. */
	public static function confirmable(): array {
		return [
			'accounts'      => __( 'I looked at every account that can write or manage. All of them belong to people I know.', 'alastor' ),
			'passwords'     => __( 'Every administrator has a new password.', 'alastor' ),
			'app_passwords' => __( 'I know what each application password is used for.', 'alastor' ),
			'keys'          => __( 'The WordPress security keys were replaced.', 'alastor' ),
			'differences'   => __( 'I read the comparison of the two records and can explain every difference.', 'alastor' ),
			'outside'       => __( 'The passwords of the hosting account, SFTP, the database and the mailbox were changed.', 'alastor' ),
			'visit'         => __( 'I used the site signed out and on a phone, and saw nothing unusual.', 'alastor' ),
			'host'          => __( 'The host looked at the server and its logs.', 'alastor' ),
		];
	}

	/** The time after which a check has to begin: the last repair, or the opening of the ticket. The same second is not after. */
	public static function since( array $t ): int {
		$last = 0;
		foreach ( [ 'success', 'partial' ] as $outcome ) { // One that stopped half-way changed something too.
			$last = max( $last, (int) ( Audit::query( [ 'actions' => self::REPAIRS, 'outcome' => $outcome, 'from' => $t['created_at'], 'per_page' => 1 ] )['items'][0]['created_at'] ?? 0 ) );
		}
		return max( $t['created_at'], $last, Facts::last_repair() );
	}

	/** @return array{since:int,needed:int,passed:int,ok:bool,items:array,accounts:array}|\WP_Error */
	public static function of( int $ticket ): array|\WP_Error {
		$t = Tickets::row( $ticket );
		if ( ! $t ) {
			return Tickets::missing();
		}
		if ( ! class_exists( Facts::class ) ) {
			return new \WP_Error( 'alastor_no_facts', __( 'The part of ALASTOR that reads the results of the checks is not available.', 'alastor' ), [ 'status' => 409 ] );
		}
		$since  = self::since( $t );
		$before = Records::ready( $ticket, 'before' );
		$admins = Facts::admins( $since );
		$items  = array_merge(
			self::jobs( $since ),
			[ self::findings( $t ) ],
			self::incident( $t, $since ),
			self::people( $t, $since, $before, $admins ),
			self::records( $t, $since, $before ),
			self::extras( $t, $since )
		);
		$needed = array_filter( $items, static fn( $i ) => $i['required'] );
		$passed = array_filter( $needed, static fn( $i ) => 'pass' === $i['state'] );
		return [
			'since'    => $since,
			'needed'   => count( $needed ),
			'passed'   => count( $passed ),
			'ok'       => count( $needed ) === count( $passed ),
			'items'    => $items,
			'accounts' => array_values( array_map( static fn( $u ) => [ 'name' => $u['name'] ] + $u['v'], self::accounts() ) ),
		];
	}

	private static function accounts(): array {
		return array_map( static fn( $u ) => [ 'name' => $u['name'], 'v' => array_intersect_key( $u['v'], array_flip( [ 'email', 'roles', 'created' ] ) ) ], Snapshot::users() );
	}

	/**
	 * @param string   $state pass, fail, todo (nobody has checked yet) or unknown (cannot be seen here).
	 * @param string[] $gaps  What this check left out.
	 */
	private static function item( string $id, string $label, string $state, string $text, array $more = [] ): array {
		return $more + [ 'id' => $id, 'label' => $label, 'state' => $state, 'text' => $text, 'required' => true, 'proof' => 'alastor', 'at' => null, 'link' => '', 'link_label' => '', 'start' => '', 'confirm' => '', 'gaps' => [] ];
	}

	/** Newest finished job of a type that began after a moment and covered everything. */
	private static function job( string $type, int $since, callable $whole ): ?Job {
		foreach ( Jobs::history( $type, 30 ) as $j ) {
			if ( $j->started_at > $since && in_array( $j->state, [ 'completed', 'completed_with_warnings' ], true ) && $whole( $j ) ) {
				return $j;
			}
		}
		return null;
	}

	/** The checks of other parts that run as a job. */
	private static function jobs( int $since ): array {
		$out  = [];
		$left = static function ( ?Job $j ): array {
			return $j ? array_slice( array_values( array_filter( array_map( static fn( $w ) => is_string( $w ) ? $w : (string) ( $w['text'] ?? '' ), (array) $j->warnings ) ) ), 0, 10 ) : [];
		};
		$add  = static function ( string $id, string $label, string $type, ?Job $j, string $link, string $link_label, array $gaps, bool $required = true, string $void = '' ) use ( &$out ): void {
			// A check that ran but could not look counts as not known, never as passed.
			$out[] = self::item( $id, $label, $j ? ( '' === $void ? 'pass' : 'unknown' ) : 'todo', '' !== $void ? $void : ( $j
				/* translators: %s: date and time. */
				? sprintf( __( 'Began on %s and finished.', 'alastor' ), History::when( $j->started_at ) ) . ( $gaps ? ' ' . __( 'Not everything could be checked: see the statement.', 'alastor' ) : '' )
				: __( 'Has not run completely since the last repair.', 'alastor' ) ), [ 'at' => $j ? $j->finished_at : null, 'link' => $link, 'link_label' => $link_label, 'start' => $type, 'gaps' => $gaps, 'required' => $required ] );
		};
		// A part that is missing or was stopped after an error must not make the list of needed checks shorter.
		$lost = static function ( string $id, string $label ) use ( &$out ): void {
			$out[] = self::item( $id, $label, 'unknown', __( 'This part of ALASTOR is not running, so nothing was checked. Look at Diagnostics.', 'alastor' ), [ 'link' => '/diagnostics', 'link_label' => __( 'Open Diagnostics', 'alastor' ) ] );
		};
		$name = __( 'Full malware scan of files and database', 'alastor' );
		if ( Facts::part( 'Scanner' ) ) {
			$j    = self::job( 'scanner.scan', $since, static fn( $j ) => 'full' === ( $j->summary['mode'] ?? '' ) );
			$skip = $j ? (int) array_sum( array_map( 'intval', (array) ( $j->summary['skipped'] ?? [] ) ) ) : 0;
			$gaps = $left( $j );
			if ( $skip ) {
				/* translators: %d: number of files. */
				$gaps[] = sprintf( _n( 'The malware scan left out %d file or folder. The scanner lists it with the reason.', 'The malware scan left out %d files or folders. The scanner lists them with the reason.', $skip, 'alastor' ), $skip );
			}
			$none = $j && isset( $j->summary['listed'] ) && ! $j->summary['listed'];
			$add( 'scan', $name, 'scanner.scan', $j, '/scanner', __( 'Open the scanner', 'alastor' ), $gaps, true, $none ? __( 'The scan finished, but it found no file to read. Run it again.', 'alastor' ) : '' );
		} else {
			$lost( 'scan', $name );
		}
		$name = __( 'Comparison of all program files with their reference', 'alastor' );
		if ( Facts::part( 'Integrity' ) ) {
			$j    = self::job( 'integrity.check', $since, static fn( $j ) => ! empty( $j->summary['full'] ) );
			$n    = $j ? (int) ( $j->summary['unchecked'] ?? 0 ) + (int) ( $j->summary['unreadable'] ?? 0 ) : 0;
			$gaps = $left( $j );
			if ( $n ) {
				/* translators: %d: number of files. */
				$gaps[] = sprintf( _n( 'The file check could not compare %d file or folder.', 'The file check could not compare %d files or folders.', $n, 'alastor' ), $n );
			}
			$void = '';
			if ( $j && ! empty( $j->summary['failed'] ) ) {
				/* translators: %d: number of plugins or themes. */
				$void = sprintf( _n( '%d plugin, theme or part of WordPress was not compared, because WordPress.org could not be asked. Run it again.', '%d plugins, themes or parts of WordPress were not compared, because WordPress.org could not be asked. Run it again.', (int) $j->summary['failed'], 'alastor' ), (int) $j->summary['failed'] );
			}
			$add( 'integrity', $name, 'integrity.check', $j, '/integrity', __( 'Open File integrity', 'alastor' ), $gaps, true, $void );
		} else {
			$lost( 'integrity', $name );
		}
		$name = __( 'Places where code or accounts can hide', 'alastor' );
		if ( Facts::part( 'Persistence' ) ) {
			$j    = self::job( 'persistence.check', $since, static fn( $j ) => empty( $j->scope['quick'] ) && empty( $j->scope['surfaces'] ) );
			$gaps = $left( $j );
			$n    = $j ? (int) ( $j->summary['incomplete'] ?? 0 ) : 0;
			/* translators: %d: number of places. */
			$void = $n ? sprintf( _n( '%d place could not be checked completely.', '%d places could not be checked completely.', $n, 'alastor' ), $n ) : '';
			$add( 'persistence', $name, 'persistence.check', $j, '/persistence', __( 'Open Return paths', 'alastor' ), $gaps, true, $void );
		} else {
			$lost( 'persistence', $name );
		}
		$name = __( 'Known holes in WordPress, plugins and themes', 'alastor' );
		if ( ! Facts::part( 'Vulnerability' ) ) {
			$lost( 'holes', $name );
		} elseif ( Settings::get( 'vulnerability.enabled' ) ) {
			$j    = self::job( 'vulnerability.check', $since, static fn() => true );
			$gaps = $left( $j );
			if ( $j && ! empty( $j->summary['errors'] ) ) {
				$gaps[] = __( 'Some plugins or themes could not be looked up in the list of known holes.', 'alastor' );
			}
			$none = $j && ! empty( $j->summary['errors'] ) && (int) $j->summary['errors'] >= (int) ( $j->summary['components'] ?? 0 );
			$add( 'holes', $name, 'vulnerability.check', $j, '/vulnerabilities', __( 'Open Vulnerabilities', 'alastor' ), $gaps, true, $none ? __( 'The lists of known holes did not answer completely for any part of the site. Run it again.', 'alastor' ) : '' );
		}
		if ( Facts::part( 'Exposure' ) ) {
			$j = self::job( 'exposure.check', $since, static fn() => true );
			$add( 'exposure', __( 'Files that visitors should not be able to open', 'alastor' ), 'exposure.check', $j, '/exposure', __( 'Open Outside view', 'alastor' ), $left( $j ), false );
			$n = $j ? count( array_filter( Findings::query( [ 'module' => 'exposure', 'status' => 'open', 'per_page' => 500 ] )['items'], static fn( $f ) => str_starts_with( $f['type'], 'open_' ) ) ) : 0;
			if ( $n ) {
				/* translators: %d: number of files or folders. */
				$out[ array_key_last( $out ) ] = [ 'state' => 'fail', 'start' => '', 'text' => sprintf( _n( 'Visitors can open %d file or folder.', 'Visitors can open %d files or folders.', $n, 'alastor' ), $n ) ] + $out[ array_key_last( $out ) ];
			}
		}
		if ( Facts::part( 'Activity' ) ) {
			$j     = self::job( 'activity.check', $since, static fn() => true );
			$item  = [ 'at' => $j ? $j->finished_at : null, 'link' => '/activity', 'link_label' => __( 'Open the activity log', 'alastor' ), 'start' => 'activity.check', 'required' => false ];
			$out[] = self::item( 'log', __( 'Seal of the activity log', 'alastor' ), $j ? ( empty( $j->summary['broken'] ) ? 'pass' : 'fail' ) : 'todo', $j ? (string) ( $j->summary['text'] ?? '' ) : __( 'Has not run since the last repair.', 'alastor' ), $item );
		}
		return $out;
	}

	/** Open findings that point to harm, and serious known holes. */
	public static function harmful(): array {
		$list = Findings::query( [ 'status' => 'open', 'severity' => [ 'critical', 'high', 'medium' ], 'method' => self::HARM, 'per_page' => 500 ] )['items'];
		// A return path can be a mere setting, for example that everybody who signs up becomes an administrator.
		$ways = Findings::query( [ 'status' => 'open', 'severity' => [ 'critical', 'high', 'medium' ], 'module' => 'persistence', 'per_page' => 500 ] )['items'];
		$list = array_merge( $list, $ways, Findings::query( [ 'status' => 'open', 'severity' => [ 'critical', 'high' ], 'method' => 'vulnerability', 'per_page' => 500 ] )['items'] );
		return array_values( array_column( $list, null, 'id' ) );
	}

	private static function findings( array $t ): array {
		$open = array_column( self::harmful(), 'id' );
		$mine = array_column( array_filter( Tickets::findings( $t ), static fn( $f ) => $f['open'] ), 'id' );
		$n    = count( array_unique( array_merge( $open, $mine ) ) );
		return self::item( 'findings', __( 'No open finding that points to harm', 'alastor' ), $n ? 'fail' : 'pass', $n
			/* translators: %d: number of findings. */
			? sprintf( _n( '%d finding is open.', '%d findings are open.', $n, 'alastor' ), $n ) . ' ' . __( 'Handle each one, or dismiss it with a reason.', 'alastor' )
			: __( 'None is open: no critical, high or medium one about code, files, accounts or tasks, no serious known hole, and none of this ticket.', 'alastor' ), [ 'link' => '/findings', 'link_label' => __( 'Open Findings', 'alastor' ), 'at' => time() ] );
	}

	private static function incident( array $t, int $since ): array {
		if ( ! $t['incident_id'] ) {
			return [];
		}
		$label = __( 'Second look at the cleaned places of the incident', 'alastor' );
		if ( ! Facts::part( 'Incident' ) ) {
			return [ self::item( 'again', $label, 'unknown', __( 'This part of ALASTOR is not running, so nothing was checked. Look at Diagnostics.', 'alastor' ), [ 'link' => '/diagnostics', 'link_label' => __( 'Open Diagnostics', 'alastor' ) ] ) ];
		}
		$c     = \Alastor\Incident\Watch::last_check( $t['incident_id'] );
		$fresh = $c && $c['checked_at'] > $since;
		$ok    = $fresh && ! $c['returned'] && ! $c['present'];
		$gaps  = $fresh && $c['unknown']
			/* translators: %d: number of places. */
			? [ sprintf( _n( '%d place of the incident could not be looked at again.', '%d places of the incident could not be looked at again.', $c['unknown'], 'alastor' ), $c['unknown'] ) ] : [];
		if ( $fresh && $c['changed'] ) {
			/* translators: %d: number of places. */
			$gaps[] = sprintf( _n( 'At %d place of the incident there is something else now. A person has to look at it.', 'At %d places of the incident there is something else now. A person has to look at them.', $c['changed'], 'alastor' ), $c['changed'] );
		}
		$state = $ok ? ( $c['total'] > $c['unknown'] ? 'pass' : 'unknown' ) : ( $fresh ? 'fail' : 'todo' );
		return [ self::item( 'again', $label, $state, $fresh ? \Alastor\Incident\Watch::sentence( $c ) : __( 'Not done since the last repair.', 'alastor' ), [ 'at' => $fresh ? $c['checked_at'] : null, 'gaps' => $gaps, 'link' => '/incidents/' . $t['incident_id'] . '?tab=checks', 'link_label' => __( 'Open the incident', 'alastor' ) ] ) ];
	}

	/** A confirmation counts only if it was given after the last repair. */
	private static function mark( array $t, string $id, int $since ): ?array {
		$m = $t['confirmed'][ $id ] ?? null;
		return $m && $m['at'] > $since ? [ 'at' => (int) $m['at'], 'by' => Findings::user_name( (int) $m['by'] ), 'note' => (string) $m['note'] ] : null;
	}

	/** A check that only a person can make. */
	private static function asked( array $t, int $since, string $id, string $label, string $todo, array $more = [] ): array {
		$m    = self::mark( $t, $id, $since );
		$text = $m
			/* translators: 1: person, 2: date and time. */
			? sprintf( __( 'Confirmed by %1$s on %2$s. ALASTOR cannot see this.', 'alastor' ), $m['by'], History::when( $m['at'] ) ) . ( '' !== $m['note'] ? ' ' . $m['note'] : '' )
			: ( isset( $t['confirmed'][ $id ] ) ? __( 'It was confirmed before the last repair. Look again.', 'alastor' ) : $todo );
		return self::item( $id, $label, $m ? 'pass' : 'todo', $text, $more + [ 'proof' => 'owner', 'confirm' => self::confirmable()[ $id ], 'at' => $m['at'] ?? null ] );
	}

	/** Accounts, passwords and keys. Where a record from before exists, ALASTOR compares with it. */
	private static function people( array $t, int $since, ?array $before, array $admins ): array {
		$users = [ 'link' => admin_url( 'users.php' ), 'link_label' => __( 'Open the users', 'alastor' ) ];
		$facts = $before ? Records::facts( $before['id'] ) : [];
		$out   = [ self::asked( $t, $since, 'accounts', __( 'Every account belongs to a known person', 'alastor' ), __( 'Confirm it after you looked at each one. The list is shown when you do.', 'alastor' ), $users ) ];

		$label = __( 'New password for every administrator', 'alastor' );
		$old   = [];
		$lost  = [];
		foreach ( $facts ? $admins : [] as $a ) {
			// An account that is older than the record but not in it cannot be compared.
			if ( empty( $facts['users'][ 'u' . $a['id'] ]['v']['password'] ) && $a['registered'] <= $before['created_at'] ) {
				$lost[] = $a['login'];
			}
		}
		foreach ( $facts ? Snapshot::users() : [] as $key => $u ) {
			$was = $facts['users'][ $key ]['v']['password'] ?? null;
			if ( $was && $was === $u['v']['password'] && in_array( (int) substr( $key, 1 ), array_column( $admins, 'id' ), true ) ) {
				$old[] = $u['name'];
			}
		}
		$out[] = $facts
			? self::item( 'passwords', $label, $old ? 'fail' : ( $lost ? 'unknown' : 'pass' ), $old
				/* translators: %s: login names. */
				? sprintf( __( 'Still the password from before the clean-up: %s', 'alastor' ), implode( ', ', array_slice( $old, 0, 20 ) ) )
				/* translators: %s: login names. */
				: ( $lost ? sprintf( __( 'Older than the record before the clean-up, but not in it, so the password cannot be compared: %s. Look at who gave this account its rights.', 'alastor' ), implode( ', ', array_slice( $lost, 0, 20 ) ) ) : __( 'No administrator has the password from the record before the clean-up. If one was changed while harmful code was still there, change it once more.', 'alastor' ) ), $users + [ 'at' => time() ] )
			: self::asked( $t, $since, 'passwords', $label, __( 'There is no record from before to compare with, so confirm it yourself.', 'alastor' ), $users );

		$label = __( 'New WordPress security keys', 'alastor' );
		$link  = Facts::part( 'Hardening' ) ? [ 'link' => '/hardening', 'link_label' => __( 'Open Hardening', 'alastor' ) ] : [];
		if ( $facts ) {
			$now  = Snapshot::keys();
			$same = count( array_filter( $now, static fn( $r, $k ) => $r['v']['key'] === (string) ( $facts['keys'][ $k ]['v']['key'] ?? '' ), ARRAY_FILTER_USE_BOTH ) );
			/* translators: %d: number of keys. */
			$out[] = self::item( 'keys', $label, $same ? 'fail' : 'pass', $same ? sprintf( _n( '%d of 8 keys is still the one from before the clean-up.', '%d of 8 keys are still the ones from before the clean-up.', $same, 'alastor' ), $same ) : __( 'All eight keys are different from those in the record before the clean-up. Stolen sessions no longer work.', 'alastor' ), $link + [ 'at' => time() ] );
		} else {
			$out[] = self::asked( $t, $since, 'keys', $label, __( 'There is no record from before to compare with, so confirm it yourself.', 'alastor' ), $link );
		}

		$apps  = array_sum( array_column( $admins, 'app_passwords' ) );
		$label = __( 'No unknown application passwords', 'alastor' );
		$out[] = $apps
			/* translators: %d: number of passwords. */
			? self::asked( $t, $since, 'app_passwords', $label, sprintf( _n( 'Administrators have %d application password. Look at it on the profile page and confirm it.', 'Administrators have %d application passwords. Look at them on the profile pages and confirm them.', $apps, 'alastor' ), $apps ), $users )
			: self::item( 'app_passwords', $label, 'pass', __( 'No administrator has an application password.', 'alastor' ), $users + [ 'at' => time() ] );
		return $out;
	}

	/** The record after the clean-up and the comparison. */
	private static function records( array $t, int $since, ?array $before ): array {
		if ( ! $before ) {
			return [];
		}
		$after = Records::ready( $t['id'], 'after' );
		$fresh = $after && $after['created_at'] > $since;
		$out   = [ self::item( 'record', __( 'Record of the site after the clean-up', 'alastor' ), $fresh ? 'pass' : 'todo', $fresh
			/* translators: 1: number of files, 2: date and time. */
			? sprintf( _n( '%1$d file recorded on %2$s.', '%1$d files recorded on %2$s.', $after['files'], 'alastor' ), $after['files'], History::when( $after['finished_at'] ) )
			: ( $after ? __( 'The newest record is from before the last repair.', 'alastor' ) : __( 'Not made yet.', 'alastor' ) ), [ 'at' => $fresh ? $after['finished_at'] : null, 'start' => 'record', 'gaps' => $fresh && $after['summary']['not_hashed'] ? [
				/* translators: %d: number of files. */
				sprintf( _n( 'For %d large file the record holds only size and date.', 'For %d large files the record holds only size and date.', $after['summary']['not_hashed'], 'alastor' ), $after['summary']['not_hashed'] ),
			] : [] ] ) ];
		// A confirmation needs a finished record, so the same second is late enough here.
		$need  = max( $since, $fresh ? $after['finished_at'] - 1 : 0 );
		$out[] = self::asked( $t, $need, 'differences', __( 'Differences between the two records are explained', 'alastor' ), __( 'Read the comparison under Records and confirm it.', 'alastor' ), [ 'link' => '/desk/' . $t['id'] . '?tab=records', 'link_label' => __( 'Open the records', 'alastor' ) ] );
		return $out;
	}

	/** Useful, but a statement does not wait for these. */
	private static function extras( array $t, int $since ): array {
		$free    = [ 'required' => false ];
		$updates = Facts::updates();
		$out     = [ self::item( 'updates', __( 'No waiting updates', 'alastor' ), null === $updates ? 'unknown' : ( $updates ? 'fail' : 'pass' ), null === $updates
			? __( 'WordPress has not looked for updates in the last two days.', 'alastor' )
			/* translators: %d: number of updates. */
			: ( $updates ? sprintf( _n( '%d update is waiting.', '%d updates are waiting.', $updates, 'alastor' ), $updates ) : __( 'WordPress reports none.', 'alastor' ) ), $free + [ 'link' => admin_url( 'update-core.php' ), 'link_label' => __( 'Open updates', 'alastor' ), 'at' => null === $updates ? null : time() ] ) ];
		$out[]   = self::asked( $t, $since, 'outside', __( 'New passwords outside WordPress', 'alastor' ), __( 'Hosting account, SFTP, database and mailbox. ALASTOR cannot see them.', 'alastor' ), $free );
		$out[]   = self::asked( $t, $since, 'visit', __( 'The site used like a visitor', 'alastor' ), __( 'Some harmful code shows itself only to visitors who are not signed in, or only on a phone.', 'alastor' ), $free + [ 'link' => home_url( '/' ), 'link_label' => __( 'Open the site', 'alastor' ) ] );
		$out[]   = self::asked( $t, $since, 'host', __( 'The host looked at the server', 'alastor' ), __( 'Your host sees logs and other sites in the account that ALASTOR cannot see.', 'alastor' ), $free );
		return $out;
	}

	/** A person confirms a check, or takes the confirmation back. */
	public static function confirm( int $ticket, string $id, bool $on, string $note = '' ): bool|\WP_Error {
		global $wpdb;
		$t = Tickets::row( $ticket );
		if ( ! $t || 'closed' === $t['status'] ) {
			return $t ? Tickets::closed() : Tickets::missing();
		}
		$c = self::of( $ticket );
		if ( is_wp_error( $c ) ) {
			return $c;
		}
		$item = array_column( $c['items'], null, 'id' )[ $id ] ?? null;
		if ( ! $item || '' === $item['confirm'] ) {
			return new \WP_Error( 'alastor_check', __( 'ALASTOR checks this itself, so it cannot be confirmed by hand.', 'alastor' ), [ 'status' => 400 ] );
		}
		if ( 'differences' === $id && $on && 'pass' !== ( array_column( $c['items'], 'state', 'id' )['record'] ?? '' ) ) {
			return new \WP_Error( 'alastor_check', __( 'Make the record after the clean-up first. Then there is something to compare.', 'alastor' ), [ 'status' => 409 ] );
		}
		$all  = $t['confirmed'];
		$note = Db::text( Redact::text( sanitize_textarea_field( $note ) ), 500 );
		if ( $on ) {
			$all[ $id ] = [ 'at' => time(), 'by' => get_current_user_id(), 'note' => $note ];
		} else {
			unset( $all[ $id ] );
		}
		$wpdb->update( Db::table( 'desk_tickets' ), [ 'confirmed' => Db::encode( $all ) ], [ 'id' => $ticket ] );
		History::add( $ticket, 'change', $on ? __( 'Confirmed', 'alastor' ) . ': ' . $item['confirm'] : __( 'Confirmation taken back', 'alastor' ) . ': ' . $item['confirm'], $note );
		return true;
	}

	/** Starts the checks that have not run since the last repair. @return array|\WP_Error started and refused, by name. */
	public static function start( int $ticket ): array|\WP_Error {
		$t = Tickets::row( $ticket );
		if ( ! $t || 'closed' === $t['status'] ) {
			return $t ? Tickets::closed() : Tickets::missing();
		}
		$c = self::of( $ticket );
		if ( is_wp_error( $c ) ) {
			return $c;
		}
		$out = [ 'jobs' => [], 'refused' => [] ];
		foreach ( $c['items'] as $i ) {
			if ( '' === $i['start'] || 'record' === $i['start'] || ! in_array( $i['state'], [ 'todo', 'unknown' ], true ) ) {
				continue;
			}
			$job = Jobs::dispatch( $i['start'], 'scanner.scan' === $i['start'] ? [ 'mode' => 'full', 'reread' => true ] : [], 'manual' );
			if ( is_wp_error( $job ) ) {
				$out['refused'][] = $i['label'] . ': ' . $job->get_error_message();
			} else {
				$out['jobs'][] = $job;
			}
		}
		if ( $out['jobs'] ) {
			/* translators: %d: number of checks. */
			History::add( $ticket, 'change', sprintf( _n( '%d check started', '%d checks started', count( $out['jobs'] ), 'alastor' ), count( $out['jobs'] ) ) );
		}
		return $out;
	}
}
