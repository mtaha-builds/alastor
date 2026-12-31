<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\ExpertHelp;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery -- Own tables, or figures WordPress has no function for.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching -- The current state is needed, not a cached one.

use Alastor\Core\Audit;
use Alastor\Core\Db;
use Alastor\Core\Findings;
use Alastor\Core\Jobs;
use Alastor\Core\Paths;
use Alastor\Core\Vault;

defined( 'ABSPATH' ) || exit;

/**
 * Collects what a specialist needs to start. Names, addresses, secrets, code
 * and files stay out unless the owner adds them. Nothing is stored or sent:
 * the finished file goes to the owner's browser and nowhere else.
 */
final class CaseFile {

	public const FILES    = 10;
	private const BYTES   = 102400;
	private const ROWS    = 300;
	private const NEVER   = '~(^|/)(wp-config[^/]*|\.env[^/]*|\.htpasswd|\.git-credentials|\.netrc|\.my\.cnf|id_(rsa|dsa|ecdsa|ed25519)[^/]*|[^/]+\.(pem|key|p12|pfx|ppk|sql|sql\.gz|kdbx|jks))$~i';
	private const HASHED  = 20971520;
	private const EVENTS  = [ 'user.*', 'role.*', 'plugin.*', 'theme.*', 'core.*', 'file.*', 'vault.*', 'option.*', 'incident.*', 'lockdown.*', 'recovery.*', 'finding.*', 'settings.*', 'backup.*', 'session.*', 'hardening.*', 'login.success' ];

	/** What can go into the file. "on" is the first choice. */
	public static function parts(): array {
		$list = [
			[ 'id' => 'guide', 'on' => true, 'label' => __( 'Steps of the guide', 'alastor' ), 'help' => __( 'Which steps are done, and whether ALASTOR saw it or you ticked it.', 'alastor' ) ],
			[ 'id' => 'findings', 'on' => true, 'label' => __( 'Findings', 'alastor' ), 'help' => __( 'What the checks found, where, how sure they are, and the SHA-256 of the files. File names are included as they are.', 'alastor' ) ],
			[ 'id' => 'checks', 'on' => true, 'label' => __( 'Checks that ran', 'alastor' ), 'help' => __( 'Name, result and time of the last 50.', 'alastor' ) ],
			[ 'id' => 'changes', 'on' => true, 'label' => __( 'Changes on the site', 'alastor' ), 'help' => __( 'Sign-ins, accounts, plugins, themes, files and settings from the activity log. Accounts appear as numbers.', 'alastor' ) ],
			[ 'id' => 'admins', 'on' => true, 'label' => __( 'Administrator accounts', 'alastor' ), 'help' => __( 'Number of accounts, their age and password changes. Accounts appear as numbers.', 'alastor' ) ],
			[ 'id' => 'software', 'on' => true, 'label' => __( 'Plugins and themes', 'alastor' ), 'help' => __( 'Name, version and whether each one is active.', 'alastor' ) ],
		];
		if ( Facts::part( 'Incident' ) ) {
			$list[] = [ 'id' => 'incidents', 'on' => true, 'label' => __( 'Incidents', 'alastor' ), 'help' => __( 'Title, state and what was done.', 'alastor' ) ];
		}
		if ( Facts::part( 'Backup' ) ) {
			$list[] = [ 'id' => 'backups', 'on' => true, 'label' => __( 'Backups', 'alastor' ), 'help' => __( 'Time, size and whether the files were checked. Not where they are.', 'alastor' ) ];
		}
		return array_merge( array_map( static fn( $p ) => $p + [ 'private' => false ], $list ), [
			[ 'id' => 'notes', 'on' => false, 'private' => true, 'label' => __( 'My notes', 'alastor' ), 'help' => __( 'The notes you wrote in the guide, as you wrote them.', 'alastor' ) ],
			[ 'id' => 'names', 'on' => false, 'private' => true, 'label' => __( 'Account names and email addresses', 'alastor' ), 'help' => __( 'Shows login names in place of numbers, and email addresses that appear in findings.', 'alastor' ) ],
			[ 'id' => 'addresses', 'on' => false, 'private' => true, 'label' => __( 'IP addresses', 'alastor' ), 'help' => __( 'Helps to follow an attacker. Can also be the address of a customer or of your own staff.', 'alastor' ) ],
			[ 'id' => 'evidence', 'on' => false, 'private' => true, 'label' => __( 'Evidence of the findings', 'alastor' ), 'help' => __( 'Short pieces of code or data that a check pointed at. Known passwords and keys are taken out.', 'alastor' ) ],
		] );
	}

	/** Files with a finding that can still be read, here or from the quarantine. Each path once, for the owner to pick from. */
	public static function files(): array {
		$list = Findings::query( [ 'object_type' => 'file', 'per_page' => 200, 'orderby' => 'last_seen', 'order' => 'desc' ] )['items'];
		$list = array_values( array_filter( $list, static fn( $f ) => ! preg_match( self::NEVER, $f['object'] ) && ( $f['open'] || 'resolved' === $f['status'] ) ) );
		$out = [];
		foreach ( $list as $f ) {
			$known = $out[ $f['object'] ] ?? null;
			if ( $known && ( $known['open'] || ! $f['open'] ) ) {
				continue; // Another finding about the same file, no more important than the one listed.
			}
			$path = Paths::safe( Paths::abs( $f['object'] ) );
			$here = $path && is_file( $path );
			if ( $here || self::stored( $f['id'] ) ) {
				$out[ $f['object'] ] = [ 'id' => $f['id'], 'path' => $f['object'], 'title' => $f['title'], 'severity' => $f['severity'], 'open' => $f['open'], 'quarantined' => ! $here ];
			}
		}
		return array_values( $out );
	}

	/** The copy that the quarantine keeps for a finding. */
	private static function stored( int $finding_id ): ?array {
		foreach ( Vault::list( [ 'finding_id' => $finding_id, 'limit' => 200 ] ) as $v ) {
			if ( (int) ( $v['finding_id'] ?? 0 ) === $finding_id && 'stored' === ( $v['state'] ?? '' ) ) {
				return $v;
			}
		}
		return null;
	}

	/**
	 * @param string[] $parts    Ids from parts().
	 * @param int[]    $file_ids Findings whose whole file is added.
	 */
	public static function build( array $parts, string $message = '', string $contact = '', array $file_ids = [] ): array {
		$known = array_column( self::parts(), null, 'id' );
		$want  = array_fill_keys( array_intersect( array_keys( $known ), $parts ), true );
		$clean = new Scrub( isset( $want['names'] ), isset( $want['addresses'] ) );
		$guide = Guide::saved();
		$since = Guide::since();
		$from  = ( $since ?: time() ) - 30 * DAY_IN_SECONDS;
		$admin = Facts::admins( $since );
		foreach ( $admin as $a ) {
			$clean->know( $a['login'], $a['name'] );
		}
		$out = [ self::site( $clean, $guide ) ];
		$own = static fn( string $t ) => $clean->code( Db::text( $t, 8000 ) );
		if ( '' !== trim( $contact ) || '' !== trim( $message ) ) {
			$out[] = [ 'id' => 'message', 'title' => __( 'From the owner', 'alastor' ), 'facts' => array_values( array_filter( [
				'' !== trim( $contact ) ? [ 'label' => __( 'Contact', 'alastor' ), 'value' => $own( $contact ) ] : null,
				'' !== trim( $message ) ? [ 'label' => __( 'Message', 'alastor' ), 'value' => $own( $message ) ] : null,
			] ) ) ];
		}
		if ( isset( $want['notes'] ) && $guide && '' !== $guide['notes'] ) {
			$out[] = [ 'id' => 'notes', 'title' => __( 'Notes of the owner', 'alastor' ), 'facts' => [ [ 'label' => __( 'Notes', 'alastor' ), 'value' => $own( $guide['notes'] ) ] ] ];
		}
		foreach ( [
			'guide'     => static fn() => self::guide( $clean, $guide ),
			'findings'  => static fn() => self::findings( $clean, $since, isset( $want['evidence'] ) ),
			'incidents' => static fn() => self::incidents( $clean ),
			'changes'   => static fn() => self::changes( $clean, $from, isset( $want['addresses'] ) ),
			'admins'    => static fn() => self::admins( $clean, $admin, $since ),
			'checks'    => static fn() => self::checks( $clean ),
			'backups'   => static fn() => self::backups(),
			'software'  => static fn() => self::software( $clean ),
		] as $id => $make ) {
			if ( isset( $want[ $id ] ) ) {
				$out[] = $make();
			}
		}
		$warn = [];
		if ( $file_ids ) {
			[ $section, $warn ] = self::contents( $clean, $file_ids );
			if ( $section ) {
				$out[] = $section;
			}
		}
		if ( isset( $want['evidence'] ) && ! isset( $want['findings'] ) ) {
			$warn[] = __( 'Evidence belongs to the findings. Add the findings too, or it is not in the file.', 'alastor' );
		}
		if ( isset( $want['notes'] ) && ( ! $guide || '' === $guide['notes'] ) ) {
			$warn[] = __( 'You have not written any notes in the guide yet.', 'alastor' );
		}
		$left = [ __( 'Passwords, keys, sign-in cookies and database access', 'alastor' ), __( 'Orders, comments, form entries and other data of visitors', 'alastor' ), __( 'The folder of the site on the server', 'alastor' ) ];
		foreach ( $known as $id => $p ) {
			if ( ! isset( $want[ $id ] ) ) {
				$left[] = $p['label'];
			}
		}
		if ( ! array_filter( $out, static fn( $s ) => 'files' === $s['id'] ) ) {
			$left[] = __( 'Contents of files', 'alastor' );
		}
		return [
			'data'     => [
				'format'     => 'alastor-case',
				'version'    => 1,
				'created_at' => self::time( time() ),
				'alastor'      => ALASTOR_VERSION,
				'about'      => __( 'Made by the owner of the site with the ALASTOR plugin, from results stored on the site. A finding is something to look at and does not prove an attack. A missing finding does not prove that the site is clean. Known secrets were taken out automatically, which can miss one. The owner was asked to read the file before passing it on.', 'alastor' ),
				'left_out'   => $left,
				'sections'   => $out,
			],
			'warnings' => $warn,
		];
	}

	public static function time( ?int $t ): string {
		return $t ? gmdate( 'Y-m-d H:i:s', $t ) . ' UTC' : '';
	}

	private static function site( Scrub $c, ?array $guide ): array {
		global $wpdb;
		return [ 'id' => 'site', 'title' => __( 'Site', 'alastor' ), 'facts' => [
			[ 'label' => __( 'Address', 'alastor' ), 'value' => home_url( '/' ) ],
			[ 'label' => __( 'Problem noticed', 'alastor' ), 'value' => $guide ? self::time( $guide['noticed_at'] ) : __( 'not recorded', 'alastor' ) ],
			[ 'label' => 'WordPress', 'value' => get_bloginfo( 'version' ) . ( is_multisite() ? ', ' . __( 'network of sites', 'alastor' ) : '' ) ],
			[ 'label' => 'PHP', 'value' => PHP_VERSION ],
			[ 'label' => __( 'Database', 'alastor' ), 'value' => $c->code( (string) $wpdb->get_var( 'SELECT VERSION()' ) ) ],
			[ 'label' => __( 'Web server', 'alastor' ), 'value' => (string) preg_replace( '/[^A-Za-z0-9.\/ _-].*/', '', (string) ( $_SERVER['SERVER_SOFTWARE'] ?? '' ) ) ], // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared or checked strictly by the code around it. Cleaning it first could hide an attack or change a secret.
			[ 'label' => __( 'Language', 'alastor' ), 'value' => get_locale() ],
			[ 'label' => __( 'Time zone', 'alastor' ), 'value' => wp_timezone_string() ],
		] ];
	}

	private static function guide( Scrub $c, ?array $guide ): array {
		$states = [ 'done' => __( 'done', 'alastor' ), 'todo' => __( 'not done', 'alastor' ), 'unknown' => __( 'not known', 'alastor' ) ];
		$rows   = $guide ? array_map( static fn( $s ) => [
			'step'  => $s['title'],
			'state' => $states[ $s['state'] ],
			'proof' => [ 'alastor' => __( 'seen by ALASTOR', 'alastor' ), 'owner' => __( 'ticked by the owner', 'alastor' ) ][ $s['proof'] ] ?? '',
			'note'  => $c->text( $s['text'] ),
		], Guide::steps( $guide ) ) : [];
		return [ 'id' => 'guide', 'title' => __( 'Steps of the guide', 'alastor' ), 'columns' => [ 'step' => __( 'Step', 'alastor' ), 'state' => __( 'State', 'alastor' ), 'proof' => __( 'How known', 'alastor' ), 'note' => __( 'Detail', 'alastor' ) ], 'rows' => $rows, 'total' => count( $rows ), 'empty' => __( 'The guide was not opened.', 'alastor' ) ];
	}

	private static function findings( Scrub $c, int $since, bool $evidence ): array {
		$open = Findings::query( [ 'status' => 'open', 'per_page' => self::ROWS, 'orderby' => 'severity', 'order' => 'desc' ] );
		$done = $since ? array_filter( Findings::query( [ 'status' => 'resolved', 'per_page' => self::ROWS, 'orderby' => 'last_seen', 'order' => 'desc' ] )['items'], static fn( $f ) => max( $f['resolved_at'], $f['status_at'] ) >= $since ) : [];
		$rows = [];
		foreach ( array_merge( $open['items'], $done ) as $f ) {
			$row = [
				'no'         => $f['id'],
				'severity'   => $f['severity'],
				'confidence' => $f['confidence'],
				'status'     => $f['status'],
				'title'      => $c->text( $f['title'] ),
				'object'     => $c->target( $f['object_type'], $f['object'] ),
				'reason'     => $c->text( $f['reason'] ),
				'rule'       => trim( $f['module'] . ' ' . $f['rule_id'] ),
				'first_seen' => self::time( $f['first_seen'] ),
				'last_seen'  => self::time( $f['last_seen'] ),
				'sha256'     => 'file' === $f['object_type'] ? self::hash( $f['object'] ) : '',
			];
			if ( $evidence ) {
				$row['evidence'] = $f['evidence'] ? $c->text( (string) wp_json_encode( $f['evidence'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE ) ) : '';
			}
			$rows[] = $row;
		}
		return [ 'id' => 'findings', 'title' => __( 'Findings', 'alastor' ), 'columns' => [
			'no' => __( 'No.', 'alastor' ), 'severity' => __( 'Severity', 'alastor' ), 'confidence' => __( 'Confidence', 'alastor' ), 'status' => __( 'Status', 'alastor' ), 'title' => __( 'Finding', 'alastor' ), 'object' => __( 'Where', 'alastor' ), 'reason' => __( 'Reason', 'alastor' ),
			'rule' => __( 'Rule', 'alastor' ), 'first_seen' => __( 'First seen', 'alastor' ), 'last_seen' => __( 'Last seen', 'alastor' ), 'sha256' => __( 'SHA-256 of the file now', 'alastor' ),
		] + ( $evidence ? [ 'evidence' => __( 'Evidence', 'alastor' ) ] : [] ), 'rows' => $rows, 'total' => $open['total'] + count( $done ), 'empty' => Facts::checks( 0 ) ? __( 'None from the checks that ran.', 'alastor' ) : __( 'No check has finished on this site yet.', 'alastor' ) ];
	}

	private static function hash( string $object ): string {
		$path = Paths::safe( Paths::abs( $object ) );
		return $path && is_file( $path ) && is_readable( $path ) && filesize( $path ) <= self::HASHED ? (string) hash_file( 'sha256', $path ) : '';
	}

	private static function incidents( Scrub $c ): array {
		$rows = [];
		foreach ( Facts::incidents() ?? [] as $i ) {
			$rows[] = [ 'time' => self::time( $i['created_at'] ), 'incident' => $i['id'], 'what' => $c->text( $i['title'] ), 'detail' => 'closed' === $i['status'] ? $c->text( $i['outcome_label'] ) : __( 'open', 'alastor' ) ];
			foreach ( array_reverse( \Alastor\Incident\Incidents::entries( $i['id'] ) ) as $e ) {
				if ( 'note' !== $e['kind'] ) {
					$rows[] = [ 'time' => self::time( $e['created_at'] ), 'incident' => $i['id'], 'what' => $c->text( $e['title'] ), 'detail' => 'action' === $e['kind'] ? $c->text( $e['detail'] ) : '' ];
				}
			}
		}
		return [ 'id' => 'incidents', 'title' => __( 'Incidents', 'alastor' ), 'columns' => [ 'time' => __( 'Time', 'alastor' ), 'incident' => __( 'No.', 'alastor' ), 'what' => __( 'What', 'alastor' ), 'detail' => __( 'Detail', 'alastor' ) ], 'rows' => array_slice( $rows, 0, self::ROWS ), 'total' => count( $rows ), 'empty' => __( 'No incident was opened.', 'alastor' ) ];
	}

	private static function changes( Scrub $c, int $from, bool $addresses ): array {
		$log  = Audit::query( [ 'actions' => self::EVENTS, 'from' => $from, 'per_page' => self::ROWS ] );
		$rows = [];
		foreach ( $log['items'] as $e ) {
			$person = preg_match( '/^(user|login)\./', $e['action'] );
			$rows[] = [
				'time'    => self::time( $e['created_at'] ),
				'what'    => class_exists( \Alastor\Activity\Labels::class ) ? \Alastor\Activity\Labels::title( $e['action'] ) : $e['action'],
				'object'  => $person ? $c->target( 'user', $e['object'] ) : $c->text( $e['object'] ),
				'outcome' => $e['outcome'],
				'by'      => '' !== $e['actor'] ? $c->account( $e['actor'] ) : '',
			] + ( $addresses ? [ 'ip' => $e['ip'] ] : [] );
		}
		$failed = Audit::query( [ 'action' => 'login.failed', 'from' => $from, 'per_page' => 1 ] )['total'];
		return [ 'id' => 'changes', 'title' => __( 'Changes on the site', 'alastor' ), 'facts' => [ [ 'label' => __( 'From', 'alastor' ), 'value' => self::time( $from ) ], [ 'label' => __( 'Failed sign-ins', 'alastor' ), 'value' => $failed ] ],
			'columns' => [ 'time' => __( 'Time', 'alastor' ), 'what' => __( 'What', 'alastor' ), 'object' => __( 'Object', 'alastor' ), 'outcome' => __( 'Result', 'alastor' ), 'by' => __( 'By', 'alastor' ) ] + ( $addresses ? [ 'ip' => __( 'IP address', 'alastor' ) ] : [] ),
			'rows' => $rows, 'total' => $log['total'], 'empty' => __( 'The activity log has no entry for this time. It may have been off.', 'alastor' ) ];
	}

	private static function admins( Scrub $c, array $admins, int $since ): array {
		$seen = Facts::records_users();
		return [ 'id' => 'admins', 'title' => __( 'Administrator accounts', 'alastor' ), 'columns' => [ 'account' => __( 'Account', 'alastor' ), 'created' => __( 'Created', 'alastor' ), 'password' => __( 'Password change since the problem was noticed', 'alastor' ), 'app_count' => __( 'Application passwords', 'alastor' ) ],
			'rows' => array_map( static fn( $a ) => [
				'account'   => $c->account( $a['login'] ),
				'created'   => self::time( $a['registered'] ),
				'password'  => ! $since ? __( 'not known', 'alastor' ) : ( $a['changed_at'] ? self::time( $a['changed_at'] ) : ( $seen ? __( 'none in the log', 'alastor' ) : __( 'not recorded', 'alastor' ) ) ),
				'app_count' => $a['app_passwords'],
			], $admins ), 'total' => count( $admins ), 'empty' => '' ];
	}

	private static function checks( Scrub $c ): array {
		$jobs = array_slice( array_values( array_filter( Jobs::history( '', 100 ), static fn( $j ) => $j->started_at > 0 ) ), 0, 50 );
		return [ 'id' => 'checks', 'title' => __( 'Checks that ran', 'alastor' ), 'columns' => [ 'check' => __( 'Check', 'alastor' ), 'state' => __( 'Result', 'alastor' ), 'started' => __( 'Started', 'alastor' ), 'finished' => __( 'Finished', 'alastor' ), 'warnings' => __( 'Warnings', 'alastor' ) ],
			'rows' => array_map( static fn( $j ) => [
				'check'    => Jobs::label( $j->type ),
				'state'    => str_replace( '_', ' ', $j->state ),
				'started'  => self::time( $j->started_at ),
				'finished' => self::time( $j->finished_at ),
				'warnings' => $c->text( implode( "\n", array_slice( array_map( static fn( $w ) => is_string( $w ) ? $w : (string) ( $w['text'] ?? '' ), (array) $j->warnings ), 0, 5 ) ) ),
			], $jobs ), 'total' => count( $jobs ), 'empty' => __( 'No check has run on this site yet.', 'alastor' ) ];
	}

	private static function backups(): array {
		$names = [ 'both' => __( 'files and database', 'alastor' ), 'files' => __( 'files', 'alastor' ), 'db' => __( 'database', 'alastor' ) ];
		$rows  = array_map( static fn( $b ) => [ 'time' => self::time( $b['created_at'] ), 'what' => $names[ $b['what'] ] ?? (string) $b['what'], 'size' => size_format( $b['size'], 1 ) ?: '0 B', 'checked' => $b['verified_at'] ? self::time( $b['verified_at'] ) : __( 'not checked', 'alastor' ), 'locked' => $b['encrypted'] ? __( 'yes', 'alastor' ) : __( 'no', 'alastor' ) ], Facts::backups() ?? [] );
		return [ 'id' => 'backups', 'title' => __( 'Backups', 'alastor' ), 'columns' => [ 'time' => __( 'Made', 'alastor' ), 'what' => __( 'What', 'alastor' ), 'size' => __( 'Size', 'alastor' ), 'checked' => __( 'Files checked', 'alastor' ), 'locked' => __( 'Encrypted', 'alastor' ) ], 'rows' => $rows, 'total' => count( $rows ), 'empty' => __( 'ALASTOR has no backup of this site.', 'alastor' ) ];
	}

	private static function software( Scrub $c ): array {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		$rows = [];
		$add  = static function ( string $kind, string $file, string $name, string $version, bool $active ) use ( &$rows, $c ): void {
			$rows[] = [ 'kind' => $kind, 'name' => $c->code( wp_strip_all_tags( $name ) ), 'file' => $file, 'version' => $c->code( $version ), 'active' => $active ? __( 'yes', 'alastor' ) : __( 'no', 'alastor' ) ];
		};
		foreach ( get_plugins() as $file => $p ) {
			$add( __( 'Plugin', 'alastor' ), $file, $p['Name'], $p['Version'], is_plugin_active( $file ) );
		}
		foreach ( get_mu_plugins() as $file => $p ) {
			$add( __( 'Must-use plugin', 'alastor' ), $file, $p['Name'], $p['Version'], true );
		}
		foreach ( get_dropins() as $file => $p ) {
			$add( __( 'Drop-in', 'alastor' ), $file, $p['Name'], $p['Version'], true );
		}
		foreach ( wp_get_themes() as $slug => $t ) {
			$add( __( 'Theme', 'alastor' ), (string) $slug, (string) $t->get( 'Name' ), (string) $t->get( 'Version' ), in_array( $slug, [ get_stylesheet(), get_template() ], true ) );
		}
		return [ 'id' => 'software', 'title' => __( 'Plugins and themes', 'alastor' ), 'columns' => [ 'kind' => __( 'Kind', 'alastor' ), 'name' => __( 'Name', 'alastor' ), 'file' => __( 'File or folder', 'alastor' ), 'version' => __( 'Version', 'alastor' ), 'active' => __( 'Active', 'alastor' ) ], 'rows' => $rows, 'total' => count( $rows ), 'empty' => '' ];
	}

	/** Whole files the owner picked, as text. The file on the site is only read. */
	private static function contents( Scrub $c, array $ids ): array {
		$out  = [];
		$warn = [];
		foreach ( array_slice( array_unique( array_map( 'intval', $ids ) ), 0, self::FILES ) as $id ) {
			$f = Findings::get( $id );
			if ( ! $f || 'file' !== $f['object_type'] ) {
				/* translators: %d: finding number. */
				$warn[] = sprintf( __( 'Finding %d is not about a file.', 'alastor' ), $id );
				continue;
			}
			$path = Paths::safe( Paths::abs( $f['object'] ) );
			$name = $f['object'];
			if ( preg_match( self::NEVER, $name ) || $path && preg_match( self::NEVER, str_replace( '\\', '/', $path ) ) ) {
				/* translators: %s: file name. */
				$warn[] = sprintf( __( '%s is never added, because files of this kind hold passwords.', 'alastor' ), $name );
				continue;
			}
			$raw  = $path && is_file( $path ) && is_readable( $path ) ? file_get_contents( $path, false, null, 0, self::BYTES + 1 ) : false; // phpcs:ignore
			$from = __( 'the site', 'alastor' );
			$sha  = false !== $raw ? self::hash( $name ) : '';
			if ( false === $raw ) {
				$v = self::stored( $id );
				if ( $v ) {
					$read = Vault::read( (int) $v['id'] );
					$raw  = is_wp_error( $read ) ? false : $read;
					$from = __( 'the quarantine', 'alastor' );
					$sha  = (string) ( $v['sha256'] ?? '' );
				}
			}
			if ( false === $raw ) {
				/* translators: %s: file name. */
				$warn[] = sprintf( __( '%s could not be read, neither on the site nor in the quarantine.', 'alastor' ), $name );
				continue;
			}
			$cut   = strlen( $raw ) > self::BYTES;
			$out[] = [ 'finding' => $id, 'file' => $name, 'from' => $from, 'sha256' => $sha, 'complete' => $cut ? __( 'no, only the first 100 KB', 'alastor' ) : __( 'yes', 'alastor' ), 'text' => $c->code( substr( $raw, 0, self::BYTES ) ) ];
		}
		if ( $out ) {
			$warn[] = __( 'The file holds code that can be harmful, as plain text. It does not run when you open the case file, but an antivirus program or a mail service may block it.', 'alastor' );
		}
		return [ $out ? [ 'id' => 'files', 'title' => __( 'Contents of files', 'alastor' ), 'columns' => [ 'finding' => __( 'Finding', 'alastor' ), 'file' => __( 'File', 'alastor' ), 'from' => __( 'Read from', 'alastor' ), 'sha256' => __( 'SHA-256 of the original', 'alastor' ), 'complete' => __( 'Complete', 'alastor' ), 'text' => __( 'Text, with known secrets taken out', 'alastor' ) ], 'rows' => $out, 'total' => count( $out ), 'empty' => '' ] : null, $warn ];
	}
}
