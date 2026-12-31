<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Activity;

use Alastor\Core\Jobs;
use Alastor\Core\Plugin;

defined( 'ABSPATH' ) || exit;

/**
 * Plain words for the actions in the log.
 */
final class Labels {

	/** Area => label and the action prefixes that belong to it. */
	private static function map(): array {
		return [
			'logins'   => [ __( 'Logins', 'alastor' ), [ 'login.', 'recovery.', 'session.', 'twofactor.', 'passkey.', 'lockdown.' ] ],
			'users'    => [ __( 'Users and roles', 'alastor' ), [ 'user.', 'role.' ] ],
			'software' => [ __( 'Plugins, themes and WordPress', 'alastor' ), [ 'plugin.', 'theme.', 'core.', 'translation.', 'component.' ] ],
			'options'  => [ __( 'Settings', 'alastor' ), [ 'option.', 'settings.' ] ],
			'content'  => [ __( 'Content', 'alastor' ), [ 'content.', 'media.', 'term.', 'menu.', 'spam.' ] ],
			'files'    => [ __( 'Files', 'alastor' ), [ 'file.', 'vault.', 'upload.', 'package.', 'evidence.' ] ],
			'firewall' => [ __( 'Firewall', 'alastor' ), [ 'firewall.', 'request.', 'bot.', 'ip.', 'edge.', 'geo.', 'networks.', 'threatlists.', 'tripwire.', 'live.' ] ],
			'scans'    => [ __( 'Scans and findings', 'alastor' ), [ 'scan.', 'scanner.', 'finding.', 'findings.', 'job.', 'incident.', 'integrity.', 'persistence.', 'watch.', 'reputation.', 'hardening.', 'expert.', 'desk.', 'checkup.', 'outside_scan.' ] ],
			'alastor'    => [ __( 'ALASTOR itself', 'alastor' ), [ 'notification.', 'report.', 'events.', 'diagnostics.', 'backup.', 'activity.', 'data.', 'setup.', 'module.', 'rules.', 'crypto.', 'switch.', 'fleet.', 'logexport.', 'log.' ] ],
		];
	}

	/** @return array<int,array{id:string,label:string}> */
	public static function areas(): array {
		$out = [];
		foreach ( self::map() as $id => $row ) {
			$out[] = [ 'id' => $id, 'label' => $row[0] ];
		}
		return $out;
	}

	/** Action prefixes of the areas. An unknown area matches nothing. */
	public static function prefixes( array $areas ): array {
		$out = [];
		foreach ( $areas as $a ) {
			$out = array_merge( $out, self::map()[ $a ][1] ?? [] );
		}
		return $out ?: [ 'none.such' ];
	}

	public static function area( string $action ): string {
		foreach ( self::map() as $id => $row ) {
			foreach ( $row[1] as $prefix ) {
				if ( str_starts_with( $action, $prefix ) ) {
					return $id;
				}
			}
		}
		return 'alastor';
	}

	public static function add( array $event ): array {
		[ $label, $link ] = self::object( $event['action'], $event['object'] );
		return $event + [ 'note' => self::note( $event['action'], (array) ( $event['context'] ?? [] ), (string) $event['object'] ), 'title' => self::title( $event['action'] ), 'area' => self::area( $event['action'] ), 'object_label' => $label, 'object_link' => $link, 'outcome_label' => self::outcome( $event['outcome'] ) ];
	}

	/** What a reader wants to know at once: the versions, the roles, the values, the number of files. */
	private static function note( string $action, array $c, string $object ): string {
		$plain = static fn( $v ) => is_scalar( $v ) ? (string) $v : '';
		/* translators: 1: old value, 2: new value. */
		$both = static fn( string $a, string $b ) => '' !== $a && '' !== $b ? sprintf( __( 'from %1$s to %2$s', 'alastor' ), $a, $b ) : ( '' !== $b ? $b : $a );
		$role = static fn( $v ) => implode( ', ', array_map( static fn( $r ) => is_scalar( $r ) ? translate_user_role( wp_roles()->role_names[ (string) $r ] ?? (string) $r ) : '', (array) $v ) );
		switch ( $action ) {
			case 'plugin.updated':
			case 'theme.updated':
			case 'core.updated':
				return $both( $plain( $c['from'] ?? '' ), $plain( $c['to'] ?? '' ) );
			case 'plugin.installed':
			case 'plugin.activated':
			case 'theme.installed':
				return $plain( $c['version'] ?? '' );
			case 'user.role_changed':
				return match ( true ) {
					isset( $c['to'] )    => $both( $role( $c['from'] ?? [] ), $role( $c['to'] ) ),
					/* translators: %s: name of a role. */
					isset( $c['added'] ) => sprintf( __( 'added: %s', 'alastor' ), $role( $c['added'] ) ),
					/* translators: %s: name of a role. */
					default              => sprintf( __( 'removed: %s', 'alastor' ), $role( $c['removed'] ?? [] ) ),
				};
			case 'option.updated':
				[ $a, $b ] = [ $plain( $c['from'] ?? '' ), $plain( $c['to'] ?? '' ) ];
				if ( 'default_role' === $object ) {
					return $both( $role( $a ), $role( $b ) );
				}
				if ( in_array( $object, [ 'users_can_register', 'blog_public', 'comment_registration', 'comment_moderation' ], true ) ) {
					[ $a, $b ] = array_map( static fn( $v ) => $v ? __( 'yes', 'alastor' ) : __( 'no', 'alastor' ), [ $a, $b ] );
				}
				return preg_match( '/^[{\[]/', $a . $b ) || mb_strlen( $a . $b ) > 120 ? '' : $both( '' === $a ? __( 'empty', 'alastor' ) : $a, '' === $b ? __( 'empty', 'alastor' ) : $b );
			case 'login.new_device':
			case 'login.admin_guessing':
				$n = (int) ( $c['failed'] ?? 0 );
				/* translators: %d: number. */
				return implode( ', ', array_filter( [ $plain( $c['device'] ?? '' ), $n ? sprintf( _n( '%d wrong password before', '%d wrong passwords before', $n, 'alastor' ), $n ) : '' ] ) );
			case 'file.changed':
			case 'file.differs':
				$n = array_map( 'intval', array_pad( (array) ( $c['counts'] ?? [] ), 3, 0 ) );
				return implode( ', ', array_filter( [
					/* translators: %d: number of files. */
					$n[0] ? sprintf( _n( '%d changed', '%d changed', $n[0], 'alastor' ), $n[0] ) : '',
					/* translators: %d: number of files. */
					$n[1] ? sprintf( _n( '%d new', '%d new', $n[1], 'alastor' ), $n[1] ) : '',
					/* translators: %d: number of files. */
					$n[2] ? sprintf( _n( '%d gone', '%d gone', $n[2], 'alastor' ), $n[2] ) : '',
					/* translators: %s: name of a plugin. */
					! empty( $c['new_version_of'] ) ? sprintf( __( 'new version of %s', 'alastor' ), implode( ', ', array_slice( (array) $c['new_version_of'], 0, 2 ) ) ) : '',
				] ) );
		}
		return '';
	}

	/** Names of settings as WordPress shows them. */
	private static function option( string $name ): string {
		return [
			'siteurl'            => __( 'Address of WordPress', 'alastor' ),
			'home'               => __( 'Address of the site', 'alastor' ),
			'admin_email'        => __( 'Administration email', 'alastor' ),
			'users_can_register' => __( 'Anyone can register', 'alastor' ),
			'default_role'       => __( 'Role of new users', 'alastor' ),
			'blogname'           => __( 'Title of the site', 'alastor' ),
			'blogdescription'    => __( 'Tagline', 'alastor' ),
			'blog_public'        => __( 'Visible to search engines', 'alastor' ),
			'permalink_structure' => __( 'Form of the page addresses', 'alastor' ),
			'sidebars_widgets'   => __( 'Widgets', 'alastor' ),
			'WPLANG'             => __( 'Language', 'alastor' ),
			'timezone_string'    => __( 'Time zone', 'alastor' ),
			'show_on_front'      => __( 'What the home page shows', 'alastor' ),
			'page_on_front'      => __( 'Home page', 'alastor' ),
			'default_comment_status' => __( 'Comments on new posts', 'alastor' ),
		][ $name ] ?? $name;
	}

	public static function outcome( string $outcome ): string {
		return match ( $outcome ) {
			'success' => __( 'Done', 'alastor' ),
			'failed'  => __( 'Failed', 'alastor' ),
			'blocked' => __( 'Blocked', 'alastor' ),
			'denied'  => __( 'Denied', 'alastor' ),
			'partial' => __( 'Partly done', 'alastor' ),
			'info'    => __( 'Noted', 'alastor' ),
			default   => $outcome,
		};
	}

	/**
	 * Plain words for what an entry is about, and the page that shows it. Names, paths and addresses stay as they are.
	 *
	 * @return array{0:string,1:string}
	 */
	public static function object( string $action, string $object ): array {
		if ( preg_match( '/^(finding|incident|ticket|backup|vault|user):(\d+)$/', $object, $m ) ) {
			$n = (int) $m[2];
			return match ( $m[1] ) {
				/* translators: %d: number of a finding. */
				'finding'  => [ sprintf( __( 'Finding %d', 'alastor' ), $n ), "/findings/$n" ],
				/* translators: %d: number of an incident. */
				'incident' => [ sprintf( __( 'Incident %d', 'alastor' ), $n ), "/incidents/$n" ],
				/* translators: %d: number of a ticket. */
				'ticket'   => [ sprintf( __( 'Ticket %d', 'alastor' ), $n ), "/desk/$n" ],
				/* translators: %d: number of a backup. */
				'backup'   => [ sprintf( __( 'Backup %d', 'alastor' ), $n ), "/backups/$n" ],
				/* translators: %d: number of a stored copy. */
				'vault'    => [ sprintf( __( 'Stored copy %d', 'alastor' ), $n ), "/quarantine?id=$n" ],
				/* translators: %d: number of an account. */
				'user'     => [ get_userdata( $n )->user_login ?? sprintf( __( 'Account %d', 'alastor' ), $n ), '' ],
			};
		}
		if ( 'option.updated' === $action ) {
			return [ self::option( $object ), '' ];
		}
		if ( in_array( $action, [ 'file.changed', 'file.differs' ], true ) ) {
			return [ $object, '/integrity/history' ];
		}
		if ( 'alastor_events' === $object ) {
			return [ __( 'Activity log', 'alastor' ), '' ];
		}
		if ( str_starts_with( $action, 'job.' ) || isset( Jobs::handlers()[ $object ] ) ) {
			return [ Jobs::label( $object ), '' ];
		}
		// A part of ALASTOR, such as "persistence". Elsewhere the same word can be the name of an account or a plugin.
		$own = 'alastor' === self::area( $action ) || str_starts_with( $action, 'settings.' ) || str_starts_with( $action, 'finding.' ) || str_starts_with( $action, $object . '.' );
		return [ $own && '' !== $object ? ( Plugin::module( $object )?->label() ?? $object ) : $object, '' ];
	}

	public static function title( string $action ): string {
		static $t = null;
		$t      ??= [
			'login.success'         => __( 'Signed in', 'alastor' ),
			'login.failed'          => __( 'Sign-in failed', 'alastor' ),
			'login.logout'          => __( 'Signed out', 'alastor' ),
			'login.new_device'      => __( 'Sign-in from a new device', 'alastor' ),
			'login.admin_guessing'  => __( 'Many wrong passwords for an administrator', 'alastor' ),
			'user.created'          => __( 'User created', 'alastor' ),
			'user.admin_created'    => __( 'Administrator created', 'alastor' ),
			'user.updated'          => __( 'User changed', 'alastor' ),
			'user.deleted'          => __( 'User deleted', 'alastor' ),
			'user.role_changed'     => __( 'Role changed', 'alastor' ),
			'user.password_changed' => __( 'Password changed', 'alastor' ),
			'user.password_reset'   => __( 'Password reset by email link', 'alastor' ),
			'user.app_password_created' => __( 'Application password created', 'alastor' ),
			'user.app_password_deleted' => __( 'Application password removed', 'alastor' ),
			'user.super_admin_granted'  => __( 'Network administrator added', 'alastor' ),
			'user.super_admin_revoked'  => __( 'Network administrator removed', 'alastor' ),
			'user.waiting'          => __( 'New account waits for approval', 'alastor' ),
			'user.approved'         => __( 'Account approved', 'alastor' ),
			'user.refused'          => __( 'Account not approved', 'alastor' ),
			'user.approval_mail'    => __( 'Message about the approval was not sent', 'alastor' ),
			'live.started'          => __( 'Live view started', 'alastor' ),
			'live.stopped'          => __( 'Live view ended, records deleted', 'alastor' ),
			'role.changed'          => __( 'Permissions of a role changed', 'alastor' ),
			'plugin.activated'      => __( 'Plugin activated', 'alastor' ),
			'plugin.deactivated'    => __( 'Plugin deactivated', 'alastor' ),
			'plugin.installed'      => __( 'Plugin installed', 'alastor' ),
			'plugin.updated'        => __( 'Plugin updated', 'alastor' ),
			'plugin.deleted'        => __( 'Plugin deleted', 'alastor' ),
			'theme.activated'       => __( 'Theme activated', 'alastor' ),
			'theme.installed'       => __( 'Theme installed', 'alastor' ),
			'theme.updated'         => __( 'Theme updated', 'alastor' ),
			'theme.deleted'         => __( 'Theme deleted', 'alastor' ),
			'theme.customized'      => __( 'Theme settings changed', 'alastor' ),
			'core.updated'          => __( 'WordPress updated', 'alastor' ),
			'translation.updated'   => __( 'Translations updated', 'alastor' ),
			'option.updated'        => __( 'Site setting changed', 'alastor' ),
			'content.published'     => __( 'Content published', 'alastor' ),
			'content.created'       => __( 'Content created', 'alastor' ),
			'content.updated'       => __( 'Content changed', 'alastor' ),
			'content.status_changed' => __( 'Status of content changed', 'alastor' ),
			'content.trashed'       => __( 'Content moved to the trash', 'alastor' ),
			'content.restored'      => __( 'Content restored from the trash', 'alastor' ),
			'content.deleted'       => __( 'Content deleted for good', 'alastor' ),
			'content.exported'      => __( 'Site content exported', 'alastor' ),
			'media.uploaded'        => __( 'File uploaded to the media library', 'alastor' ),
			'media.deleted'         => __( 'File deleted from the media library', 'alastor' ),
			'term.created'          => __( 'Category or tag created', 'alastor' ),
			'term.updated'          => __( 'Category or tag changed', 'alastor' ),
			'term.deleted'          => __( 'Category or tag deleted', 'alastor' ),
			'menu.updated'          => __( 'Menu changed', 'alastor' ),
			'file.edited'           => __( 'File edited in the dashboard', 'alastor' ),
			'file.changed'          => __( 'Files changed', 'alastor' ),
			'file.differs'          => __( 'First file check: not like the original', 'alastor' ),
			'file.leftovers_removed' => __( 'Old temporary files of ALASTOR deleted', 'alastor' ),
			'file.edit_failed'      => __( 'File edit did not go through', 'alastor' ),
			'settings.saved'        => __( 'ALASTOR settings saved', 'alastor' ),
			'settings.reset'        => __( 'ALASTOR settings reset', 'alastor' ),
			'settings.host_profile' => __( 'Settings for the host applied', 'alastor' ),
			'settings.exported'     => __( 'ALASTOR settings exported', 'alastor' ),
			'settings.imported'     => __( 'ALASTOR settings imported', 'alastor' ),
			'events.exported'       => __( 'Activity log exported', 'alastor' ),
			'events.deleted'        => __( 'Activity log entries deleted', 'alastor' ),
			'notification.sent'     => __( 'Notification handed over', 'alastor' ),
			'notification.failed'   => __( 'Notification not sent', 'alastor' ),
			'notification.key_changed' => __( 'Webhook signing secret changed', 'alastor' ),
			'report.created'        => __( 'Report created', 'alastor' ),
			'report.deleted'        => __( 'Report deleted', 'alastor' ),
			'report.sent'           => __( 'Report handed to the mail server', 'alastor' ),
			'report.failed'         => __( 'Report could not be sent', 'alastor' ),
			'setup.finished'        => __( 'First-run setup finished', 'alastor' ),
			'activity.checked'      => __( 'Seal of the activity log checked', 'alastor' ),
			'activity.seal_restarted' => __( 'New seal started for the activity log', 'alastor' ),
			'recovery.used'         => __( 'Recovery link used', 'alastor' ),
			'job.paused'            => __( 'Job paused', 'alastor' ),
			'job.resumed'           => __( 'Job resumed', 'alastor' ),
			'job.cancelled'         => __( 'Job cancelled', 'alastor' ),
			'finding.status'        => __( 'Status of a finding changed', 'alastor' ),
			'findings.exported'     => __( 'Findings exported', 'alastor' ),
			'diagnostics.cleared'   => __( 'Error list cleared', 'alastor' ),
			'data.deleted'          => __( 'Stored data deleted', 'alastor' ),
			'login.locked' => __( 'Locked out after failed sign-ins', 'alastor' ),
			'login.locked_account' => __( 'Account locked after failed sign-ins', 'alastor' ),
			'login.unlocked' => __( 'Lockout lifted', 'alastor' ),
			'login.code_accepted' => __( 'Sign-in code accepted', 'alastor' ),
			'login.code_refused' => __( 'Sign-in code refused', 'alastor' ),
			'login.code_not_sent' => __( 'Sign-in code could not be sent', 'alastor' ),
			'login.captcha_problem' => __( 'Captcha check did not work', 'alastor' ),
			'login.breach_check' => __( 'Password looked up in known leaks', 'alastor' ),
			'login.devices_forgotten' => __( 'Remembered devices removed', 'alastor' ),
			'user.locked' => __( 'Account blocked', 'alastor' ),
			'user.unlocked' => __( 'Account unblocked', 'alastor' ),
			'session.ended' => __( 'Session ended', 'alastor' ),
			'session.expired' => __( 'Session expired', 'alastor' ),
			'twofactor.enabled' => __( 'Second step switched on', 'alastor' ),
			'twofactor.disabled' => __( 'Second step switched off', 'alastor' ),
			'twofactor.codes_renewed' => __( 'Recovery codes renewed', 'alastor' ),
			'twofactor.recovery_code_used' => __( 'Recovery code used', 'alastor' ),
			'lockdown.on' => __( 'Lockdown switched on', 'alastor' ),
			'lockdown.off' => __( 'Lockdown switched off', 'alastor' ),
			'lockdown.sign_in_refused' => __( 'Sign-in refused during lockdown', 'alastor' ),
			'lockdown.admin_refused' => __( 'Dashboard access refused during lockdown', 'alastor' ),
			'recovery.link' => __( 'Recovery link created', 'alastor' ),
			'recovery.link_created' => __( 'Recovery link created', 'alastor' ),
			'recovery.requested' => __( 'Recovery link requested', 'alastor' ),
			'recovery.unlocked' => __( 'Blocks lifted', 'alastor' ),
			'file.quarantined' => __( 'File quarantined', 'alastor' ),
			'file.restored' => __( 'File restored', 'alastor' ),
			'file.cleaned' => __( 'File cleaned', 'alastor' ),
			'file.rolled_back' => __( 'File change undone', 'alastor' ),
			'vault.stored' => __( 'Copy stored in the vault', 'alastor' ),
			'vault.deleted' => __( 'Copy deleted from the vault', 'alastor' ),
			'vault.verified' => __( 'Copy in the vault checked', 'alastor' ),
			'vault.viewed' => __( 'Copy in the vault viewed', 'alastor' ),
			'upload.blocked' => __( 'Upload blocked', 'alastor' ),
			'upload.reported' => __( 'Suspicious upload reported', 'alastor' ),
			'package.blocked' => __( 'Plugin or theme stopped before the installation', 'alastor' ),
			'package.reported' => __( 'Suspicious plugin or theme installed', 'alastor' ),
			'package.partly_checked' => __( 'Plugin or theme only partly checked', 'alastor' ),
			'package.allowed' => __( 'Stopped plugin or theme allowed once', 'alastor' ),
			'evidence.kept' => __( 'Evidence stored', 'alastor' ),
			'firewall.ip_banned' => __( 'Address blocked', 'alastor' ),
			'firewall.ban_lifted' => __( 'Block of an address lifted', 'alastor' ),
			'firewall.address_added' => __( 'Address added to a firewall list', 'alastor' ),
			'firewall.exception_added' => __( 'Firewall exception added', 'alastor' ),
			'firewall.mode_changed' => __( 'Firewall mode changed', 'alastor' ),
			'firewall.rule_mode' => __( 'Mode of a firewall rule changed', 'alastor' ),
			'firewall.rule_saved' => __( 'Own firewall rule saved', 'alastor' ),
			'firewall.early_start_on' => __( 'Early start of the firewall switched on', 'alastor' ),
			'firewall.early_start_off' => __( 'Early start of the firewall switched off', 'alastor' ),
			'firewall.start_trial' => __( 'Trial run of the start before WordPress begun', 'alastor' ),
			'firewall.start_on' => __( 'Start before WordPress switched on', 'alastor' ),
			'firewall.start_off' => __( 'Start before WordPress switched off', 'alastor' ),
			'firewall.start_refused' => __( 'Start before WordPress not possible on this server', 'alastor' ),
			'firewall.start_leftover' => __( 'Leftover of the start before WordPress removed', 'alastor' ),
			'edge.connected' => __( 'Cloudflare connected', 'alastor' ),
			'edge.disconnected' => __( 'Cloudflare disconnected', 'alastor' ),
			'edge.attack_on' => __( 'Attack mode at Cloudflare switched on', 'alastor' ),
			'edge.attack_off' => __( 'Attack mode at Cloudflare switched off', 'alastor' ),
			'edge.block_added' => __( 'Block added at Cloudflare', 'alastor' ),
			'edge.block_removed' => __( 'Block removed at Cloudflare', 'alastor' ),
			'geo.mode' => __( 'Country rules changed', 'alastor' ),
			'geo.log_cleared' => __( 'Log of the country rules cleared', 'alastor' ),
			'threatlists.state' => __( 'Threat list changed', 'alastor' ),
			'scan.started' => __( 'Scan started', 'alastor' ),
			'scan.finished' => __( 'Scan finished', 'alastor' ),
			'scan.not_started' => __( 'Scan could not start', 'alastor' ),
			'scanner.rule_on' => __( 'Scan rule switched on', 'alastor' ),
			'scanner.rule_off' => __( 'Scan rule switched off', 'alastor' ),
			'finding.action' => __( 'Action on a finding', 'alastor' ),
			'finding.auto_resolved' => __( 'Finding resolved, no longer seen', 'alastor' ),
			'finding.dismissal_ended' => __( 'Dismissal of a finding ended', 'alastor' ),
			'integrity.baseline_accepted' => __( 'Current files accepted as reference', 'alastor' ),
			'integrity.restored' => __( 'Original file restored', 'alastor' ),
			'integrity.skipped' => __( 'File check skipped', 'alastor' ),
			'persistence.checked' => __( 'Check for hidden returns finished', 'alastor' ),
			'persistence.accepted' => __( 'Entry accepted as known', 'alastor' ),
			'persistence.snapshot' => __( 'Reference for hidden returns stored', 'alastor' ),
			'persistence.undone' => __( 'Change undone', 'alastor' ),
			'watch.started' => __( 'Watch after a clean-up started', 'alastor' ),
			'watch.stopped' => __( 'Watch after a clean-up stopped', 'alastor' ),
			'watch.checked' => __( 'Watched items checked', 'alastor' ),
			'watch.returned' => __( 'Watched item came back', 'alastor' ),
			'incident.opened' => __( 'Incident opened', 'alastor' ),
			'incident.closed' => __( 'Incident closed', 'alastor' ),
			'incident.reopened' => __( 'Incident reopened', 'alastor' ),
			'incident.exported' => __( 'Incident report exported', 'alastor' ),
			'hardening.applied' => __( 'Hardening applied', 'alastor' ),
			'hardening.undone' => __( 'Hardening undone', 'alastor' ),
			'hardening.rolled_back' => __( 'Hardening undone, because the site did not answer', 'alastor' ),
			'reputation.checked' => __( 'Reputation checked', 'alastor' ),
			'reputation.listed' => __( 'Site found on a warning list', 'alastor' ),
			'reputation.cleared' => __( 'Site no longer on a warning list', 'alastor' ),
			'expert.case_created' => __( 'Case file for an expert created', 'alastor' ),
			'expert.guide_started' => __( 'Clean-up guide started', 'alastor' ),
			'expert.guide_ended' => __( 'Clean-up guide ended', 'alastor' ),
			'expert.step_done' => __( 'Step of the clean-up guide done', 'alastor' ),
			'expert.step_undone' => __( 'Step of the clean-up guide reopened', 'alastor' ),
			'backup.created' => __( 'Backup created', 'alastor' ),
			'backup.started' => __( 'Backup started', 'alastor' ),
			'backup.failed' => __( 'Backup failed', 'alastor' ),
			'backup.skipped' => __( 'Backup skipped', 'alastor' ),
			'backup.deleted' => __( 'Backup deleted', 'alastor' ),
			'backup.restored' => __( 'Backup restored', 'alastor' ),
			'backup.restore_started' => __( 'Restore started', 'alastor' ),
			'backup.restore_undone' => __( 'Restore undone', 'alastor' ),
			'backup.verified' => __( 'Backup checked', 'alastor' ),
			'backup.tested' => __( 'Restore test finished', 'alastor' ),
			'backup.looked' => __( 'Backup checked for harmful code', 'alastor' ),
			'backup.storage_tested' => __( 'Backup storage tested', 'alastor' ),
			'backup.download_link' => __( 'Download link for a backup created', 'alastor' ),
			'backup.unlocked' => __( 'Encrypted backup opened', 'alastor' ),
			'backup.unlock_failed' => __( 'Encrypted backup could not be opened', 'alastor' ),
			'job.started' => __( 'Job started', 'alastor' ),
			'job.queued' => __( 'Job queued', 'alastor' ),
			'job.refused' => __( 'Job not started', 'alastor' ),
			'module.stopped' => __( 'Part of ALASTOR stopped', 'alastor' ),
			'crypto.rekeyed' => __( 'Stored secrets encrypted again', 'alastor' ),
			'rules.installed' => __( 'Detection rules installed', 'alastor' ),
			'rules.changed' => __( 'Detection rules changed', 'alastor' ),
			'rules.restored' => __( 'Detection rules stored again', 'alastor' ),
			'rules.download' => __( 'Detection rules downloaded', 'alastor' ),
			'rules.waiting' => __( 'New detection rules wait for you', 'alastor' ),
			'rules.refused' => __( 'New detection rules not used', 'alastor' ),
			'rules.withdrawn' => __( 'Waiting detection rules were withdrawn at their source', 'alastor' ),
			'component.updated' => __( 'Plugin or theme updated', 'alastor' ),
			'component.auto_updated' => __( 'Plugin or theme updated by itself because of a known hole', 'alastor' ),
			'component.auto_update_failed' => __( 'Automatic update against a known hole failed', 'alastor' ),
			'component.update_broke' => __( 'Pages that worked before an update do not work after it', 'alastor' ),
			'component.update_back' => __( 'Went back to the version before an update', 'alastor' ),
			'component.home_error' => __( 'Home page shows an error or does not answer after an automatic update', 'alastor' ),
			'notification.skipped' => __( 'Notification not needed for this channel', 'alastor' ),
			'passkey.added' => __( 'Passkey added', 'alastor' ),
			'passkey.add_refused' => __( 'Passkey could not be added', 'alastor' ),
			'passkey.removed' => __( 'Passkey removed', 'alastor' ),
			'passkey.signed_in' => __( 'Signed in with a passkey', 'alastor' ),
			'passkey.refused' => __( 'Passkey refused', 'alastor' ),
			'passkey.counter' => __( 'Passkey may have been copied', 'alastor' ),
			'spam.spam' => __( 'Comment marked as spam', 'alastor' ),
			'spam.not_spam' => __( 'Comment marked as not spam', 'alastor' ),
			'spam.mode' => __( 'Mode of the spam check changed', 'alastor' ),
			'spam.allowed_added' => __( 'Address always allowed to comment', 'alastor' ),
			'spam.allowed_removed' => __( 'Address no longer always allowed to comment', 'alastor' ),
			'switch.imported' => __( 'Settings taken over from another plugin', 'alastor' ),
			'switch.undone' => __( 'Settings taken over from another plugin were taken back', 'alastor' ),
			'tripwire.renewed' => __( 'Tripwire set again', 'alastor' ),
			'tripwire.tested' => __( 'Tripwire tested', 'alastor' ),
			'tripwire.username' => __( 'Tripwire: somebody tried a decoy user name', 'alastor' ),
			'tripwire.file_read' => __( 'Tripwire: a decoy file was opened', 'alastor' ),
			'tripwire.file_changed' => __( 'Tripwire: a decoy file was changed', 'alastor' ),
			'tripwire.file_deleted' => __( 'Tripwire: a decoy file was deleted', 'alastor' ),
			'tripwire.file_added' => __( 'Tripwire: a file was added to a decoy folder', 'alastor' ),
			'tripwire.setting_changed' => __( 'Tripwire: a decoy setting was changed', 'alastor' ),
			'tripwire.setting_deleted' => __( 'Tripwire: a decoy setting was deleted', 'alastor' ),
			'tripwire.setting_used' => __( 'Tripwire: a decoy secret was used', 'alastor' ),
			'checkup.self_test' => __( 'Protection tested', 'alastor' ),
			'checkup.worse' => __( 'Check-up found new problems', 'alastor' ),
			'outside_scan.imported' => __( 'Result of a scan from outside WordPress imported', 'alastor' ),
			'backup.before_update_missing' => __( 'No backup before an update', 'alastor' ),
			'backup.confirmed' => __( 'Another backup confirmed by hand', 'alastor' ),
			'backup.copy_sent' => __( 'Backup copied to the storage', 'alastor' ),
			'backup.copy_checked' => __( 'Copy in the storage checked', 'alastor' ),
			'backup.copy_fetched' => __( 'Backup fetched from the storage', 'alastor' ),
			'backup.edited' => __( 'Note or protection of a backup changed', 'alastor' ),
			'backup.searched' => __( 'Backup folder searched for backups', 'alastor' ),
			'persistence.cron_remove' => __( 'Scheduled task removed', 'alastor' ),
			'persistence.user_lock' => __( 'Account locked by a clean-up', 'alastor' ),
			'persistence.user_unlock' => __( 'Account unlocked again', 'alastor' ),
			'persistence.user_demote' => __( 'Administrative rights taken away', 'alastor' ),
			'persistence.user_revoke' => __( 'Application passwords of an account revoked', 'alastor' ),
			'persistence.app_revoke' => __( 'Application password revoked', 'alastor' ),
			'persistence.option_restore' => __( 'Old value of an option put back', 'alastor' ),
			'persistence.option_delete' => __( 'Option removed', 'alastor' ),
			'persistence.role_restore' => __( 'Old rights of a role put back', 'alastor' ),
			'persistence.file_vault' => __( 'File moved to quarantine', 'alastor' ),
			'job.completed' => __( 'Job finished', 'alastor' ),
			'job.completed_with_warnings' => __( 'Job finished with warnings', 'alastor' ),
			'job.failed' => __( 'Job failed', 'alastor' ),
			'session.paused' => __( 'Session paused until the person confirms', 'alastor' ),
			'session.confirmed' => __( 'Person confirmed the session', 'alastor' ),
			'session.held' => __( 'Important action waits for a confirmation', 'alastor' ),
			'session.released' => __( 'Pause of a session ended by an administrator', 'alastor' ),
			'session.guard_mode' => __( 'Mode of the session guard changed', 'alastor' ),
			'session.record_cleared' => __( 'Record of the session guard deleted', 'alastor' ),
			'networks.rule' => __( 'Network rule changed', 'alastor' ),
			'networks.data' => __( 'Network data switched on or off', 'alastor' ),
			'fleet.connected' => __( 'Site connected to a hub', 'alastor' ),
			'fleet.disconnected' => __( 'Site disconnected from its hub', 'alastor' ),
			'fleet.rights' => __( 'Rights of the hub changed', 'alastor' ),
			'fleet.task' => __( 'Task of the hub carried out or refused', 'alastor' ),
			'fleet.code' => __( 'Connection code for another site made', 'alastor' ),
			'fleet.site_connected' => __( 'Another site connected to this hub', 'alastor' ),
			'fleet.site_left' => __( 'Another site left this hub', 'alastor' ),
			'fleet.site_removed' => __( 'Site removed from this hub', 'alastor' ),
			'fleet.site_rights' => __( 'Another site changed what this hub may do', 'alastor' ),
			'fleet.sent' => __( 'Task sent to other sites', 'alastor' ),
			'fleet.template' => __( 'Settings template saved', 'alastor' ),
			'fleet.template_deleted' => __( 'Settings template deleted', 'alastor' ),
			'fleet.pack' => __( 'Rule pack added for other sites', 'alastor' ),
			'fleet.drift' => __( 'Another site is less protected than its template', 'alastor' ),
			'fleet.silent' => __( 'Another site stopped reporting', 'alastor' ),
			'fleet.unreachable' => __( 'Another site does not answer', 'alastor' ),
			'fleet.back' => __( 'Another site answers again', 'alastor' ),
			'fleet.certificate' => __( 'The certificate of another site ends soon', 'alastor' ),
			'fleet.files_differ' => __( 'Code files of another site changed', 'alastor' ),
			'fleet.changes_reviewed' => __( 'File changes of another site marked as seen', 'alastor' ),
			'desk.ticket_opened' => __( 'Help ticket opened', 'alastor' ),
			'desk.ticket_closed' => __( 'Help ticket closed', 'alastor' ),
			'desk.ticket_reopened' => __( 'Help ticket opened again', 'alastor' ),
			'desk.ticket_deleted' => __( 'Help ticket deleted', 'alastor' ),
			'desk.record_sealed' => __( 'Record of the site made and sealed', 'alastor' ),
			'desk.record_skipped' => __( 'Repair allowed without a record', 'alastor' ),
			'desk.statement_made' => __( 'Statement about the clean-up made', 'alastor' ),
			'desk.statement_saved' => __( 'Statement about the clean-up downloaded', 'alastor' ),
			'desk.helper_invited' => __( 'Helper from outside invited', 'alastor' ),
			'desk.helper_entered' => __( 'Helper from outside signed in to a ticket', 'alastor' ),
			'desk.helper_answered' => __( 'Helper from outside answered', 'alastor' ),
			'desk.helper_ended' => __( 'Access of a helper ended', 'alastor' ),
			'desk.case_mailed' => __( 'Case file sent by email', 'alastor' ),
			'log.summary' => __( 'Daily seal of the log', 'alastor' ),
			'log.entry_missing' => __( 'Entry was gone before it could be sent', 'alastor' ),
			'log.test' => __( 'Test entry', 'alastor' ),
			'log.copy_stopped' => __( 'This copy of the log was turned off', 'alastor' ),
			'logexport.created' => __( 'Copy of the log set up', 'alastor' ),
			'logexport.changed' => __( 'Copy of the log changed', 'alastor' ),
			'logexport.enabled' => __( 'Copy of the log turned on', 'alastor' ),
			'logexport.disabled' => __( 'Copy of the log turned off', 'alastor' ),
			'logexport.deleted' => __( 'Copy of the log removed', 'alastor' ),
			'logexport.tested' => __( 'Copy of the log tested', 'alastor' ),
			'logexport.failing' => __( 'The log does not reach its copy', 'alastor' ),
			'logexport.refused' => __( 'A place did not accept an entry of the log', 'alastor' ),
			'logexport.hub_leaving' => __( 'The hub that gets a copy of the log is being disconnected', 'alastor' ),
			'logexport.stopped_there' => __( 'Another site turned off the copy of its log', 'alastor' ),
			'logexport.recovered' => __( 'The log reaches its copy again', 'alastor' ),
			'logexport.compared' => __( 'Log compared with a copy', 'alastor' ),
			'logexport.seal_downloaded' => __( 'Seal of the log downloaded', 'alastor' ),
			'logexport.source_added' => __( 'Log of another site connected', 'alastor' ),
			'logexport.source_deleted' => __( 'Log of another site deleted here', 'alastor' ),
			'logexport.second_version' => __( 'Another site sent a second version of an entry', 'alastor' ),
			'logexport.silent' => __( 'Another site stopped sending its log', 'alastor' ),
			'logexport.full' => __( 'No room left for the log of another site', 'alastor' ),
		];
		return $t[ $action ] ?? ucfirst( str_replace( [ '.', '_' ], [ ': ', ' ' ], $action ) );
	}
}
