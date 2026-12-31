<?php
/**
 * Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later
 */

namespace Alastor\Core;

defined( 'ABSPATH' ) || exit;

/**
 * A page for a visitor who is not logged in needs the firewall and the country rules, but no backup and no scanner.
 * On such a page the modules in this list wait. The first use of one of their hooks starts them, before anything
 * else runs on that hook, so nothing they watch for is missed. Every other request starts all modules at once.
 *
 * A module that adds a hook must name it here too. OnDemandTest compares the list with the code.
 */
final class OnDemand {

	/** Folder => id of the module and the hooks that start it. A module that is not in this list never waits. */
	public const LATER = [
		'Accounts'      => [ 'accounts', 'authenticate wp_authenticate_application_password_errors allow_password_reset determine_current_user alastor_persistence_surfaces' ],
		'Activity'      => [ 'activity', 'alastor_event alastor_event_title alastor_core_daily wp_login wp_logout wp_login_failed user_register profile_update delete_user wpmu_delete_user set_user_role add_user_role remove_user_role after_password_reset wp_create_application_password wp_delete_application_password granted_super_admin revoked_super_admin activated_plugin deactivated_plugin delete_plugin deleted_plugin switch_theme deleted_theme customize_save_after upgrader_pre_install upgrader_process_complete _core_updated_successfully updated_option transition_post_status post_updated before_delete_post add_attachment delete_attachment created_term edited_term pre_delete_term wp_update_nav_menu export_wp wp_privacy_personal_data_erasers' ],
		'Approval'      => [ 'approval', 'woocommerce_new_customer_data woocommerce_registration_auth_new_customer user_register authenticate wp_authenticate_application_password_errors determine_current_user wp_login_errors register_form user_row_actions wp_privacy_personal_data_exporters wp_privacy_personal_data_erasers' ],
		'Backup'        => [ 'backup', 'upgrader_pre_download alastor_job_finished alastor_rekey alastor_backup_status alastor_backup_part' ],
		'Checkup'       => [ 'checkup', 'alastor_event alastor_job_finished alastor_checkup_tell' ],
		'Database'      => [ 'database', 'alastor_persistence_surfaces' ],
		'Edge'          => [ 'edge', 'alastor_edge_bans alastor_unlock' ],
		'ExpertHelp'    => [ 'expert', '' ],
		'Exposure'      => [ 'exposure', '' ],
		'Fleet'         => [ 'fleet', 'alastor_rekey rest_authentication_errors' ],
		'General'       => [ 'tools', '' ],
		'Incident'      => [ 'incident', 'alastor_unlock alastor_before_finding_action alastor_finding_action_result' ],
		'IncidentDesk'  => [ 'desk', 'rest_request_before_callbacks deleted_user alastor_job_finished alastor_incident_timeline' ],
		'Integrity'     => [ 'integrity', 'alastor_official_copy alastor_recheck_finding alastor_settings_saved upgrader_process_complete' ],
		'Live'          => [ 'live', '' ],
		'LogExport'     => [ 'logexport', 'alastor_event alastor_log_sink alastor_rekey alastor_logexport_send rest_authentication_errors rest_request_before_callbacks' ],
		'Login'         => [ 'login', 'authenticate determine_current_user auth_cookie_expiration secure_signon_cookie application_password_did_authenticate application_password_failed_authentication wp_authenticate_application_password_errors wp_is_application_passwords_available_for_user wp_login wp_login_failed login_init login_enqueue_scripts login_form login_form_alastor_2fa login_form_alastor_2fa_setup lostpassword_errors shake_error_codes validate_password_reset after_password_reset user_profile_update_errors profile_update show_user_profile edit_user_profile personal_options_update edit_user_profile_update rest_pre_dispatch xmlrpc_enabled wp_privacy_personal_data_exporters wp_privacy_personal_data_erasers alastor_event alastor_rekey alastor_unlock alastor_settings_saved' ],
		'Networks'      => [ 'networks', 'alastor_geo_matches alastor_geo_lists alastor_geo_source_name' ],
		'Notifications' => [ 'channels', 'alastor_event alastor_rekey alastor_settings_saved alastor_channels_retry' ],
		'OutsideScan'   => [ 'outside_scan', '' ],
		'Overview'      => [ 'overview', '' ],
		'Passkeys'      => [ 'passkeys', 'deleted_user wpmu_delete_user login_enqueue_scripts login_form login_form_alastor_passkey login_form_alastor_passkey_options show_user_profile' ],
		'Persistence'   => [ 'persistence', 'user_register set_user_role add_user_role wp_create_application_password granted_super_admin activated_plugin alastor_finding_status alastor_rekey alastor_persistence_soon' ],
		'Reports'       => [ 'reports', '' ],
		'Reputation'    => [ 'reputation', '' ],
		'RuleUpdates'   => [ 'rule_updates', 'alastor_rekey alastor_settings_saved' ],
		'SafeUpdate'    => [ 'safe_update', 'auto_update_plugin auto_update_theme auto_update_core upgrader_pre_download upgrader_process_complete network_admin_notices core_upgrade_preamble alastor_safe_update_tidy alastor_safe_update_later' ],
		'Scanner'       => [ 'scanner', 'upgrader_pre_install upgrader_source_selection upgrader_post_install wp_handle_upload wp_handle_upload_prefilter wp_handle_sideload_prefilter alastor_recheck_finding alastor_planned_labels' ],
		'SessionGuard'  => [ 'session_guard', 'authenticate wp_login set_logged_in_cookie clear_auth_cookie http_request_args login_form_alastor_session personal_options_update delete_user deleted_user wpmu_delete_user grant_super_admin deactivate_plugin rest_dispatch_request upgrader_pre_download upgrader_pre_install update_user_metadata wp_pre_insert_user_data pre_update_option_stylesheet pre_update_option_admin_email pre_update_option_new_admin_email pre_update_option_users_can_register pre_update_option_default_role pre_update_option_siteurl pre_update_option_home alastor_unlock' ],
		'Spam'          => [ 'spam', 'comment_form register_form registration_errors pre_comment_approved wp_insert_comment transition_comment_status deleted_comment manage_edit-comments_columns manage_comments_custom_column alastor_spam_fields alastor_spam_check wpcf7_form_elements wpcf7_posted_data wpcf7_spam wpcf7_display_message wpforms_display_submit_before wpforms_process woocommerce_register_form woocommerce_process_registration_errors wp_privacy_personal_data_exporters wp_privacy_personal_data_erasers' ],
		'SwitchOver'    => [ 'switch', '' ],
		'ThreatLists'   => [ 'threatlists', 'alastor_geo_matches alastor_geo_lists alastor_settings_saved' ],
		'Vulnerability' => [ 'vulnerability', 'auto_update_plugin auto_update_theme pre_auto_update automatic_updates_complete upgrader_process_complete deleted_plugin deleted_theme alastor_rules_changed alastor_settings_saved' ],
	];

	/** The same for services of the core that a page for visitors does not need. */
	public const CORE = [
		Jobs::class            => 'alastor_jobs_run',
		Notifier::class        => 'alastor_finding_created alastor_finding_reopened alastor_event alastor_notify_flush alastor_core_daily',
		Privacy::class         => 'wp_privacy_personal_data_exporters wp_privacy_personal_data_erasers',
		PersonalRecords::class => 'wp_privacy_personal_data_exporters wp_privacy_personal_data_erasers',
		SiteHealth::class      => 'site_status_tests debug_information',
	];

	/** Small settings that a page asks for. Many do not exist on most sites, and each of those would cost its own query. */
	private const OPTIONS = [ 'WPLANG', 'alastor_module_faults', 'alastor_settings', 'alastor_live', 'alastor_lockdown', 'alastor_owner_ips', 'alastor_rule_active', 'alastor_tripwires', 'alastor_fleet_link', 'alastor_fw_early', 'alastor_fw_early_lock', 'alastor_fw_proxy', 'alastor_fw_lockdown', 'alastor_fw_index', 'alastor_fw_ban_until', 'alastor_fw_patches', 'alastor_fw_custom', 'alastor_fw_exceptions', 'alastor_safe_update_watch' ];

	/** Reads them together: at most one query, none when they are autoloaded or in an object cache. */
	public static function options(): void {
		wp_prime_option_caches( self::OPTIONS );
	}

	/** Id of a module => its folder, '' when the id is not known here. */
	public static function folder( string $id ): string {
		foreach ( self::LATER as $folder => $m ) {
			if ( $m[0] === $id ) {
				return $folder;
			}
		}
		return in_array( $id, [ 'firewall', 'geo', 'hardening', 'tripwires' ], true ) ? ucfirst( $id ) : '';
	}

	/** True when nothing on this page needs the module from the start. */
	public static function waits( string $folder ): bool {
		$set = get_option( Settings::OPTION, [] );
		return isset( self::LATER[ $folder ] ) && match ( $folder ) {
			'Exposure' => empty( $set['exposure']['txt_on'] ) && empty( $set['exposure']['csp_on'] ),
			'Incident' => ! get_option( 'alastor_lockdown' ),
			'Live'     => ! get_option( 'alastor_live' ),
			'SafeUpdate' => ! get_option( 'alastor_safe_update_watch' ), // For three days after an update errors are noted.
			'Login'    => empty( $set['login']['slug'] ), // The login page may have an address of its own.
			default    => true,
		};
	}

	/** The hooks that start a module on this page. Address lists and networks that are switched off have nothing to add to the country rules. */
	public static function hooks( string $folder ): string {
		$set = get_option( Settings::OPTION, [] );
		$off = match ( $folder ) {
			'Networks'    => empty( $set['networks']['enabled'] ),
			'ThreatLists' => ! array_diff( array_column( (array) ( $set['threatlists']['lists'] ?? [] ), 'state' ), [ 'off' ] ),
			default       => false,
		};
		return $off ? str_replace( 'alastor_geo_matches', '', self::LATER[ $folder ][1] ) : self::LATER[ $folder ][1];
	}

	/** Starts something at the first use of one of these hooks. */
	public static function watch( string $hooks, callable $start ): void {
		$any  = static function ( $value = null ) use ( $start ) {
			$start();
			return $value;
		};
		$user = static function ( $id ) use ( $start ) {
			$id && $start(); // Asked on every page. Only a user who was found matters.
			return $id;
		};
		foreach ( array_filter( explode( ' ', $hooks ) ) as $hook ) {
			if ( 'determine_current_user' === $hook ) {
				add_filter( $hook, $user, 89 );
				add_filter( $hook, $user, 9989 ); // Another plugin may find the user late.
			} else {
				add_filter( $hook, $any, PHP_INT_MIN );
			}
		}
	}

	/** True for a page of the theme that a visitor without any sign-in reads. In doubt false: then everything starts. */
	public static function quiet(): bool {
		return defined( 'WP_USE_THEMES' ) && WP_USE_THEMES && 'cli' !== PHP_SAPI && ! is_multisite() && ! is_admin() && ! wp_installing() && ! wp_doing_cron() && ! wp_doing_ajax()
			&& ! ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) && ! ( defined( 'ALTERNATE_WP_CRON' ) && ALTERNATE_WP_CRON )
			&& self::plain( $_SERVER, $_GET, $_POST || $_FILES, $_COOKIE ); // phpcs:ignore WordPress.Security.NonceVerification -- Only looks whether something was sent.
	}

	/** @internal The part of quiet() that depends on what was sent. */
	public static function plain( array $server, array $query, bool $sent, array $cookies ): bool {
		if ( $sent || ! in_array( $server['REQUEST_METHOD'] ?? '', [ 'GET', 'HEAD' ], true ) || str_contains( rawurldecode( (string) ( $server['REQUEST_URI'] ?? '' ) ), '/' . rest_get_url_prefix() ) ) {
			return false;
		}
		foreach ( [ 'HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION', 'PHP_AUTH_USER', 'PHP_AUTH_DIGEST', 'HTTP_X_WP_NONCE' ] as $name ) {
			if ( ! empty( $server[ $name ] ) ) {
				return false;
			}
		}
		foreach ( array_keys( $server ) as $name ) {
			if ( str_starts_with( (string) $name, 'HTTP_X_ALASTOR_' ) ) {
				return false;
			}
		}
		foreach ( array_keys( $query ) as $name ) {
			if ( str_starts_with( (string) $name, 'alastor' ) || in_array( $name, [ 'rest_route', 'for', '_for', 'signature' ], true ) ) {
				return false;
			}
		}
		$own = array_map( static fn( $c ) => defined( $c ) ? constant( $c ) : '', [ 'AUTH_COOKIE', 'SECURE_AUTH_COOKIE', 'LOGGED_IN_COOKIE' ] );
		foreach ( array_keys( $cookies ) as $name ) {
			if ( ( str_starts_with( (string) $name, 'wordpress_' ) && 'wordpress_test_cookie' !== $name ) || str_starts_with( (string) $name, 'alastor' ) || in_array( $name, $own, true ) ) {
				return false;
			}
		}
		return true;
	}
}
