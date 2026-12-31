/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, _n, sprintf } from '@wordpress/i18n';
import { activityFields } from '../activity';
import { channelFields } from '../notifications/fields';
import { rulesWithEvents } from '../notifications';
import { reportFields } from '../reports';

/** How each group is set now, in one sentence. */
const GENERAL_NOW = {
	wporg_compare: ( v ) => ( v.wporg_compare ? __( 'Files are compared with WordPress.org.', 'alastor' ) : __( 'WordPress.org is not asked.', 'alastor' ) ),
	job_seconds: ( v ) => sprintf( /* translators: %s: number */ __( 'Steps of up to %s seconds.', 'alastor' ), v.job_seconds ),
	trusted_proxies: ( v ) => ( v.trusted_proxies?.length ? sprintf( /* translators: %d: number */ _n( '%d proxy on the list.', '%d proxies on the list.', v.trusted_proxies.length, 'alastor' ), v.trusted_proxies.length ) : __( 'No proxy on the list.', 'alastor' ) ),
	event_retention_days: ( v ) => sprintf( /* translators: 1: days, 2: days */ __( 'Activity log %1$s days, resolved findings %2$s days.', 'alastor' ), v.event_retention_days, v.finding_retention_days ),
	delete_data_on_uninstall: ( v ) => ( v.delete_data_on_uninstall ? __( 'Everything is deleted together with ALASTOR.', 'alastor' ) : __( 'Everything is kept when ALASTOR is deleted.', 'alastor' ) ),
};

export const generalFields = ( only ) => {
	const place = __( 'Visitor address', 'alastor' );
	const list = [
		{ id: 'wporg_compare', groupNow: GENERAL_NOW.wporg_compare, type: 'switch', label: __( 'Compare my files with WordPress.org', 'alastor' ), help: __( 'Recommended. Finds files that were changed before ALASTOR was installed, and lets you put the official file back. ALASTOR then sends to WordPress.org: the version and language of WordPress, and the names and versions of plugins and themes that WordPress.org lists. For a single file also its name. WordPress.org sees the address of your server. Nothing about your visitors is sent.', 'alastor' ), group: __( 'WordPress.org', 'alastor' ) },
		{ id: 'job_seconds', groupNow: GENERAL_NOW.job_seconds, type: 'number', label: __( 'Longest work step', 'alastor' ), unit: __( 'seconds', 'alastor' ), min: 2, max: 30, width: 150, help: __( 'Scans run in short steps. Lower this when a shared host stops long requests. A higher number finishes sooner.', 'alastor' ), group: __( 'Background work', 'alastor' ) },
		{ id: 'trusted_proxies', groupNow: GENERAL_NOW.trusted_proxies, type: 'list', label: __( 'Proxies in front of this server', 'alastor' ), placeholder: '203.0.113.0/24', group: place, groupHelp: __( 'Only needed when a CDN, load balancer or reverse proxy passes visitors on to this server.', 'alastor' ), help: __( 'Addresses or ranges. ALASTOR believes the forwarded visitor address only when the request comes from one of these. Leave empty when visitors reach the server directly.', 'alastor' ) },
		{ id: 'proxy_header', type: 'select', label: __( 'Header with the visitor address', 'alastor' ), options: [ 'X-Forwarded-For', 'CF-Connecting-IP', 'True-Client-IP', 'X-Real-IP' ].map( ( v ) => ( { value: v, label: v } ) ), group: place, when: ( v ) => v.trusted_proxies?.length > 0, help: __( 'Ask your host or CDN which one it sets. The wrong one lets visitors pretend to have another address.', 'alastor' ) },
		{ id: 'event_retention_days', groupNow: GENERAL_NOW.event_retention_days, type: 'number', label: __( 'Keep the activity log for', 'alastor' ), unit: __( 'days', 'alastor' ), min: 7, max: 730, width: 150, group: __( 'Retention', 'alastor' ) },
		{ id: 'finding_retention_days', type: 'number', label: __( 'Keep resolved findings for', 'alastor' ), unit: __( 'days', 'alastor' ), min: 30, max: 1825, width: 150, help: __( 'Open findings are never deleted by age.', 'alastor' ), group: __( 'Retention', 'alastor' ) },
		{ id: 'delete_data_on_uninstall', groupNow: GENERAL_NOW.delete_data_on_uninstall, type: 'switch', label: __( 'Delete everything when ALASTOR is deleted', 'alastor' ), help: __( 'Removes settings, findings, logs and the copies in the vault when you delete the plugin. Switching ALASTOR off keeps everything.', 'alastor' ), warning: ( v ) => ( v.delete_data_on_uninstall ? __( 'Quarantined files that are only in the vault are lost then.', 'alastor' ) : '' ), group: __( 'Removal', 'alastor' ) },
	];
	return only ? list.filter( ( f ) => only.includes( f.id ) ) : list;
};

const KNOWN = { general: generalFields, notifications: rulesWithEvents, channels: channelFields, activity: activityFields, reports: reportFields };

/** Screens with the settings of a section. The first one that this build has is used. */
const HOME = {
	notifications: [ '/notifications' ], channels: [ '/notifications/channels' ], activity: [ '/activity/settings' ], reports: [ '/reports/settings' ],
	scanner: [ '/scanner/settings' ], integrity: [ '/integrity/settings' ], persistence: [ '/persistence/settings' ], vulnerability: [ '/vulnerabilities/settings' ], safe_update: [ '/vulnerabilities/updates' ],
	login: [ '/login/settings' ], firewall: [ '/firewall/settings' ], hardening: [ '/hardening' ], exposure: [ '/exposure/settings' ], reputation: [ '/reputation/settings' ],
	edge: [ '/edge' ], geo: [ '/geo' ], threatlists: [ '/geo/lists' ], backup: [ '/backups/settings' ], incident: [ '/incidents/settings' ], rule_updates: [ '/updates' ], checkup: [ '/checkup/settings' ], passkeys: [ '/passkeys' ], spam: [ '/spam/settings' ], approval: [ '/approval/settings' ], tripwires: [ '/tripwires/settings' ],
	session_guard: [ '/session-guard/settings' ], logexport: [ '/logexport/settings' ], desk: [ '/desk/settings' ],
};
/** Settings that stand on another page than the rest of their section. */
const ELSEWHERE = [
	[ 'exposure', /^txt_/, '/exposure/securitytxt' ],
	[ 'exposure', /^csp_/, '/exposure/policy' ],
	[ 'rule_updates', /^keys$/, '/updates/keys' ],
	[ 'firewall', /^rule_modes$/, '/firewall/rules' ],
	[ 'scanner', /^disabled_rules$/, '/scanner/rules' ],
	[ 'edge', /^(auto_push|mode)$/, '/edge/blocks' ],
];

/** The page of a section, or of one of its settings. */
export const homeOf = ( id, screens, field = '' ) => [ ELSEWHERE.find( ( [ part, name ] ) => part === id && name.test( field ) )?.[ 2 ], ...( HOME[ id ] || [] ), `/${ id }` ].filter( Boolean ).find( ( to ) => screens.includes( to.split( '/' )[ 1 ] ) ) || '';

/** Hand-written fields for a section, or null when its own screen has them. */
export const fieldsFor = ( id ) => KNOWN[ id ]?.() || null;
