/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, sprintf } from '@wordpress/i18n';
import { SEVERITIES, severityLabel } from '../../kit';

const isMail = ( v ) => ( /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test( v ) ? undefined : __( 'This is not an email address.', 'alastor' ) );
const severities = () => SEVERITIES.map( ( value ) => ( { value, label: severityLabel( value ) } ) );
export const andAbove = () => SEVERITIES.map( ( value ) => ( {
	value,
	label: { critical: __( 'Critical only', 'alastor' ), high: __( 'High and critical', 'alastor' ), medium: __( 'Medium and above', 'alastor' ), low: __( 'Low and above', 'alastor' ), info: __( 'Everything', 'alastor' ) }[ value ],
} ) );

export const EVENTS = () => [
	{ value: 'login.new_device', label: __( 'Sign-in from a new device', 'alastor' ) },
	{ value: 'login.admin_guessing', label: __( 'Many wrong passwords for an administrator', 'alastor' ) },
	{ value: 'user.admin_created', label: __( 'New administrator', 'alastor' ) },
	{ value: 'user.waiting', label: __( 'New account waits for approval', 'alastor' ) },
	{ value: 'user.role_changed', label: __( 'Role of a user changed', 'alastor' ) },
	{ value: 'user.app_password_created', label: __( 'Application password created', 'alastor' ) },
	{ value: 'plugin.installed', label: __( 'Plugin installed', 'alastor' ) },
	{ value: 'plugin.activated', label: __( 'Plugin activated', 'alastor' ) },
	{ value: 'plugin.deactivated', label: __( 'Plugin or ALASTOR switched off', 'alastor' ) },
	{ value: 'theme.activated', label: __( 'Theme changed', 'alastor' ) },
	{ value: 'file.edited', label: __( 'File edited in the dashboard', 'alastor' ) },
	{ value: 'recovery.used', label: __( 'Recovery link used', 'alastor' ) },
	{ value: 'twofactor.disabled', label: __( 'Two-step login turned off', 'alastor' ) },
	{ value: 'twofactor.recovery_code_used', label: __( 'Recovery code used to sign in', 'alastor' ) },
	{ value: 'backup.failed', label: __( 'Backup failed', 'alastor' ) },
	{ value: 'rules.waiting', label: __( 'New detection rules wait', 'alastor' ) },
	{ value: 'component.auto_updated', label: __( 'Update against a known hole installed by itself', 'alastor' ) },
	{ value: 'component.auto_update_failed', label: __( 'Such an update failed', 'alastor' ) },
];

/** Three simple choices for how much is sent. Each one only sets the two detailed settings below it. */
export const LEVELS = () => [
	{ value: 'serious', label: __( 'Only serious', 'alastor' ), help: __( 'What needs you at once, such as harmful code or a new administrator.', 'alastor' ), min_severity: 'critical', events: [ 'user.admin_created', 'recovery.used', 'twofactor.disabled' ] },
	{ value: 'important', label: __( 'Serious and important', 'alastor' ), help: __( 'Also changed files, known security holes, logins from a new device and failed backups. Right for most sites.', 'alastor' ), min_severity: 'high', events: [ 'login.new_device', 'login.admin_guessing', 'user.admin_created', 'plugin.deactivated', 'recovery.used', 'backup.failed', 'twofactor.disabled', 'twofactor.recovery_code_used', 'component.auto_update_failed', 'user.waiting', 'rules.waiting' ] },
	{ value: 'all', label: __( 'Everything', 'alastor' ), help: __( 'Also small things, such as each plugin that is installed. This can be many messages.', 'alastor' ), min_severity: 'info', events: EVENTS().map( ( e ) => e.value ) },
];
export const levelOf = ( { min_severity: least, events = [] } ) => LEVELS().find( ( l ) => l.min_severity === least && l.events.length === events.length && l.events.every( ( e ) => events.includes( e ) ) )?.value || 'own';

const labelOf = ( options, value ) => options.find( ( o ) => o.value === value )?.label || value;
/** How each group is set now, in one sentence. The settings page shows it while the group is folded. */
const RULES_NOW = {
	enabled: ( v ) => ( v.enabled
		? sprintf( /* translators: 1: such as "High and critical", 2: chosen, 3: all */ __( 'Findings: %1$s. Events: %2$d of %3$d.', 'alastor' ), labelOf( andAbove(), v.min_severity ), EVENTS().filter( ( e ) => ( v.events || [] ).includes( e.value ) ).length, EVENTS().length )
		: __( 'Off. Nothing is sent.', 'alastor' ) ),
	quiet_from: ( v ) => ( v.quiet_from && v.quiet_to ? sprintf( /* translators: 1: time, 2: time */ __( '%1$s to %2$s. Critical findings are sent at once.', 'alastor' ), v.quiet_from, v.quiet_to ) : __( 'No quiet hours.', 'alastor' ) ),
	digest: ( v ) => ( { off: __( 'No summary.', 'alastor' ), daily: __( 'Every day.', 'alastor' ), weekly: __( 'Every Monday.', 'alastor' ) }[ v.digest ] || '' ),
	recipients: ( v ) => ( v.recipients?.length ? v.recipients.join( ', ' ) : __( 'To the administration address of the site.', 'alastor' ) ),
};
/** A channel can be on without an address, so say that. */
const channelNow = ( id, needs ) => ( v ) => {
	const has = needs.every( ( n ) => v[ n ] === true || v[ n ]?.set || ( typeof v[ n ] === 'string' && v[ n ] ) );
	return ! v[ `${ id }_enabled` ] ? __( 'Off.', 'alastor' ) : ! has ? needs.length > 1 ? __( 'On, but something is missing here.', 'alastor' ) : __( 'On, but the address is missing.', 'alastor' ) : sprintf( /* translators: %s: such as "High and critical" */ __( 'On. %s.', 'alastor' ), labelOf( andAbove(), v[ `${ id }_min` ] ) );
};

/** Rules for all channels. The section belongs to the core. */
export const ruleFields = () => [
	{ id: 'enabled', groupNow: RULES_NOW.enabled, type: 'switch', label: __( 'Send notifications', 'alastor' ), help: __( 'When this is off, nothing is sent on any channel. Findings still show up in ALASTOR.', 'alastor' ), group: __( 'When to write', 'alastor' ) },
	{ id: 'level', type: 'custom', group: __( 'When to write', 'alastor' ), when: ( v ) => v.enabled, label: '', render: () => null },
	{ id: 'min_severity', type: 'select', label: __( 'Findings worth a message', 'alastor' ), options: andAbove(), group: __( 'When to write', 'alastor' ), when: ( v ) => v.enabled },
	{ id: 'events', type: 'custom', group: __( 'When to write', 'alastor' ), when: ( v ) => v.enabled, label: '', render: null },
	{ id: 'gap_minutes', type: 'number', label: __( 'Wait between two messages', 'alastor' ), unit: __( 'minutes', 'alastor' ), min: 1, max: 1440, width: 150, help: __( 'What happens in between is put into one message.', 'alastor' ), group: __( 'When to write', 'alastor' ), when: ( v ) => v.enabled },
	{ id: 'quiet_from', groupNow: RULES_NOW.quiet_from, type: 'time', label: __( 'Quiet hours start', 'alastor' ), group: __( 'Quiet hours', 'alastor' ), groupHelp: __( 'Messages wait until the quiet hours end, in the time zone of the site. Critical findings are sent at once. Leave both empty for no quiet hours.', 'alastor' ), when: ( v ) => v.enabled },
	{ id: 'quiet_to', type: 'time', label: __( 'Quiet hours end', 'alastor' ), group: __( 'Quiet hours', 'alastor' ), when: ( v ) => v.enabled, validate: ( v, all ) => ( !! v !== !! all.quiet_from ? __( 'Enter both times or neither.', 'alastor' ) : undefined ) },
	{ id: 'digest', groupNow: RULES_NOW.digest, type: 'select', label: __( 'Regular summary', 'alastor' ), options: [ { value: 'off', label: __( 'No summary', 'alastor' ) }, { value: 'daily', label: __( 'Every day', 'alastor' ) }, { value: 'weekly', label: __( 'Every Monday', 'alastor' ) } ], group: __( 'Summary', 'alastor' ), when: ( v ) => v.enabled },
	{ id: 'recipients', groupNow: RULES_NOW.recipients, type: 'list', mono: false, label: __( 'Email addresses', 'alastor' ), placeholder: 'you@example.org', validate: isMail, help: __( 'Leave empty to use the administration address of the site.', 'alastor' ), group: __( 'Email', 'alastor' ) },
];

const channel = ( id, name, more ) => [
	{ id: `${ id }_enabled`, groupNow: channelNow( id, more.map( ( f ) => f.id ) ), type: 'switch', label: __( 'Send to this channel', 'alastor' ), group: name },
	...more.map( ( f ) => ( { ...f, group: name } ) ),
	{ id: `${ id }_min`, type: 'select', label: __( 'Only from this severity', 'alastor' ), options: andAbove(), help: __( 'Applied after the rules for all channels. Chosen events count as Info, the serious ones as High.', 'alastor' ), group: name, when: ( v ) => v[ `${ id }_enabled` ] },
	{ id: `${ id }_digest`, type: 'switch', label: __( 'Also send the regular summary', 'alastor' ), group: name, when: ( v ) => v[ `${ id }_enabled` ] },
];

export const channelFields = () => [
	...channel( 'slack', 'Slack', [ { id: 'slack_url', type: 'secret', label: __( 'Incoming webhook address', 'alastor' ), help: __( 'Create it in your Slack app under Incoming Webhooks. It starts with https://hooks.slack.com/. Anyone who has it can post, so it is stored encrypted.', 'alastor' ) } ] ),
	...channel( 'teams', 'Microsoft Teams', [ { id: 'teams_url', type: 'secret', label: __( 'Workflow webhook address', 'alastor' ), help: __( 'In Teams, open Workflows, choose a template that posts to a channel when a webhook request is received, and copy its address.', 'alastor' ) } ] ),
	...channel( 'discord', 'Discord', [ { id: 'discord_url', type: 'secret', label: __( 'Webhook address', 'alastor' ), help: __( 'In Discord: channel settings, Integrations, Webhooks. It starts with https://discord.com/api/webhooks/.', 'alastor' ) } ] ),
	...channel( 'telegram', 'Telegram', [
		{ id: 'telegram_token', type: 'secret', label: __( 'Bot token', 'alastor' ), help: __( 'Create your own bot with BotFather in Telegram. ALASTOR has no bot of its own.', 'alastor' ) },
		{ id: 'telegram_chat', type: 'text', mono: true, width: 280, label: __( 'Chat', 'alastor' ), placeholder: '-1001234567890', help: __( 'The number of the chat, or @name of a public channel. Send your bot a message first, or add it to the group.', 'alastor' ) },
	] ),
	...channel( 'webhook', __( 'Webhook', 'alastor' ), [
		{ id: 'webhook_url', type: 'secret', label: __( 'Address', 'alastor' ), help: __( 'ALASTOR sends JSON by POST. The address must be public and use https, for example https://example.org/hooks/alastor. Anyone who has it can post, so it is stored encrypted.', 'alastor' ) },
	] ),
	{ id: 'log_days', groupNow: ( v ) => sprintf( /* translators: %s: number */ __( 'Kept for %s days.', 'alastor' ), v.log_days ), type: 'number', label: __( 'Keep the delivery log', 'alastor' ), unit: __( 'days', 'alastor' ), min: 7, max: 365, width: 150, group: __( 'Delivery log', 'alastor' ) },
];
export { severities, isMail };
