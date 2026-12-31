/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Choices, Code, Copy, DataTable, Dialog, Empty, Field, Filter, Load, Notice, Page, Radios, Section, SettingsForm, Status, Tabs, Tag, Time, Toolbar, api, fmt, invalidate, named, toast, useApi, useRoute } from '../../kit';
import './style.scss';
import { EVENTS, LEVELS, channelFields, levelOf, ruleFields } from './fields';

const STATES = () => ( {
	accepted: [ 'ok', 'ok', __( 'Accepted', 'alastor' ), __( 'The mail server or service took it. Whether it was read or landed in spam cannot be seen from here.', 'alastor' ) ],
	waiting: [ 'medium', 'ask', __( 'Waiting to retry', 'alastor' ) ],
	sending: [ 'low', 'half', __( 'Sending', 'alastor' ) ],
	failed: [ 'critical', 'cross', __( 'Not sent', 'alastor' ) ],
	skipped: [ 'neutral', 'info', __( 'Left out by a rule', 'alastor' ) ],
} );
const Delivery = ( { state } ) => {
	const [ tone, shape, label, title ] = STATES()[ state ] || [ 'neutral', 'dot', state ];
	return <Tag plain tone={ tone } shape={ shape } title={ title }>{ label }</Tag>;
};
const KINDS = () => ( { alert: __( 'Alert', 'alastor' ), digest: __( 'Summary', 'alastor' ), test: __( 'Test', 'alastor' ), report: __( 'Report', 'alastor' ) } );

const SETS = () => [
	[ __( 'People and sign-in', 'alastor' ), [ 'login.new_device', 'login.admin_guessing', 'user.admin_created', 'user.waiting', 'user.role_changed', 'user.app_password_created', 'twofactor.disabled', 'twofactor.recovery_code_used', 'recovery.used' ] ],
	[ __( 'Plugins, themes and files', 'alastor' ), [ 'plugin.installed', 'plugin.activated', 'plugin.deactivated', 'theme.activated', 'file.edited', 'component.auto_updated', 'component.auto_update_failed' ] ],
	[ __( 'Backups', 'alastor' ), [ 'backup.failed' ] ],
];
function EventChoice( { value = [], onChange } ) {
	const known = EVENTS();
	const placed = SETS().flatMap( ( s ) => s[ 1 ] );
	// An event without a group, or one that was stored elsewhere, is still shown and never lost.
	const loose = [ ...known.filter( ( k ) => ! placed.includes( k.value ) ), ...value.filter( ( v ) => ! known.some( ( k ) => k.value === v ) ).map( ( v ) => ( { value: v, label: v } ) ) ];
	const groups = [ ...SETS().map( ( [ title, ids ] ) => ( { title, options: known.filter( ( k ) => ids.includes( k.value ) ) } ) ), { title: __( 'Other', 'alastor' ), options: loose } ].filter( ( g ) => g.options.length );
	return <Field group label={ __( 'Events worth a message', 'alastor' ) } help={ __( 'Critical events are always sent.', 'alastor' ) }><Choices groups={ groups } value={ value } onChange={ onChange } /></Field>;
}
function LevelChoice( { values, set } ) {
	const now = levelOf( values );
	const options = [ ...LEVELS(), ...( now === 'own' ? [ { value: 'own', label: __( 'Your own choice', 'alastor' ), help: __( 'As set below.', 'alastor' ) } ] : [] ) ];
	const pick = ( value ) => {
		const level = LEVELS().find( ( l ) => l.value === value );
		if ( level ) {
			set( 'min_severity', level.min_severity );
			set( 'events', level.events );
		}
	};
	return <Field group label={ __( 'How many alerts', 'alastor' ) } help={ __( 'You can fine-tune it below.', 'alastor' ) }><Radios options={ options } value={ now } onChange={ pick } /></Field>;
}
const RENDER = { events: ( p ) => <EventChoice { ...p } />, level: ( p ) => <LevelChoice { ...p } /> };
export const rulesWithEvents = () => ruleFields().map( ( f ) => ( RENDER[ f.id ] ? { ...f, render: RENDER[ f.id ] } : f ) );

export function useTest( after ) {
	const [ busy, setBusy ] = useState( '' );
	const run = async ( channel ) => {
		setBusy( channel );
		try {
			const out = await api.post( '/channels/test', { channel } );
			toast.info( __( 'Test handed over', 'alastor' ), { detail: out.message, duration: 12000 } );
		} catch ( e ) {
			toast.error( e );
		}
		setBusy( '' );
		after?.();
	};
	return [ busy, run ];
}

function Rules() {
	const [ busy, setBusy ] = useState( false );
	const digest = async () => {
		setBusy( true );
		try {
			const out = await api.post( '/channels/digest' );
			toast.info( out.message, { duration: 10000 } );
			invalidate( '/channels' );
		} catch ( e ) {
			toast.error( e );
		}
		setBusy( false );
	};
	return (
		<div className="al-stack al-stack--loose">
			<SettingsForm module="notifications" fields={ rulesWithEvents() } onSaved={ () => invalidate( '/channels' ) } />
			<Section title={ __( 'See the summary now', 'alastor' ) } description={ __( 'Sends the regular summary at once, with the findings that are open today.', 'alastor' ) }>
				<div><Button icon="send" busy={ busy } onClick={ digest }>{ __( 'Send the summary', 'alastor' ) }</Button></div>
			</Section>
		</div>
	);
}

function Secret() {
	const state = useApi( '/settings/channels' );
	const [ value, setValue ] = useState( '' );
	const [ busy, setBusy ] = useState( false );
	const has = !! state.data?.values?.webhook_secret?.set;
	const make = async () => {
		setBusy( true );
		try {
			setValue( ( await api.post( '/channels/secret' ) ).value );
			invalidate( '/settings/channels' );
		} catch ( e ) {
			toast.error( e );
		}
		setBusy( false );
	};
	return (
		<Section title={ __( 'Signature of the webhook', 'alastor' ) } description={ __( 'With a signing secret, your receiver can tell that a request came from this site and was not changed.', 'alastor' ) }>
			<div className="al-row">
				<Status value={ has ? 'on' : 'off' }>{ has ? __( 'Requests are signed', 'alastor' ) : __( 'Requests are not signed', 'alastor' ) }</Status>
				<Button size="sm" icon="key" busy={ busy } onClick={ make }>{ has ? __( 'Replace the secret', 'alastor' ) : __( 'Create a secret', 'alastor' ) }</Button>
			</div>
			<p className="al-dim al-notify-text">{ __( 'Compare the header X-Alastor-Signature with your own result of the line below, and refuse requests whose X-Alastor-Timestamp is older than five minutes.', 'alastor' ) }</p>
			<Code block copy label={ __( 'How the signature is made', 'alastor' ) }>{ '"v1=" + hex( hmac_sha256( secret, X-Alastor-Id + "." + X-Alastor-Timestamp + "." + body ) )' }</Code>
			<Dialog open={ !! value } onClose={ () => setValue( '' ) } title={ __( 'Copy the signing secret now', 'alastor' ) } footer={ <Button variant="primary" onClick={ () => setValue( '' ) }>{ __( 'I have copied it', 'alastor' ) }</Button> }>
				<div className="al-stack">
					<p>{ __( 'It is stored encrypted and is not shown again. If you lose it, create a new one.', 'alastor' ) }</p>
					<div className="al-row"><code className="al-notify-secret">{ value }</code><Copy value={ value }>{ __( 'Copy', 'alastor' ) }</Copy></div>
				</div>
			</Dialog>
		</Section>
	);
}

function ChannelList() {
	const state = useApi( '/channels' );
	const [ busy, test ] = useTest( () => invalidate( '/channels' ) );
	return (
		<Load state={ state }>
			{ ( d ) => (
				<div className="al-stack">
					{ d.waiting > 0 && <Notice tone="warning">{ sprintf( /* translators: %d: number of messages */ __( '%d message(s) could not be sent yet and will be tried again.', 'alastor' ), d.waiting ) }</Notice> }
					<ul className="al-notify-channels">
						{ d.channels.map( ( c ) => (
							<li key={ c.id }>
								<strong>{ c.label }</strong>
								<span><Status value={ c.ready ? 'on' : 'off' }>{ c.ready ? undefined : c.configured ? __( 'Set up, but off', 'alastor' ) : __( 'Not set up', 'alastor' ) }</Status></span>
								<span className="al-dim">{ c.id === 'email' && <>{ d.recipients.join( ', ' ) }{ d.fallback && ` (${ __( 'administration address', 'alastor' ) })` }<br /></> }{ c.last ? <><Delivery state={ c.last.state } /> <Time value={ c.last.updated_at } /></> : __( 'Nothing sent yet', 'alastor' ) }</span>
								<Button size="sm" icon="send" busy={ busy === c.id } disabled={ ! c.configured } onClick={ () => test( c.id ) } aria-label={ sprintf( /* translators: %s: channel */ __( 'Send test to %s', 'alastor' ), c.label ) }>{ __( 'Send test', 'alastor' ) }</Button>
							</li>
						) ) }
					</ul>
				</div>
			) }
		</Load>
	);
}

const Channels = () => (
	<div className="al-stack al-stack--loose">
		<Section title={ __( 'Channels', 'alastor' ) } description={ __( 'Every channel uses your own address or bot. Nothing passes through an ALASTOR server, because there is none.', 'alastor' ) }><ChannelList /></Section>
		<SettingsForm module="channels" fields={ channelFields() } onSaved={ () => invalidate( '/channels' ) } />
		<Secret />
	</div>
);

function DeliveryLog() {
	const { query, go } = useRoute();
	const [ busy, setBusy ] = useState( 0 );
	const channels = useApi( '/channels' );
	const retry = async ( row ) => {
		setBusy( row.id );
		try {
			toast.ok( ( await api.post( `/channels/deliveries/${ row.id }/retry` ) ).message );
		} catch ( e ) {
			toast.error( e );
		}
		setBusy( 0 );
		invalidate( '/channels' );
	};
	const set = ( v ) => go( v, { replace: true } );
	return (
		<div>
			<Toolbar>
				<Filter label={ __( 'Channel', 'alastor' ) } value={ query.channel } onChange={ ( channel ) => set( { channel } ) } options={ ( channels.data?.channels || [] ).map( ( c ) => ( { value: c.id, label: c.label } ) ) } />
				<Filter label={ __( 'Result', 'alastor' ) } value={ query.state } onChange={ ( state ) => set( { state } ) } options={ Object.entries( STATES() ).filter( ( [ k ] ) => k !== 'sending' ).map( ( [ value, s ] ) => ( { value, label: s[ 2 ] } ) ) } />
			</Toolbar>
			<DataTable
				label={ __( 'Delivery log', 'alastor' ) } path="/channels/deliveries" params={ { channel: query.channel, state: query.state } } syncUrl
				filtered={ !! ( query.channel || query.state ) } onClearFilters={ () => set( { channel: '', state: '' } ) }
				empty={ <Empty art="book" title={ __( 'No message has been sent yet', 'alastor' ) }>{ __( 'Send a test on the Channels tab to see one here.', 'alastor' ) }</Empty> }
				rowLabel={ ( r ) => r.subject }
				columns={ [
					{ id: 'created_at', label: __( 'Time', 'alastor' ), width: 150, render: ( r ) => <Time value={ r.created_at } /> },
					{ id: 'channel', label: __( 'Channel', 'alastor' ), width: 130, priority: 2, render: ( r ) => r.channel_label },
					{ id: 'subject', label: __( 'Message', 'alastor' ), render: ( r ) => <>{ r.subject }<br /><span className="al-dim">{ KINDS()[ r.kind ] || r.kind }{ r.items > 0 && `, ${ sprintf( /* translators: %s: number */ _n( '%s item', '%s items', r.items, 'alastor' ), fmt.number( r.items ) ) }` }</span></> },
					{ id: 'state', label: __( 'Result', 'alastor' ), width: 300, render: ( r ) => <><Delivery state={ r.state } />{ r.error && <p className="al-dim">{ r.error }</p> }{ r.next_try > 0 && <p className="al-dim">{ __( 'Next attempt', 'alastor' ) } <Time value={ r.next_try } /></p> }</> },
					{ id: 'attempts', label: __( 'Attempts', 'alastor' ), align: 'end', width: 90, priority: 3 },
					{ id: 'retry', label: __( 'Action', 'alastor' ), hideLabel: true, width: 110, priority: 2, render: ( r ) => ( r.can_retry ? <Button label={ named( __( 'Try again', 'alastor' ), r.subject ) } size="sm" icon="refresh" busy={ busy === r.id } onClick={ () => retry( r ) }>{ __( 'Try again', 'alastor' ) }</Button> : null ) },
				] }
			/>
			<p className="al-dim al-notify-text">{ __( 'Accepted means that the mail server or service took the message. ALASTOR cannot see whether it reached you, so send yourself a test after you change something.', 'alastor' ) }</p>
		</div>
	);
}

function NotificationsScreen() {
	const { parts } = useRoute();
	const tab = [ 'channels', 'log' ].includes( parts[ 0 ] ) ? parts[ 0 ] : 'rules';
	return (
		<Page
			title={ __( 'Notifications', 'alastor' ) }
			intro={ __( 'Who hears about what, and when.', 'alastor' ) }
			tabs={ <Tabs label={ __( 'Notifications', 'alastor' ) } value={ tab } items={ [
				{ id: 'rules', label: __( 'Rules', 'alastor' ), to: '/notifications' },
				{ id: 'channels', label: __( 'Channels', 'alastor' ), to: '/notifications/channels' },
				{ id: 'log', label: __( 'Delivery log', 'alastor' ), to: '/notifications/log' },
			] } /> }
		>
			{ tab === 'rules' && <Rules /> }
			{ tab === 'channels' && <Channels /> }
			{ tab === 'log' && <DeliveryLog /> }
		</Page>
	);
}

export { ChannelList };
export default {
	id: 'notifications', group: 'operations', order: 40, label: __( 'Notifications', 'alastor' ), icon: 'notifications', component: NotificationsScreen,
	keywords: 'email slack teams discord telegram webhook alert digest quiet hours',
	pages: [ { to: '/notifications/channels', label: __( 'Notification channels', 'alastor' ) }, { to: '/notifications/log', label: __( 'Delivery log', 'alastor' ) } ],
};
