/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, _n, sprintf } from '@wordpress/i18n';
import {
	Button, Cell, ConfirmAction, DataTable, Empty, Link, Load, Notice, Page, Section, SettingsForm, Status, Tabs, Tag, Time,
	api, fmt, invalidate, named, toast, useAction, useApi, useRoute,
} from '../../kit';
import './style.scss';

const refresh = () => invalidate( '/approval', '/settings/approval', '/overview' );

function Mode( { d } ) {
	return (
		<Section title={ __( 'Approval', 'alastor' ) } actions={ ! d.multisite && ( d.settings.mode === 'on'
			? <ConfirmAction key="off" path="/approval/mode" args={ { mode: 'off' } } label={ __( 'Switch off', 'alastor' ) } title={ __( 'Switch the approval off?', 'alastor' ) } onDone={ refresh } />
			: <ConfirmAction key="on" path="/approval/mode" args={ { mode: 'on' } } variant="primary" label={ __( 'Switch on', 'alastor' ) } title={ __( 'Approve new accounts yourself?', 'alastor' ) } onDone={ refresh } /> ) }>
			<div className="al-stack">
			<Status value={ d.on ? 'on' : 'off' }>{ d.on ? __( 'On', 'alastor' ) : __( 'Off', 'alastor' ) }</Status>
				<p>{ d.on ? __( 'People who create an account themselves cannot log in until you approve it.', 'alastor' ) : __( 'Everybody who creates an account can log in at once.', 'alastor' ) }</p>
				{ d.multisite && <Notice tone="info" title={ __( 'Not available in a network', 'alastor' ) }>{ __( 'A WordPress network has its own sign-up with confirmation.', 'alastor' ) }</Notice> }
				{ d.on && ! d.registration && <Notice tone="info" title={ __( 'Registration is closed', 'alastor' ) }>{ __( 'WordPress accepts no new accounts at the moment. Another plugin, such as a shop, can still create some.', 'alastor' ) }</Notice> }
				{ d.on && d.shop && ! d.settings.shop && <Notice tone="info" title={ __( 'Shop accounts do not wait', 'alastor' ) }>{ __( 'Accounts from the account page of your WooCommerce shop can log in at once. You can change that under Settings.', 'alastor' ) }</Notice> }
				{ ! d.on && d.counts.waiting + d.counts.refused > 0 && <Notice tone="warning" title={ __( 'Accounts from before are open', 'alastor' ) }>{ __( 'The accounts below waited or were refused while the approval was on. Now they can log in.', 'alastor' ) }</Notice> }
				</div>
		</Section>
	);
}

function List( { state } ) {
	const decide = useAction( ( ids, todo ) => api.post( '/approval/decide', { ids, do: todo } ) );
	const act = ( ids, todo, clear ) => decide.run( ids, todo ).then( ( a ) => {
		toast.ok( a.message );
		clear?.();
		refresh();
	}, toast.error );
	const waiting = state === 'waiting';
	const buttons = ( ids, about, clear ) => (
		<>
			<Button size="sm" variant={ waiting ? 'primary' : undefined } icon="check" disabled={ decide.busy } label={ about && named( __( 'Approve', 'alastor' ), about ) } onClick={ () => act( ids, 'approve', clear ) }>{ __( 'Approve', 'alastor' ) }</Button>
			{ waiting && <Button size="sm" disabled={ decide.busy } label={ about && named( __( 'Refuse', 'alastor' ), about ) } onClick={ () => act( ids, 'refuse', clear ) }>{ __( 'Refuse', 'alastor' ) }</Button> }
			{ ! waiting && <ConfirmAction size="sm" danger path="/approval/delete" args={ { ids } } label={ __( 'Delete', 'alastor' ) } about={ about } title={ ids.length === 1 ? __( 'Delete this account?', 'alastor' ) : __( 'Delete these accounts?', 'alastor' ) } onDone={ () => {
				clear?.();
				refresh();
			} } /> }
		</>
	);
	return (
		<DataTable key={ state } label={ waiting ? __( 'Accounts that wait', 'alastor' ) : __( 'Refused accounts', 'alastor' ) } path="/approval/accounts" params={ { state } } syncUrl rowLabel={ ( r ) => r.login }
			selectable bulk={ ( rows, clear ) => buttons( rows.map( ( r ) => r.id ), '', clear ) }
			empty={ waiting
				? <Empty title={ __( 'Nobody is waiting', 'alastor' ) }>{ __( 'New accounts appear here while the approval is on.', 'alastor' ) }</Empty>
				: <Empty title={ __( 'No refused account', 'alastor' ) }>{ __( 'Refused accounts stay here until you delete them. They cannot log in.', 'alastor' ) }</Empty> }
			columns={ [
				{ id: 'login', label: __( 'User', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ <span className="al-approval-wrap"><Link to={ r.edit } quiet>{ r.login }</Link>{ r.admin && <> <Tag tone="high" shape="high" plain>{ __( 'Administrator', 'alastor' ) }</Tag></> }</span> } detail={ <span className="al-approval-wrap">{ r.email }</span> } /> },
				{ id: 'role', label: __( 'Role', 'alastor' ), priority: 3, render: ( r ) => r.role || '–' },
				{ id: 'since', label: waiting ? __( 'Waits since', 'alastor' ) : __( 'Refused', 'alastor' ), priority: 2, nowrap: true, render: ( r ) => <Time value={ r.since } /> },
				{ id: 'do', label: __( 'Decide', 'alastor' ), hideLabel: true, align: 'end', render: ( r ) => <div className="al-row al-approval-do">{ buttons( [ r.id ], r.login ) }</div> },
			] } />
	);
}

function ApprovalScreen() {
	const part = useRoute().parts[ 0 ];
	const tab = [ 'refused', 'settings' ].includes( part ) ? part : 'waiting';
	const state = useApi( '/approval' );
	const label = __( 'New accounts', 'alastor' );
	return (
		<Page title={ label } intro={ __( 'Look at new accounts before their first login.', 'alastor' ) } tabs={ <Tabs label={ label } value={ tab } items={ [
			{ id: 'waiting', label: __( 'Waiting', 'alastor' ), to: '/approval', count: state.data?.counts.waiting || undefined },
			{ id: 'refused', label: __( 'Refused', 'alastor' ), to: '/approval/refused', count: state.data?.counts.refused || undefined },
			{ id: 'settings', label: __( 'Settings', 'alastor' ), to: '/approval/settings' },
		] } /> }>
			<Load state={ state }>{ ( d ) => ( tab === 'settings' ? (
				<SettingsForm module="approval" onSaved={ refresh } fields={ [
					{ id: 'tell', type: 'switch', label: __( 'Tell people by email when they are approved', 'alastor' ), help: __( 'Nobody gets a message when you refuse.', 'alastor' ) },
					{ id: 'shop', type: 'switch', label: __( 'Also accounts from the account page of a WooCommerce shop', 'alastor' ), help: d.shop ? __( 'Accounts made during a purchase never wait, so orders go on as before.', 'alastor' ) : __( 'WooCommerce is not active here.', 'alastor' ) },
				] } />
			) : (
				<>
					<Mode d={ d } />
					<List state={ tab } />
					<p className="al-dim al-approval-note">{ tab === 'waiting' ? __( 'You get a message about new accounts if that event is chosen under Notifications. Accounts that you create yourself never wait.', 'alastor' ) : sprintf( /* translators: %s: number. */ _n( '%s account refused.', '%s accounts refused.', d.counts.refused, 'alastor' ), fmt.number( d.counts.refused ) ) }</p>
				</>
			) ) }</Load>
		</Page>
	);
}

export default {
	id: 'approval', group: 'protection', part: 'people', order: 52, label: __( 'New accounts', 'alastor' ), icon: 'users', component: ApprovalScreen,
	keywords: 'approve registration users waiting refuse sign-up',
	pages: [ { to: '/approval/settings', label: __( 'Settings for new accounts', 'alastor' ) } ],
};
