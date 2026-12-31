/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, _n, sprintf } from '@wordpress/i18n';
import { useState } from '@wordpress/element';
import { BarChart, Button, Cell, Code, ConfirmAction, DataTable, Empty, Facts, Filter, KeyValue, Link, Load, Menu, Notice, Page, Search, Section, SettingsForm, Tabs, Tag, Time, Toolbar, api, fmt, go, invalidate, named, toast, useAction, useApi, useRoute } from '../../kit';
import './style.scss';

const refresh = () => invalidate( '/login', '/overview', '/findings' );

const RESULTS = () => ( {
	success: [ 'ok', 'ok', __( 'Signed in', 'alastor' ) ],
	failed: [ 'medium', 'medium', __( 'Failed', 'alastor' ) ],
	blocked: [ 'high', 'high', __( 'Refused', 'alastor' ) ],
} );
const CHANNELS = () => ( { form: __( 'Login page', 'alastor' ), xmlrpc: 'XML-RPC', app: __( 'Application password', 'alastor' ), other: __( 'Another form', 'alastor' ) } );
const Result = ( { value } ) => {
	const [ tone, shape, label ] = RESULTS()[ value ] || [ 'neutral', 'dot', value ];
	return <Tag plain tone={ tone } shape={ shape }>{ label }</Tag>;
};

/** What needs attention on every tab. */
function Hints( { d } ) {
	return (
		<>
			{ d.proxy_hint && (
				<Notice tone="danger" title={ __( 'All visitors seem to share one address', 'alastor' ) } actions={ <Button size="sm" href="#/settings">{ __( 'Open settings', 'alastor' ) }</Button> }>
					{ __( 'This site is behind a proxy that is not listed as trusted, so ALASTOR cannot tell visitors apart. Until you add the address of the proxy to the trusted proxies, only the limit for each account protects the sign-in.', 'alastor' ) }
				</Notice>
			) }
			{ ! d.limit && <Notice tone="warning" title={ __( 'Failed sign-ins are not limited', 'alastor' ) } actions={ <Button size="sm" href="#/login/settings">{ __( 'Open settings', 'alastor' ) }</Button> }>{ __( 'Programs can try passwords without end.', 'alastor' ) }</Notice> }
			{ ! d.me.enabled && (
				<Notice tone="info" title={ __( 'Your account needs only a password', 'alastor' ) } actions={ <Button size="sm" variant="primary" icon="phone" href={ d.setup_url }>{ __( 'Set up two-step login', 'alastor' ) }</Button> }>
					{ __( 'With two-step login, a stolen or guessed password is not enough to get in. You need an authenticator app on your phone.', 'alastor' ) }
				</Notice>
			) }
		</>
	);
}

const LoginFacts = ( { d } ) => (
	<Facts
		lead={ sprintf( /* translators: 1: number, 2: number */ __( 'Last 24 hours: %1$s signed in, %2$s failed.', 'alastor' ), fmt.number( d.day.success ), fmt.number( d.day.failed ) ) }
		more={ d.locked ? undefined : __( 'No address or account is locked now.', 'alastor' ) }
		rows={ d.locked ? [ { id: 'locked', value: fmt.number( d.locked ), title: __( 'Locked now', 'alastor' ), text: __( 'Addresses and accounts with too many failed tries.', 'alastor' ), action: <Button size="sm" href="/login/lockouts">{ __( 'Show the locks', 'alastor' ) }</Button> } ] : [] }
	/>
);

function Log( { d } ) {
	const { query } = useRoute();
	const set = ( v ) => go( v, { replace: true } );
	const filtered = !! ( query.search || query.result?.length || query.channel?.length || query.user_id );
	return (
		<>
			<LoginFacts d={ d } />
			<BarChart title={ __( 'Failed and refused sign-ins per day', 'alastor' ) } height={ 150 } series={ [ { label: __( 'Failed', 'alastor' ) }, { label: __( 'Refused', 'alastor' ) } ] }
				empty={ __( 'No failed sign-ins in the last 30 days, or since ALASTOR started to record them.', 'alastor' ) }
				data={ d.days.map( ( x ) => ( { label: fmt.shortDay( x.time ), tip: fmt.day( x.time ), values: [ x.failed, x.blocked ] } ) ) } />
			<div>
				<Toolbar>
					<Search value={ query.search } onChange={ ( search ) => set( { search } ) } placeholder={ __( 'Name or IP address', 'alastor' ) } />
					<Filter label={ __( 'Result', 'alastor' ) } multiple value={ query.result } onChange={ ( result ) => set( { result } ) } options={ Object.keys( RESULTS() ).map( ( value ) => ( { value, label: RESULTS()[ value ][ 2 ] } ) ) } />
					<Filter label={ __( 'Through', 'alastor' ) } multiple value={ query.channel } onChange={ ( channel ) => set( { channel } ) } options={ Object.entries( CHANNELS() ).map( ( [ value, label ] ) => ( { value, label } ) ) } />
				</Toolbar>
				<DataTable label={ __( 'Sign-ins', 'alastor' ) } path="/login/log" params={ { search: query.search, result: query.result, channel: query.channel, user_id: query.user_id } } syncUrl
					filtered={ filtered } onClearFilters={ () => set( { search: '', result: '', channel: '', user_id: '' } ) }
					empty={ <Empty art="book" title={ __( 'No sign-ins recorded yet', 'alastor' ) }>{ __( 'The log starts with the next sign-in.', 'alastor' ) }</Empty> }
					rowLabel={ ( r ) => r.name || r.ip }
					columns={ [
						{ id: 'result', label: __( 'Result', 'alastor' ), width: 116, render: ( r ) => <Result value={ r.result } /> },
						{ id: 'name', label: __( 'Name', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ <span className="al-login-wrap">{ r.name || '–' }</span> } detail={ r.reason_text } /> },
						{ id: 'ip', label: __( 'IP address', 'alastor' ), priority: 2, mono: true, render: ( r ) => <span className="al-login-wrap">{ r.ip }</span> },
						{ id: 'channel', label: __( 'Through', 'alastor' ), priority: 4, render: ( r ) => CHANNELS()[ r.channel ] || r.channel },
						{ id: 'device', label: __( 'Device', 'alastor' ), priority: 4, render: ( r ) => r.device },
						{ id: 'created_at', label: __( 'Time', 'alastor' ), priority: 2, nowrap: true, render: ( r ) => <Time value={ r.created_at } /> },
					] } />
				<p className="al-dim al-login-note">{ sprintf( /* translators: %d: number of days */ _n( 'Kept for %d day.', 'Kept for %d days.', d.log_days, 'alastor' ), d.log_days ) } { __( 'Unknown names are shortened, because people sometimes type a password there. Repeated refusals get one line a minute. Sign-ins through XML-RPC and application passwords are listed only when they fail.', 'alastor' ) }</p>
			</div>
		</>
	);
}

function Lockouts( { d } ) {
	const state = useApi( '/login/locks', { poll: 30000 } );
	const release = useAction( ( id ) => api.post( `/login/locks/${ id }/release` ) );
	return (
		<>
			<DataTable label={ __( 'Lockouts', 'alastor' ) } rows={ state.data?.items } sort={ { by: 'locked_until', dir: 'desc' } }
				empty={ <Empty title={ __( 'No failed sign-ins in the last 24 hours', 'alastor' ) }>{ __( 'Addresses and accounts with failed attempts appear here.', 'alastor' ) }</Empty> }
				rowLabel={ ( r ) => r.name }
				columns={ [
					{ id: 'name', label: __( 'Address or account', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ <span className={ 'al-login-wrap' + ( r.kind === 'ip' ? ' al-mono' : '' ) }>{ r.name }</span> } detail={ r.kind === 'ip' ? __( 'Address', 'alastor' ) : r.exists ? __( 'Account', 'alastor' ) : __( 'Name without an account', 'alastor' ) } /> },
					{ id: 'locked_until', label: __( 'State', 'alastor' ), sortable: true, render: ( r ) => r.active ? <span className="al-login-pair"><Tag plain tone="high" shape="high">{ __( 'Locked', 'alastor' ) }</Tag><Time value={ r.locked_until } prefix={ __( 'ends', 'alastor' ) } /></span> : <Tag plain>{ __( 'Counting', 'alastor' ) }</Tag> },
					{ id: 'fails', label: __( 'Failures', 'alastor' ), sortable: true, priority: 3, align: 'end', render: ( r ) => fmt.number( r.fails ) },
					{ id: 'blocked', label: __( 'Refused', 'alastor' ), sortable: true, priority: 3, align: 'end', render: ( r ) => fmt.number( r.blocked ) },
					{ id: 'last_at', label: __( 'Last attempt', 'alastor' ), sortable: true, priority: 2, nowrap: true, render: ( r ) => <Time value={ r.last_at } /> },
					{ id: 'do', label: __( 'Action', 'alastor' ), hideLabel: true, align: 'end', render: ( r ) => <Button label={ named( r.active ? __( 'Unlock', 'alastor' ) : __( 'Clear', 'alastor' ), r.name ) } size="sm" icon="unlock" disabled={ release.busy } onClick={ () => release.run( r.id ).then( ( a ) => { toast.ok( a.message ); refresh(); }, toast.error ) }>{ r.active ? __( 'Unlock', 'alastor' ) : __( 'Clear', 'alastor' ) }</Button> },
				] } />
			{ state.error && ! state.data && <Notice tone="danger" title={ state.error.title }>{ state.error.message }</Notice> }
			<Section title={ __( 'If you are locked out', 'alastor' ) } description={ __( 'Your own address is never locked while you are signed in here. If you cannot get in from somewhere else, one of these works:', 'alastor' ) }>
				<ul className="al-bullets al-login-note">
					<li>{ __( 'Open the recovery page and ask for a one-time link by email. Save this address:', 'alastor' ) } <Link to={ d.recovery_url }><span className="al-login-wrap">{ d.recovery_url }</span></Link></li>
					<li>{ __( 'On the command line:', 'alastor' ) } <Code>wp alastor unlock</Code></li>
					<li>{ __( 'Lost phone and codes: another administrator resets it under Accounts, or on the command line:', 'alastor' ) } <Code>wp alastor 2fa-reset name</Code></li>
					<li>{ __( 'As a last resort, add this line to wp-config.php. It stops all of ALASTOR, two-step login included:', 'alastor' ) } <Code>{ "define( 'ALASTOR_DISABLE', true );" }</Code></li>
				</ul>
			</Section>
		</>
	);
}

const TwoStep = ( { s } ) => {
	if ( s.method === 'email' ) {
		return <Tag plain tone="low" shape="low">{ __( 'On, by email', 'alastor' ) }</Tag>;
	}
	if ( s.enabled ) {
		return s.readable ? <Tag plain tone="ok" shape="ok">{ __( 'On', 'alastor' ) }</Tag> : <Tag plain tone="high" shape="high">{ __( 'Must be set up again', 'alastor' ) }</Tag>;
	}
	return <Tag plain tone={ s.required ? 'high' : 'medium' } shape={ s.required ? 'high' : 'medium' }>{ s.required ? __( 'Required, not set up', 'alastor' ) : __( 'Off', 'alastor' ) }</Tag>;
};

function Accounts( { d } ) {
	const state = useApi( '/login/accounts' );
	const [ ask, setAsk ] = useState( null );
	const menu = ( r ) => [
		{ label: __( 'Open profile', 'alastor' ), icon: 'user', href: r.edit_url },
		{ label: __( 'Show sign-ins', 'alastor' ), icon: 'login', onSelect: () => go( '/login', { query: { user_id: r.id } } ) },
		'-',
		{ label: __( 'Sign out everywhere', 'alastor' ), icon: 'stop', disabled: ! r.sessions, onSelect: () => setAsk( { path: '/login/sessions/end', args: { user_id: r.id, session: '' }, title: __( 'Sign this user out?', 'alastor' ), label: __( 'Sign out', 'alastor' ) } ) },
		{ label: __( 'Forget devices', 'alastor' ), icon: 'phone', disabled: ! r.devices, onSelect: () => setAsk( { path: `/login/accounts/${ r.id }/devices`, title: __( 'Forget the known devices?', 'alastor' ), label: __( 'Forget devices', 'alastor' ) } ) },
		{ label: __( 'Reset two-step login', 'alastor' ), icon: 'undo', danger: true, disabled: ! r.two_step.enabled, onSelect: () => setAsk( { path: `/login/accounts/${ r.id }/reset`, title: __( 'Reset two-step login?', 'alastor' ), label: __( 'Reset', 'alastor' ), danger: true } ) },
	];
	return (
		<>
			<p className="al-dim al-login-note">{ __( 'Everybody who can write on this site. Check that you know each administrator, and remove accounts nobody uses.', 'alastor' ) }</p>
			<Load state={ state }>{ ( data ) => (
				<DataTable label={ __( 'Accounts', 'alastor' ) } rows={ data.items } rowLabel={ ( r ) => r.user }
					columns={ [
						{ id: 'user', label: __( 'User', 'alastor' ), sortable: true, firstDir: 'asc', lines: 2, render: ( r ) => <Cell title={ <span className="al-login-wrap">{ r.user }{ r.me ? ' ' + __( '(you)', 'alastor' ) : '' }</span> } detail={ r.role } /> },
						{ id: 'two_step', label: __( 'Two-step login', 'alastor' ), sortable: true, sortValue: ( r ) => ( r.two_step.enabled ? 1 : 0 ), render: ( r ) => <span className="al-login-pair"><TwoStep s={ r.two_step } />{ r.two_step.enabled && <span className="al-dim">{ sprintf( /* translators: %d: number */ _n( '%d recovery code', '%d recovery codes', r.two_step.codes_left, 'alastor' ), r.two_step.codes_left ) }</span> }{ !! r.two_step.due && <Time value={ r.two_step.due } prefix={ __( 'due', 'alastor' ) } /> }{ r.known_pass && <Tag plain tone="high" shape="high">{ __( 'Password known from a breach', 'alastor' ) }</Tag> }</span> },
						{ id: 'last', label: __( 'Last sign-in', 'alastor' ), sortable: true, priority: 3, nowrap: true, render: ( r ) => r.last ? <Time value={ r.last } /> : <span className="al-dim">{ __( 'Not recorded', 'alastor' ) }</span> },
						{ id: 'sessions', label: __( 'Sessions', 'alastor' ), sortable: true, priority: 3, align: 'end' , render: ( r ) => fmt.number( r.sessions ) },
						{ id: 'app', label: __( 'Application passwords', 'alastor' ), sortable: true, priority: 4, align: 'end', render: ( r ) => fmt.number( r.app ) },
						{ id: 'devices', label: __( 'Devices', 'alastor' ), sortable: true, priority: 4, align: 'end', render: ( r ) => r.trusted ? sprintf( /* translators: 1: devices, 2: trusted devices */ __( '%1$d, %2$d trusted', 'alastor' ), r.devices, r.trusted ) : fmt.number( r.devices ) },
						{ id: 'do', label: __( 'Actions', 'alastor' ), hideLabel: true, align: 'end', render: ( r ) => <Menu label={ sprintf( /* translators: %s: user name */ __( 'Actions for %s', 'alastor' ), r.user ) } align="end" items={ menu( r ) } /> },
					] } />
			) }</Load>
			{ d.me.enabled && <Section title={ __( 'Your two-step login', 'alastor' ) } actions={ <Button href={ d.setup_url } icon="phone">{ __( 'Recovery codes and turning off', 'alastor' ) }</Button> }>
				<KeyValue items={ [ { label: __( 'On since', 'alastor' ), value: <Time value={ d.me.since } exact /> }, { label: __( 'Code comes from', 'alastor' ), value: d.me.method === 'email' ? __( 'Email. An app or a passkey is safer.', 'alastor' ) : __( 'Authenticator app', 'alastor' ) }, { label: __( 'Unused recovery codes', 'alastor' ), value: fmt.number( d.me.codes_left ) } ] } />
			</Section> }
			{ ask && <ConfirmAction key={ ask.path } { ...ask } open onClose={ () => setAsk( null ) } onDone={ () => { setAsk( null ); refresh(); } } /> }
		</>
	);
}

function Sessions() {
	const state = useApi( '/login/sessions' );
	return (
		<Load state={ state }>{ ( data ) => ! data.supported ? (
			<Notice tone="info" title={ __( 'Sessions cannot be listed', 'alastor' ) }>{ __( 'Another plugin keeps the sessions of this site in its own place. You can still sign a user out everywhere under Accounts.', 'alastor' ) }</Notice>
		) : (
			<div>
				<Toolbar actions={ <ConfirmAction path="/login/sessions/end-all" label={ __( 'Sign everybody out', 'alastor' ) } title={ __( 'Sign everybody out?', 'alastor' ) } icon="stop" danger onDone={ refresh } disabled={ data.items.length < 2 } /> }>
					<span className="al-dim">{ sprintf( /* translators: %d: number */ _n( '%d open session', '%d open sessions', data.items.length, 'alastor' ), data.items.length ) }</span>
				</Toolbar>
				<DataTable label={ __( 'Sessions', 'alastor' ) } rows={ data.items } rowLabel={ ( r ) => r.user } sort={ { by: 'login', dir: 'desc' } }
					columns={ [
						{ id: 'user', label: __( 'User', 'alastor' ), sortable: true, firstDir: 'asc', lines: 2, render: ( r ) => <Cell title={ <span className="al-login-wrap">{ r.user }{ r.current ? ' ' + __( '(this session)', 'alastor' ) : '' }</span> } detail={ r.role } /> },
						{ id: 'device', label: __( 'Device', 'alastor' ), sortable: true, priority: 2, render: ( r ) => r.device },
						{ id: 'ip', label: __( 'IP address', 'alastor' ), sortable: true, priority: 3, mono: true, render: ( r ) => r.ip || '–' },
						{ id: 'login', label: __( 'Signed in', 'alastor' ), sortable: true, priority: 2, nowrap: true, render: ( r ) => <Time value={ r.login } /> },
						{ id: 'expires', label: __( 'Ends', 'alastor' ), sortable: true, priority: 4, nowrap: true, render: ( r ) => <Time value={ r.expires } /> },
						{ id: 'do', label: __( 'Action', 'alastor' ), hideLabel: true, align: 'end', render: ( r ) => <ConfirmAction path="/login/sessions/end" args={ { user_id: r.user_id, session: r.id } } size="sm" label={ __( 'End', 'alastor' ) } about={ `${ r.user }, ${ r.device }` } title={ __( 'End this session?', 'alastor' ) } confirmLabel={ __( 'End session', 'alastor' ) } onDone={ refresh } /> },
					] } />
			</div>
		) }</Load>
	);
}

function AppPasswords() {
	const state = useApi( '/login/app-passwords' );
	return (
		<>
			<p className="al-dim al-login-note">{ __( 'Application passwords let programs reach this site without the second step. Remove the ones nobody needs. Who may use them is set under Settings.', 'alastor' ) }</p>
			<Load state={ state } isEmpty={ ( x ) => ! x.items.length } empty={ <Empty title={ __( 'No application passwords', 'alastor' ) }>{ __( 'Users create them in their profile.', 'alastor' ) }</Empty> }>{ ( data ) => (
				<DataTable label={ __( 'Application passwords', 'alastor' ) } rows={ data.items } rowLabel={ ( r ) => r.name } sort={ { by: 'created', dir: 'desc' } }
					columns={ [
						{ id: 'name', label: __( 'Name', 'alastor' ), sortable: true, firstDir: 'asc', lines: 2, render: ( r ) => <Cell title={ <span className="al-login-wrap">{ r.name }</span> } detail={ `${ r.user }, ${ r.role }` } /> },
						{ id: 'usable', label: __( 'State', 'alastor' ), sortable: true, priority: 2, render: ( r ) => r.usable ? <Tag plain tone="ok" shape="ok">{ __( 'Works', 'alastor' ) }</Tag> : <Tag plain>{ __( 'Refused by the settings', 'alastor' ) }</Tag> },
						{ id: 'last', label: __( 'Last used', 'alastor' ), sortable: true, priority: 3, nowrap: true, render: ( r ) => r.last ? <Time value={ r.last } /> : <span className="al-dim">{ __( 'Never', 'alastor' ) }</span> },
						{ id: 'ip', label: __( 'From', 'alastor' ), priority: 4, mono: true, render: ( r ) => r.ip || '–' },
						{ id: 'created', label: __( 'Created', 'alastor' ), sortable: true, priority: 4, nowrap: true, render: ( r ) => <Time value={ r.created } /> },
						{ id: 'do', label: __( 'Action', 'alastor' ), hideLabel: true, align: 'end', render: ( r ) => <ConfirmAction path="/login/app-passwords/revoke" args={ { user_id: r.user_id, uuid: r.id } } size="sm" danger label={ __( 'Remove', 'alastor' ) } about={ `${ r.name }, ${ r.user }` } title={ __( 'Remove this application password?', 'alastor' ) } onDone={ refresh } /> },
					] } />
			) }</Load>
		</>
	);
}

function fields( d ) {
	const g = {
		limits: __( 'Failed sign-ins', 'alastor' ), two: __( 'Two-step login', 'alastor' ), sess: __( 'Sessions', 'alastor' ), pass: __( 'Passwords', 'alastor' ),
		prog: __( 'Programs', 'alastor' ), addr: __( 'Login address', 'alastor' ), cap: 'CAPTCHA', log: __( 'Log', 'alastor' ),
	};
	const days = __( 'days', 'alastor' );
	const mins = __( 'minutes', 'alastor' );
	const roles = ( list ) => d.roles.filter( ( o ) => list.includes( o.value ) ).map( ( o ) => o.label ).join( ', ' );
	const kept = ( v ) => ( v.captcha_secret === true || v.captcha_secret?.set || typeof v.captcha_secret === 'string' && v.captcha_secret );
	return [
		{ id: 'limit', groupNow: ( v ) => ( v.limit ? sprintf( /* translators: 1: number of failures, 2: minutes */ _n( 'An address is locked after %1$s failures, for %2$s minute.', 'An address is locked after %1$s failures, for %2$s minutes.', Number( v.lock ), 'alastor' ), v.ip_fails, v.lock ) : __( 'No limit.', 'alastor' ) ), group: g.limits, type: 'switch', label: __( 'Limit failed sign-ins', 'alastor' ), help: __( 'Covers the login page, other login forms and XML-RPC.', 'alastor' ), warning: ( v ) => ( v.limit ? '' : __( 'Programs can then try passwords without end.', 'alastor' ) ) },
		{ id: 'ip_fails', group: g.limits, type: 'number', label: __( 'Lock an address after', 'alastor' ), unit: __( 'failures', 'alastor' ), min: 3, max: 100, width: 170, when: ( v ) => v.limit },
		{ id: 'user_fails', group: g.limits, type: 'number', label: __( 'Lock an account after', 'alastor' ), unit: __( 'failures', 'alastor' ), min: 5, max: 500, width: 170, when: ( v ) => v.limit, help: __( 'Counts failures from all addresses together. The owner can still sign in from a known device or address.', 'alastor' ) },
		{ id: 'window', group: g.limits, type: 'number', label: __( 'Failures count for', 'alastor' ), unit: mins, min: 1, max: 1440, width: 170, when: ( v ) => v.limit },
		{ id: 'lock', group: g.limits, type: 'number', label: __( 'A lockout lasts', 'alastor' ), unit: mins, min: 1, max: 1440, width: 170, when: ( v ) => v.limit, help: __( 'Each further lockout within a week lasts twice as long, up to one day.', 'alastor' ) },
		{ id: 'delay', group: g.limits, type: 'switch', label: __( 'Wait longer after each failure', 'alastor' ), help: __( 'From the third failure on: 1, 2, 4 and up to 60 seconds before the next attempt counts.', 'alastor' ), when: ( v ) => v.limit },
		{ id: 'allow_ips', group: g.limits, type: 'list', mono: true, label: __( 'Addresses that are never locked', 'alastor' ), placeholder: '203.0.113.7', help: __( 'Address or range, for example of your office. Passwords are still needed.', 'alastor' ), when: ( v ) => v.limit },
		{ id: 'generic', group: g.limits, type: 'switch', label: __( 'Do not tell whether an account exists', 'alastor' ), help: __( 'A wrong name and a wrong password get the same answer.', 'alastor' ) },

		{ id: 'require_roles', groupNow: ( v ) => [ v.require_roles?.length ? sprintf( /* translators: %s: roles */ __( 'Required for: %s.', 'alastor' ), roles( v.require_roles ) ) : __( 'Everybody decides for their own account.', 'alastor' ), v.email_step && v.email_step !== 'off' && __( 'A code by email is possible.', 'alastor' ) ].filter( Boolean ).join( ' ' ), group: g.two, type: 'checks', label: __( 'Required for', 'alastor' ), options: d.roles, help: __( 'Everybody else can turn it on in their profile.', 'alastor' ) },
		{ id: 'grace_days', group: g.two, type: 'number', label: __( 'Time to set it up', 'alastor' ), unit: days, min: 0, max: 90, width: 150, when: ( v ) => v.require_roles?.length > 0, help: __( 'It starts when a user is first seen after you save. After that, the setup opens at sign-in and nothing else is available until it is done.', 'alastor' ) },
		{ id: 'trust_days', group: g.two, type: 'number', label: __( 'A device can be trusted for', 'alastor' ), unit: days, min: 0, max: 90, width: 150, help: __( 'Users can tick a box to skip the code on their own device. 0 turns this off.', 'alastor' ) },

		{ id: 'email_step', group: g.two, type: 'radio', label: __( 'Code by email, for people without an app', 'alastor' ), options: [
			{ value: 'off', label: __( 'Off', 'alastor' ) },
			{ value: 'others', label: __( 'For everybody except administrators', 'alastor' ) },
			{ value: 'all', label: __( 'For everybody', 'alastor' ) },
		], help: __( 'Weaker than an app or a passkey: anyone who can open the mailbox can read the code and also reset the password. It is better than a password alone. People switch it on themselves, with a code that has to arrive first, and get recovery codes. This site must be able to send email. People who use it already keep it when you turn this off; you can reset them under Accounts.', 'alastor' ),
			warning: ( v ) => ( v.email_step === 'all' ? __( 'For administrators an app or a passkey is much safer.', 'alastor' ) : '' ) },

		{ id: 'idle_minutes', groupNow: ( v ) => [ v.idle_minutes > 0 && sprintf( /* translators: %s: number */ __( 'Ends after %s minutes without activity.', 'alastor' ), v.idle_minutes ), v.max_hours > 0 && sprintf( /* translators: %s: number */ _n( 'Ends after %s hour at the latest.', 'Ends after %s hours at the latest.', Number( v.max_hours ), 'alastor' ), v.max_hours ) ].filter( Boolean ).join( ' ' ) || __( 'The times of WordPress.', 'alastor' ), group: g.sess, type: 'number', label: __( 'Sign out after no activity for', 'alastor' ), unit: mins, min: 0, max: 43200, width: 170, help: __( '0 turns this off. Otherwise at least 5.', 'alastor' ), validate: ( v ) => ( Number( v ) > 0 && Number( v ) < 5 ? __( 'Enter 0, or at least 5.', 'alastor' ) : '' ) },
		{ id: 'max_hours', group: g.sess, type: 'number', label: __( 'Longest session', 'alastor' ), unit: __( 'hours', 'alastor' ), min: 0, max: 8760, width: 170, help: __( '0 keeps the WordPress times: 2 days, or 14 days with "Remember me".', 'alastor' ) },

		{ id: 'pw_roles', groupNow: ( v ) => [ v.pw_roles?.length ? sprintf( /* translators: 1: number, 2: roles */ __( 'At least %1$s characters for: %2$s.', 'alastor' ), v.pw_length, roles( v.pw_roles ) ) : __( 'No rules.', 'alastor' ), v.breach && __( 'Compared with known data breaches.', 'alastor' ) ].filter( Boolean ).join( ' ' ), group: g.pass, type: 'checks', label: __( 'Rules for new passwords of', 'alastor' ), options: d.roles, help: __( 'Applies when a password is set or changed, not to existing ones. It must have the length below and must not hold the user name, email name or site address.', 'alastor' ) },
		{ id: 'pw_length', group: g.pass, type: 'number', label: __( 'Shortest password', 'alastor' ), unit: __( 'characters', 'alastor' ), min: 8, max: 64, width: 180, when: ( v ) => v.pw_roles?.length > 0 },
		{ id: 'breach', group: g.pass, type: 'switch', label: __( 'Check passwords against known data breaches', 'alastor' ), help: __( 'Sends the first 5 characters of the password\'s hash to api.pwnedpasswords.com, never the password. New passwords that are known are refused. At sign-in the user only gets a warning. Password check by Have I Been Pwned.', 'alastor' ) },

		{ id: 'xmlrpc', groupNow: ( v ) => sprintf( /* translators: 1: such as "No sign-in", 2: such as "For everybody" */ __( 'XML-RPC: %1$s. Application passwords: %2$s.', 'alastor' ), { allow: __( 'Allow sign-in', 'alastor' ), app_only: __( 'Application passwords only', 'alastor' ), off: __( 'No sign-in', 'alastor' ) }[ v.xmlrpc ], { all: __( 'For everybody', 'alastor' ), roles: __( 'For some roles', 'alastor' ), none: __( 'For nobody', 'alastor' ) }[ v.app_passwords ] ), group: g.prog, type: 'radio', label: 'XML-RPC', options: [
			{ value: 'allow', label: __( 'Allow sign-in', 'alastor' ), help: __( 'With the limits above. Accounts with two-step login need an application password.', 'alastor' ) },
			{ value: 'app_only', label: __( 'Application passwords only', 'alastor' ) },
			{ value: 'off', label: __( 'No sign-in', 'alastor' ), help: __( 'The WordPress mobile app and some services, such as Jetpack, may stop working.', 'alastor' ) },
		] },
		{ id: 'app_passwords', group: g.prog, type: 'radio', label: __( 'Application passwords', 'alastor' ), options: [
			{ value: 'all', label: __( 'For everybody', 'alastor' ) },
			{ value: 'roles', label: __( 'For some roles', 'alastor' ) },
			{ value: 'none', label: __( 'For nobody', 'alastor' ), help: __( 'Programs that use one are refused. The passwords are kept.', 'alastor' ) },
		] },
		{ id: 'app_roles', group: g.prog, type: 'checks', label: __( 'Allowed roles', 'alastor' ), options: d.roles, when: ( v ) => v.app_passwords === 'roles' },

		{ id: 'slug', groupNow: ( v ) => ( v.slug ? `/${ v.slug }` : __( 'The usual address.', 'alastor' ) ), group: g.addr, type: 'text', mono: true, label: __( 'Own login address', 'alastor' ), placeholder: 'my-door', optional: true, disabled: ! d.permalinks,
			help: d.permalinks ? __( 'The word after your site address. wp-login.php and wp-admin then answer "not found" to people who are not signed in. This keeps simple bots away; it does not replace the limits. Leave it empty for the usual address.', 'alastor' ) : __( 'Not available here: it needs readable links (Settings, Permalinks) and a single site.', 'alastor' ),
			warning: ( v ) => ( v.slug ? sprintf( /* translators: %s: address */ __( 'Save the new address before you sign out. If you forget it, the recovery page still opens: %s', 'alastor' ), d.recovery_url.replace( /\/[^/]*\/?\?/, '/wp-login.php?' ) ) : '' ) },

		{ id: 'captcha', groupNow: ( v ) => ( v.captcha === 'off' ? __( 'Off.', 'alastor' ) : ! v.captcha_key || ! kept( v ) ? __( 'On, but a key is missing.', 'alastor' ) : __( 'On.', 'alastor' ) ), group: g.cap, type: 'radio', label: __( 'On the login page', 'alastor' ), options: [
			{ value: 'off', label: __( 'Off', 'alastor' ) },
			{ value: 'turnstile', label: 'Cloudflare Turnstile' },
			{ value: 'hcaptcha', label: 'hCaptcha' },
		], help: __( 'Needs your own keys from that company. The browser of everybody who opens the login page then contacts it, so name it in your privacy policy.', 'alastor' ) },
		{ id: 'captcha_key', group: g.cap, type: 'text', mono: true, label: __( 'Site key', 'alastor' ), when: ( v ) => v.captcha !== 'off', validate: ( v, all ) => ( all.captcha !== 'off' && ! v ? __( 'Enter the site key.', 'alastor' ) : '' ) },
		{ id: 'captcha_secret', group: g.cap, type: 'secret', label: __( 'Secret key', 'alastor' ), when: ( v ) => v.captcha !== 'off', help: __( 'Without it the CAPTCHA stays off. If the company cannot be reached or refuses the keys, sign-in goes on with the limits, and the activity log shows it.', 'alastor' ) },

		{ id: 'log_days', groupNow: ( v ) => sprintf( /* translators: %s: number */ _n( 'Kept for %s day.', 'Kept for %s days.', Number( v.log_days ), 'alastor' ), v.log_days ), group: g.log, type: 'number', label: __( 'Keep the sign-in log for', 'alastor' ), unit: days, min: 1, max: 365, width: 150 },
	];
}

function LoginScreen() {
	const { parts } = useRoute();
	const sum = useApi( '/login/summary' );
	const tab = [ 'lockouts', 'accounts', 'sessions', 'programs', 'settings' ].includes( parts[ 0 ] ) ? parts[ 0 ] : 'log';
	return (
		<Page title={ __( 'Login security', 'alastor' ) } intro={ __( 'Who signs in, who tries to, and what an account needs to get in.', 'alastor' ) } tabs={ <Tabs label={ __( 'Login security', 'alastor' ) } value={ tab } items={ [
			{ id: 'log', label: __( 'Sign-ins', 'alastor' ), to: '/login' },
			{ id: 'lockouts', label: __( 'Lockouts', 'alastor' ), to: '/login/lockouts', count: sum.data?.locked || undefined },
			{ id: 'accounts', label: __( 'Accounts', 'alastor' ), to: '/login/accounts' },
			{ id: 'sessions', label: __( 'Sessions', 'alastor' ), to: '/login/sessions' },
			{ id: 'programs', label: __( 'Application passwords', 'alastor' ), to: '/login/programs' },
			{ id: 'settings', label: __( 'Settings', 'alastor' ), to: '/login/settings' },
		] } /> }>
			<Load state={ sum }>{ ( d ) => (
				<div className="al-stack al-stack--loose">
					<Hints d={ d } />
					{ tab === 'log' && <Log d={ d } /> }
					{ tab === 'lockouts' && <Lockouts d={ d } /> }
					{ tab === 'accounts' && <Accounts d={ d } /> }
					{ tab === 'sessions' && <Sessions /> }
					{ tab === 'programs' && <AppPasswords /> }
					{ tab === 'settings' && <SettingsForm module="login" fields={ fields( d ) } onSaved={ refresh } /> }
				</div>
			) }</Load>
		</Page>
	);
}

export default {
	id: 'login', group: 'protection', order: 50, label: __( 'Login security', 'alastor' ), icon: 'login', component: LoginScreen,
	keywords: 'sign-in password two-step 2fa totp email code lockout session brute force recovery codes captcha xml-rpc application passwords',
	pages: [
		{ to: '/login/lockouts', label: __( 'Login lockouts', 'alastor' ) },
		{ to: '/login/accounts', label: __( 'Accounts and two-step login', 'alastor' ) },
		{ to: '/login/sessions', label: __( 'Open sessions', 'alastor' ) },
		{ to: '/login/settings', label: __( 'Login settings', 'alastor' ) },
	],
};
