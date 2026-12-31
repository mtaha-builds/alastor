/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Cell, Checkbox, ConfirmAction, DataTable, Dialog, Empty, ErrorState, Field, Input, KeyValue, Link, Load, Notice, Page, Search, Section, Select, SettingsForm, Status, Tabs, Time, Toolbar, api, fmt, go, invalidate, named, toast, useAction, useApi, useRoute } from '../../kit';
import './style.scss';

const reload = () => invalidate( '/edge', '/overview' );

function About() {
	return (
		<Notice title={ __( 'Cloudflare is a separate company', 'alastor' ) }>
			<p>{ __( 'ALASTOR runs on your web server. It is not a network and cannot stop a flood of traffic before it reaches the server. A service in front of the site can. ALASTOR works with your own Cloudflare account for that, and is not connected with Cloudflare in any other way.', 'alastor' ) }</p>
			<p>{ __( 'Your visitors\' traffic then runs through Cloudflare, under your own agreement with that company. Read its terms and mention it in the privacy policy of your site.', 'alastor' ) } <Link to="https://www.cloudflare.com/terms/">{ __( 'Terms', 'alastor' ) }</Link>{ ' · ' }<Link to="https://www.cloudflare.com/privacypolicy/">{ __( 'Privacy policy', 'alastor' ) }</Link></p>
		</Notice>
	);
}

function Connect( { host } ) {
	const [ token, setToken ] = useState( '' );
	const connect = useAction( () => api.post( '/edge/connect', { token: token.trim() } ) );
	const submit = ( e ) => {
		e.preventDefault();
		connect.run().then( () => {
			setToken( '' );
			toast.ok( __( 'Connected', 'alastor' ) );
			reload();
		}, () => {} );
	};
	return (
		<>
			<Section title={ __( 'Before you connect', 'alastor' ) }>
				<ol className="al-edge-steps">
					<li>{ sprintf( /* translators: %s: host name. */ __( 'Create a Cloudflare account and add %s to it. There is a free plan. It includes protection against traffic floods, as Cloudflare states (read on 28 December 2026).', 'alastor' ), host ) } <Link to="https://www.cloudflare.com/plans/">{ __( 'Compare the plans', 'alastor' ) }</Link>{ ' · ' }<Link to="https://developers.cloudflare.com/fundamentals/manage-domains/add-site/">{ __( 'How to add a website', 'alastor' ) }</Link></li>
					<li>{ __( 'Create an API token with "Create Custom Token". Give it these three permissions and no others:', 'alastor' ) }
						<ul className="al-bullets"><li>Zone · Zone · Read</li><li>Zone · Zone Settings · Edit</li><li>Zone · Firewall Services · Edit</li></ul>
						{ sprintf( /* translators: %s: host name. */ __( 'Under "Zone Resources", choose only the website for %s.', 'alastor' ), host ) } <Link to="https://dash.cloudflare.com/profile/api-tokens">{ __( 'Open the token page', 'alastor' ) }</Link>{ ' · ' }<Link to="https://developers.cloudflare.com/fundamentals/api/get-started/create-token/">{ __( 'Read the instructions', 'alastor' ) }</Link></li>
					<li>{ __( 'Paste the token here. ALASTOR checks it with read requests only and stores it encrypted.', 'alastor' ) }</li>
				</ol>
			</Section>
			<Section title={ __( 'Connect', 'alastor' ) }>
				<form className="al-stack al-edge-form" onSubmit={ submit }>
					<Field label={ __( 'API token', 'alastor' ) } required error={ connect.error?.fields?.token } help={ __( 'Never use the Global API Key. It opens your whole account.', 'alastor' ) }>
						<Input type="password" autoComplete="off" value={ token } onChange={ setToken } />
					</Field>
					{ connect.error && ! connect.error.fields?.token && <ErrorState error={ connect.error } compact /> }
					<div className="al-row"><Button type="submit" variant="primary" busy={ connect.busy } disabled={ ! token.trim() }>{ __( 'Check and connect', 'alastor' ) }</Button></div>
				</form>
			</Section>
		</>
	);
}

const Unread = () => <Status value="unknown">{ __( 'Could not be read', 'alastor' ) }</Status>;
const onOff = ( v ) => <Status value={ v === 'on' ? 'on' : 'off' } />;

function protections( v, attack ) {
	const ssl = { off: __( 'Off: visitors use an open connection', 'alastor' ), flexible: __( 'Flexible: open between Cloudflare and your server', 'alastor' ), full: __( 'Full: the certificate of your server is not checked', 'alastor' ), strict: __( 'Full (strict): encrypted and checked', 'alastor' ) };
	const show = ( value, node ) => ( value === null || value === undefined ? <Unread /> : node );
	return [
		{ label: __( 'Under attack mode', 'alastor' ), value: show( v.security_level, v.security_level === 'under_attack' ? <Status value="on">{ attack?.until ? sprintf( /* translators: %s: date and time. */ __( 'On until %s', 'alastor' ), fmt.datetime( attack.until ) ) : __( 'On, no end time', 'alastor' ) }</Status> : <Status value="off" /> ), help: __( 'A check page before the site opens. Only for the time of an attack.', 'alastor' ) },
		{ label: __( 'Encryption', 'alastor' ), value: show( v.ssl, <Status value={ v.ssl === 'strict' ? 'ok' : 'attention' }>{ ssl[ v.ssl ] || v.ssl }</Status> ), help: v.ssl && v.ssl !== 'strict' ? __( 'Full (strict) is safest. It needs a valid certificate on your server. Change it at Cloudflare.', 'alastor' ) : undefined },
		{ label: __( 'Always use HTTPS', 'alastor' ), value: show( v.always_use_https, onOff( v.always_use_https ) ) },
		{ label: __( 'Oldest TLS version', 'alastor' ), value: show( v.min_tls_version, <Status value={ [ '1.0', '1.1' ].includes( v.min_tls_version ) ? 'attention' : 'ok' }>{ v.min_tls_version }</Status> ), help: [ '1.0', '1.1' ].includes( v.min_tls_version ) ? __( 'Versions 1.0 and 1.1 are outdated. Choose 1.2 at Cloudflare.', 'alastor' ) : undefined },
		{ label: __( 'Browser integrity check', 'alastor' ), value: show( v.browser_check, onOff( v.browser_check ) ), help: __( 'Stops requests with headers that spam programs often use.', 'alastor' ) },
		{ label: __( 'Development mode', 'alastor' ), value: show( v.development_mode, <Status value={ v.development_mode === 'on' ? 'attention' : 'off' }>{ v.development_mode === 'on' ? __( 'On: the cache is bypassed', 'alastor' ) : undefined }</Status> ) },
	];
}

function Attack( { on } ) {
	const [ hours, setHours ] = useState( 6 );
	return on ? (
		<ConfirmAction path="/edge/attack" args={ { on: false, hours: 0 } } label={ __( 'Turn off under attack mode', 'alastor' ) } title={ __( 'Turn off under attack mode?', 'alastor' ) } confirmLabel={ __( 'Turn off', 'alastor' ) } onDone={ reload } onError={ reload } />
	) : (
		<div className="al-row">
			<Select label={ __( 'How long', 'alastor' ) } value={ hours } onChange={ setHours } width={ 190 } options={ [ { value: 1, label: __( 'For 1 hour', 'alastor' ) }, { value: 6, label: __( 'For 6 hours', 'alastor' ) }, { value: 24, label: __( 'For 24 hours', 'alastor' ) }, { value: 72, label: __( 'For 3 days', 'alastor' ) }, { value: 0, label: __( 'Until I turn it off', 'alastor' ) } ] } />
			<ConfirmAction path="/edge/attack" args={ { on: true, hours } } icon="shield" label={ __( 'Turn on under attack mode', 'alastor' ) } title={ __( 'Turn on under attack mode?', 'alastor' ) } confirmLabel={ __( 'Turn on', 'alastor' ) } onDone={ reload } onError={ reload } />
		</div>
	);
}

function Disconnect( { blocks } ) {
	const [ rules, setRules ] = useState( true );
	return (
		<Section title={ __( 'Disconnect', 'alastor' ) } description={ __( 'Do this before you delete ALASTOR, so that no rule is left behind at Cloudflare.', 'alastor' ) }>
			<div className="al-stack">
				{ blocks > 0 && <Checkbox checked={ rules } onChange={ setRules } label={ __( 'Also remove the blocks that ALASTOR made at Cloudflare', 'alastor' ) } /> }
				<div className="al-row"><ConfirmAction danger path="/edge/disconnect" args={ { rules } } label={ __( 'Disconnect', 'alastor' ) } title={ __( 'Disconnect Cloudflare?', 'alastor' ) } onDone={ reload } /></div>
			</div>
		</Section>
	);
}

function ZoneStatus( { d } ) {
	const read = useAction( () => api.post( '/edge/refresh' ) );
	const s = d.state;
	return (
		<>
			{ s.error && <Notice tone="danger" title={ sprintf( /* translators: %s: date and time. */ __( 'Cloudflare could not be read on %s', 'alastor' ), fmt.datetime( s.error.at ) ) }><p>{ s.error.text } { __( 'What you see below is older.', 'alastor' ) }</p></Notice> }
			{ s.paused && <Notice tone="warning" title={ __( 'Cloudflare is paused for this website', 'alastor' ) }><p>{ __( 'None of the protections below work until you resume it in the Cloudflare dashboard.', 'alastor' ) }</p></Notice> }
			{ s.status && s.status !== 'active' && <Notice tone="warning" title={ __( 'The website is not active at Cloudflare yet', 'alastor' ) }><p>{ __( 'Finish the setup in the Cloudflare dashboard. Usually the name servers of the domain still have to be changed.', 'alastor' ) }</p></Notice> }
			{ s.proxied === false && <Notice tone="warning" title={ __( 'Visitors do not go through Cloudflare', 'alastor' ) }><p>{ __( 'The address of this site leads straight to your server. Turn on the proxy (orange cloud) for its DNS record at Cloudflare. Until then the protections and blocks have no effect.', 'alastor' ) }</p></Notice> }
			{ s.zones > 1 && <Notice tone="warning"><p>{ sprintf( /* translators: %d: number of websites. */ __( 'This token can reach %d websites. A token for this one alone is safer.', 'alastor' ), s.zones ) }</p></Notice> }
			<Section title={ s.zone_name } description={ <>{ s.plan && sprintf( /* translators: %s: name of a plan. */ __( 'Plan at Cloudflare: %s.', 'alastor' ), s.plan ) } { s.checked_at && <Time value={ s.checked_at } prefix={ __( 'Read', 'alastor' ) } /> }</> } actions={ <Button icon="refresh" busy={ read.busy } onClick={ () => read.run().then( reload, ( e ) => {
				toast.error( e );
				reload();
			} ) }>{ __( 'Read again', 'alastor' ) }</Button> }>
				<KeyValue items={ [
					{ label: __( 'Visitors go through Cloudflare', 'alastor' ), value: { true: <Status key="y" value="ok">{ __( 'Yes', 'alastor' ) }</Status>, false: <Status key="n" value="problem">{ __( 'No', 'alastor' ) }</Status> }[ String( s.proxied ) ] || <Status value="unknown">{ __( 'Unknown: this site has no public address', 'alastor' ) }</Status> },
					...protections( s.values || {}, s.attack ),
				] } />
			</Section>
			<Section title={ __( 'During an attack', 'alastor' ) } description={ __( 'Under attack mode shows every visitor a short check page. Use it when a flood of requests makes the site slow or unreachable.', 'alastor' ) }>
				<Attack on={ s.values?.security_level === 'under_attack' } />
			</Section>
			<Disconnect blocks={ d.blocks } />
		</>
	);
}

function AddBlock( { open, onClose } ) {
	const [ v, setV ] = useState( { ip: '', days: 7, note: '' } );
	const add = useAction( () => api.post( '/edge/blocks', v ) );
	const set = ( k ) => ( x ) => setV( { ...v, [ k ]: x } );
	return (
		<Dialog open={ open } onClose={ onClose } size="sm" title={ __( 'Block an address at Cloudflare', 'alastor' ) } onSubmit={ () => add.run().then( ( r ) => {
			toast.ok( r.message );
			setV( { ip: '', days: 7, note: '' } );
			onClose();
			reload();
		}, () => {} ) } footer={ <><Button onClick={ onClose }>{ __( 'Cancel', 'alastor' ) }</Button><Button type="submit" variant="primary" busy={ add.busy } disabled={ ! v.ip.trim() }>{ __( 'Block', 'alastor' ) }</Button></> }>
			<div className="al-stack">
				<Field label={ __( 'IP address', 'alastor' ) } required error={ add.error?.fields?.ip }><Input mono value={ v.ip } onChange={ set( 'ip' ) } data-autofocus autoComplete="off" /></Field>
				<Field label={ __( 'How long', 'alastor' ) }><Select value={ v.days } onChange={ set( 'days' ) } options={ [ { value: 1, label: __( '1 day', 'alastor' ) }, { value: 7, label: __( '7 days', 'alastor' ) }, { value: 30, label: __( '30 days', 'alastor' ) }, { value: 0, label: __( 'No end', 'alastor' ) } ] } /></Field>
				<Field label={ __( 'Note', 'alastor' ) } optional help={ __( 'Stays on this site.', 'alastor' ) }><Input value={ v.note } maxLength={ 200 } onChange={ set( 'note' ) } /></Field>
				{ add.error && ! add.error.fields?.ip && <ErrorState error={ add.error } compact /> }
			</div>
		</Dialog>
	);
}

function Blocks( { d } ) {
	const { query } = useRoute();
	const [ adding, setAdding ] = useState( false );
	const [ busy, setBusy ] = useState( 0 );
	const remove = async ( r ) => {
		setBusy( r.id );
		try {
			toast.ok( ( await api.delete( `/edge/blocks/${ r.id }` ) ).message );
		} catch ( e ) {
			toast.error( e );
		}
		setBusy( 0 );
		reload();
	};
	const addButton = <Button variant="primary" icon="ban" onClick={ () => setAdding( true ) }>{ __( 'Block an address', 'alastor' ) }</Button>;
	return (
		<>
			<div>
				<Toolbar actions={ addButton }><Search value={ query.search } onChange={ ( search ) => go( { search }, { replace: true } ) } placeholder={ __( 'Search addresses', 'alastor' ) } /></Toolbar>
				<DataTable
					label={ __( 'Blocks at Cloudflare', 'alastor' ) } path="/edge/blocks" params={ { search: query.search } } syncUrl sort={ { by: 'created_at', dir: 'desc' } }
					filtered={ !! query.search } onClearFilters={ () => go( { search: '' }, { replace: true } ) } rowLabel={ ( r ) => r.ip }
					empty={ <Empty title={ __( 'ALASTOR has made no blocks at Cloudflare', 'alastor' ) }><p>{ __( 'A blocked address is stopped at Cloudflare and never reaches your server. Rules you made yourself in the dashboard are not listed here, and ALASTOR never changes them.', 'alastor' ) }</p></Empty> }
					columns={ [
						{ id: 'ip', label: __( 'Address', 'alastor' ), sortable: true, lines: 2, render: ( r ) => <Cell title={ <span className="al-mono">{ r.ip }</span> } detail={ r.note } /> },
						{ id: 'source', label: __( 'Added by', 'alastor' ), priority: 3, render: ( r ) => ( r.source === 'ban' ? __( 'ALASTOR, automatic', 'alastor' ) : __( 'Administrator', 'alastor' ) ) },
						{ id: 'mode', label: __( 'Effect', 'alastor' ), priority: 3, render: ( r ) => ( r.mode === 'block' ? __( 'Blocked', 'alastor' ) : __( 'Check page', 'alastor' ) ) },
						{ id: 'expires_at', label: __( 'Ends', 'alastor' ), sortable: true, priority: 2, nowrap: true, render: ( r ) => ( r.expires_at ? <Time value={ r.expires_at } exact /> : __( 'No end', 'alastor' ) ) },
						{ id: 'remove', label: __( 'Remove', 'alastor' ), hideLabel: true, align: 'end', render: ( r ) => <Button label={ named( __( 'Remove', 'alastor' ), r.ip ) } size="sm" busy={ busy === r.id } onClick={ () => remove( r ) }>{ __( 'Remove', 'alastor' ) }</Button> },
					] }
				/>
				<p className="al-dim">{ sprintf( /* translators: 1, 2: numbers. */ __( '%1$s of at most %2$s blocks used. Cloudflare allows 50,000 of these rules for each account, also in the free plan (read on 28 December 2026). ALASTOR removes ended blocks every 15 minutes.', 'alastor' ), fmt.number( d.blocks ), fmt.number( d.limit ) ) }</p>
			</div>
			<AddBlock open={ adding } onClose={ () => setAdding( false ) } />
			<SettingsForm module="edge" onSaved={ reload } fields={ [
				...( d.can_push ? [ { id: 'auto_push', group: __( 'Settings', 'alastor' ), type: 'switch', label: __( 'Send automatic blocks to Cloudflare', 'alastor' ), help: sprintf( /* translators: %d: number of addresses. */ _n( 'Addresses that ALASTOR blocks on this site are blocked at Cloudflare too, and released there when the block ends. At the moment: %d address.', 'Addresses that ALASTOR blocks on this site are blocked at Cloudflare too, and released there when the block ends. At the moment: %d addresses.', d.bans, 'alastor' ), d.bans ) } ] : [] ),
				{ id: 'mode', group: __( 'Settings', 'alastor' ), type: 'radio', label: __( 'What happens to a new blocked address', 'alastor' ), options: [ { value: 'block', label: __( 'Blocked', 'alastor' ), help: __( 'Nobody at this address reaches the site.', 'alastor' ) }, { value: 'managed_challenge', label: __( 'Check page', 'alastor' ), help: __( 'A person can still pass a check from Cloudflare. Better for addresses that many people share.', 'alastor' ) } ] },
			] } />
		</>
	);
}

function EdgeScreen() {
	const state = useApi( '/edge' );
	const connected = state.data?.connected && state.data.token;
	const tab = useRoute().parts[ 0 ] === 'blocks' && connected ? 'blocks' : 'status';
	return (
		<Page title={ __( 'Network protection', 'alastor' ) } intro={ __( 'Stop attacks before they reach your server, with your own Cloudflare account.', 'alastor' ) } tabs={ connected ? <Tabs label={ __( 'Network protection', 'alastor' ) } value={ tab } items={ [
			{ id: 'status', label: __( 'Status', 'alastor' ), to: '/edge' },
			{ id: 'blocks', label: __( 'Blocked addresses', 'alastor' ), to: '/edge/blocks', count: state.data.blocks },
		] } /> : undefined }>
			<Load state={ state }>{ ( d ) => {
				if ( ! d.connected ) {
					return <><About /><Connect host={ d.host } /></>;
				}
				if ( ! d.token ) {
					return <><Notice tone="danger" title={ __( 'The saved token can no longer be read', 'alastor' ) }><p>{ __( 'This happens when the security keys in wp-config.php change. Protection at Cloudflare goes on as it was, but ALASTOR cannot read or change it. Enter a token again. Blocks that ALASTOR made are kept in its list.', 'alastor' ) }</p></Notice><Connect host={ d.host } /><Disconnect blocks={ 0 } /></>;
				}
				return tab === 'blocks' ? <Blocks d={ d } /> : <><ZoneStatus d={ d } /><About /></>;
			} }</Load>
		</Page>
	);
}

export default {
	id: 'edge', group: 'protection', order: 75, label: __( 'Network protection', 'alastor' ), icon: 'server', component: EdgeScreen,
	keywords: 'cloudflare cdn ddos under attack cloud firewall',
};
