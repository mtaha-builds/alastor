/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, _n, sprintf } from '@wordpress/i18n';
import { useState } from '@wordpress/element';
import {
	Ask, Button, Cell, ConfirmAction, DataTable, Empty, Field, Input, JobProgress, KeyValue, Link, Load, Notice, Page, Section, Status, Time,
	api, fmt, invalidate, toast, useAction, useApi, useJob,
} from '../../kit';
import './style.scss';

const refresh = () => invalidate( '/networks', '/session-guard', '/overview' );
const Network = ( { r } ) => <Cell title={ r.label || r.name || __( 'No name known', 'alastor' ) } detail={ [ `AS${ r.asn }`, r.country ].filter( Boolean ).join( ', ' ) } />;

const WORDS = () => ( {
	watch: { mark: 'monitor', text: __( 'Watching', 'alastor' ) },
	challenge: { mark: 'on', text: __( 'Asks for a code at sign-in', 'alastor' ) },
	block: { mark: 'blocked', text: __( 'No sign-in', 'alastor' ) },
	site: { mark: 'blocked', text: __( 'No access to the site', 'alastor' ) },
} );

function Data( { d } ) {
	const [ asking, setAsking ] = useState( false );
	const job = useJob( { type: 'networks_update' }, { startPath: '/networks/update', onFinish: refresh } );
	const turn = useAction( ( on ) => api.post( '/networks/enabled', { on } ) );
	const to = ( on ) => turn.run( on ).then( () => {
		setAsking( false );
		refresh();
		job.reload();
	}, toast.error );
	const { data } = d;
	return (
		<Section title={ __( 'Network data', 'alastor' ) } description={ __( 'Every address on the internet belongs to a network with a number: an internet provider, a hosting company, a university.', 'alastor' ) } actions={ d.enabled ? <>
			<Button icon="refresh" busy={ job.busy === 'start' } disabled={ job.open } onClick={ () => job.start() }>{ __( 'Update now', 'alastor' ) }</Button>
			<Button variant="quiet" busy={ turn.busy } disabled={ job.open } onClick={ () => to( false ) }>{ __( 'Switch off and delete', 'alastor' ) }</Button>
		</> : <Button variant="primary" onClick={ () => setAsking( true ) }>{ __( 'Switch on', 'alastor' ) }</Button> }>
			<JobProgress run={ job } unit={ __( 'ranges', 'alastor' ) } hideFinished />
			{ data.error && <Notice tone="warning" title={ __( 'The last update failed', 'alastor' ) }><p>{ data.error } { data.ready && __( 'The earlier data is still in use.', 'alastor' ) }</p></Notice> }
			{ data.stale && <Notice tone="warning" title={ __( 'The data is out of date', 'alastor' ) }><p>{ data.expired ? __( 'It is more than 180 days old, so no rule is enforced with it. Update it.', 'alastor' ) : __( 'It is more than 45 days old. Update it so that rules hit the right networks.', 'alastor' ) }</p></Notice> }
			<KeyValue items={ [
				{ label: __( 'State', 'alastor' ), value: d.enabled ? ( data.ready && <Status value="ok">{ __( 'On', 'alastor' ) }</Status> ) || __( 'On. The data is not here yet.', 'alastor' ) : <Status value="off">{ __( 'Off. Nothing is looked up or downloaded.', 'alastor' ) }</Status> },
				{ label: __( 'Source', 'alastor' ), value: <><Link to={ data.page }>{ data.source }</Link>, <Link to={ data.licence_url }>{ data.licence }</Link></> },
				...( data.ready ? [
					{ label: __( 'Downloaded', 'alastor' ), value: <Time value={ data.built_at } exact /> },
					{ label: __( 'Contents', 'alastor' ), value: sprintf( /* translators: 1: networks, 2: IPv4 ranges, 3: IPv6 ranges. */ __( '%1$s networks, %2$s IPv4 ranges, %3$s IPv6 ranges', 'alastor' ), fmt.number( data.networks ), fmt.number( data.ranges4 ), fmt.number( data.ranges6 ) ) },
					{ label: __( 'Your network', 'alastor' ), value: d.you.asn ? `AS${ d.you.asn } ${ d.you.name }` : ( d.you.public && __( 'Not known', 'alastor' ) ) || __( 'None. You use a private address.', 'alastor' ) },
				] : [] ),
			] } />
			<Ask open={ asking } title={ __( 'Switch on network data?', 'alastor' ) } confirmLabel={ __( 'Download', 'alastor' ) } onConfirm={ () => to( true ) } onClose={ () => setAsking( false ) }>
				<p>{ __( 'This site then downloads a public list of networks from iptoasn.com, about every two weeks. That service sees the address of your server. Nothing about your visitors is sent; every lookup happens on this server.', 'alastor' ) }</p>
				<p>{ __( 'Nobody is stopped until you choose a network and start a rule.', 'alastor' ) }</p>
			</Ask>
		</Section>
	);
}

function Rules( { d } ) {
	const words = WORDS();
	const act = useAction( ( path, body ) => api.post( path, body ) );
	const run = ( path, body ) => act.run( path, body ).then( refresh, toast.error );
	const start = ( r, state, area, label, title ) => <ConfirmAction key={ state + area } size="sm" path="/networks/rules/enforce" args={ { asn: r.asn, state, area } } label={ label } title={ title } danger={ state === 'block' } onDone={ refresh } />;
	return (
		<Section title={ __( 'Your networks', 'alastor' ) } description={ __( 'A new entry only watches. Open it to see what a rule would do and to start one.', 'alastor' ) }>
			<DataTable label={ __( 'Your networks', 'alastor' ) } rows={ d.rules } rowKey="asn" rowLabel={ ( r ) => `AS${ r.asn }` }
				empty={ <Empty compact title={ __( 'No network chosen', 'alastor' ) }><p>{ __( 'Look below for one that your failed sign-ins come from, or search by name.', 'alastor' ) }</p></Empty> }
				detail={ ( r ) => (
					<div className="al-stack">
						<Link to={ `/geo/log?source[]=AS${ r.asn }` }>{ __( 'Show matched requests', 'alastor' ) }</Link>
						<div className="al-row al-networks-actions">
							{ r.state !== 'challenge' && start( r, 'challenge', 'login', __( 'Ask for a code', 'alastor' ), __( 'Ask for a code at sign-in?', 'alastor' ) ) }
							{ ! ( r.state === 'block' && r.area === 'login' ) && start( r, 'block', 'login', __( 'Refuse sign-in', 'alastor' ), __( 'Refuse sign-ins from this network?', 'alastor' ) ) }
							{ ! ( r.state === 'block' && r.area === 'site' ) && start( r, 'block', 'site', __( 'Refuse all pages', 'alastor' ), __( 'Close the whole site to this network?', 'alastor' ) ) }
							{ r.state !== 'watch' && <Button size="sm" busy={ act.busy } onClick={ () => run( '/networks/rules', { asn: r.asn } ) }>{ __( 'Only watch', 'alastor' ) }</Button> }
							<Button size="sm" variant="quiet" icon="trash" busy={ act.busy } onClick={ () => run( '/networks/rules/remove', { asn: r.asn } ) }>{ __( 'Remove', 'alastor' ) }</Button>
						</div>
					</div>
				) }
				columns={ [
					{ id: 'name', label: __( 'Network', 'alastor' ), sortable: true, lines: 2, render: ( r ) => <Network r={ r } /> },
					{ id: 'state', label: __( 'Rule', 'alastor' ), render: ( r ) => {
						const w = words[ r.state === 'block' && r.area === 'site' ? 'site' : r.state ];
						return <Status value={ w.mark }>{ w.text }</Status>;
					} },
					{ id: 'matched', label: __( 'Matched, 7 days', 'alastor' ), sortable: true, priority: 3, align: 'end', render: ( r ) => fmt.number( r.matched ) },
					{ id: 'stopped', label: __( 'Stopped, 7 days', 'alastor' ), sortable: true, priority: 3, align: 'end', render: ( r ) => fmt.number( r.stopped ) },
				] } />
		</Section>
	);
}

function Watch( { r, chosen } ) {
	const add = useAction( () => api.post( '/networks/rules', { asn: r.asn } ) );
	return chosen.includes( r.asn )
		? <span className="al-dim">{ __( 'In your list', 'alastor' ) }</span>
		: <Button size="sm" icon="plus" busy={ add.busy } label={ sprintf( /* translators: %s: network. */ __( 'Watch %s', 'alastor' ), r.name || `AS${ r.asn }` ) } onClick={ () => add.run().then( refresh, toast.error ) }>{ __( 'Watch', 'alastor' ) }</Button>;
}

function Find( { chosen } ) {
	const [ q, setQ ] = useState( '' );
	const [ got, setGot ] = useState( null );
	const look = useAction( () => api.get( '/networks/find', { q } ) );
	const run = ( e ) => {
		e.preventDefault();
		look.run().then( setGot, () => setGot( null ) );
	};
	return (
		<Section title={ __( 'Find a network', 'alastor' ) }>
			<form className="al-stack al-networks-find" onSubmit={ run }>
				<Field label={ __( 'Name, number or address', 'alastor' ) } help={ __( 'For example Hetzner, AS24940 or 203.0.113.7', 'alastor' ) } error={ look.error?.message }><Input value={ q } onChange={ setQ } /></Field>
				<div><Button type="submit" icon="search" busy={ look.busy } disabled={ ! q.trim() }>{ __( 'Search', 'alastor' ) }</Button></div>
			</form>
			<div aria-live="polite">
				{ got && ( got.items.length ? (
					<>
						<p className="al-dim">{ sprintf( /* translators: %s: number. */ _n( '%s network found', '%s networks found', got.total, 'alastor' ), fmt.number( got.total ) ) }{ got.total > got.items.length && ` · ${ sprintf( /* translators: %s: number. */ __( 'the first %s are shown', 'alastor' ), fmt.number( got.items.length ) ) }` }{ got.ms !== null && ` · ${ sprintf( /* translators: %s: number. */ __( 'looked up in %s milliseconds', 'alastor' ), fmt.number( got.ms, 2 ) ) }` }</p>
						<DataTable label={ __( 'Networks found', 'alastor' ) } rows={ got.items } rowKey="asn" perPage={ 10 } dense columns={ [
							{ id: 'name', label: __( 'Network', 'alastor' ), lines: 2, render: ( r ) => <Network r={ r } /> },
							{ id: 'add', label: __( 'Add', 'alastor' ), hideLabel: true, align: 'end', width: 130, render: ( r ) => <Watch r={ r } chosen={ chosen } /> },
						] } />
					</>
				) : <p>{ __( 'No network matches.', 'alastor' ) }</p> ) }
			</div>
		</Section>
	);
}

function Seen( { chosen } ) {
	const state = useApi( '/networks/seen' );
	return (
		<Section title={ __( 'Where sign-ins come from', 'alastor' ) } description={ __( 'Networks in your sign-in log of the last 30 days. Sign-ins that worked are a reason not to block.', 'alastor' ) }>
			<Load state={ state }>
				{ ( d ) => <DataTable label={ __( 'Networks in the sign-in log', 'alastor' ) } rows={ d.items } rowKey="asn" perPage={ 10 } sort={ { by: 'failed', dir: 'desc' } }
					empty={ <Empty compact title={ __( 'No sign-in from a public address', 'alastor' ) }><p>{ __( 'Private addresses, such as those of a test site, belong to no network.', 'alastor' ) }</p></Empty> }
					columns={ [
						{ id: 'name', label: __( 'Network', 'alastor' ), sortable: true, lines: 2, render: ( r ) => <Network r={ r } /> },
						{ id: 'failed', label: __( 'Failed', 'alastor' ), sortable: true, priority: 2, align: 'end', render: ( r ) => fmt.number( r.failed ) },
						{ id: 'signed_in', label: __( 'Signed in', 'alastor' ), sortable: true, priority: 2, align: 'end', render: ( r ) => fmt.number( r.signed_in ) },
						{ id: 'add', label: __( 'Add', 'alastor' ), hideLabel: true, align: 'end', width: 130, render: ( r ) => <Watch r={ r } chosen={ chosen } /> },
					] } /> }
			</Load>
		</Section>
	);
}

function NetworksScreen() {
	const state = useApi( '/networks' );
	return (
		<Page title={ __( 'Networks', 'alastor' ) } intro={ __( 'Watch or limit sign-ins from whole networks, such as a hosting company that attacks come from.', 'alastor' ) }>
			<Load state={ state }>
				{ ( d ) => {
					const chosen = d.rules.map( ( r ) => r.asn );
					return (
						<>
							{ d.disabled && <Notice tone="warning" title={ __( 'Nothing is blocked at the moment', 'alastor' ) }><p>{ __( 'ALASTOR_DISABLE or ALASTOR_FIREWALL_DISABLE is set in wp-config.php.', 'alastor' ) }</p></Notice> }
							{ d.proxy && <Notice tone="danger" title={ __( 'ALASTOR cannot see the real address of visitors', 'alastor' ) } actions={ <Button size="sm" href="/settings">{ __( 'Open settings', 'alastor' ) }</Button> }><p>{ sprintf( /* translators: %s: HTTP header. */ __( 'Requests carry the header %s, so there is a proxy in front of the site. Enter it as a trusted proxy. Until then, no rule can be started here.', 'alastor' ), d.proxy ) }</p></Notice> }
							{ ( d.enabled || chosen.length > 0 ) && <Rules d={ d } /> }
							{ d.data.ready && <><Seen chosen={ chosen } /><Find chosen={ chosen } /></> }
							<Data d={ d } />
						</>
					);
				} }
			</Load>
		</Page>
	);
}

export default {
	id: 'networks', group: 'protection', order: 46, label: __( 'Networks', 'alastor' ), icon: 'server', component: NetworksScreen,
	keywords: 'asn autonomous system hosting provider isp datacenter block',
};
