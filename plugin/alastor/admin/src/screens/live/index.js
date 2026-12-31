/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, _n, sprintf } from '@wordpress/i18n';
import { useState } from '@wordpress/element';
import {
	BarChart, Button, Cell, ConfirmAction, DataTable, Empty, Field, Figure, Figures, Filter, KeyValue, Load, Page, Search, Section, Select, Status, Tag, Time, Toolbar,
	api, fmt, go, invalidate, toast, useAction, useApi, useRoute,
} from '../../kit';
import './style.scss';

const refresh = () => invalidate( '/live', '/overview' );

const KINDS = () => ( {
	page: __( 'Page', 'alastor' ), login: __( 'Login page', 'alastor' ), admin: __( 'Dashboard', 'alastor' ), rest: 'REST API', ajax: 'Ajax', xmlrpc: 'XML-RPC', cron: __( 'Scheduled task', 'alastor' ),
} );
const GROUPS = () => ( {
	ok: [ 'ok', 'ok', __( 'Answered', 'alastor' ) ],
	moved: [ 'neutral', 'dot', __( 'Sent on', 'alastor' ) ],
	refused: [ 'medium', 'medium', __( 'Refused', 'alastor' ) ],
	missing: [ 'low', 'low', __( 'Not found', 'alastor' ) ],
	error: [ 'high', 'high', __( 'Error', 'alastor' ) ],
} );
const WHO = () => ( { user: __( 'Signed in', 'alastor' ), bot: __( 'Bot, by its own words', 'alastor' ), visitor: __( 'Visitor', 'alastor' ) } );

const span = ( minutes ) => ( minutes < 60
	? sprintf( /* translators: %d: number. */ _n( '%d minute', '%d minutes', minutes, 'alastor' ), minutes )
	: minutes % 1440
		? sprintf( /* translators: %d: number. */ _n( '%d hour', '%d hours', minutes / 60, 'alastor' ), minutes / 60 )
		: sprintf( /* translators: %d: number. */ _n( '%d day', '%d days', minutes / 1440, 'alastor' ), minutes / 1440 ) );

function Off( { d } ) {
	const [ hours, setHours ] = useState( String( d.hours[ 0 ] ) );
	const [ keep, setKeep ] = useState( String( d.keeps[ 1 ] ) );
	const list = ( values, factor ) => values.map( ( v ) => ( { value: String( v ), label: span( v * factor ) } ) );
	return (
		<>
			<Section title={ __( 'The live view is off', 'alastor' ) } description={ __( 'Nothing is recorded now. Start it when you want to see what reaches your site, for example while a page is slow or somebody is trying addresses.', 'alastor' ) }>
				<div className="al-stack al-live-form">
					<Field label={ __( 'Record for', 'alastor' ) } help={ __( 'It ends by itself after this time and deletes its records.', 'alastor' ) }><Select value={ hours } onChange={ setHours } options={ list( d.hours, 60 ) } /></Field>
					<Field label={ __( 'Keep each line for', 'alastor' ) }><Select value={ keep } onChange={ setKeep } options={ list( d.keeps, 1 ) } /></Field>
					<div><ConfirmAction key={ hours + keep } path="/live/start" args={ { hours: Number( hours ), keep: Number( keep ) } } variant="primary" icon="play" label={ __( 'Start', 'alastor' ) } title={ __( 'Start the live view?', 'alastor' ) } onDone={ refresh } /></div>
				</div>
			</Section>
			<Limits />
		</>
	);
}

/** What this view cannot see. */
function Limits() {
	return (
		<Section title={ __( 'What it does not see', 'alastor' ) }>
			<ul className="al-bullets al-live-note">
				<li>{ __( 'Only requests that reach WordPress. Pictures, styles and pages from a page cache or a CDN are answered before it.', 'alastor' ) }</li>
				<li>{ __( 'When very many requests arrive at the same moment, some lines are left out, so that nobody has to wait.', 'alastor' ) }</li>
				<li>{ __( 'ALASTOR hides search words, names of authors, and parts of an address that look like a key or an email address. That is a guess and can miss some.', 'alastor' ) }</li>
				<li>{ __( 'On a site that runs on several servers, each server has its own list.', 'alastor' ) }</li>
			</ul>
		</Section>
	);
}

function On( { d, state, paused, setPaused } ) {
	const { query } = useRoute();
	const stop = useAction( () => api.post( '/live/stop' ) );
	const set = ( part ) => go( part, { replace: true } );
	const kinds = KINDS();
	const groups = GROUPS();
	return (
		<>
			<Section title={ __( 'Recording', 'alastor' ) } actions={ <>
				<Button icon={ paused ? 'play' : 'pause' } onClick={ () => {
					setPaused( ! paused );
					state.reload();
				} }>{ paused ? __( 'Go on', 'alastor' ) : __( 'Hold the list still', 'alastor' ) }</Button>
				<Button icon="stop" busy={ stop.busy } onClick={ () => stop.run().then( ( a ) => {
					toast.ok( a.message );
					refresh();
				}, toast.error ) }>{ __( 'Stop and delete', 'alastor' ) }</Button>
			</> }>
				<div className="al-row"><Status value="on">{ paused ? __( 'On, list held still', 'alastor' ) : __( 'On', 'alastor' ) }</Status><Time value={ d.until } prefix={ __( 'ends', 'alastor' ) } /></div>
			</Section>
			<Figures>
				<Figure value={ fmt.number( d.last5.requests ) } label={ __( 'Requests', 'alastor' ) } detail={ __( 'last 5 minutes', 'alastor' ) } />
				<Figure value={ fmt.number( d.last5.errors ) } label={ __( 'Errors', 'alastor' ) } detail={ __( 'last 5 minutes', 'alastor' ) } tone={ d.last5.errors ? 'high' : undefined } />
				<Figure value={ d.last5.ms === null ? '–' : sprintf( /* translators: %s: number of milliseconds. */ __( '%s ms', 'alastor' ), fmt.number( d.last5.ms ) ) } label={ __( 'Usual time for a page', 'alastor' ) } detail={ __( 'last 5 minutes, middle value', 'alastor' ) } />
			</Figures>
			<BarChart title={ __( 'Requests per minute', 'alastor' ) } height={ 130 } series={ [ { label: __( 'Other answers', 'alastor' ), color: 'var(--al-line-strong)' }, { label: __( 'Errors', 'alastor' ), color: 'var(--al-high)' } ] }
				empty={ __( 'No requests in the last 30 minutes.', 'alastor' ) }
				data={ d.minutes.map( ( m ) => ( { label: fmt.time( m.time ), tip: fmt.time( m.time ), values: [ m.fine, m.errors ] } ) ) } />
			<div>
				<Toolbar>
					<Search value={ query.search } onChange={ ( search ) => set( { search } ) } placeholder={ __( 'Page, address or browser', 'alastor' ) } />
					<Filter label={ __( 'Kind', 'alastor' ) } value={ query.kind } onChange={ ( kind ) => set( { kind } ) } options={ Object.keys( kinds ).map( ( value ) => ( { value, label: kinds[ value ] } ) ) } />
					<Filter label={ __( 'Answer', 'alastor' ) } value={ query.status } onChange={ ( status ) => set( { status } ) } options={ Object.keys( groups ).map( ( value ) => ( { value, label: groups[ value ][ 2 ] } ) ) } />
				</Toolbar>
				<DataTable label={ __( 'Requests', 'alastor' ) } rows={ d.items } perPage={ 50 } rowLabel={ ( r ) => r.path }
					filtered={ !! ( query.search || query.kind || query.status ) } onClearFilters={ () => set( { search: '', kind: '', status: '' } ) }
					empty={ <Empty title={ __( 'No request yet', 'alastor' ) }>{ __( 'Open a page of your site in another window. It appears here within seconds.', 'alastor' ) }</Empty> }
					detail={ ( r ) => <KeyValue items={ [
						{ label: __( 'Fields in the address', 'alastor' ), value: r.names.length ? r.names.join( ', ' ) : __( 'None', 'alastor' ), help: __( 'Names only. ALASTOR does not keep their values.', 'alastor' ) },
						{ label: __( 'Database queries', 'alastor' ), value: fmt.number( r.queries ) },
						{ label: __( 'Browser or bot', 'alastor' ), value: r.client || __( 'Unknown', 'alastor' ) },
					] } /> }
					columns={ [
						{ id: 'path', label: __( 'Page', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ <span className="al-mono al-live-wrap">{ r.path }</span> } detail={ `${ r.method }, ${ kinds[ r.kind ] || r.kind }` } /> },
						{ id: 'status', label: __( 'Answer', 'alastor' ), render: ( r ) => {
							const [ tone, shape, label ] = groups[ r.group ];
							return <Tag plain tone={ tone } shape={ shape }>{ `${ r.status } ${ label }` }</Tag>;
						} },
						{ id: 'ms', label: __( 'Time taken', 'alastor' ), sortable: true, priority: 2, align: 'end', nowrap: true, render: ( r ) => sprintf( /* translators: %s: number of milliseconds. */ __( '%s ms', 'alastor' ), fmt.number( r.ms ) ) },
						{ id: 'who', label: __( 'Who', 'alastor' ), priority: 3, lines: 2, render: ( r ) => <Cell title={ WHO()[ r.who ] || r.who } detail={ <span className="al-mono">{ r.ip || '–' }</span> } /> },
						{ id: 'at', label: __( 'When', 'alastor' ), priority: 2, nowrap: true, render: ( r ) => fmt.time( r.at ) },
					] } />
				<p className="al-dim al-live-note">{ sprintf( /* translators: 1: number of requests shown, 2: number found, 3: largest number kept, 4: a duration. */ __( 'Shows the newest %1$s of %2$s. At most %3$s requests are kept, each for %4$s.', 'alastor' ), fmt.number( d.items.length ), fmt.number( d.total ), fmt.number( d.places ), span( d.keep ) ) } { __( 'The last part of each IP address is left out.', 'alastor' ) }</p>
			</div>
			<Limits />
		</>
	);
}

function LiveScreen() {
	const { query } = useRoute();
	const [ paused, setPaused ] = useState( false );
	const state = useApi( '/live', { params: { search: query.search, kind: query.kind, status: query.status }, poll: paused ? 0 : 5000 } );
	return (
		<Page title={ __( 'Live view', 'alastor' ) } intro={ __( 'The requests that reach WordPress right now, without contents and with shortened addresses.', 'alastor' ) }>
			<Load state={ state }>{ ( d ) => ( d.on ? <On d={ d } state={ state } paused={ paused } setPaused={ setPaused } /> : <Off d={ d } /> ) }</Load>
		</Page>
	);
}

export default {
	id: 'live', group: 'protection', part: 'people', order: 46, label: __( 'Live view', 'alastor' ), icon: 'activity', component: LiveScreen,
	keywords: 'traffic requests visitors bots slow errors 404 real time',
};
