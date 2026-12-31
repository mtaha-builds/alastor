/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { BarChart, Button, Cell, Checkbox, Code, DataTable, Dialog, Drawer, Empty, Field, Filter, KeyValue, Link, Load, Notice, Search, Section, Select, Severity, Time, Toolbar, api, fmt, go, invalidate, toast, useAction, useApi, useRoute } from '../../kit';
import { ACTIONS, Action, CATEGORIES, DAYS, place } from './words';

const PERIODS = () => [
	{ value: '', label: __( 'All stored entries', 'alastor' ) },
	{ value: '1', label: __( 'Last 24 hours', 'alastor' ) },
	{ value: '7', label: __( 'Last 7 days', 'alastor' ) },
];
const back = () => go( '/firewall' + window.location.hash.replace( /^[^?]*/, '' ) );
const done = () => invalidate( '/firewall' );

function Legit( { event, onClose } ) {
	const [ days, setDays ] = useState( '365' );
	const [ wide, setWide ] = useState( false );
	const save = useAction( () => api.post( `/firewall/events/${ event.id }/legit`, { days: Number( days ), wide } ) );
	return (
		<Dialog open onClose={ onClose } locked={ save.busy } title={ __( 'This was legitimate', 'alastor' ) } description={ __( 'ALASTOR stops comparing these rules with this field. Everything else is still checked.', 'alastor' ) }
			onSubmit={ () => save.run().then( ( a ) => {
				toast.ok( a.message );
				done();
				onClose();
			}, () => {} ) }
			footer={ <><Button onClick={ onClose }>{ __( 'Cancel', 'alastor' ) }</Button><Button type="submit" variant="primary" busy={ save.busy }>{ __( 'Allow from now on', 'alastor' ) }</Button></> }>
			<div className="al-stack">
				{ save.error && <Notice tone="danger" title={ save.error.title }>{ save.error.message }</Notice> }
				<ul className="al-bullets">{ event.matches.map( ( m ) => <li key={ m.id }>{ m.title }: { place( m.where, m.field ) }</li> ) }</ul>
				<KeyValue items={ [ { label: __( 'Address', 'alastor' ), value: <span className="al-mono al-firewall-break">{ wide ? __( 'Every address of the site', 'alastor' ) : event.path }</span> } ] } />
				<Checkbox checked={ wide } onChange={ setWide } label={ __( 'Allow this field on every address of the site', 'alastor' ) } help={ __( 'Only needed when the same form appears on many pages. The exception gets wider.', 'alastor' ) } />
				<Field label={ __( 'Valid for', 'alastor' ) }><Select value={ days } onChange={ setDays } options={ DAYS() } width={ 180 } /></Field>
			</div>
		</Dialog>
	);
}

function Event( { id } ) {
	const state = useApi( id ? `/firewall/events/${ id }` : '' );
	const [ asking, setAsking ] = useState( false );
	const act = useAction( ( path, body, text ) => api.post( path, body ).then( () => {
		toast.ok( text );
		done();
	} ) );
	const e = state.data;
	return (
		<Drawer open={ !! id } onClose={ back } size="lg" title={ e?.title || __( 'Request', 'alastor' ) } description={ e ? sprintf( /* translators: %s: reference number. */ __( 'Reference %s', 'alastor' ), e.ref ) : undefined }>
			<Load state={ state }>{ ( ev ) => (
				<div className="al-stack al-stack--loose">
					<div className="al-row">
						{ ev.can_allow && ev.review !== 'legit' && <Button variant="primary" icon="check" onClick={ () => setAsking( true ) }>{ __( 'This was legitimate', 'alastor' ) }</Button> }
						{ ev.review === 'new' && <Button disabled={ act.busy } onClick={ () => act.run( `/firewall/events/${ ev.id }/attack`, {}, __( 'Marked as an attack.', 'alastor' ) ).catch( toast.error ) }>{ __( 'It was an attack', 'alastor' ) }</Button> }
						{ ! ev.list && ev.ip && <Button icon="ban" disabled={ act.busy } onClick={ () => act.run( '/firewall/addresses', { kind: 'block', range: ev.ip, days: 30, note: ev.ref }, sprintf( /* translators: %s: IP address. */ __( '%s is blocked for 30 days.', 'alastor' ), ev.ip ) ).catch( toast.error ) }>{ __( 'Block address for 30 days', 'alastor' ) }</Button> }
					</div>
					{ ev.review === 'legit' && <Notice tone="ok" title={ __( 'You marked this as legitimate', 'alastor' ) }>{ __( 'An exception allows it.', 'alastor' ) } <Link to="/firewall/exceptions">{ __( 'Show exceptions', 'alastor' ) }</Link></Notice> }
					{ ev.review === 'attack' && <Notice tone="info" title={ __( 'You marked this as an attack', 'alastor' ) } /> }
					<KeyValue items={ [
						{ label: __( 'Result', 'alastor' ), value: <Action value={ ev.action } /> },
						{ label: __( 'Last time', 'alastor' ), value: fmt.exact( ev.last_at ) },
						{ label: __( 'Times', 'alastor' ), value: fmt.number( ev.hits ), help: __( 'The same request from the same address within ten minutes counts as one entry.', 'alastor' ) },
						{ label: __( 'IP address', 'alastor' ), value: <span className="al-mono">{ ev.ip || __( 'unknown', 'alastor' ) }</span> },
						{ label: __( 'On your lists', 'alastor' ), value: { allow: __( 'Allowed', 'alastor' ), block: __( 'Blocked', 'alastor' ) }[ ev.list ] || __( 'No', 'alastor' ) },
						{ label: __( 'User', 'alastor' ), value: ev.user || __( 'Not signed in', 'alastor' ) },
						{ label: __( 'Request', 'alastor' ), value: <span className="al-mono al-firewall-break">{ ev.method } { ev.path }</span> },
						{ label: __( 'Browser', 'alastor' ), value: <span className="al-firewall-break">{ ev.agent || __( 'not given', 'alastor' ) }</span> },
					] } />
					<Section level={ 3 } title={ __( 'Why', 'alastor' ) } description={ ev.score ? sprintf( /* translators: %d: points. */ __( '%d points. A request is refused from 10 points on.', 'alastor' ), ev.score ) : undefined }>
						<div className="al-stack">
							{ ev.matches.map( ( m ) => (
								<div key={ m.id } className="al-firewall-match">
									<div className="al-row al-row--between"><strong>{ m.title }</strong><Severity level={ m.severity } /></div>
									{ m.description && <p>{ m.description }</p> }
									<p className="al-dim">{ place( m.where, m.field ) } · <span className="al-mono">{ m.id }</span></p>
									{ m.quote && <p>{ __( 'This looks like normal text that quotes a line of code. It is written down, but it does not lead to a refusal.', 'alastor' ) }</p> }
									{ m.value && <Code block wrap label={ __( 'Matched text', 'alastor' ) }>{ m.value }</Code> }
								</div>
							) ) }
						</div>
					</Section>
					{ ev.partial && <Notice tone="info" title={ __( 'Only a part of this request was checked', 'alastor' ) }>{ __( 'It was very large. ALASTOR reads the start and the end of long values.', 'alastor' ) }</Notice> }
				</div>
			) }</Load>
			{ asking && e && <Legit event={ e } onClose={ () => setAsking( false ) } /> }
		</Drawer>
	);
}

export function Requests( { id, summary, waiting } ) {
	const { query } = useRoute();
	const set = ( v ) => go( v, { replace: true } );
	const from = query.days ? Math.floor( Date.now() / 60000 ) * 60 - Number( query.days ) * 86400 : undefined;
	const params = { search: query.search, action: query.action, category: query.category, from };
	const clear = { search: '', action: '', category: '', days: '' };
	const filtered = Object.keys( clear ).some( ( k ) => query[ k ] );
	return (
		<div className="al-stack al-stack--loose">
			{ ( summary || waiting ) && <BarChart loading={ ! summary } title={ __( 'Suspicious requests per day, last 14 days', 'alastor' ) } height={ 150 } series={ [ { label: __( 'Blocked', 'alastor' ), color: 'var(--al-high)' }, { label: __( 'Would be blocked', 'alastor' ), color: 'var(--al-line-strong)' } ] } data={ ( summary?.days || [] ).map( ( x ) => ( { label: fmt.shortDay( `${ x.day }T12:00:00Z` ), tip: fmt.date( `${ x.day }T12:00:00Z` ), values: [ x.blocked, x.monitored ] } ) ) } empty={ <span /> } /> }
			<div>
				<Toolbar actions={ <Button icon="download" onClick={ () => api.download( '/firewall/events/export', params ).catch( toast.error ) }>{ __( 'Export', 'alastor' ) }</Button> }>
					<Search value={ query.search } onChange={ ( search ) => set( { search } ) } placeholder={ __( 'Reference, IP, address or reason', 'alastor' ) } />
					<Filter multiple label={ __( 'Result', 'alastor' ) } value={ query.action } onChange={ ( action ) => set( { action } ) } options={ [ 'blocked', 'monitored', 'noted' ].map( ( value ) => ( { value, label: ACTIONS()[ value ] } ) ) } />
					<Filter multiple label={ __( 'Kind', 'alastor' ) } value={ query.category } onChange={ ( category ) => set( { category } ) } options={ Object.entries( CATEGORIES() ).map( ( [ value, label ] ) => ( { value, label } ) ) } />
					<Select label={ __( 'Period', 'alastor' ) } value={ query.days || '' } width={ 170 } options={ PERIODS() } onChange={ ( days ) => set( { days } ) } />
				</Toolbar>
				<DataTable
					label={ __( 'Suspicious requests', 'alastor' ) } path="/firewall/events" params={ params } syncUrl sort={ { by: 'last_at', dir: 'desc' } }
					filtered={ filtered } onClearFilters={ () => set( clear ) }
					empty={ <Empty art="book" title={ summary?.effective === 'off' ? __( 'Nothing is recorded while the firewall is off', 'alastor' ) : __( 'No suspicious request so far', 'alastor' ) }>{ __( 'Normal requests are not listed. Entries appear here when a rule matches.', 'alastor' ) }</Empty> }
					rowLabel={ ( r ) => `${ r.title }, ${ r.ip }` } onRow={ ( r ) => go( `/firewall/${ r.id }${ window.location.hash.replace( /^[^?]*/, '' ) }` ) }
					columns={ [
						{ id: 'title', label: __( 'Reason', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ r.title } detail={ <span className="al-mono al-firewall-break">{ r.method } { fmt.shortPath( r.path, 70 ) }</span> } /> },
						{ id: 'action', label: __( 'Result', 'alastor' ), width: 160, priority: 2, render: ( r ) => <Action value={ r.action } /> },
						{ id: 'ip', label: __( 'IP address', 'alastor' ), width: 150, priority: 3, mono: true, sortable: true },
						{ id: 'hits', label: __( 'Times', 'alastor' ), width: 80, priority: 4, align: 'end', sortable: true, render: ( r ) => fmt.number( r.hits ) },
						{ id: 'review', label: __( 'Your answer', 'alastor' ), width: 120, priority: 4, render: ( r ) => ( { legit: __( 'Legitimate', 'alastor' ), attack: __( 'Attack', 'alastor' ) } )[ r.review ] || <span className="al-dim">{ __( 'Open', 'alastor' ) }</span> },
						{ id: 'last_at', label: __( 'Last time', 'alastor' ), width: 120, nowrap: true, sortable: true, render: ( r ) => <Time value={ r.last_at } /> },
					] }
				/>
			</div>
			<Event id={ id } />
		</div>
	);
}
