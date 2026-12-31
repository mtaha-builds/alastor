/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Ask, Button, Cell, DataTable, Empty, Filter, Link, Load, Notice, Page, Search, Section, SettingsForm, Severity, Status, Tabs, Time, Toolbar, api, fmt, toast, useAction, useApi, useRoute } from '../../kit';
import { IncidentDialog, ObjectName, refreshAll } from '../findings/shared';
import { LockdownEnd, LockdownNote, LockdownStart, Stages } from './parts';
import { CleanupPlan } from './plan';
import Incident, { Report } from './incident';
import './style.scss';

function Suggestions() {
	const state = useApi( '/incidents/suggestions' );
	const [ open, setOpen ] = useState( null );
	const items = state.data?.items || [];
	if ( ! items.length ) {
		return null;
	}
	return (
		<Section title={ __( 'These findings may belong together', 'alastor' ) } description={ __( 'Grouped by object, place, time and evidence. It is a suggestion, so look before you open an incident.', 'alastor' ) }>
			<ul className="al-incidents-groups">
				{ items.slice( 0, 6 ).map( ( g ) => (
					<li key={ g.key }>
						<div>
							<p className="al-row"><Severity level={ g.severity } /><strong>{ g.title }</strong></p>
							<ul className="al-bullets al-dim">{ g.why.slice( 0, 4 ).map( ( w ) => <li key={ w }>{ w }</li> ) }</ul>
							<details>
								<summary>{ sprintf( /* translators: %d: number */ _n( 'Show %d finding', 'Show %d findings', g.finding_ids.length, 'alastor' ), g.finding_ids.length ) }</summary>
								{ g.why.length > 4 && <ul className="al-bullets al-dim">{ g.why.slice( 4 ).map( ( w ) => <li key={ w }>{ w }</li> ) }</ul> }
								<ul className="al-incidents-members">{ g.findings.map( ( f ) => <li key={ f.id }><Link to={ `/findings/${ f.id }` } quiet>{ f.title }</Link><ObjectName type={ f.object_type } value={ f.object } short /></li> ) }</ul>
							</details>
						</div>
						<Button onClick={ () => setOpen( g ) }>{ __( 'Open incident', 'alastor' ) }</Button>
					</li>
				) ) }
			</ul>
			<IncidentDialog ids={ open?.finding_ids || [] } suggested={ open?.title } open={ !! open } onClose={ () => setOpen( null ) } />
		</Section>
	);
}

function List() {
	const { query, go } = useRoute();
	const set = ( q ) => go( q, { replace: true } );
	return (
		<div className="al-stack al-stack--loose">
			<div>
				<Toolbar>
					<Search value={ query.search } onChange={ ( search ) => set( { search } ) } placeholder={ __( 'Search incidents', 'alastor' ) } />
					<Filter label={ __( 'Status', 'alastor' ) } value={ query.status } onChange={ ( status ) => set( { status } ) } options={ [ { value: 'open', label: __( 'Open', 'alastor' ), mark: <Status value="open" /> }, { value: 'closed', label: __( 'Closed', 'alastor' ), mark: <Status value="closed" /> } ] } />
				</Toolbar>
				<DataTable label={ __( 'Incidents', 'alastor' ) } path="/incidents" params={ { search: query.search, status: query.status } } syncUrl sort={ { by: 'created_at', dir: 'desc' } }
					filtered={ !! ( query.search || query.status ) } onClearFilters={ () => set( { search: '', status: '' } ) }
					empty={ <Empty art="still" title={ __( 'No incidents', 'alastor' ) } action={ <Button href="/findings">{ __( 'Go to Findings', 'alastor' ) }</Button> }>{ __( 'When something needs more than one step, select its findings and open an incident. ALASTOR then keeps the evidence, guides you through the clean-up and writes the report.', 'alastor' ) }</Empty> }
					rowLabel={ ( r ) => r.title } onRow={ ( r ) => go( `/incidents/${ r.id }` ) }
					columns={ [
						{ id: 'title', label: __( 'Incident', 'alastor' ), sortable: true, firstDir: 'asc', lines: 2, render: ( r ) => <Cell title={ r.title } to={ `/incidents/${ r.id }` } detail={ sprintf( /* translators: 1: number open, 2: total */ __( '%1$d of %2$d findings open', 'alastor' ), r.findings_open, r.findings_total ) } /> },
						{ id: 'severity', label: __( 'Severity', 'alastor' ), width: 110, priority: 2, render: ( r ) => ( r.severity ? <Severity level={ r.severity } /> : '\u2013' ) },
						{ id: 'status', label: __( 'Status', 'alastor' ), sortable: true, width: 200, priority: 2, render: ( r ) => <Status value={ r.status }>{ r.outcome_label || undefined }</Status> },
						{ id: 'created_at', label: __( 'Opened', 'alastor' ), sortable: true, width: 130, priority: 3, nowrap: true, render: ( r ) => <Time value={ r.created_at } /> },
						{ id: 'updated_at', label: __( 'Last change', 'alastor' ), sortable: true, width: 130, priority: 4, nowrap: true, render: ( r ) => <Time value={ r.updated_at } /> },
					] } />
			</div>
			<Suggestions />
		</div>
	);
}

function LockdownPage() {
	const state = useApi( '/incident/lockdown' );
	return (
		<Load state={ state }>{ ( d ) => (
			<div className="al-stack al-stack--loose">
				{ d.disabled && <Notice tone="warning">{ __( 'ALASTOR_DISABLE is set in wp-config.php, so a lockdown would do nothing.', 'alastor' ) }</Notice> }
				{ d.on ? (
					<Section title={ __( 'The site is locked', 'alastor' ) } description={ sprintf( /* translators: 1: date, 2: person */ __( 'Since %1$s, started by %2$s.', 'alastor' ), fmt.datetime( d.since ), d.by ) } actions={ <LockdownEnd /> }>
						<ul className="al-bullets">
							<li>{ sprintf( /* translators: %s: names */ __( 'Only %s can sign in.', 'alastor' ), d.allowed.join( ', ' ) ) }</li>
							<li>{ sprintf( /* translators: %d: number */ _n( '%d other account was signed out.', '%d other accounts were signed out.', d.signed_out, 'alastor' ), d.signed_out ) }</li>
							<li>{ d.firewall === 'block' ? __( 'The firewall blocks attacks.', 'alastor' ) : __( 'The firewall was not changed.', 'alastor' ) }</li>
							<li>{ d.until ? sprintf( /* translators: %s: date */ __( 'It ends by itself on %s.', 'alastor' ), fmt.datetime( d.until ) ) : __( 'It stays on until you end it.', 'alastor' ) }</li>
						</ul>
					</Section>
				) : (
					<Section title={ __( 'Lock the site in an emergency', 'alastor' ) } description={ __( 'Use it when somebody unknown is signed in, or files change while you look. You see exactly what happens before it starts.', 'alastor' ) }>
						<div className="al-stack">
							<ul className="al-bullets">
								<li>{ __( 'Everyone but you is signed out and cannot sign in again.', 'alastor' ) }</li>
								<li>{ __( 'The plugin and theme editors are off, and nobody can become an administrator.', 'alastor' ) }</li>
								<li>{ __( 'Pages for visitors keep working. Customer accounts do not, for as long as it lasts.', 'alastor' ) }</li>
							</ul>
							<LockdownStart defaultHours={ d.default_hours } />
						</div>
					</Section>
				) }
				<Section title={ __( 'If you lock yourself out', 'alastor' ) }>
					<ul className="al-bullets al-dim">
						<li>{ __( 'Use the recovery link on the login page. It is sent to the email address of an administrator.', 'alastor' ) }</li>
						<li>{ __( 'Or run "wp alastor unlock" on the server.', 'alastor' ) }</li>
						<li>{ __( 'Or add define( \'ALASTOR_DISABLE\', true ); to wp-config.php.', 'alastor' ) }</li>
					</ul>
				</Section>
			</div>
		) }</Load>
	);
}

function WatchPage() {
	const state = useApi( '/incidents/watches' );
	const [ ending, setEnding ] = useState( null );
	const stop = useAction( ( id ) => api.post( `/incidents/watches/${ id }/stop` ) );
	return (
		<Load state={ state } isEmpty={ ( d ) => ! d.items.length } empty={ <Empty title={ __( 'Nothing is being watched', 'alastor' ) }>{ __( 'After a clean-up step, ALASTOR looks at the same places again after 1 hour, 1 day and 7 days, and tells you if something came back.', 'alastor' ) }</Empty> }>{ ( d ) => (
			<ul className="al-incidents-watches">
				{ d.items.map( ( w ) => (
					<li key={ w.id }>
						<div className="al-row al-row--between">
							<h2>{ w.incident_id ? <Link to={ `/incidents/${ w.incident_id }?tab=checks` } quiet>{ sprintf( /* translators: %d: number */ __( 'Incident %d', 'alastor' ), w.incident_id ) }</Link> : sprintf( /* translators: %s: date */ __( 'Clean-up of %s', 'alastor' ), fmt.datetime( w.started_at ) ) }</h2>
							{ w.state === 'active' ? <Button size="sm" onClick={ () => setEnding( w ) }>{ __( 'Stop watching', 'alastor' ) }</Button> : <span className="al-dim">{ w.state === 'done' ? __( 'Finished', 'alastor' ) : __( 'Stopped', 'alastor' ) }</span> }
						</div>
						<Stages watch={ w } />
						<details>
							<summary>{ sprintf( /* translators: %d: number */ _n( '%d place', '%d places', w.indicators.length, 'alastor' ), w.indicators.length ) }</summary>
							<ul className="al-incidents-members">{ w.indicators.map( ( i ) => <li key={ i.finding_id }><Link to={ `/findings/${ i.finding_id }` } quiet>{ i.title }</Link><ObjectName type={ i.object_type } value={ i.object } short /></li> ) }</ul>
						</details>
					</li>
				) ) }
				<Ask open={ !! ending } onClose={ () => setEnding( null ) } title={ __( 'Stop watching?', 'alastor' ) } confirmLabel={ __( 'Stop watching', 'alastor' ) } onConfirm={ () => stop.run( ending.id ).then( refreshAll, toast.error ).finally( () => setEnding( null ) ) }>{ __( 'The remaining checks are not made. Results so far stay.', 'alastor' ) }</Ask>
			</ul>
		) }</Load>
	);
}

const SettingsPage = () => (
	<SettingsForm module="incident" fields={ [
		{ id: 'auto_watch', group: __( 'After a clean-up', 'alastor' ), type: 'switch', label: __( 'Look at the same places again', 'alastor' ), help: __( 'After 1 hour, 1 day and 7 days.', 'alastor' ) },
		{ id: 'health_check', group: __( 'During a clean-up', 'alastor' ), type: 'switch', label: __( 'Open the site before and after a file changes', 'alastor' ), help: __( 'If the home page or the login page stops working, the file goes back at once.', 'alastor' ), warning: ( v ) => ( v.health_check ? '' : __( 'Without it, a clean-up step can leave the site broken until you restore the file.', 'alastor' ) ) },
		{ id: 'evidence_copy_mb', group: __( 'Evidence', 'alastor' ), type: 'number', label: __( 'Largest file to copy', 'alastor' ), unit: 'MB', min: 1, max: 100, help: __( 'For larger files only the hash and the details are kept.', 'alastor' ), validate: ( v ) => ( v >= 1 && v <= 100 ? '' : __( 'Enter 1 to 100.', 'alastor' ) ) },
		{ id: 'lockdown_hours', group: __( 'Lockdown', 'alastor' ), type: 'select', label: __( 'Usual length', 'alastor' ), help: __( 'You can choose another length each time.', 'alastor' ), options: [ { value: 1, label: __( '1 hour', 'alastor' ) }, { value: 4, label: __( '4 hours', 'alastor' ) }, { value: 24, label: __( '24 hours', 'alastor' ) }, { value: 72, label: __( '3 days', 'alastor' ) }, { value: 0, label: __( 'Until I end it', 'alastor' ) } ] },
	] } />
);

const TABS = () => [
	{ id: 'list', label: __( 'Incidents', 'alastor' ), to: '/incidents' },
	{ id: 'plan', label: __( 'Clean-up assistant', 'alastor' ), to: '/incidents/plan' },
	{ id: 'lockdown', label: __( 'Lockdown', 'alastor' ), to: '/incidents/lockdown' },
	{ id: 'watch', label: __( 'Return watch', 'alastor' ), to: '/incidents/watch' },
	{ id: 'settings', label: __( 'Settings', 'alastor' ), to: '/incidents/settings' },
];

function IncidentsScreen() {
	const { parts } = useRoute();
	const numeric = /^\d+$/.test( parts[ 0 ] || '' );
	const lock = useApi( numeric ? null : '/incident/lockdown' );
	if ( numeric ) {
		return parts[ 1 ] === 'report' ? <Report id={ Number( parts[ 0 ] ) } /> : <Incident key={ parts[ 0 ] } id={ Number( parts[ 0 ] ) } />;
	}
	const tab = TABS().some( ( t ) => t.id === parts[ 0 ] ) ? parts[ 0 ] : 'list';
	return (
		<Page
			title={ __( 'Incident response', 'alastor' ) }
			intro={ __( 'Contain the problem, clean it up, close the way in and check that it stays gone.', 'alastor' ) }
			tabs={ <Tabs label={ __( 'Incident response', 'alastor' ) } value={ tab } items={ TABS() } /> }
		>
			{ tab === 'list' && lock.data?.on && <LockdownNote state={ lock.data } /> }
			{ tab === 'list' && <List /> }
			{ tab === 'plan' && <CleanupPlan defaultHours={ lock.data?.default_hours } /> }
			{ tab === 'lockdown' && <LockdownPage /> }
			{ tab === 'watch' && <WatchPage /> }
			{ tab === 'settings' && <SettingsPage /> }
		</Page>
	);
}

export default {
	id: 'incidents',
	group: 'operations',
	order: 10,
	label: __( 'Incident response', 'alastor' ),
	icon: 'incidents',
	keywords: 'hacked clean up cleanup lockdown emergency report timeline evidence',
	component: IncidentsScreen,
	pages: [
		{ to: '/incidents/plan', label: __( 'Clean-up assistant', 'alastor' ), icon: 'list' },
		{ to: '/incidents/lockdown', label: __( 'Lockdown', 'alastor' ), icon: 'lock' },
		{ to: '/incidents/watch', label: __( 'Return watch', 'alastor' ), icon: 'refresh' },
	],
};
