/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Button, Cell, DataTable, Empty, Filter, Load, Page, Search, Section, SettingsForm, Tabs, Time, Toolbar, fmt, useApi, useRoute } from '../../kit';
import NewTicket from './New';
import Ticket from './Ticket';
import { Places, Priority, TicketStatus } from './parts';
import './style.scss';

function List( { info, onNew } ) {
	const { query, go } = useRoute();
	const set = ( q ) => go( q, { replace: true } );
	const filtered = !! ( query.search || query.status || query.priority || query.assignee );
	return (
		<div>
			<Toolbar>
				<Search value={ query.search } onChange={ ( search ) => set( { search } ) } placeholder={ __( 'Search tickets', 'alastor' ) } />
				<Filter label={ __( 'Status', 'alastor' ) } value={ query.status } onChange={ ( status ) => set( { status } ) } options={ [ { value: 'open', label: __( 'Open', 'alastor' ) }, { value: 'closed', label: __( 'Closed', 'alastor' ) } ] } />
				<Filter label={ __( 'Priority', 'alastor' ) } value={ query.priority } onChange={ ( priority ) => set( { priority } ) } options={ info.rules.map( ( r ) => ( { value: r.level, label: r.label } ) ) } />
				<Filter label={ __( 'Person in charge', 'alastor' ) } value={ query.assignee } onChange={ ( assignee ) => set( { assignee } ) } options={ [ { value: 'me', label: __( 'Me', 'alastor' ) }, ...info.people.filter( ( p ) => p.id !== info.me ).map( ( p ) => ( { value: String( p.id ), label: p.name } ) ) ] } />
			</Toolbar>
			<DataTable label={ __( 'Tickets', 'alastor' ) } path="/desk/tickets" params={ { search: query.search, status: query.status, priority: query.priority, assignee: query.assignee } } syncUrl sort={ { by: 'updated_at', dir: 'desc' } }
				filtered={ filtered } onClearFilters={ () => set( { search: '', status: '', priority: '', assignee: '' } ) }
				empty={ <Empty art="book" title={ __( 'No tickets', 'alastor' ) } action={ <Button onClick={ onNew }>{ __( 'New ticket', 'alastor' ) }</Button> }>{ __( 'A ticket keeps everything about one problem together: who does what, a record from before the clean-up, help from outside and the final checks.', 'alastor' ) }</Empty> }
				rowLabel={ ( r ) => r.title } onRow={ ( r ) => go( `/desk/${ r.id }` ) }
				columns={ [
					{ id: 'title', label: __( 'Ticket', 'alastor' ), sortable: true, firstDir: 'asc', lines: 2, render: ( r ) => <Cell title={ r.title } to={ `/desk/${ r.id }` } detail={ r.unread ? `${ r.kind_label }, ${ __( 'new answer', 'alastor' ) }` : r.kind_label } /> },
					{ id: 'priority', label: __( 'Priority', 'alastor' ), sortable: true, width: 110, render: ( r ) => <Priority level={ r.priority } label={ r.priority_label } /> },
					{ id: 'status', label: __( 'Status', 'alastor' ), sortable: true, width: 140, priority: 2, render: ( r ) => <TicketStatus ticket={ r } /> },
					{ id: 'assignee', label: __( 'In charge', 'alastor' ), width: 130, priority: 3, render: ( r ) => r.assignee || '\u2013' },
					{ id: 'due_at', label: __( 'Due', 'alastor' ), sortable: true, firstDir: 'asc', width: 150, priority: 3, nowrap: true, render: ( r ) => ( r.due_at ? <span>{ r.late && `${ __( 'Overdue', 'alastor' ) }, ` }{ fmt.shortDay( r.due_at ) }</span> : '\u2013' ) },
					{ id: 'updated_at', label: __( 'Last change', 'alastor' ), sortable: true, width: 130, priority: 4, nowrap: true, render: ( r ) => <Time value={ r.updated_at } /> },
				] } />
		</div>
	);
}

const Rules = ( { info } ) => (
	<Section title={ __( 'How the priority is decided', 'alastor' ) } description={ __( 'The first rule that fits counts. You can set another priority in the ticket.', 'alastor' ) }>
		<dl className="al-desk-rules">{ info.rules.map( ( r ) => <div key={ r.level }><dt><Priority level={ r.level } label={ r.label } /></dt><dd>{ r.text }</dd></div> ) }</dl>
	</Section>
);

const SettingsPage = () => (
	<SettingsForm module="desk" fields={ [
		{ id: 'hold', group: __( 'Before the clean-up', 'alastor' ), type: 'switch', label: __( 'Repairs wait for the record', 'alastor' ), help: __( 'While a ticket about a hacked site is open, the repair buttons of ALASTOR work only after a record was made.', 'alastor' ), warning: ( v ) => ( v.hold ? '' : __( 'A repair can then remove traces before they are recorded.', 'alastor' ) ) },
		{ id: 'mail_people', group: __( 'Email', 'alastor' ), type: 'switch', label: __( 'Tell the person in charge', 'alastor' ), help: __( 'About a new ticket, an answer of a helper and a due time.', 'alastor' ) },
		{ id: 'mail_seal', group: __( 'Email', 'alastor' ), type: 'switch', label: __( 'Send the fingerprint of each record', 'alastor' ), help: __( 'A copy outside the site shows later whether somebody changed the record.', 'alastor' ) },
		{ id: 'invite_days', group: __( 'Help from outside', 'alastor' ), type: 'number', label: __( 'Invitations end after', 'alastor' ), unit: __( 'days', 'alastor' ), min: 1, max: 14, validate: ( v ) => ( v >= 1 && v <= 14 ? '' : __( 'Enter 1 to 14.', 'alastor' ) ) },
	] } />
);

function DeskScreen() {
	const { parts } = useRoute();
	const [ creating, setCreating ] = useState( false );
	const info = useApi( '/desk' );
	if ( /^\d+$/.test( parts[ 0 ] || '' ) ) {
		return info.data ? <Ticket key={ parts[ 0 ] } id={ Number( parts[ 0 ] ) } info={ info.data } /> : <Page title={ __( 'Ticket', 'alastor' ) }><Load state={ info }>{ () => null }</Load></Page>;
	}
	const tab = [ 'help', 'rules', 'settings' ].includes( parts[ 0 ] ) ? parts[ 0 ] : 'list';
	return (
		<Page
			title={ __( 'Incident desk', 'alastor' ) }
			intro={ __( 'From the first suspicion to the final checks. You and the people you choose do the work: ALASTOR has no staff.', 'alastor' ) }
			actions={ info.data && tab === 'list' && <Button variant="primary" icon="plus" onClick={ () => setCreating( true ) }>{ __( 'New ticket', 'alastor' ) }</Button> }
			tabs={ <Tabs label={ __( 'Incident desk', 'alastor' ) } value={ tab } items={ [
				{ id: 'list', label: __( 'Tickets', 'alastor' ), to: '/desk' },
				{ id: 'help', label: __( 'Free places for help', 'alastor' ), to: '/desk/help' },
				{ id: 'rules', label: __( 'Priority rules', 'alastor' ), to: '/desk/rules' },
				{ id: 'settings', label: __( 'Settings', 'alastor' ), to: '/desk/settings' },
			] } /> }
		>
			<Load state={ info }>{ ( d ) => (
				<>
					{ tab === 'list' && <List info={ d } onNew={ () => setCreating( true ) } /> }
					{ tab === 'help' && <div className="al-stack"><p className="al-dim">{ sprintf( /* translators: %s: date */ __( 'These places cost nothing. None of them belongs to ALASTOR, and none has to answer. Addresses last checked on %s.', 'alastor' ), d.places_at ) }</p><Places data={ d } /></div> }
					{ tab === 'rules' && <Rules info={ d } /> }
					{ tab === 'settings' && <SettingsPage /> }
					<NewTicket info={ d } open={ creating } onClose={ () => setCreating( false ) } />
				</>
			) }</Load>
		</Page>
	);
}

export default {
	id: 'desk',
	group: 'operations',
	order: 12,
	label: __( 'Incident desk', 'alastor' ),
	icon: 'list',
	keywords: __( 'ticket task helper invite hacked record evidence statement clean forum cert due reminder', 'alastor' ),
	component: DeskScreen,
	pages: [
		{ to: '/desk/help', label: __( 'Free places for help', 'alastor' ), icon: 'help' },
		{ to: '/desk/settings', label: __( 'Incident desk settings', 'alastor' ), icon: 'settings' },
	],
};
