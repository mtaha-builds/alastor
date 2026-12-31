/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Ask, Button, Checkbox, Code, DataTable, Dialog, Empty, ErrorState, Field, KeyValue, Load, Notice, Section, Tag, Textarea, Time, api, fmt, toast, useAction, useApi } from '../../kit';
import { TaskState, refresh } from './common';

/** Exactly the data of a report, as the server would send it now. */
function Sent() {
	const [ open, setOpen ] = useState( false );
	const state = useApi( open ? '/fleet/link/sent' : '' );
	return (
		<>
			<Button icon="eye" onClick={ () => setOpen( true ) }>{ __( 'See exactly what is sent', 'alastor' ) }</Button>
			<Dialog open={ open } onClose={ () => setOpen( false ) } size="lg" title={ __( 'A report of this site', 'alastor' ) } description={ __( 'This is a complete report with the data of this moment. The list of rights and the results of tasks are added to it.', 'alastor' ) }>
				<Load state={ state }>{ ( d ) => <Code block copy maxHeight={ 460 } label={ __( 'Content of a report', 'alastor' ) }>{ JSON.stringify( d.status, null, 2 ) }</Code> }</Load>
			</Dialog>
		</>
	);
}

export function RightsList( { rights, value, onChange, asks, disabled } ) {
	return (
		<div className="al-stack">
			{ rights.map( ( r ) => (
				<div key={ r.id } className="al-fleet-right">
					{ r.fixed ? <div className="al-fleet-fixed"><div>{ r.label }</div><div className="al-dim">{ r.help }</div></div> : <Checkbox label={ r.label } help={ r.help } checked={ value.includes( r.id ) } disabled={ disabled } onChange={ ( on ) => onChange( rights.map( ( x ) => x.id ).filter( ( x ) => ( x === r.id ? on : value.includes( x ) ) ) ) } /> }
					{ r.fixed && <Tag>{ __( 'Always part of a connection', 'alastor' ) }</Tag> }
					{ ! r.fixed && asks?.includes( r.id ) && <Tag>{ __( 'The hub asks for this', 'alastor' ) }</Tag> }
				</div>
			) ) }
		</div>
	);
}

/** Two steps: read the code without contacting anyone, then choose the rights and connect. */
export function Connect( { rights } ) {
	const [ code, setCode ] = useState( '' );
	const [ found, setFound ] = useState( null );
	const [ give, setGive ] = useState( [] );
	const read = useAction( () => api.post( '/fleet/link/read', { code } ) );
	const join = useAction( () => api.post( '/fleet/link', { code, rights: give } ) );
	const look = async ( e ) => {
		e.preventDefault();
		try {
			setFound( await read.run() );
			setGive( [] );
			join.reset();
		} catch {} // Shown at the field.
	};
	const connect = async () => {
		try {
			const out = await join.run();
			toast.ok( out.message );
			refresh();
		} catch {} // Shown below.
	};
	if ( ! found ) {
		return (
			<form onSubmit={ look } className="al-stack">
				<Field label={ __( 'Connection code', 'alastor' ) } help={ __( 'You get it from whoever looks after the hub. It works once and for 30 minutes. Reading it here contacts nobody.', 'alastor' ) } error={ read.error?.message }>
					<Textarea mono rows={ 4 } value={ code } onChange={ setCode } autoComplete="off" spellCheck={ false } />
				</Field>
				<div className="al-row"><Button type="submit" variant="primary" busy={ read.busy } disabled={ ! code.trim() }>{ __( 'Read the code', 'alastor' ) }</Button><Sent /></div>
			</form>
		);
	}
	return (
		<div className="al-stack al-stack--loose">
			<KeyValue items={ [
				{ label: __( 'Hub', 'alastor' ), value: found.name },
				{ label: __( 'Address', 'alastor' ), value: found.host, help: __( 'Connect only when you know this address and trust the people behind it.', 'alastor' ) },
				{ label: __( 'Key of the hub', 'alastor' ), value: <Code>{ found.key }</Code>, help: __( 'The hub shows the same characters next to the code.', 'alastor' ) },
				{ label: __( 'Code valid until', 'alastor' ), value: fmt.time( found.until ) },
			] } />
			<Field group label={ __( 'What you allow', 'alastor' ) } help={ __( 'This site keeps the list and checks it itself. You can change it here at any time. The hub never gets a login, access to files or a way to run code.', 'alastor' ) }>
				<RightsList rights={ rights } value={ give } onChange={ setGive } asks={ found.asks } disabled={ join.busy } />
			</Field>
			{ join.error && <ErrorState compact error={ join.error } /> }
			<div className="al-row">
				<Button variant="primary" icon="link" busy={ join.busy } onClick={ connect }>{ sprintf( /* translators: %s: name of the hub. */ __( 'Connect to %s', 'alastor' ), found.name ) }</Button>
				<Button variant="quiet" disabled={ join.busy } onClick={ () => setFound( null ) }>{ __( 'Use another code', 'alastor' ) }</Button>
				<Sent />
			</div>
		</div>
	);
}

/** This site is connected: rights, last contact, what the hub did here, and the way out. */
export function Member( { link, rights } ) {
	const [ give, setGive ] = useState( null );
	const [ asking, setAsking ] = useState( false );
	const save = useAction( ( list ) => api.put( '/fleet/link/rights', { rights: list } ) );
	const send = useAction( () => api.post( '/fleet/link/contact' ) );
	const leave = useAction( () => api.delete( '/fleet/link' ) );
	const now = give || link.rights;
	const plain = ( list ) => list.filter( ( r ) => r !== 'status' ).sort().join();
	const changed = !! give && plain( give ) !== plain( link.rights );
	const run = async ( action, arg, text ) => {
		try {
			const out = await action.run( arg );
			toast.ok( text || out.message );
			setGive( null );
		} catch ( e ) {
			toast.error( e );
		}
		refresh();
	};
	return (
		<>
			{ link.error && <Notice tone="warning" title={ __( 'This site does not reach the hub', 'alastor' ) }>{ link.error }</Notice> }
			<Section title={ __( 'Connection', 'alastor' ) } actions={ <><Button icon="send" busy={ send.busy } onClick={ () => run( send ) }>{ __( 'Send a report now', 'alastor' ) }</Button><Sent /></> }>
				<KeyValue items={ [
					{ label: __( 'Hub', 'alastor' ), value: `${ link.hub } (${ link.host })` },
					{ label: __( 'Last report that arrived', 'alastor' ), value: <Time value={ link.last_ok } />, help: __( 'This site reports every 15 minutes when WordPress runs its scheduled tasks. On a site with few visitors that can take longer.', 'alastor' ) },
					{ label: __( 'Connected since', 'alastor' ), value: fmt.date( link.paired_at ) },
					{ label: __( 'Key of the hub', 'alastor' ), value: <Code>{ link.hub_key }</Code> },
					{ label: __( 'Key of this site', 'alastor' ), value: <Code>{ link.site_key }</Code> },
				] } />
			</Section>
			<Section title={ __( 'What you allow', 'alastor' ) } description={ __( 'A change counts on this site at once, also when the hub cannot be reached.', 'alastor' ) }>
				<div className="al-stack">
					<RightsList rights={ rights } value={ now } onChange={ setGive } disabled={ save.busy } />
					<div className="al-row">
						<Button variant="primary" busy={ save.busy } disabled={ ! changed } onClick={ () => run( save, give, __( 'Rights saved', 'alastor' ) ) }>{ __( 'Save rights', 'alastor' ) }</Button>
						{ changed && <Button variant="quiet" disabled={ save.busy } onClick={ () => setGive( null ) }>{ __( 'Discard', 'alastor' ) }</Button> }
					</div>
				</div>
			</Section>
			<Section title={ __( 'What the hub did here', 'alastor' ) } description={ __( 'The last 50 tasks from the hub, also those this site refused.', 'alastor' ) }>
				<DataTable label={ __( 'Tasks from the hub', 'alastor' ) } rows={ link.log } perPage={ 10 } rowLabel={ ( r ) => r.what || r.kind } empty={ <Empty compact title={ __( 'No task yet', 'alastor' ) }>{ __( 'The hub has not asked this site for anything.', 'alastor' ) }</Empty> } columns={ [
					{ id: 'what', label: __( 'Task', 'alastor' ), lines: 2, render: ( r ) => <div><div>{ r.what || r.kind }</div><div className="al-dim">{ r.message }</div></div> },
					{ id: 'state', label: __( 'Result', 'alastor' ), width: 180, render: ( r ) => <TaskState value={ r.state } /> },
					{ id: 'at', label: __( 'When', 'alastor' ), width: 150, priority: 2, render: ( r ) => <Time value={ r.at } /> },
				] } />
			</Section>
			<Section title={ __( 'Disconnect', 'alastor' ) } description={ __( 'This site stops reporting, does no more tasks and deletes its key. What the hub has stored stays there until it is removed there.', 'alastor' ) }>
				<div><Button variant="danger" busy={ leave.busy } onClick={ () => setAsking( true ) }>{ __( 'Disconnect', 'alastor' ) }</Button></div>
				<Ask open={ asking } danger title={ __( 'Disconnect from the hub?', 'alastor' ) } confirmLabel={ __( 'Disconnect', 'alastor' ) } onClose={ () => setAsking( false ) } onConfirm={ () => {
					setAsking( false );
					run( leave );
				} }><p>{ __( 'To connect again you need a new code. Settings that the hub made stricter stay as they are.', 'alastor' ) }</p></Ask>
			</Section>
		</>
	);
}
