/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Button, Cell, Checkbox, Confidence, ConfirmAction, DataTable, Dialog, Empty, ErrorState, Field, Filter, Hash, Icon, Input, KeyValue, Link, Load, Menu, Notice, Page, Search, Section, Select, Severity, Skeleton, Status, Tabs, Tag, Textarea, Time, Timeline, Toolbar, api, fmt, toast, useAction, useApi, useRoute } from '../../kit';
import { EVIDENCE_WHY, ObjectName, refreshAll } from '../findings/shared';
import { BackupConfirm, LockdownNote, LockdownStart, Result, Stages, checkText, stageLabel } from './parts';
import { GoBack } from '../backups/last';
import { CleanupPlan } from './plan';

const PHASES = () => [
	[ 'contain', __( 'Contain', 'alastor' ), __( 'Stop it from getting worse and keep what you can learn from.', 'alastor' ) ],
	[ 'clean', __( 'Clean', 'alastor' ), __( 'Take out what does not belong.', 'alastor' ) ],
	[ 'doors', __( 'Close the doors', 'alastor' ), __( 'Make sure the same way in no longer works.', 'alastor' ) ],
	[ 'verify', __( 'Verify', 'alastor' ), __( 'Look again, now and later.', 'alastor' ) ],
];

/** One request that answers with the whole incident. */
function useChange( id, setData ) {
	const [ busy, setBusy ] = useState( '' );
	const run = async ( name, path, body, text ) => {
		setBusy( name );
		try {
			const out = await api.post( `/incidents/${ id }/${ path }`, body, { timeout: 120000 } );
			if ( out?.guide ) {
				setData( out );
			}
			refreshAll();
			toast.ok( typeof text === 'function' ? text( out ) : text );
			return out;
		} catch ( e ) {
			toast.error( e );
			return null;
		} finally {
			setBusy( '' );
		}
	};
	return { busy, run };
}

function StepNote( { step, onClose, onSave } ) {
	const [ note, setNote ] = useState( '' );
	useEffect( () => setNote( '' ), [ step ] );
	return (
		<Dialog open={ !! step } onClose={ onClose } size="sm" title={ step?.title } description={ __( 'You confirm this yourself. ALASTOR cannot check it.', 'alastor' ) } onSubmit={ () => onSave( note ) } footer={
			<>
				<Button onClick={ onClose }>{ __( 'Cancel', 'alastor' ) }</Button>
				<Button type="submit" variant="primary">{ __( 'Mark as done', 'alastor' ) }</Button>
			</>
		}>
			<Field label={ __( 'Note for the report', 'alastor' ) } optional><Textarea rows={ 3 } value={ note } onChange={ setNote } maxLength={ 1000 } data-autofocus /></Field>
		</Dialog>
	);
}

function Guide( { d, change, closed } ) {
	const [ noting, setNoting ] = useState( null );
	const { go } = useRoute();
	const buttons = ( s ) => {
		if ( closed && ! [ 'recheck', 'watch' ].includes( s.action ) ) {
			return null;
		}
		switch ( s.action ) {
			case 'evidence':
				return <Button size="sm" busy={ change.busy === 'evidence' } onClick={ () => change.run( 'evidence', 'evidence', {}, __( 'The present state was kept', 'alastor' ) ) }>{ s.done ? __( 'Keep it again', 'alastor' ) : __( 'Keep evidence', 'alastor' ) }</Button>;
			case 'backup':
				return <><GoBack size="sm" />{ ! s.done && <BackupConfirm size="sm" /> }</>;
			case 'lockdown':
				return ! d.lockdown.on && <LockdownStart size="sm" variant="default" incidentId={ d.id } defaultHours={ d.lockdown.default_hours } />;
			case 'plan':
				return ! s.done && <Button size="sm" onClick={ () => go( { tab: 'clean' } ) }>{ __( 'Go to the clean-up', 'alastor' ) }</Button>;
			case 'recheck':
				return <Button size="sm" icon="refresh" busy={ change.busy === 'recheck' } onClick={ () => change.run( 'recheck', 'recheck', {}, checkText ) }>{ __( 'Check again now', 'alastor' ) }</Button>;
			case 'watch':
				return d.watch?.state !== 'active' && <Button size="sm" busy={ change.busy === 'watch' } onClick={ () => change.run( 'watch', 'watch', {}, __( 'The return watch has started', 'alastor' ) ) }>{ __( 'Start watch', 'alastor' ) }</Button>;
			default:
				return null;
		}
	};
	return (
		<div className="al-stack al-stack--loose al-incidents-phases">
			{ PHASES().map( ( [ id, title, text ], n ) => {
				const steps = d.guide.filter( ( s ) => s.phase === id );
				const left = steps.filter( ( s ) => ! s.done && ! s.optional ).length;
				return (
					<Section key={ id } title={ `${ n + 1 }. ${ title }` } description={ text } actions={ left === 0 ? <Tag plain tone="ok" shape="ok">{ __( 'Done', 'alastor' ) }</Tag> : <span className="al-dim">{ sprintf( /* translators: %d: number of steps */ __( '%d to do', 'alastor' ), left ) }</span> }>
						<ul className="al-incidents-guide">
							{ steps.map( ( s ) => (
								<li key={ s.id } className={ s.done ? 'is-done' : undefined }>
									{ s.manual ? <Checkbox hideLabel label={ s.title } checked={ s.done } disabled={ closed || change.busy === s.id } onChange={ ( on ) => ( on ? setNoting( s ) : change.run( s.id, 'step', { step: s.id, done: false }, __( 'Marked as not done', 'alastor' ) ) ) } />
										: <span className={ `al-incidents-guide__mark ${ s.done ? 'al-tone--ok' : 'al-dim' }` }><Icon name={ s.done ? 'check' : 'minus' } label={ s.done ? __( 'Done', 'alastor' ) : __( 'Not done', 'alastor' ) } /></span> }
									<div>
										<p className="al-incidents-guide__title">{ s.title }{ s.optional && <span className="al-dim"> { __( '(optional)', 'alastor' ) }</span> }</p>
										<p className="al-dim">{ s.text }</p>
										{ s.done && s.manual && <p>{ s.note && `${ s.note } ` }<span className="al-dim">{ s.done_by }, { fmt.datetime( s.done_at ) }</span></p> }
									</div>
									<div className="al-row">{ buttons( s ) }{ s.link && ! s.done && <Button size="sm" variant="quiet" href={ s.link } { ...( /^http/.test( s.link ) ? { target: '_blank', rel: 'noopener' } : {} ) }>{ s.link_label }</Button> }</div>
								</li>
							) ) }
						</ul>
					</Section>
				);
			} ) }
			<StepNote step={ noting } onClose={ () => setNoting( null ) } onSave={ ( note ) => {
				change.run( noting.id, 'step', { step: noting.id, done: true, note }, __( 'Marked as done', 'alastor' ) );
				setNoting( null );
			} } />
		</div>
	);
}

const SOURCES = () => ( { finding: __( 'Findings', 'alastor' ), file: __( 'File dates', 'alastor' ), user: __( 'Accounts', 'alastor' ), event: __( 'Activity log', 'alastor' ), action: __( 'Actions', 'alastor' ), step: __( 'Steps', 'alastor' ), note: __( 'Notes', 'alastor' ), status: __( 'Incident', 'alastor' ), watch: __( 'Checks', 'alastor' ) } );

function When( { d, change, closed } ) {
	const [ kinds, setKinds ] = useState( [] );
	const [ search, setSearch ] = useState( '' );
	const [ note, setNote ] = useState( '' );
	const [ count, setCount ] = useState( 100 );
	const all = d.timeline.items;
	const names = SOURCES();
	const list = all.filter( ( i ) => ( ! kinds.length || kinds.includes( i.source ) ) && ( ! search || `${ i.title } ${ i.detail } ${ i.actor }`.toLowerCase().includes( search.toLowerCase() ) ) );
	const items = list.slice( 0, count ).map( ( i ) => ( {
		...i,
		title: i.count > 1 ? `${ i.title } ${ sprintf( /* translators: %d: number */ __( '(%d times in this hour)', 'alastor' ), i.count ) }` : i.title,
		detail: [ i.detail, i.certain === false && i.source === 'file' ? __( 'File dates can be forged.', 'alastor' ) : '', i.outcome && i.outcome !== 'success' && i.outcome !== 'info' ? i.outcome_label || i.outcome : '' ].filter( Boolean ).join( ' \u00b7 ' ),
	} ) );
	return (
		<div className="al-stack">
			{ ! closed && (
				<form className="al-incidents-note" onSubmit={ async ( e ) => {
					e.preventDefault();
					if ( note.trim() && await change.run( 'note', 'note', { text: note }, __( 'Note added', 'alastor' ) ) ) {
						setNote( '' );
					}
				} }>
					<Field label={ __( 'Add a note', 'alastor' ) } hideLabel><Input value={ note } onChange={ setNote } placeholder={ __( 'Write down what you learned or decided', 'alastor' ) } maxLength={ 2000 } /></Field>
					<Button type="submit" busy={ change.busy === 'note' } disabled={ ! note.trim() }>{ __( 'Add note', 'alastor' ) }</Button>
				</form>
			) }
			<Toolbar>
				<Search value={ search } onChange={ setSearch } placeholder={ __( 'Search the timeline', 'alastor' ) } />
				<Filter label={ __( 'Show', 'alastor' ) } multiple value={ kinds } onChange={ setKinds } options={ Object.keys( names ).filter( ( k ) => all.some( ( i ) => i.source === k ) ).map( ( k ) => ( { value: k, label: names[ k ], count: all.filter( ( i ) => i.source === k ).length } ) ) } />
			</Toolbar>
			{ d.timeline.cut && <Notice tone="warning">{ __( 'There are more log entries in this period than can be shown. The oldest of them are left out. The activity log has all of them.', 'alastor' ) }</Notice> }
			<Timeline items={ items } empty={ <Empty noMatch onClear={ () => {
				setKinds( [] );
				setSearch( '' );
			} } /> } />
			{ list.length > count && <div><Button onClick={ () => setCount( count + 200 ) }>{ __( 'Show older entries', 'alastor' ) }</Button></div> }
		</div>
	);
}

function AddFindings( { id, open, onClose, onAdded } ) {
	const [ search, setSearch ] = useState( '' );
	const save = useAction( ( ids ) => api.post( `/incidents/${ id }/findings`, { finding_ids: ids } ) );
	return (
		<Dialog open={ open } onClose={ onClose } size="lg" title={ __( 'Add findings', 'alastor' ) } description={ __( 'Findings that already belong to an open incident are left out when you add them.', 'alastor' ) }>
			<Toolbar><Search value={ search } onChange={ setSearch } placeholder={ __( 'Title, path or rule', 'alastor' ) } /></Toolbar>
			<DataTable label={ __( 'Open findings', 'alastor' ) } path="/findings" params={ { status: [ 'open' ], search } } perPage={ 10 } dense selectable filtered={ !! search } onClearFilters={ () => setSearch( '' ) } rowLabel={ ( r ) => r.title }
				bulk={ ( rows ) => <Button size="sm" variant="primary" busy={ save.busy } onClick={ () => save.run( rows.map( ( r ) => r.id ) ).then( onAdded, toast.error ) }>{ __( 'Add to the incident', 'alastor' ) }</Button> }
				empty={ <Empty compact title={ __( 'No open findings', 'alastor' ) } /> }
				columns={ [
					{ id: 'severity', label: __( 'Severity', 'alastor' ), width: 100, priority: 2, render: ( r ) => <Severity level={ r.severity } /> },
					{ id: 'title', label: __( 'Finding', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ r.title } detail={ <ObjectName type={ r.object_type } value={ r.object } short /> } /> },
				] } />
		</Dialog>
	);
}

function What( { d, setData, closed } ) {
	const [ adding, setAdding ] = useState( false );
	const remove = useAction( ( f ) => api.delete( `/incidents/${ d.id }/findings/${ f.id }` ) );
	const { go } = useRoute();
	return (
		<Section title={ __( 'Findings of this incident', 'alastor' ) } actions={ ! closed && <Button icon="plus" onClick={ () => setAdding( true ) }>{ __( 'Add findings', 'alastor' ) }</Button> }>
			<DataTable label={ __( 'Findings of this incident', 'alastor' ) } rows={ d.findings } rowLabel={ ( r ) => r.title } onRow={ ( r ) => ! r.archived && go( `/findings/${ r.id }` ) }
				empty={ <Empty compact title={ __( 'No findings', 'alastor' ) } /> }
				columns={ [
					{ id: 'severity', label: __( 'Severity', 'alastor' ), width: 104, sortable: true, sortValue: ( r ) => [ 'info', 'low', 'medium', 'high', 'critical' ].indexOf( r.severity ), render: ( r ) => <Severity level={ r.severity } /> },
					{ id: 'title', label: __( 'Finding', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ r.title } to={ r.archived ? undefined : `/findings/${ r.id }` } detail={ <ObjectName type={ r.object_type } value={ r.object } short /> } /> },
					{ id: 'confidence', label: __( 'Confidence', 'alastor' ), width: 122, priority: 3, render: ( r ) => <Confidence level={ r.confidence } /> },
					{ id: 'status', label: __( 'Status', 'alastor' ), width: 136, priority: 2, render: ( r ) => <Status value={ r.status } /> },
					{ id: 'first_seen', label: __( 'First seen', 'alastor' ), width: 130, priority: 3, sortable: true, nowrap: true, render: ( r ) => <Time value={ r.first_seen } /> },
					! closed && { id: 'x', label: __( 'Remove', 'alastor' ), hideLabel: true, width: 52, align: 'end', render: ( r ) => <Menu label={ sprintf( /* translators: %s: title */ __( 'Actions for %s', 'alastor' ), r.title ) } items={ [ { label: __( 'Take out of the incident', 'alastor' ), icon: 'minus', onSelect: () => remove.run( r ).then( ( out ) => {
						setData( out );
						refreshAll();
					}, toast.error ) } ] } /> },
				].filter( Boolean ) } />
			<AddFindings id={ d.id } open={ adding } onClose={ () => setAdding( false ) } onAdded={ ( out ) => {
				setData( out );
				setAdding( false );
				refreshAll();
			} } />
		</Section>
	);
}

function Proof( { d } ) {
	return (
		<Section title={ __( 'Evidence', 'alastor' ) } description={ __( 'What each object looked like before it was changed. Every record has a checksum, so a later change to it shows. The key is on this site, so it is no legal proof.', 'alastor' ) }>
			<DataTable label={ __( 'Evidence', 'alastor' ) } rows={ d.evidence } sort={ { by: 'created_at', dir: 'desc' } } rowLabel={ ( r ) => r.object }
				empty={ <Empty compact title={ __( 'No evidence was kept yet', 'alastor' ) } /> }
				detail={ ( r ) => <KeyValue items={ [
					{ label: 'SHA-256', value: r.sha256 && <Hash value={ r.sha256 } full /> },
					{ label: __( 'Size', 'alastor' ), value: r.state.size !== undefined && fmt.bytes( r.state.size ) },
					{ label: __( 'Last changed', 'alastor' ), value: r.state.mtime && fmt.datetime( r.state.mtime ) },
					{ label: __( 'Permissions', 'alastor' ), value: r.state.perms },
					{ label: __( 'State', 'alastor' ), value: r.state.known === false ? __( 'Could not be looked up', 'alastor' ) : r.state.exists ? __( 'It was there', 'alastor' ) : __( 'It was not there', 'alastor' ) },
					{ label: __( 'Note', 'alastor' ), value: r.note },
				] } /> }
				columns={ [
					{ id: 'object', label: __( 'Object', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ <ObjectName type={ r.object_type } value={ r.object } short /> } detail={ EVIDENCE_WHY( r.why ) } /> },
					{ id: 'copy', label: __( 'Copy', 'alastor' ), width: 130, priority: 2, render: ( r ) => ( r.vault_id ? <Link to={ `/quarantine?id=${ r.vault_id }` }>{ __( 'Stored copy', 'alastor' ) }</Link> : <span className="al-dim">{ __( 'Details only', 'alastor' ) }</span> ) },
					{ id: 'intact', label: __( 'Record', 'alastor' ), width: 150, priority: 2, render: ( r ) => ( r.intact ? <Tag plain tone="ok" shape="ok">{ __( 'Unchanged', 'alastor' ) }</Tag> : <Tag plain tone="critical" shape="critical">{ __( 'Was changed', 'alastor' ) }</Tag> ) },
					{ id: 'created_at', label: __( 'Kept', 'alastor' ), sortable: true, width: 130, priority: 3, render: ( r ) => <Time value={ r.created_at } /> },
				] } />
		</Section>
	);
}

function Checks( { d, change } ) {
	const list = [ ...( d.watch?.checks || [] ) ].reverse();
	return (
		<div className="al-stack al-stack--loose">
			<Section title={ __( 'Return watch', 'alastor' ) } description={ __( 'Looks at the same places again and compares them with the state right after the clean-up.', 'alastor' ) } actions={ <Button icon="refresh" busy={ change.busy === 'recheck' } onClick={ () => change.run( 'recheck', 'recheck', {}, checkText ) }>{ __( 'Check again now', 'alastor' ) }</Button> }>
				{ d.watch ? <Stages watch={ d.watch } /> : <Empty compact title={ __( 'No check was made yet', 'alastor' ) }>{ __( 'The watch starts by itself after the first clean-up step, or when you check by hand.', 'alastor' ) }</Empty> }
			</Section>
			{ list.map( ( c ) => (
				<Section key={ c.checked_at + c.stage } level={ 3 } title={ `${ stageLabel( c.stage ) }: ${ checkText( c ) }` } description={ fmt.datetime( c.checked_at ) }>
					<DataTable label={ stageLabel( c.stage ) } rows={ c.items } rowKey="finding_id" dense perPage={ 10 } rowLabel={ ( r ) => r.object } columns={ [
						{ id: 'object', label: __( 'Object', 'alastor' ), render: ( r ) => <Link to={ `/findings/${ r.finding_id }` } quiet><ObjectName type={ r.object_type } value={ r.object } short /></Link> },
						{ id: 'state', label: __( 'Result', 'alastor' ), width: 130, render: ( r ) => <Result value={ r.state } /> },
						{ id: 'detail', label: __( 'What was seen', 'alastor' ), priority: 2, render: ( r ) => r.detail },
					] } />
				</Section>
			) ) }
		</div>
	);
}

function Close( { d, setData } ) {
	const [ open, setOpen ] = useState( false );
	const [ outcome, setOutcome ] = useState( '' );
	const [ summary, setSummary ] = useState( '' );
	const [ asking, setAsking ] = useState( false );
	const start = () => {
		const left = d.findings.some( ( f ) => f.open );
		setOutcome( left ? 'mitigated' : 'resolved' );
		setSummary( d.draft );
		setOpen( true );
	};
	const args = { outcome, summary: summary.trim() };
	return (
		<>
			<Button variant="primary" onClick={ start }>{ __( 'Close incident', 'alastor' ) }</Button>
			<Dialog open={ open && ! asking } onClose={ () => setOpen( false ) } title={ __( 'Close this incident', 'alastor' ) } onSubmit={ () => args.summary && setAsking( true ) } footer={
				<>
					<Button onClick={ () => setOpen( false ) }>{ __( 'Cancel', 'alastor' ) }</Button>
					<Button type="submit" variant="primary" disabled={ ! args.summary }>{ __( 'Continue', 'alastor' ) }</Button>
				</>
			}>
				<div className="al-stack">
					<Field label={ __( 'How did it end?', 'alastor' ) } help={ outcome === 'resolved' ? __( 'Needs every finding handled and a check after the clean-up.', 'alastor' ) : undefined }><Select value={ outcome } onChange={ setOutcome } options={ d.outcomes } /></Field>
					<Field label={ __( 'Closing summary', 'alastor' ) } help={ __( 'ALASTOR wrote this from its records. Correct it, and add the cause if you know it.', 'alastor' ) }><Textarea rows={ 10 } value={ summary } onChange={ setSummary } maxLength={ 8000 } /></Field>
				</div>
			</Dialog>
			{ asking && <ConfirmAction path={ `/incidents/${ d.id }/close` } args={ args } open onClose={ () => setAsking( false ) } title={ __( 'Close this incident?', 'alastor' ) } confirmLabel={ __( 'Close incident', 'alastor' ) } done={ __( 'Incident closed', 'alastor' ) } onDone={ ( out ) => {
				setData( out );
				setOpen( false );
				refreshAll();
			} } /> }
		</>
	);
}

function Rename( { d, open, onClose, setData } ) {
	const [ title, setTitle ] = useState( d.title );
	useEffect( () => setTitle( d.title ), [ open ] ); // eslint-disable-line react-hooks/exhaustive-deps
	const save = useAction( () => api.put( `/incidents/${ d.id }`, { title: title.trim() } ) );
	return (
		<Dialog open={ open } onClose={ onClose } size="sm" title={ __( 'Rename incident', 'alastor' ) } onSubmit={ () => title.trim() && save.run().then( ( out ) => {
			setData( out );
			refreshAll();
			onClose();
		}, () => {} ) } footer={ <><Button onClick={ onClose }>{ __( 'Cancel', 'alastor' ) }</Button><Button type="submit" variant="primary" busy={ save.busy } disabled={ ! title.trim() }>{ __( 'Save', 'alastor' ) }</Button></> }>
			<Field label={ __( 'Title', 'alastor' ) }><Input value={ title } onChange={ setTitle } maxLength={ 190 } data-autofocus /></Field>
			{ save.error && <ErrorState error={ save.error } compact /> }
		</Dialog>
	);
}

export function Report( { id } ) {
	const state = useApi( `/incidents/${ id }/report`, { cache: false } );
	const [ frame, setFrame ] = useState( null );
	const [ height, setHeight ] = useState( 900 );
	const get = ( format ) => () => api.download( `/incidents/${ id }/report`, { format } ).catch( toast.error );
	return (
		<Page title={ __( 'Incident report', 'alastor' ) } back={ { to: `/incidents/${ id }`, label: state.data?.title || __( 'Incident', 'alastor' ) } } actions={ state.data && (
			<>
				<Menu label={ __( 'Download', 'alastor' ) } size="md" variant="default" trigger={ __( 'Download', 'alastor' ) } items={ [
					{ label: 'JSON', icon: 'code', detail: __( 'Everything, for other programs', 'alastor' ), onSelect: get( 'json' ) },
					{ label: 'CSV', icon: 'list', detail: __( 'One table, for a spreadsheet', 'alastor' ), onSelect: get( 'csv' ) },
					{ label: 'HTML', icon: 'file', detail: __( 'This page as a file', 'alastor' ), onSelect: get( 'html' ) },
				] } />
				<Button variant="primary" onClick={ () => frame?.contentWindow.print() } disabled={ ! frame }>{ __( 'Print or save as PDF', 'alastor' ) }</Button>
			</>
		) }>
			<Load state={ state } skeleton={ <Skeleton height={ 600 } /> }>{ ( d ) => (
				// The page has no scripts of its own, and the sandbox would not run any.
				<iframe className="al-incidents-report" ref={ setFrame } title={ d.title } srcDoc={ d.html } sandbox="allow-same-origin allow-modals" style={ { height } } onLoad={ ( e ) => setHeight( e.target.contentDocument.documentElement.scrollHeight + 4 ) } />
			) }</Load>
		</Page>
	);
}

export default function Incident( { id } ) {
	const state = useApi( `/incidents/${ id }` );
	const { query } = useRoute();
	const d = state.data;
	const change = useChange( id, state.setData );
	const [ naming, setNaming ] = useState( false );
	const closed = d?.status === 'closed';
	const tab = [ 'clean', 'timeline', 'findings', 'evidence', 'checks' ].includes( query.tab ) ? query.tab : 'guide';
	const to = ( t ) => `/incidents/${ id }${ t ? `?tab=${ t }` : '' }`;
	const open = d?.findings.filter( ( f ) => f.open ).length;
	return (
		<Page
			title={ d?.title || ( state.error ? __( 'Incident', 'alastor' ) : __( 'Loading incident', 'alastor' ) ) }
			back={ { to: '/incidents', label: __( 'Incidents', 'alastor' ) } }
			meta={ d && <><Status value={ d.status } />{ closed && <span>{ d.outcome_label }</span> }<span className="al-dim">{ sprintf( /* translators: 1: date, 2: person */ __( 'Opened %1$s by %2$s', 'alastor' ), fmt.datetime( d.created_at ), d.created_by || '\u2013' ) }</span></> }
			actions={ d && (
				<>
					<Button icon="reports" href={ `/incidents/${ id }/report` }>{ __( 'Report', 'alastor' ) }</Button>
					{ closed ? <Button busy={ change.busy === 'reopen' } onClick={ () => change.run( 'reopen', 'reopen', {}, __( 'The incident is open again', 'alastor' ) ) }>{ __( 'Open again', 'alastor' ) }</Button> : <Close d={ d } setData={ state.setData } /> }
					<Menu size="md" variant="default" items={ [ { label: __( 'Rename', 'alastor' ), icon: 'edit', onSelect: () => setNaming( true ) } ] } />
				</>
			) }
			tabs={ d && <Tabs label={ __( 'Incident', 'alastor' ) } value={ tab } items={ [
				{ id: 'guide', label: __( 'Guide', 'alastor' ), to: to( '' ) },
				! closed && { id: 'clean', label: __( 'Clean-up', 'alastor' ), count: open, to: to( 'clean' ) },
				{ id: 'timeline', label: __( 'Timeline', 'alastor' ), to: to( 'timeline' ) },
				{ id: 'findings', label: __( 'Findings', 'alastor' ), count: d.findings.length, to: to( 'findings' ) },
				{ id: 'evidence', label: __( 'Evidence', 'alastor' ), count: d.evidence.length, to: to( 'evidence' ) },
				{ id: 'checks', label: __( 'Checks', 'alastor' ), to: to( 'checks' ) },
			] } /> }
		>
			<Load state={ state } skeleton={ <Skeleton lines={ 12 } /> }>{ ( data ) => (
				<div className="al-stack al-stack--loose">
					<LockdownNote state={ data.lockdown } />
					{ closed && data.summary && <Section title={ __( 'Closing summary', 'alastor' ) }><p className="al-incidents-summary">{ data.summary }</p></Section> }
					{ tab === 'guide' && <Guide d={ data } change={ change } closed={ closed } /> }
					{ tab === 'clean' && ! closed && <CleanupPlan incidentId={ id } /> }
					{ tab === 'timeline' && <When d={ data } change={ change } closed={ closed } /> }
					{ tab === 'findings' && <What d={ data } setData={ state.setData } closed={ closed } /> }
					{ tab === 'evidence' && <Proof d={ data } /> }
					{ tab === 'checks' && <Checks d={ data } change={ change } /> }
					<Rename d={ data } open={ naming } onClose={ () => setNaming( false ) } setData={ state.setData } />
				</div>
			) }</Load>
		</Page>
	);
}
