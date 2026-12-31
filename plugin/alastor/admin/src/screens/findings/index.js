/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useMemo, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Ask, Button, Cell, Confidence, DataTable, Dialog, Empty, ErrorState, Field, Filter, Input, Menu, Page, SEVERITIES, Search, Severity, Status, Tabs, Tag, Time, Toolbar, api, boot, confidenceLabel, named, severityLabel, statusLabel, toast, useAction, useApi, useRoute } from '../../kit';
import { IncidentDialog, ObjectName, StatusDialog, objectLabel, refreshAll, statusAction } from './shared';
import Finding from './finding';
import './style.scss';

const STATUSES = [ 'new', 'acknowledged', 'investigating', 'reopened', 'resolved', 'dismissed' ];
const KEYS = [ 'severity', 'confidence', 'status', 'module', 'object_type', 'search', 'since' ];
const EMPTY = Object.fromEntries( [ ...KEYS, 'sort', 'dir', 'page' ].map( ( k ) => [ k, '' ] ) );
const PRESETS = () => [
	{ name: __( 'Open findings', 'alastor' ), query: {} },
	{ name: __( 'Critical and high', 'alastor' ), query: { severity: [ 'critical', 'high' ] } },
	{ name: __( 'Came back', 'alastor' ), query: { status: [ 'reopened' ] } },
	{ name: __( 'Files only', 'alastor' ), query: { object_type: [ 'file' ] } },
	{ name: __( 'Everything', 'alastor' ), query: { status: STATUSES } },
];
const pick = ( q ) => Object.fromEntries( [ ...KEYS, 'sort', 'dir' ].filter( ( k ) => q[ k ] !== undefined && q[ k ] !== '' && q[ k ].length !== 0 ).map( ( k ) => [ k, q[ k ] ] ) );
const same = ( a, b ) => JSON.stringify( Object.entries( pick( a ) ).sort() ) === JSON.stringify( Object.entries( pick( b ) ).sort() );

/** An empty list means little before the first scan, so it says that first. */
function Nothing() {
	const { data } = useApi( '/overview/setup' );
	if ( data?.scan_type && ! data.scanned_at ) {
		return <Empty art="unread" title={ __( 'No scan has run yet', 'alastor' ) } action={ <Button variant="primary" icon="scan" href="/scanner">{ __( 'Go to the scanner', 'alastor' ) }</Button> }>{ __( 'So this list says nothing about the files. Findings of the other checks appear here too.', 'alastor' ) }</Empty>;
	}
	return <Empty art="still" title={ __( 'No open findings', 'alastor' ) } action={ <Button href="/overview">{ __( 'See what was checked', 'alastor' ) }</Button> }>{ __( 'The checks that ran so far reported nothing that is still open. The overview shows which checks have run and when.', 'alastor' ) }</Empty>;
}

function Views( { query, go } ) {
	const state = useApi( '/incident/views' );
	const [ naming, setNaming ] = useState( false );
	const [ removing, setRemoving ] = useState( false );
	const [ name, setName ] = useState( '' );
	const own = state.data?.items || [];
	const save = useAction( ( items ) => api.put( '/incident/views', { items } ) );
	const current = [ ...PRESETS(), ...own ].find( ( v ) => same( v.query, query ) );
	const mine = own.find( ( v ) => v === current );
	const store = async ( items ) => {
		try {
			state.setData( await save.run( items ) );
			return true;
		} catch {
			return false;
		}
	};
	const open = ( v ) => go( { ...EMPTY, ...v.query }, { replace: true } );
	return (
		<>
			<Menu label={ __( 'Views', 'alastor' ) } align="start" size="md" variant="default" trigger={ current?.name || __( 'Custom view', 'alastor' ) } items={ [
				...PRESETS().map( ( v ) => ( { label: v.name, icon: v.name === current?.name ? 'check' : 'list', onSelect: () => open( v ) } ) ),
				own.length > 0 && '-',
				...own.map( ( v ) => ( { label: v.name, icon: v === current ? 'check' : 'filter', onSelect: () => open( v ) } ) ),
				'-',
				{ label: __( 'Save this view', 'alastor' ), icon: 'plus', disabled: !! current, detail: current ? __( 'Change a filter first', 'alastor' ) : undefined, onSelect: () => {
					setName( '' );
					save.reset();
					setNaming( true );
				} },
				mine && { label: __( 'Delete this view', 'alastor' ), icon: 'trash', danger: true, onSelect: () => setRemoving( true ) },
			] } />
			<Dialog open={ naming } onClose={ () => setNaming( false ) } size="sm" title={ __( 'Save this view', 'alastor' ) } description={ __( 'Keeps the filters and the sorting for your account.', 'alastor' ) } onSubmit={ async () => name.trim() && await store( [ ...own.filter( ( v ) => v.name.toLowerCase() !== name.trim().toLowerCase() ), { name: name.trim(), query: pick( query ) } ] ) && setNaming( false ) } footer={
				<>
					<Button onClick={ () => setNaming( false ) }>{ __( 'Cancel', 'alastor' ) }</Button>
					<Button type="submit" variant="primary" busy={ save.busy } disabled={ ! name.trim() }>{ __( 'Save view', 'alastor' ) }</Button>
				</>
			}>
				<Field label={ __( 'Name', 'alastor' ) } help={ own.some( ( v ) => v.name.toLowerCase() === name.trim().toLowerCase() ) ? __( 'Replaces the view with this name.', 'alastor' ) : undefined }><Input value={ name } onChange={ setName } maxLength={ 60 } data-autofocus /></Field>
				{ save.error && <ErrorState error={ save.error } compact /> }
			</Dialog>
			<Ask open={ removing } onClose={ () => setRemoving( false ) } title={ __( 'Delete this view?', 'alastor' ) } confirmLabel={ __( 'Delete view', 'alastor' ) } danger onConfirm={ async () => {
				if ( await store( own.filter( ( v ) => v !== mine ) ) ) {
					toast.ok( __( 'View deleted', 'alastor' ) );
				} else {
					toast.error( __( 'The view could not be deleted.', 'alastor' ) );
				}
				setRemoving( false );
			} }>{ mine?.name }</Ask>
		</>
	);
}

const DAYS = { day: 1, week: 7, month: 30 };

function List() {
	const { query, go } = useRoute();
	const [ counts, setCounts ] = useState( {} );
	const [ change, setChange ] = useState( null ); // { ids, status, clear }
	const [ grouping, setGrouping ] = useState( null );
	const [ exporting, setExporting ] = useState( false );
	const set = ( key ) => ( value ) => go( { [ key ]: value, page: '' }, { replace: true } );
	// A fixed start time, so the list is not loaded again on every render.
	const from = useMemo( () => ( DAYS[ query.since ] ? Math.floor( Date.now() / 1000 ) - DAYS[ query.since ] * 86400 : undefined ), [ query.since ] );
	const params = { severity: query.severity, confidence: query.confidence, status: query.status?.length ? query.status : [ 'open' ], module: query.module, object_type: query.object_type, search: query.search, from };
	const names = Object.fromEntries( ( boot.modules || [] ).map( ( m ) => [ m.id, m.label ] ) );
	const options = ( key, list, label, mark ) => list.map( ( v ) => ( { value: v, label: label( v ), mark: mark?.( v ), count: counts[ key ]?.[ v ] || 0 } ) );
	const filtered = KEYS.some( ( k ) => query[ k ]?.length );
	const clear = () => go( EMPTY, { replace: true } );
	const download = async () => {
		setExporting( true );
		try {
			await api.download( '/findings/export', params );
		} catch ( e ) {
			toast.error( e );
		}
		setExporting( false );
	};
	return (
		<div className="al-findings-all">
			<Toolbar actions={ <Button icon="download" busy={ exporting } onClick={ download }>{ __( 'Export CSV', 'alastor' ) }</Button> }>
				<Views query={ query } go={ go } />
				<Search value={ query.search } onChange={ set( 'search' ) } placeholder={ __( 'Title, path or rule', 'alastor' ) } label={ __( 'Search findings', 'alastor' ) } />
				<Filter label={ __( 'Severity', 'alastor' ) } multiple value={ query.severity } onChange={ set( 'severity' ) } options={ options( 'severity', SEVERITIES, severityLabel, ( v ) => <Severity level={ v } /> ) } />
				<Filter label={ __( 'Confidence', 'alastor' ) } multiple value={ query.confidence } onChange={ set( 'confidence' ) } options={ options( 'confidence', [ 'confirmed', 'high', 'medium', 'low' ], confidenceLabel, ( v ) => <Confidence level={ v } /> ) } />
				<Filter label={ __( 'Status', 'alastor' ) } multiple value={ query.status } onChange={ set( 'status' ) } options={ options( 'status', STATUSES, statusLabel, ( v ) => <Status value={ v } /> ) } />
				<Filter label={ __( 'Found by', 'alastor' ) } multiple value={ query.module } onChange={ set( 'module' ) } options={ options( 'module', [ ...new Set( [ ...Object.keys( counts.module || {} ), ...( query.module || [] ) ] ) ], ( v ) => names[ v ] || v ) } />
				<Filter label={ __( 'Object', 'alastor' ) } multiple value={ query.object_type } onChange={ set( 'object_type' ) } options={ options( 'object_type', [ ...new Set( [ ...Object.keys( counts.object_type || {} ), ...( query.object_type || [] ) ] ) ], objectLabel ) } />
				<Filter label={ __( 'Last seen', 'alastor' ) } value={ query.since } onChange={ set( 'since' ) } options={ [ { value: 'day', label: __( 'Last 24 hours', 'alastor' ) }, { value: 'week', label: __( 'Last 7 days', 'alastor' ) }, { value: 'month', label: __( 'Last 30 days', 'alastor' ) } ] } />
			</Toolbar>
			<DataTable
				label={ __( 'Findings', 'alastor' ) } path="/findings" params={ params } syncUrl sort={ { by: 'severity', dir: 'desc' } }
				onData={ ( d ) => setCounts( d.counts || {} ) }
				filtered={ filtered } onClearFilters={ clear }
				empty={ <Nothing /> }
				rowLabel={ ( r ) => r.title } onRow={ ( r ) => go( `/findings/${ r.id }` ) }
				selectable
				bulk={ ( rows, clearRows ) => {
					const ids = rows.map( ( r ) => r.id );
					const to = ( status ) => () => setChange( { ids, status, clear: clearRows } );
					return (
						<>
							<Button size="sm" icon="incidents" onClick={ () => setGrouping( { ids, clear: clearRows } ) }>{ __( 'Open incident', 'alastor' ) }</Button>
							<Button size="sm" onClick={ to( 'acknowledged' ) }>{ statusAction( 'acknowledged' ) }</Button>
							<Button size="sm" onClick={ to( 'dismissed' ) }>{ statusAction( 'dismissed' ) }</Button>
							<Menu label={ __( 'More status changes', 'alastor' ) } items={ [ 'investigating', 'resolved', 'reopened' ].map( ( s ) => ( { label: statusAction( s ), onSelect: to( s ) } ) ) } />
						</>
					);
				} }
				columns={ [
					{ id: 'severity', label: __( 'Severity', 'alastor' ), sortable: true, width: 104, render: ( r ) => <Severity level={ r.severity } /> },
					{ id: 'title', label: __( 'Finding', 'alastor' ), sortable: true, firstDir: 'asc', lines: 2, render: ( r ) => <Cell title={ r.title } to={ `/findings/${ r.id }` } detail={ <ObjectName type={ r.object_type } value={ r.object } short /> } /> },
					{ id: 'confidence', label: __( 'Confidence', 'alastor' ), width: 122, priority: 3, render: ( r ) => <Confidence level={ r.confidence } /> },
					{ id: 'status', label: __( 'Status', 'alastor' ), sortable: true, width: 136, priority: 2, render: ( r ) => <Status value={ r.status } /> },
					{ id: 'module', label: __( 'Found by', 'alastor' ), width: 150, priority: 4, render: ( r ) => <span className="al-dim">{ names[ r.module ] || r.module }</span> },
					{ id: 'last_seen', label: __( 'Last seen', 'alastor' ), sortable: true, width: 124, nowrap: true, priority: 3, render: ( r ) => <Time value={ r.last_seen } /> },
				] }
			/>
			<StatusDialog ids={ change?.ids || [] } status={ change?.status } onClose={ () => setChange( null ) } onDone={ change?.clear } />
			<IncidentDialog ids={ grouping?.ids || [] } open={ !! grouping } onClose={ () => setGrouping( null ) } />
		</div>
	);
}

function Dismissed() {
	const [ ending, setEnding ] = useState( null );
	const end = useAction( ( id ) => api.delete( `/suppressions/${ id }` ) );
	return (
		<div>
			<DataTable
				label={ __( 'Dismissed findings', 'alastor' ) } path="/suppressions"
				empty={ <Empty art="book" title={ __( 'Nothing is dismissed', 'alastor' ) }>{ __( 'When you dismiss a finding, it is listed here with its reason, so you can review it later.', 'alastor' ) }</Empty> }
				rowLabel={ ( r ) => r.title }
				columns={ [
					{ id: 'title', label: __( 'Finding', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ r.title } to={ r.finding_id ? `/findings/${ r.finding_id }` : undefined } detail={ <span className="al-mono">{ r.object }</span> } /> },
					{ id: 'reason', label: __( 'Reason', 'alastor' ), priority: 2, render: ( r ) => <span>{ r.reason }{ r.needs_review && <><br /><Tag tone="medium" shape="medium" plain>{ __( 'The rule changed since. Review it.', 'alastor' ) }</Tag></> }</span> },
					{ id: 'by', label: __( 'By', 'alastor' ), width: 180, priority: 3, render: ( r ) => <Cell title={ r.by || '\u2013' } detail={ <Time value={ r.created_at } /> } /> },
					{ id: 'expires_at', label: __( 'Ends', 'alastor' ), width: 130, priority: 3, render: ( r ) => ( r.expires_at ? <Time value={ r.expires_at } /> : __( 'Never', 'alastor' ) ) },
					{ id: 'end', label: __( 'Action', 'alastor' ), hideLabel: true, width: 116, align: 'end', render: ( r ) => <Button label={ named( __( 'Open again', 'alastor' ), r.title ) } size="sm" onClick={ () => setEnding( r ) }>{ __( 'Open again', 'alastor' ) }</Button> },
				] }
			/>
			<Ask open={ !! ending } onClose={ () => setEnding( null ) } title={ __( 'End this dismissal?', 'alastor' ) } confirmLabel={ __( 'Open again', 'alastor' ) } onConfirm={ async () => {
				try {
					await end.run( ending.id );
					toast.ok( __( 'The finding is open again', 'alastor' ) );
					refreshAll();
				} catch ( e ) {
					toast.error( e );
				}
				setEnding( null );
			} }>{ sprintf( /* translators: %s: title of a finding */ __( '"%s" is reported again.', 'alastor' ), ending?.title ) }</Ask>
		</div>
	);
}

function FindingsScreen() {
	const { parts } = useRoute();
	if ( /^\d+$/.test( parts[ 0 ] || '' ) ) {
		return <Finding key={ parts[ 0 ] } id={ Number( parts[ 0 ] ) } />;
	}
	const tab = parts[ 0 ] === 'dismissed' ? 'dismissed' : 'list';
	return (
		<Page
			title={ __( 'Findings', 'alastor' ) }
			intro={ __( 'Everything the checks reported. A finding is a reason to look, not proof that the site was attacked.', 'alastor' ) }
			actions={ <Button icon="list" href="/incidents/plan">{ __( 'Plan the clean-up', 'alastor' ) }</Button> }
			tabs={ <Tabs label={ __( 'Findings', 'alastor' ) } value={ tab } items={ [ { id: 'list', label: __( 'Findings', 'alastor' ), to: '/findings' }, { id: 'dismissed', label: __( 'Dismissed', 'alastor' ), to: '/findings/dismissed' } ] } /> }
		>
			{ tab === 'dismissed' ? <Dismissed /> : <List /> }
		</Page>
	);
}

export default {
	id: 'findings',
	group: 'overview',
	order: 20,
	label: __( 'Findings', 'alastor' ),
	icon: 'findings',
	keywords: 'malware alerts results issues false positive',
	component: FindingsScreen,
	pages: [ { to: '/findings/dismissed', label: __( 'Dismissed findings', 'alastor' ), icon: 'findings' } ],
	badge: { path: '/overview', read: ( d ) => d.findings?.open || 0, label: __( 'open', 'alastor' ) },
};
