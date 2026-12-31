/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Ask, Button, DataTable, Empty, ErrorState, Field, Input, Load, Menu, Page, Section, Select, SettingsForm, Skeleton, Tabs, Time, api, fmt, go, invalidate, toast, useAction, useApi, useRoute } from '../../kit';
import { isMail } from '../notifications/fields';
import './style.scss';

const range = ( r ) => `${ fmt.date( r.period_from ) } \u2013 ${ fmt.date( r.period_to ) }`;
const SOURCES = () => ( { manual: __( 'By hand', 'alastor' ), schedule: __( 'Scheduled', 'alastor' ), cli: __( 'Command line', 'alastor' ) } );

function Create() {
	const [ days, setDays ] = useState( 30 );
	const [ from, setFrom ] = useState( '' );
	const [ to, setTo ] = useState( '' );
	const [ title, setTitle ] = useState( '' );
	const make = useAction( ( body ) => api.post( '/reports', body ) );
	const submit = async ( e ) => {
		e.preventDefault();
		try {
			const out = await make.run( { title, ...( days ? { days } : { from, to } ) } );
			invalidate( '/reports' );
			go( `/reports/${ out.id }` );
		} catch {} // Shown below the form.
	};
	return (
		<Section title={ __( 'New report', 'alastor' ) } description={ __( 'Collects what is stored for a period. It does not start a scan.', 'alastor' ) }>
			<form className="al-reports-new" onSubmit={ submit }>
				<Field label={ __( 'Period', 'alastor' ) }><Select value={ days } onChange={ setDays } options={ [ { value: 7, label: __( 'Last 7 days', 'alastor' ) }, { value: 30, label: __( 'Last 30 days', 'alastor' ) }, { value: 90, label: __( 'Last 90 days', 'alastor' ) }, { value: 0, label: __( 'Choose the days', 'alastor' ) } ] } /></Field>
				{ ! days && <><Field label={ __( 'First day', 'alastor' ) }><Input type="date" value={ from } onChange={ setFrom } /></Field><Field label={ __( 'Last day', 'alastor' ) }><Input type="date" value={ to } onChange={ setTo } /></Field></> }
				<Field label={ __( 'Title', 'alastor' ) } optional><Input value={ title } onChange={ setTitle } maxLength={ 190 } /></Field>
				<Button type="submit" variant="primary" busy={ make.busy } disabled={ ! days && ! ( from && to ) }>{ __( 'Create report', 'alastor' ) }</Button>
			</form>
			{ make.error && <ErrorState error={ make.error } compact /> }
		</Section>
	);
}

const List = () => (
	<>
		<Create />
		<Section title={ __( 'Stored reports', 'alastor' ) } description={ __( 'A report keeps the numbers from the moment it was created. The newest 100 are kept.', 'alastor' ) }>
			<DataTable
				label={ __( 'Reports', 'alastor' ) } path="/reports" syncUrl onRow={ ( r ) => go( `/reports/${ r.id }` ) } rowLabel={ ( r ) => r.title }
				empty={ <Empty art="book" title={ __( 'No report yet', 'alastor' ) }>{ __( 'Create the first one above, or let ALASTOR send one every week or month.', 'alastor' ) }</Empty> }
				columns={ [
					{ id: 'title', label: __( 'Report', 'alastor' ), render: ( r ) => r.title },
					{ id: 'period', label: __( 'Period', 'alastor' ), width: 240, priority: 2, render: range },
					{ id: 'source', label: __( 'Created', 'alastor' ), width: 210, priority: 2, render: ( r ) => <><Time value={ r.created_at } /><span className="al-dim">, { r.created_by || SOURCES()[ r.source ] }</span></> },
				] }
			/>
		</Section>
	</>
);

function Sheet( { html, title, frame } ) {
	const [ height, setHeight ] = useState( 900 );
	const measure = () => {
		const doc = frame.current?.contentDocument;
		if ( doc ) {
			setHeight( Math.min( 20000, doc.documentElement.scrollHeight + 4 ) );
		}
	};
	// No scripts can run in the frame. "allow-modals" is needed for the print dialog.
	return <iframe ref={ frame } className="al-reports-sheet" title={ title } sandbox="allow-same-origin allow-modals" srcDoc={ html } style={ { height } } onLoad={ measure } />;
}

function Report( { id } ) {
	const state = useApi( `/reports/${ id }` );
	const settings = useApi( '/settings/reports' );
	const frame = useRef( null );
	const [ asking, setAsking ] = useState( '' );
	const [ busy, setBusy ] = useState( false );
	const save = ( format ) => api.download( `/reports/${ id }/file/${ format }` ).catch( toast.error );
	const send = async () => {
		setAsking( '' );
		setBusy( true );
		try {
			toast.info( ( await api.post( `/reports/${ id }/send` ) ).message, { duration: 12000 } );
		} catch ( e ) {
			toast.error( e );
		}
		setBusy( false );
	};
	const remove = async () => {
		setAsking( '' );
		try {
			await api.delete( `/reports/${ id }` );
			invalidate( '/reports' );
			toast.ok( __( 'Report deleted', 'alastor' ) );
			go( '/reports' );
		} catch ( e ) {
			toast.error( e );
		}
	};
	const d = state.data;
	const to = settings.data?.values?.recipients || [];
	return (
		<Page
			title={ d?.title || __( 'Report', 'alastor' ) } back={ { to: '/reports', label: __( 'Reports', 'alastor' ) } }
			intro={ d && range( d ) }
			actions={ d && <>
				<Button variant="primary" onClick={ () => frame.current?.contentWindow?.print() }>{ __( 'Print or save as PDF', 'alastor' ) }</Button>
				<Menu trigger={ __( 'Download', 'alastor' ) } variant="default" size="md" items={ [ { label: __( 'Web page (HTML)', 'alastor' ), onSelect: () => save( 'html' ) }, { label: __( 'Table for a spreadsheet (CSV)', 'alastor' ), onSelect: () => save( 'csv' ) }, { label: __( 'Data (JSON)', 'alastor' ), onSelect: () => save( 'json' ) } ] } />
				<Menu label={ __( 'More actions', 'alastor' ) } size="md" variant="default" items={ [ { label: __( 'Send by email', 'alastor' ), icon: 'mail', disabled: busy, onSelect: () => setAsking( 'send' ) }, '-', { label: __( 'Delete', 'alastor' ), icon: 'trash', danger: true, onSelect: () => setAsking( 'delete' ) } ] } />
			</> }
		>
			<Load state={ state } skeleton={ <Skeleton height={ 600 } /> }>{ ( r ) => <Sheet html={ r.html } title={ r.title } frame={ frame } /> }</Load>
			<Ask open={ asking === 'send' } title={ __( 'Send this report by email?', 'alastor' ) } confirmLabel={ __( 'Send', 'alastor' ) } onClose={ () => setAsking( '' ) } onConfirm={ send }><p>{ to.length ? sprintf( /* translators: %s: addresses */ __( 'It goes to %s.', 'alastor' ), to.join( ', ' ) ) : __( 'It goes to the addresses in your notification settings, because no address is set for reports.', 'alastor' ) }</p></Ask>
			<Ask open={ asking === 'delete' } danger title={ __( 'Delete this report?', 'alastor' ) } confirmLabel={ __( 'Delete', 'alastor' ) } onClose={ () => setAsking( '' ) } onConfirm={ remove }><p>{ __( 'It cannot be brought back. The findings and the activity log stay.', 'alastor' ) }</p></Ask>
		</Page>
	);
}

function LogoPicker() {
	const state = useApi( '/reports/logo' );
	const input = useRef( null );
	const [ busy, setBusy ] = useState( false );
	const change = async ( call ) => {
		setBusy( true );
		try {
			state.setData( await call() );
			invalidate( '/reports' );
		} catch ( e ) {
			toast.error( e );
		}
		setBusy( false );
	};
	const pick = ( e ) => {
		const file = e.target.files[ 0 ];
		e.target.value = '';
		if ( file ) {
			const body = new FormData();
			body.append( 'logo', file );
			change( () => api.post( '/reports/logo', body ) );
		}
	};
	const logo = state.data?.logo;
	return (
		<Section title={ __( 'Logo', 'alastor' ) } description={ __( 'Shown at the top of reports instead of the site name. PNG, JPEG, GIF or WebP, up to 300 KB.', 'alastor' ) }>
			<div className="al-row">
				{ logo && <span className="al-reports-logo"><img src={ logo } alt={ __( 'Your logo', 'alastor' ) } /></span> }
				<input ref={ input } type="file" accept="image/png,image/jpeg,image/gif,image/webp" className="al-sr" tabIndex={ -1 } aria-label={ __( 'Logo file', 'alastor' ) } onChange={ pick } />
				<Button icon="upload" busy={ busy } onClick={ () => input.current.click() }>{ logo ? __( 'Replace the logo', 'alastor' ) : __( 'Upload a logo', 'alastor' ) }</Button>
				{ logo && <Button variant="quiet" disabled={ busy } onClick={ () => change( () => api.delete( '/reports/logo' ) ) }>{ __( 'Remove', 'alastor' ) }</Button> }
			</div>
			{ state.error && <ErrorState compact error={ state.error } onRetry={ state.reload } /> }
		</Section>
	);
}

export const reportFields = () => [
	{ id: 'schedule', type: 'select', label: __( 'Send a report by email', 'alastor' ), options: [ { value: 'off', label: __( 'Never', 'alastor' ) }, { value: 'weekly', label: __( 'Every Monday', 'alastor' ) }, { value: 'monthly', label: __( 'On the first day of each month', 'alastor' ) } ], help: __( 'Around 7:00 in the time zone of the site, when the scheduled tasks of WordPress run.', 'alastor' ), group: __( 'Schedule', 'alastor' ) },
	{ id: 'recipients', type: 'list', mono: false, max: 20, label: __( 'Email addresses', 'alastor' ), placeholder: 'client@example.org', validate: isMail, help: __( 'Leave empty to use the addresses for notifications.', 'alastor' ), group: __( 'Schedule', 'alastor' ) },
	{ id: 'brand_name', type: 'text', width: 320, optional: true, label: __( 'Your company name', 'alastor' ), help: __( 'For agencies that hand the report to a client.', 'alastor' ), group: __( 'Appearance', 'alastor' ) },
	{ id: 'note', type: 'textarea', rows: 3, optional: true, label: __( 'Text at the end', 'alastor' ), help: __( 'For example how your client can reach you.', 'alastor' ), group: __( 'Appearance', 'alastor' ) },
];

function ReportsScreen() {
	const { parts } = useRoute();
	if ( /^\d+$/.test( parts[ 0 ] || '' ) ) {
		return <Report key={ parts[ 0 ] } id={ parts[ 0 ] } />;
	}
	const tab = parts[ 0 ] === 'settings' ? 'settings' : 'list';
	return (
		<Page title={ __( 'Reports', 'alastor' ) } intro={ __( 'A summary of a period, to keep or to hand to someone else.', 'alastor' ) } tabs={ <Tabs label={ __( 'Reports', 'alastor' ) } value={ tab } items={ [ { id: 'list', label: __( 'Reports', 'alastor' ), to: '/reports' }, { id: 'settings', label: __( 'Schedule and appearance', 'alastor' ), to: '/reports/settings' } ] } /> }>
			{ tab === 'list' ? <List /> : <><SettingsForm module="reports" fields={ reportFields() } /><LogoPicker /></> }
		</Page>
	);
}

export default {
	id: 'reports', group: 'operations', order: 20, label: __( 'Reports', 'alastor' ), icon: 'reports', component: ReportsScreen,
	keywords: 'summary pdf print client agency export logo',
	pages: [ { to: '/reports/settings', label: __( 'Report schedule and logo', 'alastor' ) } ],
};
