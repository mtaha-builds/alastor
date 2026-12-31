/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { Button, Cell, DataTable, Filter, Icon, Load, Menu, Notice, Page, Section, SettingsForm, Tabs, Time, Toolbar, fmt, go, named, useApi, useRoute } from '../../kit';
import { Compare } from './compare';
import { Place, PlaceForm } from './place';
import { OneSite, Sites } from './sites';
import { Delivery, PLACES, PlaceState, reload } from './shared';
import './style.scss';

const FIRST = [ 'hub', 'site', 'email' ];

function Choices( { types, onPick } ) {
	return (
		<ul className="al-logexport-choices">
			{ types.map( ( t ) => (
				<li key={ t.id }>
					<Icon name={ PLACES()[ t.id ].icon } />
					<div><strong>{ t.label }</strong><p className="al-dim">{ PLACES()[ t.id ].text }</p></div>
					<Button size="sm" label={ named( __( 'Set up', 'alastor' ), t.label ) } onClick={ () => onPick( t.id ) }>{ __( 'Set up', 'alastor' ) }</Button>
				</li>
			) ) }
		</ul>
	);
}

function Copies() {
	const state = useApi( '/logexport', { poll: 30000 } );
	const [ type, setType ] = useState( '' );
	return (
		<Load state={ state }>{ ( d ) => (
			<>
				{ ! d.sealed && <Notice title={ __( 'The seal of the activity log is off', 'alastor' ) } actions={ <Button size="sm" href="/activity/settings">{ __( 'Open the settings', 'alastor' ) }</Button> }>{ __( 'Copies work without it. With the seal on, each copied entry also carries its place in the chain.', 'alastor' ) }</Notice> }
				{ d.targets.length > 0 ? (
					<div>
						<Toolbar actions={ <Menu trigger={ __( 'Add a place', 'alastor' ) } variant="default" size="md" items={ d.types.map( ( t ) => ( { label: t.label, icon: PLACES()[ t.id ].icon, onSelect: () => setType( t.id ) } ) ) } /> } />
						<DataTable label={ __( 'Places that get a copy', 'alastor' ) } rows={ d.targets } rowLabel={ ( t ) => t.name } onRow={ ( t ) => go( `/logexport/place/${ t.id }` ) } columns={ [
							{ id: 'name', label: __( 'Place', 'alastor' ), sortable: true, lines: 2, render: ( t ) => <Cell title={ t.name } detail={ t.where } /> },
							{ id: 'type_label', label: __( 'Kind', 'alastor' ), priority: 4, width: 220 },
							{ id: 'state', label: __( 'State', 'alastor' ), width: 160, render: ( t ) => <PlaceState place={ t } /> },
							{ id: 'waiting', label: __( 'Waiting', 'alastor' ), priority: 2, width: 100, align: 'end', render: ( t ) => fmt.number( t.enabled ? t.waiting + t.unread : t.waiting ) },
							{ id: 'last_ok_at', label: __( 'Last sent', 'alastor' ), priority: 2, width: 140, nowrap: true, render: ( t ) => ( t.last_ok_at ? <Time value={ t.last_ok_at } /> : <span className="al-dim">{ __( 'Nothing yet', 'alastor' ) }</span> ) },
						] } />
					</div>
				) : (
					<>
						<Section title={ __( 'Choose a second place', 'alastor' ) } description={ __( 'Someone who breaks into this site can delete its log, but not a copy somewhere else. All of these are free and belong to you.', 'alastor' ) }><Choices types={ d.types.filter( ( t ) => FIRST.includes( t.id ) ) } onPick={ setType } /></Section>
						<Section title={ __( 'If you have one of these already', 'alastor' ) }><Choices types={ d.types.filter( ( t ) => ! FIRST.includes( t.id ) ) } onPick={ setType } /></Section>
					</>
				) }
				<p className="al-dim al-logexport-text">{ d.at_once ? __( 'Entries leave this site right after the page that caused them was delivered. Visitors do not wait for it.', 'alastor' ) : __( 'This server cannot finish a page first and work afterwards, so the scheduled tasks of WordPress send the entries, usually within a few minutes. Visitors do not wait for it.', 'alastor' ) }</p>
				{ type && <PlaceForm type={ type } data={ d } onClose={ () => setType( '' ) } /> }
			</>
		) }</Load>
	);
}

function Queue() {
	const { query } = useRoute();
	const { data } = useApi( '/logexport' );
	const set = ( v ) => go( v, { replace: true } );
	return (
		<div>
			<Toolbar>
				<Filter label={ __( 'State', 'alastor' ) } value={ query.state } onChange={ ( state ) => set( { state } ) } options={ [ { value: 'waiting', label: __( 'Waiting', 'alastor' ) }, { value: 'sent', label: __( 'Sent', 'alastor' ) }, { value: 'refused', label: __( 'Not accepted', 'alastor' ) } ] } />
				<Filter label={ __( 'Place', 'alastor' ) } value={ query.place } onChange={ ( place ) => set( { place } ) } options={ ( data?.targets || [] ).map( ( t ) => ( { value: String( t.id ), label: t.name } ) ) } />
			</Toolbar>
			<Delivery target={ query.place || undefined } state={ query.state || '' } onClear={ () => set( { state: '', place: '' } ) } sync />
		</div>
	);
}

const settingFields = () => {
	const own = __( 'Copies of this log', 'alastor' );
	const inbox = __( 'Logs of your other sites', 'alastor' );
	return [
		{ id: 'compare', group: own, type: 'select', label: __( 'Compare with a second site or hub', 'alastor' ), help: __( 'A difference becomes a finding.', 'alastor' ), options: [ { value: 'off', label: __( 'Only by hand', 'alastor' ) }, { value: 'daily', label: __( 'Every day', 'alastor' ) }, { value: 'weekly', label: __( 'Every week', 'alastor' ) } ] },
		{ id: 'inbox_days', group: inbox, groupHelp: __( 'Only used when this site keeps the log of another one.', 'alastor' ), type: 'number', label: __( 'Keep entries for', 'alastor' ), unit: __( 'days', 'alastor' ), min: 30, max: 3650, width: 160 },
		{ id: 'inbox_max', group: inbox, type: 'number', label: __( 'Most entries of one site', 'alastor' ), min: 1000, max: 2000000, step: 1000, width: 160, help: __( 'When it is full, ALASTOR takes no more and tells you. It never deletes old entries to make room, because an intruder could use that. All sites together may have five times as many. 200,000 entries need about 300 MB.', 'alastor' ) },
		{ id: 'silent_hours', group: inbox, type: 'number', label: __( 'Warn when a site was quiet for', 'alastor' ), unit: __( 'hours', 'alastor' ), min: 26, max: 720, width: 160, help: __( 'A connected site sends at least its daily seal.', 'alastor' ) },
	];
};

const TABS = [ 'queue', 'compare', 'sites', 'settings' ];

function LogExportScreen() {
	const { parts } = useRoute();
	if ( parts[ 0 ] === 'place' && /^\d+$/.test( parts[ 1 ] || '' ) ) {
		return <Place key={ parts[ 1 ] } id={ parts[ 1 ] } />;
	}
	if ( parts[ 0 ] === 'sites' && /^\d+$/.test( parts[ 1 ] || '' ) ) {
		return <OneSite key={ parts[ 1 ] } id={ parts[ 1 ] } />;
	}
	const tab = TABS.includes( parts[ 0 ] ) ? parts[ 0 ] : 'copies';
	return (
		<Page title={ __( 'Log copies', 'alastor' ) } intro={ __( 'Keep a copy of the activity log outside this site, so that nobody can erase it unnoticed.', 'alastor' ) } tabs={ <Tabs label={ __( 'Log copies', 'alastor' ) } value={ tab } items={ [
			{ id: 'copies', label: __( 'Places', 'alastor' ), to: '/logexport' },
			{ id: 'queue', label: __( 'Delivery', 'alastor' ), to: '/logexport/queue' },
			{ id: 'compare', label: __( 'Compare', 'alastor' ), to: '/logexport/compare' },
			{ id: 'sites', label: __( 'Other sites', 'alastor' ), to: '/logexport/sites' },
			{ id: 'settings', label: __( 'Settings', 'alastor' ), to: '/logexport/settings' },
		] } /> }>
			{ tab === 'copies' && <Copies /> }
			{ tab === 'queue' && <Queue /> }
			{ tab === 'compare' && <Compare /> }
			{ tab === 'sites' && <Sites /> }
			{ tab === 'settings' && <SettingsForm module="logexport" fields={ settingFields() } onSaved={ reload } /> }
		</Page>
	);
}

export default {
	id: 'logexport', group: 'operations', order: 31, label: __( 'Log copies', 'alastor' ), icon: 'copy', component: LogExportScreen,
	keywords: 'siem syslog cef webhook export forward splunk elastic tamper evidence outside copy hub seal',
	pages: [ { to: '/logexport/compare', label: __( 'Compare the log with a copy', 'alastor' ), icon: 'compare' }, { to: '/logexport/sites', label: __( 'Logs of your other sites', 'alastor' ) } ],
};
