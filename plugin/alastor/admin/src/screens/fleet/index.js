/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useRef, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { Ask, Button, ErrorState, Field, Filter, Input, Load, Notice, Page, Section, SettingsForm, Tabs, Toolbar, api, go, invalidate, toast, useAction, useApi, useRoute } from '../../kit';
import { refresh, taskStates } from './common';
import { Connect, Member } from './member';
import { ConnectSite, Sites } from './sites';
import { Site, SiteReport, TaskTable } from './site';
import { Template, Templates } from './templates';
import './style.scss';

const HOW = () => [
	__( 'The connected site always calls the hub, every 15 minutes. So it works behind a firewall, and no site opens a new door.', 'alastor' ),
	__( 'The hub calls a site for one thing only, and only if both agree: it opens the home page to see whether the site answers.', 'alastor' ),
	__( 'Every message is signed with a key that belongs to this one connection, and counts only once.', 'alastor' ),
	__( 'The hub can ask for a short fixed list: start a check, make a setting stricter, send signed rules. It never gets a login, file access or a way to run code.', 'alastor' ),
	__( 'Nothing goes to the author of ALASTOR or to any other service.', 'alastor' ),
];

/** Makes this site the hub, or ends that. The hub's own routes exist from the next request on, so the page loads new data. */
function useHub() {
	const act = useAction( ( on ) => api.post( '/fleet/hub', { on } ) );
	return [ act, async ( on ) => {
		try {
			await act.run( on );
			refresh();
			go( '/fleet' );
		} catch ( e ) {
			toast.error( e );
		}
	} ];
}

function Start( { d } ) {
	const [ hub, turn ] = useHub();
	return (
		<>
			<div className="al-fleet-start">
				<Section title={ __( 'Connect this site to a hub', 'alastor' ) } description={ __( 'Somebody looks after this site from another WordPress site and gave you a code.', 'alastor' ) }><Connect rights={ d.rights } /></Section>
				<Section title={ __( 'Make this site the hub', 'alastor' ) } description={ __( 'You look after several sites and want to see them all here.', 'alastor' ) }>
					<div className="al-stack">
						<p>{ __( 'Choose a site that is well protected, has https and few users. It stores the state of all your other sites.', 'alastor' ) }</p>
						<div><Button icon="server" busy={ hub.busy } onClick={ () => turn( true ) }>{ __( 'Make this site the hub', 'alastor' ) }</Button></div>
					</div>
				</Section>
			</div>
			<Section title={ __( 'How it works', 'alastor' ) }><ul className="al-bullets">{ HOW().map( ( t ) => <li key={ t }>{ t }</li> ) }</ul></Section>
		</>
	);
}

function Tasks() {
	const { query } = useRoute();
	const set = ( change ) => go( change, { replace: true } );
	return (
		<Section title={ __( 'Tasks and results', 'alastor' ) } description={ __( 'A task waits here until the site asks for it, usually within 15 minutes, at most 7 days. Finished tasks are kept for 180 days.', 'alastor' ) }>
			<div>
				<Toolbar actions={ ( query.batch || query.site_id ) && <Button onClick={ () => set( { batch: '', site_id: '' } ) }>{ __( 'Show all tasks', 'alastor' ) }</Button> }>
					<Filter label={ __( 'Result', 'alastor' ) } value={ query.state || '' } onChange={ ( state ) => set( { state } ) } options={ taskStates() } />
					{ query.batch && <span className="al-dim">{ __( 'Only the tasks that were sent together', 'alastor' ) }</span> }
				</Toolbar>
				<TaskTable params={ { batch: query.batch, site_id: query.site_id, state: query.state } } syncUrl filtered={ !! query.state } onClearFilters={ () => set( { state: '' } ) } />
			</div>
		</Section>
	);
}

function Logo() {
	const state = useApi( '/reports/logo' );
	const input = useRef( null );
	const change = useAction( ( call ) => call() );
	const run = ( call ) => change.run( call ).then( ( out ) => {
		state.setData( out );
		invalidate( '/reports', '/fleet/hub' );
	}, toast.error );
	const logo = state.data?.logo;
	return (
		<Section title={ __( 'Logo', 'alastor' ) } description={ __( 'PNG, JPEG, GIF or WebP, up to 300 KB. The reports of this site itself use it too.', 'alastor' ) }>
			<div className="al-row">
				{ logo && <span className="al-fleet-logo"><img src={ logo } alt={ __( 'Your logo', 'alastor' ) } /></span> }
				<input ref={ input } type="file" accept="image/png,image/jpeg,image/gif,image/webp" className="al-sr" tabIndex={ -1 } aria-label={ __( 'Logo file', 'alastor' ) } onChange={ ( e ) => {
					const file = e.target.files[ 0 ];
					e.target.value = '';
					if ( file ) {
						const body = new FormData();
						body.append( 'logo', file );
						run( () => api.post( '/reports/logo', body ) );
					}
				} } />
				<Button icon="upload" busy={ change.busy } onClick={ () => input.current.click() }>{ logo ? __( 'Replace the logo', 'alastor' ) : __( 'Upload a logo', 'alastor' ) }</Button>
				{ logo && <Button variant="quiet" disabled={ change.busy } onClick={ () => run( () => api.delete( '/reports/logo' ) ) }>{ __( 'Remove', 'alastor' ) }</Button> }
			</div>
			{ state.error && <ErrorState compact error={ state.error } onRetry={ state.reload } /> }
		</Section>
	);
}

const lookFields = () => [
	{ id: 'brand_name', type: 'text', width: 320, optional: true, label: __( 'Your company name', 'alastor' ), help: __( 'Also shown to the owner of a site before connecting. Without it, the name of this WordPress site is used.', 'alastor' ), group: __( 'Name and colour', 'alastor' ) },
	{ id: 'brand_colour', type: 'custom', group: __( 'Name and colour', 'alastor' ), render: ( { value, onChange, error } ) => (
		<Field label={ __( 'Colour', 'alastor' ) } help={ __( 'For the bar at the top and the headings. When a colour is too light to read on paper, the headings stay black.', 'alastor' ) } error={ error }>
			<Input mono width={ 130 } value={ value || '' } onChange={ onChange } maxLength={ 7 } />
		</Field>
	) },
	{ id: 'brand_note', type: 'textarea', rows: 3, optional: true, label: __( 'Text at the end', 'alastor' ), help: __( 'For example how your client can reach you.', 'alastor' ), group: __( 'Name and colour', 'alastor' ) },
];

const reachFields = () => [
	{ id: 'reach', type: 'switch', group: __( 'Does the site answer?', 'alastor' ), label: __( 'Look whether the connected sites answer', 'alastor' ), help: __( 'This server opens the home page of each site whose owner allows it, every 15 minutes, up to 20 sites in one round. After two failures in a row you get a message, and again when the site is back. This works only while this hub runs its scheduled tasks. If the hub is down, nobody is told. A firewall that blocks the hub can look like a failure.', 'alastor' ) },
];

function ThisSite( { d } ) {
	const [ hub, turn ] = useHub();
	const [ asking, setAsking ] = useState( false );
	return (
		<>
			<Section title={ __( 'This site is a hub', 'alastor' ) }>
				<div className="al-stack">
					<ul className="al-bullets">{ HOW().map( ( t ) => <li key={ t }>{ t }</li> ) }</ul>
					<div><Button busy={ hub.busy } onClick={ () => setAsking( true ) }>{ __( 'Stop being a hub', 'alastor' ) }</Button></div>
				</div>
				<Ask open={ asking } danger title={ __( 'Stop being a hub?', 'alastor' ) } confirmLabel={ __( 'Stop', 'alastor' ) } onClose={ () => setAsking( false ) } onConfirm={ () => {
					setAsking( false );
					turn( false );
				} }><p>{ __( 'This works only when no site reports here any more. Remove the sites first, wait until each of them has been told, which takes about 15 minutes, and then stop. What disconnected sites left here is deleted.', 'alastor' ) }</p></Ask>
			</Section>
			<SettingsForm module="fleet" fields={ reachFields() } onSaved={ refresh } />
			{ d.link ? <Member link={ d.link } rights={ d.rights } /> : <Section title={ __( 'Connect this site to another hub', 'alastor' ) } description={ __( 'A hub can be looked after from another hub.', 'alastor' ) }><Connect rights={ d.rights } /></Section> }
		</>
	);
}

function Hub( { d, tab } ) {
	return (
		<Page
			title={ __( 'Many sites', 'alastor' ) } intro={ __( 'The state of all your sites in one place. Sites that need attention come first.', 'alastor' ) } actions={ <ConnectSite rights={ d.rights } reach={ d.reach } /> }
			tabs={ <Tabs label={ __( 'Many sites', 'alastor' ) } value={ tab } items={ [
				{ id: 'sites', label: __( 'Sites', 'alastor' ), to: '/fleet' },
				{ id: 'tasks', label: __( 'Tasks', 'alastor' ), to: '/fleet/tasks' },
				{ id: 'templates', label: __( 'Templates and rules', 'alastor' ), to: '/fleet/templates' },
				{ id: 'look', label: __( 'Look of reports', 'alastor' ), to: '/fleet/look' },
				{ id: 'this', label: __( 'This site', 'alastor' ), to: '/fleet/this' },
			] } /> }
		>
			{ tab === 'sites' && <Sites rights={ d.rights } reach={ d.reach } /> }
			{ tab === 'tasks' && <Tasks /> }
			{ tab === 'templates' && <Templates /> }
			{ tab === 'look' && <><SettingsForm module="fleet" fields={ lookFields() } onSaved={ () => invalidate( '/fleet/hub' ) } /><Logo /></> }
			{ tab === 'this' && <ThisSite d={ d } /> }
		</Page>
	);
}

function FleetScreen() {
	const { parts } = useRoute();
	const state = useApi( '/fleet' );
	const d = state.data;
	if ( d?.hub ) {
		if ( parts[ 0 ] === 'site' && /^\d+$/.test( parts[ 1 ] || '' ) ) {
			return parts[ 2 ] === 'report' ? <SiteReport key={ parts[ 1 ] } id={ parts[ 1 ] } /> : <Site key={ parts[ 1 ] } id={ parts[ 1 ] } rights={ d.rights } />;
		}
		if ( parts[ 0 ] === 'templates' && parts[ 1 ] ) {
			return <Template key={ parts[ 1 ] } id={ parts[ 1 ] } />;
		}
		return <Hub d={ d } tab={ [ 'tasks', 'templates', 'look', 'this' ].includes( parts[ 0 ] ) ? parts[ 0 ] : 'sites' } />;
	}
	return (
		<Page title={ __( 'Many sites', 'alastor' ) } intro={ d?.link ? __( 'This site is looked after from a hub. You decide what the hub may do.', 'alastor' ) : __( 'Look after several WordPress sites from one of them.', 'alastor' ) }>
			<Load state={ state }>{ ( x ) => (
				<>
					{ !! parts[ 0 ] && <Notice tone="info" title={ __( 'This site is not a hub', 'alastor' ) }>{ __( 'The page you opened exists only on a hub.', 'alastor' ) }</Notice> }
					{ x.link ? <Member link={ x.link } rights={ x.rights } /> : <Start d={ x } /> }
				</>
			) }</Load>
		</Page>
	);
}

export default {
	id: 'fleet', group: 'operations', order: 50, label: __( 'Many sites', 'alastor' ), icon: 'server', component: FleetScreen,
	keywords: 'fleet agency hub clients multiple sites connect pairing code template dashboard bulk report',
};
