/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Cell, ConfirmAction, DataTable, Empty, Filter, Icon, JobProgress, KeyValue, Link, Load, Menu, Notice, Page, Path, Search, Section, SettingsForm, Severity, Tabs, Tag, Time, Toolbar, api, fmt, go, invalidate, toast, useAction, useApi, useJob, useRoute } from '../../kit';
import './style.scss';

const refresh = () => invalidate( '/persistence', '/findings', '/overview', '/database' );

const STATES = () => ( {
	new: [ 'high', 'high', __( 'New', 'alastor' ) ],
	changed: [ 'medium', 'medium', __( 'Changed', 'alastor' ) ],
	gone: [ 'neutral', 'cross', __( 'Gone', 'alastor' ) ],
	known: [ 'ok', 'ok', __( 'As in the snapshot', 'alastor' ) ],
} );
export const State = ( { value } ) => {
	const [ tone, shape, label ] = STATES()[ value ] || STATES().known;
	return <Tag plain tone={ tone } shape={ shape }>{ label }</Tag>;
};

const NAMES = () => ( {
	plugin_name: __( 'Plugin name', 'alastor' ), author: __( 'Author', 'alastor' ), version: __( 'Version', 'alastor' ), sha256: 'SHA-256', size: __( 'Size', 'alastor' ), modified: __( 'Modified', 'alastor' ), in_use: __( 'In use', 'alastor' ),
	file: __( 'File', 'alastor' ), active: __( 'Active', 'alastor' ), php_files: __( 'PHP files', 'alastor' ), folder: __( 'Folder', 'alastor' ), kind: __( 'Kind', 'alastor' ), value: __( 'Value', 'alastor' ), events: __( 'Events', 'alastor' ), repeats: __( 'Repeats', 'alastor' ),
	next: __( 'Next run', 'alastor' ), code: __( 'Code', 'alastor' ), belongs_to: __( 'Belongs to', 'alastor' ), login: __( 'Login name', 'alastor' ), email: __( 'Email', 'alastor' ), roles: __( 'Roles', 'alastor' ), extra_rights: __( 'Rights outside the role', 'alastor' ),
	registered: __( 'Registered', 'alastor' ), locked: __( 'Locked', 'alastor' ), network_admin: __( 'Network administrator', 'alastor' ), role: __( 'Role', 'alastor' ), rights: __( 'Number of rights', 'alastor' ), administrative_rights: __( 'Administrative rights', 'alastor' ),
	all_rights: __( 'All rights', 'alastor' ), name: __( 'Name', 'alastor' ), administrator: __( 'Has administrative rights', 'alastor' ), created: __( 'Created', 'alastor' ), last_used: __( 'Last used', 'alastor' ), last_ip: __( 'Last IP address', 'alastor' ),
	table: __( 'Table', 'alastor' ), runs: __( 'Runs', 'alastor' ), created_by: __( 'Created by', 'alastor' ), plugin: __( 'Plugin', 'alastor' ), starts_with: __( 'Starts with', 'alastor' ), post_type: __( 'Type', 'alastor' ), status: __( 'Status', 'alastor' ), autoload: __( 'Autoload', 'alastor' ), examples: __( 'Next events', 'alastor' ),
} );
const TIMES = [ 'next', 'last_used' ];

function show( key, v ) {
	if ( key === 'size' ) {
		return fmt.bytes( v );
	}
	if ( TIMES.includes( key ) || ( key === 'created' && typeof v === 'number' ) ) {
		return v ? <Time value={ v } exact /> : __( 'never', 'alastor' );
	}
	if ( typeof v === 'boolean' ) {
		return v ? __( 'yes', 'alastor' ) : __( 'no', 'alastor' );
	}
	if ( Array.isArray( v ) ) {
		return v.length ? <ul className="al-persistence-list">{ v.map( ( x, i ) => <li key={ i } className="al-mono">{ typeof x === 'object' ? Object.values( x ).filter( Boolean ).join( ', ' ) : String( x ) }</li> ) }</ul> : '';
	}
	return <span className={ [ 'sha256', 'file', 'starts_with', 'value', 'code' ].includes( key ) ? 'al-mono al-persistence-wrap' : 'al-persistence-wrap' }>{ String( v ?? '' ) }</span>;
}

function Detail( { item } ) {
	const skip = [ 'user_id', 'uuid' ];
	const was = item.known_data;
	const diff = was ? Object.keys( { ...was, ...item.data } ).filter( ( k ) => ! skip.includes( k ) && JSON.stringify( was[ k ] ) !== JSON.stringify( item.data[ k ] ) ) : [];
	return (
		<div className="al-stack">
			{ item.signals.length > 0 && <ul className="al-persistence-signals">{ item.signals.map( ( s, i ) => <li key={ i }><Severity level={ s.severity } /> <span><strong>{ s.title }.</strong> <span className="al-persistence-wrap">{ s.text }</span></span></li> ) }</ul> }
			{ diff.length > 0 && <Section level={ 3 } title={ __( 'What changed', 'alastor' ) }><KeyValue items={ diff.map( ( k ) => ( { label: NAMES()[ k ] || k, value: <><span className="al-dim">{ show( k, was[ k ] ) || '-' }</span> <Icon name="arrow-right" size={ 12 } label={ __( 'is now', 'alastor' ) } /> { show( k, item.data[ k ] ) || '-' }</> } ) ) } /></Section> }
			<KeyValue items={ [
				...Object.entries( item.data ).filter( ( [ k, v ] ) => ! skip.includes( k ) && v !== '' && ! ( Array.isArray( v ) && ! v.length ) ).map( ( [ k, v ] ) => ( { label: NAMES()[ k ] || k, value: show( k, v ) } ) ),
				{ label: __( 'First seen', 'alastor' ), value: <Time value={ item.first_seen } exact /> },
				{ label: __( 'Last seen', 'alastor' ), value: <Time value={ item.last_seen } exact /> },
			] } />
		</div>
	);
}

/** The offered actions of one entry: a menu, and the dialog of the chosen one. */
export function Actions( { item, onDone } ) {
	const [ open, setOpen ] = useState( null );
	const list = item.offered || [];
	const items = [ ...( item.finding_id ? [ { label: __( 'Open the finding', 'alastor' ), icon: 'findings', href: `/findings/${ item.finding_id }` } ] : [] ), ...list.map( ( a ) => ( { label: a.label, detail: a.description, danger: a.danger, onSelect: () => setOpen( a ) } ) ) ];
	if ( ! items.length ) {
		return null;
	}
	return (
		<span onClick={ ( e ) => e.stopPropagation() } onKeyDown={ ( e ) => e.stopPropagation() } role="presentation">
			<Menu label={ sprintf( /* translators: %s: name */ __( 'Actions for %s', 'alastor' ), item.label ) } align="end" items={ items } />
			{ open && <ConfirmAction open path={ `/persistence/items/${ item.id }/${ open.id }` } args={ {} } label={ open.label } title={ `${ open.label }?` } danger={ open.danger } onClose={ () => setOpen( null ) } onDone={ () => {
				setOpen( null );
				refresh();
				onDone?.();
			} } /> }
		</span>
	);
}

function Foothold( { f } ) {
	return (
		<li className="al-persistence-foothold">
			<div className="al-row"><Severity level={ f.severity } />{ f.returned > 0 && <Tag plain tone="high" shape="high">{ sprintf( /* translators: %d: number */ _n( 'came back %d time', 'came back %d times', f.returned, 'alastor' ), f.returned ) }</Tag> }</div>
			<Link to={ `/findings/${ f.id }` } quiet><span className="al-persistence-wrap">{ f.title }</span></Link>
			{ f.place && ! f.title.includes( f.object ) && /[\\/]/.test( f.object ) && <Path value={ f.object } short /> }
			{ f.place && <span className="al-dim al-persistence-small">{ f.place }</span> }
		</li>
	);
}

/** What could stay, and with an arrow what it allows. */
const Way = ( { g } ) => (
	<section className="al-way" aria-label={ g.title }>
		<div><ul>{ g.footholds.map( ( f ) => <Foothold key={ f.id } f={ f } /> ) }</ul>{ g.more > 0 && <Link to="/findings">{ sprintf( /* translators: %d: number */ __( '%d more', 'alastor' ), g.more ) }</Link> }</div>
		<span aria-hidden="true" />
		<div><h2>{ g.title }</h2><p className="al-dim">{ g.text }</p></div>
	</section>
);

function PathMap( { summary } ) {
	const state = useApi( '/persistence/map' );
	return (
		<Load state={ state }>
			{ ( map ) => {
				if ( ! map.groups.length ) {
					return (
						<div className="al-stack al-stack--loose">
							<Empty art={ summary.unchecked ? 'unread' : 'paths' } title={ __( 'No open return path', 'alastor' ) }>
								{ summary.unchecked ? __( 'Some places were not checked yet, so this is not the full picture.', 'alastor' ) : __( 'The last check found nothing suspicious in the places ALASTOR can see, and nothing that differs from the snapshot without an explanation. What it cannot see is listed under Coverage.', 'alastor' ) }
							</Empty>
							{ map.ways.length > 0 && <Section title={ __( 'Open ways in', 'alastor' ) }><ul className="al-persistence-nodes">{ map.ways.map( ( f ) => <Foothold key={ f.id } f={ f } /> ) }</ul></Section> }
						</div>
					);
				}
				return (
					<div className="al-stack">
						<div>
							<div className="al-ways__heads" aria-hidden="true"><span>{ __( 'What could stay', 'alastor' ) }</span><span>{ __( 'What it allows', 'alastor' ) }</span></div>
							<div className="al-ways">{ map.groups.map( ( g ) => <Way key={ g.id } g={ g } /> ) }</div>
						</div>
						<Section title={ __( 'Ways in', 'alastor' ) }>
							{ map.ways.length > 0 ? <ul className="al-persistence-nodes">{ map.ways.map( ( f ) => <Foothold key={ f.id } f={ f } /> ) }</ul> : <p className="al-dim">{ __( 'No open finding shows a way in. A stolen password or a hole that was closed since leaves no trace here.', 'alastor' ) }</p> }
							{ map.ways_more > 0 && <Link to="/findings">{ sprintf( /* translators: %d: number */ __( '%d more', 'alastor' ), map.ways_more ) }</Link> }
						</Section>
						<p className="al-dim al-persistence-text">{ __( 'Every entry is an open finding. The map sorts them; it does not prove that a certain way in led to a certain entry. Close what could stay first, then the ways in, then clean the rest.', 'alastor' ) }</p>
					</div>
				);
			} }
		</Load>
	);
}

function Entries( { surfaces, changes } ) {
	const { query } = useRoute();
	const set = ( v ) => go( v, { replace: true } );
	const accept = useAction( ( ids ) => api.post( '/persistence/accept', { ids } ) );
	const state = changes ? ( query.state?.length ? query.state : [ 'new', 'changed', 'gone' ] ) : query.state;
	const filtered = !! ( query.search || query.surface?.length || query.state?.length );
	return (
		<div>
			{ changes && <p className="al-persistence-text al-persistence-lead">{ __( 'What differs from the snapshot. Mark what you know. What nobody knows deserves a closer look, even when it has no finding.', 'alastor' ) }</p> }
			<Toolbar actions={ changes ? <ConfirmAction path="/persistence/snapshot" args={ {} } label={ __( 'Mark all as known', 'alastor' ) } title={ __( 'Mark every change as known?', 'alastor' ) } onDone={ refresh } /> : null }>
				<Search value={ query.search } onChange={ ( search ) => set( { search } ) } placeholder={ __( 'Search name', 'alastor' ) } />
				<Filter multiple label={ __( 'Place', 'alastor' ) } value={ query.surface } onChange={ ( surface ) => set( { surface } ) } options={ surfaces.map( ( s ) => ( { value: s.id, label: s.label, count: changes ? s.changes : s.items } ) ) } />
				<Filter multiple label={ __( 'State', 'alastor' ) } value={ query.state } onChange={ ( v ) => set( { state: v } ) } options={ Object.keys( STATES() ).filter( ( k ) => ! changes || k !== 'known' ).map( ( value ) => ( { value, label: STATES()[ value ][ 2 ], mark: <State value={ value } /> } ) ) } />
			</Toolbar>
			<DataTable
				label={ changes ? __( 'Changes since the snapshot', 'alastor' ) : __( 'Everything found', 'alastor' ) } path="/persistence/items" params={ { search: query.search, surface: query.surface, state } } syncUrl
				filtered={ filtered } onClearFilters={ () => set( { search: '', surface: '', state: '' } ) }
				empty={ <Empty title={ changes ? __( 'Nothing changed since the snapshot', 'alastor' ) : __( 'Nothing is recorded yet', 'alastor' ) }>{ changes ? null : __( 'Run the first check.', 'alastor' ) }</Empty> }
				rowLabel={ ( r ) => r.label }
				detail={ ( r ) => <Detail item={ r } /> }
				selectable={ changes }
				bulk={ ( rows, clear ) => <Button size="sm" busy={ accept.busy } onClick={ () => accept.run( rows.map( ( r ) => r.id ) ).then( ( a ) => {
					toast.ok( sprintf( /* translators: %d: number */ _n( '%d entry marked as known', '%d entries marked as known', a.accepted, 'alastor' ), a.accepted ) );
					clear();
					refresh();
				}, toast.error ) }>{ __( 'Mark as known', 'alastor' ) }</Button> }
				columns={ [
					{ id: 'state', label: __( 'State', 'alastor' ), sortable: true, width: changes ? 110 : 170, priority: changes ? 1 : 2, nowrap: true, render: ( r ) => <State value={ r.state } /> },
					{ id: 'label', label: __( 'Name', 'alastor' ), sortable: true, firstDir: 'asc', lines: 2, render: ( r ) => <Cell title={ <span className="al-persistence-wrap">{ r.label }</span> } detail={ surfaces.find( ( s ) => s.id === r.surface )?.label || r.surface } /> },
					{ id: 'finding', label: __( 'Finding', 'alastor' ), width: 130, priority: 2, render: ( r ) => ( r.finding_id && r.signals.length ? <Link to={ `/findings/${ r.finding_id }` }>{ __( 'Open finding', 'alastor' ) }</Link> : <span className="al-dim">{ __( 'none', 'alastor' ) }</span> ) },
					{ id: 'changed_at', label: changes ? __( 'Noticed', 'alastor' ) : __( 'Last change', 'alastor' ), sortable: true, width: 130, priority: 3, nowrap: true, render: ( r ) => ( r.changed_at ? <Time value={ r.changed_at } /> : <span className="al-dim">{ __( 'none', 'alastor' ) }</span> ) },
					{ id: 'act', label: __( 'Actions', 'alastor' ), hideLabel: true, width: 56, align: 'end', render: ( r ) => <Actions item={ r } /> },
				] }
			/>
		</div>
	);
}

const GROUPS = () => ( { files: __( 'Files', 'alastor' ), schedule: __( 'Scheduled', 'alastor' ), accounts: __( 'Accounts', 'alastor' ), database: __( 'Database', 'alastor' ) } );
const OFTEN = () => ( { hourly: __( 'every hour', 'alastor' ), daily: __( 'every day', 'alastor' ), weekly: __( 'every week', 'alastor' ), off: __( 'only when you start it', 'alastor' ) } );
const REASONS = () => ( { link: __( 'link to another place, not followed', 'alastor' ), unreadable: __( 'could not be read', 'alastor' ), too_deep: __( 'too many folders inside each other', 'alastor' ), special: __( 'not a normal file', 'alastor' ), gone: __( 'disappeared during the check', 'alastor' ) } );

function Coverage( { data } ) {
	return (
		<div className="al-stack al-stack--loose">
			{ Object.entries( GROUPS() ).map( ( [ group, title ] ) => (
				<Section key={ group } title={ title }>
					<div className="al-persistence-coverage">
						{ data.surfaces.filter( ( s ) => s.group === group ).map( ( s ) => (
							<details key={ s.id }>
								<summary>
									<span className="al-persistence-place">{ s.label }</span>
									<span className="al-persistence-meta">
										{ ! s.checked_at && <Tag plain tone="neutral" shape="ask">{ __( 'Not checked yet', 'alastor' ) }</Tag> }
										{ s.checked_at && ! s.complete && <Tag plain tone="medium" shape="medium">{ __( 'Checked in part', 'alastor' ) }</Tag> }
										{ s.checked_at && s.complete && <span className="al-dim">{ __( 'Checked', 'alastor' ) } <Time value={ s.checked_at } /></span> }
									</span>
								</summary>
								<div className="al-stack">
									{ s.problem && <Notice tone="warning" title={ __( 'Not everything could be checked', 'alastor' ) }>{ s.problem }</Notice> }
									<KeyValue items={ [
										{ label: __( 'What is checked', 'alastor' ), value: s.about.checks },
										{ label: __( 'What stays unseen', 'alastor' ), value: s.about.limits },
										{ label: __( 'When it can be harmless', 'alastor' ), value: s.about.doubt },
										{ label: __( 'What ALASTOR can do', 'alastor' ), value: s.about.fix },
										{ label: __( 'What it needs', 'alastor' ), value: s.about.needs },
										{ label: __( 'How often', 'alastor' ), value: OFTEN()[ s.often ] },
										{ label: __( 'Snapshot', 'alastor' ), value: s.snapshot_at ? fmt.datetime( s.snapshot_at ) : __( 'not taken yet', 'alastor' ) },
										{ label: __( 'Entries', 'alastor' ), value: s.checked_at ? <Link to={ `/persistence/entries?surface[]=${ s.id }` }>{ fmt.number( s.items ) }</Link> : __( 'unknown', 'alastor' ) },
									] } />
									{ s.skipped.length > 0 && <div><h4>{ __( 'Skipped', 'alastor' ) }</h4><ul className="al-persistence-list">{ s.skipped.map( ( x, i ) => <li key={ i }><Path value={ x.path } short /> <span className="al-dim">{ REASONS()[ x.reason ] || x.reason }</span></li> ) }</ul>{ s.skipped_more > 0 && <p className="al-dim">{ sprintf( /* translators: %d: number */ __( 'and %d more', 'alastor' ), s.skipped_more ) }</p> }</div> }
								</div>
							</details>
						) ) }
					</div>
				</Section>
			) ) }
			<Section title={ __( 'What no WordPress plugin can see', 'alastor' ) } description={ __( 'An attacker can also stay in these places. Check them yourself or ask your host.', 'alastor' ) }>
				<KeyValue items={ data.outside.map( ( o ) => ( { label: o.what, value: o.where } ) ) } />
			</Section>
		</div>
	);
}

function Copies() {
	const state = useApi( '/persistence/copies' );
	const kinds = { cron: __( 'Scheduled task', 'alastor' ), rights: __( 'Rights of an account', 'alastor' ), app_passwords: __( 'Application passwords', 'alastor' ), option: __( 'Option or role', 'alastor' ) };
	return (
		<Load state={ state }>
			{ ( d ) => (
				<div>
					<p className="al-persistence-text al-persistence-lead">{ __( 'Made before each change on this screen, and stored encrypted. Files are under Quarantine.', 'alastor' ) }</p>
					<DataTable
						label={ __( 'Copies', 'alastor' ) } rows={ d.items } empty={ <Empty art="copies" title={ __( 'No copies yet', 'alastor' ) }>{ __( 'When you remove a task, an option or rights here, the old state is kept in this list.', 'alastor' ) }</Empty> }
						columns={ [
							{ id: 'label', label: __( 'What', 'alastor' ), render: ( r ) => <Cell title={ <span className="al-persistence-wrap">{ r.label }</span> } detail={ kinds[ r.kind ] || r.kind } /> },
							{ id: 'created_at', label: __( 'Made', 'alastor' ), sortable: true, width: 130, priority: 2, nowrap: true, render: ( r ) => <Time value={ r.created_at } /> },
							{ id: 'by', label: __( 'By', 'alastor' ), width: 140, priority: 3 },
							{ id: 'restored_at', label: __( 'Put back', 'alastor' ), width: 130, priority: 3, nowrap: true, render: ( r ) => ( r.restored_at ? <Time value={ r.restored_at } /> : <span className="al-dim">{ __( 'no', 'alastor' ) }</span> ) },
							{ id: 'act', label: __( 'Actions', 'alastor' ), hideLabel: true, width: 120, align: 'end', render: ( r ) => <ConfirmAction size="sm" icon="undo" path={ `/persistence/copies/${ r.id }/restore` } args={ {} } label={ __( 'Put back', 'alastor' ) } about={ r.label } title={ __( 'Put it back?', 'alastor' ) } onDone={ refresh } /> },
						] }
					/>
				</div>
			) }
		</Load>
	);
}

const Settings = () => (
	<SettingsForm module="persistence" onSaved={ refresh } fields={ [
		{ id: 'schedule', type: 'select', label: __( 'Full check', 'alastor' ), width: 220, options: [ { value: 'off', label: __( 'Only by hand', 'alastor' ) }, { value: 'daily', label: __( 'Every day', 'alastor' ) }, { value: 'weekly', label: __( 'Every week', 'alastor' ) } ], help: __( 'Reads all places, including uploads, options and posts.', 'alastor' ) },
		{ id: 'quick', type: 'switch', label: __( 'Short check every hour', 'alastor' ), help: __( 'Accounts, tasks, must-use plugins and settings. Also runs about a minute after someone gets a new role or application password.', 'alastor' ), warning: ( v ) => ( v.quick ? '' : __( 'A new administrator is then noticed only by the full check.', 'alastor' ) ) },
	] } />
);

const TABS = [ 'map', 'changes', 'entries', 'coverage', 'copies', 'settings' ];

function PersistenceScreen() {
	const { parts } = useRoute();
	const tab = TABS.includes( parts[ 0 ] ) ? parts[ 0 ] : 'map';
	const state = useApi( '/persistence' );
	const run = useJob( { type: 'persistence.check' }, { onFinish: refresh } );
	const d = state.data;
	const never = d && ! d.snapshot_at;
	const start = <Button variant="primary" icon="persistence" busy={ run.busy === 'start' } disabled={ run.open } onClick={ () => run.start() }>{ never ? __( 'Start the first check', 'alastor' ) : __( 'Check now', 'alastor' ) }</Button>;
	return (
		<Page
			title={ __( 'Return paths', 'alastor' ) }
			intro={ __( 'How someone who got in once could stay on this site or come back after a clean-up.', 'alastor' ) }
			actions={ ! never && start }
			meta={ d && ! never && <>
				<span>{ d.checked_at ? <>{ __( 'All places checked', 'alastor' ) } <Time value={ d.checked_at } /></> : sprintf( /* translators: %d: number */ _n( '%d place not checked yet', '%d places not checked yet', d.unchecked, 'alastor' ), d.unchecked ) }</span>
				<span>{ __( 'Snapshot from', 'alastor' ) } { fmt.datetime( d.snapshot_at ) }</span>
				{ d.returned > 0 && <Tag tone="high" shape="high">{ sprintf( /* translators: %d: number */ _n( '%d came back', '%d came back', d.returned, 'alastor' ), d.returned ) }</Tag> }
			</> }
			tabs={ <Tabs label={ __( 'Return paths', 'alastor' ) } value={ tab } items={ [
				{ id: 'map', label: __( 'Map', 'alastor' ), to: '/persistence', count: d?.open || undefined },
				{ id: 'changes', label: __( 'Changes', 'alastor' ), to: '/persistence/changes', count: d?.changes || undefined },
				{ id: 'entries', label: __( 'Everything found', 'alastor' ), to: '/persistence/entries' },
				{ id: 'coverage', label: __( 'Coverage', 'alastor' ), to: '/persistence/coverage' },
				{ id: 'copies', label: __( 'Copies', 'alastor' ), to: '/persistence/copies' },
				{ id: 'settings', label: __( 'Settings', 'alastor' ), to: '/persistence/settings' },
			] } /> }
		>
			{ run.open && <JobProgress run={ run } unit={ __( 'places', 'alastor' ) } /> }
			{ tab === 'settings' && <Settings /> }
			{ tab === 'copies' && <Copies /> }
			{ [ 'map', 'changes', 'entries', 'coverage' ].includes( tab ) && <Load state={ state }>
				{ ( data ) => {
					if ( tab === 'coverage' ) {
						return <Coverage data={ data } />;
					}
					if ( never ) {
						return run.open ? null : <Empty art="unread" title={ __( 'Not checked yet', 'alastor' ) } action={ start }>{ __( 'The first check looks for known signs of a break-in and takes a snapshot. Later checks show what is new or changed since then. The snapshot is only as clean as the site is today.', 'alastor' ) }</Empty>;
					}
					return tab === 'map' ? <PathMap summary={ data } /> : <Entries key={ tab } surfaces={ data.surfaces } changes={ tab === 'changes' } />;
				} }
			</Load> }
		</Page>
	);
}

export default {
	id: 'persistence', group: 'protection', order: 25, label: __( 'Return paths', 'alastor' ), icon: 'persistence', component: PersistenceScreen,
	keywords: 'persistence backdoor reinfection cron tasks must-use administrators application passwords snapshot',
	badge: { path: '/persistence', read: ( d ) => d.open, label: __( 'open', 'alastor' ) },
	pages: [ { to: '/persistence/changes', label: __( 'Changes since the snapshot', 'alastor' ) }, { to: '/persistence/coverage', label: __( 'Coverage of the return path check', 'alastor' ) }, { to: '/persistence/copies', label: __( 'Copies for undo', 'alastor' ) } ],
};
