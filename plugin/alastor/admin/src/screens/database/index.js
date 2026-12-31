/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { __, sprintf } from '@wordpress/i18n';
import { Button, Cell, Code, DataTable, Drawer, Empty, Facts, Hash, JobProgress, KeyValue, Link, Load, Notice, Page, Search, Section, Select, Severity, Tabs, Tag, Time, Toolbar, fmt, go, invalidate, useApi, useJob, useRoute } from '../../kit';
import './style.scss';

const PLACES = [ 'triggers', 'snippets', 'options', 'scripts', 'autoload', 'content', 'settings', 'roles' ];
const OWNERS = () => ( { core: 'WordPress', alastor: 'ALASTOR', other: __( 'Plugin or theme', 'alastor' ), foreign: __( 'Other prefix', 'alastor' ) } );

/** Bytes of options loaded on every request, from which WordPress itself warns under Site Health. */
const MUCH = 800000;

function Summary() {
	const state = useApi( '/database' );
	return (
		<Load state={ state }>
			{ ( d ) => (
				<div className="al-stack al-stack--loose">
					{ d.problem && <Notice tone="warning" title={ __( 'Not everything can be read', 'alastor' ) }>{ d.problem }</Notice> }
					{ d.missing.length > 0 && <Notice tone="danger" title={ __( 'WordPress tables are missing', 'alastor' ) }>{ d.missing.join( ', ' ) }</Notice> }
					<Facts
						lead={ sprintf( /* translators: 1: number of tables, 2: size */ __( 'The database has %1$s tables and takes %2$s.', 'alastor' ), fmt.number( d.tables ), fmt.bytes( d.size ) ) }
						more={ [ d.other_tables > 0 && sprintf( /* translators: %s: number of tables */ __( 'Tables from plugins or others: %s.', 'alastor' ), fmt.number( d.other_tables ) ), sprintf( /* translators: %s: number of options */ __( 'Options: %s.', 'alastor' ), fmt.number( d.options ) ), d.autoload_size <= MUCH && sprintf( /* translators: 1: size, 2: number of options */ __( 'Every request loads %1$s in %2$s options.', 'alastor' ), fmt.bytes( d.autoload_size ), fmt.number( d.autoloaded ) ) ].filter( Boolean ).join( ' ' ) }
						rows={ d.autoload_size > MUCH ? [ { id: 'autoload', value: fmt.bytes( d.autoload_size ), tone: 'medium', title: __( 'Loaded on every request', 'alastor' ), text: sprintf( /* translators: %s: number */ __( 'In %s options. That much can slow every page down.', 'alastor' ), fmt.number( d.autoloaded ) ), action: <Button size="sm" href="/database/options?autoload=yes">{ __( 'Show the options', 'alastor' ) }</Button> } ] : [] }
					/>
					<Section title={ __( 'Findings in the database', 'alastor' ) } description={ d.checked_at ? <>{ __( 'Stored code, options and posts were last checked', 'alastor' ) } <Time value={ d.checked_at } />.</> : __( 'Not checked yet.', 'alastor' ) }>
						{ d.findings.length ? <ul className="al-database-findings">{ d.findings.map( ( f ) => <li key={ f.id }><Severity level={ f.severity } /><Link to={ `/findings/${ f.id }` } quiet>{ f.title }</Link></li> ) }</ul> : <p className="al-dim">{ d.checked_at ? __( 'No open finding.', 'alastor' ) : __( 'Start the check to look for suspicious code and settings.', 'alastor' ) }</p> }
					</Section>
					<KeyValue items={ [
						{ label: __( 'Server', 'alastor' ), value: d.server },
						{ label: __( 'Character set', 'alastor' ), value: d.charset },
						{ label: __( 'Table prefix', 'alastor' ), value: <code>{ d.prefix }</code> },
					] } />
				</div>
			) }
		</Load>
	);
}

function Tables() {
	const state = useApi( '/database/tables' );
	const { query } = useRoute();
	return (
		<Load state={ state }>
			{ ( d ) => {
				const rows = d.items.filter( ( t ) => ( ! query.search || t.name.includes( query.search ) ) && ( ! query.owner || t.owner === query.owner ) );
				return (
					<div>
						{ d.problem && <Notice tone="warning" title={ d.problem } /> }
						<Toolbar>
							<Search value={ query.search } onChange={ ( search ) => go( { search }, { replace: true } ) } placeholder={ __( 'Search tables', 'alastor' ) } />
							<Select label={ __( 'Belongs to', 'alastor' ) } width={ 180 } value={ query.owner || '' } onChange={ ( owner ) => go( { owner }, { replace: true } ) } options={ [ { value: '', label: __( 'All tables', 'alastor' ) }, ...Object.entries( OWNERS() ).map( ( [ value, label ] ) => ( { value, label } ) ) ] } />
						</Toolbar>
						<DataTable
							label={ __( 'Tables', 'alastor' ) } rows={ rows } sort={ { by: 'size', dir: 'desc' } } perPage={ 50 } dense
							filtered={ !! ( query.search || query.owner ) } onClearFilters={ () => go( { search: '', owner: '' }, { replace: true } ) }
							empty={ <Empty title={ __( 'No tables to show', 'alastor' ) } /> }
							columns={ [
								{ id: 'name', label: __( 'Table', 'alastor' ), sortable: true, firstDir: 'asc', render: ( t ) => <span className="al-mono al-database-wrap">{ t.name }</span> },
								{ id: 'owner', label: __( 'Belongs to', 'alastor' ), sortable: true, width: 150, priority: 2, render: ( t ) => OWNERS()[ t.owner ] },
								{ id: 'rows', label: __( 'Rows, about', 'alastor' ), sortable: true, width: 130, align: 'end', priority: 2, render: ( t ) => fmt.number( t.rows ) },
								{ id: 'size', label: __( 'Size', 'alastor' ), sortable: true, width: 110, align: 'end', nowrap: true, render: ( t ) => ( t.view ? __( 'view', 'alastor' ) : fmt.bytes( t.size ) ) },
								{ id: 'engine', label: __( 'Engine', 'alastor' ), width: 110, priority: 3 },
							] }
						/>
						<p className="al-dim">{ __( 'The database estimates the number of rows. A table with another prefix can belong to a second site that shares this database.', 'alastor' ) }</p>
					</div>
				);
			} }
		</Load>
	);
}

function OptionDrawer( { name, onClose } ) {
	const state = useApi( name ? '/database/option' : '', { params: { name } } );
	const types = { list: __( 'List', 'alastor' ), object: __( 'PHP object, not opened', 'alastor' ), text: __( 'Text', 'alastor' ) };
	return (
		<Drawer open={ !! name } onClose={ onClose } title={ name || '' }>
			<Load state={ state }>
				{ ( o ) => (
					<div className="al-stack">
						{ o.signs.length > 0 && <Notice tone="warning" title={ __( 'Contains signs of suspicious code', 'alastor' ) }>{ o.signs.map( ( s ) => s.title ).join( '. ' ) }</Notice> }
						<KeyValue items={ [ { label: __( 'Kind', 'alastor' ), value: types[ o.type ] || o.type }, { label: __( 'Size', 'alastor' ), value: fmt.bytes( o.size ) }, { label: 'SHA-256', value: <Hash value={ o.sha256 } /> } ] } />
						{ o.hidden ? <Notice tone="info" title={ __( 'The value is not shown', 'alastor' ) }>{ __( 'Its name suggests a password, key or licence, so ALASTOR does not send it to the browser.', 'alastor' ) }</Notice> : <Code block wrap maxHeight={ 460 } label={ o.cut ? __( 'First 6,000 characters', 'alastor' ) : __( 'Value', 'alastor' ) }>{ o.text || __( '(empty)', 'alastor' ) }</Code> }
						{ ! o.hidden && <p className="al-dim">{ __( 'Passwords, keys and email addresses are masked.', 'alastor' ) }</p> }
					</div>
				) }
			</Load>
		</Drawer>
	);
}

function OptionList() {
	const { query } = useRoute();
	const set = ( v, o = { replace: true } ) => go( v, o );
	return (
		<div>
			<Toolbar>
				<Search value={ query.search } onChange={ ( search ) => set( { search } ) } placeholder={ __( 'Search option name', 'alastor' ) } />
				<Select label={ __( 'Loading', 'alastor' ) } width={ 220 } value={ query.autoload || '' } onChange={ ( autoload ) => set( { autoload } ) } options={ [ { value: '', label: __( 'All options', 'alastor' ) }, { value: 'yes', label: __( 'Loaded on every request', 'alastor' ) }, { value: 'no', label: __( 'Loaded when needed', 'alastor' ) } ] } />
			</Toolbar>
			<DataTable
				label={ __( 'Options', 'alastor' ) } path="/database/options" params={ { search: query.search, autoload: query.autoload } } syncUrl dense sort={ { by: 'size', dir: 'desc' } }
				filtered={ !! ( query.search || query.autoload ) } onClearFilters={ () => set( { search: '', autoload: '' } ) }
				empty={ <Empty title={ __( 'No options', 'alastor' ) } /> }
				rowLabel={ ( r ) => r.name } onRow={ ( r ) => set( { name: r.name }, {} ) }
				columns={ [
					{ id: 'name', label: __( 'Option', 'alastor' ), sortable: true, firstDir: 'asc', render: ( r ) => <span className="al-mono al-database-wrap">{ r.name }</span> },
					{ id: 'autoload', label: __( 'Loading', 'alastor' ), width: 180, priority: 2, render: ( r ) => ( r.autoload ? __( 'On every request', 'alastor' ) : <span className="al-dim">{ __( 'When needed', 'alastor' ) }</span> ) },
					{ id: 'size', label: __( 'Size', 'alastor' ), sortable: true, width: 100, align: 'end', nowrap: true, render: ( r ) => fmt.bytes( r.size ) },
				] }
			/>
			<OptionDrawer name={ query.name } onClose={ () => set( { name: '' } ) } />
		</div>
	);
}

function Stored() {
	const state = useApi( '/database/code' );
	return (
		<Load state={ state }>
			{ ( d ) => (
				<div className="al-stack al-stack--loose">
					<Section title={ __( 'Triggers, events and routines', 'alastor' ) } description={ __( 'Code the database runs by itself. WordPress uses none.', 'alastor' ) }>
						{ d.problem && <Notice tone="warning" title={ __( 'Not everything can be read', 'alastor' ) }>{ d.problem }</Notice> }
						<DataTable label={ __( 'Triggers, events and routines', 'alastor' ) } rows={ d.stored } empty={ <Empty compact title={ d.problem ? __( 'Nothing that ALASTOR may see', 'alastor' ) : __( 'None in this database', 'alastor' ) } /> }
							detail={ ( r ) => <div className="al-stack"><KeyValue items={ [ { label: __( 'Created by', 'alastor' ), value: r.definer }, { label: __( 'Created', 'alastor' ), value: r.created } ] } /><Code block wrap maxHeight={ 320 }>{ r.code || __( '(the database does not show the code to this user)', 'alastor' ) }</Code></div> }
							columns={ [
								{ id: 'name', label: __( 'Name', 'alastor' ), render: ( r ) => <Cell title={ <span className="al-mono al-database-wrap">{ r.name }</span> } detail={ r.kind } /> },
								{ id: 'table', label: __( 'Table', 'alastor' ), priority: 2, mono: true },
								{ id: 'runs', label: __( 'Runs', 'alastor' ), priority: 2 },
							] } />
					</Section>
					<Section title={ __( 'Code snippets', 'alastor' ) } description={ __( 'Saved by snippet and header plugins that ALASTOR knows.', 'alastor' ) }>
						<DataTable label={ __( 'Code snippets', 'alastor' ) } rows={ d.snippets } empty={ <Empty compact title={ __( 'No snippets found', 'alastor' ) } /> }
							detail={ ( r ) => <Code block wrap maxHeight={ 320 }>{ r.code }</Code> }
							columns={ [
								{ id: 'name', label: __( 'Snippet', 'alastor' ), render: ( r ) => <Cell title={ r.name || r.id } detail={ r.plugin } /> },
								{ id: 'active', label: __( 'State', 'alastor' ), width: 120, render: ( r ) => <Tag plain tone={ r.active ? 'ok' : 'neutral' } shape={ r.active ? 'ok' : 'cross' }>{ r.active ? __( 'Active', 'alastor' ) : __( 'Off', 'alastor' ) }</Tag> },
								{ id: 'size', label: __( 'Size', 'alastor' ), width: 100, align: 'end', priority: 2, render: ( r ) => fmt.bytes( r.size ) },
							] } />
					</Section>
				</div>
			) }
		</Load>
	);
}

function DatabaseScreen() {
	const { parts } = useRoute();
	const tab = [ 'tables', 'options', 'code' ].includes( parts[ 0 ] ) ? parts[ 0 ] : 'summary';
	const run = useJob( { type: 'persistence.check' }, { onFinish: () => invalidate( '/database', '/persistence', '/findings', '/overview' ) } );
	return (
		<Page
			title={ __( 'Database', 'alastor' ) }
			intro={ __( 'What is stored in the database of this site. This screen only reads; it changes nothing.', 'alastor' ) }
			actions={ <Button variant="primary" icon="database" busy={ run.busy === 'start' } disabled={ run.open } onClick={ () => run.start( { surfaces: PLACES } ) }>{ __( 'Check the database', 'alastor' ) }</Button> }
			tabs={ <Tabs label={ __( 'Database', 'alastor' ) } value={ tab } items={ [
				{ id: 'summary', label: __( 'Summary', 'alastor' ), to: '/database' },
				{ id: 'tables', label: __( 'Tables', 'alastor' ), to: '/database/tables' },
				{ id: 'options', label: __( 'Options', 'alastor' ), to: '/database/options' },
				{ id: 'code', label: __( 'Stored code', 'alastor' ), to: '/database/code' },
			] } /> }
		>
			{ run.open && <JobProgress run={ run } unit={ __( 'places', 'alastor' ) } /> }
			{ tab === 'summary' && <Summary /> }
			{ tab === 'tables' && <Tables /> }
			{ tab === 'options' && <OptionList /> }
			{ tab === 'code' && <Stored /> }
		</Page>
	);
}

export default {
	id: 'database', group: 'protection', order: 45, label: __( 'Database', 'alastor' ), icon: 'database', component: DatabaseScreen,
	keywords: 'tables options autoload triggers snippets sql',
	pages: [ { to: '/database/options', label: __( 'Options in the database', 'alastor' ) }, { to: '/database/code', label: __( 'Triggers and snippets', 'alastor' ) } ],
};
