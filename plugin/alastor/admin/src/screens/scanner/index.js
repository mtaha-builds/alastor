/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Art, Button, Cell, Checkbox, Code, Confidence, ConfirmAction, DataTable, Empty, ErrorState, Field, Figure, Figures, Filter, JobProgress, KeyValue, Link, ListInput, Load, Notice, Page, Path, Radios, Search, Section, Select, SettingsForm, Severity, Status, Switch, Tabs, Tag, Textarea, Time, Toolbar, api, confidenceLabel, fmt, go, invalidate, severityLabel, toast, useAction, useApi, useJob, useRoute, SEVERITIES } from '../../kit';
import './style.scss';

const MODES = () => ( {
	quick: __( 'Quick', 'alastor' ),
	full: __( 'Full', 'alastor' ),
	custom: __( 'Chosen parts', 'alastor' ),
} );
const TABLES = () => ( {
	options: __( 'Settings and widgets', 'alastor' ),
	posts: __( 'Posts and pages', 'alastor' ),
	postmeta: __( 'Extra fields and page builder content', 'alastor' ),
	comments: __( 'Comments', 'alastor' ),
} );
const REASONS = () => ( {
	too_large: __( 'Too large', 'alastor' ),
	unreadable: __( 'Not readable', 'alastor' ),
	partial: __( 'Only partly checked', 'alastor' ),
	excluded: __( 'Left out by your settings', 'alastor' ),
	link: __( 'Link to another place', 'alastor' ),
	too_deep: __( 'Nested too deep', 'alastor' ),
	special: __( 'Not a normal file', 'alastor' ),
	gone: __( 'Gone before it was read', 'alastor' ),
} );
const GROUPS = () => ( {
	known: __( 'Known malware', 'alastor' ),
	execution: __( 'Running foreign code', 'alastor' ),
	obfuscation: __( 'Hidden code', 'alastor' ),
	webshell: __( 'Web shells', 'alastor' ),
	account: __( 'Accounts', 'alastor' ),
	injection: __( 'Injected scripts', 'alastor' ),
	redirect: __( 'Redirects', 'alastor' ),
	skimmer: __( 'Payment pages', 'alastor' ),
	seo: __( 'Search spam', 'alastor' ),
	cloaking: __( 'Search engine tricks', 'alastor' ),
	mail: __( 'Mail spam', 'alastor' ),
	location: __( 'Places and names', 'alastor' ),
} );
const METHODS = () => ( { signature: __( 'Known sign', 'alastor' ), heuristic: __( 'Suspicious structure', 'alastor' ) } );
const KINDS = () => ( { php: 'PHP', js: 'JavaScript', html: 'HTML', db: __( 'database', 'alastor' ), svg: 'SVG', image: __( 'pictures', 'alastor' ), binary: __( 'other files', 'alastor' ), htaccess: '.htaccess', ini: '.ini', any: __( 'everything', 'alastor' ), path: __( 'file names', 'alastor' ) } );

const sum = ( o ) => Object.values( o || {} ).reduce( ( a, b ) => a + b, 0 );
const checked = ( s ) => ( s?.files || 0 ) + ( s?.unchanged || 0 );
const refresh = () => invalidate( '/scanner', '/findings', '/overview' );

/** The end of a scan that was followed on this page. It is gone after leaving; `Last` then has the numbers. */
function Done( { job } ) {
	const s = job.summary || {};
	const skipped = sum( s.skipped );
	return (
		<section className="al-done is-arriving" aria-labelledby="al-done-title">
			<Art name="read" />
			<div>
				<h2 id="al-done-title">{ outcome( job ) }</h2>
				<p className="al-done__facts">
					{ sprintf( /* translators: 1: number of files, 2: number of database entries, 3: duration */ __( '%1$s files and %2$s database entries were checked in %3$s.', 'alastor' ), fmt.number( checked( s ) ), fmt.number( s.rows || 0 ), fmt.duration( job.elapsed ) ) }
					{ skipped > 0 && ' ' + sprintf( /* translators: %s: number */ _n( '%s was not or only partly checked.', '%s were not or only partly checked.', skipped, 'alastor' ), fmt.number( skipped ) ) }
					{ ! s.hits && ' ' + __( 'That is not proof that the site is clean: new or well hidden malware can be missed.', 'alastor' ) }
				</p>
				<div className="al-row">
					<Button variant={ s.hits ? 'primary' : 'default' } href={ `/scanner/scans/${ job.id }` }>{ s.hits ? __( 'Look at the findings', 'alastor' ) : __( 'Show details', 'alastor' ) }</Button>
					{ skipped > 0 && <Button href={ `/scanner/scans/${ job.id }?tab=skipped` }>{ __( 'See what was left out', 'alastor' ) }</Button> }
				</div>
			</div>
		</section>
	);
}

const outcome = ( { summary: s } ) => `${ __( 'Scan complete.', 'alastor' ) } ${ s?.hits ? sprintf( /* translators: %s: number */ _n( '%s finding.', '%s findings.', s.hits, 'alastor' ), fmt.number( s.hits ) ) : __( 'No rule matched.', 'alastor' ) }`;

function Last( { job, state } ) {
	const s = job.summary;
	const skipped = sum( s.skipped );
	return (
		<Section title={ __( 'Last scan', 'alastor' ) } description={ <>{ MODES()[ s.mode ] }, <Time value={ job.finished_at } />. { sprintf( /* translators: %s: duration */ __( 'It took %s.', 'alastor' ), fmt.duration( job.elapsed ) ) }</> } actions={ <Button href={ `/scanner/scans/${ job.id }` }>{ __( 'Show details', 'alastor' ) }</Button> }>
			<div className="al-stack">
			<Figures>
				<Figure value={ fmt.number( s.hits ) } label={ __( 'findings', 'alastor' ) } tone={ s.severity?.critical || s.severity?.high ? 'high' : undefined } to={ s.hits ? `/scanner/scans/${ job.id }` : undefined } />
				<Figure value={ fmt.number( checked( s ) ) } label={ __( 'files checked', 'alastor' ) } detail={ s.unchanged ? sprintf( /* translators: %s: number */ __( '%s of them unchanged since an earlier scan', 'alastor' ), fmt.number( s.unchanged ) ) : undefined } />
				<Figure value={ fmt.number( s.rows ) } label={ __( 'database entries checked', 'alastor' ) } />
				<Figure value={ fmt.number( skipped ) } label={ __( 'not or only partly checked', 'alastor' ) } to={ skipped ? `/scanner/scans/${ job.id }?tab=skipped` : undefined } />
			</Figures>
			{ s.engine !== state.engine && <Notice tone="info" title={ __( 'The rules changed since this scan', 'alastor' ) }>{ __( 'The next scan reads every file again.', 'alastor' ) }</Notice> }
			{ ! s.hits && <p className="al-dim al-scanner-text">{ __( 'The scan found none of the signs it knows. That is not proof that the site is clean: new or well hidden malware can be missed.', 'alastor' ) }</p> }
			</div>
		</Section>
	);
}

function Start( { state, run } ) {
	const [ mode, setMode ] = useState( 'quick' );
	const [ paths, setPaths ] = useState( [] );
	const [ more, setMore ] = useState( [] );
	const [ tables, setTables ] = useState( [ 'options', 'posts', 'postmeta', 'comments' ] );
	const [ reread, setReread ] = useState( false );
	const toggle = ( list, set, v ) => ( on ) => set( on ? [ ...list, v ] : list.filter( ( x ) => x !== v ) );
	const start = () => run.start( { mode, reread, ...( mode === 'custom' ? { paths: [ ...paths, ...more ], database: tables } : {} ) } );
	const nothing = mode === 'custom' && ! paths.length && ! more.length && ! tables.length;
	return (
		<Section title={ __( 'Start a scan', 'alastor' ) }>
			<div className="al-stack al-stack--loose">
				<Field group hideLabel label={ __( 'Kind of scan', 'alastor' ) }>
					<Radios value={ mode } onChange={ setMode } options={ [
						{ value: 'quick', label: __( 'Quick', 'alastor' ), help: __( 'Files the server can run (PHP), server settings, and the database. Leaves out pictures, scripts and documents.', 'alastor' ) },
						{ value: 'full', label: __( 'Full', 'alastor' ), help: __( 'Every file up to the size limit, and the database.', 'alastor' ) },
						{ value: 'custom', label: __( 'Chosen parts', 'alastor' ), help: __( 'Every file in the folders you choose, and the parts of the database you choose.', 'alastor' ) },
					] } />
				</Field>
				{ mode === 'custom' && (
					<div className="al-scanner-choice">
						<Field group label={ __( 'Folders', 'alastor' ) }>
							<div className="al-stack al-stack--tight">{ state.folders.map( ( f ) => <Checkbox key={ f } checked={ paths.includes( f ) } onChange={ toggle( paths, setPaths, f ) } label={ <span className="al-mono">{ f }</span> } /> ) }</div>
						</Field>
						<Field group label={ __( 'Other files or folders', 'alastor' ) } help={ __( 'Relative to the WordPress folder.', 'alastor' ) }>
							<ListInput mono value={ more } onChange={ setMore } placeholder="wp-content/plugins/example" max={ 40 } />
						</Field>
						<Field group label={ __( 'Database', 'alastor' ) }>
							<div className="al-stack al-stack--tight">{ Object.entries( TABLES() ).map( ( [ id, label ] ) => <Checkbox key={ id } checked={ tables.includes( id ) } onChange={ toggle( tables, setTables, id ) } label={ label } /> ) }</div>
						</Field>
					</div>
				) }
				<Checkbox checked={ reread } onChange={ setReread } label={ __( 'Read every file again', 'alastor' ) } help={ sprintf( /* translators: %d: days */ _n( 'Otherwise a clean file with the same size and times is not opened again for %d day.', 'Otherwise a clean file with the same size and times is not opened again for %d days.', state.reread, 'alastor' ), state.reread ) } />
				<div><Button variant="primary" icon="scan" busy={ run.busy === 'start' } disabled={ nothing } onClick={ start }>{ __( 'Start scan', 'alastor' ) }</Button></div>
			</div>
		</Section>
	);
}

const STATES = () => ( {
	blocked: __( 'Stopped', 'alastor' ),
	allowed: __( 'Installed, allowed by you', 'alastor' ),
	reported: __( 'Installed, suspicious', 'alastor' ),
	quiet: __( 'Installed, no known signs', 'alastor' ),
} );
const packageName = ( p ) => `${ p.name } ${ p.version }`.trim();

function PackageDetail( { p } ) {
	return (
		<div className="al-stack">
			{ p.state === 'blocked' && p.until * 1000 > Date.now() && <Notice tone="warning" title={ sprintf( /* translators: %s: time */ __( 'Allowed once until %s', 'alastor' ), fmt.datetime( p.until ) ) }>{ __( 'Install the package again to use the permission.', 'alastor' ) }</Notice> }
			{ p.hits.length > 0 && <ul className="al-scanner-signs" aria-label={ __( 'Signs in this package', 'alastor' ) }>{ p.hits.map( ( h, i ) => <li key={ i }><span>{ h.title }<br /><Path value={ h.file + ( h.line ? `:${ h.line }` : '' ) } /></span><Severity level={ h.severity } /></li> ) }</ul> }
			{ p.total > p.hits.length && <p className="al-dim">{ sprintf( /* translators: %s: number */ _n( '%s more is not shown.', '%s more are not shown.', p.total - p.hits.length, 'alastor' ), fmt.number( p.total - p.hits.length ) ) }</p> }
			<KeyValue items={ [
				{ label: __( 'Files read', 'alastor' ), value: fmt.number( p.files ) },
				...( p.update ? [ { label: __( 'Same as in the version before', 'alastor' ), value: fmt.number( p.same ) } ] : [] ),
				...( p.known ? [ { label: __( 'Signs that the version before had too', 'alastor' ), value: fmt.number( p.known ) } ] : [] ),
				...Object.entries( p.left ).map( ( [ why, n ] ) => ( { label: why === 'time' ? __( 'Not read, the time was up', 'alastor' ) : REASONS()[ why ] || why, value: fmt.number( n ) } ) ),
			] } />
			{ p.state === 'blocked' && ( p.can_allow
				? <div><ConfirmAction path={ `/scanner/packages/${ p.id }/allow` } label={ __( 'Allow once', 'alastor' ) } title={ __( 'Allow this package once?', 'alastor' ) } about={ packageName( p ) } danger onDone={ refresh } /></div>
				: <p className="al-dim al-scanner-text">{ __( 'ALASTOR could not read this package completely, so it cannot allow it once.', 'alastor' ) }</p> ) }
		</div>
	);
}

function Packages( { items } ) {
	return (
		<Section title={ __( 'Plugins and themes checked before the installation', 'alastor' ) } description={ __( 'At most 20. New ones replace old ones, stopped packages last. A result without known signs does not prove that a package is harmless.', 'alastor' ) }>
			<DataTable label={ __( 'Checked plugins and themes', 'alastor' ) } rows={ items } perPage={ 10 } rowLabel={ packageName } detail={ ( p ) => <PackageDetail p={ p } /> } columns={ [
				{ id: 'name', label: __( 'Name', 'alastor' ), lines: 2, render: ( p ) => <Cell title={ packageName( p ) } detail={ p.kind === 'theme' ? __( 'Theme', 'alastor' ) : __( 'Plugin', 'alastor' ) } /> },
				{ id: 'state', label: __( 'Result', 'alastor' ), lines: 2, render: ( p ) => <Cell title={ STATES()[ p.state ] || p.state } detail={ p.partial ? __( 'Only partly checked', 'alastor' ) : undefined } /> },
				{ id: 'total', label: __( 'Signs', 'alastor' ), align: 'end', width: 80, priority: 3, render: ( p ) => fmt.number( p.total ) },
				{ id: 'at', label: __( 'When', 'alastor' ), nowrap: true, priority: 2, render: ( p ) => <Time value={ p.at } /> },
			] } />
		</Section>
	);
}

/** What a scan that still runs has found until now. Nothing is said before the first finding: that would sound like a result. */
function SoFar( { id } ) {
	const n = useApi( `/scanner/scans/${ id }`, { poll: 5000 } ).data?.hits.length;
	return n ? <p><Link to={ `/scanner/scans/${ id }` }>{ sprintf( /* translators: %s: number */ _n( '%s finding so far', '%s findings so far', n, 'alastor' ), fmt.number( n ) ) }</Link></p> : null;
}

function Centre() {
	const state = useApi( '/scanner' );
	const [ ended, setEnded ] = useState( null );
	const run = useJob( { type: 'scanner.scan' }, { startPath: '/scanner/start', onFinish: ( job ) => {
		refresh();
		setEnded( job.state.startsWith( 'completed' ) ? job : null );
	} } );
	const done = ! run.open && ended;
	const unit = run.job?.phase === __( 'Checking the database', 'alastor' ) ? __( 'entries', 'alastor' ) : __( 'files', 'alastor' );
	return (
		<Load state={ state }>
			{ ( d ) => (
				<div className="al-stack al-stack--loose">
					<p className="al-sr" role="status">{ done ? outcome( done ) : '' }</p>
					{ done && <Done job={ done } /> }
					{ run.job && ( run.open || [ 'failed', 'stale' ].includes( run.job.state ) ) && (
						<Section title={ sprintf( /* translators: %s: kind of scan */ __( '%s scan', 'alastor' ), MODES()[ run.job.scope?.mode ] || MODES().quick ) } description={ run.open ? __( 'You can close this page. The scan goes on.', 'alastor' ) : undefined }>
							<div className="al-stack">
								<JobProgress run={ run } unit={ unit } />
								{ run.open && <SoFar id={ run.job.id } /> }
							</div>
						</Section>
					) }
					{ ! run.open && <Start state={ d } run={ run } /> }
					{ done ? null : d.last ? <Last job={ d.last } state={ d } /> : ! run.open && <Notice tone="info" title={ __( 'Nothing has been checked yet', 'alastor' ) }>{ __( 'Run the first scan to see results here.', 'alastor' ) }</Notice> }
					{ d.installed.length > 0 && <Packages items={ d.installed } /> }
					<Section title={ __( 'How it works', 'alastor' ) }>
						<KeyValue items={ [
							{ label: __( 'Next scheduled scan', 'alastor' ), value: d.schedule === 'off' ? __( 'Off', 'alastor' ) : <>{ MODES()[ d.mode ] }, { d.next ? fmt.datetime( d.next ) : __( 'not planned yet', 'alastor' ) }</> },
							{ label: __( 'New uploads', 'alastor' ), value: { off: __( 'Not checked at once', 'alastor' ), report: __( 'Checked and reported', 'alastor' ), block: __( 'Checked and refused if suspicious', 'alastor' ) }[ d.uploads ] },
							{ label: __( 'New plugins and themes', 'alastor' ), value: { off: __( 'Not checked before the installation', 'alastor' ), report: __( 'Checked and reported', 'alastor' ), block: __( 'Checked and stopped at clear signs of malware', 'alastor' ) }[ d.packages ] },
							{ label: __( 'Largest file', 'alastor' ), value: `${ d.max_mb } MB` },
							{ label: __( 'Left out', 'alastor' ), value: d.exclude.length ? d.exclude.join( ', ' ) : __( 'Nothing', 'alastor' ) },
							{ label: __( 'Rules in use', 'alastor' ), value: <Link to="/scanner/rules">{ sprintf( /* translators: 1: number, 2: number */ __( '%1$d of %2$d', 'alastor' ), d.rules_on, d.rules ) }</Link> },
							{ label: __( 'Rule version', 'alastor' ), value: <span className="al-mono">{ d.files[ 0 ]?.version } ({ d.engine })</span> },
						] } />
						<p className="al-dim al-scanner-text">{ __( 'Known signs are exact marks of known malware. Suspicious structures are ways of writing code that honest software rarely needs, so they can be wrong. ALASTOR reads files as text and never runs them. It does not look inside archives, at files outside WordPress, or at programs on the server.', 'alastor' ) }</p>
					</Section>
				</div>
			) }
		</Load>
	);
}

const ObjectCell = ( { r } ) => <Cell title={ r.title } detail={ r.object_type === 'file' ? <Path value={ r.object } short /> : <span className="al-mono">{ r.object }</span> } />;
const hitColumns = () => [
	{ id: 'severity', label: __( 'Severity', 'alastor' ), width: 108, sortable: true, sortValue: ( r ) => SEVERITIES.length - SEVERITIES.indexOf( r.severity ), render: ( r ) => <Severity level={ r.severity } /> },
	{ id: 'title', label: __( 'Finding', 'alastor' ), lines: 2, sortable: true, firstDir: 'asc', render: ( r ) => <ObjectCell r={ r } /> },
	{ id: 'confidence', label: __( 'Confidence', 'alastor' ), width: 120, priority: 3, render: ( r ) => <Confidence level={ r.confidence } /> },
	{ id: 'rule_id', label: __( 'Rule', 'alastor' ), width: 130, priority: 4, mono: true, render: ( r ) => <Link quiet to={ `/scanner/rules?search=${ r.rule_id }` }>{ r.rule_id }</Link> },
	{ id: 'status', label: __( 'Now', 'alastor' ), width: 130, priority: 2, render: ( r ) => ( r.status ? <Status value={ r.status } /> : <span className="al-dim">{ __( 'Removed', 'alastor' ) }</span> ) },
];
const openHit = ( r ) => r.finding_id && go( `/findings/${ r.finding_id }` );

function History() {
	const cols = [
		{ id: 'created_at', label: __( 'Started', 'alastor' ), nowrap: true, sortable: true, render: ( r ) => <Time value={ r.started_at || r.created_at } /> },
		{ id: 'mode', label: __( 'Kind', 'alastor' ), render: ( r ) => <Cell title={ MODES()[ r.scope?.mode || 'quick' ] } detail={ { schedule: __( 'On schedule', 'alastor' ), cli: __( 'Command line', 'alastor' ) }[ r.source ] || r.actor || __( 'By hand', 'alastor' ) } /> },
		{ id: 'state', label: __( 'State', 'alastor' ), priority: 2, render: ( r ) => <Status value={ r.state } /> },
		{ id: 'files', label: __( 'Files', 'alastor' ), align: 'end', priority: 3, render: ( r ) => ( r.summary?.mode ? fmt.number( checked( r.summary ) ) : '' ) },
		{ id: 'skipped', label: __( 'Not checked', 'alastor' ), align: 'end', priority: 4, render: ( r ) => ( r.summary?.mode ? fmt.number( sum( r.summary.skipped ) ) : '' ) },
		{ id: 'elapsed', label: __( 'Time', 'alastor' ), align: 'end', priority: 3, nowrap: true, render: ( r ) => ( r.elapsed ? fmt.duration( r.elapsed ) : '' ) },
		{ id: 'hits', label: __( 'Findings', 'alastor' ), align: 'end', render: ( r ) => ( r.summary?.mode ? fmt.number( r.summary.hits ) : '' ) },
	];
	const s = useApi( '/scanner/history' );
	if ( s.error && ! s.data ) {
		return <ErrorState error={ s.error } onRetry={ s.reload } />;
	}
	return (
		<DataTable label={ __( 'Scans', 'alastor' ) } rows={ s.data?.items } columns={ cols } sort={ { by: 'created_at', dir: 'desc' } } rowLabel={ ( r ) => sprintf( /* translators: %s: time */ __( 'Scan of %s', 'alastor' ), fmt.datetime( r.created_at ) ) }
			onRow={ ( r ) => go( `/scanner/scans/${ r.id }` ) } empty={ <Empty art="unread" title={ __( 'No scan yet', 'alastor' ) } action={ <Button href="/scanner">{ __( 'Start a scan', 'alastor' ) }</Button> } /> } />
	);
}

function Skipped( { id, counts } ) {
	const { query } = useRoute();
	const set = ( v ) => go( v, { replace: true } );
	return (
		<div>
			<Toolbar>
				<Search value={ query.search } onChange={ ( search ) => set( { search } ) } placeholder={ __( 'Search paths', 'alastor' ) } />
				<Filter label={ __( 'Reason', 'alastor' ) } value={ query.reason } onChange={ ( reason ) => set( { reason } ) } options={ Object.entries( counts ).map( ( [ value, count ] ) => ( { value, label: REASONS()[ value ] || value, count } ) ) } />
			</Toolbar>
			<DataTable label={ __( 'Not checked', 'alastor' ) } path={ `/scanner/scans/${ id }/skipped` } params={ { reason: query.reason, search: query.search } } dense
				filtered={ !! ( query.reason || query.search ) } onClearFilters={ () => set( { reason: '', search: '' } ) }
				empty={ <Empty title={ __( 'Everything in this scan was read', 'alastor' ) } /> }
				columns={ [
					{ id: 'path', label: __( 'File or entry', 'alastor' ), render: ( r ) => <Path value={ r.path } /> },
					{ id: 'reason', label: __( 'Why', 'alastor' ), width: 210, render: ( r ) => REASONS()[ r.reason ] || r.reason },
				] } />
		</div>
	);
}

function Compare( { id, others } ) {
	const { query } = useRoute();
	const other = Number( query.with ) || others[ 0 ]?.id;
	const s = useApi( other ? '/scanner/compare' : '', { params: { old: Math.min( id, other || 0 ), new: Math.max( id, other || 0 ) } } );
	if ( ! others.length ) {
		return <Empty title={ __( 'There is no other finished scan', 'alastor' ) }>{ __( 'Run a second scan to see what changed.', 'alastor' ) }</Empty>;
	}
	return (
		<div className="al-stack al-stack--loose">
			<Field label={ __( 'Compare with', 'alastor' ) }><Select value={ String( other ) } width={ 320 } onChange={ ( v ) => go( { with: v }, { replace: true } ) } options={ others.map( ( o ) => ( { value: String( o.id ), label: `${ fmt.datetime( o.at ) }, ${ MODES()[ o.mode ] || '' }` } ) ) } /></Field>
			<Load state={ s }>
				{ ( d ) => (
					<div className="al-stack al-stack--loose">
						<p>{ sprintf( /* translators: 1: time, 2: time */ __( 'From %1$s to %2$s.', 'alastor' ), fmt.datetime( d.old.finished_at ), fmt.datetime( d.new.finished_at ) ) } { sprintf( /* translators: %s: number */ _n( '%s finding is in both.', '%s findings are in both.', d.same, 'alastor' ), fmt.number( d.same ) ) }</p>
						{ ! d.same_scope && <Notice tone="warning" title={ __( 'The two scans did not look at the same parts', 'alastor' ) }>{ __( 'A finding can be missing only because its place was not checked.', 'alastor' ) }</Notice> }
						{ ! d.same_rules && <Notice tone="info" title={ __( 'The rules changed between the scans', 'alastor' ) } /> }
						<Section title={ __( 'New in the later scan', 'alastor' ) }><DataTable label={ __( 'New findings', 'alastor' ) } rows={ d.added } columns={ hitColumns() } onRow={ openHit } rowLabel={ ( r ) => r.title } empty={ <Empty compact title={ __( 'Nothing new', 'alastor' ) } /> } /></Section>
						<Section title={ __( 'No longer found', 'alastor' ) }><DataTable label={ __( 'Findings that are gone', 'alastor' ) } rows={ d.gone } columns={ hitColumns() } onRow={ openHit } rowLabel={ ( r ) => r.title } empty={ <Empty compact title={ __( 'Nothing is gone', 'alastor' ) } /> } /></Section>
					</div>
				) }
			</Load>
		</div>
	);
}

function Scan( { id } ) {
	const { query } = useRoute();
	const run = useJob( Number( id ), { onFinish: refresh } );
	const s = useApi( `/scanner/scans/${ id }`, { poll: run.active ? 5000 : 0 } );
	const tab = query.tab || 'findings';
	const base = `/scanner/scans/${ id }`;
	return (
		<Page title={ __( 'Scan', 'alastor' ) } back={ { to: '/scanner/history', label: __( 'History', 'alastor' ) } } intro={ s.data && <>{ MODES()[ s.data.job.scope?.mode || 'quick' ] }, { fmt.datetime( s.data.job.started_at || s.data.job.created_at ) }</> }
			tabs={ s.data && <Tabs label={ __( 'Scan', 'alastor' ) } value={ tab } items={ [
				{ id: 'findings', label: __( 'Findings', 'alastor' ), count: s.data.hits.length, to: base },
				{ id: 'skipped', label: __( 'Not checked', 'alastor' ), count: sum( s.data.skipped ), to: `${ base }?tab=skipped` },
				{ id: 'compare', label: __( 'Compare', 'alastor' ), to: `${ base }?tab=compare` },
			] } /> }>
			<Load state={ s }>
				{ ( d ) => {
					const x = d.job.summary || {};
					return (
						<div className="al-stack al-stack--loose">
							{ ( run.open || [ 'failed', 'stale', 'cancelled' ].includes( run.job?.state ) ) && <JobProgress run={ run } unit={ __( 'files', 'alastor' ) } /> }
							{ tab === 'findings' && (
								<>
									{ x.mode && <KeyValue columns={ 2 } items={ [
										{ label: __( 'State', 'alastor' ), value: <Status value={ d.job.state } /> },
										{ label: __( 'Time taken', 'alastor' ), value: fmt.duration( d.job.elapsed ) },
										{ label: __( 'Files read', 'alastor' ), value: `${ fmt.number( x.files ) } (${ fmt.bytes( x.bytes ) })` },
										{ label: __( 'Unchanged, not read again', 'alastor' ), value: fmt.number( x.unchanged ) },
										...( x.mode === 'quick' ? [ { label: __( 'Other files, not part of a quick scan', 'alastor' ), value: fmt.number( x.other ) } ] : [] ),
										...( x.paths?.length ? [ { label: __( 'Folders', 'alastor' ), value: <span className="al-mono al-scanner-pattern">{ x.paths.join( ', ' ) }</span> } ] : [] ),
										{ label: __( 'Database entries', 'alastor' ), value: fmt.number( x.rows ) },
										{ label: __( 'Earlier findings that are gone', 'alastor' ), value: fmt.number( x.closed ) },
										{ label: __( 'Rules', 'alastor' ), value: <span className="al-mono">{ x.engine }</span> },
									] } showEmpty /> }
									<DataTable label={ __( 'Findings of this scan', 'alastor' ) } rows={ d.hits } columns={ hitColumns() } onRow={ openHit } rowLabel={ ( r ) => r.title }
										empty={ run.open ? <Empty title={ __( 'Nothing found so far', 'alastor' ) }>{ __( 'The scan has not finished yet.', 'alastor' ) }</Empty> : <Empty title={ x.mode ? __( 'No signs of malware found in this scan', 'alastor' ) : __( 'This scan did not finish', 'alastor' ) }>{ x.mode ? __( 'Files under "Not checked" are not included in this result.', 'alastor' ) : __( 'It found nothing up to the point where it stopped.', 'alastor' ) }</Empty> } />
								</>
							) }
							{ tab === 'skipped' && <Skipped id={ id } counts={ d.skipped } /> }
							{ tab === 'compare' && <Compare id={ Number( id ) } others={ d.others } /> }
						</div>
					);
				} }
			</Load>
		</Page>
	);
}

function RuleDetail( { r } ) {
	return (
		<div className="al-stack">
			<p className="al-scanner-text">{ r.reason }</p>
			{ r.limitation && <p className="al-dim al-scanner-text">{ __( 'Can be wrong:', 'alastor' ) } { r.limitation }</p> }
			<KeyValue items={ [
				{ label: __( 'Method', 'alastor' ), value: METHODS()[ r.method ] || r.method },
				{ label: __( 'Looks at', 'alastor' ), value: r.in.map( ( k ) => KINDS()[ k ] || k ).join( ', ' ) },
				{ label: __( 'Version', 'alastor' ), value: r.version },
			] } />
			{ r.signs.length > 0 && <ul className="al-scanner-signs" aria-label={ __( 'Signs and their points', 'alastor' ) }>{ r.signs.map( ( x, i ) => <li key={ i }><span>{ x.sign }</span><span>{ x.points }</span></li> ) }</ul> }
			{ r.patterns.length > 0 ? <Code block wrap maxHeight={ 220 } label={ r.patterns.length > 1 ? __( 'Patterns, all needed', 'alastor' ) : __( 'Pattern', 'alastor' ) }>{ r.patterns.join( '\n' ) }</Code> : ! r.signs.length && <p className="al-dim al-scanner-text">{ __( 'This rule follows values through the code instead of looking for a text.', 'alastor' ) }</p> }
		</div>
	);
}

function RuleList() {
	const { query } = useRoute();
	const s = useApi( '/scanner/rules' );
	const [ busy, setBusy ] = useState( '' );
	const set = ( v ) => go( v, { replace: true } );
	const flip = async ( r, enabled ) => {
		setBusy( r.id );
		try {
			await api.post( `/scanner/rules/${ r.id }`, { enabled } );
			s.setData( { ...s.data, items: s.data.items.map( ( x ) => ( x.id === r.id ? { ...x, enabled } : x ) ) } );
			toast.ok( enabled ? sprintf( /* translators: %s: rule */ __( '%s is on', 'alastor' ), r.id ) : sprintf( /* translators: %s: rule */ __( '%s is off', 'alastor' ), r.id ), { detail: __( 'The next scan reads every file again.', 'alastor' ) } );
			invalidate( '/scanner' );
		} catch ( e ) {
			toast.error( e );
		}
		setBusy( '' );
	};
	if ( s.error && ! s.data ) {
		return <ErrorState error={ s.error } onRetry={ s.reload } />;
	}
	const all = s.data?.items;
	const text = ( query.search || '' ).toLowerCase();
	const rows = all?.filter( ( r ) => ( ! text || `${ r.id } ${ r.title } ${ r.reason }`.toLowerCase().includes( text ) ) && ( ! query.group || r.group === query.group ) && ( ! query.severity || r.severity === query.severity ) && ( ! query.state || ( query.state === 'on' ) === r.enabled ) );
	const count = ( key, v ) => all?.filter( ( r ) => r[ key ] === v ).length;
	return (
		<div>
			{ s.data?.errors.length > 0 && <Notice tone="warning" title={ __( 'Some rules could not be used', 'alastor' ) }>{ s.data.errors.join( ' ' ) }</Notice> }
			<Toolbar>
				<Search value={ query.search } onChange={ ( search ) => set( { search } ) } placeholder={ __( 'Search rules', 'alastor' ) } />
				<Filter label={ __( 'Subject', 'alastor' ) } value={ query.group } onChange={ ( group ) => set( { group } ) } options={ Object.entries( GROUPS() ).map( ( [ value, label ] ) => ( { value, label, count: count( 'group', value ) } ) ) } />
				<Filter label={ __( 'Severity', 'alastor' ) } value={ query.severity } onChange={ ( severity ) => set( { severity } ) } options={ SEVERITIES.map( ( value ) => ( { value, label: severityLabel( value ), count: count( 'severity', value ) } ) ) } />
				<Filter label={ __( 'State', 'alastor' ) } value={ query.state } onChange={ ( state ) => set( { state } ) } options={ [ { value: 'on', label: __( 'On', 'alastor' ), count: count( 'enabled', true ) }, { value: 'off', label: __( 'Off', 'alastor' ), count: count( 'enabled', false ) } ] } />
			</Toolbar>
			<DataTable label={ __( 'Rules', 'alastor' ) } rows={ rows } perPage={ 50 } rowLabel={ ( r ) => r.title } detail={ ( r ) => <RuleDetail r={ r } /> }
				filtered={ !! ( query.search || query.group || query.severity || query.state ) } onClearFilters={ () => set( { search: '', group: '', severity: '', state: '' } ) }
				columns={ [
					{ id: 'title', label: __( 'Rule', 'alastor' ), lines: 2, sortable: true, firstDir: 'asc', render: ( r ) => <Cell title={ r.title } detail={ <span className="al-mono">{ r.id }</span> } /> },
					{ id: 'group', label: __( 'Subject', 'alastor' ), width: 170, priority: 4, render: ( r ) => GROUPS()[ r.group ] || r.group },
					{ id: 'severity', label: __( 'Severity', 'alastor' ), width: 108, priority: 2, sortable: true, sortValue: ( r ) => SEVERITIES.length - SEVERITIES.indexOf( r.severity ), render: ( r ) => <Severity level={ r.severity } /> },
					{ id: 'confidence', label: __( 'Confidence', 'alastor' ), width: 120, priority: 3, render: ( r ) => confidenceLabel( r.confidence ) },
					{ id: 'open', label: __( 'Open findings', 'alastor' ), align: 'end', width: 120, priority: 3, sortable: true, render: ( r ) => ( r.open ? <Link to={ `/findings?module[]=scanner&search=${ r.id }` }>{ fmt.number( r.open ) }</Link> : '0' ) },
					{ id: 'enabled', label: __( 'On', 'alastor' ), width: 70, render: ( r ) => <Switch hideLabel label={ sprintf( /* translators: %s: rule */ __( 'Use %s', 'alastor' ), r.id ) } checked={ r.enabled } busy={ busy === r.id } onChange={ ( v ) => flip( r, v ) } /> },
				] } />
		</div>
	);
}

function TestBox() {
	const [ code, setCode ] = useState( '' );
	const [ kind, setKind ] = useState( 'php' );
	const [ out, setOut ] = useState( null );
	const test = useAction( () => api.post( '/scanner/test', { code, kind } ) );
	const run = () => test.run().then( setOut, () => setOut( null ) );
	return (
		<div className="al-stack al-stack--loose">
			<p className="al-scanner-text">{ __( 'Paste code from a file you do not trust and see which rules match. It is sent only to this site, read as text, and not stored or run.', 'alastor' ) }</p>
			<Field label={ __( 'Kind of code', 'alastor' ) }><Select width={ 220 } value={ kind } onChange={ setKind } options={ [ { value: 'php', label: 'PHP' }, { value: 'js', label: 'JavaScript' }, { value: 'html', label: 'HTML' }, { value: 'db', label: __( 'Database text', 'alastor' ) }, { value: 'htaccess', label: '.htaccess' } ] } /></Field>
			<Field label={ __( 'Code', 'alastor' ) } error={ test.error?.fields?.code || test.error?.message }><Textarea mono rows={ 12 } value={ code } onChange={ ( v ) => {
				setCode( v );
				setOut( null );
			} } spellCheck={ false } /></Field>
			<div><Button variant="primary" busy={ test.busy } disabled={ ! code.trim() } onClick={ run }>{ __( 'Check code', 'alastor' ) }</Button></div>
			<div aria-live="polite">
				{ out && ! out.hits.length && <Notice tone="info" title={ __( 'No rule matches', 'alastor' ) }>{ sprintf( /* translators: %d: number */ __( '%d rules were tried. This does not prove that the code is harmless.', 'alastor' ), out.rules ) }</Notice> }
				{ out?.incomplete && <Notice tone="warning" title={ __( 'Some rules could not finish on this text', 'alastor' ) } /> }
				{ out?.hits.length > 0 && (
					<Section title={ sprintf( /* translators: %d: number */ _n( '%d rule matches', '%d rules match', out.hits.length, 'alastor' ), out.hits.length ) }>
						{ out.hits.map( ( h ) => (
							<div key={ h.rule_id } className="al-scanner-hit al-stack">
								<div className="al-row al-row--between"><h3>{ h.title }</h3><Tag plain>{ h.rule_id }</Tag></div>
								<div className="al-row"><Severity level={ h.severity } /><Confidence level={ h.confidence } long /></div>
								<p className="al-scanner-text">{ h.reason }</p>
								{ h.evidence.code && <Code block wrap label={ sprintf( /* translators: %d: line */ __( 'Line %d', 'alastor' ), h.evidence.line || 1 ) } start={ h.evidence.line || 1 }>{ h.evidence.code }</Code> }
								{ h.evidence.signs && <ul className="al-scanner-signs">{ h.evidence.signs.map( ( x, i ) => <li key={ i }><span>{ sprintf( /* translators: %d: line */ __( 'Line %d', 'alastor' ), x.line ) }: { x.sign }</span><span>{ x.points }</span></li> ) }</ul> }
							</div>
						) ) }
					</Section>
				) }
			</div>
		</div>
	);
}

export const scannerFields = () => {
	const when = __( 'Schedule', 'alastor' );
	const what = __( 'What is read', 'alastor' );
	const up = __( 'Uploads', 'alastor' );
	const inst = __( 'Plugins and themes', 'alastor' );
	return [
		{ id: 'schedule', group: when, type: 'select', label: __( 'Scan by itself', 'alastor' ), options: [ { value: 'off', label: __( 'Never', 'alastor' ) }, { value: 'twicedaily', label: __( 'Twice a day', 'alastor' ) }, { value: 'daily', label: __( 'Every day', 'alastor' ) }, { value: 'weekly', label: __( 'Every week', 'alastor' ) } ], warning: ( v ) => ( v.schedule === 'off' ? __( 'Only scans you start by hand will look for malware.', 'alastor' ) : '' ) },
		{ id: 'schedule_mode', group: when, type: 'select', label: __( 'Kind of scan', 'alastor' ), options: [ { value: 'full', label: MODES().full }, { value: 'quick', label: MODES().quick } ], when: ( v ) => v.schedule !== 'off' },
		{ id: 'schedule_time', group: when, type: 'time', label: __( 'Start at', 'alastor' ), width: 140, help: __( 'Time zone of the site. WordPress starts it with the first visit after this time.', 'alastor' ), when: ( v ) => v.schedule !== 'off' },
		{ id: 'max_mb', group: what, type: 'number', label: __( 'Largest file', 'alastor' ), unit: 'MB', min: 1, max: 50, width: 140, help: __( 'Larger files are listed as not checked. A higher limit needs more memory.', 'alastor' ) },
		{ id: 'reread_days', group: what, type: 'number', label: __( 'Read unchanged files again after', 'alastor' ), unit: __( 'days', 'alastor' ), min: 1, max: 60, width: 140, help: __( 'Until then a clean file with the same size and times is not opened. Someone who can change the times could hide a change that long.', 'alastor' ) },
		{ id: 'exclude', group: what, type: 'list', label: __( 'Leave out', 'alastor' ), placeholder: 'wp-content/cache', mono: true, max: 200, help: __( 'Files or folders relative to the WordPress folder. * stands for any characters. Malware in these places is not found.', 'alastor' ) },
		{ id: 'uploads', group: up, type: 'radio', label: __( 'When someone uploads a file', 'alastor' ), options: [ { value: 'report', label: __( 'Report', 'alastor' ), help: __( 'The file is stored, and you get a finding if it looks dangerous.', 'alastor' ) }, { value: 'block', label: __( 'Refuse', 'alastor' ), help: __( 'A file that looks dangerous is not stored. A wrong alarm stops an honest upload.', 'alastor' ) }, { value: 'off', label: __( 'Do nothing', 'alastor' ), help: __( 'The next scan checks it.', 'alastor' ) } ] },
		{ id: 'packages', group: inst, type: 'radio', label: __( 'Before a plugin or theme is installed or updated', 'alastor' ), options: [ { value: 'report', label: __( 'Report', 'alastor' ), help: __( 'It is installed, and you get a finding if it looks dangerous.', 'alastor' ) }, { value: 'block', label: __( 'Stop', 'alastor' ), help: __( 'It is not installed when a clear sign of malware is found. You can allow it once. If only a part could be checked and nothing was found there, it is still installed.', 'alastor' ) }, { value: 'off', label: __( 'Do nothing', 'alastor' ), help: __( 'The next scan checks it.', 'alastor' ) } ], help: __( 'Takes up to 15 seconds for each package. In an update, only signs count that the version before did not have. Files copied to the server without WordPress are not seen here.', 'alastor' ), warning: ( v ) => ( v.packages === 'block' ? __( 'A wrong alarm can also stop an update that closes a security hole. Look here when an update fails.', 'alastor' ) : '' ) },
	];
};

function ScannerScreen() {
	const { parts } = useRoute();
	if ( parts[ 0 ] === 'scans' && /^\d+$/.test( parts[ 1 ] || '' ) ) {
		return <Scan key={ parts[ 1 ] } id={ parts[ 1 ] } />;
	}
	const tab = [ 'history', 'rules', 'test', 'settings' ].includes( parts[ 0 ] ) ? parts[ 0 ] : 'scan';
	return (
		<Page title={ __( 'Malware scanner', 'alastor' ) } intro={ __( 'Looks for signs of malware in the files and the database of this site.', 'alastor' ) } tabs={ <Tabs label={ __( 'Malware scanner', 'alastor' ) } value={ tab } items={ [
			{ id: 'scan', label: __( 'Scan', 'alastor' ), to: '/scanner' },
			{ id: 'history', label: __( 'History', 'alastor' ), to: '/scanner/history' },
			{ id: 'rules', label: __( 'Rules', 'alastor' ), to: '/scanner/rules' },
			{ id: 'test', label: __( 'Test code', 'alastor' ), to: '/scanner/test' },
			{ id: 'settings', label: __( 'Settings', 'alastor' ), to: '/scanner/settings' },
		] } /> }>
			{ tab === 'scan' && <Centre /> }
			{ tab === 'history' && <History /> }
			{ tab === 'rules' && <RuleList /> }
			{ tab === 'test' && <TestBox /> }
			{ tab === 'settings' && <SettingsForm module="scanner" fields={ scannerFields() } onSaved={ refresh } /> }
		</Page>
	);
}

export default {
	id: 'scanner', group: 'protection', order: 10, label: __( 'Malware scanner', 'alastor' ), icon: 'scan', component: ScannerScreen,
	keywords: 'virus malware scan infected hacked web shell backdoor',
	pages: [ { to: '/scanner/history', label: __( 'Scan history', 'alastor' ) }, { to: '/scanner/rules', label: __( 'Scanner rules', 'alastor' ) }, { to: '/scanner/test', label: __( 'Test code with the scanner', 'alastor' ) }, { to: '/scanner/settings', label: __( 'Scanner settings', 'alastor' ) } ],
	actions: [ { id: 'scanner-start', label: __( 'Start a quick malware scan', 'alastor' ), icon: 'scan', keywords: 'run check', run: async ( ctx ) => {
		try {
			await ctx.api.post( '/scanner/start', { mode: 'quick' } );
			ctx.go( '/scanner' );
		} catch ( e ) {
			ctx.toast.error( e );
		}
	} } ],
};
