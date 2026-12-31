/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Cell, Code, ConfirmAction, DataTable, Empty, Field, Hash, Input, KeyValue, LineChart, Link, Load, Notice, Page, Path, Search, Section, Select, Severity, Skeleton, Status, Tabs, Tag, Time, Toolbar, api, fmt, go, toast, useAction, useApi, useRoute } from '../../kit';
import { Level, SiteActions, TaskState, host, refresh } from './common';
import { Backup, Reasons } from './sites';

const KINDS = () => ( { added: __( 'New', 'alastor' ), changed: __( 'Changed', 'alastor' ), removed: __( 'Removed', 'alastor' ), now: __( 'On the site now', 'alastor' ) } );

function Official( { row } ) {
	if ( row.kind === 'removed' ) {
		return <span className="al-dim">{ __( 'Not on the site any more', 'alastor' ) }</span>;
	}
	return {
		1: <Tag plain tone="ok" shape="ok">{ __( 'Same as the official file', 'alastor' ) }</Tag>,
		2: <Tag plain tone="critical" shape="critical">{ __( 'Differs from the official file', 'alastor' ) }</Tag>,
		3: <Tag plain tone="critical" shape="critical">{ __( 'Not part of the official package', 'alastor' ) }</Tag>,
	}[ row.official ] || <span className="al-dim">{ __( 'No official copy to compare with', 'alastor' ) }</span>;
}

/** The memory of the hub: what the files of the site looked like, and every difference since. */
function FileRecord( { site } ) {
	const [ view, setView ] = useState( 'new' );
	const [ search, setSearch ] = useState( '' );
	const newest = useRef( 0 );
	const [ total, setTotal ] = useState( 0 );
	const review = useAction( () => api.post( `/fleet/hub/sites/${ site.id }/review`, { until: newest.current } ) );
	const allowed = site.rights.includes( 'files' );
	if ( ! site.record_at ) {
		return (
			<Empty compact title={ __( 'No file record yet', 'alastor' ) }>
				{ allowed ? __( 'The site sends the first one soon after it was connected, and then once a day. You can also ask for one with "Start a check".', 'alastor' ) : __( 'The owner of the site does not allow a file record. That can be changed on the page "Many sites" there.', 'alastor' ) }
			</Empty>
		);
	}
	const mark = async () => {
		try {
			const out = await review.run();
			toast.ok( sprintf( /* translators: %s: number of file changes. */ _n( '%s change marked as looked at', '%s changes marked as looked at', out.changes, 'alastor' ), fmt.number( out.changes ) ) );
			refresh();
		} catch ( e ) {
			toast.error( e );
		}
	};
	return (
		<div className="al-stack">
			<KeyValue items={ [
				{ label: __( 'Last complete record', 'alastor' ), value: <><Time value={ site.record_at } />{ `, ${ sprintf( /* translators: %s: number of files. */ _n( '%s code file', '%s code files', site.record_files, 'alastor' ), fmt.number( site.record_files ) ) }` }</>, help: allowed ? '' : __( 'The owner of the site no longer allows new records.', 'alastor' ) },
				{ label: __( 'Compared with official checksums', 'alastor' ), value: site.compared_at ? <Time value={ site.compared_at } /> : __( 'Not yet', 'alastor' ), help: __( 'WordPress and plugins from WordPress.org. Themes and paid plugins have no public checksums.', 'alastor' ) },
				{ label: __( 'Could not be read on the site', 'alastor' ), value: site.record_skipped ? sprintf( /* translators: %s: number of files or folders. */ _n( '%s file or folder', '%s files or folders', site.record_skipped, 'alastor' ), fmt.number( site.record_skipped ) ) : '', help: __( 'These are not part of the record. Linked folders are among them.', 'alastor' ) },
			] } />
			<Tabs label={ __( 'File changes', 'alastor' ) } value={ view } onChange={ setView } items={ [ { id: 'new', label: __( 'Not looked at', 'alastor' ) }, { id: 'differ', label: __( 'Differs from official', 'alastor' ), count: site.files_bad }, { id: 'all', label: __( 'All changes', 'alastor' ) } ] } />
			<div>
				<Toolbar actions={ view === 'new' && total > 0 && <Button icon="check" busy={ review.busy } onClick={ mark }>{ __( 'Mark all as looked at', 'alastor' ) }</Button> }>
					<Search value={ search } onChange={ setSearch } placeholder={ __( 'Search a path', 'alastor' ) } />
				</Toolbar>
				<DataTable
					key={ view } label={ __( 'File changes', 'alastor' ) } path={ `/fleet/hub/sites/${ site.id }/changes` } params={ { view, search } } filtered={ !! search } onClearFilters={ () => setSearch( '' ) }
					onData={ ( d ) => {
						newest.current = d.newest;
						setTotal( d.total );
					} }
					rowLabel={ ( r ) => r.path }
					empty={ <Empty compact title={ { new: __( 'No change waits for a look', 'alastor' ), differ: __( 'No file differs', 'alastor' ), all: __( 'No change since the first record', 'alastor' ) }[ view ] }>{ view === 'new' ? __( 'Changes that match the official files are left out here.', 'alastor' ) : '' }</Empty> }
					detail={ ( r ) => <KeyValue items={ [ { label: __( 'Before (SHA-256)', 'alastor' ), value: r.old && <Hash value={ r.old } full /> }, { label: __( 'After (SHA-256)', 'alastor' ), value: r.new && <Hash value={ r.new } full /> }, { label: __( 'Looked at', 'alastor' ), value: r.reviewed ? <Time value={ r.reviewed } /> : '' } ] } /> }
					columns={ [
						{ id: 'path', label: __( 'File', 'alastor' ), render: ( r ) => <Path value={ r.path } copy /> },
						{ id: 'kind', label: __( 'Change', 'alastor' ), width: 130, render: ( r ) => KINDS()[ r.kind ] },
						{ id: 'official', label: __( 'Comparison', 'alastor' ), width: 240, priority: 2, render: ( r ) => <Official row={ r } /> },
						{ id: 'at', label: view === 'differ' ? __( 'Since', 'alastor' ) : __( 'Noticed', 'alastor' ), width: 130, priority: 3, render: ( r ) => <Time value={ r.at } /> },
					] }
				/>
			</div>
		</div>
	);
}

/** Answers of the home page, as the hub saw them. */
function Reach( { site } ) {
	const r = site.reach;
	const look = useAction( () => api.post( `/fleet/hub/sites/${ site.id }/look` ) );
	if ( site.state !== 'active' ) {
		return null;
	}
	const off = ( ! r.on && __( 'Looking is switched off on this hub. You can switch it on under "This site".', 'alastor' ) ) || ( ! r.allowed && __( 'The owner has not allowed it. Only the owner can change that, on the site under "Many sites".', 'alastor' ) );
	const [ status, text ] = {
		up: [ 'ok', __( 'Answers', 'alastor' ) ],
		once: [ 'attention', __( 'One look failed. The next one decides', 'alastor' ) ],
		down: [ 'problem', __( 'Does not answer', 'alastor' ) ],
		blocked: [ 'unknown', __( 'The hub cannot tell', 'alastor' ) ],
		skipped: [ 'unknown', __( 'Not looked at', 'alastor' ) ],
	}[ r.state ] || [ 'unknown', __( 'No look yet', 'alastor' ) ];
	return (
		<Section title={ __( 'Does the site answer?', 'alastor' ) } description={ sprintf( /* translators: %d: number of minutes. */ __( 'The hub opens the home page about every %d minutes. A page from a cache can still answer when WordPress itself does not.', 'alastor' ), r.minutes ) } actions={ ! off && <Button icon="refresh" busy={ look.busy } onClick={ () => look.run().then( refresh, toast.error ) }>{ __( 'Look now', 'alastor' ) }</Button> }>
			{ off ? <Empty compact title={ __( 'The hub does not look', 'alastor' ) }>{ off }</Empty> : (
				<div className="al-stack">
					{ r.stale && <Notice tone="warning" title={ __( 'These results are old', 'alastor' ) }>{ __( 'The hub has not looked for a while. It may not run its scheduled tasks.', 'alastor' ) }</Notice> }
					<KeyValue items={ [
						{ label: r.stale ? __( 'At the last look', 'alastor' ) : __( 'Now', 'alastor' ), value: <Status value={ status }>{ text }</Status>, help: r.why },
						{ label: __( 'Last look', 'alastor' ), value: !! r.at && <Time value={ r.at } /> },
						{ label: __( 'Last answer', 'alastor' ), value: !! r.ok_at && r.state !== 'up' && <Time value={ r.ok_at } /> },
						{ label: __( 'Certificate valid until', 'alastor' ), value: !! r.until && fmt.date( r.until ) },
						{ label: __( 'Last 30 days', 'alastor' ), value: r.looks > 0 && sprintf( /* translators: 1: number of answers, 2: number of looks. */ __( 'Answered %1$s of %2$s looks', 'alastor' ), fmt.number( r.up ), fmt.number( r.looks ) ), help: r.blocked > 0 ? sprintf( /* translators: %s: number of looks. */ _n( 'The server refused the hub %s time.', 'The server refused the hub %s times.', r.blocked, 'alastor' ), fmt.number( r.blocked ) ) : undefined },
					] } />
					{ r.outages.length > 0 && <DataTable label={ __( 'Times without an answer', 'alastor' ) } rows={ r.outages.map( ( o ) => ( { ...o, id: o.from } ) ) } perPage={ 5 } rowLabel={ ( o ) => fmt.datetime( o.from ) } columns={ [
						{ id: 'from', label: __( 'First failed look', 'alastor' ), render: ( o ) => fmt.datetime( o.from ) },
						{ id: 'to', label: __( 'Answered again', 'alastor' ), render: ( o ) => ( o.to ? fmt.datetime( o.to ) : <span className="al-dim">{ __( 'Still no answer', 'alastor' ) }</span> ) },
						{ id: 'looks', label: __( 'Failed looks', 'alastor' ), width: 130, priority: 2, render: ( o ) => sprintf( /* translators: %s: number of looks. */ _n( '%s look', '%s looks', o.looks, 'alastor' ), fmt.number( o.looks ) ) },
					] } /> }
				</div>
			) }
		</Section>
	);
}

function LabelForm( { site } ) {
	const [ label, setLabel ] = useState( site.label );
	const save = useAction( () => api.put( `/fleet/hub/sites/${ site.id }`, { label } ) );
	return (
		<form className="al-row al-fleet-label" onSubmit={ ( e ) => {
			e.preventDefault();
			save.run().then( () => {
				toast.ok( __( 'Label saved', 'alastor' ) );
				refresh();
			}, toast.error );
		} }>
			<Field label={ __( 'Label', 'alastor' ) } hideLabel><Input value={ label } onChange={ setLabel } maxLength={ 100 } placeholder={ __( 'For example the client', 'alastor' ) } /></Field>
			<Button type="submit" busy={ save.busy } disabled={ label.trim() === site.label }>{ __( 'Save', 'alastor' ) }</Button>
		</form>
	);
}

function Body( { s, rights } ) {
	const names = Object.fromEntries( rights.map( ( r ) => [ r.id, r.label ] ) );
	const old = s.software.filter( ( x ) => x.update );
	return (
		<>
			{ s.state === 'left' && <Notice tone="warning" title={ __( 'This site has ended the connection', 'alastor' ) }>{ __( 'What you see is from before that. Remove the site to delete its data here.', 'alastor' ) }</Notice> }
			<Section title={ __( 'Why it has this state', 'alastor' ) } description={ __( 'The state is the one of the most serious reason. There is no score.', 'alastor' ) }><Reasons posture={ s.posture } /></Section>
			<Reach site={ s } />
			<Section title={ __( 'Open findings', 'alastor' ) } description={ s.findings.length >= 100 ? __( 'The 100 most serious ones.', 'alastor' ) : undefined } actions={ s.admin && <Button icon="external" href={ `${ s.admin }#/findings` }>{ __( 'Open them on the site', 'alastor' ) }</Button> }>
				<DataTable label={ __( 'Open findings', 'alastor' ) } rows={ s.findings.map( ( f, id ) => ( { ...f, id } ) ) } perPage={ 10 } rowLabel={ ( r ) => r.title } empty={ <Empty compact title={ __( 'No open finding in the last report', 'alastor' ) } /> } columns={ [
					{ id: 'severity', label: __( 'Severity', 'alastor' ), width: 110, render: ( r ) => <Severity level={ r.severity } /> },
					{ id: 'title', label: __( 'Finding', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ r.title } detail={ r.object && <Path value={ r.object } short /> } /> },
					{ id: 'since', label: __( 'Since', 'alastor' ), width: 130, priority: 2, render: ( r ) => <Time value={ r.since } /> },
				] } />
			</Section>
			{ s.days.length > 1 && <LineChart title={ __( 'Open findings per day', 'alastor' ) } series={ [ { label: __( 'Critical', 'alastor' ), color: 'var(--al-critical)' }, { label: __( 'High', 'alastor' ), color: 'var(--al-series-2)' }, { label: __( 'Medium', 'alastor' ), color: 'var(--al-medium)' } ] } data={ s.days.map( ( d ) => ( { label: fmt.shortDay( d.day ), tip: fmt.day( d.day ), values: [ d.critical, d.high, d.medium ] } ) ) } /> }
			<Section title={ __( 'Known holes', 'alastor' ) } description={ __( 'Published weaknesses that fit the installed versions.', 'alastor' ) }>
				{ s.hole_list === null ? <Empty compact title={ __( 'Not checked', 'alastor' ) }>{ __( 'The vulnerability check is switched off on the site.', 'alastor' ) }</Empty> : (
					<DataTable label={ __( 'Known holes', 'alastor' ) } rows={ s.hole_list.map( ( h, id ) => ( { ...h, id } ) ) } perPage={ 10 } rowLabel={ ( r ) => r.name } empty={ <Empty compact title={ __( 'None in the lists that the site asked', 'alastor' ) } /> } columns={ [
						{ id: 'severity', label: __( 'Severity', 'alastor' ), width: 110, render: ( r ) => <Severity level={ r.severity } /> },
						{ id: 'name', label: __( 'Software', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ `${ r.name } ${ r.version }` } detail={ r.exploited ? `${ r.title } \u00b7 ${ __( 'used in real attacks', 'alastor' ) }` : r.title } /> },
						{ id: 'fixed', label: __( 'Fixed in', 'alastor' ), width: 150, priority: 2, render: ( r ) => r.fixed || <span className="al-dim">{ __( 'No fix known', 'alastor' ) }</span> },
					] } />
				) }
			</Section>
			<Section title={ __( 'File record outside the site', 'alastor' ) } description={ __( 'The site can add to this record but cannot change or delete it. So malware there cannot hide what it changed earlier.', 'alastor' ) }><FileRecord site={ s } /></Section>
			<Section title={ __( 'Template', 'alastor' ) } description={ __( 'A template is a minimum. The site may be stricter.', 'alastor' ) } actions={ s.template_id > 0 && s.drift.length > 0 && s.rights.includes( 'settings' ) && <ConfirmAction path="/fleet/hub/do" args={ { do: 'template', sites: [ s.id ], set: s.template_id } } label={ __( 'Send the template again', 'alastor' ) } title={ __( 'Send this template?', 'alastor' ) } confirmLabel={ __( 'Send', 'alastor' ) } onDone={ refresh } /> }>
				{ ! s.template_id && <p className="al-dim">{ __( 'No template is chosen for this site.', 'alastor' ) } <Link to="/fleet/templates">{ __( 'Templates', 'alastor' ) }</Link></p> }
				{ s.template_id > 0 && ! s.drift.length && <p>{ sprintf( /* translators: %s: name of a template. */ __( 'The site keeps to the template %s.', 'alastor' ), s.template ) }</p> }
				{ s.template_id > 0 && s.drift.length > 0 && (
					<div className="al-stack">
						<p>{ sprintf( /* translators: %s: name of a template. */ __( 'These settings are weaker than the template %s:', 'alastor' ), s.template ) }</p>
						<KeyValue items={ s.drift.map( ( d ) => ( { label: d.label, value: sprintf( /* translators: 1: value on the site, 2: value in the template. */ __( '%1$s, the template wants %2$s', 'alastor' ), d.from, d.to ) } ) ) } />
					</div>
				) }
			</Section>
			<Section title={ __( 'Software', 'alastor' ) } description={ old.length ? sprintf( /* translators: %s: number of updates. */ _n( '%s update waits.', '%s updates wait.', old.length, 'alastor' ), fmt.number( old.length ) ) : undefined }>
				<DataTable label={ __( 'Installed software', 'alastor' ) } rows={ s.software.map( ( x, id ) => ( { ...x, id } ) ) } perPage={ 10 } sort={ { by: 'update', dir: 'desc' } } rowLabel={ ( r ) => r.name } empty={ <Empty compact title={ __( 'The site sent no list', 'alastor' ) } /> } columns={ [
					{ id: 'name', label: __( 'Name', 'alastor' ), sortable: true, firstDir: 'asc', render: ( r ) => <Cell title={ r.name } detail={ { core: '', plugin: __( 'Plugin', 'alastor' ), theme: __( 'Theme', 'alastor' ) }[ r.kind ] } /> },
					{ id: 'active', label: __( 'Used', 'alastor' ), width: 120, priority: 3, render: ( r ) => <Status value={ r.active ? 'on' : 'off' } /> },
					{ id: 'version', label: __( 'Version', 'alastor' ), width: 120, priority: 2, render: ( r ) => r.version },
					{ id: 'update', label: __( 'Update', 'alastor' ), sortable: true, width: 120, render: ( r ) => r.update || <span className="al-dim">{ __( 'None', 'alastor' ) }</span> },
				] } />
			</Section>
			<Section title={ __( 'Tasks', 'alastor' ) } actions={ <Button href={ `/fleet/tasks?site_id=${ s.id }` }>{ __( 'All tasks of this site', 'alastor' ) }</Button> }>
				<TaskTable params={ { site_id: s.id } } single perPage={ 5 } />
			</Section>
			<Section title={ __( 'Connection', 'alastor' ) }>
				<KeyValue items={ [
					{ label: __( 'Label', 'alastor' ), value: <LabelForm key={ s.label } site={ s } /> },
					{ label: __( 'The owner allows', 'alastor' ), value: <ul className="al-bullets">{ s.rights.map( ( r ) => <li key={ r }>{ names[ r ] || r }</li> ) }</ul>, help: __( 'Only the owner can change this, on the site itself.', 'alastor' ) },
					{ label: __( 'Connected since', 'alastor' ), value: fmt.date( s.paired_at ) },
					{ label: __( 'Key of the site', 'alastor' ), value: s.key && <Code>{ s.key }</Code> },
				] } />
			</Section>
		</>
	);
}

export function TaskTable( { params, single, perPage = 25, ...rest } ) {
	return (
		<DataTable
			label={ __( 'Tasks', 'alastor' ) } path="/fleet/hub/tasks" params={ params } poll={ 15000 } perPage={ perPage } rowLabel={ ( r ) => `${ r.label } ${ r.site }` }
			empty={ <Empty compact title={ __( 'No task yet', 'alastor' ) }>{ __( 'Checks, templates and rule packs that you send appear here with the result of each site.', 'alastor' ) }</Empty> } { ...rest }
			columns={ [
				...( single ? [] : [ { id: 'site', label: __( 'Site', 'alastor' ), render: ( r ) => <Cell title={ r.site || host( r.url ) } to={ `/fleet/site/${ r.site_id }` } detail={ host( r.url ) } /> } ] ),
				{ id: 'label', label: __( 'Task', 'alastor' ), lines: 2, priority: single ? 1 : 2, render: ( r ) => <div><div>{ r.label }</div>{ r.message && <div className="al-dim">{ r.message }</div> }</div> },
				{ id: 'state', label: __( 'Result', 'alastor' ), width: 190, render: ( r ) => <TaskState value={ r.state } /> },
				{ id: 'created_at', label: __( 'Sent', 'alastor' ), width: 170, priority: 3, render: ( r ) => <><Time value={ r.created_at } />{ r.by && <span className="al-dim">, { r.by }</span> }</> },
				{ id: 'done_at', label: __( 'Finished', 'alastor' ), width: 130, priority: 4, render: ( r ) => ( r.done_at ? <Time value={ r.done_at } /> : '' ) },
			] }
		/>
	);
}

export function Site( { id, rights } ) {
	const state = useApi( `/fleet/hub/sites/${ id }`, { poll: 60000 } );
	const s = state.data;
	return (
		<Page
			title={ s?.name || __( 'Site', 'alastor' ) } back={ { to: '/fleet', label: __( 'Many sites', 'alastor' ) } }
			meta={ s && <><Level value={ s.posture.level } /><Link to={ s.url }>{ host( s.url ) }</Link><span>{ __( 'Last contact', 'alastor' ) } <Time value={ s.contact_at } /></span><span>{ __( 'Last scan', 'alastor' ) } { s.checks.scan ? <Time value={ s.checks.scan } /> : __( 'never', 'alastor' ) }</span><span>{ __( 'Last backup', 'alastor' ) } <Backup at={ s.backup } /></span>{ s.versions.wordpress && <span>{ `WordPress ${ s.versions.wordpress }, PHP ${ s.versions.php }, ALASTOR ${ s.versions.alastor }` }</span> }</> }
			actions={ s && <>
				<Button variant="primary" icon="reports" href={ `/fleet/site/${ id }/report` }>{ __( 'Report for the client', 'alastor' ) }</Button>
				<SiteActions size="md" ids={ [ s.id ] } ended={ s.state !== 'active' } onDone={ ( answer, todo ) => todo.args.do === 'remove' && go( '/fleet' ) } />
			</> }
		>
			<Load state={ state } skeleton={ <Skeleton lines={ 8 } /> }>{ ( data ) => <Body s={ data } rights={ rights } /> }</Load>
		</Page>
	);
}

/** The printable page. No script can run in the frame; "allow-modals" is for the print dialog. */
export function SiteReport( { id } ) {
	const { query } = useRoute();
	const days = Number( query.days ) || 30;
	const state = useApi( `/fleet/hub/sites/${ id }/report`, { params: { days } } );
	const frame = useRef( null );
	const [ height, setHeight ] = useState( 900 );
	const measure = () => {
		const doc = frame.current?.contentDocument;
		if ( doc ) {
			setHeight( Math.min( 30000, doc.documentElement.scrollHeight + 4 ) );
		}
	};
	return (
		<Page
			title={ state.data ? sprintf( /* translators: %s: name of a site. */ __( 'Report for %s', 'alastor' ), state.data.name ) : __( 'Report', 'alastor' ) } back={ { to: `/fleet/site/${ id }`, label: state.data?.name || __( 'Site', 'alastor' ) } }
			intro={ __( 'With your name, logo and colour. In the print window you can also save it as a PDF file.', 'alastor' ) }
			actions={ <>
				<Select width={ 200 } label={ __( 'Period', 'alastor' ) } value={ days } onChange={ ( v ) => go( { days: v }, { replace: true } ) } options={ [ 7, 30, 90, 365 ].map( ( n ) => ( { value: n, label: sprintf( /* translators: %d: number of days. */ __( 'Last %d days', 'alastor' ), n ) } ) ) } />
				<Button variant="primary" disabled={ ! state.data } onClick={ () => frame.current?.contentWindow?.print() }>{ __( 'Print or save as PDF', 'alastor' ) }</Button>
				<Button icon="download" disabled={ ! state.data } onClick={ () => api.download( `/fleet/hub/sites/${ id }/report/file`, { days } ).catch( toast.error ) }>{ __( 'Download as web page', 'alastor' ) }</Button>
				<Button variant="quiet" href="/fleet/look">{ __( 'Change the look', 'alastor' ) }</Button>
			</> }
		>
			<Load state={ state } skeleton={ <Skeleton height={ 600 } /> }>{ ( d ) => <iframe ref={ frame } className="al-fleet-sheet" title={ d.name } sandbox="allow-same-origin allow-modals" srcDoc={ d.html } style={ { height } } onLoad={ measure } /> }</Load>
		</Page>
	);
}
