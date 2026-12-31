/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Cell, ConfirmAction, DataTable, Diff, Drawer, Empty, Facts, Filter, Hash, JobProgress, KeyValue, Load, Notice, Page, Path, Search, Section, SettingsForm, Severity, Status, Tabs, Tag, Time, Toolbar, fmt, go, invalidate, useApi, useJob, useRoute, named } from '../../kit';
import { generalFields } from '../settings/fields';
import './style.scss';

const refresh = () => invalidate( '/integrity', '/findings', '/overview' );

const STATES = ( local ) => ( {
	modified: [ 'high', 'high', local ? __( 'Changed since the baseline', 'alastor' ) : __( 'Differs from the official version', 'alastor' ) ],
	missing: [ 'medium', 'medium', local ? __( 'Removed since the baseline', 'alastor' ) : __( 'Missing', 'alastor' ) ],
	unexpected: [ 'high', 'high', local ? __( 'New since the baseline', 'alastor' ) : __( 'Not in the official release', 'alastor' ) ],
	unreadable: [ 'medium', 'ask', __( 'Could not be read', 'alastor' ) ],
	unchecked: [ 'neutral', 'ask', __( 'Not checked', 'alastor' ) ],
} );
const FileState = ( { item } ) => {
	const s = STATES( item.origin === 'local' )[ item.state ] || STATES().unchecked;
	return <Tag plain tone={ item.minor ? 'neutral' : s[ 0 ] } shape={ item.minor ? 'info' : s[ 1 ] }>{ s[ 2 ] }</Tag>;
};
const stateFilter = () => [
	{ value: 'modified', label: __( 'Changed', 'alastor' ) },
	{ value: 'missing', label: __( 'Missing', 'alastor' ) },
	{ value: 'unexpected', label: __( 'New or unexpected', 'alastor' ) },
	{ value: 'unreadable', label: __( 'Could not be read', 'alastor' ) },
	{ value: 'unchecked', label: __( 'Not checked', 'alastor' ) },
];
const SKIPPED = () => ( {
	link: __( 'It is a link. ALASTOR does not follow links, because they can lead outside the site.', 'alastor' ),
	too_large: __( 'It is larger than the limit in the settings.', 'alastor' ),
	too_deep: __( 'It lies too many folders deep.', 'alastor' ),
	special: __( 'It is not a regular file.', 'alastor' ),
	unreadable: __( 'The server did not let ALASTOR open this folder.', 'alastor' ),
	host: __( 'It is managed by your host and differs from the official version. This site cannot change it.', 'alastor' ),
	comments: __( 'It holds only comments now, no code.', 'alastor' ),
	first: __( 'It was in the main folder at the first check and does not belong to WordPress.', 'alastor' ),
	known: __( 'A security plugin on this site puts a file with this name here.', 'alastor' ),
	keys: __( 'It only sets secret keys.', 'alastor' ),
} );
const WHY = () => ( {
	foreign: __( 'Its author names an update address outside WordPress.org.', 'alastor' ),
	no_version: __( 'It has no usable version number.', 'alastor' ),
	not_allowed: __( 'ALASTOR may not ask WordPress.org yet. You can allow it under Settings, General.', 'alastor' ),
	not_listed: __( 'WordPress.org does not list it: it comes from somewhere else, or it was removed from the directory. ALASTOR did not send its name there and compares it only with its own record.', 'alastor' ),
	unknown: __( 'WordPress.org has no data for this name and version.', 'alastor' ),
	other_plugin: __( 'WordPress.org has something else with the same name.', 'alastor' ),
	no_zip: __( 'This server lacks the PHP extension zip, which is needed to read official theme packages.', 'alastor' ),
	link: __( 'The folder is a link, so its files were not checked.', 'alastor' ),
} );
const TYPES = () => ( { core: __( 'WordPress', 'alastor' ), plugin: __( 'Plugin', 'alastor' ), theme: __( 'Theme', 'alastor' ), area: __( 'Other files', 'alastor' ) } );
const SOURCES = () => ( {
	first_check: __( 'Recorded by the first check, not reviewed', 'alastor' ),
	new_part: __( 'Recorded when it appeared, not reviewed', 'alastor' ),
	accepted: __( 'Accepted after a review', 'alastor' ),
	watch_list: __( 'The list of watched files changed', 'alastor' ),
	accepted_file: __( 'One file accepted after a review', 'alastor' ),
} );
const unreviewed = ( b ) => b && [ 'first_check', 'new_part' ].includes( b.source );
const versioned = ( p ) => ( p.version ? `${ p.name } ${ p.version }` : p.name );

/* What a part was compared with. Never "verified" for a baseline. */
function Compared( { part } ) {
	if ( part.state === 'waiting' || ( part.state === 'unavailable' && ! part.checked_at ) ) {
		return <Tag plain shape="ask">{ __( 'Not checked yet', 'alastor' ) }</Tag>;
	}
	if ( part.state === 'unchecked' ) {
		return <Tag plain shape="ask">{ __( 'Nothing, it is a link', 'alastor' ) }</Tag>;
	}
	if ( part.origin === 'official' ) {
		return <Tag plain tone="ok" shape="ok">{ __( 'Published checksums', 'alastor' ) }</Tag>;
	}
	if ( part.origin === 'package' ) {
		return <Tag plain tone="ok" shape="ok">{ __( 'Official package', 'alastor' ) }</Tag>;
	}
	return <Tag plain tone="info" shape="info">{ __( 'Local baseline, not officially verifiable', 'alastor' ) }</Tag>;
}

const differences = ( c ) => [ 'modified', 'missing', 'unexpected', 'unreadable' ].reduce( ( n, k ) => n + ( c[ k ] || 0 ), 0 );
function Result( { part } ) {
	const n = differences( part.counts || {} );
	if ( part.state === 'unavailable' ) {
		return <Tag plain tone="medium" shape="ask">{ part.checked_at ? __( 'Out of date', 'alastor' ) : __( 'Not checked', 'alastor' ) }</Tag>;
	}
	if ( part.state === 'waiting' || part.state === 'unchecked' ) {
		return <Tag plain shape="ask">{ __( 'Not checked', 'alastor' ) }</Tag>;
	}
	return n
		? <Tag plain tone="high" shape="high">{ sprintf( /* translators: %s: number of files */ _n( '%s file differs', '%s files differ', n, 'alastor' ), fmt.number( n ) ) }</Tag>
		: <Tag plain tone="ok" shape="ok">{ part.origin === 'local' ? __( 'Same as the baseline', 'alastor' ) : __( 'Matches', 'alastor' ) }</Tag>;
}

const BaselineWarning = () => (
	<div className="al-integrity-warn"><Notice tone="info" title={ __( 'What a baseline can and cannot tell you', 'alastor' ) }>
		{ __( 'A baseline is a record of how the files were at one moment. It shows what changed after that. If the site was already broken into at that moment, the baseline contains the bad state. It never proves that files are safe.', 'alastor' ) }
	</Notice></div>
);

const IntegrityFacts = ( { d, more } ) => {
	const c = d.counts;
	const off = c.modified + c.unexpected + c.missing;
	const unknown = c.unreadable + c.unchecked;
	const row = ( id, n, tone, shape, title, text, to ) => n > 0 && { id, value: fmt.number( n ), tone, shape, title, text, action: <Button size="sm" href={ to } aria-label={ named( __( 'Show', 'alastor' ), title ) }>{ __( 'Show', 'alastor' ) }</Button> };
	return (
		<Facts
			lead={ off ? sprintf( /* translators: %s: number of files */ _n( '%s file differs from what is expected.', '%s files differ from what is expected.', off, 'alastor' ), fmt.number( off ) ) : __( 'The files that were checked are as expected.', 'alastor' ) }
			more={ more }
			rows={ [
				row( 'modified', c.modified, 'high', 'high', __( 'Changed', 'alastor' ), __( 'Not the same as the published file or the baseline.', 'alastor' ), '/integrity/files?state[]=modified' ),
				row( 'unexpected', c.unexpected, 'high', 'high', __( 'New or unexpected', 'alastor' ), __( 'Neither in the published package nor in the baseline.', 'alastor' ), '/integrity/files?state[]=unexpected' ),
				row( 'missing', c.missing, 'medium', 'medium', __( 'Missing', 'alastor' ), __( 'Expected, but not on the server.', 'alastor' ), '/integrity/files?state[]=missing' ),
				row( 'unknown', unknown, 'neutral', 'info', __( 'Not readable or not checked', 'alastor' ), __( 'Nothing is known about these files.', 'alastor' ), '/integrity/files?state[]=unreadable&state[]=unchecked' ),
			].filter( Boolean ) }
		/>
	);
};

function Parts( { state, run } ) {
	return (
		<Load state={ state }>
			{ ( d ) => {
				const official = d.parts.filter( ( p ) => p.origin !== 'local' );
				const local = d.parts.filter( ( p ) => p.origin === 'local' );
				const late = d.parts.filter( ( p ) => p.state === 'unavailable' );
				const columns = [
					{ id: 'name', label: __( 'Part', 'alastor' ), sortable: true, sortValue: ( r ) => r.name.toLowerCase(), render: ( r ) => <Cell title={ versioned( r ) } detail={ TYPES()[ r.type ] } /> },
					{ id: 'state', label: __( 'Result', 'alastor' ), sortable: true, sortValue: ( r ) => differences( r.counts || {} ), width: 170, render: ( r ) => <Result part={ r } /> },
					{ id: 'files', label: __( 'Files read', 'alastor' ), align: 'end', width: 100, priority: 3, sortable: true, render: ( r ) => ( r.checked_at && r.state !== 'unchecked' ? fmt.number( r.files ) : '' ) },
				];
				const checked = { id: 'checked_at', label: __( 'Checked', 'alastor' ), width: 130, priority: 3, nowrap: true, sortable: true, render: ( r ) => ( r.checked_at ? <Time value={ r.checked_at } /> : __( 'never', 'alastor' ) ) };
				const table = { onRow: ( r ) => go( `/integrity/part/${ r.id }` ), rowLabel: versioned, perPage: 50 };
				if ( ! d.last && ! d.parts.length ) {
					return run.open ? null : (
						<Empty art="unread" title={ __( 'The files were never checked', 'alastor' ) } action={ <Button variant="primary" icon="integrity" busy={ run.busy === 'start' } onClick={ () => run.start() }>{ __( 'Check all files', 'alastor' ) }</Button> }>
							{ __( 'The first check compares WordPress, its plugins and its themes with WordPress.org. For everything else it records a baseline, so later changes show up.', 'alastor' ) }
						</Empty>
					);
				}
				return (
					<div className="al-stack al-stack--loose">
						<IntegrityFacts d={ d } more={ <>
							{ d.full_at ? <>{ __( 'Last complete check', 'alastor' ) } <Time value={ d.full_at } />. </> : __( 'No complete check has finished yet.', 'alastor' ) + ' ' }
							{ d.next_at ? sprintf( /* translators: %s: date and time */ __( 'Next one: %s.', 'alastor' ), fmt.datetime( d.next_at ) ) : __( 'Regular checks are off.', 'alastor' ) }
							{ d.exclude.length > 0 && <> { sprintf( /* translators: %s: list of folders */ __( 'Left out: %s.', 'alastor' ), d.exclude.join( ', ' ) ) }</> }
						</> } />
						{ d.may_ask === false && (
							<Notice tone="warning" title={ __( 'Your files are not compared with WordPress.org', 'alastor' ) } actions={ <Button size="sm" href="/settings/general">{ __( 'Open the setting', 'alastor' ) }</Button> }>
								{ __( 'ALASTOR only sees what changed after its own record. A file that was changed before that goes unnoticed. For the comparison, ALASTOR sends names and versions to WordPress.org, so it asks you first.', 'alastor' ) }
							</Notice>
						) }
						{ late.length > 0 && (
							<Notice tone="warning" title={ __( 'WordPress.org could not be asked about some parts', 'alastor' ) } actions={ <Button size="sm" disabled={ run.open } onClick={ () => run.start() }>{ __( 'Check again', 'alastor' ) }</Button> }>
								{ late.map( versioned ).join( ', ' ) }. { late[ 0 ].error }
							</Notice>
						) }
						<Section title={ __( 'Compared with WordPress.org', 'alastor' ) } description={ __( 'A match means that every file is byte for byte the published one.', 'alastor' ) }>
							<DataTable { ...table } label={ __( 'Parts compared with WordPress.org', 'alastor' ) } rows={ official } empty={ <Empty compact title={ __( 'Nothing here can be compared with WordPress.org', 'alastor' ) } /> }
								columns={ [ ...columns.slice( 0, 2 ), { id: 'origin', label: __( 'Compared with', 'alastor' ), width: 190, priority: 2, render: ( r ) => <Compared part={ r } /> }, columns[ 2 ], checked ] } />
						</Section>
						<Section title={ __( 'Compared with a local baseline', 'alastor' ) } description={ __( 'WordPress.org publishes nothing to compare these files with. ALASTOR can only tell whether they changed.', 'alastor' ) }>
							<DataTable { ...table } label={ __( 'Parts compared with a local baseline', 'alastor' ) } rows={ local } empty={ <Empty compact title={ __( 'No part needs a baseline', 'alastor' ) } /> }
								columns={ [ ...columns.slice( 0, 2 ), { id: 'baseline', label: __( 'Baseline', 'alastor' ), width: 230, priority: 2, render: ( r ) => ( r.baseline ? <Cell title={ <Time value={ r.baseline.seen_at } /> } detail={ unreviewed( r.baseline ) ? __( 'Not reviewed', 'alastor' ) : __( 'Reviewed', 'alastor' ) } /> : __( 'none', 'alastor' ) ) }, columns[ 2 ], checked ] } />
							<BaselineWarning />
						</Section>
					</div>
				);
			} }
		</Load>
	);
}

function FilesTable( { component, base } ) {
	const { query } = useRoute();
	const set = ( v ) => go( v, { replace: true } );
	const all = query.show === 'all' || ( query.state || [] ).includes?.( 'unchecked' );
	const clear = { state: '', search: '' };
	return (
		<div>
			<Toolbar>
				<Search value={ query.search } onChange={ ( search ) => set( { search } ) } placeholder={ __( 'Search path', 'alastor' ) } />
				<Filter multiple label={ __( 'State', 'alastor' ) } value={ query.state } onChange={ ( state ) => set( { state } ) } options={ stateFilter() } />
				<Filter label={ __( 'Show', 'alastor' ) } value={ query.show } onChange={ ( show ) => set( { show } ) } options={ [ { value: 'all', label: __( 'Minor differences too', 'alastor' ) } ] } />
			</Toolbar>
			<DataTable
				label={ __( 'Files that differ', 'alastor' ) } path="/integrity/files" syncUrl
				params={ { component, search: query.search, state: query.state, important: all ? undefined : 1 } }
				filtered={ !! ( query.search || query.state?.length ) } onClearFilters={ () => set( clear ) }
				empty={ <Empty title={ __( 'No differences are listed', 'alastor' ) }>{ __( 'This covers the files ALASTOR checked. Folders that are left out, links and unreadable files are listed under "Not checked".', 'alastor' ) }</Empty> }
				rowLabel={ ( r ) => r.path } onRow={ ( r ) => go( `${ base }/${ r.id }${ window.location.hash.replace( /^[^?]*/, '' ) }` ) }
				columns={ [
					{ id: 'path', label: __( 'File', 'alastor' ), sortable: true, firstDir: 'asc', lines: 2, render: ( r ) => <Cell title={ <Path value={ r.path } short /> } detail={ component ? null : `${ r.component } ${ r.component_version }` } /> },
					{ id: 'state', label: __( 'State', 'alastor' ), sortable: true, width: 250, priority: 2, render: ( r ) => <FileState item={ r } /> },
					{ id: 'size', label: __( 'Size', 'alastor' ), sortable: true, align: 'end', width: 90, priority: 4, render: ( r ) => ( r.size ? fmt.bytes( r.size ) : '' ) },
					{ id: 'changed_at', label: __( 'Noticed', 'alastor' ), sortable: true, width: 130, priority: 3, nowrap: true, render: ( r ) => <Time value={ r.changed_at } /> },
				] }
			/>
			{ ! all && <p className="al-dim al-integrity-note">{ __( 'Readme files, licences and new data files are minor differences. They are hidden here.', 'alastor' ) }</p> }
		</div>
	);
}

const EVENTS = () => ( {
	modified: [ 'high', __( 'Changed', 'alastor' ) ],
	missing: [ 'medium', __( 'Went missing', 'alastor' ) ],
	unexpected: [ 'high', __( 'Appeared', 'alastor' ) ],
	unreadable: [ 'medium', __( 'Could not be read', 'alastor' ) ],
	back: [ 'ok', __( 'Back to the expected state', 'alastor' ) ],
	restored: [ 'ok', __( 'Put back by ALASTOR', 'alastor' ) ],
	accepted: [ 'info', __( 'Accepted into the baseline', 'alastor' ) ],
	baseline: [ 'info', __( 'New baseline', 'alastor' ) ],
	version: [ 'info', __( 'Version changed', 'alastor' ) ],
	updated: [ 'info', __( 'Updated through WordPress', 'alastor' ) ],
	gone: [ 'neutral', __( 'Removed with its plugin or theme', 'alastor' ) ],
	part_removed: [ 'neutral', __( 'Plugin or theme removed', 'alastor' ) ],
} );
const Event = ( { value } ) => {
	const e = EVENTS()[ value ] || [ 'neutral', value ];
	return <Tag plain tone={ e[ 0 ] } shape={ e[ 0 ] === 'neutral' ? 'info' : e[ 0 ] }>{ e[ 1 ] }</Tag>;
};

function History() {
	const { query } = useRoute();
	const set = ( v ) => go( v, { replace: true } );
	return (
		<div>
			<Toolbar>
				<Search value={ query.search } onChange={ ( search ) => set( { search } ) } placeholder={ __( 'Search path', 'alastor' ) } />
				<Filter label={ __( 'Event', 'alastor' ) } value={ query.event } onChange={ ( event ) => set( { event } ) } options={ Object.entries( EVENTS() ).map( ( [ value, e ] ) => ( { value, label: e[ 1 ] } ) ) } />
			</Toolbar>
			<DataTable
				label={ __( 'Change history', 'alastor' ) } path="/integrity/history" params={ { search: query.search, event: query.event } } syncUrl dense perPage={ 50 }
				filtered={ !! ( query.search || query.event ) } onClearFilters={ () => set( { search: '', event: '' } ) }
				empty={ <Empty art="book" title={ __( 'No changes are recorded yet', 'alastor' ) }>{ __( 'Each check adds what it finds different from the check before it.', 'alastor' ) }</Empty> }
				columns={ [
					{ id: 'created_at', label: __( 'Noticed', 'alastor' ), width: 130, nowrap: true, render: ( r ) => <Time value={ r.created_at } /> },
					{ id: 'path', label: __( 'File or part', 'alastor' ), lines: 2, render: ( r ) => ( r.path ? <Cell title={ <Path value={ r.path } short /> } detail={ r.component } /> : <Cell title={ r.component || r.detail } detail={ r.component ? r.detail : '' } /> ) },
					{ id: 'event', label: __( 'Event', 'alastor' ), width: 230, priority: 2, render: ( r ) => <Event value={ r.event } /> },
					{ id: 'to_hash', label: __( 'Hash afterwards', 'alastor' ), width: 170, priority: 4, render: ( r ) => ( r.to_hash ? <Hash value={ r.to_hash } /> : '' ) },
					{ id: 'user', label: __( 'User', 'alastor' ), width: 120, priority: 4, render: ( r ) => ( [ 'restored', 'accepted', 'updated', 'baseline' ].includes( r.event ) ? r.user : '' ) },
				] }
			/>
			<p className="al-dim al-integrity-note">{ __( 'The time is when a check noticed the change. The change itself happened between that check and the one before it.', 'alastor' ) }</p>
		</div>
	);
}

function FileDrawer( { id, back } ) {
	const state = useApi( id ? `/integrity/files/${ id }` : '' );
	const close = () => go( back + window.location.hash.replace( /^[^?]*/, '' ) );
	const done = () => {
		close();
		refresh();
	};
	const f = state.data;
	const local = f?.origin === 'local';
	return (
		<Drawer open={ !! id } onClose={ close } size="lg" title={ f ? f.path.split( '/' ).pop() : __( 'File', 'alastor' ) } description={ f ? `${ f.component } ${ f.component_version }` : '' }
			footer={ f && ( f.can_restore || f.can_accept || f.finding ) ? (
				<div className="al-row">
					{ f.can_restore && <ConfirmAction path={ `/integrity/files/${ f.id }/restore` } icon="undo" variant="primary" danger label={ local ? __( 'Put the baseline version back', 'alastor' ) : __( 'Put the official version back', 'alastor' ) } title={ __( 'Replace this file?', 'alastor' ) } confirmLabel={ __( 'Replace file', 'alastor' ) } onDone={ done } /> }
					{ f.can_accept && <ConfirmAction path={ `/integrity/files/${ f.id }/accept` } icon="check" label={ __( 'Accept this change', 'alastor' ) } title={ __( 'Accept this change into the baseline?', 'alastor' ) } confirmLabel={ __( 'Accept change', 'alastor' ) } onDone={ done } /> }
					{ f.finding && <Button href={ `#/findings/${ f.finding.id }` } variant="quiet" iconEnd="arrow-right">{ __( 'Open the finding', 'alastor' ) }</Button> }
				</div>
			) : undefined }>
			<Load state={ state }>
				{ ( d ) => (
					<div className="al-stack al-stack--loose">
						<KeyValue items={ [
							{ label: __( 'Path', 'alastor' ), value: <Path value={ d.path } copy /> },
							{ label: __( 'State', 'alastor' ), value: <FileState item={ d } /> },
							{ label: __( 'Why', 'alastor' ), value: SKIPPED()[ d.why ] },
							{ label: __( 'Severity', 'alastor' ), value: d.finding && <Severity level={ d.finding.severity } /> },
							{ label: __( 'Status', 'alastor' ), value: d.finding && <Status value={ d.finding.status } /> },
							{ label: __( 'Compared with', 'alastor' ), value: local ? __( 'Local baseline, not officially verifiable', 'alastor' ) : d.source },
							{ label: __( 'Expected hash', 'alastor' ), value: d.expected && <><Hash value={ d.expected } /> <span className="al-dim">{ d.expected.length === 32 ? 'MD5' : 'SHA-256' }</span></> },
							{ label: __( 'Present hash', 'alastor' ), value: d.hash && <><Hash value={ d.hash } /> <span className="al-dim">SHA-256</span></> },
							{ label: __( 'Size', 'alastor' ), value: d.size ? fmt.bytes( d.size ) : '' },
							{ label: __( 'Permissions', 'alastor' ), value: d.perms && <span className="al-mono">{ d.perms }</span> },
							{ label: __( 'Changed on disk', 'alastor' ), value: d.mtime ? fmt.datetime( d.mtime ) : '', help: __( 'This date can be faked.', 'alastor' ) },
							{ label: __( 'First noticed', 'alastor' ), value: fmt.datetime( d.first_seen ) },
						] } />
						{ d.finding && <p>{ d.finding.reason } { d.finding.recommendation } <span className="al-dim">{ d.finding.limitation }</span></p> }
						{ d.comparison && (
							<Section level={ 3 } title={ d.state === 'unexpected' ? __( 'Content', 'alastor' ) : __( 'Comparison', 'alastor' ) } description={ d.comparison.note ? undefined : __( 'Passwords and keys are masked.', 'alastor' ) }>
								{ d.comparison.note
									? <p className="al-dim">{ d.comparison.note }</p>
									: ( d.comparison.text ? <Diff text={ d.comparison.text } path={ d.path } from={ d.comparison.from } to={ d.comparison.to } truncated={ d.comparison.truncated } maxHeight={ 460 } /> : <p className="al-dim">{ __( 'The file is empty, or only line endings differ.', 'alastor' ) }</p> ) }
							</Section>
						) }
						{ d.history.length > 0 && (
							<Section level={ 3 } title={ __( 'History of this file', 'alastor' ) }>
								<ul className="al-integrity-events">
									{ d.history.map( ( h ) => <li key={ h.id }><Event value={ h.event } /> <span className="al-dim">{ fmt.datetime( h.created_at ) }{ h.user && [ 'restored', 'accepted' ].includes( h.event ) ? `, ${ h.user }` : '' }</span></li> ) }
								</ul>
							</Section>
						) }
					</div>
				) }
			</Load>
		</Drawer>
	);
}

function Part( { id, file, run } ) {
	const state = useApi( `/integrity/parts/${ id }` );
	const p = state.data;
	const base = `/integrity/part/${ id }`;
	const local = p?.origin === 'local';
	return (
		<Page
			title={ p ? versioned( p ) : __( 'Part', 'alastor' ) } back={ { to: '/integrity', label: __( 'File integrity', 'alastor' ) } }
			meta={ p && <div className="al-row"><Compared part={ p } /><Result part={ p } />{ p.checked_at > 0 && <span className="al-dim">{ __( 'Checked', 'alastor' ) } <Time value={ p.checked_at } /></span> }</div> }
			actions={ p && <Button variant="primary" icon="refresh" busy={ run.busy === 'start' } disabled={ run.open } onClick={ () => run.start( { part_id: Number( id ), refresh: true } ) }>{ __( 'Check this part', 'alastor' ) }</Button> }>
			{ run.open && <JobProgress run={ run } unit={ __( 'parts', 'alastor' ) } /> }
			<Load state={ state }>
				{ ( d ) => (
					<div className="al-stack al-stack--loose">
						{ d.state === 'unavailable' && <Notice tone="warning" title={ __( 'WordPress.org could not be asked', 'alastor' ) }>{ d.error } { d.checked_at ? __( 'The list below is from the check before.', 'alastor' ) : '' }</Notice> }
						{ local && unreviewed( d.baseline ) && (
							<Notice tone="warning" title={ __( 'Nobody has reviewed this baseline', 'alastor' ) }>
								{ __( 'ALASTOR recorded it by itself. If the site was already broken into, it contains the bad state. Run a malware scan and look through the files before you accept it.', 'alastor' ) }
							</Notice>
						) }
						<KeyValue items={ [
							{ label: __( 'Compared with', 'alastor' ), value: local ? __( 'Local baseline of SHA-256 hashes', 'alastor' ) : d.source },
							{ label: __( 'Why not with WordPress.org', 'alastor' ), value: WHY()[ d.why ] || ( local && d.type === 'area' ? __( 'These files belong to this site alone.', 'alastor' ) : '' ) },
							{ label: __( 'Official data from', 'alastor' ), value: ! local && d.ref_at ? fmt.datetime( d.ref_at ) : '' },
							{ label: __( 'Folder', 'alastor' ), value: d.folders.length > 0 && <span className="al-stack al-stack--tight">{ d.folders.map( ( x ) => <Path key={ x } value={ x || '/' } /> ) }</span> },
							{ label: __( 'Files', 'alastor' ), value: d.singles.length > 0 && <span className="al-stack al-stack--tight">{ d.singles.map( ( x ) => <Path key={ x } value={ x } /> ) }</span> },
							{ label: __( 'Files read', 'alastor' ), value: d.checked_at && d.state !== 'unchecked' ? fmt.number( d.files ) : '' },
							{ label: __( 'Other files, not read', 'alastor' ), value: d.code && d.other > 0 ? sprintf( /* translators: %s: number of files */ __( '%s, because only code and configuration files are checked here', 'alastor' ), fmt.number( d.other ) ) : '' },
							{ label: __( 'Folders left out', 'alastor' ), value: d.excluded > 0 ? fmt.number( d.excluded ) : '' },
						] } />
						{ d.checked_at > 0 && d.state !== 'unchecked' && <Section title={ __( 'Files that differ', 'alastor' ) }><FilesTable component={ d.id } base={ base } /></Section> }
						{ local && d.bases.length > 0 && (
							<Section title={ __( 'Baselines', 'alastor' ) } description={ __( 'The last 10 are kept as a record.', 'alastor' ) }
								actions={ <ConfirmAction path={ `/integrity/parts/${ d.id }/accept` } icon="check" label={ __( 'Accept present state', 'alastor' ) } title={ __( 'Make the last checked state the new baseline?', 'alastor' ) } confirmLabel={ __( 'Accept baseline', 'alastor' ) } reason={ __( 'What did you check? (kept with the baseline)', 'alastor' ) } disabled={ run.open } onDone={ refresh } /> }>
								<DataTable label={ __( 'Baselines', 'alastor' ) } rows={ d.bases } dense perPage={ 10 } columns={ [
									{ id: 'seen_at', label: __( 'State of', 'alastor' ), width: 170, nowrap: true, render: ( b ) => fmt.datetime( b.seen_at ) },
									{ id: 'source', label: __( 'Origin', 'alastor' ), render: ( b ) => <Cell title={ SOURCES()[ b.source ] || b.source } detail={ [ b.by, b.note ].filter( Boolean ).join( ': ' ) } /> },
									{ id: 'active', label: __( 'In use', 'alastor' ), width: 90, render: ( b ) => ( b.active ? <Tag plain tone="ok" shape="ok">{ __( 'Yes', 'alastor' ) }</Tag> : <span className="al-dim">{ __( 'No', 'alastor' ) }</span> ) },
									{ id: 'version', label: __( 'Version', 'alastor' ), width: 90, priority: 3 },
									{ id: 'files', label: __( 'Files', 'alastor' ), width: 80, align: 'end', priority: 2, render: ( b ) => fmt.number( b.files ) },
									{ id: 'sha256', label: __( 'Hash of the list', 'alastor' ), width: 170, priority: 4, render: ( b ) => <Hash value={ b.sha256 } /> },
								] } />
								<BaselineWarning />
							</Section>
						) }
					</div>
				) }
			</Load>
			<FileDrawer id={ file } back={ base } />
		</Page>
	);
}

const Options = () => {
	const when = __( 'When', 'alastor' );
	const what = __( 'What', 'alastor' );
	return (
		<div className="al-stack al-stack--loose">
			<SettingsForm module="integrity" onSaved={ refresh } fields={ [
				{ id: 'schedule', group: when, type: 'select', label: __( 'Complete check', 'alastor' ), options: [ { value: 'off', label: __( 'Only by hand', 'alastor' ) }, { value: 'daily', label: __( 'Every day', 'alastor' ) }, { value: 'weekly', label: __( 'Every week', 'alastor' ) } ] },
				{ id: 'schedule_at', group: when, type: 'time', label: __( 'Time', 'alastor' ), width: 140, help: __( 'In the time zone of the site. It starts with the first visit after that time.', 'alastor' ), when: ( v ) => v.schedule !== 'off' },
				{ id: 'watch_hourly', group: when, type: 'switch', label: __( 'Check the watched files every hour', 'alastor' ), help: __( 'wp-config.php, .htaccess, PHP settings files and the drop-in files of WordPress, for example object-cache.php.', 'alastor' ) },
				{ id: 'watch', group: what, type: 'list', mono: true, max: 100, label: __( 'More files to watch', 'alastor' ), placeholder: 'wp-content/themes/my-theme/functions.php', help: __( 'An encrypted copy is kept, so you can see which lines changed.', 'alastor' ) },
				{ id: 'exclude', group: what, type: 'list', mono: true, max: 100, label: __( 'Folders and files to leave out', 'alastor' ), placeholder: 'wp-content/cache', help: __( 'Nothing is known about what is left out. Malware can hide there, so keep this list short.', 'alastor' ) },
				{ id: 'all_files', group: what, type: 'switch', label: __( 'Check every file, not only code', 'alastor' ), help: __( 'For the WordPress folder and the content folder. Logs and data files change often and then appear as minor differences. Uploads are always checked for code only.', 'alastor' ) },
				{ id: 'max_mb', group: what, type: 'number', label: __( 'Largest file', 'alastor' ), unit: 'MB', min: 1, max: 2000, width: 150, help: __( 'Larger files are listed as not checked.', 'alastor' ) },
				{ id: 'history_days', group: __( 'Retention', 'alastor' ), type: 'number', label: __( 'Keep the change history for', 'alastor' ), unit: __( 'days', 'alastor' ), min: 7, max: 3650, width: 150 },
			] } />
			<SettingsForm module="general" fields={ generalFields( [ 'wporg_compare' ] ) } onSaved={ refresh } />
		</div>
	);
};

function IntegrityScreen() {
	const { parts } = useRoute();
	const summary = useApi( '/integrity/summary' );
	const run = useJob( { type: 'integrity.check' }, { startPath: '/integrity/check', onFinish: refresh } );
	const number = ( v ) => ( /^\d+$/.test( v || '' ) ? v : null );
	if ( parts[ 0 ] === 'part' && number( parts[ 1 ] ) ) {
		return <Part key={ parts[ 1 ] } id={ parts[ 1 ] } file={ number( parts[ 2 ] ) } run={ run } />;
	}
	const tab = [ 'files', 'history', 'settings' ].includes( parts[ 0 ] ) ? parts[ 0 ] : 'parts';
	const n = summary.data && summary.data.counts;
	const first = summary.data && ! summary.data.last && ! summary.data.parts.length;
	return (
		<Page
			title={ __( 'File integrity', 'alastor' ) } intro={ __( 'Shows which files differ from their official version, or changed since a baseline.', 'alastor' ) }
			actions={ ! first && tab !== 'settings' && <Button variant="primary" icon="integrity" busy={ run.busy === 'start' } disabled={ run.open } onClick={ () => run.start() }>{ __( 'Check all files', 'alastor' ) }</Button> }
			tabs={ <Tabs label={ __( 'File integrity', 'alastor' ) } value={ tab } items={ [
				{ id: 'parts', label: __( 'Results', 'alastor' ), to: '/integrity' },
				{ id: 'files', label: __( 'Files', 'alastor' ), to: '/integrity/files', count: n ? n.modified + n.missing + n.unexpected + n.unreadable : undefined },
				{ id: 'history', label: __( 'History', 'alastor' ), to: '/integrity/history' },
				{ id: 'settings', label: __( 'Settings', 'alastor' ), to: '/integrity/settings' },
			] } /> }>
			{ tab !== 'settings' && run.job && ( run.open || run.job.state === 'failed' || run.job.warnings?.length > 0 ) && <JobProgress run={ run } unit={ __( 'parts', 'alastor' ) } /> }
			{ tab === 'parts' && <Parts state={ summary } run={ run } /> }
			{ tab === 'files' && <><FilesTable base="/integrity/files" /><FileDrawer id={ number( parts[ 1 ] ) } back="/integrity/files" /></> }
			{ tab === 'history' && <History /> }
			{ tab === 'settings' && <Options /> }
		</Page>
	);
}

export default {
	id: 'integrity', group: 'protection', order: 20, label: __( 'File integrity', 'alastor' ), icon: 'integrity', component: IntegrityScreen,
	keywords: 'checksums hashes changed files baseline core modified missing htaccess wp-config watch',
	pages: [ { to: '/integrity/files', label: __( 'Changed files', 'alastor' ) }, { to: '/integrity/history', label: __( 'File change history', 'alastor' ) } ],
};
