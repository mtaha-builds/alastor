/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import {
	Button, Checkbox, Code, ConfirmAction, Copy, DataTable, Dialog, Field, Hash, Icon, Input, KeyValue, Load, Notice, Page, Panel, Search, Section, Skeleton, Status, Switch, Tabs, Time,
	api, errorText, fmt, go, invalidate, toast, useAction, useApi,
} from '../../kit';
import { Verified, When, kindLabel, whatLabel } from './common';
import { CurrentJob } from './List';
import { CleanState } from './last';

export function BackupDetail( { id, tab } ) {
	const state = useApi( `/backup/${ id }` );
	const all = useApi( '/backup' );
	const b = state.data;
	return (
		<Page
			title={ b ? /* translators: %s: date and time */ sprintf( __( 'Backup of %s', 'alastor' ), fmt.datetime( b.created_at ) ) : __( 'Backup', 'alastor' ) }
			back={ { to: '/backups', label: __( 'Backups', 'alastor' ) } }
			intro={ b && ( b.note || kindLabel( b.kind ) ) }
			meta={ b && <Verified backup={ b } /> }
			tabs={ b?.state === 'ready' && b.openable ? <Tabs label={ __( 'Backup', 'alastor' ) } value={ tab } items={ [
				{ id: 'overview', label: __( 'Overview', 'alastor' ), to: `/backups/${ id }` },
				{ id: 'restore', label: __( 'Restore', 'alastor' ), to: `/backups/${ id }/restore` },
			] } /> : undefined }
		>
			<Load state={ state } skeleton={ <Skeleton lines={ 8 } /> }>
				{ ( d ) => (
					<>
						<CurrentJob id={ all.data?.job?.id } />
						{ d.checking > 0 && d.checking !== all.data?.job?.id && <CurrentJob id={ d.checking } onlyOpen /> }
						{ d.state === 'failed' && <Notice tone="danger" title={ __( 'This backup was not completed', 'alastor' ) }>{ d.verify_error }</Notice> }
						{ ! d.openable && <Unlock backup={ d } onDone={ state.reload } /> }
						{ tab === 'restore' && d.state === 'ready' && d.openable ? <Restore backup={ d } onAway={ () => begin( d, 'pull' ) } /> : <Overview backup={ d } folder={ all.data?.status } /> }
					</>
				) }
			</Load>
		</Page>
	);
}

const begin = ( b, job ) => api.post( `/backup/${ b.id }/start`, { job } ).then( () => invalidate( '/backup' ), toast.error );

function Unlock( { backup, onDone } ) {
	const [ passphrase, setPassphrase ] = useState( '' );
	const open = useAction( () => api.post( `/backup/${ backup.id }/unlock`, { passphrase }, { timeout: 90000 } ) );
	return (
		<Panel title={ __( 'This backup is encrypted', 'alastor' ) }>
			<form className="al-stack" onSubmit={ ( e ) => {
				e.preventDefault();
				open.run().then( onDone, () => {} );
			} }>
				<Field label={ __( 'Passphrase', 'alastor' ) } error={ open.error && errorText( open.error ) } help={ __( 'The one that was set when the backup was made.', 'alastor' ) }>
					<Input type="password" value={ passphrase } onChange={ setPassphrase } autoComplete="off" />
				</Field>
				<div><Button type="submit" variant="primary" icon="unlock" busy={ open.busy } disabled={ ! passphrase }>{ __( 'Open', 'alastor' ) }</Button></div>
			</form>
		</Panel>
	);
}

function Overview( { backup: b, folder } ) {
	const [ pin, setPin ] = useState( b.pinned );
	const ready = b.state === 'ready';
	const skipped = Object.entries( b.skipped || {} );
	const why = {
		link: __( 'links, not followed', 'alastor' ), excluded: __( 'left out by the settings', 'alastor' ), unreadable: __( 'not readable', 'alastor' ), too_big: __( 'over the size limit', 'alastor' ),
		gone: __( 'removed during the backup', 'alastor' ), changed: __( 'changed during the backup', 'alastor' ), too_deep: __( 'nested too deep', 'alastor' ), special: __( 'special files', 'alastor' ), outside: __( 'outside the site', 'alastor' ),
	};
	const download = ( file ) => api.post( `/backup/${ b.id }/link`, { file } ).then( ( out ) => window.location.assign( out.url ), toast.error );
	const togglePin = ( on ) => {
		setPin( on );
		api.post( `/backup/${ b.id }`, { pinned: on } ).then( () => invalidate( '/backup' ), ( e ) => {
			setPin( ! on );
			toast.error( e );
		} );
	};
	return (
		<>
			<Section title={ __( 'Checks', 'alastor' ) }>
				<div className="al-backups-checks">
					<Check
						title={ __( 'Files of the backup', 'alastor' ) } bad={ b.verify_error } at={ b.verified_at }
						good={ __( 'Read back and equal to their hashes', 'alastor' ) } none={ __( 'Not read back yet', 'alastor' ) }
						action={ ready && b.local && b.openable && <Button size="sm" onClick={ () => begin( b, 'verify' ) }>{ __( 'Verify again', 'alastor' ) }</Button> }
					/>
					{ b.clean && (
						<div className="al-backups-check">
							<div>
								<h3>{ __( 'Harmful code', 'alastor' ) }</h3>
								<p><CleanState backup={ b } /></p>
								<p className="al-dim">{ b.clean.text }</p>
								{ b.clean.reasons.length > 0 && <ul className="al-bullets al-backups-why">{ b.clean.reasons.map( ( t ) => <li key={ t }>{ t }</li> ) }</ul> }
							</div>
							{ b.clean.can && b.openable && ! b.checking && <div className="al-row"><Button size="sm" onClick={ () => begin( b, 'scan' ) }>{ b.clean.level === 'unknown' ? __( 'Check this backup', 'alastor' ) : __( 'Check again', 'alastor' ) }</Button></div> }
						</div>
					) }
					{ b.what !== 'files' && <Check
						title={ __( 'Test restore of the database', 'alastor' ) } bad={ b.test_error } at={ b.tested_at }
						good={ __( 'Loaded into temporary tables and compared row by row', 'alastor' ) } none={ __( 'Not tested. The test does not touch the tables in use.', 'alastor' ) }
						action={ ready && b.local && b.openable && <Button size="sm" onClick={ () => begin( b, 'test' ) }>{ __( 'Test now', 'alastor' ) }</Button> }
					/> }
					{ ( b.remote || b.remote_error || folder?.destination !== 'none' ) && <Check
						title={ __( 'Copy in your storage', 'alastor' ) } bad={ b.remote_error === 'waiting' ? '' : b.remote_error } at={ b.remote_ok_at }
						good={ __( 'Read back from the storage and equal', 'alastor' ) }
						none={ b.remote ? __( 'Sent, but not read back yet', 'alastor' ) : ( b.remote_error === 'waiting' ? __( 'Waiting to be sent', 'alastor' ) : __( 'Not sent', 'alastor' ) ) }
						action={ ready && ( b.remote
							? <><Button size="sm" onClick={ () => begin( b, 'check' ) }>{ __( 'Check copy', 'alastor' ) }</Button>{ ! b.local && <Button size="sm" icon="download" onClick={ () => begin( b, 'pull' ) }>{ __( 'Bring back to this server', 'alastor' ) }</Button> }</>
							: b.local && folder?.destination !== 'none' && <Button size="sm" icon="upload" onClick={ () => begin( b, 'push' ) }>{ __( 'Send now', 'alastor' ) }</Button> ) }
					/> }
				</div>
			</Section>
			<Section title={ __( 'Content', 'alastor' ) } actions={ ready && b.local && <Button icon="download" onClick={ () => download( 'all' ) }>{ __( 'Download all', 'alastor' ) }</Button> }>
				<KeyValue items={ [
					{ label: __( 'What', 'alastor' ), value: whatLabel( b.what ) },
					{ label: __( 'Only these parts', 'alastor' ), value: b.paths?.length ? <span className="al-mono">{ b.paths.join( ', ' ) }</span> : null },
					{ label: __( 'Files', 'alastor' ), value: b.what === 'db' ? null : fmt.number( b.files ) },
					{ label: __( 'Tables', 'alastor' ), value: b.what === 'files' ? null : /* translators: 1: number of tables, 2: number of rows */ sprintf( __( '%1$s with %2$s rows', 'alastor' ), fmt.number( b.tables ), fmt.number( b.rows ) ), help: b.consistent === false ? __( 'Saved over several moments. A change made meanwhile can be in one table and missing in another.', 'alastor' ) : undefined },
					{ label: __( 'Not in the backup', 'alastor' ), value: skipped.length ? skipped.map( ( [ k, n ] ) => `${ fmt.number( n ) } ${ why[ k ] || k }` ).join( ', ' ) : null },
					{ label: __( 'Size', 'alastor' ), value: fmt.bytes( b.size ) },
					{ label: __( 'Encrypted', 'alastor' ), value: b.encrypted ? __( 'Yes', 'alastor' ) : __( 'No', 'alastor' ) },
					{ label: __( 'Site', 'alastor' ), value: b.site },
					{ label: __( 'WordPress', 'alastor' ), value: b.wp },
					{ label: __( 'Made', 'alastor' ), value: <><Time value={ b.created_at } exact />{ b.created_by ? `, ${ b.created_by }` : '' }</> },
					{ label: __( 'Folder', 'alastor' ), value: b.folder ? <span className="al-mono al-backups-folder">{ b.folder } <Copy value={ b.folder } /></span> : null },
				] } />
				{ b.parts.length > 0 && b.local && <div className="al-backups-parts">
					<DataTable
						dense label={ __( 'Archive files', 'alastor' ) } rows={ b.parts } rowKey="file"
						columns={ [
							{ id: 'file', label: __( 'Archive file', 'alastor' ), mono: true, render: ( p ) => p.file },
							{ id: 'size', label: __( 'Size', 'alastor' ), align: 'end', nowrap: true, render: ( p ) => fmt.bytes( p.size ) },
							{ id: 'sha256', label: 'SHA-256', priority: 3, render: ( p ) => <Hash value={ p.sha256 } /> },
							{ id: 'get', label: __( 'Download', 'alastor' ), hideLabel: true, width: 60, align: 'end', render: ( p ) => <Button size="sm" variant="quiet" icon="download" label={ /* translators: %s: file name */ sprintf( __( 'Download %s', 'alastor' ), p.file ) } onClick={ () => download( p.file ) } /> },
						] }
					/>
					<p className="al-dim">{ b.encrypted ? __( 'Download links work for ten minutes and only for you. Encrypted files open only with ALASTOR and the passphrase.', 'alastor' ) : __( 'Download links work for ten minutes and only for you. The files are ordinary .tar.gz and .sql.gz archives, so you can open them without ALASTOR.', 'alastor' ) }</p>
				</div> }
			</Section>
			<Section title={ __( 'Keep or delete', 'alastor' ) }>
				<div className="al-stack">
					<Switch checked={ pin } onChange={ togglePin } label={ __( 'Keep this backup', 'alastor' ) } help={ __( 'It is then never deleted by the rules in the settings.', 'alastor' ) } />
					<div className="al-row">
						<ConfirmAction path={ `/backup/${ b.id }/delete` } label={ __( 'Delete backup', 'alastor' ) } title={ __( 'Delete this backup?', 'alastor' ) } icon="trash" danger onDone={ () => {
							invalidate( '/backup' );
							go( '/backups' );
						} } />
						{ b.remote && <ConfirmAction path={ `/backup/${ b.id }/delete` } args={ { entry_only: true } } label={ __( 'Delete here only', 'alastor' ) } title={ __( 'Delete this backup on this server?', 'alastor' ) } danger onDone={ () => {
							invalidate( '/backup' );
							go( '/backups' );
						} } /> }
					</div>
				</div>
			</Section>
		</>
	);
}

function Check( { title, bad, at, good, none, action } ) {
	return (
		<div className="al-backups-check">
			<div>
				<h3>{ title }</h3>
				<p>{ bad ? <Status value="failed">{ bad }</Status> : at ? <Status value="ok">{ good }</Status> : <Status value="unknown">{ none }</Status> }</p>
				{ at && ! bad && <p className="al-dim"><When value={ at } /></p> }
			</div>
			{ action && <div className="al-row">{ action }</div> }
		</div>
	);
}

/* ---------- Restore ---------- */

function Restore( { backup: b, onAway } ) {
	const hasDb = b.what !== 'files';
	const hasFiles = b.what !== 'db';
	const [ allTables, setAllTables ] = useState( false );
	const [ allFiles, setAllFiles ] = useState( false );
	const [ tables, setTables ] = useState( [] );
	const [ paths, setPaths ] = useState( [] );
	const [ config, setConfig ] = useState( false );
	if ( ! b.local ) {
		return (
			<Notice tone="info" title={ __( 'The files of this backup are only in your storage', 'alastor' ) } actions={ <Button icon="download" onClick={ onAway }>{ __( 'Bring back to this server', 'alastor' ) }</Button> }>
				{ __( 'Bring it back first. Then you can look into it and choose what to restore.', 'alastor' ) }
			</Notice>
		);
	}
	const db = allTables || tables.length > 0;
	const files = allFiles || paths.length > 0;
	const what = db && files ? 'both' : db ? 'db' : 'files';
	const chosen = [
		allTables ? __( 'all tables', 'alastor' ) : tables.length > 0 && /* translators: %d: number */ sprintf( _n( '%d table', '%d tables', tables.length, 'alastor' ), tables.length ),
		allFiles ? __( 'all files', 'alastor' ) : paths.length > 0 && /* translators: %d: number */ sprintf( _n( '%d folder or file', '%d folders and files', paths.length, 'alastor' ), paths.length ),
	].filter( Boolean );
	return (
		<>
			<Notice tone="info" title={ __( 'How a restore works', 'alastor' ) }>
				{ __( 'ALASTOR checks the backup, saves what will be replaced, loads the tables next to the ones in use and compares them, and only then replaces anything. If a step fails after that, everything is put back.', 'alastor' ) }
			</Notice>
			{ hasDb && <PickTables backup={ b } all={ allTables } setAll={ setAllTables } chosen={ tables } set={ setTables } /> }
			{ hasFiles && <PickFiles backup={ b } all={ allFiles } setAll={ setAllFiles } chosen={ paths } set={ setPaths } config={ config } setConfig={ setConfig } /> }
			<div className="al-backups-bar">
				<p>{ chosen.length ? /* translators: %s: list, for example "all tables, 2 files" */ sprintf( __( 'Chosen: %s', 'alastor' ), chosen.join( ', ' ) ) : __( 'Choose tables, folders or files.', 'alastor' ) }</p>
				<ConfirmAction
					path={ `/backup/${ b.id }/restore` } args={ { what, all_tables: allTables, all_files: allFiles, tables: allTables ? [] : tables, paths: allFiles ? [] : paths, config } }
					label={ __( 'Preview restore', 'alastor' ) } title={ __( 'Restore this?', 'alastor' ) } confirmLabel={ __( 'Restore', 'alastor' ) } variant="primary" icon="undo" danger disabled={ ! chosen.length }
					done={ __( 'The restore has started', 'alastor' ) } onDone={ () => {
						invalidate( '/backup' );
						window.scrollTo( { top: 0 } );
					} }
				/>
			</div>
		</>
	);
}

function PickTables( { backup, all, setAll, chosen, set } ) {
	const s = useApi( `/backup/${ backup.id }/tables` );
	return (
		<Section title={ __( 'Database', 'alastor' ) }>
			<div className="al-stack">
				<Checkbox checked={ all } onChange={ setAll } label={ __( 'All tables', 'alastor' ) } help={ __( 'The records of ALASTOR itself, such as the activity log, stay as they are now.', 'alastor' ) } />
				{ ! all && (
					<Load state={ s } skeleton={ <Skeleton lines={ 5 } /> }>
						{ ( d ) => (
							<div className="al-backups-pick">
								{ d.items.filter( ( t ) => ! t.own ).map( ( t ) => (
									<Checkbox key={ t.name } checked={ chosen.includes( t.name ) } onChange={ ( on ) => set( on ? [ ...chosen, t.name ] : chosen.filter( ( n ) => n !== t.name ) ) }
										label={ <span className="al-mono">{ t.name }</span> } help={ sprintf( /* translators: %s: number of rows */ _n( '%s row', '%s rows', t.rows, 'alastor' ), fmt.number( t.rows ) ) } />
								) ) }
							</div>
						) }
					</Load>
				) }
			</div>
		</Section>
	);
}

function PickFiles( { backup, all, setAll, chosen, set, config, setConfig } ) {
	const [ path, setPath ] = useState( '' );
	const [ search, setSearch ] = useState( '' );
	const [ open, setOpen ] = useState( null );
	const s = useApi( all ? '' : `/backup/${ backup.id }/entries`, { params: { path, search } } );
	const under = ( p ) => chosen.some( ( c ) => p !== c && p.startsWith( `${ c }/` ) );
	const toggle = ( p, on ) => set( on ? [ ...chosen.filter( ( c ) => ! c.startsWith( `${ p }/` ) ), p ] : chosen.filter( ( c ) => c !== p ) );
	const steps = path ? path.split( '/' ) : [];
	const rows = s.data && [ ...s.data.dirs.map( ( d ) => ( { ...d, dir: true } ) ), ...s.data.files ];
	return (
		<Section title={ __( 'Files', 'alastor' ) }>
			<div className="al-stack">
				<Checkbox checked={ all } onChange={ setAll } label={ __( 'All files', 'alastor' ) } help={ __( 'Only files that differ are written. The folder of ALASTOR itself is left out.', 'alastor' ) } />
				{ ( all || chosen.includes( 'wp-config.php' ) ) && <Checkbox checked={ config } onChange={ setConfig } label={ __( 'Also replace wp-config.php', 'alastor' ) } help={ __( 'It holds the database login and the keys of the site. Wrong values take the site offline.', 'alastor' ) } /> }
				{ ! all && (
					<div className="al-backups-files">
						<Search value={ search } onChange={ setSearch } placeholder={ __( 'Search all files of the backup', 'alastor' ) } />
						{ ! search && (
							<nav className="al-backups-crumbs" aria-label={ __( 'Folder', 'alastor' ) }>
								<Button variant="link" size="sm" onClick={ () => setPath( '' ) }>{ __( 'WordPress folder', 'alastor' ) }</Button>
								{ steps.map( ( name, i ) => <span key={ i }><span className="al-dim">/</span><Button variant="link" size="sm" onClick={ () => setPath( steps.slice( 0, i + 1 ).join( '/' ) ) }>{ name }</Button></span> ) }
							</nav>
						) }
						{ chosen.length > 0 && (
							<ul className="al-backups-chosen" aria-label={ __( 'Chosen folders and files', 'alastor' ) }>
								{ chosen.map( ( c ) => <li key={ c }><span className="al-mono">{ c }</span><Button size="sm" variant="quiet" icon="close" label={ /* translators: %s: path */ sprintf( __( 'Remove %s', 'alastor' ), c ) } onClick={ () => toggle( c, false ) } /></li> ) }
							</ul>
						) }
						{ s.error ? <Notice tone="danger">{ errorText( s.error ) }</Notice> : (
							<DataTable
								key={ path + search } dense label={ __( 'Files in the backup', 'alastor' ) } rows={ rows } rowKey="path" perPage={ 50 } filtered={ !! search } onClearFilters={ () => setSearch( '' ) }
								rowLabel={ ( r ) => r.name } onRow={ ( r ) => ( r.dir ? setPath( r.path ) : setOpen( r.path ) ) }
								columns={ [
									{ id: 'pick', label: __( 'Choose', 'alastor' ), hideLabel: true, width: 40, render: ( r ) => <span onClick={ ( e ) => e.stopPropagation() } role="presentation"><Checkbox hideLabel checked={ chosen.includes( r.path ) || under( r.path ) } disabled={ under( r.path ) } onChange={ ( on ) => toggle( r.path, on ) } label={ r.path } /></span> },
									{ id: 'name', label: __( 'Name', 'alastor' ), render: ( r ) => <span className="al-backups-name"><Icon name={ r.dir ? 'folder' : 'file' } /><span className="al-mono">{ r.name }</span></span> },
									{ id: 'size', label: __( 'Size', 'alastor' ), align: 'end', nowrap: true, render: ( r ) => fmt.bytes( r.size ) },
									{ id: 'mtime', label: __( 'Changed', 'alastor' ), priority: 3, nowrap: true, render: ( r ) => ( r.dir ? /* translators: %s: number of files */ sprintf( _n( '%s file', '%s files', r.files, 'alastor' ), fmt.number( r.files ) ) : <Time value={ r.mtime } exact /> ) },
								] }
							/>
						) }
						{ s.data?.more && <p className="al-dim">{ __( 'Not all files are shown. Search for a name to find others.', 'alastor' ) }</p> }
					</div>
				) }
			</div>
			{ open && <FileDialog backup={ backup } path={ open } onClose={ () => setOpen( null ) } onChoose={ () => {
				if ( ! chosen.includes( open ) && ! under( open ) ) {
					toggle( open, true );
				}
				setOpen( null );
			} } /> }
		</Section>
	);
}

function FileDialog( { backup, path, onClose, onChoose } ) {
	const s = useApi( `/backup/${ backup.id }/file`, { params: { path } } );
	return (
		<Dialog open size="lg" title={ path.split( '/' ).pop() } description={ <span className="al-mono">{ path }</span> } onClose={ onClose }
			footer={ <><Button onClick={ onClose }>{ __( 'Close', 'alastor' ) }</Button><Button variant="primary" onClick={ onChoose }>{ __( 'Choose for restore', 'alastor' ) }</Button></> }>
			<Load state={ s } skeleton={ <Skeleton lines={ 8 } /> }>
				{ ( f ) => (
					<div className="al-stack">
						<KeyValue items={ [
							{ label: __( 'On the site now', 'alastor' ), value: f.same ? <Status value="ok">{ __( 'The same', 'alastor' ) }</Status> : f.exists ? <Status value="attention">{ __( 'Different', 'alastor' ) }</Status> : <Status value="attention">{ __( 'Missing', 'alastor' ) }</Status> },
							{ label: __( 'Size', 'alastor' ), value: fmt.bytes( f.size ) },
							{ label: __( 'Changed', 'alastor' ), value: <Time value={ f.mtime } exact /> },
							{ label: 'SHA-256', value: <Hash value={ f.sha256 } /> },
						] } />
						{ f.text === null ? <p className="al-dim">{ __( 'The content is not shown, because it is not text or too large.', 'alastor' ) }</p> : (
							<div className={ f.text_now !== null && ! f.same ? 'al-columns' : undefined }>
								<div><Code block label={ __( 'In the backup', 'alastor' ) } maxHeight={ 320 }>{ f.text }</Code></div>
								{ f.text_now !== null && ! f.same && <div><Code block label={ __( 'On the site now', 'alastor' ) } maxHeight={ 320 }>{ f.text_now }</Code></div> }
							</div>
						) }
						{ f.text !== null && <p className="al-dim">{ __( 'Passwords and keys are hidden here.', 'alastor' ) }</p> }
					</div>
				) }
			</Load>
		</Dialog>
	);
}
