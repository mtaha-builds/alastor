/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import {
	Button, Cell, Checkbox, DataTable, Dialog, Empty, Facts, Field, Input, JobProgress, ListInput, Load, Notice, Page, Radios, Section, Skeleton, Tag, Time,
	api, errorText, fmt, invalidate, toast, useAction, useApi, useJob, useRoute,
} from '../../kit';
import { JobText, TABS, Verified, Where, kindLabel, whatLabel } from './common';
import { CleanState, SchedulePlan, lookInside } from './last';

export function BackupList() {
	const state = useApi( '/backup' );
	const [ making, setMaking ] = useState( false );
	const [ finding, setFinding ] = useState( false );
	return (
		<Page
			title={ __( 'Backups', 'alastor' ) }
			intro={ __( 'Copies of the database and the files, read back and compared after they are made. Restore everything, or only the tables, folders and files you choose.', 'alastor' ) }
			actions={ <Button variant="primary" icon="backups" onClick={ () => setMaking( true ) }>{ __( 'Back up now', 'alastor' ) }</Button> }
			tabs={ TABS( 'list' ) }
		>
			<Load state={ state }>
				{ ( data ) => <Overview data={ data } onFind={ () => setFinding( true ) } onMake={ () => setMaking( true ) } /> }
			</Load>
			{ making && <CreateDialog onClose={ () => setMaking( false ) } /> }
			{ finding && <FindDialog onClose={ () => setFinding( false ) } /> }
		</Page>
	);
}

/** The last whole backup in which nothing harmful was found, or what is needed to know one. */
function lastClean( items ) {
	const whole = items.filter( ( b ) => b.whole );
	const good = whole.find( ( b ) => b.clean?.level === 'clean' );
	const check = whole.find( ( b ) => b.clean?.level === 'unknown' && ! b.clean.settled && ! b.verify_error );
	if ( ! whole.length ) {
		return null;
	}
	return {
		id: 'clean', value: good ? __( 'Ready', 'alastor' ) : __( 'Unknown', 'alastor' ), tone: good ? 'ok' : 'medium',
		title: good ? sprintf( /* translators: %s: such as "2 days ago" */ __( 'Last clean backup: %s', 'alastor' ), fmt.relative( good.created_at ) ) : __( 'Last clean backup', 'alastor' ),
		text: good ? good.clean.text : check?.checking ? __( 'The newest backup is being checked for harmful code.', 'alastor' ) : check ? __( 'The newest backup was not checked for harmful code.', 'alastor' ) : __( 'No backup of the whole site is known to be clean. Open one to see why.', 'alastor' ),
		action: good ? <Button size="sm" icon="undo" href="/backups/back">{ __( 'Go back to the last clean backup', 'alastor' ) }</Button> : check && ! check.checking && <Button size="sm" icon="scan" onClick={ () => lookInside( check ) }>{ __( 'Check it now', 'alastor' ) }</Button>,
	};
}

const BackupFacts = ( { s, newest, items } ) => (
	<Facts
		lead={ newest ? sprintf( /* translators: 1: such as "21 minutes ago", 2: such as "Database and files" */ __( 'The newest verified backup is from %1$s (%2$s).', 'alastor' ), fmt.relative( newest.created_at ), whatLabel( newest.what ) ) : __( 'There is no verified backup, so there is nothing to go back to yet.', 'alastor' ) }
		more={ [ sprintf( /* translators: %s: size */ __( '%s used on this server.', 'alastor' ), fmt.bytes( s.used ) ), s.free === null ? __( 'The server does not report its free space.', 'alastor' ) : sprintf( /* translators: %s: size */ __( '%s free on the disk.', 'alastor' ), fmt.bytes( s.free ) ), s.next_run && sprintf( /* translators: %s: date and time */ __( 'Next scheduled backup: %s.', 'alastor' ), fmt.datetime( s.next_run ) ), s.destination !== 'none' && sprintf( /* translators: %s: kind of storage, such as S3 */ __( 'Copies go to your storage (%s).', 'alastor' ), s.destination.toUpperCase() ) ].filter( Boolean ).join( ' ' ) }
		rows={ s.blocked ? [] : [
			lastClean( items ),
			s.destination === 'none' && { id: 'place', value: __( 'None', 'alastor' ), tone: 'medium', title: __( 'No second place', 'alastor' ), text: __( 'If this server is lost, its backups are lost too.', 'alastor' ), action: <Button size="sm" href="/backups/settings">{ __( 'Add a place', 'alastor' ) }</Button> },
		].filter( Boolean ) }
	/>
);

function Overview( { data, onFind, onMake } ) {
	const { go } = useRoute();
	const s = data.status;
	const ready = data.items.filter( ( b ) => b.state === 'ready' );
	const newest = ready.find( ( b ) => b.verified_at );
	const looking = ready.find( ( b ) => b.checking )?.checking;
	return (
		<>
			<CurrentJob id={ data.job?.id } />
			{ looking > 0 && looking !== data.job?.id && <CurrentJob id={ looking } onlyOpen /> }
			{ s.blocked ? <Notice tone="info" title={ __( 'Backups are left to your host', 'alastor' ) }>{ s.blocked }</Notice>
				: s.must_encrypt && ! s.encrypt && <Notice tone="warning" title={ __( 'Backups need encryption here', 'alastor' ) } actions={ <Button size="sm" href="/backups/settings">{ __( 'Open the backup settings', 'alastor' ) }</Button> }>{ __( 'The backup folder lies in the web folder, and this server does not protect it.', 'alastor' ) }</Notice> }
			<BackupFacts s={ s } newest={ newest } items={ data.items } />
			{ ! s.blocked && s.schedule === 'off' && <SchedulePlan /> }
			<Section title={ __( 'All backups', 'alastor' ) } actions={ <Button size="sm" icon="search" onClick={ onFind }>{ __( 'Look for backups', 'alastor' ) }</Button> }>
				<DataTable
					label={ __( 'Backups', 'alastor' ) }
					rows={ data.items }
					sort={ { by: 'created_at', dir: 'desc' } }
					rowLabel={ ( b ) => fmt.datetime( b.created_at ) }
					onRow={ ( b ) => go( `/backups/${ b.id }` ) }
					empty={ <Empty art="copies" title={ __( 'No backups yet', 'alastor' ) } action={ <Button variant="primary" onClick={ onMake }>{ __( 'Back up now', 'alastor' ) }</Button> }>{ __( 'Make one before you change or clean anything on this site.', 'alastor' ) }</Empty> }
					columns={ [
						{ id: 'created_at', label: __( 'Made', 'alastor' ), sortable: true, lines: 2, render: ( b ) => <Cell title={ <><Time value={ b.created_at } exact />{ b.pinned && <> <Tag>{ __( 'Kept', 'alastor' ) }</Tag></> }</> } detail={ b.note || kindLabel( b.kind ) } /> },
						{ id: 'state', label: __( 'State', 'alastor' ), width: 140, render: ( b ) => <Verified backup={ b } /> },
						{ id: 'clean', label: __( 'Harmful code', 'alastor' ), priority: 2, render: ( b ) => ( b.clean ? <Cell title={ <CleanState backup={ b } /> } detail={ ! b.checking && b.clean.level !== 'unknown' && b.clean.at ? <Time value={ b.clean.at } prefix={ __( 'Checked', 'alastor' ) } /> : null } /> : null ) },
						{ id: 'what', label: __( 'Content', 'alastor' ), priority: 3, render: ( b ) => <Cell title={ whatLabel( b.what ) } detail={ contents( b ) } /> },
						{ id: 'size', label: __( 'Size', 'alastor' ), sortable: true, align: 'end', nowrap: true, priority: 2, render: ( b ) => fmt.bytes( b.size ) },
						{ id: 'where', label: __( 'Where', 'alastor' ), priority: 4, render: ( b ) => <Where backup={ b } /> },
					] }
				/>
			</Section>
		</>
	);
}

const contents = ( b ) =>
	[
		/* translators: %s: number of tables */
		b.tables > 0 && sprintf( _n( '%s table', '%s tables', b.tables, 'alastor' ), fmt.number( b.tables ) ),
		/* translators: %s: number of files */
		b.files > 0 && sprintf( _n( '%s file', '%s files', b.files, 'alastor' ), fmt.number( b.files ) ),
	].filter( Boolean ).join( ', ' );

/** Whatever backup work is going on or ended last. */
export function CurrentJob( { id, onlyOpen } ) {
	const run = useJob( id, { onFinish: () => invalidate( '/backup', '/overview' ) } );
	const old = run.job && ! run.open && Date.now() / 1000 - run.job.finished_at > 600;
	return ! run.job || old || ( onlyOpen && ! run.open ) ? null : <JobProgress run={ run }>{ ( job ) => <JobText job={ job } /> }</JobProgress>;
}

function CreateDialog( { onClose } ) {
	const [ what, setWhat ] = useState( 'both' );
	const [ note, setNote ] = useState( '' );
	const [ part, setPart ] = useState( false );
	const [ paths, setPaths ] = useState( [] );
	const [ tables, setTables ] = useState( [] );
	const known = useApi( part && what !== 'files' ? '/backup/tables' : '' );
	const save = useAction( () => api.post( '/backup/create', { what, note, paths: part && what !== 'db' ? paths : [], tables: part && what !== 'files' ? tables : [] } ) );
	const submit = () => save.run().then( () => {
		invalidate( '/backup' );
		onClose();
	}, () => {} );
	return (
		<Dialog
			open size="md" title={ __( 'Back up now', 'alastor' ) } onClose={ onClose } onSubmit={ submit } locked={ save.busy }
			footer={ <><Button onClick={ onClose }>{ __( 'Cancel', 'alastor' ) }</Button><Button type="submit" variant="primary" busy={ save.busy }>{ __( 'Start backup', 'alastor' ) }</Button></> }
		>
			<div className="al-stack">
				{ save.error && <Notice tone="danger" live>{ errorText( save.error ) }</Notice> }
				<Field group label={ __( 'What to save', 'alastor' ) }>
					<Radios value={ what } onChange={ setWhat } options={ [
						{ value: 'both', label: whatLabel( 'both' ), help: __( 'Everything needed to bring the site back.', 'alastor' ) },
						{ value: 'db', label: whatLabel( 'db' ), help: __( 'Posts, pages, users, orders and settings.', 'alastor' ) },
						{ value: 'files', label: whatLabel( 'files' ), help: __( 'WordPress, plugins, themes and uploads.', 'alastor' ) },
					] } />
				</Field>
				<Field label={ __( 'Note', 'alastor' ) } optional><Input value={ note } onChange={ setNote } maxLength={ 250 } placeholder={ __( 'Before the new theme', 'alastor' ) } /></Field>
				<Checkbox checked={ part } onChange={ setPart } label={ __( 'Save only a part', 'alastor' ) } />
				{ part && what !== 'db' && (
					<Field group label={ __( 'Folders and files', 'alastor' ) } help={ __( 'Relative to the WordPress folder. Empty means all.', 'alastor' ) }>
						<ListInput mono value={ paths } onChange={ setPaths } placeholder="wp-content/uploads" />
					</Field>
				) }
				{ part && what !== 'files' && (
					<Field group label={ __( 'Tables', 'alastor' ) } help={ __( 'No choice means all.', 'alastor' ) }>
						<Load state={ known } skeleton={ <Skeleton lines={ 4 } /> }>
							{ ( d ) => <div className="al-backups-pick">{ d.items.map( ( t ) => <Checkbox key={ t.name } checked={ tables.includes( t.name ) } onChange={ ( on ) => setTables( on ? [ ...tables, t.name ] : tables.filter( ( n ) => n !== t.name ) ) } label={ <span className="al-mono">{ t.name }</span> } /> ) }</div> }
						</Load>
					</Field>
				) }
			</div>
		</Dialog>
	);
}

function FindDialog( { onClose } ) {
	const [ passphrase, setPassphrase ] = useState( '' );
	const [ result, setResult ] = useState( null );
	const look = useAction( () => api.post( '/backup/discover', { passphrase }, { timeout: 120000 } ) );
	const submit = () => look.run().then( ( out ) => {
		setResult( out );
		invalidate( '/backup' );
		if ( out.added ) {
			/* translators: %d: number of backups */
			toast.ok( sprintf( _n( '%d backup added to the list', '%d backups added to the list', out.added, 'alastor' ), out.added ) );
		}
	}, () => {} );
	return (
		<Dialog
			open size="md" title={ __( 'Look for backups', 'alastor' ) } onClose={ onClose } onSubmit={ submit } locked={ look.busy }
			description={ __( 'Finds ALASTOR backups that are in the backup folder or in your storage but not in this list, for example after you installed WordPress again.', 'alastor' ) }
			footer={ <><Button onClick={ onClose }>{ __( 'Close', 'alastor' ) }</Button><Button type="submit" variant="primary" busy={ look.busy }>{ __( 'Look', 'alastor' ) }</Button></> }
		>
			<div className="al-stack">
				{ look.error && <Notice tone="danger" live>{ errorText( look.error ) }</Notice> }
				{ result && (
					<Notice tone={ result.added ? 'ok' : 'info' } live title={ result.added ? /* translators: %d: number */ sprintf( __( 'Added: %d', 'alastor' ), result.added ) : __( 'No other backups were found', 'alastor' ) }>
						{ result.notes.length > 0 && <ul className="al-bullets">{ result.notes.map( ( n ) => <li key={ n }>{ n }</li> ) }</ul> }
					</Notice>
				) }
				<Field label={ __( 'Passphrase', 'alastor' ) } optional help={ __( 'Only for encrypted backups. Without it, the one from the settings is tried.', 'alastor' ) }>
					<Input type="password" value={ passphrase } onChange={ setPassphrase } autoComplete="off" />
				</Field>
			</div>
		</Dialog>
	);
}
