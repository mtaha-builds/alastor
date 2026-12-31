/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Checkbox, DataTable, Dialog, Field, Hash, JobProgress, KeyValue, Load, Notice, Path, Section, Tabs, Tag, Textarea, Time, api, fmt, toast, useApi, useJob } from '../../kit';
import { refresh } from './parts';

const TITLES = () => ( { before: __( 'Before the clean-up', 'alastor' ), after: __( 'After the clean-up', 'alastor' ) } );
const REASONS = () => ( { link: __( 'link to another folder, not followed', 'alastor' ), unreadable: __( 'not readable', 'alastor' ), gone: __( 'deleted while the record was made', 'alastor' ), excluded: __( 'left out by a setting', 'alastor' ), too_deep: __( 'folders nested too deeply', 'alastor' ), special: __( 'not a normal file', 'alastor' ) } );

function Making( { id } ) {
	const run = useJob( id, { onFinish: refresh } );
	return <JobProgress run={ run } unit={ __( 'files', 'alastor' ) } />;
}

function Start( { kind, info, open, onClose, change } ) {
	const [ backup, setBackup ] = useState( false );
	const start = async () => {
		if ( await change.run( 'record', 'records', { kind, backup: kind === 'before' && backup }, __( 'The record is being made', 'alastor' ) ) ) {
			onClose();
		}
	};
	return (
		<Dialog open={ open } onClose={ onClose } title={ kind === 'before' ? __( 'Make the record before the clean-up', 'alastor' ) : __( 'Make the record after the clean-up', 'alastor' ) } onSubmit={ start } locked={ change.busy === 'record' } footer={
			<>
				<Button onClick={ onClose }>{ __( 'Cancel', 'alastor' ) }</Button>
				<Button type="submit" variant="primary" busy={ change.busy === 'record' }>{ __( 'Make record', 'alastor' ) }</Button>
			</>
		}>
			<div className="al-stack">
				<ul className="al-bullets">
					<li>{ __( 'Path, size, date and SHA-256 of every file', 'alastor' ) }</li>
					<li>{ __( 'Accounts with rights, plugins, themes, scheduled tasks and the settings that attackers like to change', 'alastor' ) }</li>
					<li>{ __( 'The range of the activity log', 'alastor' ) }</li>
				</ul>
				<p className="al-dim">{ __( 'No file contents and no passwords are stored. Nothing on the site changes.', 'alastor' ) }</p>
				{ kind === 'before' && info.backup && <Checkbox checked={ backup } onChange={ setBackup } label={ __( 'Make a backup first', 'alastor' ) } help={ __( 'It holds the site as it is now, harmful code included. Do not restore it later without cleaning.', 'alastor' ) } /> }
				{ kind === 'after' && <p className="al-dim">{ __( 'Make it when the clean-up is finished. A new record replaces an earlier one from after the clean-up.', 'alastor' ) }</p> }
			</div>
		</Dialog>
	);
}

function Record( { kind, t, info, change, closed } ) {
	const [ asking, setAsking ] = useState( false );
	const [ seal, setSeal ] = useState( null );
	const [ busy, setBusy ] = useState( false );
	const r = t.records.find( ( x ) => x.kind === kind && x.state !== 'failed' ) || t.records.find( ( x ) => x.kind === kind );
	const verify = async () => {
		setBusy( true );
		try {
			setSeal( await api.post( `/desk/records/${ r.id }/verify`, {}, { timeout: 120000 } ) );
		} catch ( e ) {
			toast.error( e );
		}
		setBusy( false );
	};
	const ready = r?.state === 'ready';
	const making = r?.state === 'making';
	const s = r?.summary || {};
	const names = REASONS();
	const can = ! closed && ! making && ( kind === 'after' ? t.records.some( ( x ) => x.kind === 'before' && x.state === 'ready' ) : ! ready );
	return (
		<Section title={ TITLES()[ kind ] } actions={ can && <Button variant={ ready ? 'default' : 'primary' } onClick={ () => setAsking( true ) }>{ ready ? __( 'Make it again', 'alastor' ) : __( 'Make record', 'alastor' ) }</Button> }>
			{ ! r && <p className="al-dim">{ kind === 'before' ? __( 'Not made yet. Make it before you change anything.', 'alastor' ) : __( 'Not made yet.', 'alastor' ) }</p> }
			{ making && <Making id={ r.job_id } /> }
			{ r?.state === 'failed' && <Notice tone="warning">{ __( 'The last record was stopped or failed, so its parts were deleted.', 'alastor' ) }</Notice> }
			{ ready && (
				<div className="al-stack">
					<KeyValue items={ [
						{ label: __( 'Made', 'alastor' ), value: `${ fmt.datetime( r.finished_at ) }, ${ r.by }` },
						{ label: __( 'Files', 'alastor' ), value: sprintf( /* translators: 1: number, 2: size */ __( '%1$s with hash, %2$s', 'alastor' ), fmt.number( s.hashed ), fmt.bytes( s.bytes ) ) + ( s.not_hashed ? '; ' + sprintf( /* translators: %s: number */ __( '%s only by size and date', 'alastor' ), fmt.number( s.not_hashed ) ) : '' ) },
						{ label: __( 'Activity log', 'alastor' ), value: s.log?.count ? sprintf( /* translators: 1: number, 2: date, 3: date */ __( '%1$s entries, %2$s to %3$s', 'alastor' ), fmt.number( s.log.count ), fmt.datetime( s.log.first_at ), fmt.datetime( s.log.last_at ) ) : __( 'Empty', 'alastor' ) },
						kind === 'before' && { label: __( 'Backup', 'alastor' ), value: s.backup?.text || ( s.backup_seen?.at ? s.backup_seen.text : __( 'None that ALASTOR knows of', 'alastor' ) ) },
						{ label: __( 'Fingerprint', 'alastor' ), value: <Hash value={ r.fingerprint } length={ 24 } /> },
					].filter( Boolean ) } />
					{ s.skipped?.length > 0 && <details><summary>{ sprintf( /* translators: %d: number */ _n( '%d place was left out', '%d places were left out', s.skipped.length, 'alastor' ), s.skipped.length ) }</summary><ul className="al-bullets al-dim">{ s.skipped.map( ( x ) => <li key={ x.path }><span className="al-mono">{ x.path }</span>: { names[ x.reason ] || x.reason }</li> ) }</ul></details> }
					<div className="al-row">
						<Button size="sm" busy={ busy } onClick={ verify }>{ __( 'Check the seal', 'alastor' ) }</Button>
						<Button size="sm" icon="download" onClick={ () => api.download( `/desk/records/${ r.id }/file`, {}, `alastor-record-${ r.id }.json` ).catch( toast.error ) }>{ __( 'Save as file', 'alastor' ) }</Button>
						<span role="status">{ seal && <Tag plain tone={ seal.ok ? 'ok' : 'critical' } shape={ seal.ok ? 'ok' : 'critical' }>{ seal.ok ? __( 'Unchanged since it was sealed', 'alastor' ) : __( 'Changed after it was sealed', 'alastor' ) }</Tag> }</span>
					</div>
				</div>
			) }
			<Start kind={ kind } info={ info } open={ asking } onClose={ () => setAsking( false ) } change={ change } />
		</Section>
	);
}

function Files( { id, counts } ) {
	const [ kind, setKind ] = useState( counts.added ? 'added' : counts.changed ? 'changed' : 'removed' );
	const titles = { added: __( 'New', 'alastor' ), changed: __( 'Changed', 'alastor' ), removed: __( 'Gone', 'alastor' ) };
	return (
		<Section title={ __( 'Files', 'alastor' ) } level={ 3 }>
			<div className="al-stack">
				<Tabs label={ __( 'Files', 'alastor' ) } value={ kind } onChange={ setKind } items={ Object.keys( titles ).map( ( k ) => ( { id: k, label: titles[ k ], count: counts[ k ] } ) ) } />
				<DataTable key={ kind } dense label={ titles[ kind ] } path={ `/desk/tickets/${ id }/compare/files` } params={ { kind } } empty={ <p className="al-dim">{ __( 'None.', 'alastor' ) }</p> } columns={ [
					{ id: 'path', label: __( 'File', 'alastor' ), render: ( f ) => <Path value={ f.path } short /> },
					{ id: 'size', label: __( 'Size', 'alastor' ), width: 170, priority: 2, render: ( f ) => ( f.was_size !== null && f.was_size !== f.size ? sprintf( /* translators: 1: size before, 2: size now */ __( '%1$s, now %2$s', 'alastor' ), fmt.bytes( f.was_size ), fmt.bytes( f.size ) ) : fmt.bytes( f.size ) ) },
					{ id: 'mtime', label: __( 'File date', 'alastor' ), width: 150, priority: 3, render: ( f ) => <Time value={ f.mtime } /> },
					{ id: 'sure', label: __( 'Compared by', 'alastor' ), width: 130, priority: 4, render: ( f ) => ( f.sure ? 'SHA-256' : __( 'size and date', 'alastor' ) ) },
				] } />
			</div>
		</Section>
	);
}

const Side = ( { title, rows } ) => rows.length > 0 && <div><h4>{ title }</h4><ul className="al-desk-diff">{ rows.map( ( r, n ) => <li key={ n }><strong>{ r.name }</strong>{ r.detail && <span className="al-dim">{ r.detail }</span> }{ r.fields?.map( ( f ) => <span key={ f.label } className="al-dim">{ f.secret ? sprintf( /* translators: %s: field, for example "Password" */ __( '%s: changed', 'alastor' ), f.label ) : sprintf( /* translators: 1: field, 2: old value, 3: new value */ __( '%1$s: %2$s, now %3$s', 'alastor' ), f.label, f.from || __( 'empty', 'alastor' ), f.to || __( 'empty', 'alastor' ) ) }</span> ) }</li> ) }</ul></div>;

function Difference( { id } ) {
	const state = useApi( `/desk/tickets/${ id }/compare` );
	return (
		<Section title={ __( 'What changed between the two records', 'alastor' ) } description={ __( 'Changes by your clean-up are here too. Look for the ones that you cannot explain.', 'alastor' ) }>
			<Load state={ state }>{ ( d ) => {
				const same = d.parts.filter( ( p ) => ! p.added.length && ! p.removed.length && ! p.changed.length );
				return (
					<div className="al-stack al-stack--loose">
						<Files id={ id } counts={ d.files } />
						{ d.parts.filter( ( p ) => ! same.includes( p ) ).map( ( p ) => (
							<Section key={ p.id } title={ p.title } level={ 3 }><div className="al-stack"><Side title={ __( 'New', 'alastor' ) } rows={ p.added } /><Side title={ __( 'Changed', 'alastor' ) } rows={ p.changed } /><Side title={ __( 'Gone', 'alastor' ) } rows={ p.removed } /></div></Section>
						) ) }
						{ same.length > 0 && <p>{ sprintf( /* translators: %s: list */ __( 'No difference in: %s.', 'alastor' ), same.map( ( p ) => p.title ).join( ', ' ) ) }</p> }
						<Notice tone={ d.log.same === false ? 'warning' : 'info' }>{ d.log.text }</Notice>
					</div>
				);
			} }</Load>
		</Section>
	);
}

/** Shown on every tab while repairs wait for the record. */
export function Hold( { t, change, onRecord } ) {
	const [ why, setWhy ] = useState( '' );
	const [ asking, setAsking ] = useState( false );
	if ( ! t.hold.on ) {
		return null;
	}
	const waive = async () => {
		if ( await change.run( 'waive', 'waive', { why }, __( 'Repairs are free', 'alastor' ) ) ) {
			setAsking( false );
		}
	};
	return (
		<>
			<Notice tone="warning" title={ __( 'Repairs in ALASTOR wait for the record', 'alastor' ) } actions={
				<>
					{ t.hold.record !== 'making' && <Button size="sm" onClick={ onRecord }>{ __( 'Go to the record', 'alastor' ) }</Button> }
					<Button size="sm" variant="quiet" onClick={ () => setAsking( true ) }>{ __( 'Repair without a record', 'alastor' ) }</Button>
				</>
			}>{ t.hold.record === 'making' ? __( 'It is being made now. Signing people out and locking the site work already.', 'alastor' ) : __( 'A repair removes traces that show what happened. Signing people out and locking the site work already.', 'alastor' ) }</Notice>
			<Dialog open={ asking } onClose={ () => setAsking( false ) } size="sm" title={ __( 'Repair without a record?', 'alastor' ) } onSubmit={ waive } locked={ change.busy === 'waive' } footer={
				<>
					<Button onClick={ () => setAsking( false ) }>{ __( 'Cancel', 'alastor' ) }</Button>
					<Button type="submit" variant="danger" disabled={ ! why.trim() } busy={ change.busy === 'waive' }>{ __( 'Repair without a record', 'alastor' ) }</Button>
				</>
			}>
				<div className="al-stack"><p>{ __( 'You cannot compare the state before and after later, and every statement will say so.', 'alastor' ) }</p><Field label={ __( 'Reason', 'alastor' ) } required><Textarea rows={ 2 } value={ why } onChange={ setWhy } maxLength={ 500 } data-autofocus /></Field></div>
			</Dialog>
		</>
	);
}

export default function Records( props ) {
	const { t } = props;
	const both = [ 'before', 'after' ].every( ( k ) => t.records.some( ( r ) => r.kind === k && r.state === 'ready' ) );
	return (
		<div className="al-stack al-stack--loose">
			<div className="al-columns al-desk-pair"><Record kind="before" { ...props } /><Record kind="after" { ...props } /></div>
			{ both && <Difference key={ t.records.map( ( r ) => r.id ).join() } id={ t.id } /> }
		</div>
	);
}
