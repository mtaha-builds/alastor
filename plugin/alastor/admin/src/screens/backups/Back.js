/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Checkbox, Empty, Fold, Folds, JobProgress, Load, Notice, Page, Section, Skeleton, api, fmt, go, invalidate, toError, toast, useApi, useJob } from '../../kit';
import { JobText } from './common';
import { CleanState, lookInside } from './last';

/** One page before the way back: what is replaced, what is lost, what is kept. Then the restore as from any backup. */
export function BackPage() {
	const state = useApi( '/backup/last' );
	return (
		<Page
			narrow title={ __( 'Go back to the last clean backup', 'alastor' ) } back={ { to: '/backups', label: __( 'Backups', 'alastor' ) } }
			intro={ __( 'The site gets the files and the database it had when this backup was made. Read this page first; nothing has changed yet.', 'alastor' ) }
		>
			<Load state={ state } skeleton={ <Skeleton lines={ 8 } /> }>{ ( d ) => <Way key={ d.clean?.id || 0 } d={ d } /> }</Load>
		</Page>
	);
}

function Way( { d } ) {
	const run = useJob( d.job?.id, { onFinish: () => invalidate( '/backup' ) } );
	if ( d.blocked ) {
		return <Notice title={ __( 'Backups are left to your host', 'alastor' ) }>{ d.blocked }</Notice>;
	}
	if ( run.open ) {
		return <JobProgress run={ run } />;
	}
	if ( ! d.clean && d.job && run.loading ) {
		return <Skeleton lines={ 3 } />; // A check is at work. Its progress comes in a moment.
	}
	if ( ! d.clean ) {
		return <NoneYet check={ d.check } job={ run.job } />;
	}
	const b = d.clean;
	if ( ! b.openable ) {
		return <Notice tone="warning" title={ __( 'This backup is encrypted', 'alastor' ) } actions={ <Button size="sm" href={ `/backups/${ b.id }` }>{ __( 'Enter the passphrase', 'alastor' ) }</Button> }>{ __( 'Its key is not known on this site. Enter the passphrase once, then come back here.', 'alastor' ) }</Notice>;
	}
	if ( ! b.local ) {
		return <Notice title={ __( 'The files of this backup are only in your storage', 'alastor' ) } actions={ <Button size="sm" icon="download" onClick={ () => api.post( `/backup/${ b.id }/start`, { job: 'pull' } ).then( () => invalidate( '/backup' ), toast.error ) }>{ __( 'Bring back to this server', 'alastor' ) }</Button> }>{ __( 'Bring it back first. Then this page shows what would change.', 'alastor' ) }</Notice>;
	}
	return <Confirm backup={ b } />;
}

/** The button that comes next for a backup: bring it back, open it, or what is given. */
function MakeReady( { b, then } ) {
	return ! b.openable ? <Button variant="primary" href={ `/backups/${ b.id }` }>{ __( 'Enter the passphrase', 'alastor' ) }</Button>
		: ! b.local ? <Button variant="primary" icon="download" onClick={ () => api.post( `/backup/${ b.id }/start`, { job: 'pull' } ).then( () => invalidate( '/backup' ), toast.error ) }>{ __( 'Bring back to this server', 'alastor' ) }</Button>
			: then;
}

function NoneYet( { check, job } ) {
	return (
		<>
			{ job && job.type === 'backup.scan' && <JobText job={ job } /> }
			<Empty
				title={ __( 'No backup is known to be clean', 'alastor' ) }
				action={ <div className="al-row">{ check && ! check.checking && <MakeReady b={ check } then={ <Button variant="primary" icon="scan" onClick={ () => lookInside( check ) }>{ __( 'Check this backup', 'alastor' ) }</Button> } /> }<Button href="/backups">{ __( 'See all backups', 'alastor' ) }</Button></div> }
			>
				{ check
					? sprintf( /* translators: %s: date and time */ __( 'ALASTOR does not know whether the backup of %s is clean. It can read what is in it and look for harmful code. The site stays as it is.', 'alastor' ), fmt.datetime( check.created_at ) ) + ' ' + check.clean.reasons.join( ' ' )
					: __( 'Open a backup to see what speaks against it. You can clean up the findings one by one, or choose single files from a backup.', 'alastor' ) }
			</Empty>
		</>
	);
}

const ARGS = { what: 'both', all_tables: true, all_files: true, config: false, scan: true };

function Confirm( { backup: b } ) {
	const path = `/backup/${ b.id }/restore`;
	const [ s, setS ] = useState( {} );
	const [ sure, setSure ] = useState( false );
	const [ busy, setBusy ] = useState( false );
	const box = useRef( null );
	const load = () => {
		setS( {} );
		api.preview( path, ARGS ).then( setS, ( e ) => setS( { error: toError( e ) } ) );
	};
	useEffect( load, [ path ] ); // eslint-disable-line react-hooks/exhaustive-deps
	const start = async () => {
		setBusy( true );
		try {
			const out = await api.confirm( path, ARGS, s.token );
			invalidate( '/backup' );
			go( `/backups/restores/${ out.job.id }` );
		} catch ( e ) {
			setBusy( false );
			setS( { error: toError( e ) } );
			box.current?.scrollIntoView?.( { block: 'nearest' } );
		}
	};
	const p = s.preview;
	const c = p?.counts;
	const full = p && ! p.space.enough;
	return (
		<div ref={ box } className="al-backups-back">
			<div className="al-backups-chosen-one">
				<p className="al-facts__lead">{ sprintf( /* translators: 1: date and time, 2: such as "2 days ago" */ __( 'Backup of %1$s, %2$s', 'alastor' ), fmt.datetime( b.created_at ), fmt.relative( b.created_at ) ) }</p>
				<p><CleanState backup={ b } /></p>
				<p className="al-dim">{ b.clean.text } { b.clean.reasons.join( ' ' ) } { __( 'New or well hidden code can be missed.', 'alastor' ) }</p>
			</div>
			{ s.error && <Notice tone="danger" live title={ s.error.title } actions={ <Button size="sm" onClick={ () => {
				invalidate( '/backup' );
				load();
			} }>{ __( 'Try again', 'alastor' ) }</Button> }>{ s.error.hint }</Notice> }
			{ ! p && ! s.error && <Skeleton lines={ 6 } /> }
			{ p && (
				<>
					<Section title={ __( 'What is newer and will be lost', 'alastor' ) }>
						{ p.newer.length ? (
							<ul className="al-backups-newer">{ p.newer.map( ( n ) => <li key={ n.key }><strong>{ n.text }</strong>{ n.items.length > 0 && <span className="al-dim">{ n.items.join( ', ' ) }{ n.n > n.items.length && ' \u2026' }</span> }</li> ) }</ul>
						) : <p>{ __( 'No newer orders, posts, comments or users were found.', 'alastor' ) }</p> }
						<p>{ __( 'Form entries, bookings, subscriptions and orders of other shop plugins are not counted here. They go back too.', 'alastor' ) }</p>
						<p className="al-dim">{ __( 'Changes to settings, menus and stock since then go back too, and so do passwords. What is replaced stays in the safety copy.', 'alastor' ) }</p>
					</Section>
					<Section title={ __( 'What is replaced', 'alastor' ) }>
						<p>{ sprintf( /* translators: %s: number */ _n( '%s database table.', '%s database tables.', c.tables, 'alastor' ), fmt.number( c.tables ) ) } { __( 'Of the files, only those that are different or missing.', 'alastor' ) } { c.replace + c.create > 0 && sprintf( /* translators: 1: number, 2: number */ __( 'Different: %1$s. Missing: %2$s.', 'alastor' ), fmt.number( c.replace ), fmt.number( c.create ) ) } { c.later > 0 && sprintf( /* translators: %s: number */ _n( '%s more file is compared during the restore.', '%s more files are compared during the restore.', c.later, 'alastor' ), fmt.number( c.later ) ) } { ! c.later && ! c.replace && ! c.create && __( 'All files are the same now.', 'alastor' ) }</p>
						<Folds><Fold title={ __( 'Show every table and file', 'alastor' ) }><ul className="al-bullets al-backups-lines">{ p.changes.map( ( t, i ) => <li key={ i }>{ t }</li> ) }</ul></Fold></Folds>
					</Section>
					<Section title={ __( 'What happens', 'alastor' ) }>
						<ol className="al-backups-order">
							<li>{ __( 'The backup is checked once more.', 'alastor' ) }</li>
							<li>{ __( 'Visitors see the maintenance page from now until the restore ends, so that no order gets lost in between. On a large site this can take a while.', 'alastor' ) } { __( 'The admin pages are closed for that time too, so leave this page open.', 'alastor' ) }</li>
							<li>{ __( 'A safety copy of everything that is replaced is made.', 'alastor' ) } { p.space.free !== null && sprintf( /* translators: 1: size, 2: size */ c.later > 0 ? __( 'It needs %1$s or more of free space; there are %2$s.', 'alastor' ) : __( 'It needs up to %1$s of free space; there are %2$s.', 'alastor' ), fmt.bytes( p.space.need ), fmt.bytes( p.space.free ) ) }</li>
							<li>{ __( 'The files and the database are replaced. If a step fails, everything is put back.', 'alastor' ) }</li>
							<li>{ __( 'Files that were added since the backup stay where they are. One of them could be from an attacker, so a full scan starts right after, and you get a list of them.', 'alastor' ) }</li>
						</ol>
						<p className="al-dim">{ __( 'wp-config.php, ALASTOR itself, its settings and its activity log stay as they are now.', 'alastor' ) }</p>
					</Section>
					{ full && <Notice tone="danger" title={ __( 'There is not enough free disk space for the safety copy', 'alastor' ) } actions={ <Button size="sm" onClick={ load }>{ __( 'Look again', 'alastor' ) }</Button> }>{ __( 'Without it there would be no way back, so the restore does not start. Free some space or delete old backups.', 'alastor' ) }</Notice> }
					{ ! full && (
						<div className="al-backups-go">
							<Checkbox checked={ sure } onChange={ setSure } label={ __( 'I have read what will be lost', 'alastor' ) } required />
							<div className="al-row"><Button variant="danger" icon="undo" busy={ busy } disabled={ ! sure } onClick={ start }>{ __( 'Go back to this backup', 'alastor' ) }</Button><Button href="/backups" disabled={ busy }>{ __( 'Cancel', 'alastor' ) }</Button></div>
						</div>
					) }
				</>
			) }
		</div>
	);
}
