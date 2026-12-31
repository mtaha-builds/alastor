/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useCallback, useEffect, useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { api, toError } from './api';
import { fmt } from './fmt';
import { isActive, isOpen, useAlive, useNow } from './hooks';
import { Button, Status, Time } from './primitives';
import { ErrorState, Notice, Progress } from './feedback';
import { Ask, toast } from './overlays';
import { useEnding } from './motion';

const jobOf = ( out ) => ( out?.job?.id ? out.job : out?.id && out?.state ? out : null );
const idOf = ( out ) => jobOf( out )?.id || out?.job_id || out?.id || ( typeof out === 'number' ? out : null );

// Several parts of a page can follow one job. Only the first asks the server; the rest listen.
const followers = new Map();

/** Tell every useJob() and the top bar that a job began or changed. */
export const announceJob = ( job ) => window.dispatchEvent( new CustomEvent( 'alastor:job', { detail: job } ) );

/**
 * Follow one background job and keep it moving while the page is open.
 *
 * useJob( 12 ) follows a job. useJob( { type: 'scan' } ) finds the newest job of that type, and
 * start( scope ) begins one. `startPath` names the module's own start route when it has one.
 */
export function useJob( target, { startPath, onFinish } = {} ) {
	const type = typeof target === 'object' && target ? target.type : null;
	const [ id, setId ] = useState( type ? null : target || null );
	const [ job, setJob ] = useState( null );
	const [ loading, setLoading ] = useState( !! target );
	const [ error, setError ] = useState( null );
	const [ busy, setBusy ] = useState( '' );
	const alive = useAlive();
	const seen = useRef( {} );
	const latest = useRef( null );
	const finish = useRef( onFinish );
	finish.current = onFinish;

	const take = useCallback( ( next, quiet ) => {
		if ( ! next || ! alive.current ) {
			return;
		}
		const was = seen.current[ next.id ];
		seen.current[ next.id ] = next.state;
		latest.current = next;
		setJob( next );
		setError( null );
		if ( ! quiet ) {
			announceJob( next );
		}
		if ( was && was !== next.state && ! isOpen( next ) ) {
			finish.current?.( next );
		}
	}, [ alive ] );

	useEffect( () => {
		if ( ! type && target ) {
			setId( target );
		}
	}, [ type, target ] );

	const find = useCallback( async () => {
		try {
			if ( type ) {
				const out = await api.get( '/jobs', { type, limit: 1 } );
				const found = ( out?.items || out || [] )[ 0 ];
				if ( found && alive.current ) {
					setId( found.id );
					take( found, true );
				}
			} else if ( id ) {
				take( jobOf( await api.get( `/jobs/${ id }` ) ), true );
			}
		} catch ( e ) {
			if ( alive.current ) {
				setError( toError( e ) );
			}
		}
		if ( alive.current ) {
			setLoading( false );
		}
	}, [ type, id, take, alive ] );
	useEffect( () => {
		if ( target ) {
			find();
		}
	}, [ type, ! type && id ] ); // eslint-disable-line react-hooks/exhaustive-deps

	// Another part of the app started or changed a job of this type.
	useEffect( () => {
		const on = ( e ) => {
			const next = e.detail;
			if ( next && next === latest.current ) {
				return;
			}
			if ( next && ( next.id === id || ( type && next.type === type && next.id > ( id || 0 ) ) ) ) {
				setId( next.id );
				take( next, true );
			}
		};
		window.addEventListener( 'alastor:job', on );
		return () => window.removeEventListener( 'alastor:job', on );
	}, [ id, type, take ] );

	const open = isOpen( job );
	const active = isActive( job );
	const jobId = job?.id;
	useEffect( () => {
		if ( ! open || ! jobId ) {
			return undefined;
		}
		let timer = 0;
		let stopped = false;
		let fails = 0;
		const ctrl = new AbortController();
		const me = {};
		const list = followers.get( jobId ) || [];
		list.push( me );
		followers.set( jobId, list );
		const tick = async () => {
			if ( list[ 0 ] !== me ) {
				timer = setTimeout( tick, 1500 );
				return;
			}
			try {
				const out = active ? await api.post( `/jobs/${ jobId }/tick`, {}, { signal: ctrl.signal, timeout: 90000 } ) : await api.get( `/jobs/${ jobId }`, undefined, { signal: ctrl.signal } );
				fails = 0;
				if ( ! stopped ) {
					take( jobOf( out ) );
				}
			} catch ( e ) {
				if ( stopped || e?.name === 'AbortError' ) {
					return;
				}
				fails++;
				setError( toError( e ) );
			}
			if ( ! stopped ) {
				timer = setTimeout( tick, fails ? Math.min( 30000, 2000 * 2 ** fails ) : active ? ( document.hidden ? 4000 : 700 ) : 10000 );
			}
		};
		timer = setTimeout( tick, active ? 200 : 10000 );
		return () => {
			stopped = true;
			list.splice( list.indexOf( me ), 1 );
			clearTimeout( timer );
			ctrl.abort();
		};
	}, [ jobId, open, active, take ] );

	const act = async ( name, call ) => {
		setBusy( name );
		try {
			const out = await call();
			const next = jobOf( out );
			if ( next ) {
				setId( next.id );
				take( next );
			} else {
				const nid = idOf( out ) || id;
				if ( nid ) {
					setId( nid );
					take( jobOf( await api.get( `/jobs/${ nid }` ) ) );
				}
			}
			return out;
		} catch ( e ) {
			toast.error( e );
			// A second scan was refused because one is already running: show that one.
			if ( name === 'start' && toError( e ).status === 409 ) {
				find();
			}
			return null;
		} finally {
			if ( alive.current ) {
				setBusy( '' );
			}
		}
	};
	return {
		job,
		loading,
		error,
		active,
		open,
		busy,
		start: ( body = {} ) => act( 'start', () => ( startPath ? api.post( startPath, body ) : api.post( '/jobs', { type, scope: body } ) ) ),
		pause: () => act( 'pause', () => api.post( `/jobs/${ job.id }/pause` ) ),
		resume: () => act( 'resume', () => api.post( `/jobs/${ job.id }/resume` ) ),
		cancel: () => act( 'cancel', () => api.post( `/jobs/${ job.id }/cancel` ) ),
		reload: find,
	};
}

const summaryText = ( s ) => ( typeof s === 'string' ? s : s?.text || s?.message || '' );

/**
 * The scan line. `run` is a useJob() result. `unit` names what is counted ("files"). `children` is
 * drawn under a finished job, given the job, for its summary and next steps. `bare` leaves out the line,
 * for a screen that draws it itself.
 */
export function JobProgress( { run, unit, children, hideFinished, bare } ) {
	const { job } = run;
	const [ asking, setAsking ] = useState( false );
	useNow( 1000, run.active );
	const mark = useRef( { at: 0, elapsed: 0 } );
	const end = useEnding( job, run.open );
	const ended = useRef( false );
	ended.current = ended.current || !! end;
	if ( ! job ) {
		return run.error ? <ErrorState compact error={ run.error } onRetry={ run.reload } /> : null;
	}
	if ( hideFinished && ! run.open && ! end ) {
		return null;
	}
	if ( mark.current.elapsed !== job.elapsed || mark.current.id !== job.id ) {
		mark.current = { at: Date.now(), elapsed: job.elapsed, id: job.id };
	}
	const elapsed = ( job.elapsed || 0 ) + ( job.state === 'running' ? ( Date.now() - mark.current.at ) / 1000 : 0 );
	const can = job.can || { pause: run.active, resume: job.state === 'paused', cancel: run.open };
	const count = job.total
		? /* translators: 1: done, 2: total */ sprintf( __( '%1$s of %2$s', 'alastor' ), fmt.number( job.done ), fmt.number( job.total ) )
		: job.done ? fmt.number( job.done ) : '';
	return (
		<section className="al-job" aria-label={ job.label }>
			<div className="al-job__head">
				<div>
					<p className="al-job__phase">{ run.open ? job.phase || job.label : job.label }</p>
					<p className="al-job__facts">
						<Status value={ job.state } />
						{ count && <span>{ count } { unit }</span> }
						{ job.started_at > 0 && <span>{ fmt.duration( elapsed ) }</span> }
						{ ! run.open && job.finished_at && <span><Time value={ job.finished_at } /></span> }
					</p>
				</div>
				<div className="al-row">
					{ can.pause && <Button size="sm" icon="pause" busy={ run.busy === 'pause' } onClick={ run.pause }>{ __( 'Pause', 'alastor' ) }</Button> }
					{ can.resume && <Button size="sm" icon="play" busy={ run.busy === 'resume' } onClick={ run.resume }>{ __( 'Resume', 'alastor' ) }</Button> }
					{ can.cancel && <Button size="sm" icon="stop" busy={ run.busy === 'cancel' } onClick={ () => setAsking( true ) }>{ __( 'Stop', 'alastor' ) }</Button> }
				</div>
			</div>
			{ ( run.open || end ) && ! bare && <Progress value={ job.done } total={ job.total || 0 } active={ run.active } end={ end } showValue={ false } label={ undefined } /> }
			{ run.open && run.error && <p className="al-dim" role="status">{ run.error.title }. { __( 'The job continues on the server. Trying again.', 'alastor' ) }</p> }
			{ run.active && <p className="al-dim">{ __( 'You can leave this page. The work continues on the server, and moves faster while ALASTOR is open.', 'alastor' ) }</p> }
			{ job.state === 'stale' && <Notice tone="warning" title={ __( 'The server stopped answering for this job', 'alastor' ) }>{ __( 'Resume continues from the last saved point.', 'alastor' ) }</Notice> }
			{ job.state === 'failed' && <Notice tone="danger" title={ __( 'This did not finish', 'alastor' ) }>{ job.error }</Notice> }
			{ job.warnings?.length > 0 && ! run.active && (
				<Notice tone="warning" title={ __( 'Some parts were not checked', 'alastor' ) }>
					<ul className="al-bullets">{ job.warnings.slice( 0, 6 ).map( ( w, i ) => <li key={ i }>{ typeof w === 'string' ? w : w.message }</li> ) }</ul>
					{ job.warnings.length > 6 && <p>{ sprintf( /* translators: %d: number of further warnings */ __( 'and %d more', 'alastor' ), job.warnings.length - 6 ) }</p> }
				</Notice>
			) }
			{ ! run.open && ( children || summaryText( job.summary ) ) && <div className={ ended.current ? 'al-appear' : undefined }>{ children ? ( typeof children === 'function' ? children( job ) : children ) : <p>{ summaryText( job.summary ) }</p> }</div> }
			<Ask open={ asking } title={ __( 'Stop this job?', 'alastor' ) } confirmLabel={ __( 'Stop', 'alastor' ) } cancelLabel={ __( 'Keep going', 'alastor' ) } onClose={ () => setAsking( false ) } onConfirm={ () => {
				setAsking( false );
				run.cancel();
			} }>
				<p>{ __( 'It stops after the current step. What was found so far is kept, but parts not reached stay unchecked.', 'alastor' ) }</p>
			</Ask>
		</section>
	);
}
