/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { fmt, invalidate, isActive, useApi, useJob } from '../../kit';

// The job that a stage of the check-up starts. Only its numbers can say how far that stage is.
const JOB = { scan: 'scanner.scan', integrity: 'integrity.check', persistence: 'persistence.check', accounts: 'persistence.check', database: 'persistence.check', vulnerabilities: 'vulnerability.check', exposure: 'exposure.check', backup: 'backup.verify' };

/**
 * The check of the whole site and how far it is. Nothing here moves without an answer of the server:
 * `made` of `total` stages are finished, and `ratio` is known only when the running stage gives numbers.
 * Without the check-up module it follows the malware scan alone.
 */
export function useCheck( setup ) {
	const [ busy, setBusy ] = useState( false );
	const checkup = useApi( '/checkup', { poll: busy ? 3000 : 0 } );
	const type = checkup.data ? 'checkup.run' : checkup.error ? setup?.scan_type : null;
	const [ ended, setEnded ] = useState( null );
	const rows = useRef( [] );
	const run = useJob( type ? { type } : null, { onFinish: ( job ) => {
		setEnded( { job, state: /^completed/.test( job.state ) ? 'done' : job.state, rows: rows.current } );
		invalidate( '/overview', '/checkup', '/findings' );
	} } );
	useEffect( () => {
		setBusy( !! run.active );
		if ( run.open ) {
			setEnded( null );
			checkup.reload();
		}
	}, [ run.active, run.open ] ); // eslint-disable-line react-hooks/exhaustive-deps
	const jobs = useApi( run.open ? '/jobs' : null, { params: { limit: 10 }, poll: busy ? 1500 : 0, cache: false } );
	const progress = run.open && checkup.data?.progress;
	if ( progress ) {
		rows.current = progress.rows;
	}
	const stages = checkup.data?.stages || [];
	const at = progress ? progress.at : 0;
	const child = type === 'checkup.run' ? ( jobs.data?.items || [] ).find( ( j ) => j.type === JOB[ stages[ at ]?.id ] && ( isActive( j ) || j.state === 'paused' ) ) : run.job;
	const ratio = child?.total > 0 ? Math.min( 1, child.done / child.total ) : 0;
	const count = child?.total > 0 ? sprintf( /* translators: 1: done, 2: total */ __( '%1$s of %2$s', 'alastor' ), fmt.number( child.done ), fmt.number( child.total ) ) : '';
	const total = stages.length || 1;
	const made = progress ? progress.rows.length : 0;
	return {
		run,
		checkup,
		can: !! type,
		start: () => {
			setEnded( null );
			rows.current = [];
			return run.start( { mode: type === 'checkup.run' ? checkup.data.mode : 'full' } ).then( () => checkup.reload() );
		},
		now: run.open ? { rows: progress ? progress.rows : [], at, stages, ratio, count, made, total, name: stages[ at ]?.label || run.job?.label, whole: ( made + ratio ) / total } : null,
		ended: run.open ? null : ended,
		forget: () => setEnded( null ),
		over: ended && ! run.open && ended.state !== 'done' ? { rows: ended.rows, stages, at: -1, over: true } : null,
	};
}
