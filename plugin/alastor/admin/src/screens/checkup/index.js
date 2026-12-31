/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { useEffect, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Checkbox, Confidence, ConfirmAction, Empty, JobProgress, Link, Load, Notice, Page, Path, Section, SettingsForm, Severity, Status, Tabs, Tag, Time, api, fmt, invalidate, named, toast, useApi, useJob, useRoute } from '../../kit';
import './style.scss';

const refresh = () => invalidate( '/checkup', '/findings', '/hardening', '/overview' );
const STATE = () => ( { ok: __( 'Fine', 'alastor' ), attention: __( 'Look at it', 'alastor' ), problem: __( 'Problem', 'alastor' ), unknown: __( 'Not checked', 'alastor' ) } );
const State = ( { value } ) => <Status value={ value }>{ STATE()[ value ] }</Status>;
const to = ( link ) => ( link || '' ).replace( /^#/, '' );

function Rows( { stages, rows, at, active, paused } ) {
	return (
		<ol className="al-checkup-rows">
			{ stages.map( ( s, n ) => {
				const r = rows.find( ( x ) => x.id === s.id );
				const now = active && n === at;
				return (
					<li key={ s.id }>
						<span className="al-checkup-rows__name">{ s.link ? <Link quiet to={ to( s.link ) }>{ s.label }</Link> : s.label }</span>
						<span>{ r ? <State value={ r.state } /> : <span className="al-dim">{ now ? ( paused ? __( 'Paused', 'alastor' ) : __( 'Running', 'alastor' ) ) : active ? __( 'Waiting', 'alastor' ) : __( 'Not checked', 'alastor' ) }</span> }</span>
						<span className="al-dim">{ r ? r.text : s.missing }</span>
					</li>
				);
			} ) }
		</ol>
	);
}

function Names( { title, items } ) {
	return items.length > 0 && (
		<div>
			<h3>{ title }</h3>
			<ul className="al-bullets">{ items.map( ( f ) => <li key={ f.id }><Severity level={ f.severity } /> <Link to={ `/findings/${ f.id }` }>{ f.title }</Link> <span className="al-dim al-mono">{ f.object }</span></li> ) }</ul>
		</div>
	);
}

function Changes( { last } ) {
	if ( ! last.diff ) {
		return <p className="al-dim">{ __( 'This was the first check-up. The next one shows what changed.', 'alastor' ) }</p>;
	}
	const same = ! last.diff.rows.length && ! last.changes.new.length && ! last.changes.gone.length;
	return (
		<div className="al-stack">
			<p>{ sprintf( /* translators: 1: number, 2: date, 3: number */ __( 'Open findings: %1$s on %2$s, %3$s in the last check-up.', 'alastor' ), fmt.number( last.diff.before ), fmt.datetime( last.diff.at ), fmt.number( last.diff.after ) ) }</p>
			{ same && <p className="al-dim">{ __( 'Nothing changed.', 'alastor' ) }</p> }
			{ last.diff.rows.length > 0 && <ul className="al-bullets">{ last.diff.rows.map( ( r ) => <li key={ r.id }>{ sprintf( /* translators: 1: check, 2: state before, 3: state now */ __( '%1$s: before "%2$s", now "%3$s"', 'alastor' ), r.label, STATE()[ r.from ], STATE()[ r.to ] ) }</li> ) }</ul> }
			<Names title={ __( 'New', 'alastor' ) } items={ last.changes.new } />
			<Names title={ __( 'No longer open', 'alastor' ) } items={ last.changes.gone } />
		</div>
	);
}

function Check( { state, run } ) {
	return (
		<Load state={ state }>{ ( d ) => {
			const active = run.open && !! d.progress;
			const rows = active ? d.progress.rows : d.last?.rows || [];
			return (
				<div className="al-stack al-stack--loose">
					<JobProgress run={ run } unit={ __( 'checks', 'alastor' ) } hideFinished />
					<Section title={ active ? __( 'This check-up', 'alastor' ) : __( 'Last check-up', 'alastor' ) } description={ ! active && d.last ? <>{ d.last.mode === 'full' ? __( 'With a full malware scan.', 'alastor' ) : __( 'With a quick malware scan.', 'alastor' ) } <Time value={ d.last.at } /></> : null }
						actions={ ! active && d.last && <Button icon="download" size="sm" onClick={ () => window.print() }>{ __( 'Print', 'alastor' ) }</Button> }>
						<Rows stages={ d.stages } rows={ rows } at={ d.progress?.at } active={ active } paused={ run.job?.state === 'paused' } />
					</Section>
					{ ! active && d.last && <Section title={ __( 'Before and after', 'alastor' ) }><Changes last={ d.last } /></Section> }
					{ ! active && d.last && <p className="al-checkup-noprint"><Button href="/checkup/plan" iconEnd="arrow-right">{ __( 'See what to do', 'alastor' ) }</Button></p> }
					<p className="al-dim">{ __( 'A check-up finds what its checks know. "Fine" means that they found nothing, not that nothing can be there.', 'alastor' ) } { d.next && <>{ __( 'Next planned check-up:', 'alastor' ) } <Time value={ d.next } exact /></> }</p>
				</div>
			);
		} }</Load>
	);
}

const UNDO = () => ( { yes: __( 'Can be undone', 'alastor' ), no: __( 'Cannot be undone', 'alastor' ), preview: __( 'The preview says whether it can be undone', 'alastor' ), hand: __( 'Done by hand', 'alastor' ) } );
const RESULT = () => ( { testing: [ 'info', __( 'Checking again', 'alastor' ) ], solved: [ 'ok', __( 'Solved', 'alastor' ) ], still: [ 'high', __( 'Still there', 'alastor' ) ], unknown: [ 'neutral', __( 'Not confirmed', 'alastor' ) ] } );

function Result( { step } ) {
	const [ tone, text ] = RESULT()[ step.state ];
	return <p><Tag tone={ tone }>{ text }</Tag> <span className="al-dim">{ step.text } <Time value={ step.at } /></span></p>;
}

function Step( { item, step, picked, onPick, onRetest } ) {
	return (
		<li className="al-checkup-step">
			<span>{ item.together && <Checkbox hideLabel label={ sprintf( /* translators: %s: title */ __( 'Select %s', 'alastor' ), item.title ) } checked={ picked } onChange={ onPick } /> }</span>
			<div className="al-stack al-stack--tight">
				<h3>{ item.finding_id ? <Link quiet to={ `/findings/${ item.finding_id }` }>{ item.title }</Link> : item.title }</h3>
				{ item.object && item.object !== item.check && ( item.type === 'file' ? <Path value={ item.object } short /> : <span className="al-mono al-dim">{ item.object }</span> ) }
				{ item.finding_id > 0 && <p className="al-row"><Severity level={ item.severity } /><Confidence level={ item.confidence } long={ item.confidence !== 'confirmed' } /></p> }
				{ item.why && <p>{ item.why }</p> }
				{ item.todo && <p><strong>{ __( 'What to do:', 'alastor' ) }</strong> { item.todo }</p> }
				<p className="al-dim">{ item.blocks } { UNDO()[ item.undo ] }.</p>
				{ step && <Result step={ step } /> }
			</div>
			<div className="al-row al-checkup-noprint">
				{ item.path && <ConfirmAction size="sm" path={ item.path } args={ {} } label={ item.action.label } about={ item.title } title={ item.title } danger={ item.action.danger } onDone={ () => onRetest( item ) } /> }
				{ ! item.path && ( item.link || item.finding_id > 0 ) && <Button size="sm" label={ named( __( 'Open', 'alastor' ), item.title ) } href={ item.link ? to( item.link ) : `/findings/${ item.finding_id }` }>{ __( 'Open', 'alastor' ) }</Button> }
				{ ( item.finding_id > 0 || item.check ) && <Button size="sm" variant="quiet" icon="refresh" label={ named( __( 'Check again', 'alastor' ), item.title ) } disabled={ step?.state === 'testing' } onClick={ () => onRetest( item ) }>{ __( 'Check again', 'alastor' ) }</Button> }
			</div>
		</li>
	);
}

function Plan() {
	const plan = useApi( '/checkup/plan' );
	const [ testing, setTesting ] = useState( false );
	const steps = useApi( '/checkup/steps', { poll: testing ? 3000 : 0 } );
	const [ picked, setPicked ] = useState( [] );
	const list = steps.data?.items || [];
	const waits = list.some( ( s ) => s.state === 'testing' );
	useEffect( () => {
		if ( testing && ! waits ) {
			refresh();
		}
		setTesting( waits );
	}, [ waits ] ); // eslint-disable-line react-hooks/exhaustive-deps
	const retest = ( item ) => api.post( '/checkup/retest', item.finding_id ? { finding_id: item.finding_id } : { check: item.check } ).then( ( s ) => {
		if ( s.state !== 'testing' ) {
			toast[ s.state === 'solved' ? 'ok' : 'info' ]( RESULT()[ s.state ][ 1 ], { detail: s.text } );
		}
		refresh();
	}, ( e ) => {
		toast.error( e );
		refresh();
	} );
	return (
		<Load state={ plan }>{ ( d ) => {
			const keys = d.groups.flatMap( ( g ) => g.items.map( ( i ) => i.key ) );
			const low = d.groups.flatMap( ( g ) => g.items ).filter( ( i ) => i.together );
			const chosen = low.filter( ( i ) => picked.includes( i.key ) ).map( ( i ) => i.check );
			const done = list.filter( ( s ) => ! keys.includes( s.key ) );
			return (
				<div className="al-stack al-stack--loose">
					{ d.shown < d.total && <Notice tone="info">{ sprintf( /* translators: 1: number, 2: number */ __( 'This shows the %1$s most serious of %2$s open findings.', 'alastor' ), fmt.number( d.shown ), fmt.number( d.total ) ) }</Notice> }
					{ d.backup.level !== 'ok' && d.groups.some( ( g ) => g.id !== 'habits' ) && <Notice tone="warning" title={ __( 'Before you start', 'alastor' ) } actions={ <Button size="sm" href="/backups">{ __( 'Open Backups', 'alastor' ) }</Button> }>{ d.backup.text }</Notice> }
					{ low.length > 1 && (
						<div className="al-row al-checkup-noprint">
							<Button onClick={ () => setPicked( chosen.length ? [] : low.slice( 0, d.max ).map( ( i ) => i.key ) ) }>{ chosen.length ? __( 'Clear selection', 'alastor' ) : __( 'Select low-risk settings', 'alastor' ) }</Button>
							{ chosen.length > 0 && <ConfirmAction variant="primary" path="/checkup/together" args={ { checks: chosen.slice( 0, d.max ) } } label={ sprintf( /* translators: %d: number */ _n( 'Apply %d setting', 'Apply %d settings', Math.min( chosen.length, d.max ), 'alastor' ), Math.min( chosen.length, d.max ) ) } title={ __( 'Apply these settings?', 'alastor' ) } onDone={ () => {
								setPicked( [] );
								refresh();
							} } /> }
						</div>
					) }
					{ ! d.groups.length && <Empty title={ __( 'No step is open', 'alastor' ) }>{ __( 'That covers only the checks that have run. Look at the check-up to see which ones did.', 'alastor' ) }</Empty> }
					{ d.groups.map( ( g ) => (
						<Section key={ g.id } title={ g.title } description={ g.why }>
							<ul className="al-checkup-steps">{ g.items.map( ( i ) => <Step key={ i.key } item={ i } step={ list.find( ( s ) => s.key === i.key ) } picked={ picked.includes( i.key ) } onPick={ () => setPicked( picked.includes( i.key ) ? picked.filter( ( k ) => k !== i.key ) : [ ...picked, i.key ] ) } onRetest={ retest } /> ) }</ul>
						</Section>
					) ) }
					{ done.length > 0 && <Section title={ __( 'Steps you worked on', 'alastor' ) } description={ __( 'A step is solved only after the check ran again.', 'alastor' ) }><ul className="al-checkup-steps">{ done.slice( 0, 20 ).map( ( s ) => <li key={ s.key }><p>{ s.finding_id ? <Link to={ `/findings/${ s.finding_id }` }>{ s.title }</Link> : s.title }</p><Result step={ s } /></li> ) }</ul></Section> }
					<Section title={ __( 'What ALASTOR cannot do for you', 'alastor' ) }>
						<ul className="al-checkup-steps">{ d.people.map( ( p ) => <li key={ p.title }><h3>{ p.link ? <Link to={ to( p.link ) }>{ p.title }</Link> : p.title }</h3><p>{ p.text }</p></li> ) }</ul>
					</Section>
				</div>
			);
		} }</Load>
	);
}

const TEST = () => ( { works: [ 'ok', __( 'Works', 'alastor' ) ], fails: [ 'high', __( 'Does not work', 'alastor' ) ], untested: [ 'neutral', __( 'Could not be tested', 'alastor' ) ], never: [ 'neutral', __( 'Not tested yet', 'alastor' ) ] } );

function Tests() {
	const state = useApi( '/checkup/tests' );
	const [ now, setNow ] = useState( '' );
	const put = ( row ) => state.setData( ( old ) => ( { items: old.items.map( ( i ) => ( i.id === row.id ? row : i ) ) } ) );
	const run = async ( ids ) => {
		for ( const id of ids ) {
			setNow( id );
			try {
				put( await api.post( `/checkup/tests/${ id }`, {} ) );
			} catch ( e ) {
				toast.error( e );
			}
		}
		setNow( '' );
		state.reload();
	};
	return (
		<Load state={ state }>{ ( d ) => (
			<Section title={ __( 'Is my protection working?', 'alastor' ) } description={ __( 'The site sends harmless requests to itself. They do not ban you or this server, and every test removes what it created. The email test sends one real message.', 'alastor' ) }
				actions={ <Button variant="primary" icon="play" busy={ !! now } onClick={ () => run( d.items.map( ( i ) => i.id ) ) }>{ __( 'Run all tests', 'alastor' ) }</Button> }>
				<ul className="al-checkup-steps">{ d.items.map( ( t ) => (
					<li key={ t.id } className="al-checkup-test">
						<div className="al-stack al-stack--tight"><h3>{ t.title }</h3><p className="al-dim">{ t.how }</p>{ t.text && <p>{ t.text } <span className="al-dim"><Time value={ t.at } /></span></p> }</div>
						<span aria-live="polite">{ now === t.id ? <span className="al-dim">{ __( 'Running', 'alastor' ) }</span> : <Tag tone={ TEST()[ t.state ][ 0 ] }>{ TEST()[ t.state ][ 1 ] }</Tag> }</span>
						<Button size="sm" disabled={ !! now } onClick={ () => run( [ t.id ] ) } label={ sprintf( /* translators: %s: test */ __( 'Test: %s', 'alastor' ), t.title ) }>{ __( 'Test', 'alastor' ) }</Button>
					</li>
				) ) }</ul>
			</Section>
		) }</Load>
	);
}

function CheckupSettings() {
	return <SettingsForm module="checkup" fields={ [
		{ id: 'schedule', type: 'select', label: __( 'Check-up by itself', 'alastor' ), options: [ { value: 'weekly', label: __( 'Every week', 'alastor' ) }, { value: 'alastor_monthly', label: __( 'Every month', 'alastor' ) }, { value: 'off', label: __( 'Never', 'alastor' ) } ] },
		{ id: 'scan', type: 'radio', label: __( 'Malware scan in the check-up', 'alastor' ), options: [ { value: 'quick', label: __( 'Quick', 'alastor' ) }, { value: 'full', label: __( 'Full', 'alastor' ), help: __( 'Reads more and takes longer.', 'alastor' ) } ] },
		{ id: 'notify', type: 'switch', label: __( 'Send a message when a planned check-up finds something worse than before', 'alastor' ), help: __( 'It goes to the channels under Notifications. New findings have their own message, by the rules there.', 'alastor' ) },
	] } />;
}

function CheckupScreen() {
	const { parts } = useRoute();
	const tab = [ 'plan', 'tests', 'settings' ].includes( parts[ 0 ] ) ? parts[ 0 ] : 'check';
	const [ busy, setBusy ] = useState( false );
	const state = useApi( '/checkup', { poll: busy ? 4000 : 0 } );
	const run = useJob( { type: 'checkup.run' }, { onFinish: refresh } );
	useEffect( () => setBusy( !! run.active ), [ run.active ] );
	const start = ( mode ) => run.start( { mode } ).then( () => state.reload(), () => {} );
	return (
		<Page title={ __( 'Full check-up', 'alastor' ) } intro={ __( 'Runs all checks one after another, puts what to do in order, and checks again after each fix.', 'alastor' ) }
			actions={ tab === 'check' && <>
				<Button disabled={ run.open } onClick={ () => start( 'full' ) }>{ __( 'With full scan', 'alastor' ) }</Button>
				<Button variant="primary" icon="play" busy={ run.busy === 'start' } disabled={ run.open } onClick={ () => start( 'quick' ) }>{ __( 'Start check-up', 'alastor' ) }</Button>
			</> }
			tabs={ <Tabs label={ __( 'Full check-up', 'alastor' ) } value={ tab } items={ [
				{ id: 'check', label: __( 'Check-up', 'alastor' ), to: '/checkup' },
				{ id: 'plan', label: __( 'What to do', 'alastor' ), to: '/checkup/plan' },
				{ id: 'tests', label: __( 'Is it working?', 'alastor' ), to: '/checkup/tests' },
				{ id: 'settings', label: __( 'Settings', 'alastor' ), to: '/checkup/settings' },
			] } /> }>
			{ tab === 'check' && <Check state={ state } run={ run } /> }
			{ tab === 'plan' && <Plan /> }
			{ tab === 'tests' && <Tests /> }
			{ tab === 'settings' && <CheckupSettings /> }
		</Page>
	);
}

export default {
	id: 'checkup', group: 'overview', order: 20, label: __( 'Full check-up', 'alastor' ), icon: 'target', component: CheckupScreen,
	keywords: 'check test recommend fix plan self-test all scan everything',
	pages: [
		{ to: '/checkup/plan', label: __( 'What to do', 'alastor' ), icon: 'list' },
		{ to: '/checkup/tests', label: __( 'Test the protection', 'alastor' ), icon: 'shield' },
	],
};
