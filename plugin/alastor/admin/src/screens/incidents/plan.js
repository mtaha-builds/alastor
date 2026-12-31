/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Checkbox, Confidence, Empty, Link, Load, Menu, Notice, Section, Severity, Skeleton, Status, Tag, named, useApi } from '../../kit';
import { DiffAction, FindingAction, ObjectName, StatusDialog, refreshAll, statusAction } from '../findings/shared';
import { BackupConfirm, LockdownNote, LockdownStart } from './parts';
import { GoBack } from '../backups/last';

const MAX = 20;

function Item( { item, picked, onPick, full, onAct, onStatus } ) {
	const main = item.actions.find( ( a ) => a.id === item.action );
	const others = item.actions.filter( ( a ) => a !== main );
	return (
		<li className="al-incidents-step">
			<span className="al-incidents-step__pick">{ item.batch && <Checkbox hideLabel label={ sprintf( /* translators: %s: title */ __( 'Select %s', 'alastor' ), item.title ) } checked={ picked } disabled={ full && ! picked } onChange={ onPick } /> }</span>
			<div className="al-incidents-step__text">
				<p><Link to={ `/findings/${ item.id }` } quiet>{ item.title }</Link></p>
				<p className="al-dim"><ObjectName type={ item.object_type } value={ item.object } /></p>
				<p className="al-row"><Severity level={ item.severity } /><Confidence level={ item.confidence } long={ item.confidence !== 'confirmed' } />{ item.doubt && <Tag plain>{ __( 'Check it before you act', 'alastor' ) }</Tag> }</p>
				{ ! main && item.recommendation && <p>{ item.recommendation }</p> }
			</div>
			<div className="al-row">
				{ main ? <Button label={ named( main.label, item.title ) } size="sm" onClick={ () => onAct( item, main ) }>{ main.label }</Button> : <Button label={ named( __( 'Open', 'alastor' ), item.title ) } size="sm" href={ `/findings/${ item.id }` }>{ __( 'Open', 'alastor' ) }</Button> }
				<Menu label={ sprintf( /* translators: %s: title */ __( 'More for %s', 'alastor' ), item.title ) } items={ [
					...others.map( ( a ) => ( { label: a.label, danger: a.danger, onSelect: () => onAct( item, a ) } ) ),
					others.length > 0 && '-',
					...[ 'resolved', 'dismissed' ].map( ( s ) => ( { label: statusAction( s ), onSelect: () => onStatus( item, s ) } ) ),
				] } />
			</div>
		</li>
	);
}

/** The ordered clean-up. Used for the whole site and inside one incident. */
export function CleanupPlan( { incidentId = 0, defaultHours } ) {
	const state = useApi( '/incident/plan', { params: { incident_id: incidentId || '' } } );
	const [ picked, setPicked ] = useState( [] );
	const [ act, setAct ] = useState( null );
	const [ status, setStatus ] = useState( null );
	return (
		<Load state={ state } skeleton={ <Skeleton lines={ 10 } /> }>{ ( d ) => {
			const items = d.groups.flatMap( ( g ) => g.items );
			const chosen = items.filter( ( i ) => i.batch && picked.includes( i.id ) );
			const ready = items.filter( ( i ) => i.batch && ! i.doubt ).slice( 0, MAX );
			if ( ! items.length ) {
				return <Empty title={ __( 'Nothing to clean up', 'alastor' ) } action={ <Button href="/findings">{ __( 'See all findings', 'alastor' ) }</Button> }>{ incidentId ? __( 'No finding of this incident is open.', 'alastor' ) : __( 'No finding is open. That covers only the checks that have run.', 'alastor' ) }</Empty>;
			}
			return (
				<div className="al-stack al-stack--loose">
					{ ! incidentId && (
						<Section title={ __( 'Before you start', 'alastor' ) }>
							<ul className="al-incidents-before">
								<li><Status value={ d.backup.level }>{ { ok: __( 'Backup ready', 'alastor' ), attention: __( 'Backup not checked', 'alastor' ), problem: __( 'No complete backup', 'alastor' ) }[ d.backup.level ] }</Status><p>{ d.backup.text }</p><div className="al-row">{ d.backup.link && <Button size="sm" href={ d.backup.link }>{ __( 'Open Backups', 'alastor' ) }</Button> }{ d.backup.level !== 'ok' && <BackupConfirm size="sm" /> }<GoBack size="sm" /></div></li>
								{ d.lockdown.on ? <li className="is-wide"><LockdownNote state={ d.lockdown } /></li> : d.lockdown.suggested && <li><Status value="attention">{ __( 'Consider a lockdown', 'alastor' ) }</Status><p>{ __( 'A critical finding with high confidence is open. Locking the site keeps others from changing things while you work.', 'alastor' ) }</p><LockdownStart size="sm" variant="default" defaultHours={ defaultHours } /></li> }
							</ul>
						</Section>
					) }
					<div className="al-incidents-run">
						<p>{ d.shown < d.total ? sprintf( /* translators: 1: number, 2: number */ __( 'The %1$d most serious of %2$d open findings, in the order to handle them.', 'alastor' ), d.shown, d.total ) : sprintf( /* translators: %d: number */ _n( '%d open finding.', '%d open findings, in the order to handle them.', d.total, 'alastor' ), d.total ) }</p>
						<div className="al-row">
							{ chosen.length > 0 && <Button variant="quiet" onClick={ () => setPicked( [] ) }>{ __( 'Clear selection', 'alastor' ) }</Button> }
							{ ready.length > 0 && chosen.length === 0 && <Button onClick={ () => setPicked( ready.map( ( i ) => i.id ) ) }>{ sprintf( /* translators: %d: number */ _n( 'Select %d sure step', 'Select %d sure steps', ready.length, 'alastor' ), ready.length ) }</Button> }
							{ chosen.length > 0 && <DiffAction path="/incident/plan/run" args={ { items: chosen.map( ( i ) => ( { id: i.id, action: i.action } ) ) } } variant="primary" danger label={ sprintf( /* translators: %d: number */ _n( 'Run %d step', 'Run %d steps', chosen.length, 'alastor' ), chosen.length ) } title={ __( 'Run these steps?', 'alastor' ) } confirmLabel={ __( 'Run steps', 'alastor' ) } onDone={ () => {
								setPicked( [] );
								refreshAll();
							} } /> }
						</div>
					</div>
					{ d.groups.map( ( g, n ) => (
						<Section key={ g.id } title={ `${ n + 1 }. ${ g.title }` } description={ g.why }>
							<ol className="al-incidents-steps">
								{ g.items.map( ( i ) => <Item key={ i.id } item={ i } full={ chosen.length >= MAX } picked={ picked.includes( i.id ) } onPick={ ( on ) => setPicked( ( p ) => ( on ? [ ...p, i.id ] : p.filter( ( x ) => x !== i.id ) ) ) } onAct={ ( item, action ) => setAct( { item, action } ) } onStatus={ ( item, s ) => setStatus( { item, s } ) } /> ) }
							</ol>
						</Section>
					) ) }
					<Notice>{ __( 'Every step keeps the evidence and a copy of the file first. After a clean-up, ALASTOR looks at the same places again after 1 hour, 1 day and 7 days.', 'alastor' ) }</Notice>
					{ act && <FindingAction key={ `${ act.item.id }${ act.action.id }` } id={ act.item.id } action={ act.action } open title={ act.action.label } onClose={ () => setAct( null ) } /> }
					<StatusDialog ids={ status ? [ status.item.id ] : [] } status={ status?.s } onClose={ () => setStatus( null ) } />
				</div>
			);
		} }</Load>
	);
}
