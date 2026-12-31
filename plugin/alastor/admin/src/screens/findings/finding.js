/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Button, Cell, Code, Confidence, DataTable, Empty, Fold, Folds, Hash, KeyValue, Link, LivingMark, Load, Menu, Notice, Page, Path, Section, Severity, Skeleton, Status, Tag, Time, Timeline, fmt, statusLabel, carried, useApi } from '../../kit';
import { partOf, readParts } from '../overview/parts';
import { EVIDENCE_WHY, EvidenceView, FindingAction, IncidentDialog, ObjectName, StatusDialog, methodLabel, objectLabel, statusAction } from './shared';
import { lineNotes, unknowns } from './notes';
import { Repair } from './repair';
import './case.scss';

const LIFE = [ 'acknowledged', 'investigating', 'resolved', 'dismissed', 'reopened' ];

/** What is there now, looked up when the page was opened. */
function Present( { f } ) {
	const s = f.state;
	if ( ! s.known ) {
		return <p className="al-dim">{ __( 'ALASTOR cannot look this up by itself. Run the check that reported it to see whether it is still there.', 'alastor' ) }</p>;
	}
	if ( ! s.exists ) {
		return <p>{ f.object_type === 'file' ? __( 'The file is no longer there.', 'alastor' ) : __( 'It is no longer there.', 'alastor' ) }</p>;
	}
	return (
		<div className="al-stack">
			<KeyValue items={ [
				{ label: __( 'Belongs to', 'alastor' ), value: s.component },
				{ label: __( 'Size', 'alastor' ), value: s.size !== undefined && fmt.bytes( s.size ) },
				{ label: __( 'Last changed', 'alastor' ), value: s.mtime && fmt.datetime( s.mtime ), help: __( 'File dates can be forged.', 'alastor' ) },
				{ label: __( 'Permissions', 'alastor' ), value: s.perms && <span className="al-mono">{ s.perms }{ s.owner ? ` ${ s.owner }` : '' }</span> },
				{ label: 'SHA-256', value: f.object_type === 'file' && s.sha256 && <Hash value={ s.sha256 } length={ 24 } /> },
				{ label: __( 'Login name', 'alastor' ), value: s.login && <span className="al-mono">{ s.login }</span> },
				{ label: __( 'Roles', 'alastor' ), value: s.roles?.join( ', ' ) },
				{ label: __( 'Registered', 'alastor' ), value: s.registered && fmt.datetime( s.registered ) },
				{ label: __( 'Next run', 'alastor' ), value: s.next_run && fmt.datetime( s.next_run ) },
				{ label: __( 'Version', 'alastor' ), value: s.version },
				{ label: __( 'Active', 'alastor' ), value: s.active === undefined ? '' : ( s.active ? __( 'Yes', 'alastor' ) : __( 'No', 'alastor' ) ) },
				{ label: __( 'Status', 'alastor' ), value: s.status },
				{ label: __( 'Modified', 'alastor' ), value: s.modified && fmt.datetime( s.modified ) },
			] } />
			{ s.unreadable && <Notice tone="warning">{ __( 'The server does not let ALASTOR read this file, so its content was not checked.', 'alastor' ) }</Notice> }
		</div>
	);
}

/** The mark of the overview, turned to this finding. Its blade goes home when the repair worked. */
function Place( { f } ) {
	const overview = useApi( '/overview' );
	const checkup = useApi( '/checkup' );
	if ( ! overview.data ) {
		return null;
	}
	const { planes, parts } = readParts( { overview: overview.data, checkup: checkup.data } );
	const part = parts.find( ( p ) => p.id === partOf( f ) );
	return <figure className="al-case__mark"><LivingMark planes={ planes.map( ( p ) => p.parts ) } look={ part.id } /><figcaption>{ planes[ part.plane ].label }, <Link to={ `/overview?part=${ part.id }` } quiet>{ part.label }</Link></figcaption></figure>;
}

function Body( { f, first, onStatus } ) {
	const events = f.history.map( ( e ) => ( {
		id: e.id, time: e.created_at, title: e.context?.to ? sprintf( /* translators: 1: old status, 2: new status */ __( 'Status changed from %1$s to %2$s', 'alastor' ), statusLabel( e.context.from ), statusLabel( e.context.to ) ) : e.title || e.action,
		detail: [ e.context?.reason, e.context?.message, e.outcome !== 'success' ? e.outcome_label || e.outcome : '' ].filter( Boolean ).join( '. ' ), actor: e.actor, tone: e.outcome === 'failed' ? 'high' : 'neutral',
	} ) );
	events.push( { id: 'first', time: f.first_seen, title: __( 'First reported', 'alastor' ), detail: `${ f.module_label }, ${ f.rule_id }`, tone: f.severity } );
	events.sort( ( a, b ) => b.time - a.time );
	const unknown = unknowns( f );
	return (
		<div className="al-case">
			<div className="al-case__side">
				<Place f={ f } />
				<Repair key={ first?.id || 'none' } f={ f } first={ first } onStatus={ onStatus } />
			</div>
			<div className="al-case__main al-stack al-stack--loose">
				{ f.incident && <Notice actions={ <Button size="sm" href={ `/incidents/${ f.incident.id }` }>{ __( 'Open incident', 'alastor' ) }</Button> }>{ sprintf( /* translators: %s: incident title */ __( 'Part of the incident "%s".', 'alastor' ), f.incident.title ) }</Notice> }
				<Section title={ __( 'Why it was reported', 'alastor' ) }>
					<div className="al-stack al-findings-read">
						<p>{ f.reason || __( 'The check gave no further reason.', 'alastor' ) }</p>
						{ f.limitation && <p className="al-dim">{ f.limitation }</p> }
					</div>
					{ f.excerpt && <Code block wrap label={ __( 'The file as it is now', 'alastor' ) } start={ f.excerpt.start } mark={ f.excerpt.mark } notes={ lineNotes( f ) } maxHeight={ 460 }>{ f.excerpt.text }</Code> }
					{ unknown.length > 0 && <div className="al-unknown"><h3>{ __( 'Not known', 'alastor' ) }</h3><ul>{ unknown.map( ( u ) => <li key={ u }>{ u }</li> ) }</ul></div> }
				</Section>
				{ f.open && first && f.advice && <Section title={ __( 'What to do', 'alastor' ) }><p className="al-findings-read">{ f.advice }</p></Section> }
				<Section title={ __( 'Related', 'alastor' ) } description={ __( 'A shared place or time is a hint, not proof.', 'alastor' ) }>
					<DataTable label={ __( 'Related objects', 'alastor' ) } rows={ f.related } rowKey={ ( r ) => r.kind + r.id } perPage={ 10 } dense rowLabel={ ( r ) => r.title }
						empty={ <Empty compact title={ __( 'Nothing related is known', 'alastor' ) }>{ __( 'No other finding or stored file shares its object, folder, component, time or evidence.', 'alastor' ) }</Empty> }
						columns={ [
							{ id: 'title', label: __( 'Object', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ r.title } to={ r.link } detail={ <ObjectName type={ r.type } value={ r.object } short /> } /> },
							{ id: 'why', label: __( 'Why related', 'alastor' ), render: ( r ) => <span>{ r.why.map( ( w ) => <span key={ w } className="al-findings-why">{ w }</span> ) }</span> },
							{ id: 'strength', label: __( 'Link', 'alastor' ), width: 100, priority: 2, render: ( r ) => ( r.strength === 'strong' ? <Tag plain>{ __( 'Strong', 'alastor' ) }</Tag> : <span className="al-dim">{ __( 'Possible', 'alastor' ) }</span> ) },
							{ id: 'severity', label: __( 'Severity', 'alastor' ), width: 100, priority: 3, render: ( r ) => ( r.severity ? <Severity level={ r.severity } /> : '\u2013' ) },
						] } />
				</Section>
				<Section title={ __( 'History', 'alastor' ) }><Timeline items={ events } /></Section>
				<Folds>
				<Fold level={ 2 } title={ __( 'As it is now', 'alastor' ) } now={ __( 'Looked up when you opened this page', 'alastor' ) }><Present f={ f } /></Fold>
				<Fold level={ 2 } title={ __( 'All that was recorded', 'alastor' ) } now={ __( 'Passwords and keys are removed', 'alastor' ) }><EvidenceView data={ f.evidence } /></Fold>
				<Fold level={ 2 } title={ __( 'Rule, method and dates', 'alastor' ) } now={ f.rule_id }><div className="al-stack">
				<KeyValue items={ [
					{ label: objectLabel( f.object_type ), value: <ObjectName type={ f.object_type } value={ f.object } copy /> },
					{ label: __( 'Method', 'alastor' ), value: methodLabel( f.method ) },
					{ label: __( 'Found by', 'alastor' ), value: f.module_label },
					{ label: __( 'Rule', 'alastor' ), value: <span className="al-mono">{ f.rule_id }{ f.rule_version ? ` (${ f.rule_version })` : '' }</span> },
					{ label: __( 'First seen', 'alastor' ), value: fmt.datetime( f.first_seen ) },
					{ label: __( 'Last seen', 'alastor' ), value: <Time value={ f.last_seen } /> },
					{ label: __( 'Came back', 'alastor' ), value: f.times_returned > 0 && sprintf( /* translators: %d: number */ __( '%d times', 'alastor' ), f.times_returned ) },
					{ label: __( 'Status', 'alastor' ), value: f.status_reason && f.status_reason, help: f.status_by_name },
				] } />
				{ f.kept.length > 0 && (
					<div className="al-stack al-stack--tight">
						<h3 className="al-findings-sub">{ __( 'Evidence kept', 'alastor' ) }</h3>
						<ul className="al-findings-kept">
							{ f.kept.map( ( k ) => (
								<li key={ k.id }>
									<span>{ EVIDENCE_WHY( k.why ) }</span>
									<span className="al-dim">{ fmt.datetime( k.created_at ) }{ k.actor ? `, ${ k.actor }` : '' }</span>
									{ k.vault_id > 0 && <Link to={ `/quarantine?id=${ k.vault_id }` }>{ __( 'Stored copy', 'alastor' ) }</Link> }
									{ ! k.intact && <Tag tone="critical" shape="critical" plain>{ __( 'This record was changed after it was kept', 'alastor' ) }</Tag> }
								</li>
							) ) }
						</ul>
					</div>
				) }
				</div></Fold>
				</Folds>
			</div>
		</div>
	);
}

export default function Finding( { id } ) {
	const state = useApi( `/incident/findings/${ id }` );
	const [ known ] = useState( carried ); // The title of the row that was pressed, until the page has its own.
	const [ status, setStatus ] = useState( '' );
	const [ action, setAction ] = useState( null );
	const [ grouping, setGrouping ] = useState( false );
	const f = state.data;
	const offered = f?.offered || [];
	const first = f?.open ? offered.find( ( a ) => f.actions.includes( a.id ) && ! /accept$/.test( a.id ) ) || offered.find( ( a ) => a.id === 'file.clean' ) || offered.find( ( a ) => ! /accept$/.test( a.id ) ) : null; // Cleaning keeps a file the site may need.
	const keep = useRef( null ); // The repair stays in view with its answer when the finding is closed by it.
	if ( first ) {
		keep.current = first;
	}
	return (
		<Page
			title={ f?.title || ( ! state.error && known ) || ( state.error ? __( 'Finding', 'alastor' ) : __( 'Loading finding', 'alastor' ) ) }
			back={ { to: '/findings', label: __( 'Findings', 'alastor' ) } }
			intro={ f?.object_type === 'file' && <Path value={ f.object } copy /> }
			meta={ f && <><Severity level={ f.severity } /><Confidence level={ f.confidence } long={ f.confidence !== 'confirmed' } /><Status value={ f.status } /><span className="al-dim"><Time value={ f.first_seen } prefix={ __( 'First seen', 'alastor' ) } /></span></> }
			actions={ f && (
				<>
					<Menu label={ __( 'Change status', 'alastor' ) } size="md" variant="default" trigger={ __( 'Status', 'alastor' ) } items={ LIFE.filter( ( s ) => s !== f.status && ( s !== 'reopened' || ! f.open ) ).map( ( s ) => ( { label: statusAction( s ), onSelect: () => setStatus( s ) } ) ) } />
					<Menu size="md" variant="default" label={ __( 'More actions', 'alastor' ) } items={ [
						...offered.filter( ( a ) => a !== first ).map( ( a ) => ( { label: a.label, detail: a.description, danger: a.danger, onSelect: () => setAction( a ) } ) ),
						! f.incident && { label: __( 'Open an incident', 'alastor' ), icon: 'incidents', onSelect: () => setGrouping( true ) },
						f.incident && { label: __( 'Go to the incident', 'alastor' ), icon: 'incidents', href: `/incidents/${ f.incident.id }` },
					] } />
				</>
			) }
		>
			<Load state={ state } skeleton={ <div className="al-case"><div className="al-case__side"><Skeleton lines={ 8 } /></div><div className="al-case__main"><Skeleton lines={ 12 } /></div></div> }>{ ( data ) => <Body f={ data } first={ keep.current } onStatus={ setStatus } /> }</Load>
			<StatusDialog ids={ [ id ] } status={ status } onClose={ () => setStatus( '' ) } />
			{ action && <FindingAction key={ action.id } id={ id } action={ action } open onClose={ () => setAction( null ) } title={ action.label } /> }
			<IncidentDialog ids={ [ id ] } open={ grouping } onClose={ () => setGrouping( false ) } />
		</Page>
	);
}
