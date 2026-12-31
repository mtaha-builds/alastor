/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Code, ConfirmAction, Dialog, Diff, ErrorState, Field, Input, KeyValue, Path, Select, Textarea, api, fmt, go, invalidate, toast, useAction, useLevel } from '../../kit';

export const refreshAll = () => invalidate( '/findings', '/incident', '/overview', '/suppressions' );

export const objectLabel = ( type ) => ( {
	file: __( 'File', 'alastor' ), user: __( 'Account', 'alastor' ), option: __( 'Option', 'alastor' ), cron: __( 'Scheduled task', 'alastor' ), post: __( 'Content', 'alastor' ), plugin: __( 'Plugin', 'alastor' ),
	theme: __( 'Theme', 'alastor' ), core: 'WordPress', setting: __( 'Setting', 'alastor' ), request: __( 'Request', 'alastor' ), url: __( 'Address', 'alastor' ),
}[ type ] || type );

export const methodLabel = ( method ) => ( {
	signature: __( 'Signature: known pattern', 'alastor' ), heuristic: __( 'Heuristic: unusual pattern', 'alastor' ), integrity: __( 'Integrity: compared with a reference', 'alastor' ), vulnerability: __( 'Known vulnerability', 'alastor' ),
	persistence: __( 'Persistence: place where code can hide', 'alastor' ), configuration: __( 'Configuration', 'alastor' ), behaviour: __( 'Behaviour: what was seen happening', 'alastor' ),
}[ method ] || method );

/** Paths break at slashes, everything else is shown as code. */
export const ObjectName = ( { type, value, short, copy } ) => ( type === 'file' ? <Path value={ value } short={ short } copy={ copy } /> : <span className="al-mono">{ value }</span> );

/**
 * A confirmed action that also shows line-by-line comparisons from the preview.
 */
export function DiffAction( { path, args, ...rest } ) {
	const [ diffs, setDiffs ] = useState( [] );
	const load = async () => {
		setDiffs( [] );
		const out = await api.preview( path, args );
		setDiffs( out.preview.diffs || ( out.preview.diff ? [ out.preview.diff ] : [] ) );
		return out;
	};
	return (
		<ConfirmAction path={ path } args={ args } preview={ load } { ...rest }>
			{ diffs.length > 0 && (
				<div className="al-stack al-findings-diffs">
					{ diffs.map( ( d, i ) => <Diff key={ i } text={ d.text } path={ d.path } from={ __( 'Now', 'alastor' ) } to={ __( 'After', 'alastor' ) } truncated={ d.truncated } maxHeight={ 340 } /> ) }
				</div>
			) }
		</ConfirmAction>
	);
}

export const WITH_LINES = [ 'integrity.restore', 'file.clean' ]; // Their previews compare the file line by line.

/** Runs one of the actions a finding offers. */
export function FindingAction( { id, action, open, onClose, onDone, ...rest } ) {
	return (
		<DiffAction
			path={ `/incident/findings/${ id }/actions/${ action.id }` }
			label={ action.label }
			confirmLabel={ action.label }
			danger={ action.danger }
			wide={ WITH_LINES.includes( action.id ) }
			open={ open }
			onClose={ onClose }
			onDone={ ( out ) => {
				refreshAll();
				onDone?.( out );
			} }
			{ ...rest }
		/>
	);
}

const STATUS_TEXT = () => ( {
	acknowledged: [ __( 'Acknowledge', 'alastor' ), __( 'You have seen it. It stays open.', 'alastor' ) ],
	investigating: [ __( 'Mark as investigating', 'alastor' ), __( 'Somebody is working on it. It stays open.', 'alastor' ) ],
	resolved: [ __( 'Mark as resolved', 'alastor' ), __( 'It opens again if a check finds it once more. This does not change anything on the site.', 'alastor' ) ],
	dismissed: [ __( 'Dismiss', 'alastor' ), __( 'For false alarms and accepted risks. ALASTOR stops reporting it for the time you choose.', 'alastor' ) ],
	reopened: [ __( 'Open again', 'alastor' ), __( 'It counts as open again.', 'alastor' ) ],
} );
export const statusAction = ( status ) => STATUS_TEXT()[ status ]?.[ 0 ] || status;

/** Changes the status of one or more findings. A dismissal needs a reason. */
export function StatusDialog( { ids, status, onClose, onDone } ) {
	const [ reason, setReason ] = useState( '' );
	const [ days, setDays ] = useState( 0 );
	useEffect( () => {
		setReason( '' );
		setDays( 0 );
	}, [ status ] );
	const save = useAction( () => api.post( '/findings/bulk', { ids, status, reason: reason.trim(), days } ) );
	const dismiss = status === 'dismissed';
	const submit = async () => {
		if ( dismiss && ! reason.trim() ) {
			return;
		}
		try {
			const out = await save.run();
			/* translators: %s: number of findings */
			toast.ok( sprintf( _n( '%s finding updated', '%s findings updated', out.changed, 'alastor' ), fmt.number( out.changed ) ) );
			refreshAll();
			onClose();
			onDone?.();
		} catch {
			// Shown in the dialog.
		}
	};
	const [ title, text ] = STATUS_TEXT()[ status ] || [];
	return (
		<Dialog open={ !! status } onClose={ onClose } locked={ save.busy } onSubmit={ submit } size="sm" title={ title } description={ ids.length > 1
			/* translators: %s: number of findings */
			? `${ sprintf( /* translators: %s: number of findings */ _n( '%s finding.', '%s findings.', ids.length, 'alastor' ), fmt.number( ids.length ) ) } ${ text }` : text } footer={
			<>
				<Button onClick={ onClose } disabled={ save.busy }>{ __( 'Cancel', 'alastor' ) }</Button>
				<Button type="submit" variant="primary" busy={ save.busy } disabled={ dismiss && ! reason.trim() }>{ title }</Button>
			</>
		}>
			<div className="al-stack">
				<Field label={ __( 'Reason', 'alastor' ) } required={ dismiss } optional={ ! dismiss } help={ __( 'Kept in the activity log.', 'alastor' ) }>
					<Textarea rows={ 3 } value={ reason } onChange={ setReason } maxLength={ 1000 } data-autofocus />
				</Field>
				{ dismiss && (
					<Field label={ __( 'For how long', 'alastor' ) }>
						<Select value={ days } onChange={ setDays } options={ [ { value: 0, label: __( 'Until I open it again', 'alastor' ) }, { value: 30, label: __( '30 days', 'alastor' ) }, { value: 90, label: __( '90 days', 'alastor' ) }, { value: 365, label: __( '1 year', 'alastor' ) } ] } />
					</Field>
				) }
				{ save.error && <ErrorState error={ save.error } compact /> }
			</div>
		</Dialog>
	);
}

/** Opens an incident with these findings and goes there. */
export function IncidentDialog( { ids, open, onClose, suggested = '' } ) {
	const [ title, setTitle ] = useState( suggested );
	useEffect( () => setTitle( suggested ), [ suggested, open ] );
	const save = useAction( () => api.post( '/incidents', { title: title.trim(), finding_ids: ids } ) );
	const submit = async () => {
		try {
			const out = await save.run();
			refreshAll();
			onClose();
			go( `/incidents/${ out.id }` );
		} catch {
			// Shown in the dialog.
		}
	};
	return (
		<Dialog open={ open } onClose={ onClose } locked={ save.busy } onSubmit={ submit } size="sm" title={ __( 'Open an incident', 'alastor' ) } description={ sprintf(
			/* translators: %s: number of findings */
			_n( '%s finding goes in. Its evidence is kept before anything is changed.', '%s findings go in. Their evidence is kept before anything is changed.', ids.length, 'alastor' ), fmt.number( ids.length ) ) } footer={
			<>
				<Button onClick={ onClose } disabled={ save.busy }>{ __( 'Cancel', 'alastor' ) }</Button>
				<Button type="submit" variant="primary" busy={ save.busy }>{ __( 'Open incident', 'alastor' ) }</Button>
			</>
		}>
			<div className="al-stack">
				<Field label={ __( 'Title', 'alastor' ) } optional help={ __( 'Left empty, it gets the title of the first finding.', 'alastor' ) }>
					<Input value={ title } onChange={ setTitle } maxLength={ 190 } data-autofocus />
				</Field>
				{ save.error && <ErrorState error={ save.error } compact /> }
			</div>
		</Dialog>
	);
}

const CODE_KEYS = [ 'code', 'excerpt', 'snippet', 'content', 'match', 'text', 'sample' ];
const nameOf = ( key ) => {
	const text = String( key ).replace( /_/g, ' ' );
	return text.charAt( 0 ).toUpperCase() + text.slice( 1 );
};
const isLong = ( key, v ) => typeof v === 'string' && ( CODE_KEYS.includes( key ) || v.includes( '\n' ) || v.length > 140 );
const plain = ( key, v ) => {
	if ( typeof v === 'boolean' ) {
		return v ? __( 'Yes', 'alastor' ) : __( 'No', 'alastor' );
	}
	if ( typeof v === 'number' && /(_at|time|date|modified|registered)$/.test( key ) && v > 1e9 && v < 1e10 ) {
		return fmt.datetime( v );
	}
	return <span className={ typeof v === 'number' ? undefined : 'al-mono' }>{ String( v ) }</span>;
};

const LISTED = 20;
/** 4, 5, 6, 9 becomes 4–6, 9. Other lists stay as they are. */
const ranges = ( items ) => {
	if ( items.length <= LISTED || ! items.every( Number.isInteger ) ) {
		return items;
	}
	const out = [];
	[ ...items ].sort( ( a, b ) => a - b ).forEach( ( n ) => {
		const last = out[ out.length - 1 ];
		if ( last && n <= last[ 1 ] + 1 ) {
			last[ 1 ] = n;
		} else {
			out.push( [ n, n ] );
		}
	} );
	return out.map( ( [ a, b ] ) => ( a === b ? a : `${ a }\u2013${ b }` ) );
};

function Values( { items } ) {
	const [ all, setAll ] = useState( false );
	const list = ranges( items );
	return (
		<>
			<ul className="al-findings-list">{ ( all ? list : list.slice( 0, LISTED ) ).map( ( i, n ) => <li key={ n } className="al-mono">{ String( i ) }</li> ) }</ul>
			{ ! all && list.length > LISTED && <div><Button variant="link" onClick={ () => setAll( true ) }>{ sprintf( /* translators: %s: number of lines */ __( 'Show all %s', 'alastor' ), fmt.number( list.length ) ) }</Button></div> }
		</>
	);
}

/** Evidence of any module: code as code, facts as a list, lists one below the other. */
export function EvidenceView( { data } ) {
	const H = `h${ useLevel() }`;
	const all = Object.entries( data || {} ).filter( ( [ k, v ] ) => k !== 'block' && k !== 'shortened' && v !== null && v !== '' && ! ( Array.isArray( v ) && ! v.length ) );
	const line = Number( Array.isArray( data?.line ) ? data.line[ 0 ] : data?.line || data?.lines?.[ 0 ] ) || 1;
	const facts = all.filter( ( [ k, v ] ) => typeof v !== 'object' && ! isLong( k, v ) );
	const lists = all.filter( ( [ , v ] ) => typeof v === 'object' );
	return (
		<div className="al-stack">
			{ facts.length > 0 && <KeyValue items={ facts.map( ( [ k, v ] ) => ( { key: k, label: nameOf( k ), value: plain( k, v ) } ) ) } /> }
			{ all.filter( ( [ k, v ] ) => isLong( k, v ) ).map( ( [ k, v ] ) => <Code key={ k } block label={ nameOf( k ) } start={ line } wrap maxHeight={ 320 }>{ v }</Code> ) }
			{ lists.map( ( [ k, v ] ) => {
				const items = Array.isArray( v ) ? v : [ v ];
				return (
					<div key={ k } className="al-stack al-stack--tight">
						<H className="al-findings-sub">{ nameOf( k ) }</H>
						{ items.every( ( i ) => typeof i !== 'object' )
							? <Values items={ items } />
							: items.map( ( i, n ) => <div key={ n } className="al-findings-item"><EvidenceView data={ typeof i === 'object' ? i : { value: i } } /></div> ) }
					</div>
				);
			} ) }
			{ data?.shortened && <p className="al-dim">{ __( 'The evidence was longer than 8 KB and was cut.', 'alastor' ) }</p> }
			{ ! all.length && <p className="al-dim">{ __( 'This check stores no further evidence.', 'alastor' ) }</p> }
		</div>
	);
}

export const EVIDENCE_WHY = ( why ) => ( { collected: __( 'When it was added to an incident', 'alastor' ), before_change: __( 'Before a change', 'alastor' ), after: __( 'After the clean-up', 'alastor' ) }[ why ] || why );
