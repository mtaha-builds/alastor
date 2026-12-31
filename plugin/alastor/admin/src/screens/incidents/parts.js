/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, ConfirmAction, Dialog, ErrorState, Field, Input, Notice, Select, Tag, api, fmt, toast, useAction } from '../../kit';
import { refreshAll } from '../findings/shared';

const HOURS = () => [
	{ value: 1, label: __( '1 hour', 'alastor' ) }, { value: 4, label: __( '4 hours', 'alastor' ) }, { value: 24, label: __( '24 hours', 'alastor' ) },
	{ value: 72, label: __( '3 days', 'alastor' ) }, { value: 0, label: __( 'Until I end it', 'alastor' ) },
];

/** Starts the lockdown. The length is chosen first, because the preview depends on it. */
export function LockdownStart( { incidentId = 0, defaultHours = 24, size, variant = 'danger' } ) {
	const [ hours, setHours ] = useState( defaultHours );
	return (
		<div className="al-row">
			<Select size={ size } label={ __( 'How long', 'alastor' ) } value={ hours } onChange={ setHours } options={ HOURS() } width={ 140 } />
			<ConfirmAction
				path="/incident/lockdown/on" args={ { hours, incident_id: incidentId } } size={ size } variant={ variant } danger icon="lock"
				label={ __( 'Lock the site', 'alastor' ) } title={ __( 'Lock the site now?', 'alastor' ) }
				done={ __( 'The lockdown is on', 'alastor' ) } onDone={ refreshAll }
			/>
		</div>
	);
}

export function LockdownEnd( { size } ) {
	const end = useAction( () => api.post( '/incident/lockdown/off' ) );
	return <Button size={ size } icon="unlock" busy={ end.busy } onClick={ () => end.run().then( () => {
		toast.ok( __( 'The lockdown has ended', 'alastor' ), { detail: __( 'Everyone can sign in again.', 'alastor' ) } );
		refreshAll();
	}, toast.error ) }>{ __( 'End lockdown', 'alastor' ) }</Button>;
}

export function LockdownNote( { state } ) {
	if ( ! state?.on ) {
		return null;
	}
	return (
		<Notice tone="warning" title={ __( 'The site is locked', 'alastor' ) } actions={ <LockdownEnd size="sm" /> }>
			{ sprintf( /* translators: %s: names */ __( 'Only %s can sign in.', 'alastor' ), state.allowed.join( ', ' ) ) }{ ' ' }
			{ state.until ? sprintf( /* translators: %s: date and time */ __( 'It ends by itself on %s.', 'alastor' ), fmt.datetime( state.until ) ) : __( 'It stays on until you end it.', 'alastor' ) }
		</Notice>
	);
}

/** The owner says where another backup is. */
export function BackupConfirm( { size } ) {
	const [ open, setOpen ] = useState( false );
	const [ note, setNote ] = useState( '' );
	const save = useAction( () => api.post( '/incident/backup-confirm', { note: note.trim() } ) );
	return (
		<>
			<Button size={ size } onClick={ () => setOpen( true ) }>{ __( 'I have another backup', 'alastor' ) }</Button>
			<Dialog open={ open } onClose={ () => setOpen( false ) } size="sm" title={ __( 'Another backup', 'alastor' ) } description={ __( 'ALASTOR cannot check it. Your note counts for one day.', 'alastor' ) } onSubmit={ async () => {
				if ( note.trim() ) {
					try {
						await save.run();
						setOpen( false );
						refreshAll();
					} catch {
						// Shown below.
					}
				}
			} } footer={
				<>
					<Button onClick={ () => setOpen( false ) }>{ __( 'Cancel', 'alastor' ) }</Button>
					<Button type="submit" variant="primary" busy={ save.busy } disabled={ ! note.trim() }>{ __( 'Save', 'alastor' ) }</Button>
				</>
			}>
				<Field label={ __( 'Where it is and how old it is', 'alastor' ) }><Input value={ note } onChange={ setNote } maxLength={ 200 } placeholder={ __( 'Hosting panel, last night', 'alastor' ) } data-autofocus /></Field>
				{ save.error && <ErrorState error={ save.error } compact /> }
			</Dialog>
		</>
	);
}

const RESULT = () => ( {
	gone: [ 'ok', 'ok', __( 'Not there', 'alastor' ) ], clean: [ 'ok', 'ok', __( 'Unchanged', 'alastor' ) ], returned: [ 'critical', 'back', __( 'Came back', 'alastor' ) ],
	present: [ 'medium', 'medium', __( 'Still there', 'alastor' ) ], changed: [ 'medium', 'ask', __( 'Changed', 'alastor' ) ], unknown: [ 'neutral', 'ask', __( 'Not checkable', 'alastor' ) ],
} );
export function Result( { value } ) {
	const [ tone, shape, label ] = RESULT()[ value ] || RESULT().unknown;
	return <Tag plain tone={ tone } shape={ shape }>{ label }</Tag>;
}

const STAGE = () => ( { hour: __( '1 hour', 'alastor' ), day: __( '1 day', 'alastor' ), week: __( '7 days', 'alastor' ), now: __( 'By hand', 'alastor' ) } );
export const stageLabel = ( id ) => STAGE()[ id ] || id;

/** One line about a check, with exactly what was seen. */
export function checkText( c ) {
	if ( c.returned ) {
		return sprintf( /* translators: 1: number, 2: number */ __( '%1$d of %2$d came back', 'alastor' ), c.returned, c.total );
	}
	const rest = [
		c.present && sprintf( /* translators: %d: number */ __( '%d still there', 'alastor' ), c.present ),
		c.changed && sprintf( /* translators: %d: number */ __( '%d changed', 'alastor' ), c.changed ),
		c.unknown && sprintf( /* translators: %d: number */ __( '%d not checkable', 'alastor' ), c.unknown ),
	].filter( Boolean );
	return ( c.total === c.unknown ? __( 'Nothing could be checked', 'alastor' ) : c.total === 1 ? __( 'It did not come back', 'alastor' ) : sprintf( /* translators: %d: number */ _n( 'None of %d came back', 'None of %d came back', c.total, 'alastor' ), c.total ) ) + ( rest.length && c.total !== c.unknown ? ` (${ rest.join( ', ' ) })` : '' );
}
const checkTone = ( c ) => ( c.returned ? [ 'critical', 'back' ] : c.total === c.unknown ? [ 'neutral', 'ask' ] : c.present || c.changed ? [ 'medium', 'medium' ] : [ 'ok', 'ok' ] );

/** The three appointments of a return watch, on one line. */
export function Stages( { watch } ) {
	return (
		<ol className="al-incidents-stages">
			{ watch.stages.map( ( s ) => {
				const [ tone, shape ] = s.check ? checkTone( s.check ) : [ 'neutral', 'ask' ];
				return (
					<li key={ s.id }>
						<span className="al-incidents-stages__name">{ stageLabel( s.id ) }</span>
						<Tag plain tone={ tone } shape={ shape }>{ s.check ? checkText( s.check ) : s.skipped ? __( 'Left out: the site was not visited in time', 'alastor' ) : watch.state === 'stopped' ? __( 'Stopped', 'alastor' ) : __( 'Not yet', 'alastor' ) }</Tag>
						<span className="al-dim">{ fmt.datetime( s.check ? s.check.checked_at : s.due_at ) }</span>
					</li>
				);
			} ) }
		</ol>
	);
}
