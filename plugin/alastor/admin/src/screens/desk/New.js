/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { Button, Checkbox, Dialog, ErrorState, Field, Input, Radios, Select, Textarea, api, go, toast, useAction, useApi } from '../../kit';
import { REMINDERS, refresh } from './parts';

const EMPTY = { title: '', kind: 'hacked', impact: [], text: '', assignee_id: 0, due: '', remind: 60, record: true, backup: false, incident_id: 0, finding_ids: [] };

export default function NewTicket( { info, open, onClose } ) {
	const [ v, setV ] = useState( EMPTY );
	const set = ( id ) => ( value ) => setV( ( old ) => ( { ...old, [ id ]: value } ) );
	const save = useAction( ( body ) => api.post( '/desk/tickets', body, { timeout: 120000 } ) );
	const incidents = useApi( open && info.incident ? '/incidents' : null, { params: { status: 'open', per_page: 50 } } );
	const findings = useApi( open && v.kind === 'finding' ? '/findings' : null, { params: { per_page: 50, orderby: 'severity', order: 'desc', status: [ 'new', 'acknowledged', 'investigating', 'reopened' ] } } );
	useEffect( () => {
		if ( open ) {
			setV( { ...EMPTY, assignee_id: info.me } );
			save.reset();
		}
	}, [ open ] ); // eslint-disable-line react-hooks/exhaustive-deps
	const hacked = v.kind === 'hacked';
	const cases = incidents.data?.items || [];
	const submit = () => save.run( { ...v, assignee_id: Number( v.assignee_id ), remind: Number( v.remind ), incident_id: Number( v.incident_id ), record: hacked && v.record, backup: hacked && v.record && v.backup, finding_ids: v.kind === 'finding' ? v.finding_ids : [] } ).then( ( out ) => {
		refresh();
		if ( out.record_error ) {
			toast.error( out.record_error );
		} else {
			toast.ok( __( 'Ticket created', 'alastor' ) );
		}
		onClose();
		go( `/desk/${ out.id }` );
	}, () => {} );
	const wrong = save.error?.fields || {};
	const items = findings.data?.items || [];
	return (
		<Dialog open={ open } onClose={ onClose } size="lg" title={ __( 'New ticket', 'alastor' ) } locked={ save.busy } onSubmit={ submit } footer={
			<>
				<Button onClick={ onClose } disabled={ save.busy }>{ __( 'Cancel', 'alastor' ) }</Button>
				<Button type="submit" variant="primary" busy={ save.busy }>{ __( 'Create ticket', 'alastor' ) }</Button>
			</>
		}>
			<div className="al-stack al-desk-kinds">
				<Field group label={ __( 'What is it about?', 'alastor' ) }><Radios value={ v.kind } onChange={ set( 'kind' ) } options={ info.kinds } /></Field>
				<Field label={ __( 'Title', 'alastor' ) } required error={ wrong.title }><Input value={ v.title } onChange={ set( 'title' ) } maxLength={ 190 } required data-autofocus /></Field>
				{ v.kind === 'finding' && (
					<Field group label={ __( 'Findings', 'alastor' ) } help={ findings.data && ! items.length ? __( 'No finding is open.', 'alastor' ) : undefined }>
						<div className="al-desk-pick" tabIndex={ 0 } role="group" aria-label={ __( 'Findings', 'alastor' ) }>
							{ items.map( ( f ) => <Checkbox key={ f.id } label={ f.title } help={ f.object } checked={ v.finding_ids.includes( f.id ) } onChange={ ( on ) => set( 'finding_ids' )( on ? [ ...v.finding_ids, f.id ] : v.finding_ids.filter( ( x ) => x !== f.id ) ) } /> ) }
						</div>
					</Field>
				) }
				<Field group label={ __( 'Damage that you see', 'alastor' ) } optional help={ __( 'It decides the priority. You can change both later.', 'alastor' ) }>
					<div className="al-stack al-stack--tight">{ info.impacts.map( ( i ) => <Checkbox key={ i.value } label={ i.label } checked={ v.impact.includes( i.value ) } onChange={ ( on ) => set( 'impact' )( on ? [ ...v.impact, i.value ] : v.impact.filter( ( x ) => x !== i.value ) ) } /> ) }</div>
				</Field>
				<Field label={ __( 'What happened?', 'alastor' ) } optional help={ __( 'When you noticed it, and what changed before. No passwords.', 'alastor' ) }><Textarea rows={ 3 } value={ v.text } onChange={ set( 'text' ) } maxLength={ 8000 } /></Field>
				{ cases.length > 0 && <Field label={ __( 'Incident', 'alastor' ) } optional><Select value={ v.incident_id } onChange={ set( 'incident_id' ) } options={ [ { value: 0, label: __( 'None', 'alastor' ) }, ...cases.map( ( c ) => ( { value: c.id, label: c.title } ) ) ] } /></Field> }
				<div className="al-columns al-desk-fields">
					<Field label={ __( 'Person in charge', 'alastor' ) }><Select value={ v.assignee_id } onChange={ set( 'assignee_id' ) } options={ [ { value: 0, label: __( 'Nobody yet', 'alastor' ) }, ...info.people.map( ( p ) => ( { value: p.id, label: p.name } ) ) ] } /></Field>
					<Field label={ __( 'Due', 'alastor' ) } optional error={ wrong.due }><Input type="datetime-local" value={ v.due } onChange={ set( 'due' ) } /></Field>
					{ v.due && <Field label={ __( 'Reminder', 'alastor' ) }><Select value={ v.remind } onChange={ set( 'remind' ) } options={ REMINDERS() } /></Field> }
				</div>
				{ hacked && (
					<Field group label={ __( 'Record before the clean-up', 'alastor' ) }>
						<div className="al-stack al-stack--tight">
							<Checkbox checked={ v.record } onChange={ set( 'record' ) } label={ __( 'Make the record now', 'alastor' ) } help={ __( 'Until a record exists, ALASTOR holds back its repair buttons, so that the traces are kept.', 'alastor' ) } />
							{ info.backup && <Checkbox checked={ v.record && v.backup } disabled={ ! v.record } onChange={ set( 'backup' ) } label={ __( 'Make a backup first', 'alastor' ) } help={ __( 'It holds the site as it is now, harmful code included. Do not restore it later without cleaning.', 'alastor' ) } /> }
						</div>
					</Field>
				) }
				{ save.error && ! wrong.title && ! wrong.due && <ErrorState error={ save.error } compact /> }
			</div>
		</Dialog>
	);
}
