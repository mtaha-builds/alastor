/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Button, Checkbox, Dialog, Field, Filter, Input, KeyValue, Link, Section, Select, Severity, Status, Textarea, Timeline, fmt } from '../../kit';
import { ObjectName } from '../findings/shared';
import { Priority, REMINDERS } from './parts';

function Edit( { t, info, open, onClose, change } ) {
	const [ v, setV ] = useState( {} );
	useEffect( () => {
		if ( open ) {
			setV( { title: t.title, kind: t.kind, impact: t.impact, priority: t.priority_own ? t.priority : 'auto', due: t.due_input, remind: t.remind } );
		}
	}, [ open ] ); // eslint-disable-line react-hooks/exhaustive-deps
	const set = ( id ) => ( value ) => setV( ( old ) => ( { ...old, [ id ]: value } ) );
	const save = async () => {
		if ( await change.run( 'edit', '', { ...v, remind: Number( v.remind ) }, __( 'Saved', 'alastor' ), 'put' ) ) {
			onClose();
		}
	};
	return (
		<Dialog open={ open } onClose={ onClose } title={ __( 'Edit ticket', 'alastor' ) } onSubmit={ save } locked={ change.busy === 'edit' } footer={
			<>
				<Button onClick={ onClose }>{ __( 'Cancel', 'alastor' ) }</Button>
				<Button type="submit" variant="primary" busy={ change.busy === 'edit' }>{ __( 'Save', 'alastor' ) }</Button>
			</>
		}>
			{ v.impact && (
				<div className="al-stack">
					<Field label={ __( 'Title', 'alastor' ) } required><Input value={ v.title } onChange={ set( 'title' ) } maxLength={ 190 } required /></Field>
					<Field label={ __( 'About', 'alastor' ) }><Select value={ v.kind } onChange={ set( 'kind' ) } options={ info.kinds } /></Field>
					<Field group label={ __( 'Damage that you see', 'alastor' ) }><div className="al-stack al-stack--tight">{ info.impacts.map( ( i ) => <Checkbox key={ i.value } label={ i.label } checked={ v.impact.includes( i.value ) } onChange={ ( on ) => set( 'impact' )( on ? [ ...v.impact, i.value ] : v.impact.filter( ( x ) => x !== i.value ) ) } /> ) }</div></Field>
					<Field label={ __( 'Priority', 'alastor' ) } help={ __( 'By the rules, it follows the findings and the damage.', 'alastor' ) }><Select value={ v.priority } onChange={ set( 'priority' ) } options={ [ { value: 'auto', label: __( 'By the rules', 'alastor' ) }, ...info.rules.map( ( r ) => ( { value: r.level, label: r.label } ) ) ] } /></Field>
					<div className="al-columns al-desk-fields">
						<Field label={ __( 'Due', 'alastor' ) } optional help={ __( 'You set it yourself. In the time zone of the site.', 'alastor' ) }><Input type="datetime-local" value={ v.due } onChange={ set( 'due' ) } /></Field>
						<Field label={ __( 'Reminder', 'alastor' ) }><Select value={ v.remind } onChange={ set( 'remind' ) } options={ REMINDERS() } /></Field>
					</div>
				</div>
			) }
		</Dialog>
	);
}

function Tasks( { t, change, closed } ) {
	const [ title, setTitle ] = useState( '' );
	const [ due, setDue ] = useState( '' );
	const add = async ( e ) => {
		e.preventDefault();
		if ( title.trim() && await change.run( 'task', 'tasks', { title, due }, __( 'Task added', 'alastor' ) ) ) {
			setTitle( '' );
			setDue( '' );
		}
	};
	return (
		<Section title={ __( 'Tasks', 'alastor' ) }>
			<div className="al-stack">
				{ t.tasks.length > 0 ? (
					<ul className="al-desk-rows">
						{ t.tasks.map( ( k ) => (
							<li key={ k.id }>
								<Checkbox checked={ !! k.done_at } disabled={ closed || !! change.busy } label={ k.title } onChange={ ( on ) => change.run( `k${ k.id }`, `tasks/${ k.id }`, { do: on ? 'done' : 'undone' } ) }
									help={ k.done_at ? sprintf( /* translators: 1: person, 2: date */ __( 'Done by %1$s, %2$s', 'alastor' ), k.done_by, fmt.datetime( k.done_at ) ) : k.due_at ? sprintf( /* translators: %s: date */ __( 'Due %s', 'alastor' ), fmt.datetime( k.due_at ) ) : undefined } />
								{ ! closed && <Button size="sm" variant="quiet" icon="trash" label={ sprintf( /* translators: %s: task */ __( 'Remove task: %s', 'alastor' ), k.title ) } onClick={ () => change.run( `r${ k.id }`, `tasks/${ k.id }`, { do: 'remove' } ) } /> }
							</li>
						) ) }
					</ul>
				) : <p className="al-dim">{ __( 'No tasks yet.', 'alastor' ) }</p> }
				{ ! closed && (
					<form className="al-desk-add" onSubmit={ add }>
						<Field label={ __( 'New task', 'alastor' ) }><Input value={ title } onChange={ setTitle } maxLength={ 255 } /></Field>
						<Field label={ __( 'Due', 'alastor' ) } optional><Input type="datetime-local" value={ due } onChange={ setDue } /></Field>
						<Button type="submit" busy={ change.busy === 'task' } disabled={ ! title.trim() }>{ __( 'Add task', 'alastor' ) }</Button>
					</form>
				) }
			</div>
		</Section>
	);
}

const KINDS = () => ( { note: __( 'Notes', 'alastor' ), change: __( 'Changes', 'alastor' ), task: __( 'Tasks', 'alastor' ), answer: __( 'Answers of helpers', 'alastor' ), message: __( 'Messages to helpers', 'alastor' ), invite: __( 'Invitations', 'alastor' ), visit: __( 'Visits', 'alastor' ), mail: __( 'Email', 'alastor' ), record: __( 'Records', 'alastor' ), statement: __( 'Statements', 'alastor' ) } );

export function History( { t } ) {
	const [ kinds, setKinds ] = useState( [] );
	const [ count, setCount ] = useState( 50 );
	const names = KINDS();
	const list = t.history.filter( ( h ) => ! kinds.length || kinds.includes( h.kind ) );
	return (
		<div className="al-stack">
			<div className="al-row"><Filter multiple label={ __( 'Show', 'alastor' ) } value={ kinds } onChange={ setKinds } options={ Object.keys( names ).map( ( k ) => ( { value: k, label: names[ k ], count: t.history.filter( ( h ) => h.kind === k ).length } ) ) } /></div>
			<Timeline items={ list.slice( 0, count ).map( ( h ) => ( {
				id: h.id, time: h.created_at, title: h.title, actor: h.actor,
				body: ( h.detail || h.data?.ip ) && <>{ h.detail && <p className="al-desk-text">{ h.detail }</p> }{ h.data?.ip && <p className="al-dim al-mono al-desk-visit">{ h.data.ip }{ h.data.browser && `, ${ h.data.browser }` }</p> }</>,
			} ) ) } />
			{ list.length > count && <div><Button onClick={ () => setCount( count + 100 ) }>{ __( 'Show more', 'alastor' ) }</Button></div> }
			{ t.history_total > t.history.length && <p className="al-dim">{ sprintf( /* translators: 1: number shown, 2: number of all */ __( 'The newest %1$s of %2$s entries are loaded.', 'alastor' ), fmt.number( t.history.length ), fmt.number( t.history_total ) ) }</p> }
		</div>
	);
}

export default function Work( { t, info, change, closed } ) {
	const [ edit, setEdit ] = useState( false );
	const [ note, setNote ] = useState( '' );
	const put = ( name, body ) => change.run( name, '', body, __( 'Saved', 'alastor' ), 'put' );
	const add = async ( e ) => {
		e.preventDefault();
		if ( note.trim() && await change.run( 'note', 'note', { text: note }, __( 'Note added', 'alastor' ) ) ) {
			setNote( '' );
		}
	};
	return (
		<div className="al-desk-work">
			<div className="al-stack al-stack--loose">
				<Tasks t={ t } change={ change } closed={ closed } />
				{ t.findings.length > 0 && (
					<Section title={ __( 'Findings', 'alastor' ) }>
						<ul className="al-desk-rows">
							{ t.findings.map( ( f ) => (
								<li key={ f.id }>
									<div className="al-desk-finding"><Link to={ `/findings/${ f.id }` } quiet>{ f.title }</Link><ObjectName type={ f.object_type } value={ f.object } short /></div>
									<div className="al-row"><Severity level={ f.severity } /><Status value={ f.status } /></div>
								</li>
							) ) }
						</ul>
					</Section>
				) }
				<Section title={ __( 'Notes', 'alastor' ) } description={ __( 'Helpers from outside do not see them.', 'alastor' ) }>
					<div className="al-stack">
						{ ! closed && (
							<form className="al-stack" onSubmit={ add }>
								<Field label={ __( 'New note', 'alastor' ) }><Textarea rows={ 3 } value={ note } onChange={ setNote } maxLength={ 8000 } /></Field>
								<div><Button type="submit" busy={ change.busy === 'note' } disabled={ ! note.trim() }>{ __( 'Add note', 'alastor' ) }</Button></div>
							</form>
						) }
						<ul className="al-desk-notes">
							{ t.history.filter( ( h ) => h.kind === 'note' ).map( ( h ) => <li key={ h.id }><p className="al-dim">{ h.actor }, { fmt.datetime( h.created_at ) }</p><p className="al-desk-text">{ h.detail }</p></li> ) }
						</ul>
					</div>
				</Section>
			</div>
			<aside className="al-stack" aria-label={ __( 'Details', 'alastor' ) }>
				{ ! closed && (
					<>
						<Field label={ __( 'Status', 'alastor' ) }><Select value={ t.status } disabled={ !! change.busy } onChange={ ( status ) => put( 'status', { status } ) } options={ info.statuses } /></Field>
						<Field label={ __( 'Person in charge', 'alastor' ) } help={ info.people.length < 2 ? __( 'Only accounts that may open ALASTOR can be chosen.', 'alastor' ) : undefined }><Select value={ t.assignee_id } disabled={ !! change.busy } onChange={ ( id ) => put( 'person', { assignee_id: Number( id ) } ) } options={ [ { value: 0, label: __( 'Nobody yet', 'alastor' ) }, ...info.people.map( ( p ) => ( { value: p.id, label: p.name } ) ) ] } /></Field>
					</>
				) }
				<div>
					<p className="al-row"><strong>{ __( 'Priority', 'alastor' ) }</strong><Priority level={ t.priority } label={ t.priority_label } /></p>
					{ t.priority_own ? <p className="al-dim">{ sprintf( /* translators: %s: priority */ __( 'Set by a person. By the rules it would be: %s.', 'alastor' ), t.suggested.label ) }</p> : null }
					<ul className="al-bullets al-dim">{ t.suggested.why.map( ( w ) => <li key={ w }>{ w }</li> ) }</ul>
				</div>
				<KeyValue items={ [
					{ label: __( 'Due', 'alastor' ), value: t.due_at ? fmt.datetime( t.due_at ) : __( 'Not set', 'alastor' ) },
					t.due_at && { label: __( 'Reminder', 'alastor' ), value: REMINDERS().find( ( r ) => r.value === t.remind )?.label },
					t.incident && { label: __( 'Incident', 'alastor' ), value: <Link to={ `/incidents/${ t.incident.id }` }>{ t.incident.title }</Link> },
					{ label: __( 'Created', 'alastor' ), value: `${ fmt.datetime( t.created_at ) }, ${ t.created_by }` },
				].filter( Boolean ) } />
				{ ! closed && <div><Button size="sm" icon="edit" onClick={ () => setEdit( true ) }>{ __( 'Edit', 'alastor' ) }</Button></div> }
			</aside>
			<Edit t={ t } info={ info } open={ edit } onClose={ () => setEdit( false ) } change={ change } />
		</div>
	);
}
