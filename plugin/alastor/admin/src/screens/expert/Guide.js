/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Ask, Button, Code, ConfirmAction, DataTable, Field, Input, KeyValue, Load, Mark, Notice, Section, Skeleton, Tag, Textarea, Time, api, fmt, invalidate, toast, useAction, useApi, useUnsaved } from '../../kit';

const MARKS = { done: [ 'ok', 'ok' ], todo: [ 'neutral', 'low' ], unknown: [ 'medium', 'ask' ] };

function Now( { now } ) {
	if ( now.urgent > 0 ) {
		return (
			<Notice tone="warning" title={
				/* translators: %d: number of findings */
				sprintf( _n( '%d critical or high finding is open', '%d critical or high findings are open', now.urgent, 'alastor' ), now.urgent )
			} actions={ <Button size="sm" href="/findings">{ __( 'Open Findings', 'alastor' ) }</Button> }>
				{ __( 'A finding is something to look at. It does not prove that the site was hacked.', 'alastor' ) }
			</Notice>
		);
	}
	return (
		<Notice title={ now.scan_at ? __( 'No critical or high finding is open', 'alastor' ) : __( 'ALASTOR has not scanned this site yet', 'alastor' ) }>
			{ now.scan_at ? <>{ __( 'The last scan finished', 'alastor' ) } <Time value={ now.scan_at } />. { __( 'A scan finds what its rules know, so trust your own eyes too.', 'alastor' ) }</> : __( 'So it cannot say whether something is wrong. You can open the guide anyway.', 'alastor' ) }
		</Notice>
	);
}

function Start( { data, onChange } ) {
	const [ noticed, setNoticed ] = useState( '' );
	const start = useAction( () => api.post( '/expert/start', { noticed } ) );
	const submit = ( e ) => {
		e.preventDefault();
		start.run().then( onChange, () => {} );
	};
	return (
		<>
			<div className="al-stack al-stack--loose">
				<Now now={ data.now } />
				<form className="al-stack al-expert-form" onSubmit={ submit }>
					<Field label={ __( 'When did you notice the problem?', 'alastor' ) } optional error={ start.error && ( start.error.fields.noticed || start.error.message || start.error.hint ) }
						help={ __( 'In the time zone of the site. Leave it empty for now. What happened after this time counts as done, for example a new password.', 'alastor' ) }>
						<Input type="datetime-local" value={ noticed } onChange={ setNoticed } width={ 240 } />
					</Field>
					<div><Button type="submit" variant="primary" busy={ start.busy }>{ __( 'Open the guide', 'alastor' ) }</Button></div>
				</form>
			</div>
			<Section title={ __( 'Signs of a hacked site', 'alastor' ) }>
				<ul className="al-bullets">
					<li>{ __( 'Visitors are sent to other sites, or see adverts and pages you did not make.', 'alastor' ) }</li>
					<li>{ __( 'A browser, a search engine or your host warns about the site.', 'alastor' ) }</li>
					<li>{ __( 'There are administrators, plugins or files that nobody knows.', 'alastor' ) }</li>
					<li>{ __( 'The site sends mail you did not write, or you cannot sign in any more.', 'alastor' ) }</li>
				</ul>
			</Section>
			<Section title={ __( 'What the guide covers', 'alastor' ) }>
				<ol className="al-expert-phases">
					{ data.phases.map( ( p ) => <li key={ p.id }><strong>{ p.title }</strong><span className="al-dim">{ p.text }</span></li> ) }
				</ol>
			</Section>
		</>
	);
}

function Notes( { saved, onChange } ) {
	const [ text, setText ] = useState( saved );
	const [ leave, setLeave ] = useState( null );
	const dirty = text !== saved;
	const save = useAction( () => api.post( '/expert/notes', { text } ) );
	useUnsaved( dirty, ( proceed ) => setLeave( () => proceed ) );
	const run = () => save.run().then( ( data ) => {
		setText( data.notes );
		onChange( data );
		toast.ok( __( 'Notes saved', 'alastor' ) );
	}, () => {} );
	return (
		<div className="al-stack al-stack--tight">
			<Field label={ __( 'My notes', 'alastor' ) } error={ save.error && ( save.error.message || save.error.title ) } help={ __( 'Stored on this site only. Do not write passwords here.', 'alastor' ) }>
				<Textarea rows={ 6 } value={ text } maxLength={ 8000 } onChange={ setText } />
			</Field>
			<div><Button size="sm" busy={ save.busy } disabled={ ! dirty } onClick={ run }>{ __( 'Save notes', 'alastor' ) }</Button></div>
			<Ask open={ !! leave } title={ __( 'Leave without saving your notes?', 'alastor' ) } confirmLabel={ __( 'Leave', 'alastor' ) } danger onClose={ () => setLeave( null ) } onConfirm={ () => {
				leave();
				setLeave( null );
			} }>{ __( 'The changes to your notes would be lost.', 'alastor' ) }</Ask>
		</div>
	);
}

const Accounts = ( { rows } ) => (
	<DataTable dense label={ __( 'Administrator accounts', 'alastor' ) } rows={ rows } perPage={ 10 } rowLabel={ ( r ) => r.login } columns={ [
		{ id: 'login', label: __( 'Account', 'alastor' ), sortable: true, render: ( r ) => <span className="al-row">{ r.login }{ r.new && <Tag tone="high" shape="dot">{ __( 'Created since then', 'alastor' ) }</Tag> }</span> },
		{ id: 'registered', label: __( 'Created', 'alastor' ), sortable: true, priority: 2, nowrap: true, render: ( r ) => fmt.date( r.registered ) },
		{ id: 'changed_at', label: __( 'New password seen', 'alastor' ), sortable: true, priority: 2, nowrap: true, render: ( r ) => ( r.changed_at ? <Time value={ r.changed_at } /> : <span className="al-dim">{ __( 'No', 'alastor' ) }</span> ) },
		{ id: 'app_passwords', label: __( 'Application passwords', 'alastor' ), sortable: true, priority: 3, align: 'end', render: ( r ) => fmt.number( r.app_passwords ) },
	] } />
);

function Step( { step, data, onChange } ) {
	const [ tone, shape ] = MARKS[ step.state ];
	const done = step.state === 'done';
	const [ open, setOpen ] = useState( ! done );
	const tick = useAction( ( value ) => api.post( `/expert/steps/${ step.id }`, { done: value } ) );
	const set = ( value ) => tick.run( value ).then( ( next ) => {
		setOpen( ! value );
		onChange( next );
	}, toast.error );
	const state = { done: step.proof === 'owner' ? __( 'Ticked by you', 'alastor' ) : __( 'Seen by ALASTOR', 'alastor' ), todo: __( 'Not done', 'alastor' ), unknown: __( 'ALASTOR cannot tell', 'alastor' ) }[ step.state ];
	return (
		<li className={ `al-expert-step is-${ step.state }` }>
			<span className={ `al-expert-step__mark al-tone--${ tone }` }><Mark shape={ shape } /></span>
			<div className="al-stack al-stack--tight">
				<div className="al-expert-step__head">
					<h3>
						<button type="button" className="al-expert-step__title" aria-expanded={ open } onClick={ () => setOpen( ! open ) }>{ step.title }</button>
						{ step.optional && <span className="al-dim"> { __( '(if it applies)', 'alastor' ) }</span> }
					</h3>
					<span className={ `al-expert-step__state al-tone--${ tone }` }>{ state }</span>
				</div>
				{ step.text && <p>{ step.text }</p> }
				{ done && step.proof === 'owner' && <p className="al-dim">{ step.done_by && `${ step.done_by }, ` }<Time value={ step.done_at } /></p> }
				{ open && (
					<div className="al-stack">
						<p className="al-dim">{ step.why }</p>
						{ step.how.length > 0 && <ul className="al-bullets">{ step.how.map( ( h ) => <li key={ h }>{ h }</li> ) }</ul> }
						{ step.id === 'record' && <Notes saved={ data.notes } onChange={ onChange } /> }
						{ step.id === 'host_ask' && <Code block wrap label={ __( 'Message to your host', 'alastor' ) }>{ data.host }</Code> }
						{ step.id === 'data' && <KeyValue items={ data.people.map( ( p ) => ( { label: p.label, value: fmt.number( p.value ) } ) ) } /> }
						{ step.accounts.length > 0 && <Accounts rows={ step.accounts } /> }
					</div>
				) }
				{ ( open || ! done ) && ( step.link || step.manual ) && (
					<div className="al-row">
						{ step.link && <Button size="sm" href={ step.link }>{ step.link_label }</Button> }
						{ step.manual && ! done && <Button size="sm" variant="quiet" icon="check" busy={ tick.busy } onClick={ () => set( true ) }>{ __( 'I have done this', 'alastor' ) }</Button> }
						{ step.manual && done && <Button size="sm" variant="quiet" icon="undo" busy={ tick.busy } onClick={ () => set( false ) }>{ __( 'Not done after all', 'alastor' ) }</Button> }
					</div>
				) }
			</div>
		</li>
	);
}

function Open( { data, state } ) {
	const { counts } = data;
	return (
		<>
			<div className="al-stack">
				<div className="al-row al-row--between">
					<p>
						<strong>
							{ sprintf( /* translators: 1: steps done, 2: all needed steps */ __( '%1$d of %2$d steps done', 'alastor' ), counts.done, counts.needed ) }
						</strong>{ ' ' }
						<span className="al-dim">
							{ sprintf( /* translators: %d: number of steps */ _n( '%d seen by ALASTOR.', '%d seen by ALASTOR.', counts.seen, 'alastor' ), counts.seen ) } { __( 'Problem noticed', 'alastor' ) } <Time value={ data.noticed_at } />.
						</span>
					</p>
					<div className="al-row">
						<Button size="sm" icon="refresh" busy={ state.refreshing } onClick={ () => state.reload() }>{ __( 'Check again', 'alastor' ) }</Button>
						<Button size="sm" icon="file" href="/expert/case">{ __( 'Make a case file', 'alastor' ) }</Button>
						<ConfirmAction size="sm" variant="quiet" path="/expert/end" label={ __( 'End the guide', 'alastor' ) } title={ __( 'End the guide?', 'alastor' ) } danger onDone={ () => invalidate( '/expert', '/overview' ) } />
					</div>
				</div>
				<Now now={ data.now } />
			</div>
			{ data.phases.map( ( phase ) => {
				const steps = data.steps.filter( ( s ) => s.phase === phase.id );
				return (
					<Section key={ phase.id } title={ phase.title } description={ phase.text }>
						<ol className="al-expert-steps">{ steps.map( ( s ) => <Step key={ s.id } step={ s } data={ data } onChange={ state.setData } /> ) }</ol>
					</Section>
				);
			} ) }
		</>
	);
}

export default function Guide() {
	const state = useApi( '/expert/guide' );
	const started = ( data ) => {
		state.setData( data );
		invalidate( '/overview' );
	};
	return (
		<Load state={ state } skeleton={ <Skeleton lines={ 10 } /> }>
			{ ( data ) => ( data.started ? <Open data={ data } state={ state } /> : <Start data={ data } onChange={ started } /> ) }
		</Load>
	);
}
