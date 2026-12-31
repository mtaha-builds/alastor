/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Dialog, Field, Hash, JobProgress, Load, Notice, Section, Tag, Textarea, api, fmt, toast, useAction, useApi, useJob } from '../../kit';
import { refresh } from './parts';

const STATE = () => ( { pass: [ 'ok', __( 'Passed', 'alastor' ) ], fail: [ 'critical', __( 'Not passed', 'alastor' ) ], todo: [ 'neutral', __( 'Not done', 'alastor' ) ], unknown: [ 'medium', __( 'Not known', 'alastor' ) ] } );

function Running( { id } ) {
	const run = useJob( id, { onFinish: refresh } );
	return <JobProgress run={ run } hideFinished />;
}

function Item( { c, ticket, closed, onConfirm, setData } ) {
	const [ tone, label ] = STATE()[ c.state ];
	const undo = () => api.post( `/desk/tickets/${ ticket }/checks/${ c.id }`, { on: false } ).then( setData, toast.error );
	const out = /^http/.test( c.link );
	return (
		<li>
			<Tag plain tone={ tone } shape={ tone === 'neutral' ? 'dot' : tone }>{ label }</Tag>
			<div>
				<p><strong>{ c.label }</strong>{ c.proof === 'owner' && <span className="al-dim"> { __( '(you confirm this)', 'alastor' ) }</span> }</p>
				<p className="al-dim">{ c.text }</p>
				{ c.gaps.length > 0 && <ul className="al-bullets al-dim">{ c.gaps.map( ( g ) => <li key={ g }>{ g }</li> ) }</ul> }
				{ c.at && c.state !== 'todo' && <p className="al-dim">{ fmt.datetime( c.at ) }</p> }
			</div>
			<div className="al-row">
				{ c.confirm && ! closed && c.state !== 'pass' && <Button size="sm" label={ sprintf( /* translators: %s: name of a check */ __( 'Confirm: %s', 'alastor' ), c.label ) } onClick={ () => onConfirm( c ) }>{ __( 'Confirm', 'alastor' ) }</Button> }
				{ c.confirm && ! closed && c.state === 'pass' && <Button size="sm" variant="quiet" onClick={ undo }>{ __( 'Take back', 'alastor' ) }</Button> }
				{ c.link && c.state !== 'pass' && <Button size="sm" variant="quiet" href={ c.link } { ...( out ? { target: '_blank', rel: 'noopener' } : {} ) }>{ c.link_label }</Button> }
			</div>
		</li>
	);
}

function Confirm( { c, accounts, ticket, onClose, setData } ) {
	const [ note, setNote ] = useState( '' );
	const save = useAction( () => api.post( `/desk/tickets/${ ticket }/checks/${ c.id }`, { on: true, note } ) );
	const close = () => {
		setNote( '' );
		onClose();
	};
	return (
		<Dialog open={ !! c } onClose={ close } title={ c?.label } locked={ save.busy } onSubmit={ () => save.run().then( ( d ) => {
			setData( d );
			refresh();
			close();
		}, toast.error ) } footer={
			<>
				<Button onClick={ close }>{ __( 'Cancel', 'alastor' ) }</Button>
				<Button type="submit" variant="primary" busy={ save.busy }>{ __( 'I confirm this', 'alastor' ) }</Button>
			</>
		}>
			<div className="al-stack">
				{ c?.id === 'accounts' && <ul className="al-desk-diff">{ accounts.map( ( a ) => <li key={ a.name }><strong>{ a.name }</strong><span className="al-dim">{ [ a.email, a.roles, a.created ].filter( Boolean ).join( ', ' ) }</span></li> ) }</ul> }
				<p>{ c?.confirm }</p>
				<p className="al-dim">{ __( 'ALASTOR cannot check this. Your name and the time go into the statement. After the next repair you confirm it again.', 'alastor' ) }</p>
				<Field label={ __( 'Note', 'alastor' ) } optional><Textarea rows={ 2 } value={ note } onChange={ setNote } maxLength={ 500 } /></Field>
			</div>
		</Dialog>
	);
}

function Statement( { id, onClose } ) {
	const state = useApi( id ? `/desk/statements/${ id }` : null );
	const save = ( format ) => api.download( `/desk/statements/${ id }/file`, { format }, `alastor-checks-${ id }.${ format }` ).catch( toast.error );
	return (
		<Dialog open={ !! id } onClose={ onClose } size="lg" title={ __( 'Statement', 'alastor' ) } footer={
			<>
				<Button icon="download" onClick={ () => save( 'json' ) }>{ __( 'Save data', 'alastor' ) }</Button>
				<Button icon="download" onClick={ () => save( 'html' ) }>{ __( 'Save page', 'alastor' ) }</Button>
				<Button variant="primary" onClick={ onClose }>{ __( 'Close', 'alastor' ) }</Button>
			</>
		}>
			<Load state={ state }>{ ( s ) => (
				<div className="al-stack">
					{ ! s.intact && <Notice tone="danger">{ __( 'This statement was changed in the database after it was made. Do not rely on it.', 'alastor' ) }</Notice> }
					<iframe className="al-desk-frame" sandbox="" srcDoc={ s.html } title={ s.title } />
					<p className="al-row al-dim">{ __( 'Fingerprint of the data:', 'alastor' ) } <Hash value={ s.sha256 } length={ 24 } /></p>
				</div>
			) }</Load>
		</Dialog>
	);
}

export default function Checks( { t, change, closed } ) {
	const state = useApi( `/desk/tickets/${ t.id }/checks` );
	const [ confirm, setConfirm ] = useState( null );
	const [ jobs, setJobs ] = useState( [] );
	const [ refused, setRefused ] = useState( [] );
	const [ making, setMaking ] = useState( false );
	const [ note, setNote ] = useState( '' );
	const [ reading, setReading ] = useState( 0 );
	const start = async () => {
		const out = await change.run( 'start', 'checks/start' );
		if ( out ) {
			setJobs( out.jobs );
			setRefused( out.refused );
			state.reload();
		}
	};
	const make = async () => {
		const out = await change.run( 'statement', 'statements', { note }, __( 'Statement made', 'alastor' ) );
		if ( out ) {
			setMaking( false );
			setNote( '' );
			setReading( out.id );
		}
	};
	return (
		<div className="al-stack al-stack--loose">
			<Load state={ state }>{ ( d ) => {
				const list = ( required ) => <ul className="al-desk-checks">{ d.items.filter( ( c ) => c.required === required ).map( ( c ) => <Item key={ c.id } c={ c } ticket={ t.id } closed={ closed } onConfirm={ setConfirm } setData={ state.setData } /> ) }</ul>;
				const startable = d.items.some( ( c ) => c.start && c.start !== 'record' && [ 'todo', 'unknown' ].includes( c.state ) );
				return (
					<>
						<Section title={ sprintf( /* translators: 1: number passed, 2: number needed */ __( '%1$d of %2$d needed checks passed', 'alastor' ), d.passed, d.needed ) }
							description={ sprintf( /* translators: %s: date */ __( 'Only results from after the last repair count: %s.', 'alastor' ), fmt.datetime( d.since ) ) }
							actions={ ! closed && (
								<>
									{ startable && <Button icon="play" busy={ change.busy === 'start' } onClick={ start }>{ __( 'Start missing checks', 'alastor' ) }</Button> }
									<Button variant="primary" onClick={ () => setMaking( true ) }>{ __( 'Make statement', 'alastor' ) }</Button>
								</>
							) }>
							<div className="al-stack">
								{ jobs.map( ( id ) => <Running key={ id } id={ id } /> ) }
								{ refused.length > 0 && <Notice tone="warning" title={ __( 'Not started', 'alastor' ) } onDismiss={ () => setRefused( [] ) }><ul className="al-bullets">{ refused.map( ( r ) => <li key={ r }>{ r }</li> ) }</ul></Notice> }
								{ list( true ) }
							</div>
						</Section>
						<Section title={ __( 'Also useful', 'alastor' ) } description={ __( 'These do not decide the result. What is not done is named in the statement.', 'alastor' ) }>{ list( false ) }</Section>
						<Confirm c={ confirm } accounts={ d.accounts } ticket={ t.id } onClose={ () => setConfirm( null ) } setData={ state.setData } />
						<Dialog open={ making } onClose={ () => setMaking( false ) } title={ __( 'Make a statement', 'alastor' ) } onSubmit={ make } locked={ change.busy === 'statement' } footer={
							<>
								<Button onClick={ () => setMaking( false ) }>{ __( 'Cancel', 'alastor' ) }</Button>
								<Button type="submit" variant="primary" busy={ change.busy === 'statement' }>{ __( 'Make statement', 'alastor' ) }</Button>
							</>
						}>
							<div className="al-stack">
								<p>{ d.ok ? __( 'All needed checks passed. The statement says what was checked, what was not, and what remains open. It is no guarantee that the site is clean.', 'alastor' ) : sprintf( /* translators: %d: number of checks */ _n( '%d needed check has not passed. The statement will say so.', '%d needed checks have not passed. The statement will say so.', d.needed - d.passed, 'alastor' ), d.needed - d.passed ) }</p>
								<p className="al-dim">{ __( 'The seals of the records are read again now and count as checks too.', 'alastor' ) }</p>
								<Field label={ __( 'Note in the statement', 'alastor' ) } optional><Textarea rows={ 3 } value={ note } onChange={ setNote } maxLength={ 2000 } /></Field>
							</div>
						</Dialog>
					</>
				);
			} }</Load>
			<Section title={ __( 'Statements', 'alastor' ) } description={ __( 'Each one holds for the moment it was made. An attacker can come back.', 'alastor' ) }>
				{ t.statements.length ? (
					<ul className="al-desk-rows">{ t.statements.map( ( s ) => (
						<li key={ s.id }>
							<div><p>{ s.title }</p><p className="al-dim">{ s.by }{ ! s.intact && `, ${ __( 'changed after it was made', 'alastor' ) }` }</p></div>
							<Button size="sm" label={ sprintf( /* translators: %s: title of the statement */ __( 'Read: %s', 'alastor' ), s.title ) } onClick={ () => setReading( s.id ) }>{ __( 'Read', 'alastor' ) }</Button>
						</li>
					) ) }</ul>
				) : <p className="al-dim">{ __( 'None yet.', 'alastor' ) }</p> }
			</Section>
			<Statement id={ reading } onClose={ () => setReading( 0 ) } />
		</div>
	);
}
