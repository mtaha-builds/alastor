/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Ask, Button, Checkbox, ConfirmAction, Copy, Dialog, ErrorState, Field, Input, KeyValue, Load, Notice, Section, Tag, Textarea, api, fmt, useAction, useApi } from '../../kit';
import { refresh } from './parts';

const Frame = ( { html } ) => <iframe className="al-desk-frame" sandbox="" srcDoc={ html } title={ __( 'Case file as the helper sees it', 'alastor' ) } />;

function Invite( { t, info, open, onClose } ) {
	const start = () => ( { name: '', email: '', days: info.days, may_answer: true, message: '', parts: info.parts.filter( ( p ) => p.on && ! p.private ).map( ( p ) => p.id ) } );
	const [ v, setV ] = useState( start );
	const [ draft, setDraft ] = useState( null );
	const [ made, setMade ] = useState( null );
	const set = ( id ) => ( value ) => setV( ( old ) => ( { ...old, [ id ]: value } ) );
	const make = useAction( () => api.post( `/desk/tickets/${ t.id }/invites`, { ...v, days: Number( v.days ) }, { timeout: 120000 } ) );
	const give = useAction( () => api.post( `/desk/invites/${ draft.invite.id }/open`, {} ) );
	const close = () => {
		if ( draft && ! made ) {
			api.post( `/desk/invites/${ draft.invite.id }/revoke`, {} ).then( refresh, () => {} );
		}
		setDraft( null );
		setMade( null );
		setV( start() );
		make.reset();
		give.reset();
		refresh();
		onClose();
	};
	const back = () => setDraft( null );
	const submit = () => {
		if ( made ) {
			close();
		} else if ( draft ) {
			give.run().then( setMade, () => {} );
		} else {
			make.run().then( setDraft, () => {} );
		}
	};
	const wrong = make.error?.fields || {};
	const boxes = ( isPrivate ) => info.parts.filter( ( p ) => p.private === isPrivate ).map( ( p ) => <Checkbox key={ p.id } label={ p.label } help={ p.help } checked={ v.parts.includes( p.id ) } onChange={ ( on ) => set( 'parts' )( on ? [ ...v.parts, p.id ] : v.parts.filter( ( x ) => x !== p.id ) ) } /> );
	return (
		<Dialog open={ open } onClose={ close } size="lg" locked={ make.busy || give.busy } onSubmit={ submit }
			title={ made ? __( 'Pass on the link and the code', 'alastor' ) : draft ? __( 'Read what the helper will see', 'alastor' ) : __( 'Invite a helper', 'alastor' ) }
			footer={ made ? <Button type="submit" variant="primary">{ __( 'I have saved both', 'alastor' ) }</Button> : (
				<>
					<Button onClick={ draft ? back : close }>{ draft ? __( 'Back', 'alastor' ) : __( 'Cancel', 'alastor' ) }</Button>
					<Button type="submit" variant="primary" busy={ make.busy || give.busy }>{ draft ? __( 'Open the invitation', 'alastor' ) : __( 'Create the case file', 'alastor' ) }</Button>
				</>
			) }>
			{ made && (
				<div className="al-stack">
					<p>{ __( 'Both are shown only now. ALASTOR keeps no readable copy.', 'alastor' ) }</p>
					<Field label={ __( 'Link', 'alastor' ) }><Input mono readOnly value={ made.link } onChange={ () => {} } /></Field>
					<Field label={ __( 'Code', 'alastor' ) }><Input mono readOnly value={ made.code } onChange={ () => {} } /></Field>
					<div className="al-row"><Copy value={ made.link }>{ __( 'Copy link', 'alastor' ) }</Copy><Copy value={ made.code }>{ __( 'Copy code', 'alastor' ) }</Copy></div>
					<Notice title={ __( 'Send the code another way than the link', 'alastor' ) }>{ made.mailed === null ? __( 'For example, the link by email and the code by phone. Then nobody who reads one of them gets in.', 'alastor' ) : made.mailed ? __( 'The link was handed to the mail system of the site. Give the code by phone or in a chat, not by email.', 'alastor' ) : __( 'The email could not be sent. Send the link yourself, and the code by phone or in a chat.', 'alastor' ) }</Notice>
				</div>
			) }
			{ draft && ! made && (
				<div className="al-stack">
					<p>{ sprintf( /* translators: %s: name of the helper */ __( 'Nobody can open this yet. %s will see the title of the ticket, this case file and your messages, and nothing else.', 'alastor' ), draft.invite.name ) }</p>
					{ draft.warnings.map( ( w ) => <Notice key={ w } tone="warning">{ w }</Notice> ) }
					<Notice>{ __( 'Known passwords and keys were taken out automatically. That can miss one, so read the file.', 'alastor' ) }</Notice>
					<Frame html={ draft.html } />
					{ give.error && <ErrorState error={ give.error } compact /> }
				</div>
			) }
			{ ! draft && ! made && (
				<div className="al-stack">
					<p>{ __( 'You choose the person: a developer, your host or an agency. They get a page with a case file and can answer there. They get no WordPress account and cannot change anything.', 'alastor' ) }</p>
					{ ! info.https && <Notice tone="warning">{ __( 'This site does not use HTTPS. Somebody in the same network could read the link and the case file.', 'alastor' ) }</Notice> }
					<div className="al-columns al-desk-fields">
						<Field label={ __( 'Name', 'alastor' ) } required error={ wrong.name }><Input value={ v.name } onChange={ set( 'name' ) } maxLength={ 100 } required data-autofocus /></Field>
						<Field label={ __( 'Email', 'alastor' ) } optional error={ wrong.email } help={ __( 'The link and your messages go there.', 'alastor' ) }><Input type="email" value={ v.email } onChange={ set( 'email' ) } /></Field>
						<Field label={ __( 'Ends after', 'alastor' ) }><Input type="number" min={ 1 } max={ info.max_days } unit={ __( 'days', 'alastor' ) } value={ v.days } onChange={ set( 'days' ) } /></Field>
					</div>
					<Checkbox checked={ v.may_answer } onChange={ set( 'may_answer' ) } label={ __( 'May answer in the ticket', 'alastor' ) } help={ __( 'Without it, the helper can only read.', 'alastor' ) } />
					<Field group label={ __( 'In the case file', 'alastor' ) } help={ __( 'The address of the site and its software versions are always in it.', 'alastor' ) }><div className="al-desk-boxes">{ boxes( false ) }</div></Field>
					<Field group label={ __( 'Add only if the helper needs it', 'alastor' ) } help={ __( 'These can hold personal data.', 'alastor' ) }><div className="al-desk-boxes">{ boxes( true ) }</div></Field>
					<Field label={ __( 'Message in the case file', 'alastor' ) } optional><Textarea rows={ 3 } value={ v.message } onChange={ set( 'message' ) } maxLength={ 5000 } /></Field>
					{ make.error && ! wrong.name && ! wrong.email && <ErrorState error={ make.error } compact /> }
				</div>
			) }
		</Dialog>
	);
}

function Shared( { id, onClose } ) {
	const state = useApi( id ? `/desk/invites/${ id }/case` : null, { cache: false } );
	return <Dialog open={ !! id } onClose={ onClose } size="lg" title={ __( 'Case file as the helper sees it', 'alastor' ) } footer={ <Button onClick={ onClose }>{ __( 'Close', 'alastor' ) }</Button> }><Load state={ state }>{ ( d ) => <Frame html={ d.html } /> }</Load></Dialog>;
}

const STATE = () => ( { active: [ 'ok', __( 'Open', 'alastor' ) ], draft: [ 'neutral', __( 'Not opened yet', 'alastor' ) ], revoked: [ 'neutral', __( 'Taken back', 'alastor' ) ], expired: [ 'neutral', __( 'Time is over', 'alastor' ) ], locked: [ 'high', __( 'Ended after wrong codes', 'alastor' ) ] } );

function One( { i, t, change, closed, onRead } ) {
	const [ text, setText ] = useState( '' );
	const [ ending, setEnding ] = useState( false );
	const active = i.state === 'active';
	const talk = t.history.filter( ( h ) => h.invite_id === i.id && [ 'answer', 'message' ].includes( h.kind ) ).reverse();
	const [ tone, label ] = STATE()[ i.state ];
	const send = async ( e ) => {
		e.preventDefault();
		if ( text.trim() && await change.run( 'message', `/desk/invites/${ i.id }/message`, { text }, __( 'Message saved', 'alastor' ) ) ) {
			setText( '' );
		}
	};
	return (
		<Section title={ i.name } level={ 3 } actions={ active && (
			<>
				<Button size="sm" icon="eye" onClick={ () => onRead( i.id ) }>{ __( 'Read case file', 'alastor' ) }</Button>
				{ i.email && <ConfirmAction size="sm" icon="mail" path={ `/desk/invites/${ i.id }/mail` } label={ __( 'Email a copy', 'alastor' ) } title={ __( 'Send the case file by email?', 'alastor' ) } onDone={ refresh } /> }
				<Button size="sm" variant="danger" onClick={ () => setEnding( true ) }>{ __( 'Take back', 'alastor' ) }</Button>
			</>
		) }>
			<div className="al-stack">
				<div className="al-row"><Tag plain tone={ tone } shape={ tone === 'neutral' ? 'dot' : tone }>{ label }</Tag>{ i.email && <span className="al-dim">{ i.email }</span> }</div>
				<KeyValue columns={ 2 } items={ [
					{ label: active ? __( 'Ends', 'alastor' ) : __( 'Ended', 'alastor' ), value: fmt.datetime( active ? i.expires_at : i.ended_at || i.expires_at ) },
					{ label: __( 'Visits', 'alastor' ), value: i.visits ? sprintf( /* translators: 1: number, 2: date */ __( '%1$s, last on %2$s', 'alastor' ), fmt.number( i.visits ), fmt.datetime( i.last_visit ) ) : __( 'None yet', 'alastor' ) },
					{ label: __( 'Rights', 'alastor' ), value: i.may_answer ? __( 'Read and answer', 'alastor' ) : __( 'Read only', 'alastor' ) },
					{ label: __( 'Case file', 'alastor' ), value: i.parts.join( ', ' ) },
				] } />
				{ talk.length > 0 && <ul className="al-desk-notes">{ talk.map( ( h ) => <li key={ h.id }><p className="al-dim">{ h.kind === 'answer' ? i.name : h.actor }, { fmt.datetime( h.created_at ) }</p><p className="al-desk-text">{ h.detail }</p></li> ) }</ul> }
				{ active && ! closed && (
					<form className="al-stack" onSubmit={ send }>
						<Field label={ sprintf( /* translators: %s: name */ __( 'Message to %s', 'alastor' ), i.name ) } help={ i.email ? __( 'Appears on the page of the helper and goes out by email.', 'alastor' ) : __( 'Appears on the page of the helper.', 'alastor' ) }><Textarea rows={ 3 } value={ text } onChange={ setText } maxLength={ 8000 } /></Field>
						<div><Button type="submit" icon="send" busy={ change.busy === 'message' } disabled={ ! text.trim() }>{ __( 'Send message', 'alastor' ) }</Button></div>
					</form>
				) }
			</div>
			<Ask open={ ending } onClose={ () => setEnding( false ) } danger title={ __( 'Take the invitation back?', 'alastor' ) } confirmLabel={ __( 'Take back', 'alastor' ) } onConfirm={ () => change.run( 'revoke', `/desk/invites/${ i.id }/revoke`, {}, __( 'The invitation has ended', 'alastor' ) ).finally( () => setEnding( false ) ) }>{ __( 'The page closes at once and the stored case file is deleted. Answers stay in the ticket. What the helper has already read or saved cannot be taken back.', 'alastor' ) }</Ask>
		</Section>
	);
}

export default function Helper( { t, info, change, closed } ) {
	const [ inviting, setInviting ] = useState( false );
	const [ reading, setReading ] = useState( 0 );
	const list = t.invites.filter( ( i ) => i.state !== 'draft' );
	return (
		<div className="al-stack al-stack--loose">
			<Section title={ __( 'Help from outside', 'alastor' ) } description={ __( 'ALASTOR has no staff and finds nobody for you. You invite a person whom you trust, and every visit is recorded in the history.', 'alastor' ) } actions={ ! closed && info.parts.length > 0 && <Button variant="primary" icon="user" onClick={ () => setInviting( true ) }>{ __( 'Invite a helper', 'alastor' ) }</Button> }>
				{ ! list.length && <p className="al-dim">{ __( 'Nobody was invited yet.', 'alastor' ) }</p> }
			</Section>
			{ list.map( ( i ) => <One key={ i.id } i={ i } t={ t } change={ change } closed={ closed } onRead={ setReading } /> ) }
			<Invite t={ t } info={ info } open={ inviting } onClose={ () => setInviting( false ) } />
			<Shared id={ reading } onClose={ () => setReading( 0 ) } />
		</div>
	);
}
