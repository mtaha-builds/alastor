/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import apiFetch from '@wordpress/api-fetch';
import { __ } from '@wordpress/i18n';
import { createRoot, useState } from '@wordpress/element';
import { Button, Dialog, Field, Input, Notice, api, useAction } from '../../kit';

/* The server answers "alastor_session_confirm" when an action needs a recent confirmation. This asks
   once, and then sends the same request again, whichever ALASTOR screen it came from. */
const CODE = 'alastor_session_confirm';
const PATH = '/alastor/v1/session-guard/confirm';

function Question( { reason, paused, url, onDone } ) {
	const [ answer, setAnswer ] = useState( '' );
	const send = useAction( () => api.post( '/session-guard/confirm', { answer } ) );
	const back = `${ url }${ url.includes( '?' ) ? '&' : '?' }redirect_to=${ encodeURIComponent( window.location.href ) }`;
	const ended = send.error?.data?.ended;
	if ( paused || ended ) {
		return (
			<Dialog open onClose={ () => onDone( false ) } size="sm" title={ paused ? __( 'This session is paused', 'alastor' ) : __( 'This session has ended', 'alastor' ) }
				footer={ <Button variant="primary" onClick={ () => window.location.assign( back ) }>{ paused ? __( 'Confirm that it is you', 'alastor' ) : __( 'Sign in', 'alastor' ) }</Button> }>
				<p>{ paused ? __( 'It suddenly looks different from the one you started. You come back to this page afterwards.', 'alastor' ) : send.error.message }</p>
			</Dialog>
		);
	}
	const submit = () => send.run().then( () => onDone( true ), () => setAnswer( '' ) );
	return (
		<Dialog open onClose={ () => onDone( false ) } locked={ send.busy } size="sm" title={ __( 'Confirm that it is you', 'alastor' ) } onSubmit={ submit }
			footer={ <>
				<Button disabled={ send.busy } onClick={ () => onDone( false ) }>{ __( 'Cancel', 'alastor' ) }</Button>
				<Button type="submit" variant="primary" busy={ send.busy } disabled={ ! answer }>{ __( 'Confirm', 'alastor' ) }</Button>
			</> }>
			<div className="al-stack">
				<p>{ reason }</p>
				{ send.error && <Notice tone="danger" live><p>{ send.error.message || send.error.title }</p></Notice> }
				<Field label={ __( 'Your password, or with two-step login a code from your app', 'alastor' ) }>
					<Input type="password" value={ answer } onChange={ setAnswer } autoComplete="off" data-autofocus />
				</Field>
				<p className="al-dim"><a href={ url } target="_blank" rel="noreferrer">{ __( 'Use another way in a new tab, such as a passkey', 'alastor' ) }</a></p>
			</div>
		</Dialog>
	);
}

let open = null;
const ask = ( error ) => {
	open = open || new Promise( ( resolve ) => {
		const host = document.createElement( 'div' );
		document.body.append( host );
		const root = createRoot( host );
		const onDone = ( ok ) => {
			root.unmount();
			host.remove();
			open = null;
			resolve( ok );
		};
		// The rest of the message is for places that cannot show a dialog.
		root.render( <Question reason={ __( 'This action needs a recent confirmation. It was not carried out yet.', 'alastor' ) } paused={ !! error.data.paused } url={ error.data.url } onDone={ onDone } /> );
	} );
	return open;
};

export function answerQuestions() {
	apiFetch.use( ( options, next ) => next( options ).catch( async ( error ) => {
		if ( error?.code !== CODE || options.parse === false || String( options.path || '' ).startsWith( PATH ) ) {
			throw error;
		}
		if ( ( options.method || 'GET' ) === 'GET' && ! error.data?.paused ) {
			throw error;
		}
		if ( await ask( error ) ) {
			return next( { ...options, signal: undefined } );
		}
		// eslint-disable-next-line no-throw-literal
		throw { code: 'alastor_session_cancelled', message: __( 'Not confirmed, so nothing was changed.', 'alastor' ), data: { status: 409 } };
	} ) );
}
