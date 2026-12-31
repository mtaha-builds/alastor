/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { createInterpolateElement, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Button, ErrorState, Link, api, invalidate, useAction, useApi } from '../../kit';

const TRIES = [ 5, 10, 20 ];
const WAITS = [ 15, 20, 60 ];
const list = ( values, now ) => [ ...new Set( [ ...values, Number( now ) || values[ 0 ] ] ) ].sort( ( a, b ) => a - b );

/** The setup as three sentences. It is asked while the first check runs, and the check never waits for it. */
export function Questions( { setup, onDone } ) {
	const messages = useApi( '/settings/notifications' );
	const login = useApi( setup.login ? `/settings/${ setup.login }` : null );
	const check = useApi( '/settings/checkup' );
	const [ typed, setTyped ] = useState( {} );
	const said = messages.data?.values || {};
	const limits = login.data?.values || {};
	const planned = check.data?.values;
	const v = { mail: said.recipients?.[ 0 ] || '', tries: limits.ip_fails, wait: limits.lock, when: planned?.schedule, ...typed };
	const set = ( key ) => ( e ) => setTyped( { ...typed, [ key ]: e.target.value } );
	const save = useAction( async () => {
		// Only what is not so yet is sent. One failed part keeps the form open, with the reason.
		if ( typed.mail !== undefined || ! said.enabled ) {
			await api.put( '/settings/notifications', { enabled: true, recipients: [ v.mail.trim(), ...( said.recipients || [] ).slice( 1 ) ] } );
		}
		if ( setup.login && ( typed.tries || typed.wait || ! limits.limit ) ) {
			await api.put( `/settings/${ setup.login }`, { limit: true, ip_fails: Number( v.tries ), lock: Number( v.wait ) } );
		}
		if ( typed.when ) {
			await api.put( '/settings/checkup', { schedule: v.when } );
		}
		for ( const step of [ 'notifications', 'signin' ] ) {
			await api.post( '/overview/setup', { step } );
		}
	} );
	const submit = ( e ) => {
		e.preventDefault();
		save.run().then( () => {
			invalidate( '/overview/setup' );
			onDone( true );
		}, () => {} );
	};
	if ( ! messages.data || ( setup.login && ! login.data ) ) {
		return null; // Not worth a loading picture: the check is what matters here.
	}
	const select = ( key, label, options ) => <select aria-label={ label } value={ v[ key ] } onChange={ set( key ) }>{ options.map( ( [ value, text ] ) => <option key={ value } value={ value }>{ text }</option> ) }</select>;
	return (
		<form className="al-ask" onSubmit={ submit } aria-labelledby="al-ask-title">
			<h2 id="al-ask-title">{ __( 'While it reads, is this right for you?', 'alastor' ) }</h2>
			<p>{ createInterpolateElement( __( 'Write to <mail/> when something serious is found.', 'alastor' ), { mail: <input type="email" required aria-label={ __( 'Email address for serious findings', 'alastor' ) } value={ v.mail } onChange={ set( 'mail' ) } autoComplete="email" /> } ) }</p>
			{ setup.login && <p>{ createInterpolateElement( __( 'After <tries/> wrong passwords, pause sign-in for <wait/>.', 'alastor' ), {
				tries: select( 'tries', __( 'Wrong passwords', 'alastor' ), list( TRIES, v.tries ).map( ( n ) => [ n, n ] ) ),
				wait: select( 'wait', __( 'Pause', 'alastor' ), list( WAITS, v.wait ).map( ( n ) => [ n, sprintf( /* translators: %d: minutes */ __( '%d minutes', 'alastor' ), n ) ] ) ),
			} ) }</p> }
			{ planned && <p>{ createInterpolateElement( __( 'Check the site again by itself <when/>.', 'alastor' ), { when: select( 'when', __( 'How often', 'alastor' ), [ [ 'weekly', __( 'every week', 'alastor' ) ], [ 'alastor_monthly', __( 'every month', 'alastor' ) ], [ 'off', __( 'never', 'alastor' ) ] ] ) } ) }</p> }
			{ save.error && <ErrorState compact error={ save.error } /> }
			<div className="al-row"><Button type="submit" busy={ save.busy }>{ __( 'Yes, use this', 'alastor' ) }</Button><Button variant="quiet" onClick={ () => onDone( false ) }>{ __( 'Later', 'alastor' ) }</Button></div>
			{ setup.address?.suspect && <p className="al-dim">{ __( 'A proxy seems to be in front of this server. Tell ALASTOR its address, so that the right visitor is blocked.', 'alastor' ) } <Link to="/overview/setup/address">{ __( 'Check the visitor address', 'alastor' ) }</Link></p> }
		</form>
	);
}
