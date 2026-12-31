/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
( function () {
	'use strict';

	const set = window.alastorPasskeys;
	if ( ! set ) {
		return;
	}
	const text = set.text;
	const supported = !! ( window.PublicKeyCredential && navigator.credentials && window.isSecureContext );

	const pack = ( buffer ) => {
		let out = '';
		new Uint8Array( buffer ).forEach( ( b ) => ( out += String.fromCharCode( b ) ) );
		return btoa( out ).replace( /\+/g, '-' ).replace( /\//g, '_' ).replace( /=+$/, '' );
	};
	const unpack = ( value ) => Uint8Array.from( atob( value.replace( /-/g, '+' ).replace( /_/g, '/' ) ), ( c ) => c.charCodeAt( 0 ) );

	const explain = ( error ) => {
		if ( error && ( error.name === 'NotAllowedError' || error.name === 'AbortError' ) ) {
			return text.cancelled;
		}
		if ( error && error.name === 'InvalidStateError' ) {
			return text.known;
		}
		return ( error && error.shown ) || text.failed;
	};
	const answer = async ( response ) => {
		const data = await response.json().catch( () => null );
		if ( ! response.ok || ! data ) {
			const error = new Error( 'refused' );
			error.shown = data && data.message;
			error.status = response.status;
			throw error;
		}
		return data;
	};

	/* The login page. */
	const box = document.getElementById( 'alastor-passkey' );
	if ( box && set.options && supported ) {
		const button = box.querySelector( 'button' );
		const note = box.querySelector( '[role=alert]' );
		const login = document.getElementById( 'loginform' );
		box.hidden = false;
		button.addEventListener( 'click', async () => {
			button.disabled = true;
			note.textContent = '';
			try {
				const options = await answer( await fetch( set.options, { method: 'POST', credentials: 'same-origin' } ) );
				const key = await navigator.credentials.get( { publicKey: { ...options, challenge: unpack( options.challenge ) } } );
				const values = {
					alastor_pk_id: pack( key.rawId ),
					alastor_pk_client: pack( key.response.clientDataJSON ),
					alastor_pk_auth: pack( key.response.authenticatorData ),
					alastor_pk_signature: pack( key.response.signature ),
					alastor_pk_handle: key.response.userHandle ? pack( key.response.userHandle ) : '',
				};
				[ 'redirect_to', 'interim-login' ].forEach( ( name ) => {
					const field = login && login.querySelector( `[name="${ name }"]` );
					if ( field ) {
						values[ name ] = field.value;
					}
				} );
				const remember = login && login.querySelector( '[name=rememberme]' );
				if ( remember && remember.checked ) {
					values.rememberme = 'forever';
				}
				const form = document.createElement( 'form' );
				form.method = 'post';
				form.action = set.finish;
				form.hidden = true;
				Object.entries( values ).forEach( ( [ name, value ] ) => {
					const field = document.createElement( 'input' );
					field.type = 'hidden';
					field.name = name;
					field.value = value;
					form.append( field );
				} );
				document.body.append( form );
				form.submit();
			} catch ( error ) {
				if ( error.status === 429 && ! error.shown ) {
					window.location.reload(); // The address is locked; the page says for how long.
					return;
				}
				note.textContent = explain( error );
				button.disabled = false;
			}
		} );
	}

	/* The profile page. */
	const app = document.getElementById( 'alastor-passkeys-app' );
	if ( app && set.mine ) {
		const list = app.querySelector( '[data-list]' );
		const add = app.querySelector( '[data-add]' );
		const start = app.querySelector( '[data-start]' );
		const status = app.querySelector( '[data-status]' );
		const name = app.querySelector( '#alastor-pk-name' );
		const pass = app.querySelector( '#alastor-pk-pass' );
		const send = async ( path, method, body ) =>
			answer( await fetch( set.mine + path, { method, credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-WP-Nonce': set.nonce }, body: body && JSON.stringify( body ) } ) );

		const draw = ( items ) => {
			list.textContent = '';
			if ( ! items.length ) {
				const row = document.createElement( 'li' );
				row.textContent = text.none;
				list.append( row );
			}
			items.forEach( ( item ) => {
				const row = document.createElement( 'li' );
				const title = document.createElement( 'strong' );
				const remove = document.createElement( 'button' );
				title.textContent = item.name;
				remove.type = 'button';
				remove.className = 'button button-small';
				remove.textContent = text.remove;
				remove.setAttribute( 'aria-label', text.removeOf.replace( '%s', () => item.name ) );
				remove.addEventListener( 'click', async () => {
					if ( ! window.confirm( text.sure.replace( '%s', () => item.name ) ) ) {
						return;
					}
					remove.disabled = true;
					try {
						draw( ( await send( '/' + item.id, 'DELETE' ) ).items );
						status.textContent = text.removed;
						if ( ! add.hidden ) {
							name.focus(); // The button that had the focus is gone.
						}
					} catch ( error ) {
						remove.disabled = false;
						status.textContent = explain( error );
					}
				} );
				row.append( title, ' ' + item.text + ' ', remove );
				list.append( row );
			} );
			add.hidden = ! supported || items.length >= set.max;
		};

		const begin = async () => {
			if ( ! pass.value ) {
				status.textContent = text.password;
				pass.focus();
				return;
			}
			start.disabled = true;
			status.textContent = text.waiting;
			try {
				const options = await send( '/options', 'POST', { password: pass.value } );
				pass.value = '';
				const key = await navigator.credentials.create( {
					publicKey: {
						...options,
						challenge: unpack( options.challenge ),
						user: { ...options.user, id: unpack( options.user.id ) },
						excludeCredentials: options.excludeCredentials.map( ( c ) => ( { ...c, id: unpack( c.id ) } ) ),
					},
				} );
				const done = await send( '', 'POST', {
					id: pack( key.rawId ),
					client: pack( key.response.clientDataJSON ),
					attestation: pack( key.response.attestationObject ),
					transports: key.response.getTransports ? key.response.getTransports() : [],
					name: name.value,
				} );
				name.value = '';
				draw( done.items );
				status.textContent = text.added;
			} catch ( error ) {
				status.textContent = explain( error );
			}
			start.disabled = false;
		};

		start.addEventListener( 'click', begin );
		// Enter in these two fields must not save the whole profile.
		[ name, pass ].forEach( ( field ) =>
			field.addEventListener( 'keydown', ( event ) => {
				if ( event.key === 'Enter' ) {
					event.preventDefault();
					begin();
				}
			} )
		);
		app.querySelector( '[data-unsupported]' ).hidden = supported;
		app.hidden = false;
		draw( set.items );
	}
} )();
