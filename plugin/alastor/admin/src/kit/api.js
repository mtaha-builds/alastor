/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import apiFetch from '@wordpress/api-fetch';
import { __ } from '@wordpress/i18n';

const NS = '/alastor/v1';

export function withQuery( path, params ) {
	const search = new URLSearchParams();
	Object.entries( params || {} ).forEach( ( [ key, value ] ) => {
		if ( value === undefined || value === null || value === '' ) {
			return;
		}
		if ( Array.isArray( value ) ) {
			value.forEach( ( v ) => search.append( `${ key }[]`, v ) );
		} else if ( typeof value === 'boolean' ) {
			search.append( key, value ? '1' : '0' );
		} else {
			search.append( key, value );
		}
	} );
	const text = search.toString();
	return text ? path + ( path.includes( '?' ) ? '&' : '?' ) + text : path;
}

function kindOf( status, code ) {
	if ( code === 'fetch_error' || code === 'offline_error' ) {
		return 'offline';
	}
	if ( code === 'invalid_json' ) {
		return 'server';
	}
	if ( status === 401 || status === 403 ) {
		return 'permission';
	}
	if ( status === 404 ) {
		return 'missing';
	}
	if ( status === 409 ) {
		return 'conflict';
	}
	if ( status === 429 ) {
		return 'rate';
	}
	if ( status === 400 || status === 422 ) {
		return 'invalid';
	}
	return 'server';
}

const TITLES = () => ( {
	offline: __( 'No connection to the site', 'alastor' ),
	timeout: __( 'The site took too long to answer', 'alastor' ),
	permission: __( 'You do not have access to this', 'alastor' ),
	missing: __( 'Not found', 'alastor' ),
	conflict: __( 'This changed in the meantime', 'alastor' ),
	rate: __( 'Too many requests', 'alastor' ),
	invalid: __( 'Check the values you entered', 'alastor' ),
	server: __( 'The site returned an error', 'alastor' ),
} );

const HINTS = () => ( {
	offline: __( 'Check your connection and that the site is running, then try again.', 'alastor' ),
	timeout: __( 'The server may be busy. Try again in a moment.', 'alastor' ),
	permission: __( 'Your session may have ended. Reload the page and log in again if asked.', 'alastor' ),
	server: __( 'Try again. If it keeps happening, look at Diagnostics or the PHP error log.', 'alastor' ),
} );

/** An Error with: kind, title, message, hint, code, status, fields (messages by field name). */
export function toError( raw ) {
	if ( raw && raw.isAlastor ) {
		return raw;
	}
	const status = raw?.data?.status || raw?.status || 0;
	const code = raw?.code || '';
	const kind = raw?.kind || kindOf( status, code );
	const err = new Error( kind === 'offline' || kind === 'timeout' ? '' : String( raw?.message || '' ) );
	err.isAlastor = true;
	err.kind = kind;
	err.code = code;
	err.status = status;
	err.title = TITLES()[ kind ];
	err.hint = HINTS()[ kind ] || '';
	err.data = raw?.data;
	const fields = raw?.data?.fields || raw?.data?.params;
	err.fields = fields && typeof fields === 'object' && ! Array.isArray( fields ) ? fields : {};
	return err;
}

async function request( method, path, { params, body, signal, timeout = 60000, raw } = {} ) {
	const ctrl = new AbortController();
	let timedOut = false;
	const timer = setTimeout( () => {
		timedOut = true;
		ctrl.abort();
	}, timeout );
	const stop = () => ctrl.abort();
	if ( signal ) {
		if ( signal.aborted ) {
			ctrl.abort();
		}
		signal.addEventListener( 'abort', stop );
	}
	try {
		return await apiFetch( {
			path: withQuery( path.startsWith( '/wp/' ) ? path : NS + path, params ),
			method,
			data: body instanceof FormData ? undefined : body,
			body: body instanceof FormData ? body : undefined,
			signal: ctrl.signal,
			parse: ! raw,
		} );
	} catch ( e ) {
		if ( e?.name === 'AbortError' && ! timedOut ) {
			throw e;
		}
		if ( timedOut ) {
			throw toError( { kind: 'timeout' } );
		}
		throw toError( e );
	} finally {
		clearTimeout( timer );
		signal?.removeEventListener( 'abort', stop );
	}
}

export const api = {
	get: ( path, params, opts ) => request( 'GET', path, { ...opts, params } ),
	post: ( path, body, opts ) => request( 'POST', path, { ...opts, body: body || {} } ),
	put: ( path, body, opts ) => request( 'PUT', path, { ...opts, body: body || {} } ),
	delete: ( path, body, opts ) => request( 'DELETE', path, { ...opts, body: body || {} } ),
	/** Ask the server what a confirmed action would change. Returns { preview, token }. */
	preview: ( path, args ) => request( 'POST', `${ path }/preview`, { body: args || {} } ),
	/** Run a confirmed action with the token from preview(). */
	confirm: ( path, args, token ) => request( 'POST', path, { body: { ...args, token }, timeout: 120000 } ),
	/** Fetch a file from the REST API and save it on the visitor's computer. */
	async download( path, params, filename ) {
		let res;
		try {
			res = await request( 'GET', path, { params, raw: true, timeout: 300000 } );
		} catch ( e ) {
			// With parse:false a failed answer arrives unread, as the Response itself.
			throw typeof e?.json === 'function' ? toError( await e.json().catch( () => ( { status: e.status } ) ) ) : e;
		}
		const named = /filename="?([^";]+)"?/i.exec( res.headers.get( 'Content-Disposition' ) || '' );
		saveBlob( await res.blob(), filename || named?.[ 1 ] || 'alastor-export' );
	},
};

export function saveBlob( blob, filename ) {
	const url = URL.createObjectURL( blob );
	const a = document.createElement( 'a' );
	a.href = url;
	a.download = filename;
	document.body.appendChild( a );
	a.click();
	a.remove();
	setTimeout( () => URL.revokeObjectURL( url ), 10000 );
}

/** One line for a toast. */
export function errorText( e ) {
	const err = toError( e );
	return err.message || `${ err.title }. ${ err.hint || '' }`.trim();
}
