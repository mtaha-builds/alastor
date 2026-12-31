/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useSyncExternalStore } from '@wordpress/element';

const listeners = new Set();
let guard = null; // { ask( proceed ) } while a form has unsaved changes.
let current = read();

function read() {
	const hash = window.location.hash.replace( /^#\/?/, '' );
	const [ path, search = '' ] = hash.split( '?' );
	const all = path.split( '/' ).filter( Boolean ).map( safeDecode );
	const query = {};
	new URLSearchParams( search ).forEach( ( value, key ) => {
		if ( key.endsWith( '[]' ) ) {
			const name = key.slice( 0, -2 );
			( query[ name ] = query[ name ] || [] ).push( value );
		} else {
			query[ key ] = value;
		}
	} );
	return { hash: window.location.hash, screen: all[ 0 ] || '', parts: all.slice( 1 ), query };
}

function safeDecode( s ) {
	try {
		return decodeURIComponent( s );
	} catch {
		return s;
	}
}

function emit() {
	current = read();
	listeners.forEach( ( fn ) => fn() );
}

const samePath = ( a, b ) => a.split( '?' )[ 0 ] === b.split( '?' )[ 0 ];

window.addEventListener( 'hashchange', () => {
	const to = window.location.hash;
	if ( guard && ! samePath( to, current.hash ) ) {
		const from = current.hash;
		window.history.replaceState( null, '', from || '#/' );
		guard.ask( () => {
			guard = null;
			window.location.hash = to;
		} );
		return;
	}
	emit();
} );

/** '#/scanner/history?x=1' from '/scanner/history' and { x: 1 }. */
export function href( path, query ) {
	let out = '#/' + String( path ).replace( /^#?\/?/, '' );
	const search = new URLSearchParams();
	Object.entries( query || {} ).forEach( ( [ k, v ] ) => {
		if ( Array.isArray( v ) ) {
			v.forEach( ( x ) => search.append( `${ k }[]`, x ) );
		} else if ( v !== undefined && v !== null && v !== '' ) {
			search.append( k, v );
		}
	} );
	const text = search.toString();
	if ( text ) {
		out += ( out.includes( '?' ) ? '&' : '?' ) + text;
	}
	return out;
}

/**
 * go( '/findings/12' ) opens an address. go( { status: 'new' } ) changes only the query of the
 * current one; an empty value removes the key. Pass { replace: true } to add no history entry.
 */
export function go( to, opts = {} ) {
	let target;
	if ( typeof to === 'object' ) {
		target = href( [ current.screen, ...current.parts ].map( encodeURIComponent ).join( '/' ), { ...current.query, ...to } );
	} else {
		target = href( to, opts.query );
	}
	if ( target === window.location.hash ) {
		return;
	}
	if ( opts.replace && samePath( target, current.hash ) ) {
		window.history.replaceState( null, '', target );
		emit();
	} else if ( opts.replace ) {
		window.location.replace( target );
	} else {
		window.location.hash = target;
	}
}

export function useRoute() {
	const route = useSyncExternalStore(
		( fn ) => {
			listeners.add( fn );
			return () => listeners.delete( fn );
		},
		() => current
	);
	return { ...route, go, href };
}

/** While `dirty` is true, leaving the screen or closing the tab asks first. */
export function useUnsaved( dirty, ask ) {
	useEffect( () => {
		if ( ! dirty ) {
			return undefined;
		}
		const mine = { ask };
		guard = mine;
		const stop = ( e ) => {
			e.preventDefault();
			e.returnValue = '';
		};
		window.addEventListener( 'beforeunload', stop );
		return () => {
			if ( guard === mine ) {
				guard = null;
			}
			window.removeEventListener( 'beforeunload', stop );
		};
	}, [ dirty ] ); // eslint-disable-line react-hooks/exhaustive-deps
}
