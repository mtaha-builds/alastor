/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useCallback, useEffect, useRef, useState } from '@wordpress/element';
import { api, toError, withQuery } from './api';

const memory = new Map(); // Last answer per address, so a screen opened again paints at once and then refreshes.
const MEMORY_MAX = 60;

function remember( key, data ) {
	memory.delete( key );
	memory.set( key, { data, at: Date.now() } );
	if ( memory.size > MEMORY_MAX ) {
		memory.delete( memory.keys().next().value );
	}
}

/** Forget cached answers whose path starts with one of these, e.g. after an action changed them. */
export function invalidate( ...prefixes ) {
	[ ...memory.keys() ].forEach( ( key ) => {
		if ( ! prefixes.length || prefixes.some( ( p ) => key.startsWith( p ) ) ) {
			memory.delete( key );
		}
	} );
	window.dispatchEvent( new CustomEvent( 'alastor:invalidate', { detail: prefixes } ) );
}

/**
 * Load from the REST API. Pass a falsy path to wait.
 */
export function useApi( path, { params, poll = 0, staleAfter = 0, cache = true } = {} ) {
	const key = path ? withQuery( path, params ) : '';
	const [ state, setState ] = useState( () => {
		const hit = cache && memory.get( key );
		return { key, data: hit ? hit.data : undefined, at: hit ? hit.at : 0, error: null, busy: !! key };
	} );
	const ctrl = useRef( null );
	const latest = useRef( key );
	latest.current = key;

	const load = useCallback( async () => {
		if ( ! key ) {
			return undefined;
		}
		ctrl.current?.abort();
		const mine = ( ctrl.current = new AbortController() );
		setState( ( s ) => ( { ...s, busy: true } ) );
		try {
			const data = await api.get( key, undefined, { signal: mine.signal } );
			if ( cache ) {
				remember( key, data );
			}
			if ( latest.current === key && ! mine.signal.aborted ) {
				setState( { key, data, at: Date.now(), error: null, busy: false } );
			}
			return data;
		} catch ( e ) {
			if ( e?.name !== 'AbortError' && latest.current === key && ! mine.signal.aborted ) {
				setState( ( s ) => ( { ...s, error: toError( e ), busy: false } ) );
			}
			return undefined;
		}
	}, [ key, cache ] );

	useEffect( () => {
		const hit = cache && memory.get( key );
		if ( hit ) {
			setState( { key, data: hit.data, at: hit.at, error: null, busy: true } );
		}
		load();
		return () => ctrl.current?.abort();
	}, [ load ] ); // eslint-disable-line react-hooks/exhaustive-deps

	useEffect( () => {
		if ( ! key ) {
			return undefined;
		}
		const onInvalidate = ( e ) => {
			if ( ! e.detail.length || e.detail.some( ( p ) => key.startsWith( p ) ) ) {
				load();
			}
		};
		window.addEventListener( 'alastor:invalidate', onInvalidate );
		const timer = poll ? setInterval( () => ! document.hidden && load(), poll ) : 0;
		return () => {
			window.removeEventListener( 'alastor:invalidate', onInvalidate );
			clearInterval( timer );
		};
	}, [ key, poll, load ] );

	const setData = useCallback( ( next ) => setState( ( s ) => ( { ...s, data: typeof next === 'function' ? next( s.data ) : next } ) ), [] );
	const has = state.data !== undefined;
	return {
		data: state.data,
		error: state.error,
		loading: !! key && ! has && ! state.error,
		refreshing: has && state.busy,
		// The answer on screen belongs to earlier parameters and the new one is on its way.
		previous: has && state.key !== key,
		stale: has && ( !! state.error || ( staleAfter > 0 && Date.now() - state.at > staleAfter ) ),
		updatedAt: state.at || null,
		reload: load,
		setData,
	};
}

/** Run one request on demand: const save = useAction( ( v ) => api.post( '/x', v ) ); save.run( v ); save.busy. */
export function useAction( fn ) {
	const [ state, setState ] = useState( { busy: false, error: null } );
	const ref = useRef( fn );
	ref.current = fn;
	const alive = useAlive();
	const run = useCallback( async ( ...args ) => {
		setState( { busy: true, error: null } );
		try {
			const out = await ref.current( ...args );
			if ( alive.current ) {
				setState( { busy: false, error: null } );
			}
			return out;
		} catch ( e ) {
			const error = toError( e );
			if ( alive.current ) {
				setState( { busy: false, error } );
			}
			throw error;
		}
	}, [ alive ] );
	return { ...state, run, reset: () => setState( { busy: false, error: null } ) };
}

export function useAlive() {
	const alive = useRef( true );
	useEffect( () => {
		alive.current = true;
		return () => {
			alive.current = false;
		};
	}, [] );
	return alive;
}

export function useDebounced( value, ms = 250 ) {
	const [ v, setV ] = useState( value );
	useEffect( () => {
		const t = setTimeout( () => setV( value ), ms );
		return () => clearTimeout( t );
	}, [ value, ms ] );
	return v;
}

/** Width of an element, kept up to date. const [ ref, width ] = useWidth(); */
export function useWidth() {
	const [ node, setNode ] = useState( null );
	const [ width, setWidth ] = useState( 0 );
	useEffect( () => {
		if ( ! node ) {
			return undefined;
		}
		setWidth( node.getBoundingClientRect().width );
		const ro = new ResizeObserver( ( [ e ] ) => setWidth( Math.round( e.contentRect.width ) ) );
		ro.observe( node );
		return () => ro.disconnect();
	}, [ node ] );
	return [ setNode, width ];
}

/** Render again every `ms`, for relative times and elapsed counters. */
export function useNow( ms = 30000, on = true ) {
	const [ now, setNow ] = useState( () => Date.now() );
	useEffect( () => {
		if ( ! on ) {
			return undefined;
		}
		const t = setInterval( () => setNow( Date.now() ), ms );
		return () => clearInterval( t );
	}, [ ms, on ] );
	return now;
}

const ACTIVE = [ 'queued', 'running', 'cancelling' ];
export const isActive = ( job ) => !! job && ACTIVE.includes( job.state );
export const isOpen = ( job ) => !! job && ( isActive( job ) || job.state === 'paused' );
