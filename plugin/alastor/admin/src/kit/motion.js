/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useLayoutEffect, useRef, useState } from '@wordpress/element';

/*
 * Every movement the script makes. Heavy metal: short, eased out, no bounce. Movement explains a change
 * and never holds it back: the page is already in its new state when a movement starts.
 */
export const EASE = 'cubic-bezier(0.2, 0.7, 0.3, 1)'; // Enters or leaves.
export const MOVE = 'cubic-bezier(0.5, 0, 0.15, 1)'; // Stays on screen and changes place.

/** The visitor asked for less motion. Read at the moment of use, because it can change. */
export const calm = () => window.matchMedia( '(prefers-reduced-motion: reduce)' ).matches;
const rtl = () => document.documentElement.dir === 'rtl';

/** element.animate() that keeps only the fades when less motion is wanted. */
export function play( node, frames, options ) {
	if ( ! node?.animate || document.hidden ) {
		return null;
	}
	const list = calm() ? frames.map( ( { transform, ...rest } ) => rest ).filter( ( f ) => Object.keys( f ).length ) : frames; // eslint-disable-line no-unused-vars
	return list.length > 1 ? node.animate( list, { easing: EASE, ...options } ) : null;
}

/* ---------- Leaving ---------- */

const EXIT = {
	dialog: [ { opacity: 1, transform: 'none' }, { opacity: 0, transform: 'translateY(4px)' } ],
	drawer: [ { opacity: 1, transform: 'none' }, { opacity: 0, transform: 'translateX(16px)' } ],
	nav: [ { opacity: 1, transform: 'none' }, { opacity: 0, transform: 'translateX(-16px)' } ],
};
let opened = 0; // Layers that opened in this moment.

function ghost( node ) {
	const host = document.createElement( 'div' );
	host.className = 'al al-ghost';
	host.setAttribute( 'aria-hidden', 'true' );
	host.setAttribute( 'inert', '' );
	host.append( node );
	document.body.append( host );
	const done = () => host.remove();
	setTimeout( done, 400 ); // Also when the tab is hidden and the animation never ends.
	return done;
}

/**
 * Lets a layer fade out after React has removed it, so that no caller has to keep it alive. The page
 * behind is free from the first moment. A layer that is replaced by another one leaves at once.
 */
export function useLeave( ref, kind ) {
	useLayoutEffect( () => {
		const node = ref.current;
		opened++;
		setTimeout( () => opened--, 0 );
		return () => {
			const body = node.querySelector( '.al-modal__body' );
			const top = body?.scrollTop;
			queueMicrotask( () => {
				if ( node.isConnected || opened > 0 || document.hidden ) {
					return;
				}
				const done = ghost( node );
				if ( body ) {
					body.scrollTop = top;
				}
				const frames = EXIT[ kind ].map( ( f ) => ( rtl() ? { ...f, transform: f.transform.replace( /X\((-?)/, ( m, s ) => ( s ? 'X(' : 'X(-' ) ) } : f ) );
				play( node.firstElementChild, frames, { duration: 100, fill: 'forwards' } );
				const fade = play( node, [ { opacity: 1 }, { opacity: 0 } ], { duration: 100, fill: 'forwards' } );
				fade ? fade.finished.then( done, done ) : done();
			} );
		};
	}, [] ); // eslint-disable-line react-hooks/exhaustive-deps
}

/** A sheet on a phone stands on the lower edge. When its content arrives it rises to the new height. */
export function useGrow( ref, open ) {
	useLayoutEffect( () => {
		const node = ref.current;
		if ( ! open || ! node ) {
			return undefined;
		}
		let last = 0;
		const ro = new ResizeObserver( () => {
			const now = node.offsetHeight;
			if ( last && now > last + 1 && window.matchMedia( '(max-width: 600px)' ).matches ) {
				// Added to a movement that may still be running.
				play( node, [ { transform: `translateY(${ now - last }px)` }, { transform: 'translateY(0)' } ], { duration: 200, composite: 'add' } );
			}
			last = now;
		} );
		ro.observe( node );
		return () => ro.disconnect();
	}, [ open ] ); // eslint-disable-line react-hooks/exhaustive-deps
}

/* ---------- Lists ---------- */

/** Items of a short list make room for each other. A removed item fades where it was. */
export function useFlip( ref ) {
	const last = useRef( new Map() );
	useLayoutEffect( () => {
		const box = ref.current;
		const from = box.getBoundingClientRect().top;
		const now = new Map();
		[ ...box.children ].forEach( ( el ) => {
			// The layout position, plus what is left of a movement that is still running.
			const top = from + el.offsetTop;
			const left = new DOMMatrixReadOnly( window.getComputedStyle( el ).transform ).m42;
			const was = last.current.get( el );
			if ( was === undefined ) {
				play( el, [ { opacity: 0, transform: 'translateY(8px)' }, { opacity: 1, transform: 'none' } ], { duration: 200 } );
			} else if ( Math.abs( was.top - top ) > 1 ) {
				play( el, [ { transform: `translateY(${ was.top + left - top }px)` }, { transform: 'none' } ], { duration: 200, easing: MOVE } );
			}
			now.set( el, { top, rect: el.getBoundingClientRect() } );
		} );
		last.current.forEach( ( was, el ) => {
			if ( ! el.isConnected && ! document.hidden ) {
				const copy = el.cloneNode( true );
				Object.assign( copy.style, { position: 'fixed', zIndex: 100299, margin: 0, left: `${ was.rect.left }px`, top: `${ was.top }px`, width: `${ was.rect.width }px` } );
				const done = ghost( copy );
				const fade = play( copy, [ { opacity: 1 }, { opacity: 0 } ], { duration: 100, fill: 'forwards' } );
				fade ? fade.finished.then( done, done ) : done();
			}
		} );
		last.current = now;
	} );
}

/* ---------- Numbers ---------- */

/** A value that changes while the page is open is marked by one short fade. It never counts up. */
export function Live( { value, children, as: As = 'span', ...rest } ) {
	const ref = useRef( null );
	const was = useRef( value );
	useLayoutEffect( () => {
		if ( was.current !== value && was.current !== undefined && value !== undefined ) {
			play( ref.current, [ { opacity: 0.35 }, { opacity: 1 } ], { duration: 180 } );
		}
		was.current = value;
	}, [ value ] );
	return <As ref={ ref } { ...rest }>{ children ?? value }</As>;
}

/* ---------- From a row to its page ---------- */

let bag = null;

/** Remember the title that was pressed, so that the next page can take it over. */
export function carry( target ) {
	const row = target?.closest?.( 'tr[data-row], [data-carry]' );
	const el = row && ( row.querySelector( '.al-cell__title' ) || row.querySelector( '[data-carry-title]' ) );
	if ( el && ! target.closest( 'button, input, label, select' ) ) {
		const range = document.createRange();
		range.selectNodeContents( el );
		bag = { text: el.textContent.trim(), rect: range.getBoundingClientRect(), size: parseFloat( window.getComputedStyle( el ).fontSize ), at: Date.now() };
	}
}

/** The title of the row that led here, or nothing. For the moment before the page has its own data. */
export const carried = () => ( bag && Date.now() - bag.at < 1000 ? bag.text : '' );

/** The heading of a page starts where the pressed title was. */
export function useArrive( ref, title ) {
	useLayoutEffect( () => {
		const from = bag;
		const el = ref.current;
		if ( ! from || ! el || Date.now() - from.at > 1000 || from.text !== title ) {
			return;
		}
		bag = null;
		window.scrollTo( 0, 0 );
		const to = el.getBoundingClientRect();
		const k = from.size / parseFloat( window.getComputedStyle( el ).fontSize );
		const x = rtl() ? from.rect.right - to.right : from.rect.left - to.left;
		play( el, [
			{ transformOrigin: rtl() ? '100% 0' : '0 0', transform: `translate(${ x }px, ${ from.rect.top - to.top }px) scale(${ k })`, opacity: 0.7 },
			{ transformOrigin: rtl() ? '100% 0' : '0 0', transform: 'none', opacity: 1 },
		], { duration: 240, easing: MOVE } );
	}, [ title ] ); // eslint-disable-line react-hooks/exhaustive-deps
}

/* ---------- Work ---------- */

/**
 * How long the light may take to its next point: the time between the last two answers of the server, so
 * it keeps moving and never runs ahead of the last number. 0 when the value went back, as the total grew.
 */
export function usePace( ratio ) {
	const last = useRef( { ratio, at: 0, ms: 0 } );
	if ( last.current.ratio !== ratio ) {
		const at = performance.now();
		last.current = { ratio, at, ms: ratio < last.current.ratio || calm() ? 0 : Math.max( 400, Math.min( 1200, last.current.at ? at - last.current.at : 700 ) ) };
	}
	return last.current.ms;
}

/** 'done' or 'stopped' for a moment, when work ends while it is on screen. Never for an old job. */
export function useEnding( job, open, ms = 640 ) {
	const [ end, setEnd ] = useState( null );
	const was = useRef( {} );
	const id = job?.id;
	useLayoutEffect( () => {
		const before = was.current;
		was.current = { id, open };
		if ( before.open && ! open && before.id === id ) {
			setEnd( /^completed/.test( job.state ) ? 'done' : 'stopped' );
		} else if ( open ) {
			setEnd( null );
		}
	}, [ id, open ] ); // eslint-disable-line react-hooks/exhaustive-deps
	useEffect( () => {
		if ( ! end ) {
			return undefined;
		}
		const t = setTimeout( () => setEnd( null ), ms );
		return () => clearTimeout( t );
	}, [ end, ms ] );
	return end;
}
