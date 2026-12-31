/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { cloneElement, createPortal, useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { portalNode } from './boot';
import { useLeave } from './motion';

const FOCUSABLE = 'a[href],button:not([disabled]),input:not([disabled]):not([type="hidden"]),select:not([disabled]),textarea:not([disabled]),summary,[tabindex]:not([tabindex="-1"])';
export const focusables = ( node ) => [ ...node.querySelectorAll( FOCUSABLE ) ].filter( ( el ) => el.getClientRects().length && ! el.closest( '[inert]' ) );

const modals = []; // Open dialogs, topmost last.

/** Keeps the page in place while its scrollbar is away. Not a variable on <html>: that makes the browser restyle every element. */
const hold = ( px ) => [ 'alastor-root', 'wpadminbar' ].forEach( ( id ) => document.getElementById( id )?.style.setProperty( 'padding-inline-end', px ? `${ px }px` : '' ) );

/** Focus stays inside, Escape closes, the page behind is inert, and focus returns to where it was. */
export function useModal( open, onClose, { locked } = {} ) {
	const ref = useRef( null );
	const close = useRef( onClose );
	close.current = onClose;
	const lock = useRef( locked );
	lock.current = locked;

	useEffect( () => {
		if ( ! open || ! ref.current ) {
			return undefined;
		}
		const node = ref.current;
		const before = document.activeElement;
		const page = document.getElementById( 'wpwrap' );
		modals.push( node );
		if ( modals.length === 1 ) {
			hold( window.innerWidth - document.documentElement.clientWidth ); // Measured before anything changes.
		}
		page?.setAttribute( 'inert', '' );
		document.documentElement.classList.add( 'al-locked' );
		const first = node.querySelector( '[data-autofocus]' ) || node.querySelector( '[data-al-heading]' ) || focusables( node )[ 0 ] || node;
		first.focus( { preventScroll: true } );

		const onKey = ( e ) => {
			if ( modals[ modals.length - 1 ] !== node ) {
				return;
			}
			if ( e.key === 'Escape' && ! e.defaultPrevented ) {
				e.preventDefault();
				e.stopPropagation();
				if ( ! lock.current ) {
					close.current?.();
				}
			}
			if ( e.key === 'Tab' ) {
				const list = focusables( node );
				const active = document.activeElement;
				if ( ! list.length ) {
					e.preventDefault();
				} else if ( e.shiftKey && ( active === list[ 0 ] || ! node.contains( active ) || active === first && ! list.includes( first ) ) ) {
					e.preventDefault();
					list[ list.length - 1 ].focus();
				} else if ( ! e.shiftKey && ( active === list[ list.length - 1 ] || ! node.contains( active ) ) ) {
					e.preventDefault();
					list[ 0 ].focus();
				}
			}
		};
		document.addEventListener( 'keydown', onKey );
		return () => {
			document.removeEventListener( 'keydown', onKey );
			modals.splice( modals.indexOf( node ), 1 );
			if ( ! modals.length ) {
				page?.removeAttribute( 'inert' );
				document.documentElement.classList.remove( 'al-locked' );
				hold( 0 );
			}
			// The opener may be gone, e.g. the row was deleted.
			const back = before && before.isConnected && before !== document.body ? before : modals[ modals.length - 1 ] || document.querySelector( '.al-main' );
			back?.focus?.( { preventScroll: true } );
		};
	}, [ open ] );
	return ref;
}

export const Portal = ( { children } ) => createPortal( children, portalNode() );

/** The dimmed ground of a dialog, drawer or menu. Mounted only while it is open; it fades out by itself. */
export function Scrim( { kind, onPress, children } ) {
	const ref = useRef( null );
	useLeave( ref, kind );
	return <Portal><div ref={ ref } className={ `al-scrim al-scrim--${ kind }` } onPointerDown={ ( e ) => e.target === e.currentTarget && onPress?.() }>{ children }</div></Portal>;
}

/** Place a fixed layer next to an anchor and keep it on screen. */
function place( anchor, layer, align, gap ) {
	const a = anchor.getBoundingClientRect();
	layer.style.right = 'auto'; // The right-to-left stylesheet sets it to 0.
	const w = layer.offsetWidth;
	const h = layer.offsetHeight;
	const vw = document.documentElement.clientWidth;
	const vh = window.innerHeight;
	const atRight = ( align === 'end' ) !== ( window.getComputedStyle( anchor ).direction === 'rtl' );
	let left = align === 'center' ? a.left + a.width / 2 - w / 2 : atRight ? a.right - w : a.left;
	left = Math.max( 8, Math.min( left, vw - w - 8 ) );
	const below = a.bottom + gap + h <= vh - 8 || a.top < h + gap + 8;
	const top = below ? Math.min( a.bottom + gap, Math.max( 8, vh - h - 8 ) ) : a.top - h - gap;
	layer.style.left = `${ Math.round( left ) }px`;
	layer.style.top = `${ Math.round( top ) }px`;
	layer.dataset.side = below ? 'bottom' : 'top';
	layer.style.visibility = 'visible';
}

/** A tap beside an open menu only closes it. Without this it would also open the row under the finger. */
function swallow() {
	const stop = ( e ) => {
		e.preventDefault();
		e.stopPropagation();
	};
	const end = () => setTimeout( () => window.removeEventListener( 'click', stop, true ), 350 );
	window.addEventListener( 'click', stop, { capture: true, once: true } );
	window.addEventListener( 'pointerup', end, { capture: true, once: true } );
	window.addEventListener( 'pointercancel', end, { capture: true, once: true } );
}

/** A small layer tied to `anchor` (a DOM node). Closes on Escape, an outside press, or when focus leaves. */
export function Popover( { anchor, onClose, align = 'start', gap = 6, children, className = '', role, label, id, width } ) {
	const ref = useRef( null );
	const close = useRef( onClose );
	close.current = onClose;

	useLayoutEffect( () => {
		const node = ref.current;
		const update = () => anchor && node && place( anchor, node, align, gap );
		update();
		const ro = new ResizeObserver( update );
		ro.observe( node );
		window.addEventListener( 'scroll', update, true );
		window.addEventListener( 'resize', update );
		return () => {
			ro.disconnect();
			window.removeEventListener( 'scroll', update, true );
			window.removeEventListener( 'resize', update );
		};
	}, [ anchor, align, gap ] );

	useEffect( () => {
		if ( ! close.current ) {
			return undefined;
		}
		const node = ref.current;
		const out = ( e ) => {
			if ( ! node.contains( e.target ) && ! anchor?.contains( e.target ) ) {
				if ( e.pointerType === 'touch' && ! e.target.closest?.( 'button,input,label,select,textarea' ) ) {
					swallow();
				}
				close.current( false );
			}
		};
		const key = ( e ) => {
			if ( e.key === 'Escape' ) {
				e.preventDefault(); // Keeps a dialog underneath open.
				e.stopPropagation();
				close.current( true );
			}
		};
		document.addEventListener( 'pointerdown', out, true );
		document.addEventListener( 'focusin', out );
		document.addEventListener( 'keydown', key, true );
		return () => {
			document.removeEventListener( 'pointerdown', out, true );
			document.removeEventListener( 'focusin', out );
			document.removeEventListener( 'keydown', key, true );
		};
	}, [ anchor ] );

	return (
		<Portal>
			<div ref={ ref } id={ id } role={ role } aria-label={ label } className={ `al-popover ${ className }` } style={ { visibility: 'hidden', width } }>{ children }</div>
		</Portal>
	);
}

let lastTip = 0; // When the last tooltip closed. Along a row of icons the next one opens at once.

/**
 * Wraps one element. Opens on hover and keyboard focus. `describe={ false }` when the text repeats the
 * element's own accessible name.
 */
export function Tooltip( { text, children, describe = true } ) {
	const [ anchor, setAnchor ] = useState( null );
	const id = useId();
	const timer = useRef( 0 );
	const show = ( el, wait ) => {
		clearTimeout( timer.current );
		timer.current = setTimeout( () => setAnchor( el ), wait );
	};
	const quick = useRef( false );
	const hide = () => {
		clearTimeout( timer.current );
		if ( anchor ) {
			lastTip = Date.now();
		}
		setAnchor( null );
	};
	useEffect( () => () => clearTimeout( timer.current ), [] );
	useEffect( () => {
		if ( ! anchor ) {
			return undefined;
		}
		const key = ( e ) => e.key === 'Escape' && setAnchor( null );
		document.addEventListener( 'keydown', key );
		return () => document.removeEventListener( 'keydown', key );
	}, [ anchor ] );
	if ( ! text ) {
		return children;
	}
	const p = children.props;
	const both = ( mine, theirs ) => ( e ) => {
		theirs?.( e );
		mine( e );
	};
	return (
		<>
			{ cloneElement( children, {
				'aria-describedby': describe && anchor ? id : p[ 'aria-describedby' ],
				onPointerEnter: both( ( e ) => {
					if ( e.pointerType !== 'touch' ) {
						quick.current = Date.now() - lastTip < 300;
						show( e.currentTarget, quick.current ? 0 : 350 );
					}
				}, p.onPointerEnter ),
				onPointerLeave: both( hide, p.onPointerLeave ),
				onPointerDown: both( hide, p.onPointerDown ),
				onFocus: both( ( e ) => e.currentTarget.matches( ':focus-visible' ) && show( e.currentTarget, 0 ), p.onFocus ),
				onBlur: both( hide, p.onBlur ),
			} ) }
			{ anchor && <Popover anchor={ anchor } align="center" role="tooltip" id={ id } className={ quick.current ? 'al-tooltip is-quick' : 'al-tooltip' }>{ text }</Popover> }
		</>
	);
}

/** Open state plus the anchor node for a Popover: const pop = useAnchor(); <button {...pop.trigger}> */
export function useAnchor( popup = 'menu' ) {
	const [ anchor, setAnchor ] = useState( null );
	const node = useRef( null );
	const close = useCallback( ( refocus ) => {
		setAnchor( null );
		if ( refocus ) {
			node.current?.focus();
		}
	}, [] );
	return {
		open: !! anchor,
		anchor,
		close,
		trigger: {
			ref: node,
			'aria-haspopup': popup,
			'aria-expanded': !! anchor,
			onClick: () => setAnchor( ( a ) => ( a ? null : node.current ) ),
		},
	};
}

/** Arrow keys, Home and End move between the items of a list; typing a letter jumps to the next match. */
export function rove( e, container, selector = '[data-item]' ) {
	const list = [ ...container.querySelectorAll( selector ) ].filter( ( el ) => ! el.disabled );
	const at = list.indexOf( document.activeElement );
	let next = -1;
	if ( e.key === 'ArrowDown' ) {
		next = ( at + 1 ) % list.length;
	} else if ( e.key === 'ArrowUp' ) {
		next = ( at - 1 + list.length ) % list.length;
	} else if ( e.key === 'Home' ) {
		next = 0;
	} else if ( e.key === 'End' ) {
		next = list.length - 1;
	} else if ( e.key.length === 1 && /\S/.test( e.key ) && ! e.ctrlKey && ! e.metaKey && e.target.tagName !== 'INPUT' ) {
		next = [ ...list.keys() ].map( ( i ) => ( at + 1 + i ) % list.length ).find( ( i ) => list[ i ].textContent.trim().toLowerCase().startsWith( e.key.toLowerCase() ) ) ?? -1;
	}
	if ( next >= 0 && list[ next ] ) {
		e.preventDefault();
		list[ next ].focus();
	}
}

export const closeLabel = () => __( 'Close', 'alastor' );
