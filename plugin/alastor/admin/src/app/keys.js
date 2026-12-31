/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect } from '@wordpress/element';
import { boot, go } from '../kit';

/*
 * Single keys for people who are here every day. They are off until somebody switches them on in Ctrl K, because
 * a single key can be hit by accident and by speech input.
 */
const KEY = `alastor-keys-${ boot.user?.id || 0 }`;
const TO = { o: '/overview', f: '/findings', s: '/scanner', q: '/quarantine', a: '/activity' };
let on = false;
try {
	on = window.localStorage.getItem( KEY ) === 'on';
} catch {
	// Storage can be blocked. Then the choice lasts for this visit.
}
export const keysOn = () => on;
export function setKeys( next ) {
	on = next;
	try {
		window.localStorage.setItem( KEY, next ? 'on' : 'off' );
	} catch {
		// See above.
	}
}

export function useKeys( busy ) {
	useEffect( () => {
		const press = ( e ) => {
			const { target } = e;
			if ( ! on || busy || e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey || e.isComposing || target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test( target.tagName ) || document.querySelector( '[aria-modal="true"]' ) || ! TO[ e.key ] ) {
				return;
			}
			e.preventDefault();
			go( TO[ e.key ] );
		};
		document.addEventListener( 'keydown', press );
		return () => document.removeEventListener( 'keydown', press );
	}, [ busy ] );
}
