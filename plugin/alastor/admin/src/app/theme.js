/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useSyncExternalStore } from '@wordpress/element';
import { api, boot, toast } from '../kit';

// Kept with the user's other interface preferences in WordPress, so it follows them to every
// browser. The copy in localStorage is only there to paint the right theme at once.
const KEY = `alastor-theme-${ boot.user?.id || 0 }`;
const CHOICES = [ 'system', 'light', 'dark' ];
const ME = '/wp/v2/users/me';
const subs = new Set();

function kept() {
	try {
		return window.localStorage.getItem( KEY );
	} catch {
		return null; // Storage can be blocked. The user preference still works.
	}
}

const first = [ boot.theme, kept() ].find( ( t ) => CHOICES.includes( t ) );
let theme = first || 'system';

function use( next ) {
	theme = next;
	document.documentElement.setAttribute( 'data-al-theme', theme );
	subs.forEach( ( fn ) => fn() );
	try {
		window.localStorage.setItem( KEY, next );
	} catch {
		// See kept().
	}
}

const stored = async () => ( await api.get( ME, { context: 'edit', _fields: 'meta' } ) )?.meta?.persisted_preferences || {};

let touched = false;
if ( first ) {
	use( first );
} else {
	document.documentElement.setAttribute( 'data-al-theme', theme );
	stored().then( ( all ) => ! touched && CHOICES.includes( all.alastor?.theme ) && use( all.alastor.theme ) ).catch( () => {} );
}

/** One cross-fade of the whole page, so black turns to paper in one breath and not piece by piece. */
function turn( next ) {
	const root = document.documentElement;
	if ( ! document.startViewTransition || document.hidden ) {
		return use( next );
	}
	root.classList.add( 'al-turning' );
	const change = document.startViewTransition( () => use( next ) );
	const done = () => root.classList.remove( 'al-turning' );
	change.ready.catch( () => {} );
	change.finished.then( done, done );
	return undefined;
}

export async function setTheme( next ) {
	touched = true;
	turn( next );
	try {
		const all = await stored();
		await api.post( ME, { meta: { persisted_preferences: { ...all, alastor: { ...all.alastor, theme: next }, _modified: new Date().toISOString() } } } );
	} catch ( e ) {
		toast.error( e );
	}
}

export const useTheme = () => useSyncExternalStore( ( fn ) => {
	subs.add( fn );
	return () => subs.delete( fn );
}, () => theme );

const device = window.matchMedia( '(prefers-color-scheme: dark)' );

/** What is on the screen now, also when the device decides. */
export const useDark = () => useSyncExternalStore( ( fn ) => {
	subs.add( fn );
	device.addEventListener( 'change', fn );
	return () => {
		subs.delete( fn );
		device.removeEventListener( 'change', fn );
	};
}, () => theme === 'dark' || ( theme === 'system' && device.matches ) );
