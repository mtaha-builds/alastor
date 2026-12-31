/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __ } from '@wordpress/i18n';

// The context starts at admin/src because admin/src/screens may not exist yet in a fresh tree.
const found = require.context( '../', true, /^\.\/screens\/[^/]+\/index\.js$/ );

export const GROUPS = () => [
	{ id: 'overview', label: __( 'Overview', 'alastor' ) },
	{ id: 'operations', label: __( 'Operations', 'alastor' ) },
	{ id: 'protection', label: __( 'Protection', 'alastor' ) },
	{ id: 'configuration', label: __( 'Configuration', 'alastor' ) },
];

// Which question each screen answers. A screen that is not named here can say so itself with `part`;
// otherwise its group decides.
const PARTS = {
	hacked: [ 'incidents', 'desk', 'expert', 'quarantine' ],
	people: [ 'firewall', 'live', 'login', 'passkeys', 'approval', 'session-guard', 'geo', 'spam', 'networks', 'edge' ],
	site: [ 'hardening', 'tripwires' ], // Both concern the site itself, not what can be seen from outside.
	outside: [ 'outside', 'exposure', 'reputation' ],
};
const REST = { overview: 'overview', operations: 'records', protection: 'site', configuration: 'configuration' };

// Three screens share the globe and two the server. In the menu each one has its own sign.
const SIGNS = { geo: 'pin', reputation: 'star', outside: 'terminal', tripwires: 'tripwire' };
export const iconOf = ( s ) => SIGNS[ s.id ] || s.icon || 'list';

/** Headings of the menu, each with its screens. They follow the questions an owner has. */
export function sections() {
	const list = allScreens().filter( ( s ) => ! s.hidden );
	const partOf = ( s ) => s.part || Object.keys( PARTS ).find( ( p ) => PARTS[ p ].includes( s.id ) ) || REST[ s.group ] || 'configuration';
	return [
		{ id: 'overview' },
		{ id: 'hacked', label: __( 'If the site was hacked', 'alastor' ) },
		{ id: 'site', label: __( 'What is on the site', 'alastor' ) },
		{ id: 'people', label: __( 'Who gets in', 'alastor' ) },
		{ id: 'outside', label: __( 'Seen from outside', 'alastor' ) },
		{ id: 'records', label: __( 'Backups and records', 'alastor' ) },
		{ id: 'configuration', label: __( 'Configuration', 'alastor' ) },
	].map( ( g ) => ( { ...g, items: list.filter( ( s ) => partOf( s ) === g.id ) } ) ).filter( ( g ) => g.items.length );
}

function read() {
	const list = [];
	found.keys().forEach( ( key ) => {
		try {
			const s = found( key ).default;
			if ( s?.id && s.component ) {
				list.push( s );
			}
		} catch ( e ) {
			window.console.error( `ALASTOR: ${ key } did not load`, e ); // eslint-disable-line no-console
		}
	} );
	return list;
}

let screens = read();
export const setScreens = ( list ) => {
	screens = list;
};

/** Screens in menu order. A screen with `hidden: true` has an address but no menu entry. */
export function allScreens() {
	const at = ( s ) => {
		const i = GROUPS().findIndex( ( g ) => g.id === s.group );
		return i < 0 ? 99 : i;
	};
	return [ ...screens ].sort( ( a, b ) => at( a ) - at( b ) || ( a.order ?? 50 ) - ( b.order ?? 50 ) || String( a.label ).localeCompare( b.label ) );
}
