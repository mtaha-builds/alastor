/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, _n, sprintf } from '@wordpress/i18n';
import { fmt, go } from '../kit';
import { URGENT, isOld } from '../screens/overview/parts';

const FILLER = /^(is|are|was|were|my|the|a|an|this|there|site|website|do|does|did|i|we|have|has|what|when|how|who|many|it|been|any|on|in|of|to|me|am|last|need|needs)$/;

/** Short answers from what the site has recorded. They never say more than the records do. */
export function answers( text, overview ) {
	const words = text.toLowerCase().replace( /[?!.,]/g, ' ' ).split( /\s+/ ).filter( ( w ) => w && ! FILLER.test( w ) );
	if ( ! overview || ! words.length || words.join( '' ).length < 3 ) {
		return [];
	}
	const { findings, modules } = overview;
	const state = ( id ) => modules.find( ( m ) => m.id === id )?.state;
	const urgent = URGENT.reduce( ( n, s ) => n + ( findings.by_severity[ s ] || 0 ), 0 );
	const at = state( 'scanner' )?.checked_at;
	const when = at ? sprintf( /* translators: %s: such as "2 hours ago" */ __( 'Last scan: %s.', 'alastor' ), fmt.relative( at ) ) : __( 'No complete scan yet.', 'alastor' );
	const open = urgent ? sprintf( /* translators: %s: number */ _n( '%s finding needs you now.', '%s findings need you now.', urgent, 'alastor' ), fmt.number( urgent ) ) : at ? __( 'Nothing urgent is known.', 'alastor' ) : '';
	const told = ( id ) => state( id )?.text;
	const first = findings.top[ 0 ];
	return [
		{ id: 'safe', words: __( 'safe clean hacked secure virus infected protected ok danger', 'alastor' ), label: `${ __( 'ALASTOR cannot promise that a site is safe.', 'alastor' ) } ${ open } ${ when }`, hint: __( 'Overview', 'alastor' ), to: '/overview' },
		{ id: 'found', words: __( 'found problem problems wrong urgent finding', 'alastor' ), label: first ? first.title : __( 'Nothing is open. That is not proof that nothing is there.', 'alastor' ), hint: __( 'Findings', 'alastor' ), to: first ? `/findings/${ first.id }` : '/findings' },
		{ id: 'checked', words: __( 'checked scanned check scan time old', 'alastor' ), label: `${ when }${ isOld( at ) ? ` ${ __( 'That is too old to rely on.', 'alastor' ) }` : '' }`, hint: __( 'Overview', 'alastor' ), to: '/overview?view=checked' },
		{ id: 'backup', words: __( 'backup backups copy restore', 'alastor' ), label: told( 'backup' ), hint: __( 'Backups', 'alastor' ), to: '/backups' },
		{ id: 'attack', words: __( 'attack attacks attacked blocked stopped firewall', 'alastor' ), label: told( 'firewall' ), hint: __( 'Firewall', 'alastor' ), to: '/firewall' },
		{ id: 'who', words: __( 'signed login logged changed people', 'alastor' ), label: told( 'activity' ), hint: __( 'Activity log', 'alastor' ), to: '/activity' },
	].filter( ( a ) => a.label && words.every( ( w ) => a.words.split( ' ' ).some( ( k ) => k.startsWith( w ) ) ) ).slice( 0, 2 ).map( ( { to, words: _, ...a } ) => ( { ...a, id: `q${ a.id }`, kind: 'answer', icon: 'info', run: () => go( to ) } ) );
}
