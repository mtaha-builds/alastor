/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, _n, sprintf } from '@wordpress/i18n';
import { fmt } from '../../kit';

/*
 * The parts of the mark, in the four groups of the menu. Everything shown here comes from three answers of the
 * server: /overview (the state each module gives about itself), /checkup (rows of the last or running check)
 * and /jobs (what is read at this moment). A part without an answer is shown as "not checked", never as fine.
 *
 * module: id in /overview. stage: id in /checkup. from: modules whose findings belong here. to: its screen.
 */
export const PLANES = () => [
	{ id: 'site', label: __( 'What is on the site', 'alastor' ), about: __( 'Every file the server can run, plugins, themes and the database.', 'alastor' ), parts: [
		{ id: 'scanner', stage: 'scan', label: __( 'Malware scan', 'alastor' ), to: '/scanner' },
		{ id: 'integrity', stage: 'integrity', label: __( 'File integrity', 'alastor' ), to: '/integrity' },
		{ id: 'persistence', stage: 'persistence', label: __( 'Return paths', 'alastor' ), to: '/persistence' },
		{ id: 'vulnerability', stage: 'vulnerabilities', label: __( 'Vulnerabilities', 'alastor' ), to: '/vulnerabilities' },
		{ id: 'database', stage: 'database', label: __( 'Database', 'alastor' ), to: '/database' },
		{ id: 'hardening', stage: 'hardening', label: __( 'Hardening', 'alastor' ), to: '/hardening' },
		{ id: 'tripwires', label: __( 'Tripwires', 'alastor' ), to: '/tripwires' },
		{ id: 'updates', stage: 'updates', label: __( 'Updates', 'alastor' ), to: 'update-core.php' },
		{ id: 'rule_updates', label: __( 'Rule updates', 'alastor' ), to: '/updates' },
	] },
	{ id: 'people', label: __( 'Who gets in', 'alastor' ), about: __( 'Sign-in, accounts and the requests that arrive.', 'alastor' ), parts: [
		{ id: 'firewall', label: __( 'Firewall', 'alastor' ), to: '/firewall' },
		{ id: 'login', label: __( 'Login security', 'alastor' ), to: '/login' },
		{ id: 'accounts', stage: 'accounts', label: __( 'Accounts', 'alastor' ), to: '/persistence' },
		{ id: 'approval', label: __( 'New accounts', 'alastor' ), to: '/approval' },
		{ id: 'passkeys', label: __( 'Passkeys', 'alastor' ), to: '/passkeys', idle: __( 'Nobody uses one yet', 'alastor' ) },
		{ id: 'session_guard', label: __( 'Session guard', 'alastor' ), to: '/session-guard' },
		{ id: 'geo', from: [ 'threatlists' ], label: __( 'Countries and lists', 'alastor' ), to: '/geo' },
		{ id: 'spam', label: __( 'Spam check', 'alastor' ), to: '/spam' },
		{ id: 'networks', label: __( 'Networks', 'alastor' ), to: '/networks' },
		{ id: 'edge', label: __( 'Network protection', 'alastor' ), to: '/edge' },
		{ id: 'live', label: __( 'Live view', 'alastor' ), to: '/live' },
	] },
	{ id: 'outside', label: __( 'Seen from outside', 'alastor' ), about: __( 'What a stranger can open or read.', 'alastor' ), parts: [
		{ id: 'exposure', stage: 'exposure', label: __( 'Outside view', 'alastor' ), to: '/exposure' },
		{ id: 'outside', from: [ 'outside', 'outside_scan' ], label: __( 'Outside scan', 'alastor' ), to: '/outside' },
		{ id: 'reputation', label: __( 'Site reputation', 'alastor' ), to: '/reputation' },
	] },
	{ id: 'records', label: __( 'Backups and records', 'alastor' ), about: __( 'Copies, quarantine and the log of what happened.', 'alastor' ), parts: [
		{ id: 'backup', stage: 'backup', label: __( 'Backups', 'alastor' ), to: '/backups' },
		{ id: 'incident', label: __( 'Quarantine', 'alastor' ), to: '/quarantine' },
		{ id: 'activity', label: __( 'Activity log', 'alastor' ), to: '/activity' },
		{ id: 'logexport', label: __( 'Log copies', 'alastor' ), to: '/logexport', none: __( 'No copy yet', 'alastor' ) },
	] },
];

/** The part of the mark that a finding belongs to. */
export function partOf( f ) {
	if ( ! f ) {
		return null;
	}
	if ( [ 'persistence', 'login', 'passkeys' ].includes( f.module ) && f.object_type === 'user' ) {
		return 'accounts';
	}
	if ( f.module === 'persistence' && [ 'option', 'post' ].includes( f.object_type ) ) {
		return 'database';
	}
	return PLANES().flatMap( ( p ) => p.parts ).find( ( p ) => p.id === f.module || p.from?.includes( f.module ) )?.id || 'scanner';
}

export const URGENT = [ 'critical', 'high' ];
export const OLD = 8 * 86400;
export const isOld = ( t ) => !! t && Date.now() / 1000 - t > OLD;
const LEVEL = { ok: 'ok', attention: 'look', problem: 'bad', off: 'off', unknown: 'unseen' };
// Other parts of the plugin, which have their own screen but no blade. They are named when they need somebody.
const ELSEWHERE = { fleet: '/fleet', desk: '/desk', expert: '/expert' };
const flat = ( id ) => String( id ).replace( /_/g, '' ); // A part that did not start is named after its folder.
const ORDER = [ 'problem', 'attention', 'unknown', 'ok', 'off' ];
/** Two answers for one part: the worse one counts, and both sentences are shown. */
const joined = ( list ) => ( list.length < 2 ? list[ 0 ] : {
	level: ORDER.find( ( l ) => list.some( ( s ) => s.level === l ) ) || 'unknown',
	text: list.map( ( s ) => s.text ).join( ' ' ),
	checked_at: Math.min( ...list.map( ( s ) => s.checked_at || Infinity ) ) < Infinity ? Math.min( ...list.map( ( s ) => s.checked_at || Infinity ) ) : null,
} );

// One short fact for a part where nothing stands out. The full sentence is one click away.
const SHORT = {
	scanner: ( n ) => sprintf( /* translators: %s: number */ _n( '%s file read', '%s files read', n, 'alastor' ), fmt.number( n ) ),
	integrity: ( n ) => sprintf( /* translators: %s: number */ _n( '%s change this week', '%s changes this week', n, 'alastor' ), fmt.number( n ) ),
	firewall: ( n ) => sprintf( /* translators: %s: number */ _n( '%s stopped this week', '%s stopped this week', n, 'alastor' ), fmt.number( n ) ),
	login: ( n ) => sprintf( /* translators: %s: number */ _n( '%s failed sign-in', '%s failed sign-ins', n, 'alastor' ), fmt.number( n ) ),
	session_guard: ( n ) => sprintf( /* translators: %s: number */ _n( '%s sudden change', '%s sudden changes', n, 'alastor' ), fmt.number( n ) ),
	spam: ( n, row ) => ( ! n ? __( 'Nothing seen', 'alastor' ) : row?.only_seen ? sprintf( /* translators: %s: number */ _n( '%s seen, not held', '%s seen, not held', n, 'alastor' ), fmt.number( n ) ) : sprintf( /* translators: %s: number */ _n( '%s held back', '%s held back', n, 'alastor' ), fmt.number( n ) ) ),
	geo: ( n ) => sprintf( /* translators: %s: number */ _n( '%s stopped', '%s stopped', n, 'alastor' ), fmt.number( n ) ),
	incident: ( n ) => ( n ? sprintf( /* translators: %s: number */ _n( '%s file kept', '%s files kept', n, 'alastor' ), fmt.number( n ) ) : __( 'Empty', 'alastor' ) ),
	activity: ( n ) => sprintf( /* translators: %s: number */ _n( '%s change this week', '%s changes this week', n, 'alastor' ), fmt.number( n ) ),
	tripwires: ( n ) => ( n ? sprintf( /* translators: %s: number */ _n( '%s alarm this week', '%s alarms this week', n, 'alastor' ), fmt.number( n ) ) : __( 'No alarm this week', 'alastor' ) ),
};

const sum = ( o ) => Object.values( o || {} ).reduce( ( a, b ) => a + b, 0 );

/**
 * Joins the answers. `check` is given while a check runs or right after it ended here:
 * { rows, at, stages, ratio, over } with `over` for a check that ended before all its parts.
 */
export function readParts( { overview, checkup, check } ) {
	const modules = Object.fromEntries( ( overview?.modules || [] ).map( ( m ) => [ flat( m.id ), m.state ] ) );
	const numbers = [ ...( overview?.back || [] ), ...( overview?.ahead || [] ) ];
	const top = overview?.findings?.top || [];
	const scan = overview?.last_jobs?.find( ( j ) => j.type === 'scanner.scan' );
	const rows = check ? check.rows : checkup?.last?.rows || [];
	const order = ( check?.stages || checkup?.stages || [] ).map( ( s ) => s.id );
	const planes = PLANES().map( ( plane, k ) => ( { ...plane, parts: plane.parts.map( ( p ) => {
		const own = numbers.filter( ( n ) => n.module === p.id || p.from?.includes( n.module ) );
		const back = ( overview?.back || [] ).find( ( n ) => n.module === p.id );
		const urgent = top.filter( ( f ) => URGENT.includes( f.severity ) && partOf( f ) === p.id );
		const row = p.stage && rows.find( ( r ) => r.id === p.stage );
		const s = joined( [ ...new Set( [ p.id, ...( p.from || [] ) ].map( flat ) ) ].map( ( id ) => modules[ id ] ).filter( Boolean ) );
		const place = p.stage ? order.indexOf( p.stage ) : -1;
		let state;
		let text = '';
		let at = null;
		let gap = null;
		if ( check && place >= 0 && ! row ) {
			state = check.over ? 'unseen' : place === check.at ? 'reading' : 'blank';
			text = check.over ? __( 'The check ended before this part.', 'alastor' ) : '';
		} else if ( s && ! ( check && row ) ) {
			state = LEVEL[ s.level ] || 'unseen';
			text = s.text;
			at = s.checked_at;
		} else if ( row ) {
			// A row says "problem" from medium on. Red is kept for what is really urgent.
			state = row.state === 'problem' ? 'look' : LEVEL[ row.state ] || 'unseen';
			text = row.text;
			at = row.at;
			if ( isOld( at ) && state === 'ok' ) {
				state = 'unseen';
			}
		} else {
			state = p.idle && overview ? 'off' : 'unseen';
			text = p.idle || __( 'There is no result yet.', 'alastor' );
		}
		if ( isOld( at ) && state === 'ok' && p.stage ) {
			state = 'unseen'; // A good answer from long ago says nothing about today.
		}
		if ( urgent.length && ! [ 'reading', 'blank' ].includes( state ) ) {
			state = 'bad';
			text = text || urgent[ 0 ].title;
		}
		if ( p.id === 'scanner' && scan && ! check ) {
			const { gone, ...skipped } = scan.summary?.skipped || {}; // A file that was deleted meanwhile is no gap.
			const n = sum( skipped );
			gap = n ? { n, to: `/scanner/scans/${ scan.id }?tab=skipped` } : null;
			state = gap && state === 'ok' ? 'part' : state;
		}
		const n = back?.value;
		const short = {
			ok: typeof n === 'number' && SHORT[ p.id ] ? SHORT[ p.id ]( n, back ) : typeof n === 'string' && p.id === 'backup' ? sprintf( /* translators: %s: such as "6 hours" */ __( '%s old', 'alastor' ), n ) : __( 'Nothing stands out', 'alastor' ),
			part: gap && sprintf( /* translators: %s: number */ _n( '%s file not read', '%s files not read', gap.n, 'alastor' ), fmt.number( gap.n ) ),
			reading: check?.count || __( 'Reading', 'alastor' ),
			blank: __( 'Waiting', 'alastor' ),
			off: p.idle || __( 'Off', 'alastor' ),
			unseen: check?.over && place >= 0 && ! row ? __( 'Not reached', 'alastor' ) : isOld( at ) ? __( 'Outdated', 'alastor' ) : p.none || __( 'Not checked', 'alastor' ),
		}[ state ] || '';
		return { ...p, plane: k, state, ratio: state === 'reading' ? check.ratio : 0, text, short, at, gap, numbers: own, urgent };
	} ) } ) );
	const shown = planes.flatMap( ( p ) => p.parts.flatMap( ( x ) => [ x.id, ...( x.from || [] ) ] ) ).map( flat );
	const others = ( overview?.modules || [] ).filter( ( m ) => ! shown.includes( flat( m.id ) ) && [ 'problem', 'attention' ].includes( m.state.level ) ).map( ( m ) => ( { id: m.id, label: m.label, text: m.state.text, to: ELSEWHERE[ m.id ] || '/diagnostics' } ) );
	return { planes, parts: planes.flatMap( ( p ) => p.parts ), others };
}

/* ---------- Three questions, one picture ---------- */
export const VIEWS = () => [
	{ id: 'now', label: __( 'Now', 'alastor' ), about: __( 'Metal: read. Striped: read in part. Outline: not checked or off. Stands out: look at it.', 'alastor' ) },
	{ id: 'checked', label: __( 'Last checked', 'alastor' ), about: __( 'Metal: checked in the last 8 days. Outline: longer ago, never, or a setting that is not checked by time.', 'alastor' ) },
	{ id: 'week', label: __( 'This week', 'alastor' ), about: __( 'Metal: something was counted in the last 7 days. Outline: nothing was, or this part does not count.', 'alastor' ) },
];
const WEEK = [ 'firewall', 'login', 'session_guard', 'spam', 'geo', 'integrity', 'tripwires', 'activity' ];

/** The same part, seen with another question. Only a new sign and a new line; what it needs stays in `need`. */
export function asked( p, view ) {
	if ( view === 'checked' ) {
		return { ...p, state: p.at && ! isOld( p.at ) ? 'ok' : 'unseen', quiet: true, short: p.at ? fmt.relative( p.at ) : p.stage ? __( 'Never', 'alastor' ) : __( 'No date', 'alastor' ) };
	}
	if ( view === 'week' ) {
		const row = WEEK.includes( p.id ) ? p.numbers.find( ( x ) => typeof x.value === 'number' && SHORT[ p.id ] ) : undefined;
		const n = row?.value;
		return { ...p, state: n > 0 ? 'ok' : 'unseen', quiet: true, short: n === undefined ? '\u2013' : n ? SHORT[ p.id ]( n, row ) : __( 'Nothing', 'alastor' ) };
	}
	return p;
}
