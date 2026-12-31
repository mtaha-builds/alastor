/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useId, useMemo, useRef, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { Icon, Mark, api, go, severityLabel, toast, useApi, useDebounced } from '../kit';
import { Portal, useModal } from '../kit/layer';
import { allScreens, iconOf, sections } from './registry';
import { fieldsFor, homeOf } from '../screens/settings/fields';
import { settingNames } from '../screens/settings/names';
import { setTheme } from './theme';
import { answers } from './answers';
import { keysOn, setKeys, useKeys } from './keys';

let seen = []; // Screens of this visit, newest first.
export const visited = ( id ) => {
	seen = [ id, ...seen.filter( ( s ) => s !== id ) ].filter( Boolean ).slice( 0, 5 );
};

/** Every typed word must begin some word of the text. Earlier and exact matches rank first. */
export function score( item, words ) {
	const label = item.label.toLowerCase();
	const all = `${ label } ${ ( item.keywords || '' ).toLowerCase() } ${ ( item.hint || '' ).toLowerCase() }`;
	const parts = all.split( /[\s/._-]+/ );
	let total = 0;
	for ( const w of words ) {
		if ( label.startsWith( w ) ) {
			total += 5;
		} else if ( parts.some( ( p ) => p.startsWith( w ) ) ) {
			total += label.includes( w ) ? 3 : 1;
		} else {
			return 0;
		}
	}
	return total;
}

function commands() {
	// The heading a screen has in the menu.
	const under = Object.fromEntries( sections().flatMap( ( g ) => g.items.map( ( s ) => [ s.id, g.label ] ) ) );
	const screens = [];
	const actions = [];
	allScreens().forEach( ( s ) => {
		if ( ! s.hidden ) {
			screens.push( { id: s.id, kind: 'screen', label: s.label, icon: iconOf( s ), hint: under[ s.id ] || __( 'Overview', 'alastor' ), keywords: s.keywords, run: () => go( `/${ s.id }` ) } );
		}
		( s.pages || [] ).forEach( ( p ) => screens.push( { id: p.to, kind: 'screen', label: p.label, icon: p.icon || iconOf( s ), hint: s.label, keywords: p.keywords, run: () => go( p.to ) } ) );
		( s.actions || [] ).forEach( ( a ) => actions.push( { icon: 'bolt', hint: s.label, ...a, id: `${ s.id }:${ a.id }`, kind: 'action', run: () => ( a.to ? go( a.to ) : a.run( { go, toast, api } ) ) } ) );
	} );
	actions.push(
		{ id: 'light', kind: 'action', label: __( 'Use the light theme', 'alastor' ), icon: 'sun', keywords: 'theme appearance', run: () => setTheme( 'light' ) },
		{ id: 'dark', kind: 'action', label: __( 'Use the dark theme', 'alastor' ), icon: 'moon', keywords: 'theme appearance', run: () => setTheme( 'dark' ) },
		{ id: 'system', kind: 'action', label: __( 'Use the theme of this device', 'alastor' ), icon: 'system', keywords: 'theme appearance system', run: () => setTheme( 'system' ) },
		{ id: 'keys', kind: 'action', label: keysOn() ? __( 'Turn single-key shortcuts off', 'alastor' ) : __( 'Turn single-key shortcuts on', 'alastor' ), icon: 'bolt', hint: __( 'o f s q a', 'alastor' ), keywords: 'keyboard shortcut keys', run: () => {
			setKeys( ! keysOn() );
			toast.ok( keysOn() ? __( 'On: o overview, f findings, s scan, q quarantine, a activity', 'alastor' ) : __( 'Single-key shortcuts are off', 'alastor' ) );
		} }
	);
	return { screens, actions, settings: settings() };
}

/** Every single setting, each with the page that explains it. A page with a form opens with that setting in view. */
function settings() {
	const screens = allScreens();
	const ids = screens.map( ( s ) => s.id );
	const out = [];
	const add = ( part, field, label, group ) => {
		const home = homeOf( part, ids, field ) || `/settings/${ part }`;
		const screen = screens.find( ( s ) => s.id === home.split( '/' )[ 1 ] );
		out.push( { id: `s${ part }.${ field }`, kind: 'setting', label, icon: 'settings', hint: group && group !== label && screen ? `${ screen.label }, ${ group }` : screen?.label, run: () => go( home, { query: { field } } ) } );
	};
	[ 'general', 'notifications', 'channels', 'activity', 'reports' ].forEach( ( part ) => ( fieldsFor( part ) || [] ).forEach( ( f ) => f.label && add( part, f.id, f.label, f.group ) ) );
	Object.entries( settingNames() ).forEach( ( [ part, names ] ) => Object.entries( names ).forEach( ( [ field, label ] ) => homeOf( part, ids ) && add( part, field, label ) ) );
	return out;
}

export function Palette( { open, onClose } ) {
	const ref = useModal( open, onClose );
	useKeys( open );
	return open ? (
		<Portal>
			<div className="al-scrim al-scrim--palette" onPointerDown={ ( e ) => e.target === e.currentTarget && onClose() }>
				<div ref={ ref } className="al-palette" role="dialog" aria-modal="true" aria-label={ __( 'Go to or search', 'alastor' ) }><Body onClose={ onClose } /></div>
			</div>
		</Portal>
	) : null;
}

function Body( { onClose } ) {
	const [ text, setText ] = useState( '' );
	const [ at, setAt ] = useState( 0 );
	const list = useRef( null );
	const id = useId();
	const all = useMemo( commands, [] );
	const query = text.trim();
	const settled = useDebounced( query, 220 );
	const search = settled.length > 1 && allScreens().some( ( s ) => s.id === 'findings' );
	const found = useApi( search ? '/findings' : null, { params: { search: settled, per_page: 6 }, cache: false } );

	const overview = useApi( '/overview' );

	const groups = useMemo( () => {
		const words = query.toLowerCase().split( /\s+/ ).filter( Boolean );
		const pick = ( items, max ) => ( words.length ? items.map( ( i ) => [ score( i, words ), i ] ).filter( ( x ) => x[ 0 ] ).sort( ( a, b ) => b[ 0 ] - a[ 0 ] ).map( ( x ) => x[ 1 ] ) : items ).slice( 0, max );
		const hits = search && query === settled && found.data ? ( found.data.items || [] ).map( ( f ) => ( { id: `f${ f.id }`, kind: 'finding', label: f.title, hint: f.object, severity: f.severity, run: () => go( `/findings/${ f.id }` ) } ) ) : [];
		// Before anything is typed: where you were before this screen.
		const back = words.length ? [] : seen.slice( 1, 4 ).map( ( s ) => all.screens.find( ( x ) => x.id === s ) ).filter( Boolean ).map( ( x ) => ( { ...x, id: `r${ x.id }` } ) );
		return [
			{ label: __( 'From your records', 'alastor' ), items: answers( query, overview.data ) },
			{ label: __( 'Recent', 'alastor' ), items: back },
			{ label: __( 'Screens', 'alastor' ), items: pick( all.screens, words.length ? 8 : 40 ) },
			{ label: __( 'Actions', 'alastor' ), items: pick( all.actions, 8 ) },
			{ label: __( 'Settings', 'alastor' ), items: words.length ? pick( all.settings, 6 ) : [] },
			{ label: __( 'Findings', 'alastor' ), items: hits },
		].filter( ( g ) => g.items.length );
	}, [ query, settled, search, found.data, all, overview.data ] );
	const flat = groups.flatMap( ( g ) => g.items );
	const current = Math.min( at, flat.length - 1 );

	useEffect( () => setAt( 0 ), [ query ] );
	useEffect( () => {
		list.current?.querySelector( '[aria-selected="true"]' )?.scrollIntoView( { block: 'nearest' } );
	}, [ current, flat.length ] );
	const run = ( item ) => {
		if ( item ) {
			onClose();
			// After the dialog has given focus back, so the new screen can take it.
			setTimeout( () => item.run(), 0 );
		}
	};
	const onKey = ( e ) => {
		const next = { ArrowDown: current + 1, ArrowUp: current - 1, PageDown: current + 8, PageUp: current - 8 }[ e.key ];
		if ( next !== undefined && flat.length ) {
			e.preventDefault();
			const wrap = e.key.startsWith( 'Arrow' );
			setAt( wrap ? ( next + flat.length ) % flat.length : Math.max( 0, Math.min( flat.length - 1, next ) ) );
		} else if ( e.key === 'Enter' && ! e.nativeEvent.isComposing ) {
			e.preventDefault();
			run( flat[ current ] );
		}
	};
	let n = -1;
	return (
		<>
			<div className="al-palette__input">
				<Icon name="search" />
				<input data-autofocus type="text" role="combobox" aria-expanded="true" aria-controls={ `${ id }l` } aria-activedescendant={ flat[ current ] ? `${ id }${ current }` : undefined } aria-autocomplete="list" aria-label={ __( 'Go to or search', 'alastor' ) } placeholder={ __( 'Screen, setting, finding or a question', 'alastor' ) } value={ text } onChange={ ( e ) => setText( e.target.value ) } onKeyDown={ onKey } spellCheck={ false } autoComplete="off" />
				<kbd aria-hidden="true">Esc</kbd>
			</div>
			<div className="al-palette__list" id={ `${ id }l` } role="listbox" ref={ list } aria-label={ __( 'Results', 'alastor' ) }>
				{ groups.map( ( g ) => (
					<div key={ g.label } role="group" aria-label={ g.label }>
						<p aria-hidden="true">{ g.label }</p>
						{ g.items.map( ( item ) => {
							const i = ++n;
							return (
								<div key={ item.id } id={ `${ id }${ i }` } role="option" aria-selected={ i === current } className={ `al-palette__item${ item.kind === 'answer' ? ' is-answer' : '' }` } onPointerMove={ () => i !== current && setAt( i ) } onClick={ () => run( item ) }>
									{ item.kind === 'finding' ? <span className={ `al-tone--${ item.severity }` } title={ severityLabel( item.severity ) }><Mark shape={ item.severity } /><span className="al-sr">{ severityLabel( item.severity ) }</span></span> : <Icon name={ item.icon || 'arrow-right' } /> }
									<span className="al-palette__label">{ item.label }</span>
									{ item.hint && <span className={ item.kind === 'finding' ? 'al-palette__hint al-mono' : 'al-palette__hint' }>{ item.hint }</span> }
								</div>
							);
						} ) }
					</div>
				) ) }
				{ ! flat.length && <p className="al-palette__none" role="status">{ search && ( found.loading || query !== settled ) ? __( 'Searching findings', 'alastor' ) : __( 'No screen, setting, action or finding matches', 'alastor' ) }</p> }
				{ found.error && <p className="al-palette__none" role="status">{ __( 'Findings could not be searched:', 'alastor' ) } { found.error.title }</p> }
			</div>
			<p className="al-palette__keys" aria-hidden="true"><span><kbd>{ '\u2191' }</kbd><kbd>{ '\u2193' }</kbd>{ __( 'choose', 'alastor' ) }</span><span><kbd>{ '\u21b5' }</kbd>{ __( 'open', 'alastor' ) }</span></p>
		</>
	);
}
