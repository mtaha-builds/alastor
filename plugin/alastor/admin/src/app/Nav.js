/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useId, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Icon, Live, boot, cx, fmt, go, useApi } from '../kit';
import { iconOf, sections } from './registry';
import { score } from './Palette';
import { Logo } from './Logo';

const KEY = `alastor-menu-2-${ boot.user?.id || 0 }`; // A new key: the groups changed, so old choices do not fit.

function kept() {
	try {
		return JSON.parse( window.localStorage.getItem( KEY ) ) || {};
	} catch {
		return {}; // Storage can be blocked.
	}
}

function Badge( { badge } ) {
	const { data } = useApi( badge.path, { poll: 60000 } );
	const n = data ? Number( badge.read( data ) ) : 0;
	return n > 0 ? <Live value={ n } className="al-nav__badge">{ fmt.compact( n ) }<span className="al-sr"> { badge.label }</span></Live> : null;
}

export function Nav( { active, onPick, onSearch } ) {
	const groups = useRef( null );
	const id = useId();
	const [ choice, setChoice ] = useState( kept ); // Only what the visitor changed.
	const [ text, setText ] = useState( '' );
	const words = text.trim().toLowerCase().split( /\s+/ ).filter( Boolean );
	const all = sections();
	const match = ( about ) => all.map( ( g ) => ( { ...g, items: g.items.filter( ( s ) => score( about ? { ...s, hint: g.label } : { label: s.label }, words ) ) } ) ).filter( ( g ) => g.items.length );
	// One or two letters begin too many of the words about a page, so its name comes first.
	const short = words.length && words.join( '' ).length < 3 ? match( false ) : [];
	const named = short.length ? short : match( true );
	const list = words.length ? named : all;
	const hits = words.length ? list.flatMap( ( g ) => g.items ) : [];
	// Enter opens the closest name, and that one is marked.
	const best = [ ...hits ].sort( ( a, b ) => score( b, words ) - score( a, words ) )[ 0 ];
	useEffect( () => {
		// Only the menu scrolls, never the page: scrollIntoView would move both.
		const box = groups.current;
		const el = box?.querySelector( '.is-active' );
		if ( el ) {
			const top = el.getBoundingClientRect().top - box.getBoundingClientRect().top;
			if ( top < 0 || top > box.clientHeight - 40 ) {
				box.scrollTop += top - box.clientHeight / 2;
			}
		}
	}, [ active ] );
	const toggle = ( key, open ) => {
		const next = { ...choice, [ key ]: open };
		setChoice( next );
		try {
			window.localStorage.setItem( KEY, JSON.stringify( next ) );
		} catch {
			// See kept().
		}
	};
	const onKey = ( e ) => {
		if ( e.key === 'Escape' && text ) {
			e.preventDefault();
			e.stopPropagation(); // On a phone the first Escape clears the filter, the second closes the menu.
			setText( '' );
		} else if ( e.key === 'Enter' && best && ! e.nativeEvent.isComposing ) {
			e.preventDefault();
			setText( '' );
			onPick?.();
			go( `/${ best.id }` );
		}
	};
	return (
		<nav className="al-nav" aria-label="ALASTOR">
			<a className="al-nav__brand" href="#/" onClick={ onPick } aria-label={ __( 'ALASTOR, overview', 'alastor' ) }><Logo /></a>
			<div className="al-nav__filter">
				<Icon name="search" size={ 14 } />
				<input type="search" value={ text } onChange={ ( e ) => setText( e.target.value ) } onKeyDown={ onKey } aria-label={ __( 'Filter the menu', 'alastor' ) } placeholder={ __( 'Filter the menu', 'alastor' ) } aria-controls={ id } autoComplete="off" spellCheck={ false } />
				{ text && <Button variant="quiet" size="sm" icon="close" aria-label={ __( 'Clear', 'alastor' ) } onClick={ () => setText( '' ) } /> }
			</div>
			<p className="al-sr" role="status">{ words.length > 0 && sprintf( /* translators: %d: number of menu entries */ _n( '%d entry', '%d entries', hits.length, 'alastor' ), hits.length ) }</p>
			<div className="al-nav__groups" ref={ groups } id={ id }>
				{ list.map( ( g ) => {
					const open = ! g.label || words.length > 0 || ( choice[ g.id ] ?? g.items.some( ( s ) => s.id === active ) );
					// A folded group still shows where you are.
					const shown = open ? g.items : g.items.filter( ( s ) => s.id === active );
					return (
						<div key={ g.id } className={ cx( 'al-nav__group', ! shown.length && 'is-folded' ) } role="group" aria-label={ g.label || __( 'Overview', 'alastor' ) }>
							{ g.label && ( words.length ? <p className="al-nav__head">{ g.label }</p> : (
								<button type="button" className="al-nav__head" aria-expanded={ open } aria-controls={ id + g.id } onClick={ () => toggle( g.id, ! open ) }>
									<span>{ g.label }</span>
									{ ! open && g.items.filter( ( s ) => s.badge && s.id !== active ).map( ( s ) => <Badge key={ s.id } badge={ s.badge } /> ) }
									<Icon name="chevron-down" size={ 12 } />
								</button>
							) ) }
							<ul id={ id + g.id }>
								{ shown.map( ( s ) => (
									<li key={ s.id }>
										<a href={ `#/${ s.id }` } className={ cx( 'al-nav__item', s.id === active && 'is-active', best && s.id === best.id && 'is-first' ) } aria-current={ s.id === active ? 'page' : undefined } onClick={ onPick }>
											<Icon name={ iconOf( s ) } />
											<span>{ s.label }</span>
											{ s.badge && <Badge badge={ s.badge } /> }
										</a>
									</li>
								) ) }
							</ul>
						</div>
					);
				} ) }
				{ words.length > 0 && ! hits.length && (
					<div className="al-nav__none">
						<p>{ __( 'No menu entry matches.', 'alastor' ) }</p>
						{ onSearch && <Button size="sm" onClick={ () => {
							onPick?.();
							onSearch();
						} }>{ __( 'Search everything', 'alastor' ) }</Button> }
					</div>
				) }
			</div>
			{ boot.version && <p className="al-nav__foot">{ sprintf( /* translators: %s: version number */ __( 'Version %s', 'alastor' ), boot.version ) }</p> }
		</nav>
	);
}
