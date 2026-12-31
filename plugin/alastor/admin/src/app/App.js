/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useLayoutEffect, useRef, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { Button, Empty, Page, useRoute } from '../kit';
import { ToastHost } from '../kit/overlays';
import { Scrim, useModal } from '../kit/layer';
import { carry, play } from '../kit/motion';
import { allScreens } from './registry';
import { ErrorBoundary } from './ErrorBoundary';
import { Nav } from './Nav';
import { TopBar } from './TopBar';
import { Palette, visited } from './Palette';

function MobileNav( { open, onClose, active, onSearch } ) {
	const ref = useModal( open, onClose );
	return open ? (
		<Scrim kind="nav" onPress={ onClose }>
			<div ref={ ref } className="al-mobilenav" role="dialog" aria-modal="true" aria-label={ __( 'Menu', 'alastor' ) }>
				<Button variant="quiet" icon="close" aria-label={ __( 'Close', 'alastor' ) } onClick={ onClose } className="al-mobilenav__close" />
				<Nav active={ active } onPick={ onClose } onSearch={ onSearch } />
			</div>
		</Scrim>
	) : null;
}

function Missing( { id } ) {
	return (
		<Page title={ __( 'This screen does not exist', 'alastor' ) } narrow>
			<Empty title={ id ? `#/${ id }` : __( 'No screens are installed', 'alastor' ) } action={ allScreens().length > 0 && <Button href={ `#/${ allScreens()[ 0 ].id }` }>{ __( 'Go to the first screen', 'alastor' ) }</Button> }>
				{ __( 'The link may be old, or the part it belongs to is switched off. Diagnostics lists parts that could not start.', 'alastor' ) }
			</Empty>
		</Page>
	);
}

const panel = () => [ ...document.querySelectorAll( '.al-scrim--drawer' ) ].some( ( el ) => ! el.closest( '.al-ghost' ) );

export function App() {
	const { screen, parts } = useRoute();
	const [ menu, setMenu ] = useState( false );
	const [ palette, setPalette ] = useState( false );
	const main = useRef( null );
	const screens = allScreens();
	const current = screen ? screens.find( ( s ) => s.id === screen ) : screens.find( ( s ) => s.id === 'overview' ) || screens[ 0 ];
	const Screen = current?.component;
	const place = `${ screen }/${ parts.join( '/' ) }`;

	useEffect( () => {
		// Capture, so WordPress's own command palette does not open as well.
		const on = ( e ) => {
			if ( ( e.ctrlKey || e.metaKey ) && ! e.shiftKey && ! e.altKey && e.key.toLowerCase() === 'k' ) {
				e.preventDefault();
				e.stopImmediatePropagation();
				setPalette( ( v ) => ! v );
			}
		};
		window.addEventListener( 'keydown', on, true );
		return () => window.removeEventListener( 'keydown', on, true );
	}, [] );

	// The title of a pressed row travels to the page it opens. Caught here, so that no screen has to know.
	useEffect( () => {
		const on = ( e ) => ( e.type === 'click' || e.key === 'Enter' ) && carry( e.target );
		const box = main.current;
		box.addEventListener( 'click', on, true );
		box.addEventListener( 'keydown', on, true );
		return () => {
			box.removeEventListener( 'click', on, true );
			box.removeEventListener( 'keydown', on, true );
		};
	}, [] );

	// A new address: go to the top and give the heading focus, so keyboard and screen-reader users start there.
	const last = useRef( null );
	const was = useRef( null );
	const beside = useRef( false ); // The address before belonged to a panel beside its list.
	useLayoutEffect( () => {
		if ( was.current !== null && was.current !== place && ! panel() && ! beside.current ) {
			// The new page is there at once; its content comes up out of the dark in one short breath.
			play( main.current?.querySelector( '.al-page__body' ), [ { opacity: 0.3 }, { opacity: 1 } ], { duration: 140 } );
		}
		was.current = place;
		visited( current?.id );
	}, [ place ] ); // eslint-disable-line react-hooks/exhaustive-deps
	useEffect( () => {
		const before = last.current;
		const closed = beside.current;
		last.current = place;
		beside.current = panel();
		if ( before === null || before === place ) {
			return;
		}
		// A panel opens beside its list and closes again: the list stays where it is, and so does its row.
		if ( beside.current || ( closed && document.activeElement !== main.current && main.current?.contains( document.activeElement ) ) ) {
			return;
		}
		// Tabs on one screen keep focus on the tab that was used.
		if ( document.activeElement?.closest?.( '.al-tabs' ) ) {
			return;
		}
		window.scrollTo( 0, 0 );
		const t = requestAnimationFrame( () => ( main.current?.querySelector( 'h1[data-al-heading]' ) || main.current )?.focus( { preventScroll: true } ) );
		return () => cancelAnimationFrame( t ); // eslint-disable-line consistent-return
	}, [ place ] );

	return (
		<div className="al-app">
			<a className="al-skip" href="#al-main" onClick={ ( e ) => {
				e.preventDefault();
				main.current.focus();
			} }>{ __( 'Skip to content', 'alastor' ) }</a>
			<div className="al-app__side"><Nav active={ current?.id } onSearch={ () => setPalette( true ) } /></div>
			<div className="al-app__body">
				<TopBar onMenu={ () => setMenu( true ) } menuOpen={ menu } onSearch={ () => setPalette( true ) } />
				{ /* WordPress wraps the page in role="main" already, so this is a plain element. */ }
				<div className="al-main" id="al-main" tabIndex={ -1 } ref={ main }>
					<ErrorBoundary name={ current?.id || screen }>{ Screen ? <Screen key={ current.id } /> : <Missing id={ screen } /> }</ErrorBoundary>
				</div>
			</div>
			<MobileNav open={ menu } onClose={ () => setMenu( false ) } active={ current?.id } onSearch={ () => setPalette( true ) } />
			<Palette open={ palette } onClose={ () => setPalette( false ) } />
			<ToastHost />
		</div>
	);
}
