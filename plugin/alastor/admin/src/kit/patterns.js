/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useId, useLayoutEffect, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Button, Icon, Tag, cx } from './primitives';
import { Checkbox } from './forms';

/** A list of parts. Each `Fold` says in one line how it stands, so most of them never need to be opened. */
export const Folds = ( { children } ) => <div className="al-folds">{ children }</div>;

/**
 * `now` is the line. `tone` with `shape` marks it when something is wrong. `start` opens it at first; `force`
 * opens it each time it changes to something true (an error, an unsaved change), and the reader may close it
 * again. The content stays in the page while closed, so nothing that was typed is lost.
 */
export function Fold( { title, now, tone, shape, start = false, force = false, level = 3, about, children } ) {
	const [ open, setOpen ] = useState( !! ( start || force ) );
	const id = useId();
	const H = `h${ level }`;
	// Before the page is drawn, so that focus can go straight to a field inside.
	useLayoutEffect( () => {
		if ( force ) {
			setOpen( true );
		}
	}, [ force ] );
	return (
		<section className={ cx( 'al-fold', open && 'is-open' ) }>
			<div className="al-fold__head">
				<H><button type="button" aria-expanded={ open } aria-controls={ id } aria-describedby={ now ? `${ id }n` : undefined } onClick={ () => setOpen( ! open ) }>{ title }</button></H>
				{ now ? <p id={ `${ id }n` }>{ tone ? <Tag plain tone={ tone } shape={ shape || tone }>{ now }</Tag> : now }</p> : <span /> }
				<Icon name="chevron-down" size={ 14 } />
			</div>
			<div className="al-fold__body" id={ id } hidden={ ! open }>
				{ about && <p className="al-fold__about">{ about }</p> }
				{ children }
			</div>
		</section>
	);
}

/**
 * Numbers with their meaning. `lead` is one full sentence, `more` the dim line under it.
 * rows: [ { id, value, tone, shape, title, text, action } ], only what somebody can act on. Leave out rows that are 0.
 * share: [ { n, tone } ], parts of one whole, only when the parts add up. The rows say the same in words.
 */
export function Facts( { lead, more, rows = [], share } ) {
	const parts = ( share || [] ).filter( ( s ) => s.n > 0 );
	return (
		<div className="al-facts">
			<p className="al-facts__lead">{ lead }</p>
			{ more && <p className="al-facts__more">{ more }</p> }
			{ parts.length > 1 && <div className="al-share" aria-hidden="true">{ parts.map( ( s, i ) => <i key={ i } className={ s.tone ? `al-tone--${ s.tone }` : 'is-rest' } style={ { flex: `${ s.n } 1 0` } } /> ) }</div> }
			{ rows.length > 0 && (
				<ul className="al-facts__rows">
					{ rows.map( ( r ) => (
						<li key={ r.id || r.title }>
							<span>{ r.tone ? <Tag plain tone={ r.tone } shape={ r.shape || r.tone }>{ r.value }</Tag> : r.value }</span>
							<div>{ r.title }{ r.text && <span className="al-dim">{ r.text }</span> }</div>
							{ r.action }
						</li>
					) ) }
				</ul>
			) }
		</div>
	);
}

/** Check boxes in named groups. groups: [ { title, options: [ { value, label, help } ] } ]. Values that no group knows are kept. */
export function Choices( { groups, value = [], onChange } ) {
	const id = useId();
	const set = ( list, on ) => onChange( on ? [ ...new Set( [ ...value, ...list ] ) ] : value.filter( ( v ) => ! list.includes( v ) ) );
	return (
		<div className="al-choices">
			{ groups.map( ( g, i ) => {
				const list = g.options.map( ( o ) => o.value );
				const all = list.every( ( v ) => value.includes( v ) );
				return (
					<div key={ g.title } className="al-choices__group" role="group" aria-labelledby={ id + i }>
						<header>
							<p id={ id + i }>{ g.title }</p>
							{ /* The spoken name starts with the visible word. */ }
							<Button variant="link" aria-label={ sprintf( /* translators: 1: "All" or "None", 2: name of a group */ __( '%1$s: %2$s', 'alastor' ), all ? __( 'None', 'alastor' ) : __( 'All', 'alastor' ), g.title ) } onClick={ () => set( list, ! all ) }>{ all ? __( 'None', 'alastor' ) : __( 'All', 'alastor' ) }</Button>
						</header>
						<div className="al-stack al-stack--tight">{ g.options.map( ( o ) => <Checkbox key={ o.value } label={ o.label } help={ o.help } checked={ value.includes( o.value ) } onChange={ ( on ) => set( [ o.value ], on ) } /> ) }</div>
					</div>
				);
			} ) }
		</div>
	);
}

const WIDTHS = [ [ 38, 12 ], [ 52, 9 ], [ 31, 12 ], [ 45, 10 ], [ 36, 8 ] ];
/** Ruled lines where rows will be. Replaces grey bars for tables and lists. */
export const Waiting = ( { rows = 5 } ) => (
	<div className="al-wait" aria-hidden="true">{ Array.from( { length: rows }, ( _, i ) => <span key={ i }>{ WIDTHS[ i % 5 ].map( ( w, n ) => <i key={ n } className="al-skel" style={ { width: `${ w }%` } } /> ) }</span> ) }</div>
);

/** One tripwire. `about` says what it is. `state`: armed, tripped, problem, stale, off. */
export const Wire = ( { title, badge, about, state, what, text, actions, children } ) => (
	<article className="al-wire">
		<div><h2>{ title }</h2>{ badge }{ about && <p>{ about }</p> }</div>
		<div className={ cx( 'al-wire__line', state === 'tripped' && 'is-cut', state === 'off' && 'is-off' ) }>{ what && <code>{ what }</code> }<p>{ text }</p>{ children }</div>
		<div className="al-row">{ actions }</div>
	</article>
);
