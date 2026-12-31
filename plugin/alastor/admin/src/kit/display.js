/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useMemo, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { fmt } from './fmt';
import { Button, Icon, Link, Mark, Path, cx } from './primitives';
import { Empty } from './feedback';
import { useArrive } from './motion';
import { Level, useLevel } from './level';

/* ---------- Page structure ---------- */

/** One per screen. The title is the h1 that takes focus when the address changes. `lead` sets it larger, for the start screen. */
export function Page( { title, intro, actions, back, tabs, children, narrow, meta, lead } ) {
	const heading = useRef( null );
	useArrive( heading, title );
	useEffect( () => {
		if ( typeof title === 'string' ) {
			document.title = `${ title } \u2039 ALASTOR`;
		}
	}, [ title ] );
	return (
		<div className={ cx( 'al-page', narrow && 'al-page--narrow', lead && 'al-page--lead' ) }>
			<div className="al-page__head">
				{ back && <Link to={ back.to } quiet className="al-page__back"><Icon name="arrow-left" size={ 14 } />{ back.label }</Link> }
				<div className="al-page__title">
					<h1 ref={ heading } tabIndex={ -1 } data-al-heading>{ title }</h1>
					{ actions && <div className="al-page__actions">{ actions }</div> }
				</div>
				{ intro && <div className="al-page__intro">{ intro }</div> }
				{ meta && <div className="al-page__meta">{ meta }</div> }
			</div>
			{ tabs }
			<div className="al-page__body">{ children }</div>
		</div>
	);
}

/** A titled part of a page, straight on the page background. */
export function Section( { title, description, actions, children, id, level = 2 } ) {
	const H = `h${ level }`;
	return (
		<section className="al-section" id={ id }>
			{ ( title || actions ) && (
				<header className="al-section__head">
					<div>{ title && <H>{ title }</H> }{ description && <p className="al-dim">{ description }</p> }</div>
					{ actions && <div className="al-row">{ actions }</div> }
				</header>
			) }
			{ title ? <Level.Provider value={ level + 1 }>{ children }</Level.Provider> : children }
		</section>
	);
}

/** A bordered group. Use it when things belong together, not for every block. `flush` for tables. */
export function Panel( { title, actions, children, footer, flush } ) {
	const level = useLevel();
	const H = `h${ level }`;
	return (
		<section className={ cx( 'al-panel', flush && 'al-panel--flush' ) }>
			{ ( title || actions ) && <header className="al-panel__head">{ title && <H>{ title }</H> }{ actions && <div className="al-row">{ actions }</div> }</header> }
			<div className="al-panel__body">{ title ? <Level.Provider value={ level + 1 }>{ children }</Level.Provider> : children }</div>
			{ footer && <footer className="al-panel__foot">{ footer }</footer> }
		</section>
	);
}

/** Two halves side by side, divided by the seam. Stacks below 860 px. */
export const Diptych = ( { left, right } ) => (
	<div className="al-diptych"><div>{ left }</div><span className="al-diptych__line" aria-hidden="true" /><div>{ right }</div></div>
);

/* ---------- Timeline ---------- */

/** items: [ { id, time, title, detail, tone, shape, actor, to, body } ], newest first. Grouped by day. */
export function Timeline( { items = [], empty } ) {
	const H = `h${ useLevel() }`;
	const days = useMemo( () => {
		const out = [];
		items.forEach( ( item ) => {
			const name = fmt.day( item.time );
			if ( ! out.length || out[ out.length - 1 ].name !== name ) {
				out.push( { name, items: [] } );
			}
			out[ out.length - 1 ].items.push( item );
		} );
		return out;
	}, [ items ] );
	if ( ! items.length ) {
		return empty || <Empty compact />;
	}
	return (
		<div className="al-timeline">
			{ days.map( ( day, d ) => (
				<section key={ d }>
					<H>{ day.name }</H>
					<ol>
						{ day.items.map( ( i, n ) => (
							<li key={ i.id ?? n }>
								<time dateTime={ fmt.toDate( i.time )?.toISOString() } title={ fmt.exact( i.time ) }>{ fmt.time( i.time ) }</time>
								<span className={ `al-timeline__mark al-tone--${ i.tone || 'neutral' }` }><Mark shape={ i.shape || ( i.tone && i.tone !== 'neutral' ? i.tone : 'dot' ) } /></span>
								<div>
									<p>{ i.to ? <Link to={ i.to } quiet>{ i.title }</Link> : i.title }{ i.actor && <span className="al-dim"> { i.actor }</span> }</p>
									{ i.detail && <p className="al-dim">{ i.detail }</p> }
									{ i.body }
								</div>
							</li>
						) ) }
					</ol>
				</section>
			) ) }
		</div>
	);
}

/* ---------- Diff ---------- */

/** Unified diff text to rows with line numbers. */
export function parseDiff( text ) {
	const rows = [];
	let a = 0;
	let b = 0;
	let left = 0; // Lines still owed to the current hunk, so "--- x" inside one is a removed line.
	let right = 0;
	String( text || '' ).replace( /\r\n?/g, '\n' ).replace( /\n$/, '' ).split( '\n' ).forEach( ( line ) => {
		const hunk = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$/.exec( line );
		if ( hunk ) {
			a = Number( hunk[ 1 ] );
			b = Number( hunk[ 3 ] );
			left = hunk[ 2 ] === undefined ? 1 : Number( hunk[ 2 ] );
			right = hunk[ 4 ] === undefined ? 1 : Number( hunk[ 4 ] );
			rows.push( { kind: 'hunk', a, b, text: hunk[ 5 ].trim() } );
		} else if ( left <= 0 && right <= 0 ) {
			// File headers and anything else outside a hunk are left out.
		} else if ( line[ 0 ] === '+' ) {
			rows.push( { kind: 'add', b: b++, text: line.slice( 1 ) } );
			right--;
		} else if ( line[ 0 ] === '-' ) {
			rows.push( { kind: 'del', a: a++, text: line.slice( 1 ) } );
			left--;
		} else if ( line[ 0 ] !== '\\' ) {
			rows.push( { kind: 'same', a: a++, b: b++, text: line.slice( 1 ) } );
			left--;
			right--;
		}
	} );
	return rows;
}

/** `text` is a unified diff. `truncated` says the server cut it, so the view never looks complete when it is not. */
export function Diff( { text, path, from, to, truncated, maxHeight = 560, maxRows = 400 } ) {
	const rows = useMemo( () => parseDiff( text ), [ text ] );
	const [ all, setAll ] = useState( false );
	const [ wrap, setWrap ] = useState( false );
	const plus = rows.filter( ( r ) => r.kind === 'add' ).length;
	const minus = rows.filter( ( r ) => r.kind === 'del' ).length;
	if ( ! rows.length ) {
		return <Empty compact title={ __( 'No text differences', 'alastor' ) }>{ __( 'The files differ only in ways that text cannot show, or not at all.', 'alastor' ) }</Empty>;
	}
	const shown = all ? rows : rows.slice( 0, maxRows );
	const sign = { add: '+', del: '\u2212', same: '' };
	const spoken = { add: __( 'Added', 'alastor' ), del: __( 'Removed', 'alastor' ) };
	/* translators: 1: lines added, 2: lines removed */
	const summary = sprintf( __( '%1$d added, %2$d removed', 'alastor' ), plus, minus );
	return (
		<figure className={ cx( 'al-codeblock al-diff', wrap && 'is-wrapped' ) }>
			<figcaption className="al-codeblock__bar">
				<span className="al-codeblock__label">{ path && <Path value={ path } /> }{ ( from || to ) && <span className="al-dim">{ from } <Icon name="arrow-right" size={ 12 } label={ __( 'to', 'alastor' ) } /> { to }</span> }</span>
				<span className="al-diff__count"><span className="al-sr">{ summary }</span><span aria-hidden="true" className="al-tone--ok">+{ fmt.number( plus ) }</span><span aria-hidden="true" className="al-tone--critical">{ '\u2212' }{ fmt.number( minus ) }</span></span>
				<Button variant="quiet" size="sm" icon="wrap" aria-pressed={ wrap } label={ __( 'Wrap long lines', 'alastor' ) } onClick={ () => setWrap( ! wrap ) } />
			</figcaption>
			<div className="al-codeblock__scroll" style={ { maxHeight } } tabIndex={ 0 } role="region" aria-label={ summary }>
				<div className="al-codeblock__lines">
					{ shown.map( ( r, i ) =>
						r.kind === 'hunk' ? (
							/* translators: %d: line number */
							<div key={ i } className="al-diff__hunk">{ sprintf( __( 'Line %d', 'alastor' ), r.b || r.a ) }{ r.text && <code>{ r.text }</code> }</div>
						) : (
							<div key={ i } className={ `al-line al-line--${ r.kind }` }>
								<span className="al-line__no" data-no={ r.a ?? '' } />
								<span className="al-line__no" data-no={ r.b ?? '' } />
								<span className="al-line__sign" aria-hidden="true">{ sign[ r.kind ] }</span>
								<code>{ spoken[ r.kind ] && <span className="al-sr">{ spoken[ r.kind ] }: </span> }{ r.text || ' ' }</code>
							</div>
						)
					) }
				</div>
			</div>
			{ ( rows.length > shown.length || truncated ) && (
				<div className="al-codeblock__foot">
					{ rows.length > shown.length ? (
						/* translators: %s: number of lines */
						<Button variant="link" onClick={ () => setAll( true ) }>{ sprintf( _n( 'Show %s more line', 'Show %s more lines', rows.length - shown.length, 'alastor' ), fmt.number( rows.length - shown.length ) ) }</Button>
					) : <span className="al-dim">{ __( 'This comparison was cut because the file is large. The rest is not shown.', 'alastor' ) }</span> }
				</div>
			) }
		</figure>
	);
}
