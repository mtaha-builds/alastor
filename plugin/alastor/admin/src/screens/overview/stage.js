/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useLayoutEffect, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Icon, Link, LivingMark, Mark, OUT, RAISED, Time, blade, cx, fmt, play } from '../../kit';
import { VIEWS } from './parts';

// The shapes of the kit, so that a sign means the same in the whole app.
const SHAPE = { ok: 'ok', part: 'half', look: 'medium', bad: 'critical', off: 'cross', unseen: 'ask', reading: 'dot', blank: 'dot' };
const word = ( state ) => ( { ok: __( 'Nothing stands out', 'alastor' ), part: __( 'Read in part', 'alastor' ), look: __( 'To look at', 'alastor' ), bad: __( 'Needs you now', 'alastor' ), off: __( 'Off', 'alastor' ), unseen: __( 'Not checked', 'alastor' ), reading: __( 'Reading', 'alastor' ), blank: __( 'Waiting', 'alastor' ) }[ state ] );
const LOUD = [ 'bad', 'look', 'part' ];

function Detail( { p } ) {
	const waits = [ 'blank', 'reading' ].includes( p.state );
	return (
		<div className="al-stage__detail">
			<p>{ waits ? __( 'The result comes here as soon as the server has it.', 'alastor' ) : p.text }{ ! waits && p.at > 0 && <> <Time value={ p.at } prefix={ __( 'Checked', 'alastor' ) } />.</> }</p>
			{ p.gap && <p>{ sprintf( /* translators: %s: number */ _n( '%s file was not or only partly read. It counts as not checked.', '%s files were not or only partly read. They count as not checked.', p.gap.n, 'alastor' ), fmt.number( p.gap.n ) ) } <Link to={ p.gap.to }>{ __( 'See which', 'alastor' ) }</Link></p> }
			{ p.urgent.length > 0 && <ul>{ p.urgent.map( ( f ) => <li key={ f.id }><Link to={ `/findings/${ f.id }` }>{ f.title }</Link></li> ) }</ul> }
			{ p.numbers.length > 0 && <dl>{ p.numbers.map( ( n, i ) => <div key={ i }><dt>{ n.link ? <Link quiet to={ n.link.replace( /^#/, '' ) }>{ n.label }</Link> : n.label }</dt><dd>{ typeof n.value === 'number' ? fmt.number( n.value ) : n.value }</dd></div> ) }</dl> }
			<p><Link to={ p.to }>{ sprintf( /* translators: %s: name of a screen */ __( 'Open %s', 'alastor' ), p.label ) }</Link></p>
		</div>
	);
}

function Row( { p, open, near, onOpen, onNear } ) {
	const loud = LOUD.includes( p.state ) && ! p.quiet && p.text;
	return (
		<li className={ cx( `is-${ p.state }`, open && 'is-open', near && 'is-near', p.quiet && 'is-quiet' ) } data-part={ p.id } onPointerEnter={ ( e ) => e.pointerType === 'mouse' && onNear( p.id ) } onPointerLeave={ () => onNear( null ) }>
			<button type="button" className="al-stage__row" aria-expanded={ open } onClick={ () => onOpen( p.id ) } onFocus={ ( e ) => e.target.matches( ':focus-visible' ) && onNear( p.id ) } onBlur={ () => onNear( null ) }>
				<Mark shape={ SHAPE[ p.state ] } />
				<span className="al-stage__name"><span className="al-sr">{ p.quiet ? '' : `${ word( p.state ) }: ` }</span>{ p.label }</span>
				<span className="al-stage__short">{ loud && p.state !== 'part' ? '' : p.short }</span>
				{ loud && p.state !== 'part' && ! open && <span className="al-stage__line">{ p.text }</span> }
			</button>
			{ open && <Detail p={ p } /> }
		</li>
	);
}

function Plane( { plane, open, near, onOpen, onNear } ) {
	const [ all, setAll ] = useState( false );
	const told = plane.parts.some( ( p ) => p.quiet ); // "This week" and "Last checked" are about every row, so none folds away.
	const n = ( s ) => ( told ? 0 : plane.parts.filter( ( p ) => p.state === s ).length );
	// On a phone the quiet rows fold into one line that says how many there are and how they stand.
	const quiet = [ n( 'ok' ) && sprintf( /* translators: %d: number of parts */ _n( '%d where nothing stands out', '%d where nothing stands out', n( 'ok' ), 'alastor' ), n( 'ok' ) ), n( 'blank' ) && sprintf( /* translators: %d: number of parts */ _n( '%d waiting', '%d waiting', n( 'blank' ), 'alastor' ), n( 'blank' ) ) ].filter( Boolean ).join( ', ' );
	return (
		<section className={ cx( 'al-stage__plane', ( all || told ) && 'is-all' ) } aria-label={ plane.label }>
			<h2>{ plane.label }</h2>
			<ul>{ plane.parts.map( ( p ) => <Row key={ p.id } p={ p } open={ open === p.id } near={ near === p.id } onOpen={ onOpen } onNear={ onNear } /> ) }</ul>
			{ quiet && <button type="button" className="al-stage__more" aria-expanded={ all } onClick={ () => setAll( ! all ) }>{ all ? __( 'Show less', 'alastor' ) : quiet }<Icon name={ all ? 'chevron-up' : 'chevron-down' } size={ 14 } /></button> }
		</section>
	);
}

/** One thin line of light from the blade the eye looks at to its row. Only where the lists stand beside the mark. */
function Sight( { target, dep } ) {
	const [ d, setD ] = useState( '' );
	const line = useRef( null );
	const { id, plane, index, of, state, raised } = target || {};
	useLayoutEffect( () => {
		const host = line.current.parentNode;
		const draw = () => {
			const row = id && host.querySelector( `[data-part="${ id }"] .al-stage__row` );
			const mark = host.querySelector( '.al-living' );
			if ( ! row || ! mark || window.getComputedStyle( host ).getPropertyValue( '--beside' ).trim() !== '1' ) {
				setD( '' );
				return;
			}
			const o = host.getBoundingClientRect();
			const r = row.getBoundingClientRect();
			const m = mark.getBoundingClientRect();
			const k = m.width / 512;
			const b = blade( plane, index, of );
			const out = ( OUT[ state ] || 0 ) + ( raised ? RAISED : 0 ) + 7;
			const x = m.left - o.left + ( b.tip[ 0 ] + b.dir[ 0 ] * out ) * k;
			const y = m.top - o.top + ( b.tip[ 1 ] + 24 + b.dir[ 1 ] * out ) * k;
			const left = plane % 2 === 0;
			const rx = ( left ? r.right : r.left ) - o.left;
			const ry = Math.round( r.bottom - o.top ) - 0.5;
			const bend = rx + ( left ? 16 : -16 );
			setD( `M${ rx } ${ ry }H${ bend }${ plane > 1 && ry > y ? `V${ y.toFixed( 1 ) }` : '' }L${ x.toFixed( 1 ) } ${ y.toFixed( 1 ) }` );
		};
		draw();
		const ro = new ResizeObserver( draw );
		ro.observe( host );
		return () => ro.disconnect();
	}, [ id, plane, index, of, state, raised, dep ] );
	useEffect( () => {
		play( line.current, [ { opacity: 0 }, { opacity: 1 } ], { duration: 160 } );
	}, [ id ] );
	return <svg className="al-stage__sight" aria-hidden="true" focusable="false" ref={ line }>{ d && <path d={ d } /> }</svg>;
}

/**
 * The mark in the middle and its four planes around it. `children` is what is said under the mark.
 * `aim`: the part the eye looks at when nothing is pointed at.
 */
export function Stage( { planes, open, onOpen, aim, lids, setting, view, onView, children } ) {
	const box = useRef( null );
	const dir = document.dir === 'rtl' || document.body.classList.contains( 'rtl' ) ? 'rtl' : 'ltr';
	const [ near, setNear ] = useState( null );
	const parts = planes.flatMap( ( p ) => p.parts );
	const id = near || open || aim;
	const p = parts.find( ( x ) => x.id === id );
	const raised = near || open;
	const target = p && { id, plane: p.plane, state: p.state, index: planes[ p.plane ].parts.indexOf( p ), of: planes[ p.plane ].parts.length, raised: raised === id };
	const move = ( e ) => {
		const step = { ArrowDown: 1, ArrowUp: -1 }[ e.key ];
		if ( e.key === 'Escape' && open ) {
			onOpen( open );
			box.current.querySelector( `[data-part="${ open }"] .al-stage__row` )?.focus();
		} else if ( step && e.target.classList.contains( 'al-stage__row' ) ) {
			e.preventDefault();
			const all = [ ...box.current.querySelectorAll( '.al-stage__row' ) ].filter( ( n ) => n.getClientRects().length );
			all[ ( all.indexOf( e.target ) + step + all.length ) % all.length ].focus();
		}
	};
	const list = ( k ) => <Plane key={ k } plane={ planes[ k ] } open={ open } near={ id } onOpen={ onOpen } onNear={ setNear } />;
	return (
		<div className="al-stage-room">
			{ /* A plane keeps its side of the mark in every language, so only the words inside turn. */ }
			<div className="al-stage" dir="ltr" ref={ box } onKeyDown={ move } role="presentation">
				<Sight target={ target } dep={ `${ open }${ view }${ parts.map( ( x ) => x.state ).join() }` } />
				<div className="al-stage__mid" dir={ dir }>
					<div className={ cx( 'al-stage__mark', setting && 'is-setting' ) }>
						<LivingMark planes={ planes.map( ( x ) => x.parts ) } raised={ raised } look={ id } lids={ lids } onLook={ setNear } onPick={ ( x ) => {
							onOpen( x );
							window.requestAnimationFrame( () => box.current?.querySelector( `[data-part="${ x }"] .al-stage__row` )?.focus( { preventScroll: false } ) );
						} } />
					</div>
					<div className="al-stage__say">{ children }</div>
				</div>
				<div className="al-stage__side" dir={ dir }>{ list( 0 ) }{ list( 2 ) }</div>
				<div className="al-stage__side" dir={ dir }>{ list( 1 ) }{ list( 3 ) }</div>
			</div>
			{ onView && (
				<div className="al-stage__views">
					<div role="group" aria-label={ __( 'What the mark shows', 'alastor' ) }>{ VIEWS().map( ( v ) => <button key={ v.id } type="button" aria-pressed={ v.id === view } onClick={ () => onView( v.id ) }>{ v.label }</button> ) }</div>
					<p>{ VIEWS().find( ( v ) => v.id === view ).about }</p>
				</div>
			) }
		</div>
	);
}
