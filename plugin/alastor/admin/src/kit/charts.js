/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useId, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { fmt } from './fmt';
import { useWidth } from './hooks';
import { Button, cx } from './primitives';
import { Empty } from './feedback';

const PAD = { top: 10, right: 2, bottom: 24, left: 40 };
// A series keeps its colour by position. The first one is neutral, so colour marks only what is set against it.
const color = ( s, i ) => s.color || `var(--al-series-${ i % 4 })`;

function scaleTop( max ) {
	if ( max <= 4 ) {
		return Math.max( 1, Math.ceil( max ) );
	}
	const p = 10 ** Math.floor( Math.log10( max / 2 ) );
	const step = [ 1, 2, 2.5, 5, 10 ].map( ( m ) => m * p ).find( ( s ) => s * 2 >= max && Number.isInteger( s ) );
	return ( step || Math.ceil( max / 2 ) ) * 2;
}

/**
 * Shared frame: caption, legend, axes, keyboard and pointer reading, and the same numbers as a table.
 * `loading` keeps the place of the chart, so that nothing below it jumps when the numbers arrive.
 * data: [ { label, tip, values: [ n, … ] } ] or [ { label, value } ]. series: [ { label } ], at most three.
 */
function Chart( { title, data = [], series, height = 180, format = fmt.number, empty, draw, stacked, summary, loading } ) {
	const [ box, width ] = useWidth();
	const [ at, setAt ] = useState( null );
	const [ table, setTable ] = useState( false );
	const [ fresh, setFresh ] = useState( true ); // It is drawn once, not again when the data is refreshed.
	const ready = width > 0 && data.length > 0;
	useEffect( () => {
		if ( ready ) {
			const t = setTimeout( () => setFresh( false ), 400 );
			return () => clearTimeout( t );
		}
		return undefined;
	}, [ ready ] );
	const id = useId();
	const rows = data.map( ( d ) => ( { ...d, values: ( d.values || [ d.value ] ).map( ( v ) => Number( v ) || 0 ) } ) );
	const list = ( series || [ { label: title } ] ).slice( 0, 3 );
	const legend = list.length > 1 && <span className="al-chart__legend">{ list.map( ( s, i ) => <span key={ i }><i style={ { background: color( s, i ) } } />{ s.label }</span> ) }</span>;
	if ( loading ) {
		return <figure className="al-chart" aria-busy="true"><figcaption className="al-chart__head"><span className="al-chart__title">{ title }</span>{ legend }<Button variant="link" disabled>{ __( 'Show as table', 'alastor' ) }</Button></figcaption><div className="al-chart__plot" style={ { height } } /></figure>;
	}
	if ( ! rows.length || ( empty && rows.every( ( r ) => r.values.every( ( v ) => ! v ) ) ) ) {
		return empty || <Empty compact title={ __( 'No data for this period', 'alastor' ) } />;
	}
	const max = Math.max( ...rows.map( ( r ) => ( stacked ? r.values.reduce( ( a, b ) => a + b, 0 ) : Math.max( ...r.values ) ) ) );
	const top = scaleTop( max );
	const w = Math.max( 0, width - PAD.left - PAD.right );
	const h = height - PAD.top - PAD.bottom;
	const step = w / rows.length;
	const x = ( i ) => PAD.left + step * ( i + 0.5 );
	const y = ( v ) => PAD.top + h - ( v / top ) * h;
	const ticks = top === 1 ? [ 0, 1 ] : [ 0, top / 2, top ].filter( Number.isInteger );
	const every = Math.max( 1, Math.ceil( 64 / Math.max( step, 1 ) ) );
	const move = ( e ) => {
		const left = e.clientX - e.currentTarget.getBoundingClientRect().left - PAD.left;
		setAt( Math.max( 0, Math.min( rows.length - 1, Math.floor( left / step ) ) ) );
	};
	const onKey = ( e ) => {
		const next = { ArrowRight: ( at ?? -1 ) + 1, ArrowLeft: ( at ?? rows.length ) - 1, Home: 0, End: rows.length - 1 }[ e.key ];
		if ( next !== undefined ) {
			e.preventDefault();
			setAt( Math.max( 0, Math.min( rows.length - 1, next ) ) );
		}
	};
	const say = ( r ) => `${ r.tip || r.label }: ` + list.map( ( s, i ) => ( list.length > 1 ? `${ s.label } ` : '' ) + format( r.values[ i ] ) ).join( ', ' );
	const total = rows.reduce( ( n, r ) => n + r.values.reduce( ( a, b ) => a + b, 0 ), 0 );
	const peak = rows.reduce( ( a, b ) => ( b.values.reduce( ( m, n ) => m + n, 0 ) > a.values.reduce( ( m, n ) => m + n, 0 ) ? b : a ) );
	const words = summary || sprintf( /* translators: 1: title of a chart, 2: first period, 3: last period, 4: number, 5: period with the highest number, and the number */ __( '%1$s. %2$s to %3$s. Total %4$s. Highest: %5$s.', 'alastor' ), title, rows[ 0 ].tip || rows[ 0 ].label, rows[ rows.length - 1 ].tip || rows[ rows.length - 1 ].label, format( total ), say( peak ) );

	return (
		<figure className="al-chart">
			<figcaption className="al-chart__head">
				<span className="al-chart__title">{ title }</span>
				{ legend }
				<Button variant="link" aria-expanded={ table } onClick={ () => setTable( ! table ) }>{ table ? __( 'Show chart', 'alastor' ) : __( 'Show as table', 'alastor' ) }</Button>
			</figcaption>
			{ table ? (
				<div className="al-chart__table" style={ { maxHeight: Math.max( height, 240 ) } } tabIndex={ 0 } role="region" aria-label={ title }>
					<table>
						<thead><tr><th scope="col">{ __( 'Period', 'alastor' ) }</th>{ list.map( ( s, i ) => <th key={ i } scope="col" className="al-num">{ s.label }</th> ) }</tr></thead>
						<tbody>{ rows.map( ( r, i ) => <tr key={ i }><th scope="row">{ r.tip || r.label }</th>{ list.map( ( s, n ) => <td key={ n } className="al-num">{ format( r.values[ n ] ) }</td> ) }</tr> ) }</tbody>
					</table>
				</div>
			) : (
				<div className="al-chart__plot" ref={ box } style={ { height } }>
					{ w > 0 && (
						<svg className={ fresh ? 'is-fresh' : undefined } width={ width } height={ height } role="img" aria-labelledby={ `${ id }s` } tabIndex={ 0 } onPointerMove={ move } onPointerLeave={ () => setAt( null ) } onKeyDown={ onKey } onBlur={ () => setAt( null ) }>
							<title id={ `${ id }s` }>{ words }</title>
							{ ticks.map( ( t ) => (
								<g key={ t }>
									<line x1={ PAD.left } x2={ width - PAD.right } y1={ y( t ) + 0.5 } y2={ y( t ) + 0.5 } className={ cx( 'al-chart__grid', t === 0 && 'is-base' ) } />
									<text x={ PAD.left - 8 } y={ y( t ) + 4 } textAnchor="end">{ fmt.compact( t ) }</text>
								</g>
							) ) }
							{ rows.map( ( r, i ) => i % every === 0 && <text key={ i } x={ x( i ) } y={ height - 6 } textAnchor="middle">{ r.label }</text> ) }
							<clipPath id={ `${ id }c` }><rect className="al-chart__reveal" x={ PAD.left - 6 } y="-6" width={ w + 12 } height={ height } /></clipPath>
							{ draw( { rows, list, x, y, step, at, base: PAD.top + h, top: PAD.top, clip: `url(#${ id }c)` } ) }
						</svg>
					) }
					{ at !== null && rows[ at ] && (
						<div className="al-chart__tip" style={ { left: Math.max( 70, Math.min( width - 70, x( at ) ) ), right: 'auto', transform: 'translate(-50%, calc(-100% + 6px))' } }>
							<span className="al-dim">{ rows[ at ].tip || rows[ at ].label }</span>
							{ list.map( ( s, i ) => <span key={ i }>{ list.length > 1 && <i style={ { background: color( s, i ) } } /> }<b>{ format( rows[ at ].values[ i ] ) }</b>{ list.length > 1 && ` ${ s.label }` }</span> ) }
						</div>
					) }
					<span className="al-sr" role="status">{ at !== null && rows[ at ] ? say( rows[ at ] ) : '' }</span>
				</div>
			) }
		</figure>
	);
}

/** Counts per period. Several series are stacked. */
export function BarChart( props ) {
	return (
		<Chart { ...props } stacked draw={ ( { rows, list, x, y, step, at } ) => {
			const bw = Math.min( 26, Math.max( 2, step - Math.max( 2, step * 0.3 ) ) );
			return rows.map( ( r, i ) => {
				let sum = 0;
				const last = r.values.reduce( ( n, v, k ) => ( v ? k : n ), 0 );
				return (
					<g key={ i } className="al-chart__bar" opacity={ at === null || at === i ? 1 : 0.45 }>
						{ r.values.slice( 0, list.length ).map( ( v, k ) => {
							const from = y( sum );
							sum += v;
							const tall = Math.max( v ? 2 : 0, from - y( sum ) - ( k < last ? 2 : 0 ) );
							const up = from - tall;
							const rad = k === last ? Math.min( 3, bw / 2, tall ) : 0;
							const l = x( i ) - bw / 2;
							if ( list.length === 1 && tall > 0 ) {
								const cut = Math.min( tall / 2, bw * 0.34 );
								return <g key={ k } fill={ color( list[ k ], k ) }><path d={ `M${ l } ${ from }V${ up }L${ l + bw } ${ up + cut }V${ from }z` } /><path className="al-chart__facet" d={ `M${ l } ${ up }L${ l + bw } ${ up + cut }V${ from }z` } /></g>;
							}
							return tall > 0 && <path key={ k } fill={ color( list[ k ], k ) } d={ `M${ l } ${ from }V${ up + rad }q0 ${ -rad } ${ rad } ${ -rad }h${ bw - 2 * rad }q${ rad } 0 ${ rad } ${ rad }V${ from }z` } />;
						} ) }
					</g>
				);
			} );
		} } />
	);
}

/** A measure over time. */
export function LineChart( props ) {
	return (
		<Chart { ...props } draw={ ( { rows, list, x, y, at, base, top, clip } ) => (
			<>
				{ at !== null && <line x1={ x( at ) } x2={ x( at ) } y1={ top } y2={ base } className="al-chart__cross" /> }
				{ list.map( ( s, k ) => {
					const c = color( s, k );
					return (
						<g key={ k } clipPath={ clip }>
							<path d={ rows.map( ( r, i ) => `${ i ? 'L' : 'M' }${ x( i ).toFixed( 1 ) } ${ y( r.values[ k ] ).toFixed( 1 ) }` ).join( '' ) } fill="none" stroke={ c } strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
							{ ( at !== null ? [ at ] : rows.length < 3 ? [ ...rows.keys() ] : [ rows.length - 1 ] ).map( ( i ) => <circle key={ i } cx={ x( i ) } cy={ y( rows[ i ].values[ k ] ) } r="4" fill={ c } stroke="var(--al-bg)" strokeWidth="2" /> ) }
						</g>
					);
				} ) }
			</>
		) } />
	);
}
