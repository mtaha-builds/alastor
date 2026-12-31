/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useId, useMemo, useSyncExternalStore } from '@wordpress/element';
import boot from './boot';

/*
 * The mark as a status picture. Its outline is the brand mark. Each of its four planes is cut into one blade
 * for every part of ALASTOR that belongs there, so the number of blades follows the site and is not fixed.
 * It is decoration for the eye: the same facts stand as text in the list beside it.
 */
const EYE = [ 256, 306 ];

/** Points on the arc from a to b with radius r. `side` says on which side the centre lies. */
function arc( a, b, r, side ) {
	const dx = b[ 0 ] - a[ 0 ];
	const dy = b[ 1 ] - a[ 1 ];
	const d = Math.hypot( dx, dy );
	const h = Math.sqrt( r * r - d * d / 4 ) * side;
	const cx = ( a[ 0 ] + b[ 0 ] ) / 2 - dy / d * h;
	const cy = ( a[ 1 ] + b[ 1 ] ) / 2 + dx / d * h;
	const from = Math.atan2( a[ 1 ] - cy, a[ 0 ] - cx );
	const turn = Math.atan2( b[ 1 ] - cy, b[ 0 ] - cx ) - from;
	const sweep = Math.atan2( Math.sin( turn ), Math.cos( turn ) );
	return { len: Math.abs( sweep ) * r, at: ( t ) => [ cx + r * Math.cos( from + sweep * t ), cy + r * Math.sin( from + sweep * t ) ] };
}

// The left half. The right half is the same, turned over.
const HOOD = { out: arc( [ 256, 12 ], [ 40, 344 ], 942, -1 ), in: arc( [ 256, 206 ], [ 132, 306 ], 330, -1 ), seam: 0 };
const LOWER = { out: arc( [ 60, 351.74 ], [ 256, 488 ], 560, -1 ), in: arc( [ 132, 322 ], [ 256, 422 ], 560, -1 ), seam: 1 };
const GAP = 2.6;
const FACETS = [ 0.13, 0.2, 0.09, 0.17 ];
const path = ( pts ) => `M${ pts.map( ( p ) => p.map( ( v ) => v.toFixed( 1 ) ).join( ' ' ) ).join( 'L' ) }Z`;
const far = ( q ) => Math.hypot( q[ 0 ] - EYE[ 0 ], q[ 1 ] - EYE[ 1 ] );

/** Shape of blade number `i` of `of` in one plane: 0 hood left, 1 hood right, 2 lower left, 3 lower right. */
export function blade( plane, i, of ) {
	const edge = plane < 2 ? HOOD : LOWER;
	const flip = plane % 2 === 1;
	const cut = ( side, t, s ) => t + s * ( t === 0 || t === 1 ? ( t === edge.seam ? 1.1 : 0 ) : GAP ) / edge[ side ].len;
	const run = ( side ) => {
		const a = cut( side, i / of, 1 );
		const b = cut( side, ( i + 1 ) / of, -1 );
		return [ 0, 1, 2, 3, 4, 5, 6 ].map( ( k ) => edge[ side ].at( a + ( b - a ) * k / 6 ) ).map( ( q ) => ( flip ? [ 512 - q[ 0 ], q[ 1 ] ] : q ) );
	};
	const inner = run( 'in' );
	const outer = run( 'out' );
	const back = [ ...outer ].reverse();
	const mid = [ ( inner[ 3 ][ 0 ] + outer[ 3 ][ 0 ] ) / 2, ( inner[ 3 ][ 1 ] + outer[ 3 ][ 1 ] ) / 2 ];
	const len = far( mid );
	const rim = outer.map( ( q, k ) => {
		const p = inner[ k ];
		const f = 1 - 9 / Math.max( 60, Math.hypot( q[ 0 ] - p[ 0 ], q[ 1 ] - p[ 1 ] ) );
		return [ p[ 0 ] + ( q[ 0 ] - p[ 0 ] ) * f, p[ 1 ] + ( q[ 1 ] - p[ 1 ] ) * f ];
	} );
	return {
		dir: [ ( mid[ 0 ] - EYE[ 0 ] ) / len, ( mid[ 1 ] - EYE[ 1 ] ) / len ],
		tip: outer[ 3 ],
		least: Math.min( ...inner.map( ( q, k ) => far( q ) / far( outer[ k ] ) ) ) - 0.02, // At this size the metal is hidden behind the eye.
		body: path( [ ...inner, ...back ] ),
		facet: path( [ inner[ 0 ], ...back ] ),
		rim: path( [ ...rim, ...back ] ),
	};
}

export const OUT = { look: 14, bad: 40 }; // How far a blade stands out, in units of the drawing.
export const RAISED = 10;

/* ---------- The eye may keep still ---------- */
const KEY = `alastor-eye-${ boot.user?.id || 0 }`;
const subs = new Set();
let still = false;
try {
	still = window.localStorage.getItem( KEY ) === 'still';
} catch {
	// Storage can be blocked. Then the choice lasts for this visit.
}
export function setStill( next ) {
	still = next;
	subs.forEach( ( fn ) => fn() );
	try {
		window.localStorage.setItem( KEY, next ? 'still' : 'follows' );
	} catch {
		// See above.
	}
}
export const useStill = () => useSyncExternalStore( ( fn ) => {
	subs.add( fn );
	return () => subs.delete( fn );
}, () => still );

/**
 * planes: four lists of { id, state, ratio }. `state` is one of
 *   blank    nothing is known yet: only the outline
 *   reading  being read now; `ratio` fills it, and only when the server gave numbers
 *   ok       read, nothing stands out
 *   part     read in part: striped, always the same way, because it is a sign and not a measure
 *   look     something can wait: stands out a little
 *   bad      something needs you: stands out
 *   off, unseen   gives no protection or was not checked: only the outline
 * raised: id of the blade that is pointed at. look: id of the blade the eye turns to.
 * lids: closed (nothing was looked at yet), half (paused), open.
 */
export function LivingMark( { planes, raised, look, lids = 'open', onPick, onLook } ) {
	const id = useId().replace( /\W/g, '' );
	const quiet = useStill();
	const counts = planes.map( ( p ) => p.length ).join();
	const shapes = useMemo( () => planes.map( ( p, k ) => p.map( ( _, i ) => blade( k, i, p.length ) ) ), [ counts ] ); // eslint-disable-line react-hooks/exhaustive-deps
	const all = planes.flatMap( ( p, k ) => p.map( ( b, i ) => ( { ...b, plane: k, n: `${ id }${ k }${ i }`, i, shape: shapes[ k ][ i ] } ) ) );
	const at = ! quiet && all.find( ( b ) => b.id === look )?.shape.dir;
	const metal = ( part, x1, y1, x2, y2 ) => <linearGradient id={ id + part } gradientUnits="userSpaceOnUse" x1={ x1 } y1={ y1 } x2={ x2 } y2={ y2 }>{ [ 0, 1, 2 ].map( ( n ) => <stop key={ n } offset={ n / 2 } style={ { stopColor: `var(--al-${ part }${ n })` } } /> ) }</linearGradient>;
	const url = ( part ) => `url(#${ id }${ part })`;
	return (
		<svg className={ `al-living is-${ lids }${ onPick ? ' is-open-to-touch' : '' }` } style={ { '--gx': at ? at[ 0 ].toFixed( 3 ) : 0, '--gy': at ? at[ 1 ].toFixed( 3 ) : 0 } } viewBox="0 -24 512 548" aria-hidden="true" focusable="false">
			<defs>
				{ metal( 'ma', 200, 40, 104, 336 ) }{ metal( 'mb', 268, 40, 436, 336 ) }{ metal( 'mc', 74, 346, 246, 470 ) }{ metal( 'md', 438, 346, 266, 470 ) }
				{ metal( 'me', 250, 212, 170, 300 ) }{ metal( 'mf', 262, 212, 342, 300 ) }
				<linearGradient id={ `${ id }h` }>{ [ [ 0, 'amber', 0 ], [ 0.3, 'amber', 1 ], [ 0.5, 'amber-core', 1 ], [ 0.7, 'amber', 1 ], [ 1, 'amber', 0 ] ].map( ( [ o, c, a ] ) => <stop key={ o } offset={ o } style={ { stopColor: `var(--al-${ c })` } } stopOpacity={ a } /> ) }</linearGradient>
				<pattern id={ `${ id }s` } width="11" height="11" patternUnits="userSpaceOnUse" patternTransform="rotate(38)"><rect width="6" height="11" fill="#fff" /></pattern>
				<mask id={ `${ id }k` } maskUnits="userSpaceOnUse" x="0" y="-24" width="512" height="548"><rect y="-24" width="512" height="548" fill={ url( 's' ) } /></mask>
				<clipPath id={ `${ id }i` }><path d="M160 306A205 205 0 0 1 352 306A156.1 156.1 0 0 1 160 306Z" /></clipPath>
				{ all.map( ( b ) => <clipPath key={ b.id } id={ `${ b.n }c` }><path d={ b.shape.body } /></clipPath> ) }
			</defs>
			<g className="al-living__inside">
				<path className="al-living__void" d="M256 206A330 330 0 0 1 380 306L392 314L380 322A560 560 0 0 1 256 422A560 560 0 0 1 132 322L120 314L132 306A330 330 0 0 1 256 206Z" />
				<path fill={ url( 'me' ) } d="M256.5 205A330 330 0 0 0 132 306A173 173 0 0 1 256.5 253Z" />
				<path fill={ url( 'mf' ) } d="M256 205A330 330 0 0 1 380 306A173 173 0 0 0 256 253Z" />
			</g>
			{ all.map( ( b ) => <path key={ b.id } className="al-living__home" d={ b.shape.body } /> ) }
			{ all.map( ( b, k ) => {
				const fill = b.state === 'reading' ? b.ratio || 0 : [ 'ok', 'part', 'look', 'bad' ].includes( b.state ) ? 1 : 0;
				const out = ( OUT[ b.state ] || 0 ) + ( raised === b.id ? RAISED : 0 );
				return (
					<g
						key={ b.id } className={ `al-blade is-${ b.state }${ raised === b.id ? ' is-raised' : '' }` } data-blade={ b.id }
						style={ { '--x': `${ ( b.shape.dir[ 0 ] * out ).toFixed( 1 ) }px`, '--y': `${ ( b.shape.dir[ 1 ] * out ).toFixed( 1 ) }px`, '--s': ( b.shape.least + ( 1 - b.shape.least ) * fill ).toFixed( 3 ), '--i': b.i } }
						onClick={ onPick && ( () => onPick( b.id ) ) } onPointerEnter={ onLook && ( ( e ) => e.pointerType === 'mouse' && onLook( b.id ) ) } onPointerLeave={ onLook && ( () => onLook( null ) ) }
					>
						<path className="al-blade__hit" d={ b.shape.body } />
						<g clipPath={ `url(#${ b.n }c)` }>
							<g className="al-blade__metal" mask={ b.state === 'part' ? url( 'k' ) : undefined }>
								<path d={ b.shape.body } fill={ url( [ 'ma', 'mb', 'mc', 'md' ][ b.plane ] ) } />
								<path d={ b.shape.facet } opacity={ FACETS[ k % 4 ] } />
							</g>
						</g>
						<path className="al-blade__rim" d={ b.shape.rim } />
					</g>
				);
			} ) }
			<rect className="al-living__horizon" x="-90" y="303" width="692" height="2" fill={ url( 'h' ) } />
			<g className="al-living__eye"><g clipPath={ url( 'i' ) }><rect className="al-living__iris" x="150" y="240" width="212" height="140" /><g className="al-living__pupil"><circle className="al-living__glint" cx="253.5" cy="309" r="21.5" /><circle className="al-living__dark" cx="256" cy="309" r="18" /></g></g></g>
		</svg>
	);
}
