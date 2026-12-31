/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
// The drawings of the admin app. Run "node tools/art.cjs" after a change: it writes assets/art/*.svg and
// plugin/alastor/admin/src/kit/art.js, so the two never differ.
const fs = require( 'fs' );
const path = require( 'path' );
const LIT = 'var(--al-art-lit,currentColor)',
	SH = 'var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))',
	LN = 'var(--al-art-line,currentColor)',
	AM = 'var(--al-amber,#a86413)',
	CORE = 'var(--al-amber-core,#d98a26)',
	VOID = 'var(--al-bg,Canvas)',
	DARK = 'var(--al-art-dark,#0b0b0c)';
const r = ( n ) => +n.toFixed( 1 );
const p = ( d, f, x = '' ) => `<path d="${ d }" fill="${ f }"${ x }/>`;
const l = ( d, x = '', w = 1.5, c = LN ) => `<path d="${ d }" fill="none" stroke="${ c }" stroke-width="${ w }"${ x }/>`;
const grad = `<defs><linearGradient id="IDh"><stop stop-color="${ AM }" stop-opacity="0"/><stop offset=".3" stop-color="${ AM }"/><stop offset=".5" stop-color="${ CORE }"/><stop offset=".7" stop-color="${ AM }"/><stop offset="1" stop-color="${ AM }" stop-opacity="0"/></linearGradient></defs>`;
const hor = ( y = 120 ) => `<rect class="al-art__light" x="10" y="${ y }" width="220" height="1.2" fill="url(#IDh)"/>`;
const eye = ( cx, cy, k, cls = '' ) =>
	`<g transform="translate(${ cx } ${ cy }) scale(${ k })"><path class="al-art__eye${ cls }" d="M-96 0A465.8 465.8 0 0 1 -18 -9.65A18 18 0 0 0 18 -9.65A465.8 465.8 0 0 1 96 0A156.1 156.1 0 0 1 -96 0Z" fill="${ AM }"/></g>`;
// A sheet of two facets with a cut corner, standing on its lower edge.
const sheet = ( x, y, w, h, c = 10 ) => {
	const m = x + w / 2;
	return (
		p( `M${ x } ${ y }H${ m }V${ y + h }H${ x }Z`, LIT ) +
		p( `M${ m } ${ y }H${ x + w - c }L${ x + w } ${ y + c }V${ y + h }H${ m }Z`, SH )
	);
};
const sheetLine = ( x, y, w, h, c = 10, extra = '' ) =>
	l( `M${ x } ${ y }H${ x + w - c }L${ x + w } ${ y + c }V${ y + h }H${ x }Z`, extra + ' stroke-linejoin="round"' );
// Upright files that together have the outline of a hood with an opening.
const slats = ( open ) => {
	let o = '';
	const n = 13,
		pitch = 8.6,
		w = 6;
	const top = ( d ) => 6 + Math.pow( Math.abs( d ) / 58, 0.95 ) * 66,
		low = ( d ) => 111 - Math.pow( Math.abs( d ) / 58, 1.25 ) * 24;
	const up = ( d ) => ( Math.abs( d ) < 36 ? 50 + Math.pow( Math.abs( d ) / 36, 1.7 ) * 20 : null ),
		dn = ( d ) => ( Math.abs( d ) < 36 ? 92 - Math.pow( Math.abs( d ) / 36, 1.3 ) * 18 : null );
	for ( let i = 0; i < n; i++ ) {
		const d = ( i - ( n - 1 ) / 2 ) * pitch,
			a = d - w / 2,
			b = d + w / 2,
			X = ( v ) => r( 120 + v );
		const q = ( t1, t2, b1, b2 ) => `M${ X( a ) } ${ r( t1 ) }L${ X( b ) } ${ r( t2 ) }V${ r( b2 ) }L${ X( a ) } ${ r( b1 ) }Z`;
		const parts =
			up( d ) === null
				? [ q( top( a ), top( b ), low( a ), low( b ) ) ]
				: [ q( top( a ), top( b ), up( a ) ?? 70, up( b ) ?? 70 ), q( dn( a ) ?? 74, dn( b ) ?? 74, low( a ), low( b ) ) ];
		o += `<path class="al-art__slat" style="--i:${ i }" d="${ parts.join( '' ) }" ${ open ? `fill="none" stroke="${ LN }" stroke-width="1.2" stroke-linejoin="round"` : `fill="${ d < 0 ? LIT : SH }"` }/>`;
	}
	return o;
};
const mark = ( tx, ty, k ) =>
	`<g transform="translate(${ tx } ${ ty }) scale(${ k })">` +
	p(
		'M256 206A330 330 0 0 1 380 306L472 344L452 351.700L380 322A560 560 0 0 1 256 422A560 560 0 0 1 132 322L60 351.700L40 344L132 306A330 330 0 0 1 256 206Z',
		DARK,
	) +
	p( 'M60 351.74A560 560 0 0 0 256 488V422A560 560 0 0 1 132 322Z', LIT, ' fill-opacity=".72"' ) +
	p( 'M452 351.74A560 560 0 0 1 256 488V422A560 560 0 0 0 380 322Z', SH, ' fill-opacity=".8"' ) +
	p( 'M256 12A942 942 0 0 0 40 344L132 306A330 330 0 0 1 256 206Z', LIT ) +
	p( 'M256 12A942 942 0 0 1 472 344L380 306A330 330 0 0 0 256 206Z', SH ) +
	`</g>`;
const A = {}; // name: [ title, content ]
A.still = [
	'Nothing needs you',
	( () => {
		let e = '';
		[ 17, 33, 49 ].forEach( ( o, i ) => {
			const op = [ 0.7, 0.45, 0.22 ][ i ];
			e +=
				l( `M${ r( 108 - o ) } ${ 24 + i * 7 }A188 188 0 0 0 ${ r( 77 - o ) } ${ 74 }`, ` opacity="${ op }"` ) +
				l( `M${ r( 132 + o ) } ${ 24 + i * 7 }A188 188 0 0 1 ${ r( 163 + o ) } ${ 74 }`, ` opacity="${ op }"` );
		} );
		return e + mark( 68.8, 8, 0.2 ) + eye( 120, 69.6, 0.2, ' is-rest' ) + hor();
	} )(),
];
A.unread = [
	'Not looked at yet',
	slats( true ) +
		p( 'M100 71L120 69.700L140 71L120 72.300Z', LN ) +
		hor().replace( 'class="al-art__light"', 'class="al-art__light" opacity=".45"' ),
];
A.read = [ 'Everything was read once', p( 'M84 71Q120 22 156 71Q120 116 84 71Z', DARK ) + slats( false ) + eye( 120, 71, 0.2 ) + hor() ];
A.copies = [
	'Copies to go back to',
	`<g class="al-art__part">${ sheet( 52, 38, 52, 72, 13 ) }</g>` +
		`<g class="al-art__part" opacity=".5">${ sheet( 118, 50, 43, 60, 11 ) }</g>` +
		`<g class="al-art__part">${ sheetLine( 175, 61, 35, 49, 9 ) }</g>` +
		l( 'M192 50C182 14 104 8 82 28' ) +
		l( 'M91 27.500L81 28.500L82.500 18.500', ' stroke-linecap="round" stroke-linejoin="round"' ) +
		hor(),
];
A.vault = [
	'Stored apart',
	`<g class="al-art__left">${ p( 'M113 12A50 50 0 0 0 113 110A62 62 0 0 1 113 12Z', LIT ) }</g><g class="al-art__right">${ p( 'M127 12A50 50 0 0 1 127 110A62 62 0 0 0 127 12Z', SH ) }</g>` +
		sheetLine( 105, 41, 30, 40, 9 ) +
		l( 'M114 58L126 70M126 58L114 70', ' stroke-linecap="round"', 2 ) +
		hor(),
];
A.wire = [
	'A tripwire is waiting',
	p( 'M34 118L41 34L41 118Z', LIT ) +
		p( 'M41 34L48 118H41Z', SH ) +
		p( 'M192 118L199 34V118Z', LIT ) +
		p( 'M199 34L206 118H199Z', SH ) +
		l( 'M22 118H218' ) +
		`<g class="al-art__hang"><path d="M41 48Q120 66 199 48" fill="none" stroke="${ AM }" stroke-width="1.4"/>` +
		`<path d="M120 57A12 12 0 0 0 120 81" fill="none" stroke="${ LIT }" stroke-width="6"/><path d="M120 57A12 12 0 0 1 120 81" fill="none" stroke="${ SH }" stroke-width="6"/>` +
		p( 'M117 83H120V110H117Z', LIT ) +
		p( 'M120 83H123V96H131V101H123V104H128V109H123V110H120Z', SH ) +
		'</g>',
];
A.paths = [
	'No open way back',
	( () => {
		let o =
			`<circle cx="120" cy="60" r="30" fill="none" stroke="${ LN }" stroke-width="1.5"/>` +
			sheetLine( 110, 46, 20, 28, 6, ' stroke-dasharray="3 3"' );
		[
			[ 148, 8 ],
			[ 180, 60 ],
			[ 212, 112 ],
			[ 32, 8 ],
			[ 0, 60 ],
			[ -32, 112 ],
		].forEach( ( [ deg, y ], i ) => {
			const a = ( deg * Math.PI ) / 180,
				R = 43,
				x = 120 + R * Math.cos( a ),
				yy = 60 - R * Math.sin( a ),
				sx = i < 3 ? 18 : 222,
				ex = 120 + ( R + 6 ) * Math.cos( a ),
				ey = 60 - ( R + 6 ) * Math.sin( a ),
				mx = i < 3 ? 54 : 186,
				Y = i % 3 === 0 ? 8 : i % 3 === 1 ? 60 : 112;
			o += l( i % 3 === 1 ? `M${ sx } 60H${ r( ex ) }` : `M${ sx } ${ Y }Q${ mx } ${ Y } ${ r( ex ) } ${ r( ey ) }` );
			const tx = -Math.sin( a ) * 9,
				ty = -Math.cos( a ) * 9;
			o += `<path class="al-art__bar" d="M${ r( x - tx ) } ${ r( yy - ty ) }L${ r( x + tx ) } ${ r( yy + ty ) }" stroke="${ i < 3 ? LIT : SH }" stroke-width="5"/>`;
		} );
		return o + hor( 130 );
	} )(),
];
A.book = [
	'An empty log',
	p( 'M119 104C99 93 74 93 48 99V36C74 30 99 31 119 43Z', LIT ) +
		p( 'M121 104C141 93 166 93 192 99V36C166 30 141 31 121 43Z', SH ) +
		l( 'M42 46V108C72 101 98 103 120 113C142 103 168 101 198 108V46', ' stroke-linejoin="round"' ) +
		`<g opacity=".55">${ l( 'M60 48C78 45 94 47 107 53', '', 1.5, VOID ) + l( 'M133 53C146 47 162 45 180 48', '', 1.5, VOID ) }</g>` +
		hor( 122 ),
];
A.sites = [
	'Sites under one roof',
	p( 'M120 10A250 250 0 0 0 30 58L58 52A190 190 0 0 1 120 32Z', LIT ) +
		p( 'M120 10A250 250 0 0 1 210 58L182 52A190 190 0 0 0 120 32Z', SH ) +
		[
			[ 34, 0 ],
			[ 97, 1 ],
			[ 160, 0 ],
		]
			.map( ( [ x, f ] ) =>
				f
					? p( `M${ x } 70H${ x + 23 }V110H${ x }Z`, LIT ) +
						p( `M${ x + 23 } 70H${ x + 46 }V110H${ x + 23 }Z`, SH ) +
						l( `M${ x } 79H${ x + 46 }`, '', 1.5, VOID )
					: l( `M${ x } 70H${ x + 46 }V110H${ x }ZM${ x } 79H${ x + 46 }`, ' stroke-linejoin="round"' ),
			)
			.join( '' ) +
		hor(),
];

const root = path.join( __dirname, '..' );
const HEAD = [ 'Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later' ];
const sizes = Object.entries( A ).map( ( [ name, [ title, body ] ] ) => ( {
	name,
	title,
	height: name === 'paths' ? 138 : 128,
	content: ( body.includes( 'IDh' ) ? grad : '' ) + body,
} ) );

fs.mkdirSync( root + '/assets/art', { recursive: true } );
for ( const d of sizes ) {
	const id = `al-art-${ d.name }`;
	fs.writeFileSync(
		`${ root }/assets/art/${ d.name }.svg`,
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 240 ${ d.height }" width="240" height="${ d.height }" class="al-art" role="img" aria-labelledby="${ id }-t">
<!-- ${ HEAD }. Original drawing for ALASTOR. -->
<title id="${ id }-t">${ d.title }</title>
${ d.content.replace( /IDh/g, id + '-h' ) }
</svg>
`,
	);
}

// The same markup as JSX. Every copy on a page gets its own id for the light.
const camel = ( n ) => ( n === 'class' ? 'className' : n.replace( /-(\w)/g, ( m, c ) => c.toUpperCase() ) );
const jsx = ( svg ) =>
	svg
		.replace( / ([\w-]+)="([^"]*)"/g, ( m, n, v ) => {
			if ( n === 'style' ) {
				const [ k, x ] = v.split( ':' );
				return ` style={ { '${ k }': ${ x } } }`;
			}
			return v.includes( 'IDh' ) ? ` ${ camel( n ) }={ \`${ v.replace( 'IDh', '$' + '{ id }h' ) }\` }` : ` ${ camel( n ) }="${ v }"`;
		} )
		.replace( /"\/>/g, '" />' )
		.replace( /}\/>/g, '} />' )
		.replace( /></g, '>\n\t\t<' );
fs.writeFileSync(
	root + '/plugin/alastor/admin/src/kit/art.js',
	`/* ${ HEAD } */
import { useId } from '@wordpress/element';
import { cx } from './primitives';

// Original drawings, written by tools/art.cjs. Change them there. [ height, content ].
const ART = {
${ sizes
	.map(
		( d ) => `\t${ d.name }: [ ${ d.height }, ( id ) => <>
\t\t${ jsx( d.content ) }
\t</> ],`,
	)
	.join( '\n' ) }
};

/**
 * A drawing for a page that is empty as a whole, or for a moment that ends work. The text beside it says the
 * same, so it is hidden from screen readers; pass \`title\` only where no text does.
 * Names: ${ Object.keys( A ).join( ', ' ) }.
 */
export function Art( { name, title, className } ) {
	const id = useId().replace( /\\W/g, '' );
	if ( ! ART[ name ] ) {
		return null;
	}
	const [ height, content ] = ART[ name ];
	const said = title ? { role: 'img', 'aria-label': title } : { 'aria-hidden': true };
	return <svg className={ cx( 'al-art', className ) } viewBox={ \`0 0 240 \${ height }\` } width="240" height={ height } focusable="false" { ...said }>{ content( id ) }</svg>;
}
`,
);
