/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useId } from '@wordpress/element';
import { cx } from './primitives';

// Original drawings, written by tools/art.cjs. Change them there. [ height, content ].
const ART = {
	still: [ 128, ( id ) => <>
		<defs>
		<linearGradient id={ `${ id }h` }>
		<stop stopColor="var(--al-amber,#a86413)" stopOpacity="0" />
		<stop offset=".3" stopColor="var(--al-amber,#a86413)" />
		<stop offset=".5" stopColor="var(--al-amber-core,#d98a26)" />
		<stop offset=".7" stopColor="var(--al-amber,#a86413)" />
		<stop offset="1" stopColor="var(--al-amber,#a86413)" stopOpacity="0" />
		</linearGradient>
		</defs>
		<path d="M91 24A188 188 0 0 0 60 74" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" opacity="0.7" />
		<path d="M149 24A188 188 0 0 1 180 74" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" opacity="0.7" />
		<path d="M75 31A188 188 0 0 0 44 74" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" opacity="0.45" />
		<path d="M165 31A188 188 0 0 1 196 74" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" opacity="0.45" />
		<path d="M59 38A188 188 0 0 0 28 74" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" opacity="0.22" />
		<path d="M181 38A188 188 0 0 1 212 74" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" opacity="0.22" />
		<g transform="translate(68.8 8) scale(0.2)">
		<path d="M256 206A330 330 0 0 1 380 306L472 344L452 351.700L380 322A560 560 0 0 1 256 422A560 560 0 0 1 132 322L60 351.700L40 344L132 306A330 330 0 0 1 256 206Z" fill="var(--al-art-dark,#0b0b0c)" />
		<path d="M60 351.74A560 560 0 0 0 256 488V422A560 560 0 0 1 132 322Z" fill="var(--al-art-lit,currentColor)" fillOpacity=".72" />
		<path d="M452 351.74A560 560 0 0 1 256 488V422A560 560 0 0 0 380 322Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" fillOpacity=".8" />
		<path d="M256 12A942 942 0 0 0 40 344L132 306A330 330 0 0 1 256 206Z" fill="var(--al-art-lit,currentColor)" />
		<path d="M256 12A942 942 0 0 1 472 344L380 306A330 330 0 0 0 256 206Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" />
		</g>
		<g transform="translate(120 69.6) scale(0.2)">
		<path className="al-art__eye is-rest" d="M-96 0A465.8 465.8 0 0 1 -18 -9.65A18 18 0 0 0 18 -9.65A465.8 465.8 0 0 1 96 0A156.1 156.1 0 0 1 -96 0Z" fill="var(--al-amber,#a86413)" />
		</g>
		<rect className="al-art__light" x="10" y="120" width="220" height="1.2" fill={ `url(#${ id }h)` } />
	</> ],
	unread: [ 128, ( id ) => <>
		<defs>
		<linearGradient id={ `${ id }h` }>
		<stop stopColor="var(--al-amber,#a86413)" stopOpacity="0" />
		<stop offset=".3" stopColor="var(--al-amber,#a86413)" />
		<stop offset=".5" stopColor="var(--al-amber-core,#d98a26)" />
		<stop offset=".7" stopColor="var(--al-amber,#a86413)" />
		<stop offset="1" stopColor="var(--al-amber,#a86413)" stopOpacity="0" />
		</linearGradient>
		</defs>
		<path className="al-art__slat" style={ { '--i': 0 } } d="M65.4 68.3L71.4 61.8V91.8L65.4 88.7Z" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.2" strokeLinejoin="round" />
		<path className="al-art__slat" style={ { '--i': 1 } } d="M74 59L80 52.4V95.9L74 93Z" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.2" strokeLinejoin="round" />
		<path className="al-art__slat" style={ { '--i': 2 } } d="M82.6 49.5L88.6 42.8V65.9L82.6 70ZM82.6 74L88.6 76.9V99.9L82.6 97.1Z" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.2" strokeLinejoin="round" />
		<path className="al-art__slat" style={ { '--i': 3 } } d="M91.2 39.9L97.2 33.2V59.2L91.2 63.7ZM91.2 78.5L97.2 82.1V103.5L91.2 101Z" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.2" strokeLinejoin="round" />
		<path className="al-art__slat" style={ { '--i': 4 } } d="M99.8 30.2L105.8 23.3V54.1L99.8 57.5ZM99.8 83.5L105.8 86.6V106.9L99.8 104.6Z" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.2" strokeLinejoin="round" />
		<path className="al-art__slat" style={ { '--i': 5 } } d="M108.4 20.3L114.4 13.2V50.8L108.4 52.9ZM108.4 87.9L114.4 90.4V109.7L108.4 107.8Z" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.2" strokeLinejoin="round" />
		<path className="al-art__slat" style={ { '--i': 6 } } d="M117 10L123 10V50.3L117 50.3ZM117 91.3L123 91.3V110.4L117 110.4Z" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.2" strokeLinejoin="round" />
		<path className="al-art__slat" style={ { '--i': 7 } } d="M125.6 13.2L131.6 20.3V52.9L125.6 50.8ZM125.6 90.4L131.6 87.9V107.8L125.6 109.7Z" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.2" strokeLinejoin="round" />
		<path className="al-art__slat" style={ { '--i': 8 } } d="M134.2 23.3L140.2 30.2V57.5L134.2 54.1ZM134.2 86.6L140.2 83.5V104.6L134.2 106.9Z" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.2" strokeLinejoin="round" />
		<path className="al-art__slat" style={ { '--i': 9 } } d="M142.8 33.2L148.8 39.9V63.7L142.8 59.2ZM142.8 82.1L148.8 78.5V101L142.8 103.5Z" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.2" strokeLinejoin="round" />
		<path className="al-art__slat" style={ { '--i': 10 } } d="M151.4 42.8L157.4 49.5V70L151.4 65.9ZM151.4 76.9L157.4 74V97.1L151.4 99.9Z" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.2" strokeLinejoin="round" />
		<path className="al-art__slat" style={ { '--i': 11 } } d="M160 52.4L166 59V93L160 95.9Z" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.2" strokeLinejoin="round" />
		<path className="al-art__slat" style={ { '--i': 12 } } d="M168.6 61.8L174.6 68.3V88.7L168.6 91.8Z" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.2" strokeLinejoin="round" />
		<path d="M100 71L120 69.700L140 71L120 72.300Z" fill="var(--al-art-line,currentColor)" />
		<rect className="al-art__light" opacity=".45" x="10" y="120" width="220" height="1.2" fill={ `url(#${ id }h)` } />
	</> ],
	read: [ 128, ( id ) => <>
		<defs>
		<linearGradient id={ `${ id }h` }>
		<stop stopColor="var(--al-amber,#a86413)" stopOpacity="0" />
		<stop offset=".3" stopColor="var(--al-amber,#a86413)" />
		<stop offset=".5" stopColor="var(--al-amber-core,#d98a26)" />
		<stop offset=".7" stopColor="var(--al-amber,#a86413)" />
		<stop offset="1" stopColor="var(--al-amber,#a86413)" stopOpacity="0" />
		</linearGradient>
		</defs>
		<path d="M84 71Q120 22 156 71Q120 116 84 71Z" fill="var(--al-art-dark,#0b0b0c)" />
		<path className="al-art__slat" style={ { '--i': 0 } } d="M65.4 68.3L71.4 61.8V91.8L65.4 88.7Z" fill="var(--al-art-lit,currentColor)" />
		<path className="al-art__slat" style={ { '--i': 1 } } d="M74 59L80 52.4V95.9L74 93Z" fill="var(--al-art-lit,currentColor)" />
		<path className="al-art__slat" style={ { '--i': 2 } } d="M82.6 49.5L88.6 42.8V65.9L82.6 70ZM82.6 74L88.6 76.9V99.9L82.6 97.1Z" fill="var(--al-art-lit,currentColor)" />
		<path className="al-art__slat" style={ { '--i': 3 } } d="M91.2 39.9L97.2 33.2V59.2L91.2 63.7ZM91.2 78.5L97.2 82.1V103.5L91.2 101Z" fill="var(--al-art-lit,currentColor)" />
		<path className="al-art__slat" style={ { '--i': 4 } } d="M99.8 30.2L105.8 23.3V54.1L99.8 57.5ZM99.8 83.5L105.8 86.6V106.9L99.8 104.6Z" fill="var(--al-art-lit,currentColor)" />
		<path className="al-art__slat" style={ { '--i': 5 } } d="M108.4 20.3L114.4 13.2V50.8L108.4 52.9ZM108.4 87.9L114.4 90.4V109.7L108.4 107.8Z" fill="var(--al-art-lit,currentColor)" />
		<path className="al-art__slat" style={ { '--i': 6 } } d="M117 10L123 10V50.3L117 50.3ZM117 91.3L123 91.3V110.4L117 110.4Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" />
		<path className="al-art__slat" style={ { '--i': 7 } } d="M125.6 13.2L131.6 20.3V52.9L125.6 50.8ZM125.6 90.4L131.6 87.9V107.8L125.6 109.7Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" />
		<path className="al-art__slat" style={ { '--i': 8 } } d="M134.2 23.3L140.2 30.2V57.5L134.2 54.1ZM134.2 86.6L140.2 83.5V104.6L134.2 106.9Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" />
		<path className="al-art__slat" style={ { '--i': 9 } } d="M142.8 33.2L148.8 39.9V63.7L142.8 59.2ZM142.8 82.1L148.8 78.5V101L142.8 103.5Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" />
		<path className="al-art__slat" style={ { '--i': 10 } } d="M151.4 42.8L157.4 49.5V70L151.4 65.9ZM151.4 76.9L157.4 74V97.1L151.4 99.9Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" />
		<path className="al-art__slat" style={ { '--i': 11 } } d="M160 52.4L166 59V93L160 95.9Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" />
		<path className="al-art__slat" style={ { '--i': 12 } } d="M168.6 61.8L174.6 68.3V88.7L168.6 91.8Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" />
		<g transform="translate(120 71) scale(0.2)">
		<path className="al-art__eye" d="M-96 0A465.8 465.8 0 0 1 -18 -9.65A18 18 0 0 0 18 -9.65A465.8 465.8 0 0 1 96 0A156.1 156.1 0 0 1 -96 0Z" fill="var(--al-amber,#a86413)" />
		</g>
		<rect className="al-art__light" x="10" y="120" width="220" height="1.2" fill={ `url(#${ id }h)` } />
	</> ],
	copies: [ 128, ( id ) => <>
		<defs>
		<linearGradient id={ `${ id }h` }>
		<stop stopColor="var(--al-amber,#a86413)" stopOpacity="0" />
		<stop offset=".3" stopColor="var(--al-amber,#a86413)" />
		<stop offset=".5" stopColor="var(--al-amber-core,#d98a26)" />
		<stop offset=".7" stopColor="var(--al-amber,#a86413)" />
		<stop offset="1" stopColor="var(--al-amber,#a86413)" stopOpacity="0" />
		</linearGradient>
		</defs>
		<g className="al-art__part">
		<path d="M52 38H78V110H52Z" fill="var(--al-art-lit,currentColor)" />
		<path d="M78 38H91L104 51V110H78Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" />
		</g>
		<g className="al-art__part" opacity=".5">
		<path d="M118 50H139.5V110H118Z" fill="var(--al-art-lit,currentColor)" />
		<path d="M139.5 50H150L161 61V110H139.5Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" />
		</g>
		<g className="al-art__part">
		<path d="M175 61H201L210 70V110H175Z" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" strokeLinejoin="round" />
		</g>
		<path d="M192 50C182 14 104 8 82 28" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" />
		<path d="M91 27.500L81 28.500L82.500 18.500" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
		<rect className="al-art__light" x="10" y="120" width="220" height="1.2" fill={ `url(#${ id }h)` } />
	</> ],
	vault: [ 128, ( id ) => <>
		<defs>
		<linearGradient id={ `${ id }h` }>
		<stop stopColor="var(--al-amber,#a86413)" stopOpacity="0" />
		<stop offset=".3" stopColor="var(--al-amber,#a86413)" />
		<stop offset=".5" stopColor="var(--al-amber-core,#d98a26)" />
		<stop offset=".7" stopColor="var(--al-amber,#a86413)" />
		<stop offset="1" stopColor="var(--al-amber,#a86413)" stopOpacity="0" />
		</linearGradient>
		</defs>
		<g className="al-art__left">
		<path d="M113 12A50 50 0 0 0 113 110A62 62 0 0 1 113 12Z" fill="var(--al-art-lit,currentColor)" />
		</g>
		<g className="al-art__right">
		<path d="M127 12A50 50 0 0 1 127 110A62 62 0 0 0 127 12Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" />
		</g>
		<path d="M105 41H126L135 50V81H105Z" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" strokeLinejoin="round" />
		<path d="M114 58L126 70M126 58L114 70" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="2" strokeLinecap="round" />
		<rect className="al-art__light" x="10" y="120" width="220" height="1.2" fill={ `url(#${ id }h)` } />
	</> ],
	wire: [ 128, ( id ) => <>
		<path d="M34 118L41 34L41 118Z" fill="var(--al-art-lit,currentColor)" />
		<path d="M41 34L48 118H41Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" />
		<path d="M192 118L199 34V118Z" fill="var(--al-art-lit,currentColor)" />
		<path d="M199 34L206 118H199Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" />
		<path d="M22 118H218" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" />
		<g className="al-art__hang">
		<path d="M41 48Q120 66 199 48" fill="none" stroke="var(--al-amber,#a86413)" strokeWidth="1.4" />
		<path d="M120 57A12 12 0 0 0 120 81" fill="none" stroke="var(--al-art-lit,currentColor)" strokeWidth="6" />
		<path d="M120 57A12 12 0 0 1 120 81" fill="none" stroke="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" strokeWidth="6" />
		<path d="M117 83H120V110H117Z" fill="var(--al-art-lit,currentColor)" />
		<path d="M120 83H123V96H131V101H123V104H128V109H123V110H120Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" />
		</g>
	</> ],
	paths: [ 138, ( id ) => <>
		<defs>
		<linearGradient id={ `${ id }h` }>
		<stop stopColor="var(--al-amber,#a86413)" stopOpacity="0" />
		<stop offset=".3" stopColor="var(--al-amber,#a86413)" />
		<stop offset=".5" stopColor="var(--al-amber-core,#d98a26)" />
		<stop offset=".7" stopColor="var(--al-amber,#a86413)" />
		<stop offset="1" stopColor="var(--al-amber,#a86413)" stopOpacity="0" />
		</linearGradient>
		</defs>
		<circle cx="120" cy="60" r="30" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" />
		<path d="M110 46H124L130 52V74H110Z" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" strokeDasharray="3 3" strokeLinejoin="round" />
		<path d="M18 8Q54 8 78.4 34" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" />
		<path className="al-art__bar" d="M88.3 29.6L78.8 44.8" stroke="var(--al-art-lit,currentColor)" strokeWidth="5" />
		<path d="M18 60H71" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" />
		<path className="al-art__bar" d="M77 51L77 69" stroke="var(--al-art-lit,currentColor)" strokeWidth="5" />
		<path d="M18 112Q54 112 78.4 86" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" />
		<path className="al-art__bar" d="M78.8 75.2L88.3 90.4" stroke="var(--al-art-lit,currentColor)" strokeWidth="5" />
		<path d="M222 8Q186 8 161.6 34" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" />
		<path className="al-art__bar" d="M161.2 44.8L151.7 29.6" stroke="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" strokeWidth="5" />
		<path d="M222 60H169" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" />
		<path className="al-art__bar" d="M163 69L163 51" stroke="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" strokeWidth="5" />
		<path d="M222 112Q186 112 161.6 86" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" />
		<path className="al-art__bar" d="M151.7 90.4L161.2 75.2" stroke="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" strokeWidth="5" />
		<rect className="al-art__light" x="10" y="130" width="220" height="1.2" fill={ `url(#${ id }h)` } />
	</> ],
	book: [ 128, ( id ) => <>
		<defs>
		<linearGradient id={ `${ id }h` }>
		<stop stopColor="var(--al-amber,#a86413)" stopOpacity="0" />
		<stop offset=".3" stopColor="var(--al-amber,#a86413)" />
		<stop offset=".5" stopColor="var(--al-amber-core,#d98a26)" />
		<stop offset=".7" stopColor="var(--al-amber,#a86413)" />
		<stop offset="1" stopColor="var(--al-amber,#a86413)" stopOpacity="0" />
		</linearGradient>
		</defs>
		<path d="M119 104C99 93 74 93 48 99V36C74 30 99 31 119 43Z" fill="var(--al-art-lit,currentColor)" />
		<path d="M121 104C141 93 166 93 192 99V36C166 30 141 31 121 43Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" />
		<path d="M42 46V108C72 101 98 103 120 113C142 103 168 101 198 108V46" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" strokeLinejoin="round" />
		<g opacity=".55">
		<path d="M60 48C78 45 94 47 107 53" fill="none" stroke="var(--al-bg,Canvas)" strokeWidth="1.5" />
		<path d="M133 53C146 47 162 45 180 48" fill="none" stroke="var(--al-bg,Canvas)" strokeWidth="1.5" />
		</g>
		<rect className="al-art__light" x="10" y="122" width="220" height="1.2" fill={ `url(#${ id }h)` } />
	</> ],
	sites: [ 128, ( id ) => <>
		<defs>
		<linearGradient id={ `${ id }h` }>
		<stop stopColor="var(--al-amber,#a86413)" stopOpacity="0" />
		<stop offset=".3" stopColor="var(--al-amber,#a86413)" />
		<stop offset=".5" stopColor="var(--al-amber-core,#d98a26)" />
		<stop offset=".7" stopColor="var(--al-amber,#a86413)" />
		<stop offset="1" stopColor="var(--al-amber,#a86413)" stopOpacity="0" />
		</linearGradient>
		</defs>
		<path d="M120 10A250 250 0 0 0 30 58L58 52A190 190 0 0 1 120 32Z" fill="var(--al-art-lit,currentColor)" />
		<path d="M120 10A250 250 0 0 1 210 58L182 52A190 190 0 0 0 120 32Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" />
		<path d="M34 70H80V110H34ZM34 79H80" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" strokeLinejoin="round" />
		<path d="M97 70H120V110H97Z" fill="var(--al-art-lit,currentColor)" />
		<path d="M120 70H143V110H120Z" fill="var(--al-art-shade,color-mix(in srgb,currentColor 55%,transparent))" />
		<path d="M97 79H143" fill="none" stroke="var(--al-bg,Canvas)" strokeWidth="1.5" />
		<path d="M160 70H206V110H160ZM160 79H206" fill="none" stroke="var(--al-art-line,currentColor)" strokeWidth="1.5" strokeLinejoin="round" />
		<rect className="al-art__light" x="10" y="120" width="220" height="1.2" fill={ `url(#${ id }h)` } />
	</> ],
};

/**
 * A drawing for a page that is empty as a whole, or for a moment that ends work. The text beside it says the
 * same, so it is hidden from screen readers; pass `title` only where no text does.
 * Names: still, unread, read, copies, vault, wire, paths, book, sites.
 */
export function Art( { name, title, className } ) {
	const id = useId().replace( /\W/g, '' );
	if ( ! ART[ name ] ) {
		return null;
	}
	const [ height, content ] = ART[ name ];
	const said = title ? { role: 'img', 'aria-label': title } : { 'aria-hidden': true };
	return <svg className={ cx( 'al-art', className ) } viewBox={ `0 0 240 ${ height }` } width="240" height={ height } focusable="false" { ...said }>{ content( id ) }</svg>;
}
