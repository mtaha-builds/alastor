/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useId } from '@wordpress/element';
import { cx } from '../kit/primitives';

// The drawings of assets/brand: the simplified mark for small sizes, and the mark in its parts.
const SMALL = 'M12 .3A46 46 0 0 1 22.9 16.6L18.1 14.6A17 17 0 0 0 12 9.3A17 17 0 0 0 5.9 14.6L1.1 16.6A46 46 0 0 1 12 .3ZM2.1 18.2L6 16.5A40 40 0 0 0 12 20.7A40 40 0 0 0 18 16.5L21.9 18.2A36 36 0 0 1 12 24A36 36 0 0 1 2.1 18.2ZM7.6 14.5A8 8 0 0 1 16.4 14.5A6.6 6.6 0 0 1 7.6 14.5Z';
const WORD = 'M0 106.1L75.9 2.3Q78 -0.2 80.1 2.3L156 106.1H130.3L78 33.4L25.2 106.1ZM201 1.1H222.4V88.6H283V106.1H201ZM306 106.1L381.9 2.3Q384 -0.2 386.1 2.3L462 106.1H436.3L384 33.4L331.2 106.1ZM598.6 0.8V18.2H539.8C529.8 18.2 524.6 23.6 524.6 31.1C524.6 38.6 529.8 44 539.8 44H579.8C600.8 44 614.2 56.6 614.2 75C614.2 93.6 600.8 106.2 579.8 106.2H503.6V88.5H577.4C587.2 88.5 592.6 83.2 592.6 75.1C592.6 67 587.2 61.7 577.4 61.7H537.8C516.8 61.7 503 49.2 503 31.2C503 13.2 516.8 0.8 537.8 0.8ZM661.2 1.1H779.2V18.6H730.9V106.1H709.5V18.6H661.2ZM825.2 41.6C825.2 16.6 845.2 0 873.2 0H909.2C937.2 0 957.2 16.6 957.2 41.6V65.6C957.2 90.6 937.2 107.2 909.2 107.2H873.2C845.2 107.2 825.2 90.6 825.2 65.6ZM846.7 43.6V63.6C846.7 79.6 857.7 89.2 875.2 89.2H907.2C924.7 89.2 935.7 79.6 935.7 63.6V43.6C935.7 27.6 924.7 18 907.2 18H875.2C857.7 18 846.7 27.6 846.7 43.6ZM1018.2 1.1H1095.2C1116.7 1.1 1130.2 14.6 1130.2 35.2C1130.2 51.6 1121.7 63.6 1107.2 67.6L1135.2 106.1H1109.2L1082.2 69H1039.6V106.1H1018.2ZM1039.6 18.6V51.6H1093.7C1103.2 51.6 1108.6 45.6 1108.6 35.1C1108.6 24.6 1103.2 18.6 1093.7 18.6Z';

export const Mark = ( { size = 24 } ) => <svg width={ size } height={ size } viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false"><path d={ SMALL } /></svg>;

export const Logo = () => (
	<span className="al-logo">
		<Mark />
		<svg width="96" height="9.05" viewBox="0 0 1135.2 107" fill="currentColor" role="img" aria-label="ALASTOR" focusable="false"><path d={ WORD } /></svg>
	</span>
);

/**
 * The hooded watcher, large. `lids`: closed (nothing was looked at yet), rest (nothing needs you), open,
 * wide (looking now). `look` turns the eye, from -1 (start of the line) to 1 (end). `pace` is how long a
 * turn takes, in milliseconds.
 */
export function Watcher( { lids = 'open', look = 0, pace = 260, className } ) {
	const id = useId().replace( /\W/g, '' );
	const fill = ( part ) => `url(#${ id }${ part })`;
	const metal = ( part, x1, y1, x2, y2, stops ) => <linearGradient id={ id + part } gradientUnits="userSpaceOnUse" x1={ x1 } y1={ y1 } x2={ x2 } y2={ y2 }>{ stops.map( ( [ at, c ] ) => <stop key={ at } offset={ at } stopColor={ c } /> ) }</linearGradient>;
	return (
		<svg className={ cx( 'al-watcher', `is-${ lids }`, className ) } style={ { '--look': look, '--pace': `${ pace }ms` } } viewBox="40 12 432 476" aria-hidden="true" focusable="false">
			<defs>
				{ metal( 'a', 200, 40, 104, 336, [ [ 0, '#f8f6f2' ], [ 0.45, '#ece9e4' ], [ 1, '#c9c3b9' ] ] ) }
				{ metal( 'b', 268, 40, 436, 336, [ [ 0, '#cfc9c0' ], [ 0.5, '#b0a99e' ], [ 1, '#8d857a' ] ] ) }
				{ metal( 'c', 74, 346, 246, 470, [ [ 0, '#b6afa5' ], [ 1, '#989085' ] ] ) }
				{ metal( 'd', 438, 346, 266, 470, [ [ 0, '#857d71' ], [ 1, '#6b6459' ] ] ) }
				{ metal( 'e', 250, 212, 170, 300, [ [ 0, '#48423b' ], [ 1, '#1f1c19' ] ] ) }
				{ metal( 'f', 262, 212, 342, 300, [ [ 0, '#312d29' ], [ 1, '#161412' ] ] ) }
				<clipPath id={ `${ id }l` }><path className="al-watcher__lids" d="M160 306A465.8 465.8 0 0 1 352 306A156.1 156.1 0 0 1 160 306Z" /></clipPath>
			</defs>
			<g className="al-watcher__metal">
				<path fill="#0b0b0c" d="M256 206A330 330 0 0 1 380 306L472 344L452 351.74L380 322A560 560 0 0 1 256 422A560 560 0 0 1 132 322L60 351.74L40 344L132 306A330 330 0 0 1 256 206Z" />
				<path fill={ fill( 'e' ) } d="M256.5 205A330 330 0 0 0 132 306A173 173 0 0 1 256.5 253Z" />
				<path fill={ fill( 'f' ) } d="M256 205A330 330 0 0 1 380 306A173 173 0 0 0 256 253Z" />
				<path fill={ fill( 'c' ) } d="M60 351.74A560 560 0 0 0 256 488L256.6 487.6V422.4L256 422A560 560 0 0 1 132 322Z" />
				<path fill={ fill( 'd' ) } d="M452 351.74A560 560 0 0 1 256 488V422A560 560 0 0 0 380 322Z" />
				<path fill={ fill( 'a' ) } d="M256 12A942 942 0 0 0 40 344L132 306A330 330 0 0 1 256 206L256.6 205.6V12.6Z" />
				<path fill={ fill( 'b' ) } d="M256 12A942 942 0 0 1 472 344L380 306A330 330 0 0 0 256 206Z" />
				<path fill="#8d857a" d="M256 206A330 330 0 0 0 132 306L138.6 303.3A325 325 0 0 1 256 212Z" />
				<path fill="#5b544b" d="M256 206A330 330 0 0 1 380 306L373.4 303.3A325 325 0 0 0 256 212Z" />
			</g>
			<path className="al-watcher__plain" d="M256 12A942 942 0 0 0 40 344L132 306A330 330 0 0 1 256 206A330 330 0 0 1 380 306L472 344A942 942 0 0 0 256 12ZM60 351.74A560 560 0 0 0 256 488A560 560 0 0 0 452 351.74L380 322A560 560 0 0 1 256 422A560 560 0 0 1 132 322Z" />
			<g clipPath={ fill( 'l' ) }>
				<rect className="al-watcher__iris" x="150" y="240" width="212" height="140" />
				<g className="al-watcher__pupil">
					<circle cx="256" cy="296.35" r="22" className="al-watcher__glint" />
					<circle cx="257.500" cy="296.35" r="19" className="al-watcher__dark" />
				</g>
			</g>
		</svg>
	);
}
