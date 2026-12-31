/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, _n, sprintf } from '@wordpress/i18n';
import boot from './boot';

const locale = ( boot.site?.locale || document.documentElement.lang || 'en-US' ).replace( '_', '-' );
const cache = {};

function memo( key, make ) {
	if ( ! cache[ key ] ) {
		try {
			cache[ key ] = make( locale );
		} catch {
			cache[ key ] = make( 'en-US' );
		}
	}
	return cache[ key ];
}

let zone;
if ( boot.site?.timezone ) {
	try {
		new Intl.DateTimeFormat( 'en-US', { timeZone: boot.site.timezone } ); // eslint-disable-line no-new
		zone = boot.site.timezone;
	} catch {
		zone = undefined;
	}
}

/** A button or value together with the thing it belongs to, for example "Remove: 203.0.113.7". For screen readers. */
export const named = ( text, name ) => sprintf( /* translators: 1: a button or a value, 2: name of the thing it belongs to */ __( '%1$s: %2$s', 'alastor' ), text, name );

/** Accepts Unix seconds, milliseconds, ISO text, or a MySQL UTC datetime. Returns a Date or null. */
export function toDate( value ) {
	if ( value === null || value === undefined || value === '' || value === 0 || value === '0' ) {
		return null;
	}
	if ( value instanceof Date ) {
		return value;
	}
	if ( typeof value === 'number' || /^\d+$/.test( value ) ) {
		const n = Number( value );
		return new Date( n > 1e11 ? n : n * 1000 );
	}
	if ( /^0000/.test( value ) ) {
		return null;
	}
	const text = /^\d{4}-\d\d-\d\d \d\d:\d\d/.test( value ) ? value.replace( ' ', 'T' ) + 'Z' : value;
	const d = new Date( text );
	return isNaN( d ) ? null : d;
}

const dash = '\u2013';
const dateFmt = ( key, opts ) => ( v ) => {
	const d = toDate( v );
	return d ? memo( key, ( l ) => new Intl.DateTimeFormat( l, { ...opts, timeZone: zone } ) ).format( d ) : dash;
};

export const fmt = {
	locale,
	toDate,
	number: ( n, digits = 0 ) =>
		n === null || n === undefined || n === '' || isNaN( n ) ? dash : memo( 'n' + digits, ( l ) => new Intl.NumberFormat( l, { maximumFractionDigits: digits } ) ).format( n ),
	compact: ( n ) => ( Math.abs( n ) < 10000 ? fmt.number( n ) : memo( 'c', ( l ) => new Intl.NumberFormat( l, { notation: 'compact', maximumFractionDigits: 1 } ) ).format( n ) ),
	/** 0.25 becomes 25%. */
	percent: ( ratio, digits = 0 ) => ( ratio === null || ratio === undefined || isNaN( ratio ) ? dash : memo( 'p' + digits, ( l ) => new Intl.NumberFormat( l, { style: 'percent', maximumFractionDigits: digits } ) ).format( ratio ) ),
	bytes( n ) {
		if ( n === null || n === undefined || n === '' || isNaN( n ) ) {
			return dash;
		}
		const units = [ 'B', 'KB', 'MB', 'GB', 'TB' ];
		let v = Number( n );
		let i = 0;
		while ( Math.abs( v ) >= 1024 && i < units.length - 1 ) {
			v /= 1024;
			i++;
		}
		return `${ fmt.number( v, i && v < 100 ? 1 : 0 ) }\u00a0${ units[ i ] }`;
	},
	date: dateFmt( 'd', { year: 'numeric', month: 'short', day: 'numeric' } ),
	day: dateFmt( 'dy', { weekday: 'long', month: 'long', day: 'numeric' } ),
	shortDay: dateFmt( 'sd', { month: 'short', day: 'numeric' } ),
	time: dateFmt( 't', { hour: '2-digit', minute: '2-digit' } ),
	datetime: dateFmt( 'dt', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' } ),
	exact: dateFmt( 'x', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', timeZoneName: 'short' } ),
	relative( v ) {
		const d = toDate( v );
		if ( ! d ) {
			return __( 'never', 'alastor' );
		}
		const s = Math.round( ( d.getTime() - Date.now() ) / 1000 );
		const a = Math.abs( s );
		if ( a < 45 ) {
			return s > 5 ? __( 'in a moment', 'alastor' ) : __( 'just now', 'alastor' );
		}
		const steps = [ [ 60, 'minute', 3600 ], [ 3600, 'hour', 86400 ], [ 86400, 'day', 86400 * 14 ], [ 604800, 'week', 86400 * 60 ], [ 2629800, 'month', 31557600 ], [ 31557600, 'year', Infinity ] ];
		const [ size, unit ] = steps.find( ( x ) => a < x[ 2 ] );
		return memo( 'r', ( l ) => new Intl.RelativeTimeFormat( l, { numeric: 'auto' } ) ).format( Math.round( s / size ) || Math.sign( s ), unit );
	},
	/** Seconds to "2 min 5 s". */
	duration( seconds ) {
		if ( seconds === null || seconds === undefined || isNaN( seconds ) ) {
			return dash;
		}
		const s = Math.max( 0, Math.round( seconds ) );
		if ( s < 60 ) {
			/* translators: %d: seconds */
			return sprintf( __( '%d s', 'alastor' ), s );
		}
		if ( s < 3600 ) {
			return s % 60
				? sprintf( /* translators: 1: minutes, 2: seconds */ __( '%1$d min %2$d s', 'alastor' ), Math.floor( s / 60 ), s % 60 )
				: sprintf( /* translators: %d: minutes */ __( '%d min', 'alastor' ), s / 60 );
		}
		if ( s < 86400 ) {
			/* translators: 1: hours, 2: minutes */
			return sprintf( __( '%1$d h %2$d min', 'alastor' ), Math.floor( s / 3600 ), Math.floor( ( s % 3600 ) / 60 ) );
		}
		const days = Math.round( s / 86400 );
		/* translators: %d: days */
		return sprintf( _n( '%d day', '%d days', days, 'alastor' ), days );
	},
	/** The end of a long path stays readable: "wp-content/…/cache/a.php". */
	shortPath( path, max = 60 ) {
		const p = String( path || '' );
		if ( p.length <= max ) {
			return p;
		}
		const bits = p.split( '/' );
		const last = bits.pop();
		let tail = last;
		while ( bits.length > 1 && ( bits[ 0 ] + '/\u2026/' + bits[ bits.length - 1 ] + '/' + tail ).length <= max ) {
			tail = bits.pop() + '/' + tail;
		}
		const out = bits.length ? `${ bits[ 0 ] }/\u2026/${ tail }` : tail;
		return out.length <= max + 12 ? out : '\u2026' + p.slice( -max );
	},
};
