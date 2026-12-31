/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { Fragment, forwardRef, useEffect, useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { ICONS } from './icons';
import { fmt } from './fmt';
import { href as toHref } from './router';
import { useNow } from './hooks';
import { Tooltip } from './layer';
import { Live } from './motion';

export const cx = ( ...names ) => names.filter( Boolean ).join( ' ' );

export function Icon( { name, size = 16, label, className } ) {
	const d = ICONS[ name ] || ICONS.info;
	const filled = d.startsWith( 'f:' );
	return (
		<svg
			className={ cx( 'al-icon', className ) }
			width={ size }
			height={ size }
			viewBox="0 0 20 20"
			fill={ filled ? 'currentColor' : 'none' }
			stroke={ filled ? 'none' : 'currentColor' }
			strokeWidth={ size > 24 ? 1.2 : 1.5 }
			strokeLinecap="round"
			strokeLinejoin="round"
			role={ label ? 'img' : undefined }
			aria-label={ label }
			aria-hidden={ label ? undefined : true }
			focusable="false"
		>
			<path d={ filled ? d.slice( 2 ) : d } />
		</svg>
	);
}

const linkProps = ( to ) => {
	const url = /^(https?:|mailto:|#|\/wp-|\?)/.test( to ) || to.includes( '.php' ) ? to : toHref( to );
	const outside = /^https?:/.test( url ) && ! url.startsWith( window.location.origin );
	return { href: url, ...( outside ? { target: '_blank', rel: 'noopener noreferrer' } : {} ) };
};

/** A text link. `to` is a screen address ("/findings/12") or a full URL. */
export function Link( { to, children, quiet, className, ...rest } ) {
	const props = linkProps( to );
	return (
		<a className={ cx( 'al-link', quiet && 'al-link--quiet', className ) } { ...props } { ...rest }>
			{ children }
			{ props.target && <span className="al-sr">{ __( '(opens in a new tab)', 'alastor' ) }</span> }
		</a>
	);
}

export const Button = forwardRef( function Button( { variant = 'default', size = 'md', icon, iconEnd, busy, disabled, href, children, label, className, type = 'button', full, ...rest }, ref ) {
	const only = ! children && icon;
	const cls = cx( 'al-btn', `al-btn--${ variant }`, size === 'sm' && 'al-btn--sm', only && 'al-btn--icon', full && 'al-btn--full', busy && 'is-busy', className );
	const inner = (
		<>
			{ icon && <Icon name={ icon } size={ size === 'sm' ? 14 : 16 } /> }
			{ children && <span className="al-btn__text">{ children }</span> }
			{ iconEnd && <Icon name={ iconEnd } size={ 14 } /> }
			{ busy && <span className="al-btn__busy" aria-hidden="true" /> }
		</>
	);
	const el =
		href && ! disabled ? (
			<a ref={ ref } className={ cls } aria-label={ label } { ...linkProps( href ) } { ...rest }>{ inner }</a>
		) : (
			<button
				ref={ ref }
				type={ type }
				className={ cls }
				aria-label={ label }
				aria-busy={ busy || undefined }
				aria-disabled={ busy || undefined }
				disabled={ disabled }
				{ ...rest }
				onClick={ busy ? ( e ) => e.preventDefault() : rest.onClick }
			>
				{ inner }
			</button>
		);
	return only && label ? <Tooltip text={ label } describe={ false }>{ el }</Tooltip> : el;
} );

/** Severity marks differ by shape as well as colour. */
const SHAPES = {
	critical: <path d="M4 .75h4L11.25 4v4L8 11.250H4L.75 8V4z" fill="currentColor" />,
	high: <path d="M6 1 11.5 10.750H.5z" fill="currentColor" />,
	medium: <><path d="M6 .9 11.1 6 6 11.1.9 6z" fill="none" stroke="currentColor" strokeWidth="1.4" /><path d="M6 .9v10.200L.9 6z" fill="currentColor" /></>,
	low: <circle cx="6" cy="6" r="4.3" fill="none" stroke="currentColor" strokeWidth="1.5" />,
	info: <path d="M2 6h8" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />,
	ok: <path d="m2 6.3 2.8 2.800L10 3.3" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" />,
	half: <><circle cx="6" cy="6" r="4.3" fill="none" stroke="currentColor" strokeWidth="1.5" /><path d="M6 1.700a4.3 4.3 0 0 1 0 8.600z" fill="currentColor" /></>,
	dot: <circle cx="6" cy="6" r="3.5" fill="currentColor" />,
	pause: <path d="M4 2.500v7M8 2.500v7" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" />,
	cross: <path d="m3 3 6 6M9 3 3 9" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" />,
	ask: <circle cx="6" cy="6" r="4.3" fill="none" stroke="currentColor" strokeWidth="1.5" strokeDasharray="2 1.9" />,
	back: <path d="M9.5 6a3.5 3.5 0 1 1-1.2-2.600M9 1.200v2.500H6.5" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />,
};
export const Mark = ( { shape } ) => (
	<svg className="al-mark" width="12" height="12" viewBox="0 0 12 12" aria-hidden="true" focusable="false">{ SHAPES[ shape ] || SHAPES.dot }</svg>
);

/** tone: neutral, critical, high, medium, low, info, ok. `plain` drops the background. */
export function Tag( { tone = 'neutral', shape, plain, title, children } ) {
	return (
		<span className={ cx( 'al-tag', `al-tone--${ tone }`, plain && 'al-tag--plain' ) } title={ title }>
			{ shape && <Mark shape={ shape } /> }
			<span>{ children }</span>
		</span>
	);
}

export const SEVERITIES = [ 'critical', 'high', 'medium', 'low', 'info' ];
export const severityLabel = ( level ) =>
	( { critical: __( 'Critical', 'alastor' ), high: __( 'High', 'alastor' ), medium: __( 'Medium', 'alastor' ), low: __( 'Low', 'alastor' ), info: __( 'Info', 'alastor' ) }[ level ] || String( level || '' ) );

export function Severity( { level, plain = true, count } ) {
	return (
		<Tag tone={ SEVERITIES.includes( level ) ? level : 'neutral' } shape={ level } plain={ plain }>
			{ severityLabel( level ) }
			{ count !== undefined && <Live value={ count } className="al-tag__count">{ fmt.number( count ) }</Live> }
		</Tag>
	);
}

export const confidenceLabel = ( level ) =>
	( { confirmed: __( 'Confirmed', 'alastor' ), high: __( 'High', 'alastor' ), medium: __( 'Medium', 'alastor' ), low: __( 'Low', 'alastor' ) }[ level ] || String( level || '' ) );

/** How sure ALASTOR is, as four steps and a word. Not a severity, so it carries no colour. */
export function Confidence( { level, long } ) {
	const steps = { low: 1, medium: 2, high: 3, confirmed: 4 }[ level ] || 0;
	const word = confidenceLabel( level );
	return (
		<span className="al-confidence">
			<svg width="19" height="12" viewBox="0 0 19 12" aria-hidden="true" focusable="false">
				{ [ 0, 1, 2, 3 ].map( ( i ) => <rect key={ i } x={ i * 5 } y={ 8 - i * 2.5 } width="3.5" height={ 4 + i * 2.5 } rx=".75" fill="currentColor" opacity={ i < steps ? 1 : 0.25 } /> ) }
			</svg>
			<span>{ long && level !== 'confirmed' ? sprintf( /* translators: %s: such as High */ __( '%s confidence', 'alastor' ), word ) : word }<span className="al-sr">{ long && level !== 'confirmed' ? '' : ' ' + __( 'confidence', 'alastor' ) }</span></span>
		</span>
	);
}

const STATUS = () => ( {
	new: [ 'high', 'dot', __( 'New', 'alastor' ) ],
	acknowledged: [ 'neutral', 'half', __( 'Acknowledged', 'alastor' ) ],
	investigating: [ 'low', 'half', __( 'Investigating', 'alastor' ) ],
	resolved: [ 'ok', 'ok', __( 'Resolved', 'alastor' ) ],
	dismissed: [ 'neutral', 'cross', __( 'Dismissed', 'alastor' ) ],
	reopened: [ 'critical', 'back', __( 'Came back', 'alastor' ) ],
	queued: [ 'neutral', 'ask', __( 'Queued', 'alastor' ) ],
	running: [ 'low', 'half', __( 'Running', 'alastor' ) ],
	paused: [ 'medium', 'pause', __( 'Paused', 'alastor' ) ],
	cancelling: [ 'neutral', 'half', __( 'Stopping', 'alastor' ) ],
	cancelled: [ 'neutral', 'cross', __( 'Cancelled', 'alastor' ) ],
	completed: [ 'ok', 'ok', __( 'Completed', 'alastor' ) ],
	completed_with_warnings: [ 'medium', 'medium', __( 'Completed with warnings', 'alastor' ) ],
	failed: [ 'critical', 'cross', __( 'Failed', 'alastor' ) ],
	stale: [ 'medium', 'ask', __( 'Stopped responding', 'alastor' ) ],
	ok: [ 'ok', 'ok', __( 'OK', 'alastor' ) ],
	attention: [ 'medium', 'medium', __( 'Needs attention', 'alastor' ) ],
	problem: [ 'critical', 'critical', __( 'Problem', 'alastor' ) ],
	unknown: [ 'neutral', 'ask', __( 'Not checked', 'alastor' ) ],
	on: [ 'ok', 'ok', __( 'On', 'alastor' ) ],
	off: [ 'neutral', 'cross', __( 'Off', 'alastor' ) ],
	monitor: [ 'low', 'half', __( 'Monitor only', 'alastor' ) ],
	open: [ 'high', 'dot', __( 'Open', 'alastor' ) ],
	closed: [ 'ok', 'ok', __( 'Closed', 'alastor' ) ],
	success: [ 'ok', 'ok', __( 'Success', 'alastor' ) ],
	blocked: [ 'high', 'cross', __( 'Blocked', 'alastor' ) ],
	allowed: [ 'neutral', 'ok', __( 'Allowed', 'alastor' ) ],
	outdated: [ 'medium', 'ask', __( 'Out of date', 'alastor' ) ],
} );
export const statusLabel = ( value ) => STATUS()[ value ]?.[ 2 ] || String( value || '' ).replace( /_/g, ' ' );

/** Every lifecycle word used in ALASTOR. Pass children to change the word and keep the mark. */
export function Status( { value, plain = true, children } ) {
	const [ tone, shape ] = STATUS()[ value ] || [ 'neutral', 'dot' ];
	return <Tag tone={ tone } shape={ shape } plain={ plain }>{ children || statusLabel( value ) }</Tag>;
}

/** Relative time; hover or focus shows the exact moment. */
export function Time( { value, exact, prefix } ) {
	useNow( 30000, ! exact );
	const d = fmt.toDate( value );
	if ( ! d ) {
		return <span className="al-dim">{ fmt.relative( null ) }</span>;
	}
	const text = exact ? fmt.datetime( d ) : fmt.relative( d );
	return <time dateTime={ d.toISOString() } title={ fmt.exact( d ) }>{ prefix ? `${ prefix } ${ text }` : text }</time>;
}

export function Copy( { value, label, children, size = 'sm', variant = 'quiet' } ) {
	const [ done, setDone ] = useState( false );
	const timer = useRef( 0 );
	useEffect( () => () => clearTimeout( timer.current ), [] );
	const run = async () => {
		let ok = true;
		try {
			await window.navigator.clipboard.writeText( String( value ) );
		} catch {
			// Plain http sites have no clipboard API.
			const area = document.createElement( 'textarea' );
			area.value = String( value );
			area.style.cssText = 'position:fixed;opacity:0';
			document.body.appendChild( area );
			const back = document.activeElement;
			area.select();
			ok = document.execCommand( 'copy' );
			area.remove();
			back?.focus?.();
		}
		setDone( ok ? 'yes' : 'no' );
		clearTimeout( timer.current );
		timer.current = setTimeout( () => setDone( false ), 1600 );
	};
	const word = { yes: __( 'Copied', 'alastor' ), no: __( 'Could not copy', 'alastor' ) }[ done ] || label || __( 'Copy', 'alastor' );
	return (
		<>
			<Button variant={ variant } size={ size } icon={ done === 'yes' ? 'check' : 'copy' } label={ children ? undefined : word } onClick={ run } className="al-copy">{ children && ( done ? word : children ) }</Button>
			<span className="al-sr" role="status">{ done ? word : '' }</span>
		</>
	);
}

/** A file path. The folder is dimmed and the file name is not. Breaks only at slashes. */
export function Path( { value, copy, short, max = 60, to } ) {
	const full = String( value || '' );
	const text = short ? fmt.shortPath( full, max ) : full;
	const at = text.lastIndexOf( '/', text.length - 2 ) + 1;
	const pieces = text.slice( 0, at ).split( '/' );
	const body = (
		<span className="al-path" title={ short && text !== full ? full : undefined } dir="ltr">
			<span className="al-path__dir">{ pieces.map( ( p, i ) => ( i < pieces.length - 1 ? <span key={ i }>{ p }/<wbr /></span> : p ) ) }</span>
			<span className="al-path__name">{ text.slice( at ) }</span>
		</span>
	);
	return (
		<span className="al-inline">
			{ to ? <Link to={ to } quiet>{ body }</Link> : body }
			{ copy && <Copy value={ full } label={ __( 'Copy path', 'alastor' ) } /> }
		</span>
	);
}

export function Hash( { value, length = 12, copy = true, full } ) {
	const text = String( value || '' );
	if ( ! text ) {
		return <span className="al-dim">{ '\u2013' }</span>;
	}
	return (
		<span className="al-inline">
			<span className="al-mono al-hash" title={ text }>{ full || text.length <= length ? text : text.slice( 0, length ) + '\u2026' }</span>
			{ copy && <Copy value={ text } label={ __( 'Copy hash', 'alastor' ) } /> }
		</span>
	);
}

/** Inline by default; `block` shows lines with numbers. `mark` is a line number or a list of them. */
export function Code( { children, block, start = 1, mark, copy = true, label, maxHeight = 420, notes, wrap: wrapAtStart = false } ) {
	const [ wrap, setWrap ] = useState( wrapAtStart );
	const text = Array.isArray( children ) ? children.join( '' ) : String( children ?? '' );
	if ( ! block ) {
		return <code className="al-code">{ text }</code>;
	}
	const lines = text.replace( /\r\n?/g, '\n' ).replace( /\n$/, '' ).split( '\n' );
	const marks = [].concat( mark || [] ).map( Number );
	return (
		<div className={ cx( 'al-codeblock', wrap && 'is-wrapped' ) }>
			<div className="al-codeblock__bar">
				<span className="al-codeblock__label">{ label }</span>
				<Button variant="quiet" size="sm" icon="wrap" aria-pressed={ wrap } label={ __( 'Wrap long lines', 'alastor' ) } onClick={ () => setWrap( ! wrap ) } />
				{ copy && <Copy value={ text } /> }
			</div>
			<div className="al-codeblock__scroll" style={ { maxHeight } } tabIndex={ 0 } role="region" aria-label={ typeof label === 'string' ? label : __( 'Code', 'alastor' ) }>
				<div className="al-codeblock__lines">
					{ lines.map( ( line, i ) => (
						<Fragment key={ i }>
							<div className={ cx( 'al-line', marks.includes( start + i ) && 'is-marked' ) }>
								<span className="al-line__no" data-no={ start + i } />
								<code>{ line || ' ' }</code>
							</div>
							{ notes?.[ start + i ]?.map( ( n ) => <p key={ n } className={ cx( 'al-line__note', marks.includes( start + i ) && 'is-marked' ) }>{ n }</p> ) }
						</Fragment>
					) ) }
				</div>
			</div>
		</div>
	);
}

/** items: [ { label, value, help } ] or an object. Empty values are left out unless `showEmpty`. */
export function KeyValue( { items, columns = 1, showEmpty } ) {
	const list = Array.isArray( items ) ? items : Object.entries( items || {} ).map( ( [ label, value ] ) => ( { label, value } ) );
	const shown = list.filter( ( i ) => i && ( showEmpty || ! ( i.value === undefined || i.value === null || i.value === '' || i.value === false ) ) );
	return (
		<dl className={ cx( 'al-kv', columns > 1 && 'al-kv--columns' ) } style={ columns > 1 ? { '--al-kv-cols': columns } : undefined }>
			{ shown.map( ( i, n ) => (
				<div key={ i.key || i.label || n } className="al-kv__row">
					<dt>{ i.label }</dt>
					<dd>{ i.value === undefined || i.value === null || i.value === '' ? '\u2013' : i.value }{ i.help && <span className="al-kv__help">{ i.help }</span> }</dd>
				</div>
			) ) }
		</dl>
	);
}

/** The main column of a table: a name with one line below it. */
export const Cell = ( { title, detail, to } ) => (
	<span className="al-cell"><span className="al-cell__title">{ to ? <Link to={ to } quiet>{ title }</Link> : title }</span>{ detail && <span className="al-cell__detail">{ detail }</span> }</span>
);

/** One number with its meaning. Not a card: put several in a <Figures> row. */
export function Figure( { value, label, detail, to, tone } ) {
	const inner = (
		<>
			<Live value={ typeof value === 'object' ? undefined : value } className={ cx( 'al-figure__value', tone && `al-tone--${ tone }` ) }>{ typeof value === 'number' ? fmt.compact( value ) : value ?? '\u2013' }</Live>
			<span className="al-figure__label">{ label }</span>
			{ detail && <span className="al-figure__detail">{ detail }</span> }
		</>
	);
	return to ? <a className="al-figure al-figure--link" { ...linkProps( to ) }>{ inner }</a> : <div className="al-figure">{ inner }</div>;
}
export const Figures = ( { children } ) => <div className="al-figures">{ children }</div>;
