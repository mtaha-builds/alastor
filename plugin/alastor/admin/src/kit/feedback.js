/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __ } from '@wordpress/i18n';
import { toError } from './api';
import { fmt } from './fmt';
import { Button, Icon, Time, cx } from './primitives';
import { usePace } from './motion';
import { useLevel } from './level';
import { Art } from './art';
import { Waiting } from './patterns';

const TONES = { info: [ 'info', 'info' ], ok: [ 'ok', 'ok' ], success: [ 'ok', 'ok' ], warning: [ 'medium', 'warning' ], danger: [ 'critical', 'error' ], error: [ 'critical', 'error' ] };

/** tone: info, ok, warning, danger. */
export function Notice( { tone = 'info', title, children, actions, onDismiss, live } ) {
	const [ color, icon ] = TONES[ tone ] || TONES.info;
	return (
		<div className={ `al-notice al-notice--${ color }` } role={ live ? ( color === 'critical' ? 'alert' : 'status' ) : undefined }>
			<Icon name={ icon } className={ `al-tone--${ color }` } />
			<div className="al-notice__text">
				{ title && <p className="al-notice__title">{ title }</p> }
				{ children && <div>{ children }</div> }
			</div>
			{ actions && <div className="al-notice__actions">{ actions }</div> }
			{ onDismiss && <Button variant="quiet" size="sm" icon="close" aria-label={ __( 'Dismiss', 'alastor' ) } onClick={ onDismiss } /> }
		</div>
	);
}

/**
 * Nothing here yet, or nothing matches. Says why and offers the next step. `art` names a drawing for a page
 * that is empty as a whole; a small empty place and "nothing matches" stay plain text. The heading follows the
 * place; `level` sets another one.
 */
export function Empty( { title, children, action, compact, noMatch, onClear, art, level } ) {
	const place = useLevel();
	const H = `h${ level || place }`;
	return (
		<div className={ cx( 'al-empty', compact && 'al-empty--compact' ) }>
			{ ! noMatch && ! compact && ( art ? <Art name={ art } /> : <span className="al-horizon" aria-hidden="true" /> ) }
			<H>{ title || ( noMatch ? __( 'Nothing matches these filters', 'alastor' ) : __( 'Nothing here yet', 'alastor' ) ) }</H>
			{ children && <div className="al-empty__text">{ children }</div> }
			{ ( action || onClear ) && <div className="al-row">{ action }{ onClear && <Button onClick={ onClear }>{ __( 'Clear filters', 'alastor' ) }</Button> }</div> }
		</div>
	);
}

export function ErrorState( { error, title, onRetry, compact, children } ) {
	const e = toError( error );
	return (
		<div className={ cx( 'al-error', compact && 'al-error--compact' ) } role="alert">
			<Icon name={ e.kind === 'permission' ? 'lock' : 'warning' } size={ compact ? 16 : 20 } className="al-tone--critical" />
			<div>
				<p className="al-error__title">{ title || e.title }</p>
				{ e.message && <p>{ e.message }</p> }
				{ e.hint && <p className="al-dim">{ e.hint }</p> }
				{ children }
				{ e.code && e.kind === 'server' && <p className="al-dim">{ __( 'Error code:', 'alastor' ) } <code>{ e.code }</code></p> }
				{ onRetry && <Button size="sm" icon="refresh" onClick={ () => onRetry() }>{ __( 'Try again', 'alastor' ) }</Button> }
			</div>
		</div>
	);
}

/** Grey shapes the size of the content they stand for. `lines`, or `height` for a block. */
export function Skeleton( { lines, height, width } ) {
	if ( lines ) {
		return <div className="al-stack al-stack--tight" aria-hidden="true">{ Array.from( { length: lines }, ( _, i ) => <span key={ i } className="al-skel" style={ { width: [ '92%', '78%', '85%', '56%' ][ i % 4 ], height: 14 } } /> ) }</div>;
	}
	return <span className="al-skel" aria-hidden="true" style={ { height: height || 14, width: width || '100%' } } />;
}

/** Shown when the data on screen is older than the last attempt to load it. */
export function StaleNote( { state } ) {
	return (
		<Notice tone="warning" title={ state.error ? __( 'Could not refresh', 'alastor' ) : __( 'This may be out of date', 'alastor' ) } live actions={ <Button size="sm" icon="refresh" busy={ state.refreshing } onClick={ () => state.reload() }>{ __( 'Refresh', 'alastor' ) }</Button> }>
			{ __( 'Showing what was loaded', 'alastor' ) } <Time value={ state.updatedAt } />.{ ' ' }
			{ state.error && ( state.error.message || state.error.hint ) }
		</Notice>
	);
}

/**
 * Turns a useApi() result into the right screen state, so no screen forgets one.
 * <Load state={ s } skeleton={ … } empty={ … } isEmpty={ ( d ) => ! d.items.length }>{ ( data ) => … }</Load>
 */
export function Load( { state, skeleton, empty, isEmpty, children } ) {
	if ( state.loading ) {
		return <div aria-busy="true"><span className="al-sr" role="status">{ __( 'Loading', 'alastor' ) }</span>{ skeleton || <Waiting /> }</div>;
	}
	if ( state.data === undefined ) {
		return state.error ? <ErrorState error={ state.error } onRetry={ state.reload } /> : null;
	}
	return (
		<>
			{ state.stale && <StaleNote state={ state } /> }
			{ isEmpty?.( state.data ) ? empty || <Empty /> : children( state.data ) }
		</>
	);
}

/**
 * The horizon: a thin line of light at the point the work has reached. Leave out `total` when it is unknown.
 * `end` is 'done' or 'stopped' for the short moment in which work ends on screen (see useEnding).
 */
export function Progress( { value = 0, total, label, active = true, showValue = true, estimated, end } ) {
	const known = total > 0;
	const ratio = end === 'done' ? 1 : known ? Math.max( 0, Math.min( 1, value / total ) ) : 0;
	const pace = usePace( ratio );
	return (
		<div className="al-progress">
			{ ( label || ( showValue && known ) ) && (
				<div className="al-progress__row">
					<span>{ label }</span>
					{ showValue && known && <span className="al-dim">{ estimated ? __( 'about', 'alastor' ) + ' ' : '' }{ fmt.percent( ratio ) }</span> }
				</div>
			) }
			<div
				className={ cx( 'al-progress__line', ! known && active && 'is-unknown', active && 'is-active', end && `is-${ end }` ) }
				role="progressbar"
				aria-label={ typeof label === 'string' ? label : __( 'Progress', 'alastor' ) }
				aria-valuemin={ 0 }
				aria-valuemax={ known ? 100 : undefined }
				aria-valuenow={ known ? Math.round( ratio * 100 ) : undefined }
			>
				<span className="al-progress__clip"><span className="al-progress__light" style={ known || end ? { '--p': ratio, '--pace': `${ end === 'done' ? 200 : pace }ms` } : undefined } /></span>
			</div>
		</div>
	);
}

/** How full something is, such as disk space. Not for progress. `warn` and `limit` are ratios. */
export function Meter( { value, max, label, detail, warn = 0.8, limit = 0.95 } ) {
	const ratio = max > 0 ? Math.min( 1, value / max ) : 0;
	const tone = ratio >= limit ? 'critical' : ratio >= warn ? 'medium' : 'metal';
	return (
		<div className="al-meter">
			<div className="al-progress__row"><span>{ label }</span><span className="al-dim">{ detail || fmt.percent( ratio ) }</span></div>
			<div className={ `al-meter__track al-tone--${ tone }` } role="meter" aria-label={ typeof label === 'string' ? label : undefined } aria-valuemin={ 0 } aria-valuemax={ max } aria-valuenow={ value } aria-valuetext={ typeof detail === 'string' ? detail : fmt.percent( ratio ) }><span style={ { width: `${ ratio * 100 }%` } } /></div>
		</div>
	);
}
