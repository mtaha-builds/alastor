/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useMemo, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, JobProgress, Link, Mark, Path, SEVERITIES, Severity, Status, Tag, Time, boot, fmt, useEnding, usePace, useWidth } from '../../kit';
import { Watcher } from '../../app/Logo';

const DAY = 86400;
const keyOf = ( () => {
	let f;
	return ( t ) => {
		if ( ! f ) {
			const opts = { year: 'numeric', month: '2-digit', day: '2-digit' };
			try {
				f = new Intl.DateTimeFormat( 'en-CA', { ...opts, timeZone: boot.site.timezone } );
			} catch {
				f = new Intl.DateTimeFormat( 'en-CA', { ...opts, timeZone: 'UTC' } ); // An offset such as +05:30.
			}
		}
		return f.format( new Date( t * 1000 ) );
	};
} )();

/** Which mark stands for a day: the worst thing on it comes first. */
const rank = ( e ) => ( e.kind === 'finding' ? SEVERITIES.indexOf( e.severity ) : e.kind === 'event' ? 5 : 6 );
const Sign = ( { e } ) => {
	if ( e.kind === 'finding' ) {
		return <span className={ `al-tone--${ e.severity }` }><Mark shape={ e.severity } /></span>;
	}
	return <span className={ `al-overview-sign is-${ e.kind }` } />;
};

function spread( line, days ) {
	const make = ( list, dir ) => {
		const cols = Array.from( { length: days }, ( _, i ) => ( { t: line.now + dir * i * DAY, items: [], routine: 0 } ) );
		const at = Object.fromEntries( cols.map( ( c ) => [ keyOf( c.t ), c ] ) );
		// Work that should have run already belongs to today.
		list.forEach( ( e ) => ( at[ keyOf( dir > 0 ? Math.max( e.time, line.now ) : e.time ) ]?.items.push( e ) ) );
		cols.forEach( ( c ) => c.items.sort( ( a, b ) => ( rank( a ) - rank( b ) ) || ( a.time - b.time ) ) );
		return cols;
	};
	const ahead = make( line.ahead, 1 );
	// Work that comes back on most days is routine. It gets one tick, so that the rest can be seen.
	const seen = {};
	ahead.forEach( ( c ) => new Set( c.items.filter( ( e ) => e.kind === 'planned' && ! e.overdue ).map( ( e ) => e.title ) ).forEach( ( t ) => ( seen[ t ] = ( seen[ t ] || 0 ) + 1 ) ) );
	const routine = Object.keys( seen ).filter( ( t ) => seen[ t ] >= days / 2 );
	const isRoutine = ( e ) => e.kind === 'planned' && ! e.overdue && routine.includes( e.title );
	ahead.forEach( ( c ) => {
		c.marks = c.items.filter( ( e ) => ! isRoutine( e ) );
		c.routine = c.items.length - c.marks.length;
	} );
	const back = make( line.back, -1 ).reverse();
	back.forEach( ( c ) => ( c.marks = c.items ) );
	return { back, ahead, routine };
}

const nameOf = ( col, now ) => ( keyOf( col.t ) === keyOf( now ) ? ( col.side === 'back' ? __( 'Today, so far', 'alastor' ) : __( 'Later today', 'alastor' ) ) : fmt.date( col.t ) );
const count = ( n ) => sprintf( /* translators: %s: number */ _n( '%s entry', '%s entries', n, 'alastor' ), fmt.number( n ) );

function Entry( { e } ) {
	const kind = e.kind === 'finding' ? <Severity level={ e.severity } /> : e.kind === 'job' ? <Status value={ e.state } /> : e.kind === 'event' ? <Tag plain>{ __( 'Activity', 'alastor' ) }</Tag> : e.kind === 'expiry' ? <Tag plain>{ __( 'Ends', 'alastor' ) }</Tag> : <Tag plain>{ e.overdue ? __( 'Late', 'alastor' ) : e.time * 1000 < Date.now() ? __( 'Due', 'alastor' ) : __( 'Planned', 'alastor' ) }</Tag>;
	return (
		<li>
			<span className="al-overview-kind">{ kind }</span>
			<span className="al-overview-what">{ e.link ? <Link to={ e.link } quiet>{ e.title }</Link> : e.title }{ e.detail && <span className="al-dim"> { e.detail }</span> }</span>
			<span className="al-dim"><Time value={ e.time } /></span>
		</li>
	);
}

function Day( { col, now, onBack, plain } ) {
	const [ more, setMore ] = useState( false );
	const rest = col.items.length - 24;
	return (
		<>
			<header><h2>{ nameOf( col, now ) }</h2>{ col.items.length > 0 && <p className="al-dim">{ count( col.items.length ) }</p> }<Button variant="link" onClick={ onBack }>{ plain ? __( 'Back to the latest', 'alastor' ) : __( 'Back to what matters most', 'alastor' ) }</Button></header>
			<div>
				{ col.items.length ? <ul className="al-overview-entries">{ col.items.slice( 0, more ? 24 : 3 ).map( ( e, i ) => <Entry key={ i } e={ e } /> ) }</ul> : <p className="al-dim">{ col.side === 'back' ? __( 'Nothing was found or recorded as important.', 'alastor' ) : __( 'Nothing is planned.', 'alastor' ) }</p> }
				{ col.items.length > 3 && ! more && <Button variant="link" onClick={ () => setMore( true ) }>{ sprintf( /* translators: %d: number */ __( 'Show %d more', 'alastor' ), Math.min( 21, col.items.length - 3 ) ) }</Button> }
				{ more && rest > 0 && <p className="al-dim">{ sprintf( /* translators: %d: number */ __( '%d more are in the lists of', 'alastor' ), rest ) } <Link to="/findings">{ __( 'findings', 'alastor' ) }</Link> { __( 'and', 'alastor' ) } <Link to="/activity">{ __( 'activity', 'alastor' ) }</Link>.</p> }
			</div>
		</>
	);
}

function Latest( { line } ) {
	const list = [ ...line.back ].sort( ( a, b ) => b.time - a.time ).slice( 0, 4 );
	const next = [ ...line.ahead ].sort( ( a, b ) => a.time - b.time )[ 0 ];
	return (
		<>
			<header><h3>{ __( 'The latest', 'alastor' ) }</h3><p><Link to="/activity">{ __( 'Activity log', 'alastor' ) }</Link></p></header>
			<ul className="al-overview-entries">{ next && <Entry e={ next } /> }{ list.map( ( e, i ) => <Entry key={ i } e={ e } /> ) }</ul>
		</>
	);
}

function Most( { findings } ) {
	return (
		<>
			<header>
				<h2>{ findings.open ? __( 'What matters most', 'alastor' ) : __( 'Nothing is open', 'alastor' ) }</h2>
				<p><Link to={ findings.open ? '/findings' : '/activity' }>{ findings.open ? __( 'All findings', 'alastor' ) : __( 'Activity log', 'alastor' ) }</Link></p>
			</header>
			<div>
				{ findings.open ? (
					<ul className="al-overview-entries is-most">{ findings.top.slice( 0, 3 ).map( ( f ) => (
						<li key={ f.id } data-carry>
							<span className="al-overview-kind"><Severity level={ f.severity } /></span>
							<span className="al-overview-what"><Link to={ `/findings/${ f.id }` } quiet data-carry-title>{ f.title }</Link>{ f.object && ( f.object_type === 'file' ? <Path value={ f.object } short /> : <span className="al-dim">{ f.object }</span> ) }</span>
							<span className="al-dim"><Time value={ f.first_seen } /></span>
						</li>
					) ) }</ul>
				) : <p className="al-dim al-overview-honest">{ __( 'No rule matched, or every match was dealt with. That is not proof that nothing can be there.', 'alastor' ) }</p> }
			</div>
		</>
	);
}

/**
 * The watcher over the line of days. It looks at what matters most, or at the day you choose, and a thin
 * light goes there. During a scan the same light follows the work.
 */
export function Watch( { line, findings, run, fresh, plain } ) {
	const [ ref, width ] = useWidth();
	const isRtl = document.dir === 'rtl' || document.body.classList.contains( 'rtl' );
	const small = width > 0 && width < 620;
	const days = small ? 7 : 14;
	const { back, ahead, routine } = useMemo( () => spread( line, days ), [ line, days ] );
	const all = [ ...back.map( ( c ) => ( { ...c, side: 'back' } ) ), ...ahead.map( ( c ) => ( { ...c, side: 'ahead' } ) ) ];
	const [ picked, setPicked ] = useState( null );
	const [ over, setOver ] = useState( null );
	const [ looked, setLooked ] = useState( null ); // The scan that ended while this page was open.
	const [ awake, setAwake ] = useState( false );
	const row = useRef( null );
	const { job } = run;
	const end = useEnding( job, run.open, 620 );
	const known = job?.total > 0;
	const ratio = known ? Math.min( 1, job.done / job.total ) : 0;
	const pace = usePace( ratio );
	const working = run.open || !! end;

	useEffect( () => {
		const t = requestAnimationFrame( () => requestAnimationFrame( () => setAwake( true ) ) ); // The eye opens when there is something to say.
		return () => cancelAnimationFrame( t );
	}, [] );
	useEffect( () => setPicked( null ), [ days ] );
	useEffect( () => {
		if ( end ) {
			setPicked( null );
			setLooked( { id: job.id, state: job.state, since: job.started_at, at: Date.now() } );
		}
	}, [ end ] ); // eslint-disable-line react-hooks/exhaustive-deps

	// Where a day stands on the line, from 0 to 1. The middle belongs to the watcher.
	const gap = small || plain ? 0 : 156;
	const side = ( width - gap ) / 2;
	const place = ( i ) => ( width ? ( i < days ? ( i + 0.5 ) * side / days : side + gap + ( i - days + 0.5 ) * side / days ) / width : 0.5 );
	const top = findings.top[ 0 ];
	const topDay = top ? all.findIndex( ( c ) => c.side === 'back' && keyOf( c.t ) === keyOf( top.first_seen ) ) : -1;
	const at = picked ?? ( top ? topDay : null ); // -1: longer ago than the line reaches.
	const calm = ! working && at === null;
	const spot = ( i ) => ( i < 0 ? 0 : place( i ) );
	const light = end ? { tail: 0, head: end === 'done' ? 1 : ratio, ms: end === 'done' ? 200 : 0, ease: 'linear' } : run.open ? { tail: 0, head: ratio, ms: pace, ease: 'linear' } : { tail: 0.5, head: calm ? 0.5 : spot( at ), ms: 260, ease: 'var(--al-ease-move)' };
	const aim = ! working && over !== null ? spot( over ) : run.open && ! known ? 0.5 : light.head;
	const turn = ( v ) => ( isRtl ? 1 - v : v );
	const swing = ( turn( aim ) - 0.5 ) * 2;
	const lids = ! awake ? 'closed' : working ? 'wide' : findings.open ? 'open' : 'rest';

	const cursor = picked ?? Math.max( 0, topDay < 0 ? days - 1 : topDay );
	const move = ( e ) => {
		const step = { ArrowLeft: isRtl ? 1 : -1, ArrowRight: isRtl ? -1 : 1 }[ e.key ];
		const to = e.key === 'Home' ? 0 : e.key === 'End' ? all.length - 1 : step ? Math.max( 0, Math.min( all.length - 1, cursor + step ) ) : null;
		if ( to !== null ) {
			e.preventDefault();
			setPicked( to );
			row.current?.querySelectorAll( 'button' )[ to ]?.focus();
		}
	};
	const most = small ? 3 : 4;
	const button = ( c, i ) => {
		const name = nameOf( c, line.now );
		return (
			<button
				key={ i } type="button" className={ `al-overview-day is-${ c.side }${ keyOf( c.t ) === keyOf( line.now ) ? ' is-today' : '' }` } aria-pressed={ i === picked } tabIndex={ i === cursor ? 0 : -1 }
				onClick={ () => setPicked( i === picked ? null : i ) } onPointerEnter={ ( e ) => e.pointerType === 'mouse' && setOver( i ) } onPointerLeave={ () => setOver( null ) }
				title={ name }
			>
				<span className="al-sr">{ `${ name }: ${ c.items.length ? count( c.items.length ) : __( 'nothing', 'alastor' ) }` }</span>
				<span className="al-overview-stack" aria-hidden="true">
					{ c.marks.length > most && <span className="al-overview-more">{ c.marks.length - most > 99 ? '99+' : `+${ c.marks.length - most }` }</span> }
					{ c.marks.slice( 0, most ).reverse().map( ( e, n ) => <Sign key={ n } e={ e } /> ) }
				</span>
				{ c.routine > 0 && <i className="al-overview-tick" /> }
				<span className="al-overview-date" aria-hidden="true">{ i === days ? '' : keyOf( c.t ).slice( 8 ).replace( /^0/, '' ) }</span>
			</button>
		);
	};
	const found = looked && fresh > looked.at ? line.back.filter( ( e ) => e.kind === 'finding' && e.time >= looked.since ).length : null;
	const said = looked && ! run.open && ( /^completed/.test( looked.state ) ? [
		looked.state === 'completed' ? __( 'Scan complete.', 'alastor' ) : __( 'Scan complete, but some parts were not checked.', 'alastor' ),
		found === null ? '' : found ? sprintf( /* translators: %s: number */ _n( '%s new finding.', '%s new findings.', found, 'alastor' ), fmt.number( found ) ) : __( 'Nothing new was found.', 'alastor' ),
	].join( ' ' ) : __( 'The scan did not finish. Parts it did not reach stay unchecked.', 'alastor' ) );
	return (
		<section className={ `al-watch${ working ? ' is-working' : '' }${ plain ? ' is-plain' : small ? ' is-small' : '' }` } ref={ ref } aria-label={ __( 'What happened and what is planned', 'alastor' ) }>
			<div className="al-watch__stage">
				{ ! plain && <Watcher lids={ lids } look={ Math.sign( swing ) * Math.abs( swing ) ** 0.8 } pace={ working ? light.ms : 260 } /> }
				<div className="al-watch__days" ref={ row } role="group" aria-label={ __( 'Days', 'alastor' ) } onKeyDown={ move } inert={ working ? '' : undefined }>
					<div>{ all.slice( 0, days ).map( ( c, i ) => button( c, i ) ) }</div>
					<span className="al-watch__now" aria-hidden="true">{ small || working ? '' : __( 'Now', 'alastor' ) }</span>
					<div>{ all.slice( days ).map( ( c, i ) => button( c, i + days ) ) }</div>
				</div>
				<div className={ `al-watch__line${ calm ? ' is-calm' : '' }${ run.open && ! known ? ' is-seeking' : '' }${ end ? ` is-${ end }` : '' }${ job?.state === 'paused' ? ' is-paused' : '' }` } style={ { '--tail': turn( light.tail ), '--head': turn( light.head ), '--ms': `${ light.ms }ms`, '--how': light.ease } } aria-hidden="true">
					<i className="al-watch__beam" /><i className="al-watch__head" /><i className="al-watch__rest" />
				</div>
				{ run.open && known && <span className="al-watch__at" style={ { '--head': turn( ratio ), '--ms': `${ pace }ms` } } aria-hidden="true"><b>{ fmt.percent( ratio ) }</b></span> }
			</div>
			{ routine.length > 0 && ! working && <p className="al-watch__routine al-dim" title={ routine.join( ', ' ) }>{ sprintf( /* translators: %d: number of checks */ _n( 'Planned every day: %d check', 'Planned every day: %d checks', routine.length, 'alastor' ), routine.length ) }</p> }
			<p className={ said ? 'al-watch__said al-appear' : 'al-sr' } role="status">{ said || '' }</p>
			<div className="al-watch__detail">
				{ run.open ? <JobProgress run={ run } bare /> : <div key={ picked ?? 'most' } className="al-watch__text al-appear" aria-live={ picked === null ? undefined : 'polite' }>{ picked === null ? ( plain ? <Latest line={ line } /> : <Most findings={ findings } /> ) : <Day plain={ plain } col={ all[ picked ] } now={ line.now } onBack={ () => setPicked( null ) } /> }</div> }
			</div>
		</section>
	);
}
