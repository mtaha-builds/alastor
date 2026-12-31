/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { Children, Fragment, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { fmt, named } from './fmt';
import { useApi, useDebounced, useWidth } from './hooks';
import { useRoute } from './router';
import { Button, Icon, cx } from './primitives';
import { Checkbox, Select } from './forms';
import { Popover, rove, useAnchor } from './layer';
import { Empty, ErrorState, StaleNote } from './feedback';
import { Menu } from './overlays';
import { Live, MOVE, calm } from './motion';

/* ---------- Toolbar, search, filters ---------- */

/** One row above a table: search and filters left, actions right. */
export function Toolbar( { children, actions, label } ) {
	// On a phone the search takes the whole row and the filters slide under it.
	const list = Children.toArray( children );
	const at = list.findIndex( ( c ) => c.type === Search );
	const rest = ( part ) => part.length > 0 && <div className="al-toolbar__filters">{ part }</div>;
	return (
		<div className="al-toolbar" role="group" aria-label={ label || __( 'Search and filters', 'alastor' ) }>
			<div className="al-toolbar__main">{ at < 0 ? rest( list ) : <>{ rest( list.slice( 0, at ) ) }{ list[ at ] }{ rest( list.slice( at + 1 ) ) }</> }</div>
			{ actions && <div className="al-toolbar__actions">{ actions }</div> }
		</div>
	);
}

/** Calls onChange 250 ms after typing stops. */
export function Search( { value = '', onChange, placeholder, label, wait = 250, autoFocus } ) {
	const [ text, setText ] = useState( value );
	const sent = useRef( value );
	const input = useRef( null );
	const settled = useDebounced( text, wait );
	useEffect( () => {
		if ( value !== sent.current ) {
			sent.current = value;
			setText( value );
		}
	}, [ value ] );
	useEffect( () => {
		if ( settled === text && settled !== sent.current ) {
			sent.current = settled;
			onChange?.( settled );
		}
	}, [ settled ] ); // eslint-disable-line react-hooks/exhaustive-deps
	const clear = () => {
		setText( '' );
		sent.current = '';
		onChange?.( '' );
		input.current?.focus();
	};
	return (
		<span className="al-search" role="search">
			<Icon name="search" />
			<input ref={ input } type="search" className="al-input" data-autofocus={ autoFocus || undefined } value={ text } placeholder={ placeholder || __( 'Search', 'alastor' ) } aria-label={ label || placeholder || __( 'Search', 'alastor' ) } onChange={ ( e ) => setText( e.target.value ) } onKeyDown={ ( e ) => {
				if ( e.key === 'Escape' && text ) {
					e.preventDefault();
					e.stopPropagation();
					clear();
				}
			} } />
			{ text && <Button variant="quiet" size="sm" icon="close" aria-label={ __( 'Clear search', 'alastor' ) } onClick={ clear } /> }
		</span>
	);
}

/** value is an array when `multiple`, otherwise one value or ''. options: [ { value, label, count, mark } ]. */
export function Filter( { label, options = [], value, onChange, multiple } ) {
	const pop = useAnchor( 'dialog' );
	const box = useRef( null );
	const name = useId();
	const picked = multiple ? [].concat( value || [] ) : value === undefined || value === null || value === '' ? [] : [ value ];
	const names = picked.map( ( v ) => options.find( ( o ) => String( o.value ) === String( v ) )?.label || v );
	const has = ( v ) => picked.some( ( p ) => String( p ) === String( v ) );
	useEffect( () => {
		if ( pop.open ) {
			const t = requestAnimationFrame( () => ( box.current?.querySelector( 'input:checked' ) || box.current?.querySelector( 'input' ) )?.focus( { preventScroll: true } ) );
			return () => cancelAnimationFrame( t );
		}
		return undefined;
	}, [ pop.open ] );
	const set = ( v ) => {
		if ( multiple ) {
			onChange( has( v ) ? picked.filter( ( p ) => String( p ) !== String( v ) ) : [ ...picked, v ] );
		} else {
			onChange( has( v ) ? '' : v );
		}
	};
	return (
		<span className={ cx( 'al-filter', picked.length > 0 && 'is-on' ) }>
			<Button { ...pop.trigger } iconEnd="chevron-down">
				<span className={ picked.length ? 'al-dim' : undefined }>{ label }</span>
				{ picked.length > 0 && <span className="al-filter__value">{ names.length > 2 ? fmt.number( names.length ) : names.join( ', ' ) }</span> }
			</Button>
			{ pop.open && (
				<Popover anchor={ pop.anchor } onClose={ pop.close } role="dialog" label={ label } className="al-menu">
					<div ref={ box } role={ multiple ? 'group' : 'radiogroup' } aria-label={ label } onKeyDown={ ( e ) => {
						if ( multiple ) {
							rove( e, box.current, 'input, button' );
						} else if ( e.key === 'Enter' ) {
							pop.close( true );
						}
					} }>
						{ options.map( ( o ) => (
							<label key={ String( o.value ) } className="al-filter__option">
								<input type={ multiple ? 'checkbox' : 'radio' } name={ name } checked={ has( o.value ) } onChange={ () => set( o.value ) } onClick={ () => ! multiple && has( o.value ) && set( o.value ) } />
								<span>{ o.mark || o.label }</span>
								{ o.count !== undefined && <span className="al-dim">{ fmt.number( o.count ) }</span> }
							</label>
						) ) }
						{ ! options.length && <p className="al-menu__note al-dim">{ __( 'Nothing to choose from', 'alastor' ) }</p> }
						{ picked.length > 0 && <><hr /><Button variant="menu" onClick={ () => {
							onChange( multiple ? [] : '' );
							pop.close( true );
						} }>{ __( 'Clear', 'alastor' ) }</Button></> }
					</div>
				</Popover>
			) }
		</span>
	);
}

/* ---------- Tabs ---------- */

/**
 * items: [ { id, label, count, to } ]. With `to`, tabs are links to addresses. Without it, `value` and
 * `onChange` control them. Render the panel yourself, or give `children` as a function of the active id.
 */
export function Tabs( { items, value, onChange, label, children } ) {
	const id = useId();
	const box = useRef( null );
	const list = items.filter( Boolean );
	const links = list.some( ( i ) => i.to );
	const active = list.find( ( i ) => i.id === value ) || list[ 0 ];
	// The active tab stays in view, also when a number that arrives later makes the row longer.
	const [ drawn, setDrawn ] = useState( 0 );
	useEffect( () => { // The letters of this page are wider than the first ones, so it is measured again when they are there.
		const again = () => setDrawn( ( n ) => n + 1 );
		document.fonts?.addEventListener( 'loadingdone', again );
		return () => document.fonts?.removeEventListener( 'loadingdone', again );
	}, [] );
	const counts = drawn + list.map( ( i ) => i.count ?? '' ).join();
	useEffect( () => {
		const el = box.current?.querySelector( '.is-active' );
		if ( el ) {
			const a = el.getBoundingClientRect();
			const b = box.current.getBoundingClientRect();
			if ( a.left < b.left || a.right > b.right ) {
				box.current.scrollLeft += a.left - b.left - 24;
			}
		}
	}, [ active?.id, counts ] );
	// The line under the tab slides to the new one.
	const line = useRef( null );
	useLayoutEffect( () => {
		const el = box.current?.querySelector( '.is-active' );
		const was = line.current;
		line.current = el && { x: el.offsetLeft, w: el.offsetWidth, id: active.id };
		if ( el && was && was.id !== active.id && el.animate && ! calm() ) {
			el.animate( [ { transformOrigin: '0 0', transform: `translateX(${ was.x - el.offsetLeft }px) scaleX(${ was.w / el.offsetWidth })` }, { transformOrigin: '0 0', transform: 'none' } ], { duration: 180, easing: MOVE, pseudoElement: '::after' } );
		}
	}, [ active?.id ] ); // eslint-disable-line react-hooks/exhaustive-deps
	const inner = ( i ) => <>{ i.label }{ i.count !== undefined && i.count !== null && <Live value={ i.count } className="al-tabs__count">{ fmt.number( i.count ) }</Live> }</>;
	const onKey = ( e ) => {
		const step = { ArrowRight: 1, ArrowLeft: -1 }[ e.key ];
		const at = list.indexOf( active );
		const next = step ? list[ ( at + step + list.length ) % list.length ] : e.key === 'Home' ? list[ 0 ] : e.key === 'End' ? list[ list.length - 1 ] : null;
		if ( next ) {
			e.preventDefault();
			onChange?.( next.id );
			box.current.querySelectorAll( '[role="tab"]' )[ list.indexOf( next ) ]?.focus();
		}
	};
	return (
		<>
			{ links ? (
				<nav className="al-tabs" aria-label={ label } ref={ box }>
					{ list.map( ( i ) => <a key={ i.id } href={ '#/' + String( i.to ).replace( /^#?\/?/, '' ) } className={ cx( 'al-tabs__tab', i === active && 'is-active' ) } aria-current={ i === active ? 'page' : undefined }>{ inner( i ) }</a> ) }
				</nav>
			) : (
				<div className="al-tabs" role="tablist" aria-label={ label } ref={ box } onKeyDown={ onKey }>
					{ list.map( ( i ) => (
						<button key={ i.id } type="button" role="tab" id={ `${ id }${ i.id }` } aria-selected={ i === active } aria-controls={ children ? `${ id }p` : undefined } tabIndex={ i === active ? 0 : -1 } className={ cx( 'al-tabs__tab', i === active && 'is-active' ) } onClick={ () => onChange?.( i.id ) }>{ inner( i ) }</button>
					) ) }
				</div>
			) }
			{ children && active && <div role={ links ? undefined : 'tabpanel' } id={ `${ id }p` } aria-labelledby={ links ? undefined : `${ id }${ active.id }` } className="al-tabpanel">{ typeof children === 'function' ? children( active.id ) : children }</div> }
		</>
	);
}

/* ---------- Table ---------- */

// The widest container at which a column of each priority is dropped into the row's detail.
const FLOOR = { 1: 0, 2: 560, 3: 800, 4: 1000 };
const SKEL = [ 0.82, 0.6, 0.72, 0.5, 0.66 ];
const cell = ( col, row ) => ( col.render ? col.render( row ) : row[ col.id ] ?? '\u2013' );

/**
 * Give `path` and it loads, sorts and pages through the server (page, per_page, orderby, order plus
 * `params`, answer { items, total }). Give `rows` for data you already have: it sorts and pages those.
 */
export function DataTable( {
	columns, path, params, rows, rowKey = 'id', label, perPage = 25, sort: firstSort, syncUrl, poll,
	selectable, bulk, onRow, rowLabel, detail, empty, filtered, onClearFilters, reloadRef, onData, dense, skeletonRows = 8,
} ) {
	const route = useRoute();
	const [ local, setLocal ] = useState( { page: 1, per: perPage, sort: firstSort || null } );
	const q = route.query;
	const view = syncUrl
		? { page: Math.max( 1, Number( q.page ) || 1 ), per: Number( q.per ) || perPage, sort: q.sort ? { by: q.sort, dir: q.dir === 'asc' ? 'asc' : 'desc' } : firstSort || null }
		: local;
	const update = ( next ) => {
		if ( syncUrl ) {
			const n = { ...view, ...next };
			route.go( { page: n.page > 1 ? n.page : '', per: n.per !== perPage ? n.per : '', sort: n.sort?.by || '', dir: n.sort?.by ? n.sort.dir : '' }, { replace: true } );
		} else {
			setLocal( ( s ) => ( { ...s, ...next } ) );
		}
	};

	const filterKey = JSON.stringify( params || {} );
	const firstRun = useRef( true );
	const [ picked, setPicked ] = useState( () => new Map() );
	useEffect( () => {
		if ( firstRun.current ) {
			firstRun.current = false;
			return;
		}
		setPicked( new Map() );
		if ( view.page !== 1 ) {
			update( { page: 1 } );
		}
	}, [ filterKey ] ); // eslint-disable-line react-hooks/exhaustive-deps

	const remote = useApi( path, { poll, params: { ...params, page: view.page, per_page: view.per, orderby: view.sort?.by, order: view.sort?.dir } } );
	const local2 = useMemo( () => {
		if ( path ) {
			return null;
		}
		let list = rows || [];
		if ( view.sort ) {
			const col = columns.find( ( c ) => c.id === view.sort.by );
			const get = col?.sortValue || ( ( r ) => r[ view.sort.by ] );
			const flip = view.sort.dir === 'asc' ? 1 : -1;
			list = [ ...list ].sort( ( a, b ) => {
				const x = get( a );
				const y = get( b );
				return flip * ( typeof x === 'number' && typeof y === 'number' ? x - y : String( x ?? '' ).localeCompare( String( y ?? '' ), undefined, { numeric: true } ) );
			} );
		}
		const pages = Math.max( 1, Math.ceil( list.length / view.per ) );
		const at = Math.min( view.page, pages );
		return { total: list.length, items: list.slice( ( at - 1 ) * view.per, at * view.per ) };
	}, [ path, rows, view.page, view.per, view.sort?.by, view.sort?.dir ] ); // eslint-disable-line react-hooks/exhaustive-deps

	const data = path ? remote.data : rows && local2;
	const loading = path ? remote.loading : ! rows;
	const items = data?.items || [];
	const total = data?.total ?? items.length;
	useEffect( () => {
		if ( remote.data ) {
			onData?.( remote.data );
		}
	}, [ remote.data ] ); // eslint-disable-line react-hooks/exhaustive-deps
	if ( reloadRef ) {
		reloadRef.current = remote.reload;
	}
	// The last row of the last page was removed: step back instead of showing an empty page.
	useEffect( () => {
		if ( data && ! items.length && total > 0 && view.page > 1 ) {
			update( { page: Math.max( 1, Math.ceil( total / view.per ) ) } );
		}
	}, [ data ] ); // eslint-disable-line react-hooks/exhaustive-deps

	const [ box, width ] = useWidth();
	// On a phone a row is a short block: the main column on its own line, the others in one line below it.
	const stack = width > 0 && width < FLOOR[ 2 ] && columns.length > 1;
	const main = stack && ( columns.find( ( c ) => c.phone === 'main' ) || columns.find( ( c ) => c.lines === 2 && ( c.priority || 1 ) === 1 ) || columns.find( ( c ) => c.id === 'title' || c.id === 'name' ) || columns[ 0 ] );
	const wide = columns.filter( ( c ) => ( stack ? c === main || ( c.phone ? c.phone !== 'detail' : ( c.priority || 1 ) <= 2 ) : ! width || width >= ( FLOOR[ c.priority || 1 ] || 0 ) ) );
	const visible = stack ? [ main, ...wide.filter( ( c ) => c !== main ) ] : wide;
	const sortable = stack ? columns.filter( ( c ) => c.sortable && c.label ) : [];
	const role = ( name ) => ( stack ? name : undefined ); // A row that is laid out as a block keeps its meaning.
	const hidden = columns.filter( ( c ) => ! visible.includes( c ) && c.label );
	const canOpen = hidden.length > 0 || !! detail;
	const [ opened, setOpened ] = useState( () => new Set() );
	const keyOf = ( row ) => ( typeof rowKey === 'function' ? rowKey( row ) : row[ rowKey ] );
	const toggleOpen = ( k ) => setOpened( ( s ) => {
		const n = new Set( s );
		return n.delete( k ) ? n : n.add( k );
	} );
	const can = ( row ) => ( typeof selectable === 'function' ? selectable( row ) : !! selectable );
	const pick = ( row, on ) => setPicked( ( m ) => {
		const n = new Map( m );
		if ( on ) {
			n.set( keyOf( row ), row );
		} else {
			n.delete( keyOf( row ) );
		}
		return n;
	} );
	const pageRows = items.filter( can );
	const pageAll = pageRows.length > 0 && pageRows.every( ( r ) => picked.has( keyOf( r ) ) );
	const pageSome = pageRows.some( ( r ) => picked.has( keyOf( r ) ) );
	const chosen = [ ...picked.values() ];
	const clear = () => setPicked( new Map() );

	const body = useRef( null );
	const [ cursor, setCursor ] = useState( 0 );
	const onKey = ( e, row ) => {
		if ( e.target !== e.currentTarget ) {
			return;
		}
		const list = [ ...body.current.querySelectorAll( 'tr[data-row]' ) ];
		const at = list.indexOf( e.currentTarget );
		const to = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: list.length - 1 }[ e.key ];
		if ( to !== undefined ) {
			e.preventDefault();
			list[ to ]?.focus();
		} else if ( e.key === 'Enter' && onRow ) {
			e.preventDefault();
			onRow( row );
		} else if ( e.key === ' ' && selectable && can( row ) ) {
			e.preventDefault();
			pick( row, ! picked.has( keyOf( row ) ) );
		} else if ( ( e.key === 'ArrowRight' || e.key === 'ArrowLeft' ) && canOpen && opened.has( keyOf( row ) ) === ( e.key === 'ArrowLeft' ) ) {
			e.preventDefault();
			toggleOpen( keyOf( row ) );
		}
	};
	const onClick = ( e, row ) => {
		if ( ! onRow || e.target.closest( 'a,button,input,label,select,textarea,summary' ) || String( window.getSelection() ) ) {
			return;
		}
		onRow( row );
	};

	if ( path && ! data && remote.error ) {
		return <ErrorState error={ remote.error } onRetry={ remote.reload } />;
	}
	if ( data && ! total && ! items.length ) {
		return <>{ path && remote.stale && <StaleNote state={ remote } /> }{ filtered ? <Empty noMatch onClear={ onClearFilters } /> : empty || <Empty /> }</>;
	}

	const span = visible.length + ( selectable ? 1 : 0 ) + ( canOpen ? 1 : 0 );
	const pages = Math.max( 1, Math.ceil( total / view.per ) );
	const page = Math.min( view.page, pages );
	return (
		<div className={ cx( 'al-table', dense && 'al-table--dense', stack && 'is-stacked', ( remote.previous || ( remote.refreshing && ! poll ) ) && path && 'is-refreshing' ) } ref={ box }>
			{ path && remote.stale && <StaleNote state={ remote } /> }
			{ selectable && bulk && picked.size > 0 && (
				<div className="al-bulk" role="region" aria-label={ __( 'Selected rows', 'alastor' ) }>
					<span role="status">{ sprintf( /* translators: %s: number of rows */ _n( '%s selected', '%s selected', picked.size, 'alastor' ), fmt.number( picked.size ) ) }</span>
					{ bulk( chosen, clear ) }
					<Button variant="quiet" size="sm" onClick={ clear }>{ __( 'Clear selection', 'alastor' ) }</Button>
				</div>
			) }
			{ sortable.length > 0 && total > 1 && (
				<div className="al-table__order">
					<Menu align="end" label={ __( 'Sort', 'alastor' ) } trigger={ view.sort && sortable.find( ( c ) => c.id === view.sort.by ) ? sprintf( /* translators: %s: name of a column */ __( 'Sorted by %s', 'alastor' ), sortable.find( ( c ) => c.id === view.sort.by ).label ) : __( 'Sort', 'alastor' ) } items={ sortable.map( ( c ) => {
						const on = view.sort?.by === c.id;
						return { label: c.label, icon: on ? ( view.sort.dir === 'asc' ? 'arrow-up' : 'arrow-down' ) : 'sort', onSelect: () => update( { page: 1, sort: { by: c.id, dir: on ? ( view.sort.dir === 'asc' ? 'desc' : 'asc' ) : c.firstDir || 'desc' } } ) };
					} ) } />
				</div>
			) }
			<div className="al-table__scroll">
				<table role={ role( 'table' ) } aria-busy={ loading || remote.refreshing || undefined } aria-rowcount={ total || undefined }>
					<caption className="al-sr">{ label }</caption>
					<thead role={ role( 'rowgroup' ) }>
						<tr role={ role( 'row' ) }>
							{ selectable && <th role={ role( 'columnheader' ) } className="al-table__check"><Checkbox hideLabel label={ __( 'Select all rows on this page', 'alastor' ) } checked={ pageAll } indeterminate={ pageSome } disabled={ ! pageRows.length } onChange={ ( on ) => setPicked( ( m ) => {
								const n = new Map( m );
								pageRows.forEach( ( r ) => ( on ? n.set( keyOf( r ), r ) : n.delete( keyOf( r ) ) ) );
								return n;
							} ) } /></th> }
							{ visible.map( ( c ) => {
								const on = view.sort?.by === c.id;
								const dir = on ? view.sort.dir : null;
								return (
									<th key={ c.id } role={ role( 'columnheader' ) } scope="col" className={ c.align === 'end' ? 'al-num' : undefined } style={ { width: c.width } } aria-sort={ on ? ( dir === 'asc' ? 'ascending' : 'descending' ) : undefined }>
										{ c.sortable ? (
											<button type="button" className={ cx( 'al-table__sort', on && 'is-on' ) } onClick={ () => update( { page: 1, sort: { by: c.id, dir: on ? ( dir === 'asc' ? 'desc' : 'asc' ) : c.firstDir || 'desc' } } ) }>
												{ c.label }<Icon name={ dir === 'asc' ? 'arrow-up' : 'arrow-down' } size={ 12 } />
											</button>
										) : c.hideLabel ? <span className="al-sr">{ c.label }</span> : c.label }
									</th>
								);
							} ) }
							{ canOpen && <th role={ role( 'columnheader' ) } className="al-table__more"><span className="al-sr">{ __( 'Details', 'alastor' ) }</span></th> }
						</tr>
					</thead>
					<tbody role={ role( 'rowgroup' ) } ref={ body }>
						{ loading && Array.from( { length: Math.min( skeletonRows, view.per ) }, ( _, r ) => (
							<tr key={ r } aria-hidden="true" className="al-table__loading" style={ { opacity: 1 - r * 0.1 } }>
								{ selectable && <td className="al-table__check"><span className="al-skel" style={ { width: 16, height: 16 } } /></td> }
								{ visible.map( ( c, i ) => (
									<td key={ c.id } className={ cx( c.align === 'end' && 'al-num', c === main && 'is-main' ) }>
										<span className="al-skel" style={ { width: c.skeleton || `${ SKEL[ ( r + i ) % 5 ] * 100 }%`, height: 14 } } />
										{ c.lines === 2 && <span className="al-skel" style={ { width: `${ SKEL[ ( r + i + 2 ) % 5 ] * 70 }%`, height: 12, marginTop: 6 } } /> }
									</td>
								) ) }
								{ canOpen && <td className="al-table__more" /> }
							</tr>
						) ) }
						{ ! loading && items.map( ( row, n ) => {
							const k = keyOf( row );
							const open = canOpen && opened.has( k );
							const name = rowLabel ? rowLabel( row ) : sprintf( /* translators: %d: number of the row */ __( 'Row %d', 'alastor' ), n + 1 );
							return (
								<Fragment key={ k }>
									<tr data-row role={ role( 'row' ) } className={ cx( onRow && 'is-link', picked.has( k ) && 'is-picked', open && 'is-open' ) } tabIndex={ n === Math.min( cursor, items.length - 1 ) ? 0 : -1 } aria-label={ onRow ? name : undefined } aria-selected={ selectable ? picked.has( k ) : undefined } onFocus={ () => setCursor( n ) } onKeyDown={ ( e ) => onKey( e, row ) } onClick={ ( e ) => onClick( e, row ) }>
										{ selectable && <td role={ role( 'cell' ) } className="al-table__check"><Checkbox hideLabel label={ named( __( 'Select', 'alastor' ), name ) } checked={ picked.has( k ) } disabled={ ! can( row ) } onChange={ ( on ) => pick( row, on ) } /></td> }
										{ visible.map( ( c ) => <td key={ c.id } role={ role( 'cell' ) } data-label={ stack && c !== main && c.align === 'end' && ! c.hideLabel ? c.label : undefined } className={ cx( c.align === 'end' && 'al-num', c.mono && 'al-mono', c.nowrap && 'al-nowrap', c === main && 'is-main' ) }>{ cell( c, row ) }</td> ) }
										{ canOpen && <td role={ role( 'cell' ) } className="al-table__more"><Button variant="quiet" size="sm" icon="chevron-down" aria-expanded={ open } aria-label={ named( __( 'Details', 'alastor' ), name ) } onClick={ () => toggleOpen( k ) } /></td> }
									</tr>
									{ open && (
										<tr role={ role( 'row' ) } className="al-table__detail">
											<td role={ role( 'cell' ) } colSpan={ span }><div className="al-table__inner">
												{ hidden.length > 0 && <dl>{ hidden.map( ( c ) => <div key={ c.id }><dt>{ c.label }</dt><dd>{ cell( c, row ) }</dd></div> ) }</dl> }
												{ detail?.( row ) }
											</div></td>
										</tr>
									) }
								</Fragment>
							);
						} ) }
					</tbody>
				</table>
			</div>
			{ loading && <span className="al-sr" role="status">{ __( 'Loading', 'alastor' ) }</span> }
			{ ! loading && ( total > Math.min( view.per, 10 ) || pages > 1 ) && (
				<div className="al-pager">
					<span className="al-dim" role="status">{ sprintf( /* translators: 1: first row, 2: last row, 3: total */ __( '%1$s to %2$s of %3$s', 'alastor' ), fmt.number( ( page - 1 ) * view.per + 1 ), fmt.number( Math.min( page * view.per, total ) ), fmt.number( total ) ) }</span>
					<span className="al-pager__controls">
						<Select size="sm" label={ __( 'Rows per page', 'alastor' ) } value={ view.per } options={ [ ...new Set( [ 10, 25, 50, 100, view.per ] ) ].sort( ( a, b ) => a - b ).map( ( v ) => ( { value: v, label: sprintf( /* translators: %d: rows */ __( '%d rows', 'alastor' ), v ) } ) ) } onChange={ ( per ) => update( { per, page: 1 } ) } />
						<Button size="sm" icon="chevron-left" label={ __( 'Previous page', 'alastor' ) } disabled={ page <= 1 } onClick={ () => update( { page: page - 1 } ) } />
						<span className="al-pager__at">{ fmt.number( page ) } / { fmt.number( pages ) }</span>
						<Button size="sm" icon="chevron-right" label={ __( 'Next page', 'alastor' ) } disabled={ page >= pages } onClick={ () => update( { page: page + 1 } ) } />
					</span>
				</div>
			) }
		</div>
	);
}
