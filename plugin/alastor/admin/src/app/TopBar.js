/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Button, Icon, Popover, Time, boot, fmt, invalidate, setStill, useAnchor, useApi, useEnding, useJob, usePace, useStill, isActive } from '../kit';
import { rove } from '../kit/layer';
import { setTheme, useDark, useTheme } from './theme';
import { allScreens } from './registry';

const isScan = ( job ) => /(^|[_.-])scan/.test( job.type );
const isCheck = ( job ) => job?.type === 'checkup.run'; // The check of the whole site lives on the overview.

/** What is running now, or when the last scan ended. It also keeps a job moving on screens that do not show it. */
function ScanState() {
	const { data } = useApi( '/jobs', { params: { limit: 20 }, poll: 60000 } );
	const jobs = data?.items || ( Array.isArray( data ) ? data : [] );
	const [ id, setId ] = useState( null );
	const running = ( jobs.find( ( j ) => isCheck( j ) && isActive( j ) ) || jobs.find( isActive ) )?.id;
	useEffect( () => {
		if ( running ) {
			setId( running );
		}
	}, [ running ] );
	useEffect( () => {
		const on = ( e ) => isActive( e.detail ) && setId( e.detail.id );
		window.addEventListener( 'alastor:job', on );
		return () => window.removeEventListener( 'alastor:job', on );
	}, [] );
	const run = useJob( id, { onFinish: () => invalidate( '/jobs', '/findings', '/overview' ) } );
	// Newer jobs of other kinds can push the last scan out of the list. The overview looks further back.
	const recent = jobs.find( ( j ) => isScan( j ) && j.finished_at && /^completed/.test( j.state ) );
	const older = useApi( data && ! recent ? '/overview' : null );
	const ratio = run.job?.total ? Math.min( 1, run.job.done / run.job.total ) : 0;
	const pace = usePace( ratio );
	const end = useEnding( run.job, run.open );
	const target = [ 'scan-centre', 'scans', 'scanner' ].find( ( s ) => allScreens().some( ( x ) => x.id === s ) );
	const props = isCheck( run.job ) && ( run.open || end ) ? { href: '#/overview' } : target ? { href: `#/${ target }` } : {};
	const Tag = props.href ? 'a' : 'span';
	if ( run.open || end ) {
		const pct = end ? '' : run.job.total ? fmt.percent( ratio ) : run.job.done ? fmt.number( run.job.done ) : '';
		return <Tag className={ `al-scanstate is-running${ end ? ` is-${ end }` : '' }` } { ...props }><span className="al-scanstate__line" aria-hidden="true"><i style={ { '--p': end === 'done' ? 1 : run.job.total ? ratio : 0.3, '--pace': `${ end ? 200 : pace }ms` } } /></span><span>{ run.job.label }</span><span className="al-dim">{ run.job.state === 'paused' ? __( 'Paused', 'alastor' ) : pct }</span></Tag>;
	}
	const last = [ run.job, recent, ...( older.data?.last_jobs || [] ).filter( isScan ).sort( ( a, b ) => b.finished_at - a.finished_at ) ].find( ( j ) => j && isScan( j ) && j.finished_at && /^completed/.test( j.state ) );
	if ( ! data || ( ! last && ! older.data ) ) {
		return null;
	}
	return <Tag className="al-scanstate" { ...props }><Icon name="scan" size={ 14 } /><span className="al-dim">{ last ? <>{ __( 'Last scan', 'alastor' ) } <Time value={ last.finished_at } /></> : __( 'Not scanned yet', 'alastor' ) }</span></Tag>;
}

function ThemeSwitch() {
	const theme = useTheme();
	const dark = useDark();
	const still = useStill();
	const pop = useAnchor();
	const box = useRef( null );
	const options = [
		{ id: 'light', icon: 'sun', label: __( 'Light', 'alastor' ) },
		{ id: 'dark', icon: 'moon', label: __( 'Dark', 'alastor' ) },
		{ id: 'system', icon: 'system', label: __( 'Same as this device', 'alastor' ) },
	];
	const now = options.find( ( o ) => o.id === theme );
	const turn = dark ? __( 'Light mode', 'alastor' ) : __( 'Dark mode', 'alastor' ); // Names what a click does.
	useEffect( () => {
		if ( pop.open ) {
			requestAnimationFrame( () => box.current?.querySelector( '[aria-checked="true"]' )?.focus( { preventScroll: true } ) );
		}
	}, [ pop.open ] );
	return (
		<div className="al-top__theme">
			<Button className="al-top__mode" icon={ dark ? 'sun' : 'moon' } onClick={ () => setTheme( dark ? 'light' : 'dark' ) }>{ turn }</Button>
			<Button { ...pop.trigger } variant="quiet" icon="chevron-down" label={ sprintf( /* translators: %s: Light, Dark or Same as this device */ __( 'Theme: %s', 'alastor' ), now.label ) } />
			{ pop.open && (
				<Popover anchor={ pop.anchor } onClose={ pop.close } align="end" role="menu" label={ __( 'Theme', 'alastor' ) } className="al-menu">
					<div ref={ box } role="presentation" onKeyDown={ ( e ) => ( e.key === 'Tab' ? pop.close( true ) : rove( e, box.current ) ) }>
						{ options.map( ( o ) => <Button key={ o.id } variant="menu" role="menuitemradio" aria-checked={ o.id === theme } data-item tabIndex={ -1 } icon={ o.icon } iconEnd={ o.id === theme ? 'check' : undefined } onClick={ () => {
							setTheme( o.id );
							pop.close( true );
						} }>{ o.label }</Button> ) }
						<hr />
						<Button variant="menu" role="menuitemcheckbox" aria-checked={ still } data-item tabIndex={ -1 } icon="eye" iconEnd={ still ? 'check' : undefined } onClick={ () => setStill( ! still ) }>{ __( 'Keep the eye still', 'alastor' ) }</Button>
					</div>
				</Popover>
			) }
		</div>
	);
}

const mac = /Mac|iPhone|iPad/.test( window.navigator.platform || window.navigator.userAgent );

export function TopBar( { onMenu, menuOpen, onSearch } ) {
	const site = boot.site?.name || window.location.hostname;
	const url = boot.site?.url || window.location.origin;
	return (
		<div className="al-top">
			<Button className="al-top__menu" variant="quiet" icon="menu" label={ __( 'Menu', 'alastor' ) } aria-expanded={ menuOpen } aria-haspopup="dialog" onClick={ onMenu } />
			<a className="al-top__site" href={ url } target="_blank" rel="noopener noreferrer" title={ url }><span>{ site }</span><Icon name="external" size={ 12 } label={ __( 'opens the site in a new tab', 'alastor' ) } /></a>
			<ScanState />
			<button type="button" className="al-top__search" onClick={ onSearch } aria-haspopup="dialog" aria-keyshortcuts="Control+K Meta+K">
				<Icon name="search" size={ 14 } /><span>{ __( 'Go to or search', 'alastor' ) }</span><kbd aria-hidden="true">{ mac ? '\u2318K' : 'Ctrl K' }</kbd>
			</button>
			<ThemeSwitch />
		</div>
	);
}
