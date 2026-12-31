/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Cell, Code, Copy, DataTable, Dialog, Empty, ErrorState, Field, Filter, Input, KeyValue, Notice, Search, Severity, Tag, Time, Toolbar, api, fmt, go, useAction, useApi, useNow, useRoute } from '../../kit';
import { LEVELS, Level, SiteActions, host, levelLabel, refresh } from './common';
import { RightsList } from './member';

/** Makes a one-time code, shows it once and says when the site has arrived. */
export function ConnectSite( { rights, reach } ) {
	const [ open, setOpen ] = useState( false );
	const [ label, setLabel ] = useState( '' );
	const [ asks, setAsks ] = useState( null );
	const [ made, setMade ] = useState( null );
	const asking = asks || [ 'checks', 'settings', 'files', ...( reach ? [ 'reach' ] : [] ) ];
	const make = useAction( () => api.post( '/fleet/hub/code', { label, asks: asking } ) );
	const state = useApi( open && made ? `/fleet/hub/code/${ made.uid }` : '', { poll: 4000, cache: false } );
	const used = state.data?.state === 'used';
	useNow( 10000, !! made && ! used );
	const over = made && ! used && ( state.data?.state === 'expired' || made.until * 1000 < Date.now() );
	useEffect( () => {
		if ( used ) {
			refresh();
		}
	}, [ used ] );
	const close = () => {
		setOpen( false );
		setMade( null );
		setLabel( '' );
		make.reset();
	};
	const create = async () => {
		try {
			setMade( await make.run() );
		} catch {} // Shown in the dialog.
	};
	return (
		<>
			<Button variant="primary" icon="plus" onClick={ () => setOpen( true ) }>{ __( 'Connect a site', 'alastor' ) }</Button>
			<Dialog
				open={ open } onClose={ close } size="lg" title={ __( 'Connect a site', 'alastor' ) } onSubmit={ made ? undefined : create }
				footer={ made ? (
					<>
						{ used && <Button variant="primary" onClick={ () => {
							const id = state.data.site;
							close();
							go( `/fleet/site/${ id }` );
						} }>{ __( 'Open this site', 'alastor' ) }</Button> }
						{ over && <Button variant="primary" busy={ make.busy } onClick={ create }>{ __( 'Make a new code', 'alastor' ) }</Button> }
						<Button onClick={ close }>{ __( 'Close', 'alastor' ) }</Button>
					</>
				) : (
					<>
						<Button onClick={ close }>{ __( 'Cancel', 'alastor' ) }</Button>
						<Button type="submit" variant="primary" busy={ make.busy }>{ __( 'Make a code', 'alastor' ) }</Button>
					</>
				) }
			>
				{ ! made && (
					<div className="al-stack al-stack--loose">
						<Field label={ __( 'Label', 'alastor' ) } optional help={ __( 'For example the name of the client. Only you see it, and you can filter by it.', 'alastor' ) }><Input value={ label } onChange={ setLabel } maxLength={ 100 } data-autofocus /></Field>
						<Field group label={ __( 'What you ask for', 'alastor' ) } help={ __( 'The owner of the site sees this list, decides and can give less.', 'alastor' ) }><RightsList rights={ rights } value={ asking } onChange={ setAsks } /></Field>
						{ ! reach && asking.includes( 'reach' ) && <p className="al-dim">{ __( 'The hub looks at no site yet. Switch that on under "This site".', 'alastor' ) }</p> }
						{ make.error && <ErrorState compact error={ make.error } /> }
					</div>
				) }
				{ made && (
					<div className="al-stack al-stack--loose">
						{ used && <Notice tone="ok" live title={ sprintf( /* translators: %s: name of a site. */ __( '%s is connected', 'alastor' ), state.data.name ) }>{ __( 'The code is used up.', 'alastor' ) }</Notice> }
						{ over && <Notice tone="warning" live title={ __( 'This code has expired', 'alastor' ) }>{ __( 'Nobody used it. Make a new one.', 'alastor' ) }</Notice> }
						{ ! used && ! over && (
							<>
								<ol className="al-fleet-steps">
									<li>{ __( 'Install ALASTOR on the other site and open "Many sites" there.', 'alastor' ) }</li>
									<li>{ __( 'Choose "Connect this site to a hub" and paste this code.', 'alastor' ) }</li>
									<li>{ __( 'Compare the key, choose the rights and connect. This window notices it.', 'alastor' ) }</li>
								</ol>
								<div className="al-stack al-stack--tight">
									<Code block wrap label={ __( 'Connection code', 'alastor' ) }>{ made.code }</Code>
									<div className="al-row"><Copy value={ made.code }>{ __( 'Copy the code', 'alastor' ) }</Copy></div>
								</div>
								<KeyValue items={ [
									{ label: __( 'Valid until', 'alastor' ), value: sprintf( /* translators: %s: time of day. */ __( '%s, for one site', 'alastor' ), fmt.time( made.until ) ) },
									{ label: __( 'Key of this hub', 'alastor' ), value: <Code>{ made.key }</Code> },
								] } />
								<p className="al-dim">{ __( 'Send the code in a way that others cannot read. Whoever has it can connect another site in place of the right one. It opens nothing on this hub.', 'alastor' ) }</p>
								{ made.local && <Notice tone="info" title={ __( 'This hub runs on your own computer', 'alastor' ) }>{ __( 'Only sites on the same computer can reach it.', 'alastor' ) }</Notice> }
							</>
						) }
					</div>
				) }
			</Dialog>
		</>
	);
}

export function Counts( { open } ) {
	if ( ! open ) {
		return <span className="al-dim">{ __( 'Not known', 'alastor' ) }</span>;
	}
	const some = [ 'critical', 'high', 'medium' ].filter( ( l ) => open[ l ] );
	return some.length
		? <span className="al-fleet-counts">{ some.map( ( l ) => <Severity key={ l } level={ l } count={ open[ l ] } /> ) }</span>
		: <span className="al-dim">{ open.low || open.info ? __( 'Only low', 'alastor' ) : __( 'None open', 'alastor' ) }</span>;
}

export function Holes( { holes } ) {
	if ( ! holes ) {
		return <span className="al-dim">{ __( 'Not checked', 'alastor' ) }</span>;
	}
	const all = holes.urgent + holes.other;
	if ( ! all ) {
		return <span className="al-dim">{ __( 'None known', 'alastor' ) }</span>;
	}
	return (
		<span className="al-fleet-counts">
			<Tag plain tone={ holes.urgent ? 'high' : 'medium' } shape={ holes.urgent ? 'high' : 'medium' }>{ sprintf( /* translators: %s: number of known holes. */ _n( '%s hole', '%s holes', all, 'alastor' ), fmt.number( all ) ) }</Tag>
			{ !! holes.exploited && <span>{ sprintf( /* translators: %s: number. */ __( '%s attacked now', 'alastor' ), fmt.number( holes.exploited ) ) }</span> }
		</span>
	);
}

export const Backup = ( { at } ) => ( at === null && <span className="al-dim">{ __( 'Not known', 'alastor' ) }</span> ) || ( at === 0 && <span className="al-dim">{ __( 'None by ALASTOR', 'alastor' ) }</span> ) || <Time value={ at } />;

export const Reasons = ( { posture, empty } ) => ( posture.reasons.length ? (
	<ul className="al-fleet-reasons">{ posture.reasons.map( ( r ) => <li key={ r.id }><Level value={ r.level } /><span>{ r.text }</span></li> ) }</ul>
) : <p className="al-dim">{ empty || __( 'The checks that ran give no reason to act.', 'alastor' ) }</p> );

/** All sites. The order "needs attention first" is the one at the start. */
export function Sites( { rights, reach } ) {
	const { query } = useRoute();
	const [ known, setKnown ] = useState( null );
	const level = [].concat( query.level || [] );
	const set = ( change ) => go( change, { replace: true } );
	const filtered = !! ( query.search || level.length || query.label );
	return (
		<div>
			{ known?.reach?.late && <Notice tone="warning" title={ __( 'The hub has stopped looking whether the sites answer', 'alastor' ) }>{ __( 'The last look was', 'alastor' ) } <Time value={ known.reach.last } />. { __( 'WordPress runs scheduled tasks only when somebody visits this hub. Let the server call wp-cron.php every 5 minutes.', 'alastor' ) }</Notice> }
			{ known?.reach?.none && ! known.reach.late && <Notice tone="warning" title={ __( 'No connected site answers', 'alastor' ) }>{ __( 'Either this hub has no connection to the internet, or the sites share a server that is down.', 'alastor' ) }</Notice> }
			<Toolbar>
				<Search value={ query.search } onChange={ ( search ) => set( { search } ) } placeholder={ __( 'Search name, address or label', 'alastor' ) } />
				<Filter label={ __( 'State', 'alastor' ) } multiple value={ level } onChange={ ( v ) => set( { level: v } ) } options={ LEVELS.map( ( v ) => ( { value: v, label: levelLabel( v ), count: known?.counts?.[ v ] } ) ) } />
				{ !! known?.labels?.length && <Filter label={ __( 'Label', 'alastor' ) } value={ query.label || '' } onChange={ ( v ) => set( { label: v } ) } options={ known.labels.map( ( l ) => ( { value: l.value, label: l.value, count: l.count } ) ) } /> }
			</Toolbar>
			<DataTable
				label={ __( 'Connected sites', 'alastor' ) } path="/fleet/hub/sites" params={ { search: query.search, level, label: query.label } } syncUrl poll={ 60000 } onData={ setKnown }
				sort={ { by: 'posture', dir: 'desc' } } filtered={ filtered } onClearFilters={ () => set( { search: '', level: '', label: '' } ) }
				rowLabel={ ( r ) => r.name } onRow={ ( r ) => go( `/fleet/site/${ r.id }` ) }
				selectable bulk={ ( rows, clear ) => <SiteActions ids={ rows.map( ( r ) => r.id ) } onDone={ clear } /> }
				detail={ ( r ) => <Reasons posture={ r.posture } /> }
				empty={ <Empty art="sites" title={ __( 'No site is connected yet', 'alastor' ) } action={ <ConnectSite rights={ rights } reach={ reach } /> }>{ __( 'Make a code here and enter it on the site that you want to look after. The site then reports here by itself.', 'alastor' ) }</Empty> }
				columns={ [
					{ id: 'name', label: __( 'Site', 'alastor' ), sortable: true, firstDir: 'asc', lines: 2, width: 230, render: ( r ) => <Cell title={ r.name } detail={ [ host( r.url ), r.label ].filter( Boolean ).join( ' \u00b7 ' ) } /> },
					{ id: 'posture', label: __( 'State', 'alastor' ), sortable: true, lines: 2, render: ( r ) => (
						<div className="al-fleet-state">
							<Level value={ r.posture.level } />
							{ r.posture.reasons[ 0 ] && <span className="al-dim">{ r.posture.reasons[ 0 ].text }{ r.posture.reasons.length > 1 && ` ${ sprintf( /* translators: %d: number of further reasons. */ __( '(and %d more)', 'alastor' ), r.posture.reasons.length - 1 ) }` }</span> }
						</div>
					) },
					{ id: 'open', label: __( 'Open findings', 'alastor' ), sortable: true, width: 126, priority: 2, render: ( r ) => <Counts open={ r.open } /> },
					{ id: 'holes', label: __( 'Known holes', 'alastor' ), sortable: true, width: 108, priority: 3, render: ( r ) => <Holes holes={ r.holes } /> },
					{ id: 'scan', label: __( 'Scan and backup', 'alastor' ), sortable: true, width: 158, priority: 3, render: ( r ) => <div>{ __( 'Scan:', 'alastor' ) } { r.checks.scan ? <Time value={ r.checks.scan } /> : <span className="al-dim">{ __( 'Never', 'alastor' ) }</span> }<br />{ __( 'Backup:', 'alastor' ) } <Backup at={ r.backup } /></div> },
					{ id: 'versions', label: __( 'Versions', 'alastor' ), width: 132, priority: 4, render: ( r ) => ( r.versions.wordpress ? <span className="al-dim">{ sprintf( /* translators: 1: WordPress version, 2: PHP version. */ __( 'WordPress %1$s, PHP %2$s', 'alastor' ), r.versions.wordpress, r.versions.php ) }{ !! r.updates && <><br />{ sprintf( /* translators: %s: number of updates. */ _n( '%s update waits', '%s updates wait', r.updates, 'alastor' ), fmt.number( r.updates ) ) }</> }</span> : '' ) },
					{ id: 'contact_at', label: __( 'Last contact', 'alastor' ), sortable: true, width: 104, priority: 4, render: ( r ) => <Time value={ r.contact_at } /> },
				] }
			/>
		</div>
	);
}
