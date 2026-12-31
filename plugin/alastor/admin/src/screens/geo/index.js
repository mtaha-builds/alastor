/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, _n, sprintf } from '@wordpress/i18n';
import { useMemo, useState } from '@wordpress/element';
import {
	Ask, BarChart, Button, Cell, ConfirmAction, DataTable, Empty, Facts, Field, Filter, Input, JobProgress, KeyValue, Link, Load, Notice,
	Page, Search, Section, Select, SettingsForm, Status, Tabs, Time, Toolbar, api, boot, fmt, go, invalidate, toast, useAction, useApi, useJob, useRoute,
} from '../../kit';
import './style.scss';

/* Country names come from the browser, in the language of the page. */
let names;
const country = ( code ) => {
	if ( ! code ) {
		return __( 'Unknown', 'alastor' );
	}
	try {
		names = names || new Intl.DisplayNames( [ ( boot.site?.locale || 'en' ).replace( '_', '-' ), 'en' ], { type: 'region' } );
		return names.of( code ) || code;
	} catch {
		return code;
	}
};

const Credit = () => <a href="https://db-ip.com" target="_blank" rel="noreferrer">IP Geolocation by DB-IP</a>;

const AREAS = () => ( { login: __( 'Sign-in', 'alastor' ), site: __( 'Whole site', 'alastor' ), paths: __( 'Chosen paths', 'alastor' ) } );
const ACTIONS = () => ( {
	blocked: { mark: 'blocked', text: __( 'Blocked', 'alastor' ) },
	challenged: { mark: 'attention', text: __( 'Asked for a code', 'alastor' ) },
	would_block: { mark: 'monitor', text: __( 'Would be blocked', 'alastor' ) },
	would_challenge: { mark: 'monitor', text: __( 'Would be asked for a code', 'alastor' ) },
} );
const sourceName = ( id, name ) => name || ( { country: __( 'Country rule', 'alastor' ), network: __( 'Network rule', 'alastor' ), spamhaus: 'Spamhaus DROP', cins: 'CINS Army', tor: __( 'Tor exit addresses', 'alastor' ), abuseipdb: 'AbuseIPDB' }[ id ] || id );

const refresh = () => invalidate( '/geo', '/settings/geo', '/threatlists', '/overview' );

function CountryPicker( { value, onChange, codes, label } ) {
	const chosen = value || [];
	const options = useMemo( () => codes.map( ( c ) => ( { value: c, label: country( c ) } ) ).sort( ( a, b ) => a.label.localeCompare( b.label ) ), [ codes ] );
	return (
		<div>
			{ chosen.length > 0 && (
				<ul className="al-geo-chosen">
					{ chosen.map( ( c ) => (
						<li key={ c }>
							{ country( c ) }
							<Button variant="quiet" size="sm" icon="close" label={ sprintf( /* translators: %s: country. */ __( 'Remove %s', 'alastor' ), country( c ) ) } onClick={ () => onChange( chosen.filter( ( x ) => x !== c ) ) } />
						</li>
					) ) }
				</ul>
			) }
			<Field label={ label }><Select value="" placeholder={ __( 'Add a country', 'alastor' ) } options={ options.filter( ( o ) => ! chosen.includes( o.value ) ) } onChange={ ( c ) => c && onChange( [ ...chosen, c ] ) } /></Field>
		</div>
	);
}

function Rule( { area, value, onChange, codes } ) {
	const v = value || { policy: 'none', countries: [] };
	const set = ( part ) => onChange( { ...v, ...part } );
	const on = v.policy !== 'none';
	return (
		<div className="al-stack al-geo-rule">
			<Field label={ AREAS()[ area ] } hideLabel><Select value={ v.policy } onChange={ ( policy ) => set( { policy } ) } options={ [
				{ value: 'none', label: __( 'No country rule', 'alastor' ) },
				{ value: 'block', label: __( 'Stop these countries', 'alastor' ) },
				{ value: 'only', label: __( 'Allow only these countries', 'alastor' ) },
			] } /></Field>
			{ on && <CountryPicker label={ v.policy === 'only' ? __( 'Allowed countries', 'alastor' ) : __( 'Stopped countries', 'alastor' ) } codes={ codes } value={ v.countries } onChange={ ( countries ) => set( { countries } ) } /> }
			{ on && area === 'login' && (
				<Field label={ v.policy === 'only' ? __( 'What happens to all others', 'alastor' ) : __( 'What happens', 'alastor' ) }><Select value={ v.action } onChange={ ( action ) => set( { action } ) } options={ [
					{ value: 'block', label: __( 'Refuse the sign-in', 'alastor' ) },
					{ value: 'challenge', label: __( 'Ask for a code sent by email', 'alastor' ) },
				] } /></Field>
			) }
		</div>
	);
}

function Mode( { d, job } ) {
	const [ asking, setAsking ] = useState( false );
	const change = useAction( ( mode ) => api.post( '/geo/mode', { mode } ) );
	const to = ( mode ) => change.run( mode ).then( () => {
		setAsking( false );
		refresh();
		job.reload();
	}, toast.error );
	const { mode } = d.settings;
	return (
		<Section
			title={ __( 'Protection', 'alastor' ) }
			actions={ <>
				{ mode === 'off' && <Button variant="primary" onClick={ () => setAsking( true ) }>{ __( 'Start watching', 'alastor' ) }</Button> }
				{ mode === 'monitor' && <ConfirmAction path="/geo/enforce" variant="primary" label={ __( 'Start blocking', 'alastor' ) } title={ __( 'Enforce the country rules?', 'alastor' ) } onDone={ refresh } /> }
				{ mode === 'block' && <Button busy={ change.busy } onClick={ () => to( 'monitor' ) }>{ __( 'Only watch', 'alastor' ) }</Button> }
				{ mode !== 'off' && <Button busy={ change.busy } onClick={ () => to( 'off' ) }>{ __( 'Switch off', 'alastor' ) }</Button> }
			</> }
		>
			<Status value={ { off: 'off', monitor: 'monitor', block: 'on' }[ mode ] }>{ {
				off: __( 'Off. Nothing is looked up or downloaded.', 'alastor' ),
				monitor: __( 'Watching. Matches are recorded, nobody is stopped.', 'alastor' ),
				block: __( 'Blocking. Your rules are enforced.', 'alastor' ),
			}[ mode ] }</Status>
			<Ask open={ asking } title={ __( 'Start watching?', 'alastor' ) } confirmLabel={ __( 'Download and watch', 'alastor' ) } onConfirm={ () => to( 'monitor' ) } onClose={ () => setAsking( false ) }>
				<p>{ __( 'This site then downloads a list of countries and address ranges from download.db-ip.com, about 5 MB once a month. DB-IP sees the address of your server. Nothing about your visitors is sent; every lookup happens on this server.', 'alastor' ) }</p>
				<p>{ __( 'Nobody is blocked until you choose "Start blocking". Blocked visitors then see a link to DB-IP on the page, because the licence of the data requires it.', 'alastor' ) }</p>
			</Ask>
		</Section>
	);
}

function DataState( { data, mode, job } ) {
	return (
		<Section title={ __( 'Country data', 'alastor' ) } actions={ mode !== 'off' && <Button icon="refresh" busy={ job.busy === 'start' } disabled={ job.open } onClick={ () => job.start() }>{ __( 'Update now', 'alastor' ) }</Button> }>
			<JobProgress run={ job } hideFinished />
			{ data.error && <Notice tone="warning" title={ __( 'The last update failed', 'alastor' ) }><p>{ data.error } { data.ready && __( 'The earlier data is still in use.', 'alastor' ) }</p></Notice> }
			{ data.stale && <Notice tone="warning" title={ __( 'The data is out of date', 'alastor' ) }><p>{ __( 'It is more than two months old. Update it so that rules hit the right countries.', 'alastor' ) }</p></Notice> }
			<KeyValue items={ [
				{ label: __( 'Source', 'alastor' ), value: <><Link to={ data.page }>{ data.source }</Link>, <Link to={ data.licence_url }>{ data.licence }</Link></> },
				{ label: __( 'Edition', 'alastor' ), value: data.ready ? data.month : __( 'Not downloaded', 'alastor' ) },
				...( data.ready ? [
					{ label: __( 'Downloaded', 'alastor' ), value: <Time value={ data.built_at } exact /> },
					{ label: __( 'Address ranges', 'alastor' ), value: sprintf( /* translators: 1, 2: numbers. */ __( '%1$s IPv4, %2$s IPv6', 'alastor' ), fmt.number( data.ranges4 ), fmt.number( data.ranges6 ) ) },
				] : [] ),
				{ label: __( 'Accuracy', 'alastor' ), value: __( 'Not exact. DB-IP says this free edition has reduced coverage and accuracy. Mobile networks and VPNs are often assigned to the wrong country. An address with no known country is never blocked.', 'alastor' ) },
			] } />
			<p className="al-dim al-geo-credit"><Credit /></p>
		</Section>
	);
}

function Warnings( { d } ) {
	return (
		<>
			{ d.disabled && <Notice tone="warning" title={ __( 'Nothing is blocked at the moment', 'alastor' ) }><p>{ __( 'ALASTOR_DISABLE or ALASTOR_FIREWALL_DISABLE is set in wp-config.php.', 'alastor' ) }</p></Notice> }
			{ d.proxy && <Notice tone="danger" title={ __( 'ALASTOR cannot see the real address of visitors', 'alastor' ) } actions={ <Button size="sm" href="/settings">{ __( 'Open settings', 'alastor' ) }</Button> }><p>{ sprintf( /* translators: %s: HTTP header. */ __( 'Requests carry the header %s, so there is a proxy in front of the site. Enter it as a trusted proxy. Until then, blocking cannot be started here.', 'alastor' ), d.proxy ) }</p></Notice> }
		</>
	);
}

function Countries() {
	const state = useApi( '/geo' );
	const job = useJob( { type: 'geo_update' }, { startPath: '/geo/update', onFinish: refresh } );
	return (
		<Load state={ state }>
			{ ( d ) => {
				const rule = ( area ) => ( { value, onChange } ) => <Rule area={ area } value={ value } onChange={ onChange } codes={ d.countries } />;
				return (
					<>
						<Warnings d={ d } />
						<Mode d={ d } job={ job } />
						<Section title={ __( 'Rules', 'alastor' ) } description={ d.settings.mode === 'block' ? __( 'Changes apply at once. A rule that would stop you is refused.', 'alastor' ) : __( 'You can prepare rules before you switch anything on.', 'alastor' ) }>
							<SettingsForm module="geo" onSaved={ refresh } fields={ [
								{ id: 'login', group: AREAS().login, groupHelp: __( 'The login page, XML-RPC and application passwords. The safest place for a country rule.', 'alastor' ), type: 'custom', label: __( 'Who may sign in', 'alastor' ), render: rule( 'login' ) },
								{ id: 'site', group: AREAS().site, groupHelp: __( 'Every page, feed and API. Visits that say they are a search engine are let through; that claim can be false. Pages served by a page cache do not reach ALASTOR and are not blocked.', 'alastor' ), type: 'custom', label: __( 'Who may open the site', 'alastor' ), render: rule( 'site' ) },
								{ id: 'paths', group: AREAS().paths, groupHelp: __( 'Only addresses you enter, for example a shop that delivers to some countries.', 'alastor' ), type: 'custom', label: __( 'Who may open these paths', 'alastor' ), render: ( { value, onChange } ) => (
									<div className="al-stack">
										<Rule area="paths" value={ value } onChange={ onChange } codes={ d.countries } />
										{ value?.policy !== 'none' && <Paths value={ value.paths || [] } onChange={ ( paths ) => onChange( { ...value, paths } ) } /> }
									</div>
								) },
								{ id: 'allow', group: __( 'Always allowed', 'alastor' ), groupHelp: __( 'These addresses are never stopped by a country rule or an address list. The allowlist of the firewall counts here too.', 'alastor' ), type: 'list', label: __( 'Addresses or ranges', 'alastor' ), placeholder: '203.0.113.7', mono: true, max: 200 },
								{ id: 'keep_days', group: __( 'Log', 'alastor' ), type: 'number', label: __( 'Keep entries for', 'alastor' ), unit: __( 'days', 'alastor' ), min: 1, max: 90, validate: ( v ) => ( v >= 1 && v <= 90 ? '' : __( 'Enter 1 to 90.', 'alastor' ) ) },
							] } />
						</Section>
						<DataState data={ d.data } mode={ d.settings.mode } job={ job } />
					</>
				);
			} }
		</Load>
	);
}

/* One path per line, kept as text while the user types. */
function Paths( { value, onChange } ) {
	const [ text, setText ] = useState( '' );
	const add = () => {
		const path = text.trim();
		if ( path ) {
			onChange( [ ...value.filter( ( p ) => p !== path ), path ] );
			setText( '' );
		}
	};
	return (
		<div>
			{ value.length > 0 && (
				<ul className="al-geo-chosen">
					{ value.map( ( p ) => <li key={ p }><span className="al-mono">{ p }</span><Button variant="quiet" size="sm" icon="close" label={ sprintf( /* translators: %s: path. */ __( 'Remove %s', 'alastor' ), p ) } onClick={ () => onChange( value.filter( ( x ) => x !== p ) ) } /></li> ) }
				</ul>
			) }
			<Field label={ __( 'Add a path', 'alastor' ) } help={ __( '/shop covers the page and everything below it. * stands for any text.', 'alastor' ) }>
				<Input mono value={ text } onChange={ setText } placeholder="/shop" onKeyDown={ ( e ) => {
					if ( e.key === 'Enter' ) {
						e.preventDefault();
						add();
					}
				} } />
			</Field>
			<Button size="sm" icon="plus" disabled={ ! text.trim() } onClick={ add }>{ __( 'Add path', 'alastor' ) }</Button>
		</div>
	);
}

const CONDITIONS = () => ( {
	missing: { mark: 'unknown', text: __( 'Not downloaded yet', 'alastor' ) },
	ready: { mark: 'ok', text: __( 'Current', 'alastor' ) },
	stale: { mark: 'outdated', text: __( 'Late, still in use', 'alastor' ) },
	expired: { mark: 'problem', text: __( 'Too old, not used', 'alastor' ) },
} );

function List( { l, hasKey, onChange } ) {
	const [ asking, setAsking ] = useState( false );
	const save = useAction( ( body ) => api.post( `/threatlists/${ l.id }`, body ) );
	const send = ( body ) => save.run( body ).then( ( d ) => {
		setAsking( false );
		onChange( d );
	}, toast.error );
	const c = CONDITIONS()[ l.condition ];
	const hits = l.totals ? Object.values( l.totals ).reduce( ( n, t ) => n + t.hits, 0 ) : 0;
	const locked = l.needs_key && ! hasKey;
	return (
		<li className="al-geo-list">
			<div>
				<h3>{ l.label }</h3>
				<p>{ l.about }</p>
				<p className="al-dim">{ __( 'Terms:', 'alastor' ) } { l.terms } <Link to={ l.terms_url }>{ __( 'Read them', 'alastor' ) }</Link></p>
				{ l.state !== 'off' && (
					<>
						<p><Status value={ c.mark }>{ c.text }</Status>{ l.fetched_at && <> · { sprintf( /* translators: %s: number. */ _n( '%s address range', '%s address ranges', l.ranges, 'alastor' ), fmt.number( l.ranges ) ) } · <Time value={ l.fetched_at } prefix={ __( 'downloaded', 'alastor' ) } /></> }</p>
						{ l.error && <Notice tone="warning" title={ __( 'The last download failed', 'alastor' ) }><p>{ l.error }</p></Notice> }
						<p className="al-dim"><a href={ l.page } target="_blank" rel="noreferrer">{ l.credit }</a></p>
						<p><Link to={ `/geo/log?source[]=${ l.id }` }>{ sprintf( /* translators: %s: number. */ _n( '%s request matched in 7 days', '%s requests matched in 7 days', hits, 'alastor' ), fmt.number( hits ) ) }</Link></p>
					</>
				) }
			</div>
			<div className="al-geo-controls">
				<Status value={ { off: 'off', monitor: 'monitor', block: 'on' }[ l.state ] }>{ { off: __( 'Off', 'alastor' ), monitor: __( 'Watching', 'alastor' ), block: __( 'Blocking', 'alastor' ) }[ l.state ] }</Status>
				<Field label={ __( 'If an address is on it', 'alastor' ) } help={ l.state === 'block' ? __( 'A change goes back to watching.', 'alastor' ) : undefined }><Select value={ l.action } disabled={ save.busy } onChange={ ( action ) => send( { action } ) } options={ [
					{ value: 'login_challenge', label: __( 'Code at sign-in', 'alastor' ) },
					{ value: 'login_block', label: __( 'No sign-in', 'alastor' ) },
					{ value: 'site_block', label: __( 'No access to the site', 'alastor' ) },
				] } /></Field>
				{ l.state === 'off' && <Button busy={ save.busy } disabled={ locked } onClick={ () => setAsking( true ) }>{ __( 'Start watching', 'alastor' ) }</Button> }
				{ locked && l.state === 'off' && <p className="al-dim">{ __( 'Save your key below first.', 'alastor' ) }</p> }
				{ l.state === 'monitor' && <ConfirmAction path={ `/threatlists/${ l.id }/enforce` } label={ __( 'Start blocking', 'alastor' ) } title={ sprintf( /* translators: %s: name of a list. */ __( 'Block addresses on %s?', 'alastor' ), l.label ) } onDone={ refresh } /> }
				{ l.state === 'block' && <Button busy={ save.busy } onClick={ () => send( { state: 'monitor' } ) }>{ __( 'Only watch', 'alastor' ) }</Button> }
				{ l.state !== 'off' && <Button variant="quiet" busy={ save.busy } onClick={ () => send( { state: 'off' } ) }>{ __( 'Switch off and delete', 'alastor' ) }</Button> }
			</div>
			<Ask open={ asking } title={ sprintf( /* translators: %s: name of a list. */ __( 'Use %s?', 'alastor' ), l.label ) } confirmLabel={ __( 'Download and watch', 'alastor' ) } onConfirm={ () => send( { state: 'monitor' } ) } onClose={ () => setAsking( false ) }>
				<p>{ sprintf( /* translators: 1: host name, 2: number of hours. */ __( 'This site then downloads the list from %1$s every %2$d hours. The service sees the address of your server. Nothing about your visitors is sent.', 'alastor' ), l.host, l.every / 3600 ) }</p>
				<p>{ __( 'Nobody is blocked until you choose "Start blocking".', 'alastor' ) }</p>
			</Ask>
		</li>
	);
}

function Lists() {
	const state = useApi( '/threatlists' );
	const geo = useApi( '/geo' );
	const job = useJob( { type: 'threatlists_update' }, { startPath: '/threatlists/update', onFinish: refresh } );
	const changed = ( d ) => {
		state.setData( d );
		invalidate( '/overview' );
		job.reload();
	};
	return (
		<Load state={ state }>
			{ ( d ) => (
				<>
					{ geo.data && <Warnings d={ geo.data } /> }
					<Section
						title={ __( 'Lists', 'alastor' ) }
						description={ sprintf( /* translators: %d: number of days. */ __( 'All lists are off until you choose. ALASTOR contains none of them; your site downloads its own copy. Every list can contain an innocent address. A copy older than %d days is no longer used.', 'alastor' ), d.expires_days ) }
						actions={ d.items.some( ( l ) => l.state !== 'off' ) && <Button icon="refresh" busy={ job.busy === 'start' } disabled={ job.open } onClick={ () => job.start() }>{ __( 'Update now', 'alastor' ) }</Button> }
					>
						<JobProgress run={ job } hideFinished />
						<ul className="al-geo-lists">{ d.items.map( ( l ) => <List key={ l.id } l={ l } hasKey={ d.key?.set } onChange={ changed } /> ) }</ul>
					</Section>
					<Section title={ __( 'AbuseIPDB key', 'alastor' ) } description={ <>{ __( 'You need your own account. The key is stored encrypted and is sent only to api.abuseipdb.com. ALASTOR does not report addresses to the service.', 'alastor' ) } <Link to="https://www.abuseipdb.com/account/api">{ __( 'Get a key', 'alastor' ) }</Link></> }>
						<SettingsForm module="threatlists" onSaved={ refresh } fields={ [
							{ id: 'abuseipdb_use', type: 'radio', label: __( 'Which applies to you?', 'alastor' ), options: [
								{ value: 'private', label: __( 'Non-commercial site', 'alastor' ), help: __( 'The free plan is allowed.', 'alastor' ) },
								{ value: 'paid', label: __( 'Business site with a paid plan', 'alastor' ), help: __( 'AbuseIPDB asks for a Basic or higher plan. When in doubt, this applies.', 'alastor' ) },
							] },
							{ id: 'abuseipdb_key', type: 'secret', label: __( 'API key', 'alastor' ), when: ( v ) => !! v.abuseipdb_use },
						] } />
					</Section>
				</>
			) }
		</Load>
	);
}

function Log() {
	const { query } = useRoute();
	const state = useApi( '/geo' );
	const names2 = ACTIONS();
	const params = { search: query.search, action: query.action, source: query.source, country: query.country };
	const filtered = Object.values( params ).some( ( v ) => v && v.length );
	const set = ( part ) => go( part, { replace: true } );
	const clear = () => set( { search: '', action: '', source: '', country: '' } );
	return (
		<>
			<Load state={ state }>
				{ ( d ) => (
					<>
						<Facts
							lead={ d.totals.blocked.hits ? sprintf( /* translators: 1: such as "12 requests", 2: such as "3 addresses" */ __( 'Blocked in 7 days: %1$s from %2$s.', 'alastor' ), sprintf( /* translators: %s: number */ _n( '%s request', '%s requests', d.totals.blocked.hits, 'alastor' ), fmt.number( d.totals.blocked.hits ) ), sprintf( /* translators: %s: number */ _n( '%s address', '%s addresses', d.totals.blocked.addresses, 'alastor' ), fmt.number( d.totals.blocked.addresses ) ) ) : __( 'No request was blocked in 7 days.', 'alastor' ) }
							more={ [ d.totals.challenged.hits > 0 && sprintf( /* translators: %s: number */ __( 'Asked for a code: %s.', 'alastor' ), fmt.number( d.totals.challenged.hits ) ), d.totals.would_block.hits + d.totals.would_challenge.hits > 0 && sprintf( /* translators: %s: number */ __( 'Matched while only watching: %s. Nobody was stopped then.', 'alastor' ), fmt.number( d.totals.would_block.hits + d.totals.would_challenge.hits ) ) ].filter( Boolean ).join( ' ' ) || undefined }
						/>
						{ d.top.length > 1 && <BarChart title={ __( 'Matched requests by country, 7 days', 'alastor' ) } data={ d.top.map( ( t ) => ( { label: t.country, tip: country( t.country ), value: t.hits } ) ) } /> }
					</>
				) }
			</Load>
			<div>
				<Toolbar actions={ <ConfirmAction path="/geo/log/clear" label={ __( 'Delete entries', 'alastor' ) } title={ __( 'Delete all entries?', 'alastor' ) } icon="trash" danger onDone={ refresh } /> }>
					<Search value={ query.search } onChange={ ( search ) => set( { search } ) } placeholder={ __( 'Address or path', 'alastor' ) } />
					<Filter label={ __( 'Result', 'alastor' ) } multiple value={ query.action } onChange={ ( action ) => set( { action } ) } options={ Object.keys( names2 ).map( ( v ) => ( { value: v, label: names2[ v ].text } ) ) } />
					<Filter label={ __( 'Reason', 'alastor' ) } multiple value={ query.source } onChange={ ( source ) => set( { source } ) } options={ [ 'country', ...( state.data?.networks ? [ 'network' ] : [] ), 'spamhaus', 'cins', 'tor', 'abuseipdb' ].map( ( v ) => ( { value: v, label: sourceName( v ) } ) ) } />
				</Toolbar>
				<DataTable
					label={ __( 'Matched requests', 'alastor' ) } path="/geo/log" params={ params } syncUrl sort={ { by: 'last_at', dir: 'desc' } }
					filtered={ filtered } onClearFilters={ clear }
					empty={ <Empty art="book" title={ __( 'No request has matched', 'alastor' ) }><p>{ __( 'Requests appear here when a country rule or an address list is at least watching, and matches them.', 'alastor' ) }</p></Empty> }
					rowLabel={ ( r ) => r.ip }
					columns={ [
						{ id: 'ip', label: __( 'Address', 'alastor' ), sortable: true, lines: 2, render: ( r ) => <Cell title={ <span className="al-mono">{ r.ip }</span> } detail={ country( r.country ) } /> },
						{ id: 'action', label: __( 'Result', 'alastor' ), render: ( r ) => <Status value={ names2[ r.action ]?.mark }>{ names2[ r.action ]?.text }</Status> },
						{ id: 'source', label: __( 'Reason', 'alastor' ), priority: 2, lines: 2, render: ( r ) => <Cell title={ sourceName( r.source, r.source_name ) } detail={ AREAS()[ r.area ] } /> },
						{ id: 'path', label: __( 'Last path', 'alastor' ), priority: 4, mono: true, render: ( r ) => r.path },
						{ id: 'hits', label: __( 'Requests that day', 'alastor' ), sortable: true, priority: 3, align: 'end', render: ( r ) => fmt.number( r.hits ) },
						{ id: 'last_at', label: __( 'Last', 'alastor' ), sortable: true, priority: 3, nowrap: true, render: ( r ) => <Time value={ r.last_at } /> },
					] }
				/>
				<p className="al-dim al-geo-credit"><Credit /></p>
			</div>
		</>
	);
}

function Lookup() {
	const [ ip, setIp ] = useState( '' );
	const look = useAction( () => api.post( '/geo/lookup', { ip } ) );
	const [ r, setR ] = useState( null );
	const run = ( e ) => {
		e.preventDefault();
		look.run().then( setR, () => setR( null ) );
	};
	return (
		<Section title={ __( 'Check an address', 'alastor' ) } description={ __( 'Shows what your rules and lists know about an IP address. The answer comes from files on this server.', 'alastor' ) }>
			<form className="al-stack al-geo-rule" onSubmit={ run }>
				<Field label={ __( 'IP address', 'alastor' ) } error={ look.error?.fields?.ip || look.error?.message }><Input mono value={ ip } onChange={ setIp } placeholder="203.0.113.7" /></Field>
				<div><Button type="submit" variant="primary" icon="search" busy={ look.busy } disabled={ ! ip.trim() }>{ __( 'Check', 'alastor' ) }</Button></div>
			</form>
			{ r && (
				<div aria-live="polite">
					<KeyValue items={ [
						{ label: __( 'Address', 'alastor' ), value: <span className="al-mono">{ r.ip }</span> },
						{ label: __( 'Country', 'alastor' ), value: ! r.ready ? __( 'Not checked. The country data is not downloaded.', 'alastor' ) : ( r.country && `${ country( r.country ) } (${ r.country })` ) || ( r.public ? __( 'Not known', 'alastor' ) : __( 'None. This is a private address.', 'alastor' ) ) },
						{ label: __( 'Lists', 'alastor' ), value: r.lists.length ? r.lists.map( ( l ) => l.label ).join( ', ' ) : __( 'On none of the lists you switched on', 'alastor' ) },
						{ label: __( 'Always allowed', 'alastor' ), value: r.allowed || r.owner ? __( 'Yes', 'alastor' ) : __( 'No', 'alastor' ) },
						...( r.ready ? [ { label: __( 'Country lookup took', 'alastor' ), value: sprintf( /* translators: %s: number. */ __( '%s milliseconds', 'alastor' ), fmt.number( r.micros / 1000, 2 ) ) } ] : [] ),
					] } />
					{ r.country && <p className="al-dim al-geo-credit"><Credit /></p> }
				</div>
			) }
		</Section>
	);
}

function GeoScreen() {
	const tab = useRoute().parts[ 0 ] || 'countries';
	const View = { countries: Countries, lists: Lists, log: Log, check: Lookup }[ tab ] || Countries;
	const label = __( 'Countries and address lists', 'alastor' );
	return (
		<Page title={ label } intro={ __( 'Decide where people may visit or sign in from, and stop addresses that are known for attacks.', 'alastor' ) } tabs={ <Tabs label={ label } value={ tab } items={ [
			{ id: 'countries', label: __( 'Countries', 'alastor' ), to: '/geo' },
			{ id: 'lists', label: __( 'Address lists', 'alastor' ), to: '/geo/lists' },
			{ id: 'log', label: __( 'Log', 'alastor' ), to: '/geo/log' },
			{ id: 'check', label: __( 'Check an address', 'alastor' ), to: '/geo/check' },
		] } /> }>
			<View />
		</Page>
	);
}

export default {
	id: 'geo', group: 'protection', order: 45, label: __( 'Countries and lists', 'alastor' ), icon: 'globe', component: GeoScreen,
	keywords: 'country geo block ip address blocklist blacklist attackers tor abuseipdb allowlist',
	pages: [ { to: '/geo/lists', label: __( 'Address lists', 'alastor' ) }, { to: '/geo/log', label: __( 'Country and list log', 'alastor' ) }, { to: '/geo/check', label: __( 'Check an IP address', 'alastor' ) } ],
};
