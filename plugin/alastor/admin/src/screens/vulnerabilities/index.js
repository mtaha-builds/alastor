/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Cell, ConfirmAction, DataTable, Empty, Facts, Filter, JobProgress, KeyValue, Link, Load, Notice, Page, Search, Section, SettingsForm, Severity, Tabs, Tag, Time, Toolbar, api, fmt, invalidate, toast, useAction, useApi, useJob, useRoute } from '../../kit';
import { UpdateRecord, Updates } from './Updates';
import './style.scss';

const STATES = () => ( {
	vulnerable: [ 'high', 'high', __( 'Known holes', 'alastor' ) ],
	none: [ 'ok', 'ok', __( 'None listed', 'alastor' ) ],
	stale: [ 'medium', 'ask', __( 'Out of date', 'alastor' ) ],
	partial: [ 'medium', 'ask', __( 'Checked in part', 'alastor' ) ],
	unchecked: [ 'neutral', 'ask', __( 'Not checked', 'alastor' ) ],
	private: [ 'neutral', 'ask', __( 'Not checked, name kept private', 'alastor' ) ],
	unreadable: [ 'medium', 'ask', __( 'Version unknown', 'alastor' ) ],
} );
const KINDS = () => ( { core: 'WordPress', plugin: __( 'Plugin', 'alastor' ), theme: __( 'Theme', 'alastor' ) } );
const ACCESS = () => ( { anyone: __( 'Anyone', 'alastor' ), user: __( 'Someone with an account', 'alastor' ), admin: __( 'Someone with high privileges', 'alastor' ) } );

const State = ( { value } ) => {
	const [ tone, shape, label ] = STATES()[ value ] || STATES().unchecked;
	return <Tag plain tone={ tone } shape={ shape }>{ label }</Tag>;
};

function Hole( { hole } ) {
	return (
		<li className="al-vulnerabilities-hole">
			<div className="al-row">
				{ hole.severity ? <Severity level={ hole.severity } /> : <Tag plain shape="ask">{ __( 'Not rated', 'alastor' ) }</Tag> }
				<strong className="al-mono">{ hole.id }</strong>
				{ hole.exploited && <Tag tone="critical" shape="critical">{ hole.exploited_since
					? sprintf( /* translators: %s: date */ __( 'Used in real attacks, listed %s', 'alastor' ), fmt.date( `${ hole.exploited_since }T12:00:00Z` ) )
					: __( 'Used in real attacks', 'alastor' ) }</Tag> }
				{ hole.sources[ 0 ] === 'known' && <Tag plain shape="ask">{ __( 'From the list inside ALASTOR, check the record', 'alastor' ) }</Tag> }
				{ hole.sources.length === 1 && hole.sources[ 0 ] === 'osv' && <Tag plain shape="ask">{ __( 'One source only, check the record', 'alastor' ) }</Tag> }
			</div>
			<KeyValue items={ [
				{ label: __( 'Affected', 'alastor' ), value: hole.affected },
				{ label: __( 'Fixed in', 'alastor' ), value: hole.fixed || __( 'Not named by the source', 'alastor' ) },
				{ label: __( 'Weakness', 'alastor' ), value: [ hole.cwe_name, hole.cwe ].filter( Boolean ).join( ', ' ) },
				{ label: __( 'Who can use it', 'alastor' ), value: ACCESS()[ hole.access ] },
				{ label: __( 'CVSS score', 'alastor' ), value: hole.score && fmt.number( hole.score, 1 ) },
				{ label: __( 'Estimated chance of attacks in 30 days', 'alastor' ), value: hole.epss !== null && hole.epss !== undefined && fmt.percent( hole.epss ) },
				{ label: __( 'Published', 'alastor' ), value: hole.published && fmt.date( `${ hole.published }T12:00:00Z` ) },
				{ label: __( 'Records', 'alastor' ), value: hole.links.length > 0 && <span className="al-row">{ hole.links.map( ( l ) => <Link key={ l.url } to={ l.url }>{ l.label }</Link> ) }</span> },
			] } />
		</li>
	);
}

function Detail( { row, updatesUrl, pluginsUrl } ) {
	const done = () => invalidate( '/vulnerabilities', '/findings', '/overview' );
	return (
		<div className="al-stack">
			{ row.matches.length > 0 && <p className="al-dim">{ __( 'A known hole does not mean that the site was hacked. It means that this version can be attacked.', 'alastor' ) }</p> }
			{ row.closed && <Notice tone="warning" title={ __( 'Removed from the WordPress.org directory', 'alastor' ) }>{ __( 'It gets no updates from there any more. Read the plugin page for the reason and look for a replacement.', 'alastor' ) } { row.closed_reason }</Notice> }
			{ row.error && <Notice tone="warning" title={ __( 'A source could not be read', 'alastor' ) }>{ row.error }</Notice> }
			<div className="al-row">
				{ row.update && row.kind !== 'core' && <ConfirmAction size="sm" variant="primary" icon="refresh" path="/vulnerabilities/update" args={ { component: row.id } } label={ sprintf( /* translators: %s: version */ __( 'Update to %s', 'alastor' ), row.update ) } about={ row.name } title={ sprintf( /* translators: %s: name */ __( 'Update %s?', 'alastor' ), row.name ) } onDone={ done } /> }
				{ row.kind === 'core' && row.update && <Button size="sm" href={ updatesUrl }>{ __( 'Open the Updates page', 'alastor' ) }</Button> }
				{ row.update && <Button size="sm" href="#/vulnerabilities/updates">{ __( 'Warning signs, and update with a copy', 'alastor' ) }</Button> }
				{ row.kind === 'plugin' && row.active && ( row.matches.length > 0 || row.closed ) && <Button size="sm" href={ `${ pluginsUrl }?plugin_status=active&s=${ encodeURIComponent( row.name ) }` }>{ __( 'Deactivate it on the Plugins page', 'alastor' ) }</Button> }
			</div>
			{ row.matches.length > 0 && <ul className="al-vulnerabilities-holes">{ row.matches.map( ( h ) => <Hole key={ h.id } hole={ h } /> ) }</ul> }
			<KeyValue items={ [
				{ label: __( 'Folder or file', 'alastor' ), value: <span className="al-mono al-vulnerabilities-wrap">{ row.file || 'wp-includes' }</span> },
				{ label: __( 'Known to the sources', 'alastor' ), value: row.checked_at && sprintf( /* translators: %s: number */ _n( '%s hole in any version', '%s holes in any version', row.known, 'alastor' ), fmt.number( row.known ) ) },
				{ label: __( 'On WordPress.org', 'alastor' ), value: row.kind !== 'core' && ( row.listed ? __( 'yes', 'alastor' ) : __( 'no, or WordPress has not looked yet', 'alastor' ) ) },
				{ label: __( 'Automatic updates', 'alastor' ), value: row.auto !== null && ( row.auto ? __( 'on', 'alastor' ) : __( 'off', 'alastor' ) ) },
			] } />
		</div>
	);
}

const RESULTS = () => ( {
	done: [ 'ok', 'ok', __( 'Installed', 'alastor' ) ],
	undone: [ 'high', 'cross', __( 'Stopped the site', 'alastor' ), __( 'The new version caused a fatal error, so WordPress went back to the old one. ALASTOR does not try this version again.', 'alastor' ) ],
	broken: [ 'critical', 'cross', __( 'Site may be down', 'alastor' ), __( 'The new version caused a fatal error, and WordPress could not put the old one back. Open the site, and restore a backup or remove the plugin.', 'alastor' ) ],
	failed: [ 'medium', 'cross', __( 'Not installed', 'alastor' ), __( 'ALASTOR tries one version at most three times.', 'alastor' ) ],
	started: [ 'medium', 'ask', __( 'Not finished', 'alastor' ), __( 'It still runs, or the server stopped it. Look at the Plugins page.', 'alastor' ) ],
} );

function AutoUpdates( { auto } ) {
	if ( auto.mode === 'off' && ! auto.log.length ) {
		return null;
	}
	return (
		<Section level={ 2 } title={ __( 'Updates against known holes', 'alastor' ) } description={ __( 'WordPress installs them by itself. This list shows the ones ALASTOR asked for.', 'alastor' ) }>
			{ auto.mode !== 'off' && auto.obstacle && <Notice tone="warning" title={ __( 'Automatic updates cannot run here', 'alastor' ) }>{ auto.obstacle }</Notice> }
			{ auto.next_at && <p className="al-dim">{ __( 'WordPress looks for updates next:', 'alastor' ) } <Time value={ auto.next_at } /></p> }
			{ auto.log.length === 0 ? <p className="al-dim">{ __( 'None yet.', 'alastor' ) }</p> : (
				<ul className="al-vulnerabilities-holes">{ auto.log.map( ( e, i ) => {
					const [ tone, shape, label, note ] = RESULTS()[ e.result ] || RESULTS().started;
					return (
						<li key={ i } className="al-vulnerabilities-hole">
							<div className="al-row"><Tag plain tone={ tone } shape={ shape }>{ label }</Tag><strong>{ e.name }</strong><span className="al-mono">{ e.from } → { e.to }</span><Time value={ e.at } /></div>
							<p className="al-dim al-vulnerabilities-wrap">{ e.holes.join( ', ' ) }</p>
							{ ( note || e.error ) && <p className="al-dim">{ note } { e.error }</p> }
						</li>
					);
				} ) }</ul>
			) }
		</Section>
	);
}

const autoField = ( auto ) => ( {
	id: 'auto_update', type: 'radio', label: __( 'Install an update by itself when it closes a known hole', 'alastor' ), when: ( v ) => v.enabled,
	help: __( 'WordPress installs the update, usually within minutes after ALASTOR finds the hole, together with other automatic updates you allowed. An update can change how the site looks or works, and changes made by hand in the files of a plugin or theme are lost.', 'alastor' ),
	options: [
		{ value: 'off', label: __( 'No', 'alastor' ) },
		{ value: 'exploited', label: __( 'Only holes used in real attacks', 'alastor' ), help: __( 'Those on the list of CISA.', 'alastor' ) },
		{ value: 'high', label: __( 'Also holes of high and critical severity', 'alastor' ) },
	],
	warning: ( v ) => v.auto_update !== 'off' && auto && ( auto.obstacle || [
		! auto.backup && __( 'ALASTOR makes no copy before updates now. Switch on "Save what an update replaces" in the backup settings, so you can go back.', 'alastor' ),
		auto.takes_back
			? __( 'WordPress goes back by itself when an active plugin stops the site. It does not do that for themes, for plugins that are not active, or when a page only looks wrong.', 'alastor' )
			: __( 'This version of WordPress does not go back by itself when an update stops the site. Version 6.6 and newer do that for active plugins.', 'alastor' ),
	].filter( Boolean ).join( ' ' ) ),
} );

function Consent( { known, onDone } ) {
	const on = useAction( () => api.put( '/settings/vulnerability', { enabled: true } ) );
	return (
		<Notice tone="info" title={ __( 'Checks are off until you agree', 'alastor' ) } actions={ <Button variant="primary" busy={ on.busy } onClick={ () => on.run().then( onDone, toast.error ) }>{ __( 'Switch on and check now', 'alastor' ) }</Button> }>
			<p>{ __( 'Once a day ALASTOR asks WPVulnerability and OSV.dev about each installed plugin and theme. They get the names and the IP address of your server. WPVulnerability also gets the version of WordPress. Versions of plugins and themes stay here. The list of holes used in attacks comes from CISA and is asked without any data about your site.', 'alastor' ) }</p>
			{ known.holes > 0 && <p>{ sprintf( /* translators: 1: number of holes, 2: number of plugins and themes, 3: number of holes, 4: date. */ __( 'Until then ALASTOR compares only with the list it brings along: %1$s holes in %2$s plugins and themes and %3$s in WordPress itself, dated %4$s. This asks nobody. The list is short, so a part without a match still counts as not checked.', 'alastor' ), fmt.number( known.holes - known.core ), fmt.number( known.parts ), fmt.number( known.core ), fmt.date( `${ known.date }T12:00:00Z` ) ) }</p> }
		</Notice>
	);
}

function Components( { state, run } ) {
	const { query, go } = useRoute();
	const set = ( v ) => go( v, { replace: true } );
	return (
		<Load state={ state }>
			{ ( d ) => {
				const holes = d.items.reduce( ( n, i ) => n + i.matches.length, 0 );
				const used = d.items.reduce( ( n, i ) => n + i.matches.filter( ( m ) => m.exploited ).length, 0 );
				const open = d.items.filter( ( i ) => i.matches.length ).length;
				const missing = d.items.filter( ( i ) => ! i.checked_at ).length;
				const old = d.items.filter( ( i ) => i.stale ).length;
				const rank = { vulnerable: 5, unreadable: 4, partial: 3, stale: 3, unchecked: 2, private: 1, none: 0 };
				const rows = d.items.filter( ( i ) =>
					( ! query.kind || i.kind === query.kind ) && ( ! query.state || i.state === query.state ) &&
					( ! query.search || `${ i.name } ${ i.slug }`.toLowerCase().includes( query.search.toLowerCase() ) ) );
				const worst = ( r ) => rank[ r.state ] * 100 + ( r.matches.some( ( m ) => m.exploited ) ? 50 : 0 ) + r.matches.length;
				return (
					<div className="al-stack al-stack--loose">
						{ ! d.enabled && <Consent known={ d.known } onDone={ () => {
							state.reload();
							run.reload();
						} } /> }
						{ old > 0 && <Notice tone="warning" title={ __( 'Part of the data is more than three days old', 'alastor' ) }>{ __( 'Newer holes may be missing. Check again, and look at the error of the component if it stays old.', 'alastor' ) }</Notice> }
						{ d.enabled && d.kev.stale && <Notice tone="warning" title={ __( 'The CISA list is out of date', 'alastor' ) }>{ __( 'New entries about real attacks may be missing.', 'alastor' ) }</Notice> }
						<JobProgress run={ run } unit={ __( 'components', 'alastor' ) } hideFinished />
						{ d.enabled && missing < d.items.length && (
							<Facts
								lead={ open ? sprintf( /* translators: 1: number, 2: number */ __( 'Components with known holes: %1$s of %2$s.', 'alastor' ), fmt.number( open ), fmt.number( d.items.length ) ) : missing ? sprintf( /* translators: 1: number, 2: number */ __( 'No known hole in the %1$s of %2$s components that were checked.', 'alastor' ), fmt.number( d.items.length - missing ), fmt.number( d.items.length ) ) : __( 'No known hole fits the installed versions.', 'alastor' ) }
								more={ holes > open ? sprintf( /* translators: %s: number */ __( 'Together they have %s holes that fit your versions.', 'alastor' ), fmt.number( holes ) ) : undefined }
								rows={ [
									used > 0 && { id: 'used', value: fmt.number( used ), tone: 'critical', title: __( 'Used in real attacks', 'alastor' ), text: __( 'Listed by CISA. Close these first.', 'alastor' ) },
									missing > 0 && { id: 'missing', value: fmt.number( missing ), tone: 'neutral', shape: 'info', title: __( 'Not checked', 'alastor' ), text: __( 'Nothing is known about these components.', 'alastor' ) },
								].filter( Boolean ) }
							/>
						) }
						<div>
							<Toolbar>
								<Search value={ query.search } onChange={ ( search ) => set( { search } ) } placeholder={ __( 'Search by name', 'alastor' ) } />
								<Filter label={ __( 'Kind', 'alastor' ) } value={ query.kind } onChange={ ( kind ) => set( { kind } ) } options={ Object.entries( KINDS() ).map( ( [ value, label ] ) => ( { value, label } ) ) } />
								<Filter label={ __( 'Result', 'alastor' ) } value={ query.state } onChange={ ( s ) => set( { state: s } ) } options={ Object.entries( STATES() ).map( ( [ value, s ] ) => ( { value, label: s[ 2 ], count: d.items.filter( ( i ) => i.state === value ).length } ) ) } />
							</Toolbar>
							<DataTable
								label={ __( 'Installed components', 'alastor' ) } rows={ rows } perPage={ 50 } sort={ { by: 'state', dir: 'desc' } }
								filtered={ !! ( query.search || query.kind || query.state ) } onClearFilters={ () => set( { search: '', kind: '', state: '' } ) }
								empty={ <Empty title={ __( 'Nothing is installed', 'alastor' ) } /> } rowLabel={ ( r ) => r.name }
								detail={ ( r ) => <Detail row={ r } updatesUrl={ d.updates_url } pluginsUrl={ d.plugins_url } /> }
								columns={ [
									{ id: 'name', label: __( 'Component', 'alastor' ), sortable: true, sortValue: ( r ) => r.name.toLowerCase(), firstDir: 'asc', lines: 2, render: ( r ) => <Cell title={ r.name } detail={ `${ KINDS()[ r.kind ] }${ r.active ? '' : ', ' + __( 'not active', 'alastor' ) }` } /> },
									{ id: 'state', label: __( 'Result', 'alastor' ), sortable: true, sortValue: worst, render: ( r ) => <span className="al-row"><State value={ r.state } />{ r.matches.length > 0 && <span className="al-dim">{ fmt.number( r.matches.length ) }</span> }{ r.closed && <Tag plain tone="medium" shape="medium">{ __( 'Removed from directory', 'alastor' ) }</Tag> }</span> },
									{ id: 'version', label: __( 'Installed', 'alastor' ), priority: 2, mono: true, width: 110, render: ( r ) => r.version || '?' },
									{ id: 'update', label: __( 'Available', 'alastor' ), priority: 2, mono: true, width: 110, render: ( r ) => r.update || <span className="al-dim">{ __( 'none known', 'alastor' ) }</span> },
									{ id: 'checked_at', label: __( 'Checked', 'alastor' ), priority: 3, sortable: true, sortValue: ( r ) => r.checked_at || 0, width: 130, render: ( r ) => r.checked_at ? <Time value={ r.checked_at } /> : <span className="al-dim">{ __( 'never', 'alastor' ) }</span> },
								] }
							/>
						</div>
						<AutoUpdates auto={ d.auto } />
						<Section level={ 2 } title={ __( 'Sources', 'alastor' ) }>
							<ul className="al-bullets al-dim">{ d.credits.map( ( c ) => <li key={ c.id }><Link to={ c.url }>{ c.text }</Link>{ c.id === 'kev' && d.kev.at && <> { sprintf( /* translators: 1: version, 2: number */ __( 'Version %1$s, %2$s entries, read', 'alastor' ), d.kev.version, fmt.number( d.kev.count ) ) } <Time value={ d.kev.at } /></> }</li> ) }
								{ d.known.holes > 0 && <li>{ sprintf( /* translators: 1: number of holes, 2: date. */ __( 'List inside ALASTOR: %1$s holes, dated %2$s, made from OSV.dev, CISA and WordPress.org. Used where OSV.dev gave no current answer.', 'alastor' ), fmt.number( d.known.holes ), fmt.date( `${ d.known.date }T12:00:00Z` ) ) }</li> }</ul>
							<p className="al-dim">{ __( 'A list can only name holes that were published. "None listed" does not mean that a component is free of holes.', 'alastor' ) }</p>
						</Section>
					</div>
				);
			} }
		</Load>
	);
}

function VulnerabilitiesScreen() {
	const { parts } = useRoute();
	const state = useApi( '/vulnerabilities' );
	const run = useJob( { type: 'vulnerability.check' }, { onFinish: () => invalidate( '/vulnerabilities', '/findings', '/overview' ) } );
	const tab = [ 'settings', 'updates' ].includes( parts[ 0 ] ) ? parts[ 0 ] : 'list';
	if ( tab === 'updates' && parts[ 1 ] ) {
		return <UpdateRecord key={ parts[ 1 ] } id={ parts[ 1 ] } />;
	}
	return (
		<Page
			title={ __( 'Vulnerabilities', 'alastor' ) }
			intro={ __( 'Compares WordPress, plugins and themes with public lists of security holes.', 'alastor' ) }
			actions={ state.data?.enabled && <Button variant="primary" icon="refresh" busy={ run.busy === 'start' } disabled={ run.open } onClick={ () => run.start( {} ) }>{ __( 'Check now', 'alastor' ) }</Button> }
			tabs={ <Tabs label={ __( 'Vulnerabilities', 'alastor' ) } value={ tab } items={ [ { id: 'list', label: __( 'Installed', 'alastor' ), to: '/vulnerabilities' }, { id: 'updates', label: __( 'Updates', 'alastor' ), to: '/vulnerabilities/updates' }, { id: 'settings', label: __( 'Settings', 'alastor' ), to: '/vulnerabilities/settings' } ] } /> }
		>
			{ tab === 'updates' && <Updates /> }
			{ tab === 'list' && <Components state={ state } run={ run } /> }
			{ tab === 'settings' && (
				<SettingsForm module="vulnerability" onSaved={ () => invalidate( '/vulnerabilities', '/jobs' ) } fields={ [
					{ id: 'enabled', type: 'switch', label: __( 'Check every day', 'alastor' ), help: __( 'Sends the names of plugins and themes to WPVulnerability and OSV.dev, and the version of WordPress to WPVulnerability.', 'alastor' ) },
					{ id: 'private', type: 'list', label: __( 'Names that are never sent', 'alastor' ), help: __( 'Folder names of plugins or themes, for example of one made only for you. They are then shown as not checked.', 'alastor' ), placeholder: 'my-own-plugin', mono: true, optional: true },
					autoField( state.data?.auto ),
				] } />
			) }
		</Page>
	);
}

export default {
	id: 'vulnerabilities', group: 'protection', order: 30, label: __( 'Vulnerabilities', 'alastor' ), icon: 'vulnerabilities', component: VulnerabilitiesScreen,
	keywords: 'cve automatic updates plugins themes holes exploited rollback go back undo checkout',
	pages: [ { to: '/vulnerabilities/updates', label: __( 'Updates with a copy, and going back', 'alastor' ) }, { to: '/vulnerabilities/settings', label: __( 'Vulnerability settings', 'alastor' ) } ],
};
