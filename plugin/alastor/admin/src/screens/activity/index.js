/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { __, sprintf } from '@wordpress/i18n';
import { BarChart, Button, ConfirmAction, DataTable, Drawer, Empty, Filter, Hash, JobProgress, KeyValue, Link, Load, Menu, Notice, Page, Search, Section, Select, SettingsForm, Tabs, Tag, Time, Toolbar, api, fmt, go, invalidate, toast, useApi, useJob, useRoute } from '../../kit';
import './style.scss';

const LEVELS = () => ( {
	info: [ 'info', 'info', __( 'Info', 'alastor' ) ],
	notice: [ 'low', 'low', __( 'Notice', 'alastor' ) ],
	warning: [ 'high', 'high', __( 'Warning', 'alastor' ) ],
	critical: [ 'critical', 'critical', __( 'Critical', 'alastor' ) ],
} );
const Level = ( { value } ) => {
	const [ tone, shape, label ] = LEVELS()[ value ] || LEVELS().info;
	return <Tag plain tone={ tone } shape={ shape }>{ label }</Tag>;
};
const SOURCES = () => ( { web: __( 'Browser', 'alastor' ), rest: __( 'Dashboard app or REST API', 'alastor' ), cron: __( 'Scheduled task', 'alastor' ), cli: __( 'Command line', 'alastor' ) } );
const OUTCOMES = () => ( { success: __( 'Done', 'alastor' ), failed: __( 'Failed', 'alastor' ), blocked: __( 'Blocked', 'alastor' ), denied: __( 'Denied', 'alastor' ), partial: __( 'Partly done', 'alastor' ), info: __( 'Noted', 'alastor' ) } );
const PERIODS = () => [ { value: '', label: __( 'All stored entries', 'alastor' ) }, { value: '1', label: __( 'Last 24 hours', 'alastor' ) }, { value: '7', label: __( 'Last 7 days', 'alastor' ) }, { value: '30', label: __( 'Last 30 days', 'alastor' ) } ];

/** The questions owners ask most. Each one is a filter on the area below. */
const QUICK = () => [ [ '', __( 'All', 'alastor' ) ], [ 'logins', __( 'Logins', 'alastor' ) ], [ 'files', __( 'File changes', 'alastor' ) ], [ 'software', __( 'Plugins and updates', 'alastor' ) ], [ 'users', __( 'Users', 'alastor' ) ], [ 'options', __( 'Settings', 'alastor' ) ] ];

const text = ( v ) => {
	if ( Array.isArray( v ) ) {
		return v.length ? v.map( text ).join( ', ' ) : __( 'none', 'alastor' );
	}
	if ( typeof v === 'boolean' ) {
		return v ? __( 'yes', 'alastor' ) : __( 'no', 'alastor' );
	}
	return v && typeof v === 'object' ? JSON.stringify( v ) : String( v ?? '' );
};
const words = ( k ) => ( k.charAt( 0 ).toUpperCase() + k.slice( 1 ) ).replace( /_/g, ' ' );

const SEALS = () => ( {
	sealed: [ 'ok', 'ok', __( 'Unchanged since it was written', 'alastor' ) ],
	erased: [ 'neutral', 'info', __( 'Name and address were erased on request; nothing else changed', 'alastor' ) ],
	changed: [ 'critical', 'cross', __( 'Changed after it was written', 'alastor' ) ],
	waiting: [ 'neutral', 'ask', __( 'Not sealed yet', 'alastor' ) ],
	unverifiable: [ 'medium', 'ask', __( 'Cannot be checked: the WordPress security keys changed since', 'alastor' ) ],
	off: [ 'neutral', 'cross', __( 'The seal is switched off', 'alastor' ) ],
} );

function Detail( { id } ) {
	const state = useApi( id ? `/activity/${ id }` : '' );
	return (
		<Drawer open={ !! id } onClose={ () => go( '/activity' + window.location.hash.replace( /^[^?]*/, '' ) ) } title={ state.data?.title || __( 'Entry', 'alastor' ) } description={ state.data?.object_label }>
			<Load state={ state }>
				{ ( e ) => {
					const seal = SEALS()[ e.seal.state ] || SEALS().off;
					const context = Object.entries( e.context || {} ).filter( ( [ k ] ) => k !== 'counts' ); // The note says it in words.
					return (
						<div className="al-stack al-stack--loose">
							<KeyValue items={ [
								{ label: __( 'In short', 'alastor' ), value: e.note },
								{ label: __( 'Time', 'alastor' ), value: fmt.exact( e.created_at ) },
								{ label: __( 'Level', 'alastor' ), value: <Level value={ e.level } /> },
								{ label: __( 'Result', 'alastor' ), value: OUTCOMES()[ e.outcome ] || e.outcome },
								{ label: __( 'User', 'alastor' ), value: e.actor || __( 'Not signed in, or a scheduled task', 'alastor' ) },
								{ label: __( 'IP address', 'alastor' ), value: e.ip && <Link to={ `/activity?ip=${ e.ip }` }><span className="al-mono">{ e.ip }</span></Link> },
								{ label: __( 'Through', 'alastor' ), value: SOURCES()[ e.source ] || e.source },
								{ label: __( 'About', 'alastor' ), value: e.object_link && <Link to={ e.object_link }>{ e.object_label }</Link> },
								{ label: __( 'Action name', 'alastor' ), value: <code>{ e.action }</code> },
								{ label: __( 'Object name', 'alastor' ), value: e.object !== e.object_label && <code>{ e.object }</code> },
							] } />
							{ context.length > 0 && <Section level={ 3 } title={ __( 'Details', 'alastor' ) }><KeyValue items={ context.map( ( [ k, v ] ) => ( { label: words( k ), value: <span className="al-activity-value">{ text( v ) }</span> } ) ) } /></Section> }
							<Section level={ 3 } title={ __( 'Seal', 'alastor' ) }>
								<Tag plain tone={ seal[ 0 ] } shape={ seal[ 1 ] }>{ seal[ 2 ] }</Tag>
								{ e.seal.hash && <p className="al-dim">{ sprintf( /* translators: %s: number */ __( 'Link %s', 'alastor' ), fmt.number( e.seal.seq ) ) } <Hash value={ e.seal.hash } /></p> }
							</Section>
						</div>
					);
				} }
			</Load>
		</Drawer>
	);
}

function Entries( { id } ) {
	const { query } = useRoute();
	const sum = useApi( '/activity/summary' );
	const set = ( v ) => go( v, { replace: true } );
	const from = query.days ? Math.floor( Date.now() / 60000 ) * 60 - Number( query.days ) * 86400 : undefined;
	const params = { area: query.area, level: query.level, outcome: query.outcome, search: query.search, actor_id: query.who, ip: query.ip, action: query.action, from };
	const clear = { area: '', level: '', outcome: '', search: '', who: '', ip: '', action: '', days: '' };
	const filtered = Object.keys( clear ).some( ( k ) => query[ k ] );
	const d = sum.data;
	const areas = [].concat( query.area || [] );
	const exportAs = async ( format ) => {
		try {
			await api.download( '/activity/export', { ...params, format } );
		} catch ( e ) {
			toast.error( e );
		}
	};
	return (
		<div className="al-stack al-stack--loose">
			{ ! ( sum.error && ! d ) && <BarChart loading={ ! d } title={ __( 'Entries per day, last 30 days', 'alastor' ) } height={ 150 } series={ [ { label: __( 'Info and notice', 'alastor' ), color: 'var(--al-line-strong)' }, { label: __( 'Warning and critical', 'alastor' ), color: 'var(--al-high)' } ] } data={ ( d?.days || [] ).map( ( x ) => ( { label: fmt.shortDay( `${ x.day }T12:00:00Z` ), tip: fmt.date( `${ x.day }T12:00:00Z` ), values: [ x.normal, x.warning ] } ) ) } empty={ <span /> } /> }
			<div>
				<div className="al-activity-quick" role="group" aria-label={ __( 'Show only', 'alastor' ) }>{ QUICK().map( ( [ area, label ] ) => <Button key={ area } variant="quiet" size="sm" aria-pressed={ area === '' ? ! areas.length : areas.length === 1 && areas[ 0 ] === area } onClick={ () => set( { area: area ? [ area ] : '' } ) }>{ label }</Button> ) }</div>
				<Toolbar actions={ <Menu trigger={ __( 'Export', 'alastor' ) } variant="default" size="md" items={ [ { label: __( 'Table for a spreadsheet (CSV)', 'alastor' ), icon: 'download', onSelect: () => exportAs( 'csv' ) }, { label: __( 'Complete data (JSON)', 'alastor' ), icon: 'download', onSelect: () => exportAs( 'json' ) } ] } /> }>
					<Search value={ query.search } onChange={ ( search ) => set( { search } ) } placeholder={ __( 'Search object, user or IP', 'alastor' ) } />
					<Filter multiple label={ __( 'Area', 'alastor' ) } value={ query.area } onChange={ ( area ) => set( { area } ) } options={ ( d?.areas || [] ).map( ( a ) => ( { value: a.id, label: a.label } ) ) } />
					<Filter multiple label={ __( 'Level', 'alastor' ) } value={ query.level } onChange={ ( level ) => set( { level } ) } options={ Object.keys( LEVELS() ).map( ( value ) => ( { value, label: LEVELS()[ value ][ 2 ], mark: <Level value={ value } /> } ) ) } />
					<Filter multiple label={ __( 'Result', 'alastor' ) } value={ query.outcome } onChange={ ( outcome ) => set( { outcome } ) } options={ Object.entries( OUTCOMES() ).map( ( [ value, label ] ) => ( { value, label } ) ) } />
					<Filter label={ __( 'User', 'alastor' ) } value={ query.who } onChange={ ( who ) => set( { who } ) } options={ ( d?.people || [] ).map( ( p ) => ( { value: p.id, label: p.name || `#${ p.id }`, count: p.count } ) ) } />
					<Select label={ __( 'Period', 'alastor' ) } value={ query.days || '' } width={ 170 } options={ PERIODS() } onChange={ ( days ) => set( { days } ) } />
				</Toolbar>
				{ ( query.ip || query.action ) && <p className="al-activity-note">{ query.ip && <>{ __( 'IP address', 'alastor' ) } <code>{ query.ip }</code> </> }{ query.action && <>{ __( 'Action', 'alastor' ) } <code>{ query.action }</code> </> }<Button variant="link" onClick={ () => set( { ip: '', action: '' } ) }>{ __( 'Show all', 'alastor' ) }</Button></p> }
				<DataTable
					label={ __( 'Activity log', 'alastor' ) } path="/activity" params={ params } syncUrl perPage={ 50 } dense
					filtered={ filtered } onClearFilters={ () => set( clear ) }
					empty={ <Empty art="book" title={ __( 'Nothing is recorded yet', 'alastor' ) }>{ __( 'Sign-ins and changes show up here from now on. What happened before ALASTOR was installed is not known.', 'alastor' ) }</Empty> }
					rowLabel={ ( r ) => `${ r.title }, ${ r.object_label }` } onRow={ ( r ) => go( `/activity/${ r.id }${ window.location.hash.replace( /^[^?]*/, '' ) }` ) }
					columns={ [
						{ id: 'created_at', label: __( 'Time', 'alastor' ), width: 130, nowrap: true, render: ( r ) => <Time value={ r.created_at } /> },
						{ id: 'title', label: __( 'What happened', 'alastor' ), render: ( r ) => <><span className={ r.outcome === 'failed' ? 'al-tone--high' : undefined }>{ r.title }</span> <span className="al-dim al-activity-object">{ r.object_label }{ r.note && <><span aria-hidden="true"> · </span><span className="al-sr">, </span>{ r.note }</> }</span></> },
						{ id: 'actor', label: __( 'User', 'alastor' ), width: 150, priority: 2, render: ( r ) => r.actor || <span className="al-dim">{ r.source === 'cron' ? __( 'Scheduled task', 'alastor' ) : __( 'Not signed in', 'alastor' ) }</span> },
						{ id: 'ip', label: __( 'IP address', 'alastor' ), width: 150, priority: 3, mono: true },
						{ id: 'level', label: __( 'Level', 'alastor' ), width: 110, priority: 3, render: ( r ) => <Level value={ r.level } /> },
					] }
				/>
			</div>
			<Detail id={ id } />
		</div>
	);
}

function Seal() {
	const sum = useApi( '/activity/summary' );
	const done = () => invalidate( '/activity', '/overview', '/findings' );
	const run = useJob( { type: 'activity.check' }, { onFinish: done } );
	return (
		<Load state={ sum }>
			{ ( { chain, retention, oldest } ) => {
				const last = chain.last_check;
				return (
					<div className="al-stack al-stack--loose">
						<div className="al-stack al-activity-text">
							<p>{ __( 'Each entry gets a seal that also covers the seal of the entry before it. The key is made from a stored random key and the security keys in wp-config.php. If someone edits or deletes an entry in the database, the check shows where.', 'alastor' ) }</p>
							<p className="al-dim">{ __( 'It cannot show a complete return to an older database copy, or a change by someone who can also read wp-config.php.', 'alastor' ) }</p>
						</div>
						{ ! chain.enabled && <Notice tone="warning" title={ __( 'The seal is off', 'alastor' ) }>{ __( 'New entries are not protected against changes. Switch it on under Settings.', 'alastor' ) }</Notice> }
						{ last && ( last.broken
							? <Notice tone="danger" title={ __( 'The seal is broken', 'alastor' ) } actions={ <ConfirmAction size="sm" path="/activity/seal/restart" args={ {} } label={ __( 'Start a new seal', 'alastor' ) } danger onDone={ () => {
								done();
								run.reload();
							} } /> }>{ last.text } { [ ...last.changed || [] ].slice( 0, 10 ).map( ( n ) => <Link key={ n } to={ `/activity/${ n }` }>#{ n } </Link> ) }</Notice>
							: <Notice tone="ok" title={ last.text }>{ __( 'Last check', 'alastor' ) } <Time value={ last.at } /></Notice> ) }
						<KeyValue items={ [
							{ label: __( 'Sealed entries', 'alastor' ), value: fmt.number( chain.sealed ) },
							{ label: __( 'Removed because of their age', 'alastor' ), value: fmt.number( chain.removed ) },
							{ label: __( 'Oldest entry', 'alastor' ), value: oldest ? fmt.datetime( oldest ) : __( 'none', 'alastor' ) },
							{ label: __( 'Entries are kept', 'alastor' ), value: sprintf( /* translators: %d: days */ __( '%d days', 'alastor' ), retention ) },
						] } showEmpty />
						{ run.open ? <JobProgress run={ run } unit={ __( 'entries', 'alastor' ) } /> : <div><Button variant="primary" icon="integrity" disabled={ ! chain.enabled } busy={ run.busy === 'start' } onClick={ () => run.start() }>{ __( 'Check the seal now', 'alastor' ) }</Button></div> }
					</div>
				);
			} }
		</Load>
	);
}

export const activityFields = () => {
	const what = __( 'What is recorded', 'alastor' );
	const seal = __( 'Seal', 'alastor' );
	return [
		{ id: 'logins', type: 'switch', label: __( 'Sign-ins and sign-outs', 'alastor' ), group: what },
		{ id: 'failed_logins', type: 'switch', label: __( 'Failed sign-ins', 'alastor' ), group: what },
		{ id: 'users', type: 'switch', label: __( 'Users, roles and passwords', 'alastor' ), help: __( 'That a password changed, never the password.', 'alastor' ), group: what },
		{ id: 'software', type: 'switch', label: __( 'Plugins, themes and WordPress', 'alastor' ), group: what },
		{ id: 'options', type: 'switch', label: __( 'Important site settings', 'alastor' ), help: __( 'For example the site address, the administration email and the default role, with the old and the new value.', 'alastor' ), group: what },
		{ id: 'content', type: 'switch', label: __( 'Posts, pages, media, categories and menus', 'alastor' ), group: what },
		{ id: 'files', type: 'switch', label: __( 'Files edited in the dashboard', 'alastor' ), group: what },
		{ id: 'extra_options', type: 'list', label: __( 'More settings to watch', 'alastor' ), placeholder: 'option_name', max: 50, help: __( 'Names of WordPress options. Their values are stored in the log, so do not add options that hold passwords or keys.', 'alastor' ), group: what, when: ( v ) => v.options },
		{ id: 'chain', type: 'switch', label: __( 'Seal the log', 'alastor' ), group: seal },
		{ id: 'chain_check', type: 'select', label: __( 'Check the seal', 'alastor' ), options: [ { value: 'off', label: __( 'Only by hand', 'alastor' ) }, { value: 'daily', label: __( 'Every day', 'alastor' ) }, { value: 'weekly', label: __( 'Every week', 'alastor' ) } ], group: seal, when: ( v ) => v.chain },
	];
};

const Options = () => (
	<div className="al-stack al-stack--loose">
		<SettingsForm module="activity" fields={ activityFields() } onSaved={ () => invalidate( '/activity' ) } />
		<SettingsForm module="general" fields={ [ { id: 'event_retention_days', type: 'number', label: __( 'Keep entries for', 'alastor' ), unit: __( 'days', 'alastor' ), min: 7, max: 730, width: 150, help: __( 'Older entries are deleted every day.', 'alastor' ), group: __( 'Retention', 'alastor' ) } ] } onSaved={ () => invalidate( '/activity' ) } />
	</div>
);

function ActivityScreen() {
	const { parts } = useRoute();
	const tab = [ 'seal', 'settings' ].includes( parts[ 0 ] ) ? parts[ 0 ] : 'log';
	return (
		<Page title={ __( 'Activity log', 'alastor' ) } intro={ __( 'Who did what on this site, and when.', 'alastor' ) } tabs={ <Tabs label={ __( 'Activity log', 'alastor' ) } value={ tab } items={ [
			{ id: 'log', label: __( 'Entries', 'alastor' ), to: '/activity' },
			{ id: 'seal', label: __( 'Seal', 'alastor' ), to: '/activity/seal' },
			{ id: 'settings', label: __( 'Settings', 'alastor' ), to: '/activity/settings' },
		] } /> }>
			{ tab === 'log' && <Entries id={ /^\d+$/.test( parts[ 0 ] || '' ) ? parts[ 0 ] : null } /> }
			{ tab === 'seal' && <Seal /> }
			{ tab === 'settings' && <Options /> }
		</Page>
	);
}

export { Level };
export default {
	id: 'activity', group: 'operations', order: 30, label: __( 'Activity log', 'alastor' ), icon: 'activity', component: ActivityScreen,
	keywords: 'audit events history users changes seal tamper',
	pages: [ { to: '/activity/seal', label: __( 'Seal of the activity log', 'alastor' ) } ],
};
