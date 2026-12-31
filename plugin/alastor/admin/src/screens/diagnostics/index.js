/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Code, DataTable, Empty, Fold, Folds, KeyValue, Load, Notice, Page, Status, Tag, Time, api, fmt, invalidate, toast, useAction, useApi } from '../../kit';

/** Turns facts into sentences about what is wrong and what to do. */
function problems( d ) {
	const out = [];
	const add = ( tone, title, text ) => out.push( { tone, title, text } );
	if ( d.switches.ALASTOR_DISABLE ) {
		add( 'danger', __( 'ALASTOR is switched off in wp-config.php', 'alastor' ), __( 'Remove the line with ALASTOR_DISABLE to protect the site again.', 'alastor' ) );
	} else if ( d.switches.ALASTOR_FIREWALL_DISABLE ) {
		add( 'warning', __( 'The firewall is switched off in wp-config.php', 'alastor' ), __( 'Remove the line with ALASTOR_FIREWALL_DISABLE when you no longer need it.', 'alastor' ) );
	}
	d.module_errors.forEach( ( e ) => add( 'danger', sprintf( /* translators: %s: part of ALASTOR */ __( '%s did not start', 'alastor' ), e.module ), e.text ) );
	if ( d.tables_missing.length ) {
		add( 'danger', __( 'Database tables are missing', 'alastor' ), `${ d.tables_missing.join( ', ' ) }. ${ __( 'The database user needs the right to create tables. Then switch ALASTOR off and on again.', 'alastor' ) }` );
	}
	if ( d.unreadable_settings.length ) {
		add( 'warning', __( 'Some stored secrets can no longer be read', 'alastor' ), `${ d.unreadable_settings.join( ', ' ) }. ${ __( 'The security keys in wp-config.php changed. Enter these values again.', 'alastor' ) }` );
	}
	const missing = Object.entries( d.php.extensions ).filter( ( [ , on ] ) => ! on ).map( ( [ k ] ) => k );
	if ( missing.length ) {
		add( 'warning', __( 'PHP extensions are missing', 'alastor' ), `${ missing.join( ', ' ) }. ${ __( 'Ask your host to switch them on. Until then, some checks cannot run.', 'alastor' ) }` );
	}
	const late = d.cron.filter( ( c ) => c.overdue );
	if ( late.length ) {
		add( 'warning', __( 'Scheduled tasks are late', 'alastor' ), d.wordpress.wp_cron_disabled ? __( 'WP-Cron is off in wp-config.php, so the server must call wp-cron.php itself. Check that this task exists.', 'alastor' ) : __( 'WordPress runs them when someone visits the site. On a quiet site, ask your host to call wp-cron.php every few minutes.', 'alastor' ) );
	}
	if ( ! d.vault.ready ) {
		add( 'warning', __( 'The vault for quarantined files cannot be written', 'alastor' ), __( 'Files cannot be quarantined or copied before a change. Check the permissions of wp-content.', 'alastor' ) );
	}
	d.rule_errors.forEach( ( e ) => add( 'warning', __( 'A detection rule was left out', 'alastor' ), typeof e === 'string' ? e : Object.values( e ).join( ' ' ) ) );
	const stuck = d.jobs.filter( ( j ) => j.state === 'stale' );
	if ( stuck.length ) {
		add( 'warning', __( 'A job stopped responding', 'alastor' ), stuck.map( ( j ) => `${ j.type } #${ j.id }` ).join( ', ' ) );
	}
	return out;
}

const yes = ( v ) => ( v ? __( 'yes', 'alastor' ) : __( 'no', 'alastor' ) );
const EVERY = () => ( { hourly: __( 'every hour', 'alastor' ), twicedaily: __( 'twice a day', 'alastor' ), daily: __( 'every day', 'alastor' ), weekly: __( 'every week', 'alastor' ), alastor_5min: __( 'every 5 minutes', 'alastor' ), alastor_15min: __( 'every 15 minutes', 'alastor' ), alastor_30min: __( 'every 30 minutes', 'alastor' ), alastor_monthly: __( 'every 30 days', 'alastor' ), off: __( 'off', 'alastor' ), '': __( 'off', 'alastor' ) } );

function Loopback() {
	const [ result, setResult ] = useState( null );
	const test = useAction( () => api.post( '/diagnostics/loopback' ) );
	return (
		<div className="al-stack">
			<div className="al-row"><Button icon="play" busy={ test.busy } onClick={ () => test.run().then( setResult, toast.error ) }>{ __( 'Test background requests', 'alastor' ) }</Button></div>
			{ result && <Notice live tone={ result.ok ? 'ok' : 'warning' } title={ result.message }>{ sprintf( /* translators: %s: milliseconds */ __( 'Answer after %s ms', 'alastor' ), fmt.number( result.ms ) ) }</Notice> }
		</div>
	);
}

function DiagnosticsScreen() {
	const state = useApi( '/diagnostics' );
	const clear = useAction( () => api.post( '/diagnostics/clear' ) );
	const save = useAction( () => api.download( '/diagnostics/export' ) );
	return (
		<Page
			title={ __( 'Diagnostics', 'alastor' ) } intro={ __( 'How ALASTOR itself is doing on this server.', 'alastor' ) }
			actions={ <><Button icon="refresh" busy={ state.refreshing } onClick={ () => state.reload() }>{ __( 'Check again', 'alastor' ) }</Button><Button icon="download" busy={ save.busy } onClick={ () => save.run().catch( toast.error ) }>{ __( 'Export for support', 'alastor' ) }</Button></> }
			meta={ <span className="al-dim">{ __( 'The export holds what you see here. Secrets and server paths are removed. Read it before you share it: it names your plugins, theme and versions.', 'alastor' ) }</span> }
		>
			<Load state={ state }>
				{ ( d ) => {
					const bad = problems( d );
					const late = d.cron.filter( ( c ) => c.overdue ).length;
					const stuck = d.jobs.filter( ( j ) => j.state === 'stale' ).length;
					return (
						<>
							<div className="al-stack al-stack--tight">{ bad.length ? bad.map( ( p, i ) => <Notice key={ i } tone={ p.tone } title={ p.title }>{ p.text }</Notice> ) : <Notice tone="ok" title={ __( 'No problem found', 'alastor' ) }>{ __( 'All parts started, the tables exist and scheduled tasks are on time.', 'alastor' ) }</Notice> }</div>
							<Folds>
								<Fold level={ 2 } title={ __( 'Scheduled tasks', 'alastor' ) } force={ late > 0 } tone={ late ? 'medium' : undefined } now={ late ? sprintf( /* translators: 1: number, 2: number */ __( 'Late: %1$s of %2$s.', 'alastor' ), fmt.number( late ), fmt.number( d.cron.length ) ) : sprintf( /* translators: %s: number */ _n( '%s task, on time.', '%s tasks, all on time.', d.cron.length, 'alastor' ), fmt.number( d.cron.length ) ) }>
									<DataTable label={ __( 'Scheduled tasks', 'alastor' ) } rows={ d.cron } rowKey="hook" perPage={ 10 } dense rowLabel={ ( r ) => r.hook } columns={ [
									{ id: 'hook', label: __( 'Task', 'alastor' ), mono: true }, { id: 'interval', label: __( 'Runs', 'alastor' ), width: 170, priority: 2, render: ( r ) => EVERY()[ r.interval ] || r.interval },
									{ id: 'next_at', label: __( 'Next', 'alastor' ), width: 200, render: ( r ) => ( r.next_at ? <><Time value={ r.next_at } />{ r.overdue && <> <Tag plain tone="medium" shape="medium">{ __( 'late', 'alastor' ) }</Tag></> }</> : <span className="al-dim">{ __( 'not planned', 'alastor' ) }</span> ) },
								] } />
								</Fold>
								<Fold level={ 2 } title={ __( 'Background work', 'alastor' ) } force={ stuck > 0 } tone={ stuck ? 'medium' : undefined } about={ __( 'Scans continue through requests that the site sends to itself.', 'alastor' ) } now={ stuck ? sprintf( /* translators: %s: number */ __( 'Stopped responding: %s.', 'alastor' ), fmt.number( stuck ) ) : d.jobs.length ? sprintf( /* translators: %s: such as "3 minutes ago" */ __( 'The newest job gave a sign of life %s.', 'alastor' ), fmt.relative( d.jobs[ 0 ].heartbeat_at ) ) : __( 'No job has run yet.', 'alastor' ) }>
									<div className="al-stack al-stack--loose">
								<Loopback />
								<DataTable label={ __( 'Newest jobs', 'alastor' ) } rows={ d.jobs } perPage={ 10 } empty={ <Empty compact title={ __( 'No job has run yet', 'alastor' ) } /> } rowLabel={ ( r ) => r.type } columns={ [
									{ id: 'id', label: __( 'Job', 'alastor' ), width: 64, render: ( r ) => `#${ r.id }` }, { id: 'type', label: __( 'Kind', 'alastor' ), mono: true },
									{ id: 'state', label: __( 'State', 'alastor' ), width: 130, render: ( r ) => <><Status value={ r.state } />{ r.error && <p className="al-dim">{ r.error }</p> }</> }, { id: 'heartbeat_at', label: __( 'Last sign of life', 'alastor' ), width: 160, priority: 2, render: ( r ) => <Time value={ r.heartbeat_at } /> },
								] } />
								</div>
								</Fold>
								<Fold level={ 2 } title={ __( 'Server', 'alastor' ) } now={ `ALASTOR ${ d.versions.alastor }, WordPress ${ d.versions.wordpress }, PHP ${ d.versions.php }` }>
									<div className="al-columns">
										<KeyValue items={ [
									{ label: 'ALASTOR', value: d.versions.alastor }, { label: 'WordPress', value: d.versions.wordpress }, { label: 'PHP', value: `${ d.versions.php } (${ d.php.interface })` },
									{ label: __( 'Database', 'alastor' ), value: d.versions.database }, { label: __( 'Web server', 'alastor' ), value: d.versions.server }, { label: __( 'Theme', 'alastor' ), value: d.versions.theme },
								] } />
										<KeyValue showEmpty items={ [
									{ label: __( 'Memory limit', 'alastor' ), value: d.php.memory_limit }, { label: __( 'Time limit', 'alastor' ), value: d.php.max_execution_time ? fmt.duration( d.php.max_execution_time ) : __( 'none', 'alastor' ) },
									{ label: __( 'Kind of site', 'alastor' ), value: d.wordpress.environment }, { label: __( 'Network of sites', 'alastor' ), value: yes( d.wordpress.multisite ) },
									{ label: __( 'Object cache', 'alastor' ), value: yes( d.wordpress.object_cache ) }, { label: __( 'Vault outside the web folder', 'alastor' ), value: yes( d.vault.outside_web_root ) },
								] } />
									</div>
								</Fold>
								<Fold level={ 2 } title={ __( 'Parts of ALASTOR', 'alastor' ) } force={ d.module_errors.length > 0 } tone={ d.module_errors.length ? 'critical' : undefined } now={ d.module_errors.length ? sprintf( /* translators: %s: number */ __( 'Did not start: %s.', 'alastor' ), fmt.number( d.module_errors.length ) ) : sprintf( /* translators: %s: number */ _n( '%s part started.', '%s parts started.', d.modules.length, 'alastor' ), fmt.number( d.modules.length ) ) }>
									<KeyValue items={ d.modules.map( ( m ) => ( { label: m.id, value: Object.keys( m.rules || {} ).length ? sprintf( /* translators: %s: version numbers */ __( 'started, rules %s', 'alastor' ), [ ...new Set( Object.values( m.rules ).map( ( v ) => ( typeof v === 'object' ? v.version : v ) ) ) ].join( ', ' ) ) : __( 'started', 'alastor' ) } ) ) } />
								</Fold>
								<Fold level={ 2 } title={ __( 'Database tables', 'alastor' ) } force={ d.tables_missing.length > 0 } tone={ d.tables_missing.length ? 'critical' : undefined } now={ d.tables_missing.length ? sprintf( /* translators: %s: number */ __( 'Missing: %s.', 'alastor' ), fmt.number( d.tables_missing.length ) ) : sprintf( /* translators: %s: number */ _n( '%s table.', '%s tables.', d.tables.length, 'alastor' ), fmt.number( d.tables.length ) ) }>
									<KeyValue items={ d.tables.map( ( t ) => ( { label: t.name, value: sprintf( /* translators: %s: number */ _n( '%s row', '%s rows', t.rows, 'alastor' ), fmt.number( t.rows ) ) } ) ) } />
								</Fold>
								<Fold level={ 2 } title={ __( 'Internal errors', 'alastor' ) } about={ __( 'The last 50. An entry here means that one step failed, not that the site is unsafe.', 'alastor' ) } now={ d.errors.length ? sprintf( /* translators: %s: number */ _n( '%s entry.', '%s entries.', d.errors.length, 'alastor' ), fmt.number( d.errors.length ) ) : __( 'None.', 'alastor' ) }>
									<div className="al-stack">
										{ d.errors.length ? <DataTable label={ __( 'Internal errors', 'alastor' ) } rows={ d.errors.map( ( e, i ) => ( { ...e, id: i } ) ) } perPage={ 10 } rowLabel={ ( r ) => r.where } detail={ ( r ) => <Code block>{ r.text }</Code> } columns={ [
									{ id: 'where', label: __( 'Where', 'alastor' ), mono: true, width: 190 }, { id: 'text', label: __( 'Error', 'alastor' ), priority: 2, render: ( r ) => <span className="al-mono">{ r.text.length > 140 ? r.text.slice( 0, 140 ) + '\u2026' : r.text }</span> },
									{ id: 'count', label: __( 'Times', 'alastor' ), align: 'end', width: 80, priority: 3 }, { id: 'last_at', label: __( 'Last', 'alastor' ), width: 130, render: ( r ) => <Time value={ r.last_at } /> },
								] } /> : <p className="al-dim">{ __( 'None.', 'alastor' ) }</p> }
										{ ( d.errors.length > 0 || d.module_errors.length > 0 ) && <div><Button size="sm" busy={ clear.busy } onClick={ () => clear.run().then( () => {
								invalidate( '/diagnostics' );
								toast.ok( __( 'List cleared. Parts that did not start get another try.', 'alastor' ) );
							}, toast.error ) }>{ __( 'Clear and try again', 'alastor' ) }</Button></div> }
									</div>
								</Fold>
							</Folds>
						</>
					);
				} }
			</Load>
		</Page>
	);
}

export default { id: 'diagnostics', group: 'configuration', order: 70, label: __( 'Diagnostics', 'alastor' ), icon: 'diagnostics', component: DiagnosticsScreen, keywords: 'health errors queue cron support environment version' };
