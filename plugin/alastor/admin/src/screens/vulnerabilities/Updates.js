/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Checkbox, ConfirmAction, DataTable, Empty, JobProgress, KeyValue, Link, Load, Notice, Page, Section, SettingsForm, Severity, Tag, Time, api, fmt, invalidate, toast, useAction, useApi, useJob } from '../../kit';

const VERDICTS = { soon: [ 'high', 'high' ], look: [ 'medium', 'medium' ], none: [ 'neutral', 'info' ] };
const STATES = () => ( {
	ok: [ 'ok', 'ok', __( 'Installed', 'alastor' ) ],
	broken: [ 'critical', 'cross', __( 'Something broke', 'alastor' ) ],
	unknown: [ 'medium', 'ask', __( 'Could not be checked', 'alastor' ) ],
	waiting: [ 'medium', 'ask', __( 'Check follows', 'alastor' ) ],
	updating: [ 'medium', 'ask', __( 'Not finished', 'alastor' ) ],
	failed: [ 'medium', 'cross', __( 'Not installed', 'alastor' ) ],
	interrupted: [ 'critical', 'cross', __( 'Stopped in the middle', 'alastor' ) ],
	undone: [ 'neutral', 'ok', __( 'Went back', 'alastor' ) ],
	undo_failed: [ 'critical', 'cross', __( 'Going back did not finish', 'alastor' ) ],
} );
const BAD = [ 'broken', 'interrupted', 'undo_failed' ];
const page = ( key ) => `/vulnerabilities/updates/${ key }`;
const refresh = () => invalidate( '/safe-update', '/vulnerabilities', '/findings', '/overview', '/backup' );

const State = ( { value } ) => {
	const [ tone, shape, label ] = STATES()[ value ] || STATES().unknown;
	return <Tag plain tone={ tone } shape={ shape }>{ label }</Tag>;
};

const GoBack = ( { record: r, size } ) => (
	<ConfirmAction size={ size } variant="primary" icon="undo" path={ `/safe-update/${ r.key }/undo` } about={ r.name } label={ __( 'Go back to the version before', 'alastor' ) } title={ sprintf( /* translators: 1: name, 2: version */ __( 'Go back to %1$s %2$s?', 'alastor' ), r.name, r.from ) } onDone={ refresh } />
);

/** What runs now, and how the last one ended. A broken update has its own message with the button. */
function Running( { runs, onlyOpen } ) {
	return runs.map( ( run, i ) => ( run.open || ( ! onlyOpen && run.job?.summary?.state !== 'broken' && run.job && Date.now() / 1000 - ( run.job.finished_at || 0 ) < 600 && run.job.state !== 'cancelled' ) ) && (
		<JobProgress key={ i } run={ run } unit={ __( 'files', 'alastor' ) }>
			{ ( job ) => job.summary?.text && (
				<Notice tone={ ! job.summary.ok ? 'warning' : ( job.summary.state === 'unknown' ? 'info' : 'success' ) } live actions={ job.summary.key && <Button size="sm" href={ `#${ page( job.summary.key ) }` }>{ __( 'Show the result', 'alastor' ) }</Button> }>{ job.summary.text }</Notice>
			) }
		</JobProgress>
	) );
}

const useRuns = () => {
	const again = { onFinish: refresh };
	return [ useJob( { type: 'backup.update' }, again ), useJob( { type: 'backup.undo' }, again ) ];
};

function Waiting( { item: u, shop, busy, blocked } ) {
	const [ database, setDatabase ] = useState( false );
	const [ tone, shape ] = VERDICTS[ u.verdict ];
	const signs = u.signs.filter( ( s ) => s.level !== 'note' );
	const notes = u.signs.filter( ( s ) => s.level === 'note' );
	const may = ! u.stopped && ! u.own && ! blocked;
	return (
		<li className="al-vulnerabilities-hole">
			<div className="al-row"><strong>{ u.name }</strong><span className="al-mono">{ u.version } → { u.update }</span><Tag tone={ tone } shape={ shape }>{ u.label }</Tag></div>
			{ u.holes.length > 0 && <div className="al-row">{ u.holes.map( ( h ) => <span key={ h.id } className="al-row">{ h.severity && <Severity level={ h.severity } /> }<span className="al-mono">{ h.id }</span>{ h.exploited && <Tag tone="critical" shape="critical">{ __( 'Used in real attacks', 'alastor' ) }</Tag> }</span> ) }</div> }
			{ signs.length > 0 && <ul className="al-bullets">{ signs.map( ( s ) => <li key={ s.id }>{ s.text }</li> ) }</ul> }
			{ notes.length > 0 && <ul className="al-bullets al-dim">{ notes.map( ( s ) => <li key={ s.id }>{ s.text }</li> ) }</ul> }
			{ u.own && <p className="al-dim">{ __( 'ALASTOR cannot replace itself while it is working. Update it on the Plugins page of WordPress.', 'alastor' ) }</p> }
			{ may && (
				<>
					<Checkbox checked={ database } onChange={ setDatabase } label={ sprintf( /* translators: %s: name */ __( 'Also save the database before %s', 'alastor' ), u.name ) } help={ u.kind === 'core' || ( shop && u.signs.some( ( s ) => s.id === 'shop' ) ) ? __( 'Worth it here: this update may change tables. It takes longer.', 'alastor' ) : __( 'Takes longer. Useful when the update changes tables.', 'alastor' ) } />
					<div><ConfirmAction size="sm" variant="primary" icon="refresh" disabled={ busy } path="/safe-update/run" args={ { component: u.id, database } } about={ u.name } label={ __( 'Update with a copy', 'alastor' ) } title={ sprintf( /* translators: 1: name, 2: version */ __( 'Update %1$s to %2$s?', 'alastor' ), u.name, u.update ) } onDone={ refresh } /></div>
				</>
			) }
		</li>
	);
}

export function Updates() {
	const state = useApi( '/safe-update' );
	const runs = useRuns();
	return (
		<div className="al-stack al-stack--loose">
			<Running runs={ runs } />
			<Load state={ state }>
				{ ( d ) => (
					<>
						{ d.blocked && <Notice tone="warning" title={ __( 'No copy can be made here', 'alastor' ) }>{ d.blocked }</Notice> }
						{ d.records.filter( ( r ) => d.open.includes( r.key ) ).slice( 0, 3 ).map( ( r ) => (
							<Notice key={ r.key } tone="danger" title={ sprintf( /* translators: 1: name, 2: version */ __( 'After the update of %1$s to %2$s', 'alastor' ), r.name, r.to ) } actions={ <><Button size="sm" href={ `#${ page( r.key ) }` }>{ __( 'Show what was found', 'alastor' ) }</Button>{ r.can_undo && <GoBack record={ r } size="sm" /> }</> }>
								{ r.problems.length ? r.problems.join( ' ' ) : r.text }
							</Notice>
						) ) }
						<Section title={ __( 'Waiting updates', 'alastor' ) } description={ __( 'Signs from what this site knows already. They cannot say that nothing will go wrong. A known hole is a reason to update soon, not to wait.', 'alastor' ) }>
							{ d.items.length ? (
								<ul className="al-vulnerabilities-holes">{ d.items.map( ( u ) => <Waiting key={ u.id } item={ u } shop={ d.shop } busy={ runs.some( ( r ) => r.open ) } blocked={ d.blocked } /> ) }</ul>
							) : <Empty compact title={ __( 'WordPress knows of no waiting update', 'alastor' ) }>{ d.looked && <>{ __( 'It last looked:', 'alastor' ) } <Time value={ d.looked } /></> }</Empty> }
							<p className="al-dim"><Link to={ d.url }>{ __( 'Open the Updates page of WordPress', 'alastor' ) }</Link></p>
						</Section>
						{ d.records.length > 0 && (
							<Section title={ __( 'Updates before', 'alastor' ) }>
								<DataTable label={ __( 'Updates before', 'alastor' ) } rows={ d.records.map( ( r ) => ( { ...r, id: r.key } ) ) } perPage={ 10 } rowLabel={ ( r ) => r.name } columns={ [
									{ id: 'name', label: __( 'Part', 'alastor' ), lines: 2, render: ( r ) => <Link to={ page( r.key ) }>{ r.name }</Link> },
									{ id: 'state', label: __( 'Result', 'alastor' ), render: ( r ) => <State value={ r.state } /> },
									{ id: 'version', label: __( 'Version', 'alastor' ), priority: 2, mono: true, render: ( r ) => `${ r.from } → ${ r.to }` },
									{ id: 'copy', label: __( 'Way back', 'alastor' ), priority: 3, render: ( r ) => r.can_undo ? __( 'yes', 'alastor' ) : <span className="al-dim">{ __( 'no', 'alastor' ) }</span> },
									{ id: 'at', label: __( 'When', 'alastor' ), priority: 2, width: 130, render: ( r ) => <Time value={ r.at } /> },
								] } />
							</Section>
						) }
						<Section title={ __( 'Updates made in the usual way', 'alastor' ) } description={ d.copy ? __( 'ALASTOR makes a copy before these updates. This is set under Backups.', 'alastor' ) : __( 'ALASTOR makes no copy before these updates now. Switch it on in the backup settings, then you can go back from them too.', 'alastor' ) }>
							<SettingsForm module="safe_update" onSaved={ refresh } fields={ [
								{ id: 'check_after', type: 'switch', label: __( 'Check the site after each update', 'alastor' ), help: __( 'Opens a few pages before and after an update on the Plugins or Updates page, and after automatic ones. Each update takes up to a minute longer. If the login or the admin area no longer opens and a copy exists, ALASTOR goes back by itself.', 'alastor' ) },
								{ id: 'keep_days', type: 'number', label: __( 'Keep the copies for', 'alastor' ), unit: __( 'days', 'alastor' ), min: 1, max: 365, width: 150 },
								{ id: 'max_mb', type: 'number', label: __( 'Space for all these copies', 'alastor' ), unit: 'MB', min: 50, max: 1048576, width: 170, help: __( 'The oldest copies are deleted first. The newest one may be larger than this. The numbers in the backup settings do not count for them.', 'alastor' ) },
							] } />
						</Section>
					</>
				) }
			</Load>
		</div>
	);
}

const SEEN = () => ( {
	same: [ 'ok', 'ok', __( 'As before', 'alastor' ) ],
	worse: [ 'critical', 'cross', __( 'Worse than before', 'alastor' ) ],
	already: [ 'neutral', 'info', __( 'Had an error before too', 'alastor' ) ],
	open: [ 'neutral', 'ask', __( 'Could not be checked', 'alastor' ) ],
} );

export function UpdateRecord( { id } ) {
	const state = useApi( `/safe-update/${ id }` );
	const runs = useRuns();
	const busy = runs.some( ( r ) => r.open );
	const again = useAction( () => api.post( `/safe-update/${ id }/check`, {}, { timeout: 180000 } ) );
	const r = state.data;
	return (
		<Page
			title={ r ? sprintf( /* translators: 1: name, 2: version */ __( 'Update of %1$s to %2$s', 'alastor' ), r.name, r.to ) : __( 'Update', 'alastor' ) }
			back={ { to: '/vulnerabilities/updates', label: __( 'Updates', 'alastor' ) } }
			meta={ r && <State value={ r.state } /> }
		>
			<Running runs={ runs } onlyOpen />
			<Load state={ state }>
				{ ( d ) => (
					<div className="al-stack al-stack--loose">
						<Notice tone={ BAD.includes( d.state ) ? 'danger' : ( d.state === 'ok' ? 'success' : 'info' ) } title={ d.text }>
							{ d.problems.length > 0 && d.state !== 'undone' && <ul className="al-bullets">{ d.problems.map( ( p, i ) => <li key={ i } className="al-vulnerabilities-wrap">{ p }</li> ) }</ul> }
							{ d.undo?.problems.length > 0 && <ul className="al-bullets">{ d.undo.problems.map( ( p, i ) => <li key={ i } className="al-vulnerabilities-wrap">{ p }</li> ) }</ul> }
							{ d.together && d.state === 'broken' && <p>{ d.together }</p> }
							{ d.off && <p>{ d.off }</p> }
							{ d.error && <p className="al-vulnerabilities-wrap">{ d.error }</p> }
						</Notice>
						<div className="al-row">
							{ d.can_undo && ! busy && <GoBack record={ d } /> }
							{ [ 'ok', 'broken', 'unknown', 'waiting' ].includes( d.state ) && <Button icon="refresh" busy={ again.busy } disabled={ busy } onClick={ () => again.run().then( refresh, toast.error ) }>{ __( 'Check the pages again', 'alastor' ) }</Button> }
						</div>
						{ ! d.can_undo && d.state !== 'undone' && d.state !== 'failed' && <p className="al-dim">{ d.why_not }</p> }
						{ d.pages.length > 0 && (
							<Section title={ d.state === 'undone' ? __( 'Pages after the update, before going back', 'alastor' ) : __( 'Pages before and after the update', 'alastor' ) } description={ __( 'Opened like a visitor who is not logged in. No order was placed, and nothing was paid.', 'alastor' ) }>
								<DataTable label={ __( 'Pages', 'alastor' ) } rows={ d.pages } rowLabel={ ( p ) => p.name } columns={ [
									{ id: 'name', label: __( 'Page', 'alastor' ), render: ( p ) => p.name },
									{ id: 'result', label: __( 'Result', 'alastor' ), render: ( p ) => {
										const [ tone, shape, label ] = SEEN()[ p.result ];
										return <Tag plain tone={ tone } shape={ shape }>{ label }</Tag>;
									} },
									{ id: 'before', label: __( 'Before', 'alastor' ), priority: 2, mono: true, render: ( p ) => p.before || __( 'no answer', 'alastor' ) },
									{ id: 'after', label: __( 'After', 'alastor' ), priority: 2, mono: true, render: ( p ) => p.after || ( p.id === 'payment' && p.result !== 'open' ? __( 'none', 'alastor' ) : __( 'no answer', 'alastor' ) ) },
								] } />
							</Section>
						) }
						{ d.errors.length > 0 && (
							<Section title={ __( 'Errors that stopped PHP since the update', 'alastor' ) } description={ __( 'Noted for three days after an update. They can come from another part.', 'alastor' ) }>
								<ul className="al-vulnerabilities-holes">{ d.errors.map( ( e, i ) => (
									<li key={ i } className="al-vulnerabilities-hole">
										<span className="al-vulnerabilities-wrap">{ e.text }</span>
										<span className="al-dim al-vulnerabilities-wrap"><span className="al-mono">{ e.file }:{ e.line }</span> { e.page } { sprintf( /* translators: %s: number */ _n( '%s time', '%s times', e.n, 'alastor' ), fmt.number( e.n ) ) }, <Time value={ e.last } /></span>
									</li>
								) ) }</ul>
							</Section>
						) }
						<Section title={ __( 'Details', 'alastor' ) }>
							<KeyValue items={ [
								{ label: __( 'Version before', 'alastor' ), value: d.from },
								{ label: __( 'Version now', 'alastor' ), value: d.installed || '?' },
								{ label: __( 'Updated', 'alastor' ), value: <><Time value={ d.at } />{ d.by && `, ${ d.by }` }</> },
								{ label: __( 'Copy of the version before', 'alastor' ), value: d.copy && <Link to={ `/backups/${ d.copy.id }` }>{ d.copy.database ? __( 'files and database', 'alastor' ) : __( 'files', 'alastor' ) }, { fmt.bytes( d.copy.size ) }</Link> },
								{ label: __( 'Kept until', 'alastor' ), value: d.copy?.until && fmt.date( d.copy.until ) },
								{ label: __( 'Went back', 'alastor' ), value: d.undo?.at && <Time value={ d.undo.at } /> },
							] } />
							<p className="al-dim">{ __( 'If the admin area does not open at all, this page cannot help. WordPress then sends its administrator a mail with a link for a recovery mode, where you can switch the broken plugin off. After that this page opens again.', 'alastor' ) }</p>
						</Section>
					</div>
				) }
			</Load>
		</Page>
	);
}
