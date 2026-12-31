/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, _n, sprintf } from '@wordpress/i18n';
import {
	Button, Cell, ConfirmAction, DataTable, Empty, Filter, KeyValue, Link, Load, Notice, Page, Search, Section, SettingsForm,
	Status, Tabs, Time, Toolbar, api, boot, fmt, go, invalidate, toast, useAction, useApi, useRoute,
} from '../../kit';
import { answerQuestions } from './question';
import './style.scss';

answerQuestions();

const refresh = () => invalidate( '/session-guard', '/settings/session_guard', '/overview' );

const Credit = () => <a href="https://db-ip.com" target="_blank" rel="noreferrer">IP Geolocation by DB-IP</a>;

let names;
const country = ( code ) => {
	try {
		names = names || new Intl.DisplayNames( [ ( boot.site?.locale || 'en' ).replace( '_', '-' ), 'en' ], { type: 'region' } );
		return code ? names.of( code ) : '';
	} catch {
		return code;
	}
};
const where = ( r ) => [ r.network, country( r.country ) ].filter( Boolean ).join( ', ' );

const OUTCOMES = () => ( {
	would_ask: { mark: 'monitor', text: __( 'Would have been paused', 'alastor' ) },
	asked: { mark: 'attention', text: __( 'Paused', 'alastor' ) },
	would_confirm: { mark: 'monitor', text: __( 'Would have been asked', 'alastor' ) },
	held: { mark: 'attention', text: __( 'Asked before an action', 'alastor' ) },
	confirmed: { mark: 'ok', text: __( 'Confirmed', 'alastor' ) },
	wrong: { mark: 'problem', text: __( 'Wrong answer', 'alastor' ) },
	ended: { mark: 'closed', text: __( 'Ended after wrong answers', 'alastor' ) },
	noted: { mark: 'unknown', text: __( 'Unusual, below the limit', 'alastor' ) },
} );

const Reasons = ( { items } ) => (
	<ul className="al-bullets">
		{ items.map( ( r ) => <li key={ r.code }>{ r.text } <span className="al-dim">{ sprintf( /* translators: %s: points, such as +25. */ __( '%s points', 'alastor' ), r.points > 0 ? `+${ r.points }` : r.points ) }</span></li> ) }
	</ul>
);

function Part( { part, mode, title, description, words, counts } ) {
	const change = useAction( ( to ) => api.post( '/session-guard/mode', { part, mode: to } ) );
	const to = ( next ) => change.run( next ).then( refresh, toast.error );
	return (
		<Section title={ title } description={ description } actions={ <>
			{ mode === 'off' && <Button busy={ change.busy } onClick={ () => to( 'watch' ) }>{ __( 'Start watching', 'alastor' ) }</Button> }
			{ mode === 'watch' && <ConfirmAction path="/session-guard/enforce" args={ { part } } label={ __( 'Start asking', 'alastor' ) } title={ words.title } onDone={ refresh } /> }
			{ mode === 'enforce' && <Button busy={ change.busy } onClick={ () => to( 'watch' ) }>{ __( 'Only watch', 'alastor' ) }</Button> }
			{ mode !== 'off' && <Button variant="quiet" busy={ change.busy } onClick={ () => to( 'off' ) }>{ __( 'Switch off', 'alastor' ) }</Button> }
		</> }>
			<div className="al-stack">
				<Status value={ { off: 'off', watch: 'monitor', enforce: 'on' }[ mode ] }>{ words[ mode ] }</Status>
				{ mode !== 'off' && <p className="al-dim">{ counts.some( ( c ) => c[ 1 ].times > 0 ) ? <>{ counts.map( ( [ text, n ] ) => sprintf( text, fmt.number( n.times ), fmt.number( n.users ) ) ).join( ' ' ) } <Link to="/session-guard/record">{ __( 'Open the record', 'alastor' ) }</Link></> : __( 'Nothing to report from the last 7 days.', 'alastor' ) }</p> }
			</div>
		</Section>
	);
}

function Guard() {
	const state = useApi( '/session-guard' );
	return (
		<Load state={ state }>
			{ ( d ) => (
				<>
					{ d.disabled && <Notice tone="warning" title={ __( 'Nothing is watched at the moment', 'alastor' ) }><p>{ __( 'ALASTOR_DISABLE is set in wp-config.php.', 'alastor' ) }</p></Notice> }
					{ d.proxy && <Notice tone="warning" title={ __( 'ALASTOR cannot see where people come from', 'alastor' ) } actions={ <Button size="sm" href="/settings">{ __( 'Open settings', 'alastor' ) }</Button> }><p>{ sprintf( /* translators: %s: HTTP header. */ __( 'Requests carry the header %s, so there is a proxy in front of the site. Enter it as a trusted proxy. Until then only the browser is compared.', 'alastor' ), d.proxy ) }</p></Notice> }
					<Part part="sessions" mode={ d.settings.mode } title={ __( 'Sudden changes', 'alastor' ) }
						description={ __( 'Someone who steals a login cookie is signed in without a password. ALASTOR compares each session with the browser and place where it began.', 'alastor' ) }
						words={ {
							title: __( 'Pause sessions that suddenly change?', 'alastor' ),
							off: __( 'Off. Sessions are not compared.', 'alastor' ),
							watch: __( 'Watching. Unusual changes are recorded, nobody is asked.', 'alastor' ),
							enforce: __( 'On. A session that suddenly changes is paused until its user confirms.', 'alastor' ),
						} }
						counts={ d.settings.mode === 'enforce'
							? [ [ /* translators: 1: number of times, 2: number of users */ __( 'Paused in 7 days: %1$s (users: %2$s).', 'alastor' ), d.week.asked ], [ /* translators: 1: number of times, 2: number of users */ __( 'Confirmed by the user: %1$s (users: %2$s).', 'alastor' ), d.week.confirmed ] ]
							: [ [ /* translators: 1: number of times, 2: number of users */ __( 'Would have been paused in 7 days: %1$s (users: %2$s).', 'alastor' ), d.week.would_ask ], [ /* translators: 1: number of times, 2: number of users */ __( 'Unusual, but below the limit: %1$s (users: %2$s).', 'alastor' ), d.week.noted ] ] } />
					<Part part="actions" mode={ d.settings.actions_mode } title={ __( 'Important actions', 'alastor' ) }
						description={ __( 'An intruder with a stolen cookie wants to add an administrator or a plugin. These actions can ask for the password or second step first.', 'alastor' ) }
						words={ {
							title: __( 'Ask before important actions?', 'alastor' ),
							off: __( 'Off. No action asks for a confirmation.', 'alastor' ),
							watch: __( 'Watching. ALASTOR records when it would have asked.', 'alastor' ),
							enforce: sprintf( /* translators: %d: minutes. */ __( 'On. A confirmation or sign-in counts for %d minutes.', 'alastor' ), d.settings.minutes ),
						} }
						counts={ d.settings.actions_mode === 'enforce' ? [ [ /* translators: 1: number of times, 2: number of users */ __( 'Asked before an action in 7 days: %1$s (users: %2$s).', 'alastor' ), d.week.held ] ] : [ [ /* translators: 1: number of times, 2: number of users */ __( 'Would have been asked in 7 days: %1$s (users: %2$s).', 'alastor' ), d.week.would_confirm ] ] } />
					<Section title={ __( 'What ALASTOR can compare', 'alastor' ) }>
						<KeyValue items={ [
							{ label: __( 'Browser and system', 'alastor' ), value: d.knows.https ? __( 'Yes, with the details browsers send over HTTPS', 'alastor' ) : __( 'Partly. Browsers send more details only over HTTPS.', 'alastor' ) },
							{ label: __( 'Country', 'alastor' ), value: d.knows.country ? __( 'Yes, from data on this server', 'alastor' ) : <>{ __( 'No.', 'alastor' ) } <Link to="/geo">{ __( 'Switch on country data', 'alastor' ) }</Link></> },
							{ label: __( 'Network', 'alastor' ), value: d.knows.network ? __( 'Yes, from data on this server', 'alastor' ) : <>{ __( 'No. Only the range of the address is compared.', 'alastor' ) } <Link to="/networks">{ __( 'Switch on network data', 'alastor' ) }</Link></> },
							{ label: __( 'Record since', 'alastor' ), value: d.since ? <Time value={ d.since } exact /> : __( 'Nothing recorded yet', 'alastor' ) },
							...( d.you ? [ { label: __( 'Your last confirmation', 'alastor' ), value: d.you.confirmed_until ? sprintf( /* translators: %s: time. */ __( 'Counts until %s', 'alastor' ), fmt.time( d.you.confirmed_until ) ) : __( 'None that still counts', 'alastor' ) } ] : [] ),
						] } />
						<p className="al-dim al-session-guard-note">{ __( 'An attacker who copies all cookies and imitates your browser in your own network is not noticed. A guard for sessions does not replace two-step login or a clean computer.', 'alastor' ) }</p>
					</Section>
				</>
			) }
		</Load>
	);
}

function Sessions() {
	const state = useApi( '/session-guard/sessions' );
	return (
		<Load state={ state }>
			{ ( d ) => (
				<div>
					<DataTable label={ __( 'Watched sessions', 'alastor' ) } rows={ d.items } rowLabel={ ( r ) => r.user } sort={ { by: 'seen_at', dir: 'desc' } }
						empty={ <Empty title={ __( 'No session is watched yet', 'alastor' ) }><p>{ __( 'A session appears here with its next request, when the guard is on and covers its user.', 'alastor' ) }</p></Empty> }
						detail={ ( r ) => (
							<div className="al-stack">
								{ r.reasons.length > 0 && <Reasons items={ r.reasons } /> }
								<KeyValue items={ [
									{ label: __( 'Began', 'alastor' ), value: <Time value={ r.created_at } exact /> },
									{ label: __( 'Last confirmation', 'alastor' ), value: r.confirmed_at ? <Time value={ r.confirmed_at } exact /> : __( 'None', 'alastor' ) },
									{ label: __( 'Known browsers', 'alastor' ), value: fmt.number( r.browsers ) },
									{ label: __( 'Known places', 'alastor' ), value: fmt.number( r.places ) },
								] } />
								<div className="al-row">
									{ r.paused_at && <ConfirmAction size="sm" path="/session-guard/release" args={ { session: r.id } } label={ __( 'Let it go on', 'alastor' ) } title={ __( 'End the pause without a confirmation?', 'alastor' ) } danger onDone={ refresh } /> }
									<ConfirmAction size="sm" path="/session-guard/sessions/end" args={ { session: r.id } } label={ __( 'End session', 'alastor' ) } title={ __( 'End this session?', 'alastor' ) } danger onDone={ refresh } />
								</div>
							</div>
						) }
						columns={ [
							{ id: 'user', label: __( 'User', 'alastor' ), sortable: true, lines: 2, render: ( r ) => <Cell title={ r.user } detail={ r.current ? __( 'This session', 'alastor' ) : r.role } /> },
							{ id: 'paused_at', label: __( 'State', 'alastor' ), sortable: true, render: ( r ) => <Status value={ r.paused_at ? 'attention' : 'ok' }>{ r.paused_at ? __( 'Paused', 'alastor' ) : __( 'As usual', 'alastor' ) }</Status> },
							{ id: 'browser', label: __( 'Browser', 'alastor' ), priority: 2, render: ( r ) => r.browser },
							{ id: 'ip', label: __( 'Last address', 'alastor' ), priority: 3, lines: 2, render: ( r ) => <Cell title={ <span className="al-mono">{ r.ip }</span> } detail={ where( r ) } /> },
							{ id: 'seen_at', label: __( 'Last seen', 'alastor' ), sortable: true, priority: 2, nowrap: true, render: ( r ) => <Time value={ r.seen_at } /> },
						] } />
					{ d.items.some( ( r ) => r.country ) && <p className="al-dim al-session-guard-note"><Credit /></p> }
				</div>
			) }
		</Load>
	);
}

function Record() {
	const { query } = useRoute();
	const status = useApi( '/session-guard' );
	const words = OUTCOMES();
	const action = ( id ) => ( status.data ? status.data.actions.find( ( a ) => a.id === id )?.label || id : '' );
	const params = { search: query.search, outcome: query.outcome };
	const set = ( part ) => go( part, { replace: true } );
	return (
		<div>
			<Toolbar actions={ <ConfirmAction path="/session-guard/log/clear" label={ __( 'Delete entries', 'alastor' ) } title={ __( 'Delete the record?', 'alastor' ) } icon="trash" danger onDone={ refresh } /> }>
				<Search value={ query.search } onChange={ ( search ) => set( { search } ) } placeholder={ __( 'User, address or browser', 'alastor' ) } />
				<Filter label={ __( 'What happened', 'alastor' ) } multiple value={ query.outcome } onChange={ ( outcome ) => set( { outcome } ) } options={ Object.keys( words ).map( ( v ) => ( { value: v, label: words[ v ].text } ) ) } />
			</Toolbar>
			<DataTable label={ __( 'Record', 'alastor' ) } path="/session-guard/log" params={ params } syncUrl sort={ { by: 'last_at', dir: 'desc' } } rowLabel={ ( r ) => r.name }
				filtered={ !! ( query.search || query.outcome?.length ) } onClearFilters={ () => set( { search: '', outcome: '' } ) }
				empty={ <Empty art="book" title={ __( 'Nothing unusual was recorded', 'alastor' ) }><p>{ __( 'Entries appear when a session changes suddenly, or when an important action takes place.', 'alastor' ) }</p></Empty> }
				detail={ ( r ) => ( r.reasons.length ? <Reasons items={ r.reasons } /> : <p>{ r.what ? action( r.what ) : __( 'No further details.', 'alastor' ) }</p> ) }
				columns={ [
					{ id: 'name', label: __( 'User', 'alastor' ), sortable: true, lines: 2, render: ( r ) => <Cell title={ r.name } detail={ r.browser } /> },
					{ id: 'outcome', label: __( 'What happened', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ <Status value={ words[ r.outcome ]?.mark }>{ words[ r.outcome ]?.text || r.outcome }</Status> } detail={ r.what ? action( r.what ) : '' } /> },
					{ id: 'score', label: __( 'Points', 'alastor' ), sortable: true, priority: 4, align: 'end', render: ( r ) => ( r.reasons.length ? fmt.number( r.score ) : '' ) },
					{ id: 'ip', label: __( 'Address', 'alastor' ), priority: 3, lines: 2, render: ( r ) => <Cell title={ <span className="al-mono">{ r.ip }</span> } detail={ where( r ) } /> },
					{ id: 'hits', label: __( 'Times that day', 'alastor' ), sortable: true, priority: 4, align: 'end', render: ( r ) => fmt.number( r.hits ) },
					{ id: 'last_at', label: __( 'Last', 'alastor' ), sortable: true, priority: 2, nowrap: true, render: ( r ) => <Time value={ r.last_at } /> },
				] } />
			{ status.data?.knows.country && <p className="al-dim al-session-guard-note"><Credit /></p> }
		</div>
	);
}

const between = ( min, max ) => ( v ) => ( v >= min && v <= max ? '' : sprintf( /* translators: 1, 2: numbers. */ __( 'Enter %1$d to %2$d.', 'alastor' ), min, max ) );

function Settings() {
	const state = useApi( '/session-guard' );
	return (
		<Load state={ state }>
			{ ( d ) => <SettingsForm module="session_guard" onSaved={ refresh } fields={ [
				{ id: 'who', groupNow: ( v ) => ( { admins: __( 'Administrators.', 'alastor' ), staff: __( 'Everybody who can edit content or manage the site.', 'alastor' ), all: __( 'All users, customers too.', 'alastor' ) }[ v.who ] ), group: __( 'Who is covered', 'alastor' ), type: 'radio', label: __( 'Users', 'alastor' ), options: [
					{ value: 'admins', label: __( 'Administrators', 'alastor' ) },
					{ value: 'staff', label: __( 'Everybody who can edit content or manage the site', 'alastor' ) },
					{ value: 'all', label: __( 'All users, customers too', 'alastor' ), help: __( 'ALASTOR then stores browser and place for the sessions of customers. Mention that in your privacy policy.', 'alastor' ) },
				] },
				{ id: 'level', groupNow: ( v ) => ( { relaxed: __( 'Relaxed. Only very clear changes.', 'alastor' ), balanced: __( 'Balanced.', 'alastor' ), careful: __( 'Careful.', 'alastor' ) }[ v.level ] ), group: __( 'Sudden changes', 'alastor' ), type: 'radio', label: __( 'When to ask', 'alastor' ), options: [
					{ value: 'relaxed', label: __( 'Relaxed', 'alastor' ), help: sprintf( /* translators: %d: points. */ __( 'From %d points. Only very clear changes.', 'alastor' ), d.limits.relaxed ) },
					{ value: 'balanced', label: __( 'Balanced', 'alastor' ), help: sprintf( /* translators: %d: points. */ __( 'From %d points. A VPN, a journey, a mobile network or a browser update alone does not lead to a question.', 'alastor' ), d.limits.balanced ) },
					{ value: 'careful', label: __( 'Careful', 'alastor' ), help: sprintf( /* translators: %d: points. */ __( 'From %d points. With country and network data, a journey to another country leads to a question.', 'alastor' ), d.limits.careful ) },
				] },
				{ id: 'actions', groupNow: ( v ) => sprintf( /* translators: 1, 2: numbers */ __( 'Chosen: %1$s of %2$s.', 'alastor' ), d.actions.filter( ( a ) => v.actions?.includes( a.id ) ).length, d.actions.length ), group: __( 'Important actions', 'alastor' ), type: 'checks', label: __( 'Ask before', 'alastor' ), options: d.actions.map( ( a ) => ( { value: a.id, label: a.label, help: a.about } ) ) },
				{ id: 'minutes', group: __( 'Important actions', 'alastor' ), type: 'number', label: __( 'A confirmation counts for', 'alastor' ), unit: __( 'minutes', 'alastor' ), min: 5, max: 120, validate: between( 5, 120 ) },
				{ id: 'keep_days', groupNow: ( v ) => sprintf( /* translators: %s: number */ _n( 'Kept for %s day.', 'Kept for %s days.', Number( v.keep_days ), 'alastor' ), v.keep_days ), group: __( 'Record', 'alastor' ), type: 'number', label: __( 'Keep entries for', 'alastor' ), unit: __( 'days', 'alastor' ), min: 1, max: 180, validate: between( 1, 180 ) },
			] } /> }
		</Load>
	);
}

function SessionGuardScreen() {
	const tab = useRoute().parts[ 0 ] || 'guard';
	const View = { guard: Guard, sessions: Sessions, record: Record, settings: Settings }[ tab ] || Guard;
	const label = __( 'Session guard', 'alastor' );
	return (
		<Page title={ label } intro={ __( 'Notices when somebody else uses a login cookie, and asks again before changes that an intruder needs.', 'alastor' ) } tabs={ <Tabs label={ label } value={ tab } items={ [
			{ id: 'guard', label: __( 'Guard', 'alastor' ), to: '/session-guard' },
			{ id: 'sessions', label: __( 'Sessions', 'alastor' ), to: '/session-guard/sessions' },
			{ id: 'record', label: __( 'Record', 'alastor' ), to: '/session-guard/record' },
			{ id: 'settings', label: __( 'Settings', 'alastor' ), to: '/session-guard/settings' },
		] } /> }>
			<View />
		</Page>
	);
}

export default {
	id: 'session-guard', group: 'protection', order: 42, label: __( 'Session guard', 'alastor' ), icon: 'user', component: SessionGuardScreen,
	keywords: 'cookie theft hijack session confirm password sudo reauthenticate stolen',
	pages: [ { to: '/session-guard/sessions', label: __( 'Watched sessions', 'alastor' ) }, { to: '/session-guard/record', label: __( 'Session record', 'alastor' ) }, { to: '/session-guard/settings', label: __( 'Session guard settings', 'alastor' ) } ],
};
