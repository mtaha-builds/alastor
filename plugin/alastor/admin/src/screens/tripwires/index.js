/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Cell, ConfirmAction, DataTable, Empty, Filter, Link, Load, Notice, Page, Section, SettingsForm, Tabs, Tag, Time, Toolbar, Wire, api, fmt, invalidate, named, toast, useAction, useApi, useRoute } from '../../kit';
import './style.scss';

const TEXT = () => ( {
	names: { title: __( 'Decoy user names', 'alastor' ), about: __( 'Names that no account has. Whoever tries to sign in with one is guessing.', 'alastor' ), what: __( 'Names', 'alastor' ) },
	file: { title: __( 'Decoy file', 'alastor' ), about: __( 'A harmless file with a random name in the folder wp-content. Nothing uses it, so a change, a deletion or a visit is a sign.', 'alastor' ), what: __( 'File', 'alastor' ) },
	setting: { title: __( 'Decoy setting', 'alastor' ), about: __( 'A database entry that looks like an old API key. The value is random and opens nothing. A change is a sign, and so is anybody who sends the value to this site.', 'alastor' ), what: __( 'Name of the setting', 'alastor' ) },
} );
const STATES = () => ( {
	armed: [ 'ok', 'ok', __( 'Watching', 'alastor' ) ],
	tripped: [ 'high', 'high', __( 'Set off', 'alastor' ) ],
	problem: [ 'medium', 'medium', __( 'Not working', 'alastor' ) ],
	stale: [ 'neutral', 'ask', __( 'Not checked lately', 'alastor' ) ],
	off: [ 'neutral', 'neutral', __( 'Off', 'alastor' ) ],
} );
const State = ( { value } ) => {
	const [ tone, shape, label ] = STATES()[ value ];
	return <Tag plain tone={ tone } shape={ shape }>{ label }</Tag>;
};
const refresh = () => invalidate( '/tripwires', '/overview', '/findings' );

/** Says what "Check now" found. */
const report = ( wires ) => {
	const has = ( s ) => wires.some( ( w ) => w.id !== 'names' && w.state === s );
	if ( has( 'tripped' ) ) {
		toast.info( __( 'A decoy is not as ALASTOR made it.', 'alastor' ), { detail: __( 'The tripwire marked "Set off" says what happened.', 'alastor' ) } );
	} else if ( has( 'problem' ) ) {
		toast.info( __( 'Not every decoy could be compared.', 'alastor' ), { detail: __( 'The tripwire marked "Not working" says why.', 'alastor' ) } );
	} else if ( has( 'armed' ) ) {
		toast.ok( __( 'The decoys are unchanged.', 'alastor' ) );
	} else {
		toast.info( __( 'The decoy file and the decoy setting are off, so there was nothing to compare.', 'alastor' ) );
	}
};

function Trip( { wire: w } ) {
	const text = TEXT()[ w.id ];
	const [ result, setResult ] = useState( null );
	const test = useAction( () => api.post( '/tripwires/test', { wire: w.id } ) );
	const run = () => {
		setResult( null );
		test.run().then( ( r ) => {
			setResult( r );
			invalidate( '/tripwires' );
		}, ( e ) => {
			toast.error( e );
			refresh();
		} );
	};
	const facts = [
		w.checked_at && sprintf( /* translators: %s: such as "3 minutes ago" */ __( 'Last checked %s.', 'alastor' ), fmt.relative( w.checked_at ) ),
		w.count > 0 && w.last_at ? sprintf( /* translators: 1: number, 2: such as "3 minutes ago" */ __( 'Alarms in 30 days: %1$s, the last one %2$s.', 'alastor' ), fmt.number( w.count ), fmt.relative( w.last_at ) ) : __( 'No alarm in 30 days.', 'alastor' ),
		w.ban ? __( 'An alarm is reported and bans the address.', 'alastor' ) : __( 'An alarm is only reported.', 'alastor' ),
	].filter( Boolean ).join( ' ' );
	return (
		<Wire title={ text.title } state={ w.state } badge={ <State value={ w.state } /> } about={ text.about } what={ w.on && w.what } text={ w.state === 'tripped' ? w.how : w.on ? facts : __( 'Switch it on under Settings.', 'alastor' ) } actions={ <>
			<Button size="sm" icon="play" label={ named( __( 'Test this tripwire', 'alastor' ), text.title ) } busy={ test.busy } disabled={ w.state === 'off' || w.state === 'tripped' } onClick={ run }>{ __( 'Test this tripwire', 'alastor' ) }</Button>
			{ w.id !== 'names' && w.on && <ConfirmAction size="sm" variant="quiet" path="/tripwires/renew" args={ { wire: w.id } } label={ __( 'Place a new decoy', 'alastor' ) } about={ text.title } title={ __( 'Place a new decoy?', 'alastor' ) } onDone={ () => {
				setResult( null );
				refresh();
			} } /> }
		</> }>
			<div className="al-stack al-tripwires-more">
				{ w.state === 'tripped' && <Notice tone="danger" title={ sprintf( /* translators: %s: date and time */ __( 'Noticed %s', 'alastor' ), fmt.datetime( w.tripped_at ) ) } actions={ <Button size="sm" href="/findings?module[]=tripwires">{ __( 'Open the finding', 'alastor' ) }</Button> }>{ __( 'This decoy is not watched again until you place a new one.', 'alastor' ) }</Notice> }
				{ w.problem && w.on && <Notice tone="warning" title={ w.problem } /> }
				{ w.unseen && w.on && <Notice tone="info" title={ __( 'Opening the file is not noticed here', 'alastor' ) }>{ __( 'In the last test the server answered without asking WordPress. A change or a deletion of the file is still noticed.', 'alastor' ) }</Notice> }
				{ w.id === 'names' && w.on && w.state === 'problem' && <Notice tone="warning" title={ __( 'There is no name to watch. Add one under Settings.', 'alastor' ) } /> }
				{ w.used.length > 0 && <Notice tone="info" title={ sprintf( /* translators: %s: user names */ __( 'Not watched, because an account has the name now: %s', 'alastor' ), w.used.join( ', ' ) ) } /> }
				<div aria-live="polite">
					{ result && <ul className="al-tripwires-steps">{ result.steps.map( ( s ) => <li key={ s.label }>
						<Tag plain tone={ s.ok ? 'ok' : 'medium' } shape={ s.ok ? 'ok' : 'medium' }>{ s.ok ? __( 'Works', 'alastor' ) : __( 'Does not work', 'alastor' ) }</Tag>
						<Cell title={ s.label } detail={ s.text } />
					</li> ) }</ul> }
				</div>
			</div>
		</Wire>
	);
}

function Watching( { state } ) {
	return (
		<Load state={ state }>
			{ ( d ) => (
				<div className="al-stack al-stack--loose">
					{ d.firewall !== 'on' && d.wires.some( ( w ) => w.on && w.ban ) && <Notice tone="warning" title={ __( 'Bans have no effect now', 'alastor' ) } actions={ <Button size="sm" href={ d.firewall === 'off' ? '/firewall' : '/settings' }>{ d.firewall === 'off' ? __( 'Open the firewall', 'alastor' ) : __( 'Open the settings', 'alastor' ) }</Button> }>{ d.firewall === 'off' ? __( 'You chose a ban, but the firewall carries it out and is off.', 'alastor' ) : __( 'This site is behind a proxy that is not set up, so all visitors seem to share one address. ALASTOR bans nobody until that is solved.', 'alastor' ) }</Notice> }
					<div className="al-wires">{ d.wires.map( ( w ) => <Trip key={ w.id } wire={ w } /> ) }</div>
					<Section title={ __( 'Related checks', 'alastor' ) }>
						<ul className="al-bullets">
							<li>{ d.decoy_addresses ? __( 'The firewall also watches decoy web addresses.', 'alastor' ) : __( 'The firewall can also watch decoy web addresses. That is off now.', 'alastor' ) } <Link to="/firewall">{ __( 'Open the firewall', 'alastor' ) }</Link></li>
							{ d.accounts && <li>{ d.accounts.hourly ? __( 'A new administrator is reported under Return paths, also one that was written straight into the database. That check runs every hour.', 'alastor' ) : __( 'A new administrator is reported under Return paths. The hourly check is off, so it can take longer.', 'alastor' ) } <Link to="/persistence">{ __( 'Open return paths', 'alastor' ) }</Link><br /><span className="al-dim">{ d.accounts.checked_at ? <Time value={ d.accounts.checked_at } prefix={ __( 'Last checked', 'alastor' ) } /> : __( 'It did not run yet.', 'alastor' ) }</span></li> }
						</ul>
					</Section>
				</div>
			) }
		</Load>
	);
}

function Alarms() {
	const { query, go } = useRoute();
	const names = TEXT();
	return (
		<div>
			<Toolbar>
				<Filter label={ __( 'Tripwire', 'alastor' ) } value={ query.wire || '' } onChange={ ( wire ) => go( { wire }, { replace: true } ) } options={ Object.keys( names ).map( ( id ) => ( { value: id, label: names[ id ].title } ) ) } />
			</Toolbar>
			<DataTable
				label={ __( 'Alarms', 'alastor' ) } path="/tripwires/hits" params={ { wire: query.wire || '' } } syncUrl
				filtered={ !! query.wire } onClearFilters={ () => go( { wire: '' }, { replace: true } ) }
				empty={ <Empty art="wire" title={ __( 'No alarm so far', 'alastor' ) }>{ __( 'Nobody touched a decoy. An intruder can also work without touching one.', 'alastor' ) }</Empty> }
				rowLabel={ ( r ) => r.label }
				columns={ [
					{ id: 'label', label: __( 'Alarm', 'alastor' ), render: ( r ) => <Cell title={ r.label } detail={ <span className="al-mono al-tripwires-wrap">{ r.detail }</span> } /> },
					{ id: 'ip', label: __( 'Address', 'alastor' ), priority: 2, mono: true, render: ( r ) => r.ip || <span className="al-dim al-tripwires-text">{ __( 'Not known', 'alastor' ) }</span> },
					{ id: 'banned', label: __( 'Result', 'alastor' ), priority: 3, render: ( r ) => ( r.banned ? __( 'Banned', 'alastor' ) : __( 'Reported', 'alastor' ) ) },
					{ id: 'agent', label: __( 'Browser name', 'alastor' ), priority: 4, render: ( r ) => <span className="al-tripwires-wrap">{ r.agent }</span> },
					{ id: 'n', label: __( 'Times', 'alastor' ), priority: 3, align: 'end', render: ( r ) => fmt.number( r.n ) },
					{ id: 'last_at', label: __( 'Last', 'alastor' ), nowrap: true, render: ( r ) => <Time value={ r.last_at } /> },
				] }
			/>
			<p className="al-dim al-tripwires-note">{ __( 'The same address and decoy count as one line per day. Lines are kept for 90 days.', 'alastor' ) }</p>
		</div>
	);
}

const ban = ( id ) => ( { id: `${ id }_ban`, type: 'switch', when: ( v ) => v[ `${ id }_on` ], label: __( 'Also ban the address', 'alastor' ), help: id === 'names'
	? __( 'A person who mistypes their name as one of these is banned too, and another website can make a visitor\'s browser send such a name. Signed-in administrators and visitors with a recovery link never are.', 'alastor' )
	: id === 'file' ? __( 'Only for opening the file over the web. For a change or deletion there is no visitor to ban.', 'alastor' ) : __( 'Only when somebody sends the value. For a change or deletion there is no visitor to ban.', 'alastor' ) } );

const watched = ( id ) => ( v ) => ( ! v[ `${ id }_on` ] ? __( 'Off.', 'alastor' ) : v[ `${ id }_ban` ] ? __( 'Watched. An alarm also bans the address.', 'alastor' ) : __( 'Watched. An alarm is only reported.', 'alastor' ) );

function Settings() {
	const names = TEXT();
	return <SettingsForm module="tripwires" onSaved={ refresh } fields={ [
		{ id: 'names_on', groupNow: ( v ) => ( v.names_on && ! v.names?.length ? __( 'On, but there is no name to watch.', 'alastor' ) : watched( 'names' )( v ) ), group: names.names.title, groupHelp: names.names.about, type: 'switch', label: __( 'Report sign-in tries with a decoy name', 'alastor' ) },
		{ id: 'names', group: names.names.title, type: 'list', max: 50, when: ( v ) => v.names_on, label: __( 'Names', 'alastor' ), placeholder: 'webmaster', help: __( 'Choose names that nobody here would type by habit.', 'alastor' ) },
		{ ...ban( 'names' ), group: names.names.title },
		{ id: 'file_on', groupNow: watched( 'file' ), group: names.file.title, groupHelp: names.file.about, type: 'switch', label: __( 'Place and watch a decoy file', 'alastor' ), help: __( 'Switching this off removes the file.', 'alastor' ) },
		{ ...ban( 'file' ), group: names.file.title },
		{ id: 'setting_on', groupNow: watched( 'setting' ), group: names.setting.title, groupHelp: names.setting.about, type: 'switch', label: __( 'Place and watch a decoy setting', 'alastor' ), help: __( 'Switching this off removes the setting.', 'alastor' ) },
		{ ...ban( 'setting' ), group: names.setting.title },
		{ id: 'ban_minutes', groupNow: ( v ) => sprintf( /* translators: %s: number */ __( '%s minutes.', 'alastor' ), v.ban_minutes ), group: __( 'Bans', 'alastor' ), type: 'number', min: 5, max: 1440, unit: __( 'minutes', 'alastor' ), when: ( v ) => v.names_ban || v.file_ban || v.setting_ban, label: __( 'Length of a ban', 'alastor' ), help: __( 'The firewall carries out the ban and doubles it for the same address within a week, up to a day.', 'alastor' ), validate: ( v ) => ( v >= 5 && v <= 1440 ? '' : __( 'Enter 5 to 1440.', 'alastor' ) ) },
	] } />;
}

function TripwiresScreen() {
	const { parts } = useRoute();
	const tab = [ 'alarms', 'settings' ].includes( parts[ 0 ] ) ? parts[ 0 ] : 'watching';
	const state = useApi( '/tripwires' );
	const check = useAction( () => api.post( '/tripwires/check', {} ) );
	const set = state.data?.wires.filter( ( w ) => w.state === 'tripped' ).length || 0;
	return (
		<Page
			title={ __( 'Tripwires', 'alastor' ) }
			intro={ __( 'Things on this site that nobody has a reason to touch. When somebody does, ALASTOR tells you.', 'alastor' ) }
			meta={ set > 0 && <Tag tone="high" shape="high">{ sprintf( /* translators: %s: number */ _n( '%s tripwire set off', '%s tripwires set off', set, 'alastor' ), fmt.number( set ) ) }</Tag> }
			actions={ tab === 'watching' && <Button icon="refresh" busy={ check.busy } onClick={ () => check.run().then( ( d ) => {
				state.setData( d );
				invalidate( '/overview', '/findings' );
				report( d.wires );
			}, toast.error ) }>{ __( 'Check now', 'alastor' ) }</Button> }
			tabs={ <Tabs label={ __( 'Tripwires', 'alastor' ) } value={ tab } items={ [
				{ id: 'watching', label: __( 'Watching', 'alastor' ), to: '/tripwires' },
				{ id: 'alarms', label: __( 'Alarms', 'alastor' ), to: '/tripwires/alarms' },
				{ id: 'settings', label: __( 'Settings', 'alastor' ), to: '/tripwires/settings' },
			] } /> }
		>
			{ tab === 'watching' && <Watching state={ state } /> }
			{ tab === 'alarms' && <Alarms /> }
			{ tab === 'settings' && <Settings /> }
		</Page>
	);
}

export default {
	id: 'tripwires', group: 'protection', order: 55, label: __( 'Tripwires', 'alastor' ), icon: 'target', component: TripwiresScreen,
	keywords: 'decoy honeypot bait trap intruder alarm',
	pages: [ { to: '/tripwires/alarms', label: __( 'Tripwire alarms', 'alastor' ), icon: 'activity' }, { to: '/tripwires/settings', label: __( 'Tripwire settings', 'alastor' ), icon: 'settings' } ],
};
