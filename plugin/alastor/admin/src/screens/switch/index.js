/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Cell, Checkbox, ConfirmAction, DataTable, Empty, Link, Load, Notice, Page, Section, Status, Tag, Time, fmt, invalidate, named, useApi, useRoute } from '../../kit';
import './style.scss';

const refresh = () => invalidate( '/switch', '/firewall', '/login', '/settings', '/overview' );

const GROUPS = [
	{ kind: 'block', title: __( 'Blocked addresses', 'alastor' ), text: __( 'Go to the block list of the firewall.', 'alastor' ) },
	{ kind: 'allow', title: __( 'Addresses that pass the firewall', 'alastor' ), text: __( 'Go to the list of allowed addresses.', 'alastor' ) },
	{ kind: 'login_allow', title: __( 'Addresses without a login limit', 'alastor' ), text: __( 'Failed logins from here are not counted. A password and two-step login are still needed.', 'alastor' ) },
	{ kind: 'login', title: __( 'Login limits', 'alastor' ), text: __( 'Replace the numbers in the login settings.', 'alastor' ) },
	{ kind: 'mail', title: __( 'Alert recipients', 'alastor' ), text: __( 'Are added to the addresses that get alerts.', 'alastor' ) },
	{ kind: 'scan', title: __( 'Folders left out of the malware scan', 'alastor' ), text: __( 'Not selected at first, because malware can hide in a folder nobody checks.', 'alastor' ) },
	{ kind: 'files', title: __( 'Folders left out of the file check', 'alastor' ), text: __( 'Not selected at first, for the same reason.', 'alastor' ) },
];

function State( { item } ) {
	if ( item.state === 'have' ) {
		return <Tag plain tone="neutral" shape="ok">{ __( 'Already in ALASTOR', 'alastor' ) }</Tag>;
	}
	if ( item.state === 'no' ) {
		return <Tag plain tone="medium" shape="medium">{ __( 'Cannot be taken over', 'alastor' ) }</Tag>;
	}
	return <Tag plain tone="ok" shape="ok">{ __( 'Can be taken over', 'alastor' ) }</Tag>;
}

/** Second line of a row: the change of a number, and the reason, the note or the end. */
function detail( item ) {
	const change = item.from ? sprintf( /* translators: 1: value now, 2: new value. */ __( '%1$s to %2$s', 'alastor' ), item.from, item.to ) : item.to;
	const text = [ change, item.why || item.note ].filter( Boolean ).join( '. ' );
	return item.until ? <>{ text } <Time value={ item.until } prefix={ __( 'until', 'alastor' ) } /></> : text;
}

function Group( { title, text, rows, chosen, toggle } ) {
	const open = rows.filter( ( r ) => r.state === 'take' );
	const picked = open.filter( ( r ) => chosen.has( r.id ) ).length;
	return (
		<Section title={ title } description={ text } actions={ !! open.length && (
			<div className="al-row">
				<span className="al-dim">{ sprintf( /* translators: 1: number selected, 2: number in all. */ __( '%1$s of %2$s selected', 'alastor' ), fmt.number( picked ), fmt.number( open.length ) ) }</span>
				<Button size="sm" label={ named( picked === open.length ? __( 'Select none', 'alastor' ) : __( 'Select all', 'alastor' ), title ) } onClick={ () => toggle( open.map( ( r ) => r.id ), picked !== open.length ) }>{ picked === open.length ? __( 'Select none', 'alastor' ) : __( 'Select all', 'alastor' ) }</Button>
			</div>
		) }>
			<DataTable label={ title } rows={ rows } perPage={ 25 } rowLabel={ ( r ) => r.value } columns={ [
				{ id: 'pick', label: __( 'Take over', 'alastor' ), width: 90, render: ( r ) => <Checkbox hideLabel label={ sprintf( /* translators: %s: an address, folder or setting. */ __( 'Take over %s', 'alastor' ), r.value ) } checked={ chosen.has( r.id ) } disabled={ r.state !== 'take' } onChange={ ( on ) => toggle( [ r.id ], on ) } /> },
				{ id: 'value', label: __( 'Value', 'alastor' ), sortable: true, render: ( r ) => <Cell title={ r.value } detail={ detail( r ) } /> },
				{ id: 'state', label: __( 'Result', 'alastor' ), sortable: true, width: 190, priority: 2, render: ( r ) => <State item={ r } /> },
			] } />
		</Section>
	);
}

function Choose( { plan, id } ) {
	const [ chosen, setChosen ] = useState( () => new Set() );
	const known = useRef( '' );
	const { go } = useRoute();
	const key = plan.items.map( ( i ) => i.id + i.state ).join();
	useEffect( () => {
		if ( known.current !== key ) {
			known.current = key;
			setChosen( new Set( plan.items.filter( ( i ) => i.selected ).slice( 0, plan.max ).map( ( i ) => i.id ) ) );
		}
	}, [ key, plan ] );
	const toggle = ( ids, on ) => setChosen( ( old ) => {
		const next = new Set( old );
		ids.forEach( ( i ) => ( on ? next.add( i ) : next.delete( i ) ) );
		return next;
	} );
	const items = [ ...chosen ].sort();
	const tooMany = items.length > plan.max;
	return (
		<>
			{ plan.more > 0 && <Notice tone="warning" title={ __( 'The list is not complete', 'alastor' ) }>{ sprintf( /* translators: %s: number. */ __( '%s more entries were not read. ALASTOR reads at most 2,000 blocked addresses, the newest first, 2,000 allowed addresses, and fewer folders and recipients.', 'alastor' ), fmt.number( plan.more ) ) }</Notice> }
			{ ! plan.items.length && <Empty title={ __( 'Nothing to take over', 'alastor' ) }>{ __( 'The settings of this plugin hold no addresses, limits, folders or recipients that ALASTOR has a setting for.', 'alastor' ) }</Empty> }
			{ GROUPS.map( ( g ) => {
				const rows = plan.items.filter( ( i ) => i.kind === g.kind );
				return rows.length ? <Group key={ g.kind } { ...g } rows={ rows } chosen={ chosen } toggle={ toggle } /> : null;
			} ) }
			<Section title={ __( 'What stays behind', 'alastor' ) } description={ __( 'You have to set these up yourself, if you need them.', 'alastor' ) }>
				<ul className="al-bullets">
					{ plan.not.map( ( n ) => <li key={ n.what }><strong>{ n.what }.</strong> { n.why } { n.link && <Link to={ n.link.slice( 1 ) }>{ __( 'Open', 'alastor' ) }<span className="al-sr">{ `: ${ n.what }` }</span></Link> }</li> ) }
				</ul>
			</Section>
			{ plan.items.some( ( i ) => i.state === 'take' ) && (
				<Section title={ __( 'Take over', 'alastor' ) } description={ __( 'You see every change before it is made, and you can undo the import later.', 'alastor' ) }>
					<div className="al-row">
						<ConfirmAction variant="primary" path={ `/switch/${ id }/import` } args={ { items } } disabled={ ! items.length || tooMany } label={ items.length ? sprintf( /* translators: %s: number. */ _n( 'Take over %s value', 'Take over %s values', items.length, 'alastor' ), fmt.number( items.length ) ) : __( 'Take over', 'alastor' ) } title={ __( 'Take these values over?', 'alastor' ) } confirmLabel={ __( 'Take over', 'alastor' ) } onError={ ( e ) => e.kind === 'conflict' && invalidate( `/switch/${ id }` ) } onDone={ () => {
							refresh();
							go( '/switch' );
						} } />
						{ tooMany && <span role="status">{ sprintf( /* translators: %s: number. */ __( 'Select at most %s values at a time. You can import again for the rest.', 'alastor' ), fmt.number( plan.max ) ) }</span> }
					</div>
				</Section>
			) }
		</>
	);
}

function One( { id } ) {
	const state = useApi( `/switch/${ id }` );
	return (
		<Page title={ state.data?.plugin?.name || __( 'Other plugin', 'alastor' ) } back={ { to: '/switch', label: __( 'Switch to ALASTOR', 'alastor' ) } } intro={ __( 'Choose what ALASTOR takes over. ALASTOR only reads. The other plugin keeps all its settings.', 'alastor' ) }>
			<Load state={ state }>{ ( plan ) => <Choose plan={ plan } id={ id } /> }</Load>
		</Page>
	);
}

function Steps( { d } ) {
	return (
		<Section title={ __( 'The safe order', 'alastor' ) } description={ __( 'You can go back at every step before the last one.', 'alastor' ) }>
			<ol className="al-switch-steps">
				<li>{ __( 'Make a backup and check that it can be restored.', 'alastor' ) } <Link to="/backups">{ __( 'Backups', 'alastor' ) }</Link></li>
				<li>{ __( 'Take the settings over on this page. The other plugin stays switched on.', 'alastor' ) }</li>
				<li>{ __( 'Keep the firewall of ALASTOR in monitor mode for some days. Look at what it would have blocked.', 'alastor' ) } <Link to="/firewall">{ __( 'Firewall', 'alastor' ) }</Link></li>
				<li>{ __( 'In the other plugin, switch off what it wrote outside itself: an extended firewall that starts before WordPress, a hidden login address, and lines in .htaccess. Then deactivate it. Do not delete it yet.', 'alastor' ) } <Link to={ d.plugins_url }>{ __( 'Plugins', 'alastor' ) }</Link></li>
				<li>{ d.firewall_mode === 'block' ? __( 'The firewall of ALASTOR blocks already. Check that the site works as before.', 'alastor' ) : __( 'Set the firewall of ALASTOR to block right away. Until then it only records attacks.', 'alastor' ) } <Link to="/firewall/settings">{ __( 'Firewall settings', 'alastor' ) }</Link></li>
				<li>{ __( 'Stay signed in. Open a private window and check that you can sign in there.', 'alastor' ) }</li>
				<li>{ __( 'Set up two-step login in ALASTOR for every administrator, and save the recovery codes.', 'alastor' ) } <Link to="/login/accounts">{ __( 'Accounts', 'alastor' ) }</Link></li>
				<li>{ __( 'Delete the other plugin when everything has worked for a week or two.', 'alastor' ) }</li>
			</ol>
		</Section>
	);
}

function Start() {
	const state = useApi( '/switch' );
	return (
		<Page title={ __( 'Switch to ALASTOR', 'alastor' ) } intro={ __( 'Move from another security plugin without starting again. ALASTOR reads its settings and takes over what fits.', 'alastor' ) }>
			<Load state={ state }>
				{ ( d ) => (
					<>
						{ !! d.overlaps.length && <div className="al-stack">{ d.overlaps.map( ( o ) => <Notice key={ o.job } tone="warning" title={ o.title }><p>{ o.who.join( ', ' ) }</p><p>{ o.detail }</p></Notice> ) }</div> }
						<Section title={ __( 'Found on this site', 'alastor' ) }>
							<DataTable label={ __( 'Other security plugins', 'alastor' ) } rows={ d.plugins } rowLabel={ ( r ) => r.name } empty={ <Empty title={ __( 'No other security plugin found', 'alastor' ) }>{ __( 'ALASTOR looks for Wordfence Security, Kadence Security (Solid Security, iThemes Security), All-In-One Security, Limit Login Attempts Reloaded and Sucuri Security. It does not know other plugins.', 'alastor' ) }</Empty> } columns={ [
								{ id: 'name', label: __( 'Plugin', 'alastor' ), render: ( r ) => <Cell title={ r.name } detail={ r.settings ? __( 'Settings found', 'alastor' ) : __( 'No settings found', 'alastor' ) } /> },
								{ id: 'active', label: __( 'State', 'alastor' ), width: 170, priority: 2, render: ( r ) => <Status value={ r.active ? 'on' : 'off' }>{ r.active ? __( 'Switched on', 'alastor' ) : ( ( r.installed && __( 'Installed, switched off', 'alastor' ) ) || __( 'Removed, settings left', 'alastor' ) ) }</Status> },
								{ id: 'open', label: __( 'Action', 'alastor' ), hideLabel: true, width: 160, align: 'end', render: ( r ) => r.settings && <Button size="sm" href={ `/switch/${ r.id }` } label={ sprintf( /* translators: %s: plugin. */ __( 'See the settings of %s', 'alastor' ), r.name ) }>{ __( 'See settings', 'alastor' ) }</Button> },
							] } />
						</Section>
						{ !! d.imports.length && (
							<Section title={ __( 'Imports', 'alastor' ) } description={ __( 'Undo takes back only what the import added. Values you changed afterwards stay.', 'alastor' ) }>
								<DataTable label={ __( 'Imports', 'alastor' ) } rows={ d.imports } rowLabel={ ( r ) => r.name } columns={ [
									{ id: 'name', label: __( 'From', 'alastor' ), render: ( r ) => <Cell title={ r.name } detail={ sprintf( /* translators: 1: number, 2: user. */ _n( '%1$s value, by %2$s', '%1$s values, by %2$s', r.count, 'alastor' ), fmt.number( r.count ), r.by || __( 'a deleted user', 'alastor' ) ) } /> },
									{ id: 'at', label: __( 'When', 'alastor' ), width: 150, priority: 2, render: ( r ) => <Time value={ r.at } /> },
									{ id: 'undo', label: __( 'Action', 'alastor' ), hideLabel: true, width: 160, align: 'end', render: ( r ) => ( r.undone_at ? <Time value={ r.undone_at } prefix={ __( 'undone', 'alastor' ) } /> : <ConfirmAction size="sm" icon="undo" label={ __( 'Undo', 'alastor' ) } about={ r.name } title={ __( 'Undo this import?', 'alastor' ) } path={ `/switch/imports/${ r.id }/undo` } onDone={ refresh } /> ) },
								] } />
							</Section>
						) }
						<Steps d={ d } />
					</>
				) }
			</Load>
		</Page>
	);
}

function SwitchScreen() {
	const { parts } = useRoute();
	return parts[ 0 ] ? <One key={ parts[ 0 ] } id={ parts[ 0 ] } /> : <Start />;
}

export default { id: 'switch', group: 'configuration', order: 45, label: __( 'Switch to ALASTOR', 'alastor' ), icon: 'integrations', component: SwitchScreen, keywords: 'import migrate move wordfence solid ithemes kadence aios sucuri limit login attempts' };
