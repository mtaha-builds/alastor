/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Cell, ConfirmAction, DataTable, Empty, KeyValue, Load, Notice, Page, Section, SettingsForm, Status, Tabs, Time, api, fmt, invalidate, toast, useAction, useApi, useRoute } from '../../kit';
import './style.scss';

const reload = () => invalidate( '/updates', '/overview' );

function Import( { data } ) {
	const input = useRef( null );
	const [ file, setFile ] = useState( null );
	const [ error, setError ] = useState( '' );
	const pick = async ( e ) => {
		const f = e.target.files[ 0 ];
		e.target.value = '';
		setError( '' );
		if ( ! f ) {
			return;
		}
		if ( f.size > data.max_bytes ) {
			setError( sprintf( /* translators: %s: file size. */ __( 'The file is larger than %s, so it is not a rule pack.', 'alastor' ), fmt.bytes( data.max_bytes ) ) );
			return;
		}
		setFile( { name: f.name, content: await f.text() } );
	};
	return (
		<Section title={ __( 'Import a rule pack', 'alastor' ) } description={ __( 'A pack is a signed file with newer detection rules. It holds data only: ALASTOR never runs anything from it. Before it is used, ALASTOR checks the signature and every rule, and shows what changes.', 'alastor' ) }>
			<div className="al-stack">
			{ ! data.keys.length && <Notice tone="warning" title={ __( 'No key is trusted yet', 'alastor' ) } actions={ <Button size="sm" href="/updates/keys">{ __( 'Add a key', 'alastor' ) }</Button> }><p>{ __( 'Add the public key of the person or project that signs the packs. ALASTOR refuses every file without a valid signature.', 'alastor' ) }</p></Notice> }
			<input ref={ input } type="file" accept=".json,application/json" hidden onChange={ pick } aria-label={ __( 'Rule pack file', 'alastor' ) } />
			<div className="al-row">
				<Button variant="primary" icon="upload" disabled={ ! data.keys.length } onClick={ () => input.current.click() }>{ __( 'Choose a file', 'alastor' ) }</Button>
			</div>
			{ error && <Notice tone="danger" live><p>{ error }</p></Notice> }
			</div>
			<ConfirmAction open={ !! file } onClose={ () => setFile( null ) } path="/updates/install" args={ { content: file?.content || '' } } title={ sprintf( /* translators: %s: file name. */ __( 'Use the rules in %s?', 'alastor' ), file?.name || '' ) } confirmLabel={ __( 'Use these rules', 'alastor' ) } onDone={ () => {
				setFile( null );
				reload();
			} } />
		</Section>
	);
}

const day = ( d ) => ( d ? fmt.date( `${ d }T12:00:00Z` ) : '' );

function Waiting( { data } ) {
	const { waiting: w } = data;
	const auto = data.auto && data.source;
	const no = useAction( () => api.post( '/updates/refuse', { pack: w.id } ) );
	const name = `${ w.name } ${ w.version }`;
	return (
		<Notice tone="info" title={ sprintf( /* translators: %s: pack name and version. */ __( 'New rules wait: %s', 'alastor' ), name ) } actions={ <>
			<ConfirmAction size="sm" path="/updates/use" args={ { pack: w.id } } label={ __( 'Look at the changes and use it', 'alastor' ) } about={ name } title={ sprintf( /* translators: %s: pack name and version. */ __( 'Use %s?', 'alastor' ), name ) } confirmLabel={ __( 'Use these rules', 'alastor' ) } onDone={ reload } />
			<Button size="sm" busy={ no.busy } onClick={ () => no.run().then( ( d ) => {
				toast.ok( d.message );
				reload();
			}, toast.error ) }>{ __( 'Do not use it', 'alastor' ) }</Button>
		</> }>
			<p>{ __( 'It is signed and passed every check, but it is not in use yet.', 'alastor' ) } { auto
				? <>{ __( 'Unless you decide earlier, ALASTOR uses it in the first night after this time:', 'alastor' ) } <Time value={ w.ready_at } exact /></>
				: __( 'It stays like this until you decide.', 'alastor' ) }</p>
			{ w.notes && <p className="al-dim">{ w.notes }</p> }
		</Notice>
	);
}

function Source( { data } ) {
	const { source, look, active } = data;
	const get = useAction( () => api.post( '/updates/download' ) );
	const newest = data.sets.reduce( ( d, s ) => ( s.updated > d ? s.updated : d ), '' );
	if ( ! source ) {
		return (
			<Section title={ __( 'New rules', 'alastor' ) }>
				{ data.waiting && <Waiting data={ data } /> }
				{ data.half_set
					? <Notice tone="warning" title={ __( 'The source for new rules is not set up completely', 'alastor' ) }><p>{ __( 'It needs an https address and a valid public key. One of them is missing or wrong, so nothing is downloaded.', 'alastor' ) }</p></Notice>
					: <Notice tone="info" title={ __( 'No source for new rules is set', 'alastor' ) }><p>{ sprintf( /* translators: %s: date. */ __( 'ALASTOR contacts nobody for new rules. The newest rule file here is from %s. Newer rules come with a new version of the plugin, or from a signed file that you import below.', 'alastor' ), day( newest ) || '?' ) }</p></Notice> }
			</Section>
		);
	}
	return (
		<Section title={ __( 'New rules', 'alastor' ) } description={ __( 'Only packs signed with the key of the ALASTOR project are accepted. An older pack never takes the place of a newer one.', 'alastor' ) }>
			<div className="al-stack">
				{ data.waiting && <Waiting data={ data } /> }
				{ look.error && <Notice tone="warning" title={ __( 'The last download did not work', 'alastor' ) }><p>{ look.error }</p><p>{ __( 'The rules in use were not changed.', 'alastor' ) }</p></Notice> }
				<KeyValue items={ [
					{ label: __( 'Address', 'alastor' ), value: <span className="al-mono al-updates-key">{ source }</span> },
					{ label: __( 'Newest pack', 'alastor' ), value: look.version ? sprintf( look.error
						? /* translators: 1: version number, 2: date. */ __( 'Version %1$s, made on %2$s. This was so at the last answer.', 'alastor' )
						: /* translators: 1: version number, 2: date. */ __( 'Version %1$s, made on %2$s. No newer one at the last answer.', 'alastor' ), look.version, day( look.created ) ) : __( 'Not known yet. ALASTOR has not looked.', 'alastor' ) },
					{ label: __( 'Last answer', 'alastor' ), value: look.ok_at ? <Time value={ look.ok_at } exact /> : __( 'never', 'alastor' ) },
				] } />
				{ active && ! active.own && <Notice tone="info"><p>{ __( 'The pack in use is from somebody else. A download does not replace it.', 'alastor' ) }</p></Notice> }
				<div className="al-row">
					<Button icon="download" busy={ get.busy } onClick={ () => get.run().then( ( d ) => {
						toast.ok( d.message );
						reload();
					}, ( e ) => {
						toast.error( e );
						reload();
					} ) }>{ __( 'Look for new rules now', 'alastor' ) }</Button>
				</div>
				<SettingsForm module="rule_updates" fields={ [ { id: 'auto', type: 'switch', label: __( 'Look for new rules once a day', 'alastor' ), help: sprintf( /* translators: 1: number of days, 2: host names. */ __( 'New rules wait %1$d days, so that you can look at them or say no. Then ALASTOR uses them by itself. ALASTOR sends nothing about this site. As with any web request, the other side sees the address of your server: %2$s. Off until you turn it on.', 'alastor' ), data.wait_days, data.hosts.join( ', ' ) ) } ] } onSaved={ reload } />
			</div>
		</Section>
	);
}

function Rules() {
	const state = useApi( '/updates' );
	return (
		<Load state={ state }>
			{ ( d ) => (
				<>
					<Section title={ __( 'Rules in use', 'alastor' ) } description={ d.active ? undefined : __( 'The rules that came with this version of ALASTOR. Each new version of the plugin brings its own.', 'alastor' ) }>
						{ d.active && (
							<div className="al-stack al-updates-active">
								<KeyValue items={ [
									{ label: __( 'Pack', 'alastor' ), value: `${ d.active.name } ${ d.active.version }` },
									{ label: __( 'Made on', 'alastor' ), value: day( d.active.created ) },
									{ label: __( 'In use since', 'alastor' ), value: <Time value={ d.active.used_at } exact /> },
									{ label: __( 'Signed with key', 'alastor' ), value: <span className="al-mono">{ d.active.key_id }</span> },
									...( d.active.notes ? [ { label: __( 'Notes', 'alastor' ), value: d.active.notes } ] : [] ),
								] } />
								<div className="al-row"><ConfirmAction path="/updates/use" args={ { pack: 0 } } icon="undo" label={ __( 'Use the built-in rules', 'alastor' ) } title={ __( 'Go back to the built-in rules?', 'alastor' ) } onDone={ reload } /></div>
							</div>
						) }
						<DataTable label={ __( 'Rule files', 'alastor' ) } rows={ d.sets } rowKey="set" perPage={ 50 } dense rowLabel={ ( r ) => r.set }
							empty={ <Empty title={ __( 'No rule files found', 'alastor' ) }><p>{ __( 'This copy of ALASTOR has no feature that uses rule files, or its files are damaged. Diagnostics shows more.', 'alastor' ) }</p></Empty> }
							columns={ [
								{ id: 'set', label: __( 'File', 'alastor' ), sortable: true, render: ( r ) => <span className="al-mono">{ r.set }</span> },
								{ id: 'version', label: __( 'Version', 'alastor' ), nowrap: true },
								{ id: 'updated', label: __( 'Date', 'alastor' ), priority: 2, nowrap: true, sortable: true, render: ( r ) => day( r.updated ) },
								{ id: 'rules', label: __( 'Content', 'alastor' ), priority: 2, render: ( r ) => ( r.rules ? sprintf( /* translators: %s: number. */ _n( '%s rule', '%s rules', r.rules, 'alastor' ), fmt.number( r.rules ) ) : sprintf( /* translators: %s: number. */ _n( '%s entry', '%s entries', r.entries, 'alastor' ), fmt.number( r.entries ) ) ) },
								{ id: 'pack', label: __( 'From', 'alastor' ), priority: 2, render: ( r ) => ( r.pack ? sprintf( /* translators: %s: version number. */ __( 'Pack (built-in: %s)', 'alastor' ), r.built_in ) : __( 'Built in', 'alastor' ) ) },
							] } />
					</Section>
					<Source data={ d } />
					<Import data={ d } />
					{ d.history.length > 0 && (
						<Section title={ __( 'Stored packs', 'alastor' ) } description={ __( 'ALASTOR keeps the pack in use and up to 5 others, so you can go back, and new ones that wait.', 'alastor' ) }>
							<DataTable label={ __( 'Stored packs', 'alastor' ) } rows={ d.history } rowLabel={ ( r ) => `${ r.name } ${ r.version }` } columns={ [
								{ id: 'name', label: __( 'Pack', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ `${ r.name } ${ r.version }` } detail={ sprintf( /* translators: %s: date. */ __( 'Made on %s', 'alastor' ), day( r.created ) ) } /> },
								{ id: 'installed_at', label: __( 'Added', 'alastor' ), priority: 2, nowrap: true, render: ( r ) => <Time value={ r.installed_at } exact /> },
								{ id: 'state', label: __( 'State', 'alastor' ), hideLabel: true, align: 'end', render: ( r ) => ( r.state === 'active' ? <Status value="on">{ __( 'In use', 'alastor' ) }</Status> : r.state === 'waiting' ? <span className="al-dim">{ __( 'Waits', 'alastor' ) }</span> : <ConfirmAction size="sm" path="/updates/use" args={ { pack: r.id } } label={ __( 'Use', 'alastor' ) } about={ `${ r.name } ${ r.version }` } title={ sprintf( /* translators: %s: pack name and version. */ __( 'Use %s?', 'alastor' ), `${ r.name } ${ r.version }` ) } onDone={ reload } /> ) },
							] } />
						</Section>
					) }
				</>
			) }
		</Load>
	);
}

function Keys() {
	const state = useApi( '/updates' );
	return (
		<>
			<Notice tone="warning" title={ __( 'Trust a key only if you know whose it is', 'alastor' ) }><p>{ __( 'Whoever holds the matching secret key can change what ALASTOR detects on this site. Take the public key from the official page of that person or project, not from a message.', 'alastor' ) }</p></Notice>
			<SettingsForm module="rule_updates" onSaved={ reload } fields={ [ { id: 'keys', type: 'list', label: __( 'Trusted public keys', 'alastor' ), max: 10, placeholder: 'k3J…=', help: __( 'Ed25519 keys as text, 44 characters each. If you remove the key of the pack in use, ALASTOR goes back to the built-in rules.', 'alastor' ), validate: ( v ) => ( /^[A-Za-z0-9+/]{43}=$/.test( v.trim() ) ? '' : __( 'A public key is 44 characters long and ends with "=".', 'alastor' ) ) } ] } />
			<Load state={ state }>{ ( d ) => d.keys.length > 0 && (
				<Section title={ __( 'Key ids', 'alastor' ) } description={ __( 'The short name of each trusted key. Compare it with the one the publisher shows.', 'alastor' ) }>
					<KeyValue items={ d.keys.map( ( k ) => ( { key: k.id, label: <span className="al-mono">{ k.id }</span>, value: <><span className="al-mono al-updates-key">{ k.key }</span>{ k.own && <p className="al-dim">{ __( 'Key of the ALASTOR project, set in the code', 'alastor' ) }</p> }</> } ) ) } />
				</Section>
			) }</Load>
		</>
	);
}

function UpdatesScreen() {
	const tab = useRoute().parts[ 0 ] === 'keys' ? 'keys' : 'rules';
	return (
		<Page title={ __( 'Rule updates', 'alastor' ) } intro={ __( 'Which detection rules ALASTOR uses, and how to bring in newer ones.', 'alastor' ) } tabs={ <Tabs label={ __( 'Rule updates', 'alastor' ) } value={ tab } items={ [
			{ id: 'rules', label: __( 'Rules', 'alastor' ), to: '/updates' },
			{ id: 'keys', label: __( 'Trusted keys', 'alastor' ), to: '/updates/keys' },
		] } /> }>
			{ tab === 'keys' ? <Keys /> : <Rules /> }
		</Page>
	);
}

export default {
	id: 'updates', group: 'configuration', order: 40, label: __( 'Rule updates', 'alastor' ), icon: 'rules', component: UpdatesScreen,
	keywords: 'signature definitions pack import rollback key',
	pages: [ { to: '/updates/keys', label: __( 'Trusted keys', 'alastor' ), icon: 'key' } ],
};
