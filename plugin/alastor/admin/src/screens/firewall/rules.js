/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Ask, Button, Cell, DataTable, Dialog, Empty, Field, Filter, Input, Link, Load, Menu, Notice, Radios, Search, Section, Select, Severity, Status, Switch, Time, Toolbar, api, invalidate, named, toast, useAction, useApi } from '../../kit';
import { CATEGORIES } from './words';

const MODES = ( now ) => [
	{ value: 'default', label: sprintf( /* translators: %s: mode. */ __( 'As the firewall (%s)', 'alastor' ), { block: __( 'block', 'alastor' ), monitor: __( 'monitor', 'alastor' ), off: __( 'off', 'alastor' ) }[ now ] ) },
	{ value: 'block', label: __( 'Always block', 'alastor' ) },
	{ value: 'monitor', label: __( 'Only record', 'alastor' ) },
	{ value: 'off', label: __( 'Off', 'alastor' ) },
];
const FIELDS = () => [
	{ value: 'path', label: __( 'Address of the page', 'alastor' ) },
	{ value: 'query', label: __( 'Address parameter', 'alastor' ) },
	{ value: 'body', label: __( 'Form or JSON field', 'alastor' ) },
	{ value: 'any', label: __( 'Anything sent', 'alastor' ) },
	{ value: 'user_agent', label: __( 'Browser name', 'alastor' ) },
	{ value: 'referer', label: __( 'Page before (referer)', 'alastor' ) },
	{ value: 'method', label: __( 'Method', 'alastor' ) },
	{ value: 'ip', label: __( 'IP address or range', 'alastor' ) },
];
const OPS = () => [
	{ value: 'contains', label: __( 'contains', 'alastor' ) },
	{ value: 'not_contains', label: __( 'does not contain', 'alastor' ) },
	{ value: 'equals', label: __( 'is exactly', 'alastor' ) },
	{ value: 'starts', label: __( 'starts with', 'alastor' ) },
	{ value: 'ends', label: __( 'ends with', 'alastor' ) },
	{ value: 'pattern', label: __( 'fits, * = any text', 'alastor' ) },
];

function ModeSelect( { row, now } ) {
	const save = useAction( ( mode ) => api.post( `/firewall/rules/${ row.id }`, { mode } ) );
	return <Select size="sm" width={ 190 } disabled={ save.busy } label={ sprintf( /* translators: %s: rule. */ __( 'Mode of "%s"', 'alastor' ), row.title ) } value={ row.mode } options={ MODES( now ) } onChange={ ( mode ) => save.run( mode ).then( () => {
		toast.ok( __( 'Rule changed.', 'alastor' ) );
		invalidate( '/firewall/rules' );
	}, toast.error ) } />;
}

const EMPTY = { title: '', action: 'monitor', on: true, conditions: [ { field: 'path', op: 'contains', value: '' } ] };

function Editor( { rule, onClose } ) {
	const [ v, setV ] = useState( rule );
	const [ probe, setProbe ] = useState( { method: 'GET', uri: '/', body: '' } );
	const save = useAction( () => api.post( '/firewall/custom', { title: v.title, action: v.action, on: v.on, conditions: v.conditions, custom_id: v.id || 0 } ) );
	const test = useAction( () => api.post( '/firewall/test', { ...probe, rule: { title: v.title, conditions: v.conditions } } ) );
	const [ result, setResult ] = useState( null );
	const change = ( i, part ) => {
		setResult( null );
		setV( { ...v, conditions: v.conditions.map( ( c, n ) => ( n === i ? { ...c, ...part } : c ) ) } );
	};
	return (
		<Dialog open size="lg" onClose={ onClose } locked={ save.busy } title={ v.id ? __( 'Edit rule', 'alastor' ) : __( 'New rule', 'alastor' ) } description={ __( 'The rule applies when all conditions are true. Capital letters do not matter. Signed-in administrators are never blocked.', 'alastor' ) }
			onSubmit={ () => save.run().then( () => {
				toast.ok( __( 'Rule saved.', 'alastor' ) );
				invalidate( '/firewall/rules' );
				onClose();
			}, () => {} ) }
			footer={ <><Button onClick={ onClose }>{ __( 'Cancel', 'alastor' ) }</Button><Button type="submit" variant="primary" busy={ save.busy }>{ __( 'Save rule', 'alastor' ) }</Button></> }>
			<div className="al-stack al-stack--loose">
				{ save.error && <Notice tone="danger" live title={ save.error.message } /> }
				<Field label={ __( 'Name', 'alastor' ) } required><Input value={ v.title } onChange={ ( title ) => setV( { ...v, title } ) } placeholder={ __( 'Spam to the old contact form', 'alastor' ) } data-autofocus /></Field>
				<div className="al-stack">
					{ v.conditions.map( ( c, i ) => (
						<div key={ i } className="al-firewall-condition">
							<Select label={ __( 'Part of the request', 'alastor' ) } value={ c.field } onChange={ ( field ) => change( i, { field, op: field === 'ip' ? 'equals' : c.op } ) } options={ FIELDS() } />
							{ c.field !== 'ip' && <Select label={ __( 'Comparison', 'alastor' ) } value={ c.op } onChange={ ( op ) => change( i, { op } ) } options={ OPS() } /> }
							<Input mono aria-label={ __( 'Text', 'alastor' ) } value={ c.value } onChange={ ( value ) => change( i, { value } ) } placeholder={ { path: '/old-form/', ip: '203.0.113.0/24', method: 'POST' }[ c.field ] || '' } />
							{ v.conditions.length > 1 && <Button variant="quiet" icon="close" label={ __( 'Remove condition', 'alastor' ) } onClick={ () => setV( { ...v, conditions: v.conditions.filter( ( x, n ) => n !== i ) } ) } /> }
						</div>
					) ) }
					{ v.conditions.length < 6 && <div><Button size="sm" icon="plus" onClick={ () => setV( { ...v, conditions: [ ...v.conditions, { field: 'body', op: 'contains', value: '' } ] } ) }>{ __( 'Add condition', 'alastor' ) }</Button></div> }
				</div>
				<Field group label={ __( 'What happens', 'alastor' ) }><Radios value={ v.action } onChange={ ( action ) => setV( { ...v, action } ) } options={ [
					{ value: 'monitor', label: __( 'Only record', 'alastor' ), help: __( 'Start with this and look at the list for a few days.', 'alastor' ) },
					{ value: 'block', label: __( 'Block', 'alastor' ), help: __( 'Also while the firewall is in monitor mode.', 'alastor' ) },
				] } /></Field>
				<Section level={ 3 } title={ __( 'Try it', 'alastor' ) } description={ __( 'Describe a request. Nothing is sent.', 'alastor' ) }>
					<div className="al-firewall-condition">
						<Select label={ __( 'Method', 'alastor' ) } value={ probe.method } onChange={ ( method ) => setProbe( { ...probe, method } ) } options={ [ 'GET', 'POST' ].map( ( m ) => ( { value: m, label: m } ) ) } />
						<Input mono aria-label={ __( 'Address', 'alastor' ) } value={ probe.uri } onChange={ ( uri ) => setProbe( { ...probe, uri } ) } />
						<Input mono aria-label={ __( 'Form data', 'alastor' ) } placeholder="name=value" value={ probe.body } onChange={ ( body ) => setProbe( { ...probe, body } ) } />
						<Button busy={ test.busy } onClick={ () => test.run().then( ( r ) => setResult( r.fits ), toast.error ) }>{ __( 'Compare', 'alastor' ) }</Button>
					</div>
					<p role="status" className="al-firewall-result">{ result !== null && <Status plain value={ result ? 'blocked' : 'allowed' }>{ result ? __( 'The rule fits this request', 'alastor' ) : __( 'The rule does not fit', 'alastor' ) }</Status> }</p>
				</Section>
			</div>
		</Dialog>
	);
}

function OwnRules( { rows } ) {
	const [ edit, setEdit ] = useState( null );
	const [ remove, setRemove ] = useState( null );
	const flip = useAction( ( r, on ) => api.post( '/firewall/custom', { title: r.title, action: r.action, conditions: r.conditions, custom_id: r.id, on } ) );
	return (
		<Section title={ __( 'Your own rules', 'alastor' ) } description={ __( 'Simple comparisons, no program code.', 'alastor' ) } actions={ <Button icon="plus" onClick={ () => setEdit( EMPTY ) }>{ __( 'New rule', 'alastor' ) }</Button> }>
			<DataTable label={ __( 'Your own rules', 'alastor' ) } rows={ rows } empty={ <Empty compact title={ __( 'No own rules', 'alastor' ) }>{ __( 'Use one to stop something the built-in rules do not cover, for example spam to one form.', 'alastor' ) }</Empty> } columns={ [
				{ id: 'title', label: __( 'Rule', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ r.title } detail={ r.conditions.map( ( c ) => `${ FIELDS().find( ( f ) => f.value === c.field )?.label } ${ c.field === 'ip' ? '=' : OPS().find( ( o ) => o.value === c.op )?.label } "${ c.value }"` ).join( ', ' ) } /> },
				{ id: 'action', label: __( 'Action', 'alastor' ), width: 130, priority: 2, render: ( r ) => ( r.action === 'block' ? __( 'Block', 'alastor' ) : __( 'Only record', 'alastor' ) ) },
				{ id: 'on', label: __( 'On', 'alastor' ), width: 80, render: ( r ) => <Switch hideLabel label={ r.title } checked={ r.on } busy={ flip.busy } onChange={ ( on ) => flip.run( r, on ).then( () => invalidate( '/firewall/rules' ), toast.error ) } /> },
				{ id: 'menu', label: __( 'Actions', 'alastor' ), hideLabel: true, width: 56, align: 'end', render: ( r ) => <Menu label={ sprintf( /* translators: %s: rule name. */ __( 'Actions for %s', 'alastor' ), r.title ) } align="end" items={ [ { label: __( 'Edit', 'alastor' ), icon: 'edit', onSelect: () => setEdit( r ) }, { label: __( 'Remove', 'alastor' ), icon: 'trash', danger: true, onSelect: () => setRemove( r ) } ] } /> },
			] } />
			{ edit && <Editor rule={ edit } onClose={ () => setEdit( null ) } /> }
			<Ask open={ !! remove } title={ __( 'Remove this rule?', 'alastor' ) } confirmLabel={ __( 'Remove', 'alastor' ) } danger onClose={ () => setRemove( null ) } onConfirm={ () => api.delete( `/firewall/custom/${ remove.id }` ).then( () => {
				setRemove( null );
				toast.ok( __( 'Rule removed.', 'alastor' ) );
				invalidate( '/firewall/rules' );
			}, toast.error ) }>{ remove?.title }</Ask>
		</Section>
	);
}

export function Rules( { summary } ) {
	const state = useApi( '/firewall/rules' );
	const [ search, setSearch ] = useState( '' );
	const [ kind, setKind ] = useState( [] );
	const [ find, setFind ] = useState( '' );
	const rows = state.data?.rules.filter( ( r ) => ( ! kind.length || kind.includes( r.category ) ) && ( ! search || `${ r.id } ${ r.title } ${ r.description }`.toLowerCase().includes( search.toLowerCase() ) ) );
	return (
		<Load state={ state }>{ ( d ) => {
			const used = d.patches.filter( ( p ) => p.installed );
			const known = d.patches.filter( ( p ) => `${ p.title } ${ p.cves.join( ' ' ) }`.toLowerCase().includes( find.trim().toLowerCase() ) );
			return (
				<div className="al-firewall-sections">
					<Section title={ __( 'Virtual patches', 'alastor' ) } description={ sprintf( /* translators: %d: number of patches. */ __( 'Each one stops the known attack on one hole while an affected version is active. ALASTOR has %d; most holes have none. Updating is what fixes the hole.', 'alastor' ), d.patches.length ) }>
						{ used.some( ( p ) => p.waits ) && <Notice tone="warning" title={ __( 'A patch waits for the early start', 'alastor' ) }>{ sprintf( /* translators: %s: names of plugins. */ __( 'The hole in %s opens before the firewall starts. Switch the early start on, or update now.', 'alastor' ), used.filter( ( p ) => p.waits ).map( ( p ) => p.name ).join( ', ' ) ) } <Link to="/firewall/settings">{ __( 'Settings', 'alastor' ) }</Link></Notice> }
						<DataTable label={ __( 'Virtual patches', 'alastor' ) } rows={ used } empty={ <Empty compact title={ __( 'No patch is needed now', 'alastor' ) }>{ __( 'None of the versions that these patches cover is active on this site. That does not mean that all your plugins are free of holes.', 'alastor' ) }</Empty> } columns={ [
							{ id: 'title', label: __( 'Hole', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ r.title } detail={ sprintf( /* translators: 1: CVE number, 2: installed version, 3: fixed version. */ __( '%1$s, installed %2$s, fixed in %3$s', 'alastor' ), r.cves.join( ', ' ), r.installed, r.fixed ) } /> },
							{ id: 'effect', label: __( 'Side effect', 'alastor' ), priority: 3 },
							{ id: 'mode', label: __( 'Mode', 'alastor' ), width: 210, priority: 2, render: ( r ) => <ModeSelect row={ r } now={ d.patch_mode } /> },
						] } />
						<details className="al-firewall-details"><summary>{ __( 'All virtual patches', 'alastor' ) }</summary><Search value={ find } onChange={ setFind } placeholder={ __( 'Search plugins or CVE numbers', 'alastor' ) } />{ ! known.length && <p>{ __( 'No patch fits. Most holes have none.', 'alastor' ) }</p> }<ul className="al-bullets">{ known.map( ( p ) => <li key={ p.id }>{ p.title } { p.cves.map( ( cve ) => <span key={ cve }><Link to={ `https://nvd.nist.gov/vuln/detail/${ cve }` }>{ cve }</Link>, </span> ) }{ sprintf( /* translators: %s: version. */ __( 'fixed in %s', 'alastor' ), p.fixed ) }{ p.source && <>{ ', ' }<Link to={ p.source }>{ __( 'source of the fix', 'alastor' ) }</Link></> }</li> ) }</ul></details>
					</Section>
					<OwnRules rows={ d.custom } />
					<Section title={ __( 'Built-in rules', 'alastor' ) } description={ sprintf( /* translators: %s: version. */ __( 'Version %s. Each match gives points, and a request is refused from 10 points on. Set a rule to "Only record" when it stops something you need on many pages; for one form, an exception is better.', 'alastor' ), summary?.version || '' ) }>
						<div>
							<Toolbar>
								<Search value={ search } onChange={ setSearch } placeholder={ __( 'Search rules', 'alastor' ) } />
								<Filter multiple label={ __( 'Kind', 'alastor' ) } value={ kind } onChange={ ( v ) => setKind( v || [] ) } options={ Object.entries( CATEGORIES() ).filter( ( [ k ] ) => d.rules.some( ( r ) => r.category === k ) ).map( ( [ value, label ] ) => ( { value, label, count: d.rules.filter( ( r ) => r.category === value ).length } ) ) } />
							</Toolbar>
							<DataTable label={ __( 'Built-in rules', 'alastor' ) } rows={ rows } perPage={ 50 } filtered={ !! ( search || kind.length ) } onClearFilters={ () => {
								setSearch( '' );
								setKind( [] );
							} } columns={ [
								{ id: 'title', label: __( 'Rule', 'alastor' ), lines: 2, sortable: true, sortValue: ( r ) => r.title, render: ( r ) => <Cell title={ r.title } detail={ r.description } /> },
								{ id: 'id', label: __( 'Number', 'alastor' ), width: 150, priority: 4, mono: true },
								{ id: 'severity', label: __( 'Severity', 'alastor' ), width: 110, priority: 3, render: ( r ) => <Severity level={ r.severity } /> },
								{ id: 'score', label: __( 'Points', 'alastor' ), width: 80, priority: 4, align: 'end', sortable: true, sortValue: ( r ) => r.score },
								{ id: 'mode', label: __( 'Mode', 'alastor' ), width: 210, priority: 2, render: ( r ) => <ModeSelect row={ r } now={ d.mode } /> },
							] } />
						</div>
					</Section>
				</div>
			);
		} }</Load>
	);
}

export function Exceptions() {
	const state = useApi( '/firewall/exceptions' );
	const remove = useAction( ( id ) => api.delete( `/firewall/exceptions/${ id }` ) );
	return (
		<Section title={ __( 'Exceptions', 'alastor' ) } description={ __( 'Made when you mark a request as legitimate. Each one covers one rule, one field and one address of the site.', 'alastor' ) }>
			<Load state={ state }>{ ( d ) => (
				<DataTable label={ __( 'Exceptions', 'alastor' ) } rows={ d.items } empty={ <Empty title={ __( 'No exceptions', 'alastor' ) }>{ __( 'If a normal request appears under Requests, open it and choose "This was legitimate".', 'alastor' ) }</Empty> } columns={ [
					{ id: 'title', label: __( 'Rule', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ r.title } detail={ <span className="al-mono al-firewall-break">{ r.path === '/*' ? __( 'Every address', 'alastor' ) : r.path }</span> } /> },
					{ id: 'field', label: __( 'Field', 'alastor' ), priority: 2, mono: true, render: ( r ) => r.field || <span className="al-dim">{ __( 'any', 'alastor' ) }</span> },
					{ id: 'expires_at', label: __( 'Valid until', 'alastor' ), width: 140, priority: 3, render: ( r ) => ( r.expired ? <Status plain value="closed">{ __( 'Ended', 'alastor' ) }</Status> : r.expires_at ? <Time value={ r.expires_at } exact /> : __( 'No end', 'alastor' ) ) },
					{ id: 'user', label: __( 'By', 'alastor' ), width: 130, priority: 4 },
					{ id: 'x', label: __( 'Actions', 'alastor' ), hideLabel: true, width: 110, align: 'end', render: ( r ) => <Button label={ named( __( 'Remove', 'alastor' ), r.title ) } size="sm" disabled={ remove.busy } onClick={ () => remove.run( r.id ).then( () => {
						toast.ok( __( 'Exception removed. The rule checks this field again.', 'alastor' ) );
						invalidate( '/firewall' );
					}, toast.error ) }>{ __( 'Remove', 'alastor' ) }</Button> },
				] } />
			) }</Load>
		</Section>
	);
}
