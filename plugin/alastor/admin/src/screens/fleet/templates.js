/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useMemo, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Ask, Button, Cell, Checkbox, DataTable, Dialog, Empty, ErrorState, Field, Input, Link, Load, Notice, Page, Search, Section, Select, Time, api, fmt, go, toast, useAction, useApi, useUnsaved } from '../../kit';
import { Act, host, refresh } from './common';

/** Choose sites for one template or pack. Sites that do not allow it are listed, but cannot be chosen. */
function Choose( { set, onClose } ) {
	const state = useApi( set ? '/fleet/hub/choose' : '' );
	const [ search, setSearch ] = useState( '' );
	const [ picked, setPicked ] = useState( [] );
	const [ todo, setTodo ] = useState( null );
	useEffect( () => {
		setPicked( ( state.data?.items || [] ).filter( ( s ) => set?.do === 'template' && s.template_id === set.id && s.state === 'active' ).map( ( s ) => s.id ) );
		setSearch( '' );
	}, [ set ] ); // eslint-disable-line react-hooks/exhaustive-deps
	const can = ( s ) => s.state === 'active' && s.rights.includes( 'settings' );
	const rows = ( state.data?.items || [] ).filter( ( s ) => `${ s.name } ${ s.url } ${ s.label }`.toLowerCase().includes( search.trim().toLowerCase() ) );
	const open = rows.filter( can );
	const all = open.length > 0 && open.every( ( s ) => picked.includes( s.id ) );
	const toggle = ( ids, on ) => setPicked( ( old ) => ( on ? [ ...new Set( [ ...old, ...ids ] ) ] : old.filter( ( i ) => ! ids.includes( i ) ) ) );
	if ( todo ) {
		return <Act todo={ todo } onClose={ () => {
			setTodo( null );
			onClose();
		} } onDone={ ( a ) => {
			setTodo( null );
			onClose();
			if ( a?.batch ) {
				go( '/fleet/tasks', { query: { batch: a.batch } } );
			}
		} } />;
	}
	return (
		<Dialog
			open={ !! set } onClose={ onClose } size="md" title={ set ? sprintf( /* translators: %s: name of a template or rule pack. */ __( 'Send %s to', 'alastor' ), set.name ) : '' } description={ __( 'You see what changes on each site before anything is sent.', 'alastor' ) }
			footer={ <><Button onClick={ onClose }>{ __( 'Cancel', 'alastor' ) }</Button><Button variant="primary" disabled={ ! picked.length } onClick={ () => setTodo( { args: { do: set.do, set: set.id, sites: picked }, title: set.do === 'template' ? __( 'Send this template?', 'alastor' ) : __( 'Send this rule pack?', 'alastor' ), confirm: __( 'Send', 'alastor' ) } ) }>{ picked.length ? sprintf( /* translators: %s: number of sites. */ _n( 'See the changes for %s site', 'See the changes for %s sites', picked.length, 'alastor' ), fmt.number( picked.length ) ) : __( 'See the changes', 'alastor' ) }</Button></> }
		>
			<Load state={ state } isEmpty={ ( d ) => ! d.items.length } empty={ <Empty compact title={ __( 'No site is connected yet', 'alastor' ) } /> }>
				{ () => (
					<div className="al-stack">
						<Search value={ search } onChange={ setSearch } placeholder={ __( 'Search name, address or label', 'alastor' ) } />
						<Checkbox label={ search ? __( 'All that match', 'alastor' ) : __( 'All sites that allow it', 'alastor' ) } checked={ all } indeterminate={ ! all && open.some( ( s ) => picked.includes( s.id ) ) } disabled={ ! open.length } onChange={ ( on ) => toggle( open.map( ( s ) => s.id ), on ) } />
						<div className="al-fleet-choose">
							{ rows.map( ( s ) => <Checkbox key={ s.id } label={ s.name || host( s.url ) } help={ can( s ) ? [ host( s.url ), s.label ].filter( Boolean ).join( ' \u00b7 ' ) : ( s.state === 'active' ? __( 'The owner of the site does not allow this.', 'alastor' ) : __( 'This site has disconnected.', 'alastor' ) ) } checked={ picked.includes( s.id ) } disabled={ ! can( s ) } onChange={ ( on ) => toggle( [ s.id ], on ) } /> ) }
							{ ! rows.length && <p className="al-dim">{ __( 'No site matches.', 'alastor' ) }</p> }
						</div>
					</div>
				) }
			</Load>
		</Dialog>
	);
}

function Packs( { data, send } ) {
	const input = useRef( null );
	const add = useAction( ( content ) => api.post( '/fleet/hub/packs', { content } ) );
	const pick = async ( e ) => {
		const file = e.target.files[ 0 ];
		e.target.value = '';
		if ( ! file ) {
			return;
		}
		if ( file.size > 3145728 ) {
			toast.error( __( 'The file is larger than 3 MB, so it is not a rule pack.', 'alastor' ) );
			return;
		}
		try {
			const out = await add.run( await file.text() );
			toast.ok( sprintf( /* translators: 1: pack name and version, 2: id of a key. */ __( '%1$s is ready to send. The signature is valid (key %2$s).', 'alastor' ), out.name, out.key_id ) );
			refresh();
		} catch {} // Shown below.
	};
	return (
		<Section title={ __( 'Rule packs', 'alastor' ) } description={ __( 'A signed file with newer rules for the scanner and the firewall. Each site checks the signature with the keys that its own owner trusts. A hub cannot add a key there.', 'alastor' ) } actions={ data.has_key && <Button icon="upload" busy={ add.busy } onClick={ () => input.current.click() }>{ __( 'Add a pack', 'alastor' ) }</Button> }>
			<div className="al-stack">
				<input ref={ input } type="file" accept=".json,application/json" className="al-sr" tabIndex={ -1 } aria-label={ __( 'Rule pack file', 'alastor' ) } onChange={ pick } />
				{ add.error && <ErrorState compact error={ add.error } /> }
				{ ! data.has_key && <Notice tone="info" title={ __( 'This hub trusts no key yet', 'alastor' ) } actions={ <Button size="sm" href="/updates">{ __( 'Rule updates', 'alastor' ) }</Button> }>{ __( 'Add the public key of whoever signs the packs first. Without it, the hub cannot check a pack before it sends it.', 'alastor' ) }</Notice> }
				{ ( data.has_key || data.packs.length > 0 ) && <DataTable label={ __( 'Rule packs', 'alastor' ) } rows={ data.packs } rowLabel={ ( r ) => r.name } empty={ <Empty compact title={ __( 'No pack is kept here', 'alastor' ) }>{ __( 'The newest five packs stay here for sending.', 'alastor' ) }</Empty> } columns={ [
					{ id: 'name', label: __( 'Pack', 'alastor' ), render: ( r ) => r.name },
					{ id: 'updated_at', label: __( 'Added', 'alastor' ), width: 150, priority: 2, render: ( r ) => <Time value={ r.updated_at } /> },
					{ id: 'do', label: __( 'Action', 'alastor' ), hideLabel: true, width: 150, align: 'end', render: ( r ) => <Button size="sm" onClick={ () => send( { do: 'rules', id: r.id, name: r.name } ) }>{ __( 'Send to sites', 'alastor' ) }</Button> },
				] } /> }
			</div>
		</Section>
	);
}

export function Templates() {
	const state = useApi( '/fleet/hub/templates' );
	const [ set, setSet ] = useState( null );
	const [ gone, setGone ] = useState( null );
	const remove = async () => {
		const t = gone;
		setGone( null );
		try {
			await api.delete( `/fleet/hub/templates/${ t.id }` );
			toast.ok( __( 'Template deleted', 'alastor' ) );
		} catch ( e ) {
			toast.error( e );
		}
		refresh();
	};
	return (
		<Load state={ state }>
			{ ( d ) => (
				<>
					<Section title={ __( 'Templates', 'alastor' ) } description={ __( 'A template is a list of minimum settings. Sending it makes a site stricter where it is weaker, and never weaker anywhere. After that the hub warns you when the site falls below it.', 'alastor' ) } actions={ <Button variant="primary" icon="plus" href="/fleet/templates/new">{ __( 'New template', 'alastor' ) }</Button> }>
						<DataTable label={ __( 'Templates', 'alastor' ) } rows={ d.items } rowLabel={ ( r ) => r.name } onRow={ ( r ) => go( `/fleet/templates/${ r.id }` ) } empty={ <Empty art="copies" title={ __( 'No template yet', 'alastor' ) }>{ __( 'Make one from the settings of this site, or choose each setting yourself.', 'alastor' ) }</Empty> } columns={ [
							{ id: 'name', label: __( 'Template', 'alastor' ), render: ( r ) => <Cell title={ r.name } detail={ sprintf( /* translators: %s: number of settings. */ _n( '%s setting', '%s settings', Object.keys( r.data ).length, 'alastor' ), fmt.number( Object.keys( r.data ).length ) ) } /> },
							{ id: 'sites', label: __( 'Used by', 'alastor' ), width: 120, priority: 2, render: ( r ) => sprintf( /* translators: %s: number of sites. */ _n( '%s site', '%s sites', r.sites, 'alastor' ), fmt.number( r.sites ) ) },
							{ id: 'updated_at', label: __( 'Changed', 'alastor' ), width: 140, priority: 3, render: ( r ) => <Time value={ r.updated_at } /> },
							{ id: 'do', label: __( 'Actions', 'alastor' ), hideLabel: true, width: 240, align: 'end', render: ( r ) => <div className="al-row al-fleet-end"><Button size="sm" onClick={ () => setSet( { do: 'template', id: r.id, name: r.name } ) }>{ __( 'Send to sites', 'alastor' ) }</Button><Button size="sm" variant="quiet" icon="trash" label={ sprintf( /* translators: %s: name of a template. */ __( 'Delete %s', 'alastor' ), r.name ) } onClick={ () => setGone( r ) } /></div> },
						] } />
					</Section>
					<Packs data={ d } send={ setSet } />
					<Choose set={ set } onClose={ () => setSet( null ) } />
					<Ask open={ !! gone } danger title={ gone ? sprintf( /* translators: %s: name of a template. */ __( 'Delete the template %s?', 'alastor' ), gone.name ) : '' } confirmLabel={ __( 'Delete', 'alastor' ) } onClose={ () => setGone( null ) } onConfirm={ remove }><p>{ __( 'The sites keep their settings. The hub no longer warns when they become weaker.', 'alastor' ) }</p></Ask>
				</>
			) }
		</Load>
	);
}

const NONE = '-';

function Form( { data, item } ) {
	const start = item?.data || {};
	const [ name, setName ] = useState( item?.name || '' );
	const [ values, setValues ] = useState( start );
	const [ leaving, setLeaving ] = useState( null );
	const save = useAction( () => ( item ? api.put( `/fleet/hub/templates/${ item.id }`, { name, values } ) : api.post( '/fleet/hub/templates', { name, values } ) ) );
	const key = ( v ) => JSON.stringify( Object.entries( v ).sort() );
	const dirty = name !== ( item?.name || '' ) || key( values ) !== key( start );
	const [ saved, setSaved ] = useState( false );
	useUnsaved( dirty && ! saved, ( proceed ) => setLeaving( () => proceed ) );
	useEffect( () => {
		if ( saved ) {
			go( '/fleet/templates' ); // Only now, when leaving no longer asks.
			refresh();
		}
	}, [ saved ] );
	const groups = useMemo( () => {
		const out = new Map();
		data.fields.forEach( ( f ) => out.set( f.group, [ ...( out.get( f.group ) || [] ), f ] ) );
		return [ ...out ];
	}, [ data.fields ] );
	const choose = ( id, v ) => setValues( ( old ) => {
		const next = { ...old };
		if ( v === NONE ) {
			delete next[ id ];
		} else {
			next[ id ] = JSON.parse( v );
		}
		return next;
	} );
	const n = Object.keys( values ).length;
	const submit = async ( e ) => {
		e.preventDefault();
		try {
			await save.run();
			toast.ok( __( 'Template saved', 'alastor' ) );
			setSaved( true );
		} catch {} // Shown below.
	};
	return (
		<form className="al-stack al-stack--loose al-fleet-form" onSubmit={ submit }>
			<Field label={ __( 'Name', 'alastor' ) } required error={ save.error?.fields?.name }><Input value={ name } onChange={ setName } maxLength={ 100 } width={ 320 } /></Field>
			<div className="al-row">
				<Button onClick={ () => setValues( { ...data.own } ) }>{ __( 'Take the settings of this site', 'alastor' ) }</Button>
				<Button variant="quiet" disabled={ ! n } onClick={ () => setValues( {} ) }>{ __( 'Clear all', 'alastor' ) }</Button>
				<span className="al-dim" role="status">{ sprintf( /* translators: 1: number chosen, 2: number in all. */ __( '%1$s of %2$s settings chosen', 'alastor' ), fmt.number( n ), fmt.number( data.fields.length ) ) }</span>
			</div>
			{ groups.map( ( [ group, fields ] ) => (
				<Section key={ group } title={ group }>
					<div className="al-fleet-fields">
						{ fields.map( ( f ) => <Field key={ f.id } label={ f.label }><Select value={ f.id in values ? JSON.stringify( values[ f.id ] ) : NONE } onChange={ ( v ) => choose( f.id, v ) } options={ [ { value: NONE, label: __( 'Not part of the template', 'alastor' ) }, ...f.values.map( ( v, i ) => ( { value: JSON.stringify( v.value ), label: i ? sprintf( /* translators: %s: value of a setting. */ __( 'At least: %s', 'alastor' ), v.label ) : v.label } ) ) ] } /></Field> ) }
					</div>
				</Section>
			) ) }
			<p className="al-dim">{ __( 'Templates hold no addresses, keys, users, folders or exceptions, so nothing of that kind can be sent to a site.', 'alastor' ) } { __( 'The weakest value of a setting changes nothing on a site.', 'alastor' ) }</p>
			{ save.error && ! save.error.fields?.name && <ErrorState compact error={ save.error } /> }
			<div className="al-row">
				<Button type="submit" variant="primary" busy={ save.busy } disabled={ ! dirty || ! n || ! name.trim() }>{ __( 'Save template', 'alastor' ) }</Button>
				<Button variant="quiet" href="/fleet/templates">{ __( 'Cancel', 'alastor' ) }</Button>
				{ item?.sites > 0 && <span className="al-dim">{ __( 'Sites that use it are compared with the new values at once. Send it again to change them.', 'alastor' ) }</span> }
			</div>
			<Ask open={ !! leaving } title={ __( 'Leave without saving?', 'alastor' ) } confirmLabel={ __( 'Leave', 'alastor' ) } onClose={ () => setLeaving( null ) } onConfirm={ () => {
				const proceed = leaving;
				setLeaving( null );
				proceed();
			} }><p>{ __( 'Your changes to this template are lost.', 'alastor' ) }</p></Ask>
		</form>
	);
}

export function Template( { id } ) {
	const state = useApi( '/fleet/hub/templates' );
	const item = id === 'new' ? null : state.data?.items.find( ( t ) => String( t.id ) === id );
	return (
		<Page title={ item?.name || ( id === 'new' ? __( 'New template', 'alastor' ) : __( 'Template', 'alastor' ) ) } back={ { to: '/fleet/templates', label: __( 'Templates and rules', 'alastor' ) } } intro={ __( 'Choose only what every site must have at least. Leave the rest to the site.', 'alastor' ) }>
			<Load state={ state }>{ ( d ) => ( id !== 'new' && ! item ? <Empty title={ __( 'This template no longer exists', 'alastor' ) } action={ <Link to="/fleet/templates">{ __( 'All templates', 'alastor' ) }</Link> } /> : <Form key={ item?.updated_at || 'new' } data={ d } item={ item } /> ) }</Load>
		</Page>
	);
}
