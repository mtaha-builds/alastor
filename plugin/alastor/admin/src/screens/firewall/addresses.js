/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Button, Cell, DataTable, Dialog, Empty, Field, Input, Load, Notice, Radios, Section, Select, Status, Time, api, invalidate, named, toast, useAction, useApi } from '../../kit';
import { DAYS } from './words';

function Add( { kind, mine, onClose } ) {
	const [ v, setV ] = useState( { kind, range: '', days: kind === 'block' ? '30' : '0', note: '' } );
	const save = useAction( () => api.post( '/firewall/addresses', { ...v, days: Number( v.days ) } ) );
	return (
		<Dialog open onClose={ onClose } locked={ save.busy } title={ __( 'Add an address', 'alastor' ) }
			onSubmit={ () => save.run().then( () => {
				toast.ok( __( 'Address added.', 'alastor' ) );
				invalidate( '/firewall' );
				onClose();
			}, () => {} ) }
			footer={ <><Button onClick={ onClose }>{ __( 'Cancel', 'alastor' ) }</Button><Button type="submit" variant="primary" busy={ save.busy }>{ __( 'Add', 'alastor' ) }</Button></> }>
			<div className="al-stack al-stack--loose">
				<Field label={ __( 'IP address or range', 'alastor' ) } required error={ save.error?.message } help={ sprintf( /* translators: %s: IP address. */ __( 'For example 203.0.113.7 or 203.0.113.0/24. You use %s now.', 'alastor' ), mine ) }><Input mono data-autofocus value={ v.range } onChange={ ( range ) => setV( { ...v, range } ) } /></Field>
				<Field group label={ __( 'List', 'alastor' ) }><Radios value={ v.kind } onChange={ ( k ) => setV( { ...v, kind: k } ) } options={ [
					{ value: 'block', label: __( 'Block', 'alastor' ), help: __( 'Every request is refused, in monitor mode too.', 'alastor' ) },
					{ value: 'allow', label: __( 'Allow', 'alastor' ), help: __( 'No rule, limit or ban of the firewall applies. Only for addresses you control.', 'alastor' ) },
				] } /></Field>
				<Field label={ __( 'Valid for', 'alastor' ) }><Select value={ v.days } onChange={ ( days ) => setV( { ...v, days } ) } options={ DAYS() } width={ 180 } /></Field>
				<Field label={ __( 'Note', 'alastor' ) } optional><Input value={ v.note } onChange={ ( note ) => setV( { ...v, note } ) } /></Field>
			</div>
		</Dialog>
	);
}

export function Addresses() {
	const state = useApi( '/firewall/addresses' );
	const [ add, setAdd ] = useState( '' );
	const remove = useAction( ( path ) => api.delete( path ) );
	const off = ( path, text ) => remove.run( path ).then( () => {
		toast.ok( text );
		invalidate( '/firewall' );
	}, toast.error );
	return (
		<Load state={ state }>{ ( d ) => (
			<div className="al-firewall-sections">
				<Section title={ __( 'Your lists', 'alastor' ) } description={ __( 'If an address is on both lists, "Allow" wins.', 'alastor' ) } actions={ <Button variant="primary" icon="plus" onClick={ () => setAdd( 'block' ) }>{ __( 'Add address', 'alastor' ) }</Button> }>
					<DataTable label={ __( 'Allowed and blocked addresses', 'alastor' ) } rows={ d.items } empty={ <Empty compact title={ __( 'Both lists are empty', 'alastor' ) }>{ __( 'Block an address that keeps coming back, or allow the address of a service that must never be stopped.', 'alastor' ) }</Empty> } columns={ [
						{ id: 'range', label: __( 'Address', 'alastor' ), render: ( r ) => <Cell title={ <span className="al-mono al-firewall-break">{ r.range }</span> } detail={ r.note } /> },
						{ id: 'kind', label: __( 'List', 'alastor' ), width: 120, render: ( r ) => ( r.expired ? <Status plain value="closed">{ __( 'Ended', 'alastor' ) }</Status> : <Status plain value={ r.kind === 'allow' ? 'allowed' : 'blocked' } /> ) },
						{ id: 'expires_at', label: __( 'Valid until', 'alastor' ), width: 150, priority: 3, render: ( r ) => ( r.expires_at ? <Time value={ r.expires_at } exact /> : __( 'No end', 'alastor' ) ) },
						{ id: 'user', label: __( 'By', 'alastor' ), width: 130, priority: 4 },
						{ id: 'x', label: __( 'Actions', 'alastor' ), hideLabel: true, width: 110, align: 'end', render: ( r ) => <Button label={ named( __( 'Remove', 'alastor' ), r.range ) } size="sm" disabled={ remove.busy } onClick={ () => off( `/firewall/addresses/${ r.id }`, __( 'Address removed.', 'alastor' ) ) }>{ __( 'Remove', 'alastor' ) }</Button> },
					] } />
				</Section>
				<Section title={ __( 'Banned now', 'alastor' ) } description={ __( 'Set by ALASTOR for a limited time. Addresses of administrators are not banned. A second ban within a week lasts twice as long, up to one day.', 'alastor' ) }>
					<DataTable label={ __( 'Banned addresses', 'alastor' ) } rows={ d.bans } empty={ <Empty compact title={ __( 'No address is banned', 'alastor' ) } /> } columns={ [
						{ id: 'ip', label: __( 'Address', 'alastor' ), render: ( r ) => <Cell title={ <span className="al-mono al-firewall-break">{ r.ip }</span> } detail={ r.reason } /> },
						{ id: 'times', label: __( 'Bans in a row', 'alastor' ), width: 120, priority: 3, align: 'end' },
						{ id: 'until', label: __( 'Until', 'alastor' ), width: 150, priority: 2, render: ( r ) => <Time value={ r.until } exact /> },
						{ id: 'x', label: __( 'Actions', 'alastor' ), hideLabel: true, width: 110, align: 'end', render: ( r ) => <Button label={ named( __( 'Lift ban', 'alastor' ), r.ip ) } size="sm" disabled={ remove.busy } onClick={ () => off( `/firewall/bans/${ r.id }`, __( 'Ban lifted.', 'alastor' ) ) }>{ __( 'Lift ban', 'alastor' ) }</Button> },
					] } />
				</Section>
				{ ! d.mine && <Notice tone="warning" title={ __( 'ALASTOR cannot read your own IP address', 'alastor' ) }>{ __( 'Lists and bans do not work until the server passes on addresses.', 'alastor' ) }</Notice> }
				{ add && <Add kind={ add } mine={ d.mine } onClose={ () => setAdd( '' ) } /> }
			</div>
		) }</Load>
	);
}
