/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, sprintf } from '@wordpress/i18n';
import { Cell, DataTable, Empty, KeyValue, Notice, Section, Status, Tag, Time, Button, api, fmt, invalidate, toast } from '../../kit';

export const reload = () => invalidate( '/logexport', '/overview', '/findings' );

export const LEVELS = () => [
	{ value: 'info', label: __( 'All levels', 'alastor' ) },
	{ value: 'notice', label: __( 'Notice and higher', 'alastor' ) },
	{ value: 'warning', label: __( 'Warning and higher', 'alastor' ) },
	{ value: 'critical', label: __( 'Critical only', 'alastor' ) },
];

/** What each place is good for, in the order in which they are offered. */
export const PLACES = () => ( {
	hub: { icon: 'server', text: __( 'Uses the connection that this site has with your hub already. The hub takes entries and gives them back for a comparison. This site cannot change or delete them there.', 'alastor' ) },
	site: { icon: 'globe', text: __( 'Any other WordPress site of yours with ALASTOR. It takes entries and gives them back for a comparison. This site cannot change or delete them there.', 'alastor' ) },
	email: { icon: 'mail', text: __( 'One message a day with the number of entries and a checksum over all of them. It shows later whether the log of that day was changed. What is written after the last message is not covered yet.', 'alastor' ) },
	webhook: { icon: 'link', text: __( 'Signed messages in JSON or CEF to an address of yours, for example a log collector or a script on another server.', 'alastor' ) },
	syslog: { icon: 'database', text: __( 'RFC 5424 over TLS, with JSON or CEF text, for a log server or SIEM that you run already.', 'alastor' ) },
	slack: { icon: 'notifications', text: __( 'Readable messages in a channel. People who manage the channel can delete them, and ALASTOR cannot read them back.', 'alastor' ) },
	discord: { icon: 'notifications', text: __( 'Readable messages in a channel. People who manage the channel can delete them, and ALASTOR cannot read them back.', 'alastor' ) },
	teams: { icon: 'notifications', text: __( 'Readable messages in a channel. People who manage the channel can delete them, and ALASTOR cannot read them back.', 'alastor' ) },
	storage: { icon: 'backups', text: __( 'Files in a bucket you have already. With a retention lock in the bucket, nobody can delete them before the time you set. Your provider may charge for storage. You do not need this.', 'alastor' ) },
} );

export function PlaceState( { place } ) {
	if ( ! place.readable ) {
		return <Status value="problem">{ __( 'Key cannot be read', 'alastor' ) }</Status>;
	}
	if ( ! place.enabled ) {
		return <Status value="off" />;
	}
	if ( place.fails >= 3 ) {
		return <Status value="problem">{ __( 'Does not arrive', 'alastor' ) }</Status>;
	}
	if ( place.fails > 0 ) {
		return <Status value="attention">{ __( 'Tries again', 'alastor' ) }</Status>;
	}
	return <Status value="on" />;
}

const STATES = () => ( {
	waiting: [ 'neutral', 'ask', __( 'Waiting', 'alastor' ) ],
	sent: [ 'ok', 'ok', __( 'Sent', 'alastor' ) ],
	refused: [ 'high', 'cross', __( 'Not accepted', 'alastor' ) ],
} );

export function Delivery( { target, state = '', onClear, sync } ) {
	const again = async ( r ) => {
		try {
			toast.ok( ( await api.post( `/logexport/queue/${ r.id }/retry` ) ).message );
		} catch ( e ) {
			toast.error( e );
		}
		reload();
	};
	return (
		<DataTable
			label={ __( 'Delivery', 'alastor' ) } path="/logexport/queue" params={ { target_id: target, state } } syncUrl={ sync } dense poll={ 30000 }
			filtered={ !! state } onClearFilters={ onClear } rowLabel={ ( r ) => `${ r.title } ${ r.object }` }
			empty={ <Empty title={ __( 'Nothing was sent yet', 'alastor' ) } compact>{ __( 'An entry appears here as soon as it is written to the log while a copy is on. Sent ones are listed for 7 days.', 'alastor' ) }</Empty> }
			columns={ [
				{ id: 'entry', label: __( 'Entry', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ <>{ r.title }{ r.kind === 'event' && <span className="al-dim"> #{ r.event_id }</span> }</> } detail={ r.error && r.state !== 'sent' ? r.error : r.object } to={ r.kind === 'event' && r.action ? `/activity/${ r.event_id }` : undefined } /> },
				! target && { id: 'target', label: __( 'Place', 'alastor' ), priority: 3, width: 190 },
				{ id: 'state', label: __( 'State', 'alastor' ), width: 130, render: ( r ) => <Tag plain tone={ STATES()[ r.state ][ 0 ] } shape={ STATES()[ r.state ][ 1 ] }>{ STATES()[ r.state ][ 2 ] }</Tag> },
				{ id: 'tries', label: __( 'Attempts', 'alastor' ), priority: 3, width: 90, align: 'end' },
				{ id: 'queued_at', label: __( 'Written', 'alastor' ), priority: 2, width: 130, nowrap: true, render: ( r ) => <Time value={ r.queued_at } /> },
				{ id: 'sent_at', label: __( 'Finished', 'alastor' ), priority: 3, width: 130, nowrap: true, render: ( r ) => ( r.sent_at ? <Time value={ r.sent_at } /> : <span className="al-dim">{ __( 'not yet', 'alastor' ) }</span> ) },
				{ id: 'again', label: __( 'Send again', 'alastor' ), hideLabel: true, priority: 2, width: 110, align: 'end', render: ( r ) => r.state === 'refused' && <Button size="sm" onClick={ () => again( r ) }>{ __( 'Send again', 'alastor' ) }</Button> },
			].filter( Boolean ) }
		/>
	);
}

const KINDS = () => ( {
	changed: [ 'critical', 'cross', __( 'Changed', 'alastor' ) ],
	missing: [ 'critical', 'cross', __( 'Only in the copy', 'alastor' ) ],
	extra: [ 'high', 'ask', __( 'Only in the log here', 'alastor' ) ],
} );
const Kind = ( { type } ) => <Tag plain tone={ KINDS()[ type ][ 0 ] } shape={ KINDS()[ type ][ 1 ] }>{ KINDS()[ type ][ 2 ] }</Tag>;

function Sides( { fields } ) {
	const side = ( v ) => ( v === null ? <span className="al-dim">{ __( 'nothing', 'alastor' ) }</span> : v || <span className="al-dim">{ __( 'empty', 'alastor' ) }</span> );
	if ( ! fields.length ) {
		return <p className="al-dim">{ __( 'The copy holds only a checksum of this entry, so the changed part cannot be named.', 'alastor' ) }</p>;
	}
	return (
		<table className="al-logexport-sides">
			<thead><tr><th scope="col">{ __( 'Part', 'alastor' ) }</th><th scope="col">{ __( 'In the copy', 'alastor' ) }</th><th scope="col">{ __( 'In the log here', 'alastor' ) }</th></tr></thead>
			<tbody>{ fields.map( ( f ) => <tr key={ f.label }><th scope="row">{ f.label }</th><td>{ side( f.copy ) }</td><td>{ side( f.log ) }</td></tr> ) }</tbody>
		</table>
	);
}

/** Result of one comparison, with the first difference opened. */
export function Difference( { result, name, at } ) {
	const { first, list = [] } = result;
	const nothing = ! result.differ && ! result.same;
	const tone = result.differ ? 'danger' : result.removed || nothing || result.unverifiable ? 'warning' : 'ok';
	const title = result.differ ? __( 'The log and the copy are different', 'alastor' ) : nothing ? __( 'Nothing could be confirmed', 'alastor' ) : result.removed ? __( 'Entries were deleted here', 'alastor' ) : __( 'The log matches the copy', 'alastor' );
	return (
		<div className="al-stack">
			<Notice tone={ tone } title={ name ? `${ name }: ${ title }` : title } live={ ! at }>
				<p>{ result.text }</p>
				{ at && <p className="al-dim"><Time value={ at } prefix={ __( 'Compared', 'alastor' ) } /></p> }
			</Notice>
			{ first && (
				<Section level={ 3 } title={ sprintf( /* translators: %d: number of an entry. */ __( 'First difference: entry %d', 'alastor' ), first.id ) } description={ <><Kind type={ first.type } />{ first.time ? ` ${ fmt.datetime( first.time ) }` : '' }</> }>
					<Sides fields={ first.fields } />
				</Section>
			) }
			{ list.length > 1 && (
				<DataTable label={ __( 'All differences', 'alastor' ) } rows={ list } dense detail={ ( r ) => <Sides fields={ r.fields } /> } columns={ [
					{ id: 'id', label: __( 'Entry', 'alastor' ), width: 100, render: ( r ) => `#${ r.id }` },
					{ id: 'type', label: __( 'Difference', 'alastor' ), render: ( r ) => <Kind type={ r.type } /> },
					{ id: 'time', label: __( 'Written', 'alastor' ), priority: 2, nowrap: true, render: ( r ) => ( r.time ? fmt.datetime( r.time ) : '' ) },
				] } />
			) }
			{ result.differ > list.length && <p className="al-dim">{ sprintf( /* translators: 1, 2: numbers. */ __( 'The first %1$s of %2$s differences are listed.', 'alastor' ), fmt.number( list.length ), fmt.number( result.differ ) ) }</p> }
		</div>
	);
}

export const Rows = ( { items } ) => <KeyValue items={ items.filter( Boolean ) } />;
