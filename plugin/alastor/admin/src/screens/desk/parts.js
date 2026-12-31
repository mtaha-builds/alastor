/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { Link, Tag, api, invalidate, toast } from '../../kit';

const TONES = { urgent: 'critical', high: 'high', normal: 'info', low: 'neutral' };
export const Priority = ( { level, label } ) => <Tag plain tone={ TONES[ level ] || 'neutral' } shape={ TONES[ level ] === 'neutral' ? 'dot' : TONES[ level ] }>{ label }</Tag>;

const STATES = { open: [ 'neutral', 'dot' ], working: [ 'info', 'info' ], waiting: [ 'medium', 'medium' ], closed: [ 'ok', 'ok' ] };
export function TicketStatus( { ticket } ) {
	const [ tone, shape ] = ticket.status === 'closed' && ticket.outcome === 'not_solved' ? [ 'neutral', 'dot' ] : STATES[ ticket.status ] || STATES.open;
	return <Tag plain tone={ tone } shape={ shape }>{ ticket.status_label }</Tag>;
}

export const REMINDERS = () => [
	{ value: -1, label: __( 'No reminder', 'alastor' ) },
	{ value: 0, label: __( 'At that time', 'alastor' ) },
	{ value: 60, label: __( '1 hour before', 'alastor' ) },
	{ value: 1440, label: __( '1 day before', 'alastor' ) },
	{ value: 4320, label: __( '3 days before', 'alastor' ) },
];

export const refresh = () => invalidate( '/desk', '/overview' );

/** Requests of one ticket. An answer that is a ticket replaces the shown one. */
export function useChange( id, setData ) {
	const [ busy, setBusy ] = useState( '' );
	const run = async ( name, path, body = {}, text = '', method = 'post' ) => {
		setBusy( name );
		try {
			const out = await api[ method ]( path.startsWith( '/' ) ? path : `/desk/tickets/${ id }${ path && `/${ path }` }`, body, { timeout: 120000 } );
			if ( out?.history ) {
				setData( out );
			}
			refresh();
			if ( text ) {
				toast.ok( text );
			}
			return out;
		} catch ( e ) {
			toast.error( e );
			return null;
		} finally {
			setBusy( '' );
		}
	};
	return { busy, run };
}

export const Places = ( { data } ) => (
	<ul className="al-desk-places">
		{ data.places.map( ( p ) => (
			<li key={ p.title }>
				<h2>{ p.title }</h2>
				<p>{ p.text }</p>
				{ p.note && <p className="al-dim">{ p.note }</p> }
				<ul>{ p.links.map( ( l ) => <li key={ l.to }><Link to={ l.to }>{ l.label }</Link>{ /^http/.test( l.to ) && <span className="al-dim al-mono">{ l.to.replace( /^https:\/\//, '' ) }</span> }</li> ) }</ul>
			</li>
		) ) }
	</ul>
);
