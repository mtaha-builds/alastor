/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Button, Code, Field, Input, KeyValue, Notice, Section, Select, Severity, Textarea, api, fmt, useAction } from '../../kit';
import { Action, place } from './words';

export function TestTool() {
	const [ v, setV ] = useState( { method: 'GET', uri: '/?s=shoes', body: '', agent: window.navigator.userAgent, ip: '' } );
	const [ r, setR ] = useState( null );
	const run = useAction( () => api.post( '/firewall/test', v ) );
	const set = ( part ) => {
		setR( null );
		setV( { ...v, ...part } );
	};
	return (
		<Section title={ __( 'Test a request', 'alastor' ) } description={ __( 'Describe a request, and ALASTOR compares it with all rules, lists and exceptions as if a visitor had sent it. Nothing is sent or recorded.', 'alastor' ) }>
			<form className="al-stack al-stack--loose al-firewall-form" onSubmit={ ( e ) => {
				e.preventDefault();
				run.run().then( setR, () => {} );
			} }>
				<div className="al-firewall-line">
					<Field label={ __( 'Method', 'alastor' ) }><Select value={ v.method } onChange={ ( method ) => set( { method } ) } options={ [ 'GET', 'POST', 'PUT', 'DELETE', 'TRACE' ].map( ( m ) => ( { value: m, label: m } ) ) } /></Field>
					<Field label={ __( 'Address', 'alastor' ) } help={ __( 'With everything after the question mark.', 'alastor' ) }><Input mono value={ v.uri } onChange={ ( uri ) => set( { uri } ) } /></Field>
				</div>
				{ ! [ 'GET', 'TRACE' ].includes( v.method ) && <Field label={ __( 'Content', 'alastor' ) } help={ __( 'Form data such as name=Anna&message=Hello, or JSON.', 'alastor' ) }><Textarea mono rows={ 4 } value={ v.body } onChange={ ( body ) => set( { body } ) } /></Field> }
				<Field label={ __( 'Browser name', 'alastor' ) } optional><Input mono value={ v.agent } onChange={ ( agent ) => set( { agent } ) } /></Field>
				<Field label={ __( 'IP address', 'alastor' ) } optional help={ __( 'To see whether it is on one of your lists.', 'alastor' ) }><Input mono width={ 240 } value={ v.ip } onChange={ ( ip ) => set( { ip } ) } /></Field>
				<div><Button type="submit" variant="primary" icon="play" busy={ run.busy }>{ __( 'Test', 'alastor' ) }</Button></div>
			</form>
			<div role="status" className="al-firewall-answer">
				{ run.error && <Notice tone="danger" title={ run.error.title }>{ run.error.message }</Notice> }
				{ r && <div className="al-stack al-stack--loose">
					<KeyValue items={ [
						{ label: __( 'With your settings', 'alastor' ), value: r.list === 'allow' ? __( 'Allowed: the address is on your allow list', 'alastor' ) : r.list === 'block' ? __( 'Blocked: the address is on your block list', 'alastor' ) : <Action value={ r.now.action } /> },
						{ label: __( 'With blocking on', 'alastor' ), value: <Action value={ r.block } /> },
						{ label: __( 'Points', 'alastor' ), value: sprintf( /* translators: 1: points, 2: limit. */ __( '%1$d of %2$d', 'alastor' ), r.now.score, r.limit ) },
						{ label: __( 'Time for the rules', 'alastor' ), value: sprintf( /* translators: %s: milliseconds. */ __( '%s ms on this server, for this request', 'alastor' ), fmt.number( r.ms, 2 ) ) },
					] } />
					{ r.now.matches.map( ( m ) => (
						<div key={ m.id } className="al-firewall-match">
							<div className="al-row al-row--between"><strong>{ m.title }</strong><Severity level={ m.severity } /></div>
							<p className="al-dim">{ place( m.where, m.field ) } · <span className="al-mono">{ m.id }</span> · { sprintf( /* translators: %d: points. */ __( '%d points', 'alastor' ), m.score ) }</p>
							{ m.value && <Code block wrap label={ __( 'Matched text', 'alastor' ) }>{ m.value }</Code> }
						</div>
					) ) }
				</div> }
			</div>
		</Section>
	);
}
