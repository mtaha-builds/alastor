/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Button, Checkbox, Code, ConfirmAction, Copy, Drawer, Empty, ErrorState, Field, Input, ListInput, Load, Notice, Page, Radios, Section, Select, Textarea, Time, api, fmt, go, toast, useAction, useApi } from '../../kit';
import { Delivery, LEVELS, PLACES, PlaceState, Rows, reload } from './shared';

const random = () => window.btoa( String.fromCharCode( ...window.crypto.getRandomValues( new Uint8Array( 32 ) ) ) ).replace( /\+/g, '-' ).replace( /\//g, '_' ).replace( /=/g, '' );
const CHAT = [ 'slack', 'discord', 'teams' ];

const start = ( type, place ) => {
	const c = { ...( place?.config || {} ) };
	// A stored secret comes back as { set: true }; the field stays empty until a new one is entered.
	Object.keys( c ).forEach( ( k ) => c[ k ] && typeof c[ k ] === 'object' && ! Array.isArray( c[ k ] ) && delete c[ k ] );
	return {
		name: place?.name || '',
		people: place?.people || 'masked',
		min_level: place?.min_level || ( CHAT.includes( type ) ? 'warning' : 'info' ),
		areas: place?.areas || [],
		config: { ...( type === 'webhook' && ! place ? { secret: random() } : {} ), ...c },
	};
};

function Where( { type, v, set, place, data } ) {
	const c = v.config;
	const put = ( k ) => ( x ) => set( { ...v, config: { ...c, [ k ]: x } } );
	const kept = ( k ) => ( place?.config?.[ k ]?.set ? __( 'Stored. Leave empty to keep it.', 'alastor' ) : undefined );
	const format = ( options ) => <Field label={ __( 'Format', 'alastor' ) }><Select value={ c.format || 'json' } onChange={ put( 'format' ) } options={ options } /></Field>;
	switch ( type ) {
		case 'hub':
			return <p>{ __( 'Nothing to enter. The entries go to the hub that this site is connected to.', 'alastor' ) }</p>;
		case 'site':
			return (
				<>
					<ol className="al-logexport-steps">
						<li>{ __( 'Open ALASTOR on the other site.', 'alastor' ) }</li>
						<li>{ __( 'Go to "Log copies", then "Other sites", and choose "Connect a site".', 'alastor' ) }</li>
						<li>{ __( 'Copy the code it shows and paste it here.', 'alastor' ) }</li>
					</ol>
					<Field label={ __( 'Connection code', 'alastor' ) } required={ ! place } help={ place ? __( 'Leave empty to keep the connection.', 'alastor' ) : __( 'Use a site on another hosting account. Someone who breaks into a shared account reaches both.', 'alastor' ) }>
						<Textarea mono rows={ 4 } value={ c.code || '' } onChange={ put( 'code' ) } spellCheck={ false } />
					</Field>
				</>
			);
		case 'email':
			return (
				<>
					<Field group label={ __( 'Send to', 'alastor' ) } optional help={ sprintf( /* translators: %s: email addresses. */ __( 'Without an entry, ALASTOR writes down the addresses for notifications: %s. They stay here even if someone changes the notifications later. Best is a mailbox that is not on this server.', 'alastor' ), data.recipients.join( ', ' ) ) }>
						<ListInput value={ c.to || [] } onChange={ put( 'to' ) } max={ 10 } placeholder="name@example.org" />
					</Field>
					<Field group label={ __( 'Attached file', 'alastor' ) }>
						<Radios value={ c.attach || 'list' } onChange={ put( 'attach' ) } options={ [
							{ value: 'list', label: __( 'Checksum of each entry', 'alastor' ), help: __( 'Number, time, action and checksum. A later comparison can name the entry that was changed.', 'alastor' ) },
							{ value: 'entries', label: __( 'Complete entries', 'alastor' ), help: __( 'A readable copy as well. Email is not always encrypted on its way.', 'alastor' ) },
							{ value: 'none', label: __( 'No file', 'alastor' ), help: __( 'A comparison then only shows that something was changed on a day.', 'alastor' ) },
						] } />
					</Field>
				</>
			);
		case 'webhook':
			return (
				<>
					<Field label={ __( 'Address', 'alastor' ) } required={ ! place } help={ kept( 'url' ) }><Input type="url" value={ c.url || '' } onChange={ put( 'url' ) } placeholder="https://logs.example.org/alastor" autoComplete="off" /></Field>
					<Field label={ __( 'Signing secret', 'alastor' ) } required={ ! place } help={ kept( 'secret' ) || __( 'Enter it at the receiver too, now: ALASTOR does not show it again. The receiver uses it to check that a message is from this site.', 'alastor' ) } aside={ c.secret ? <Copy value={ c.secret }>{ __( 'Copy', 'alastor' ) }</Copy> : <Button size="sm" variant="quiet" onClick={ () => put( 'secret' )( random() ) }>{ __( 'Make a new one', 'alastor' ) }</Button> }><Input mono value={ c.secret || '' } onChange={ put( 'secret' ) } autoComplete="off" spellCheck={ false } /></Field>
					<Field label={ __( 'Authorization header', 'alastor' ) } optional help={ kept( 'auth' ) || __( 'Only if the receiver asks for one, for example "Bearer" and a token.', 'alastor' ) }><Input type="password" value={ c.auth?.clear ? '' : c.auth || '' } disabled={ !! c.auth?.clear } onChange={ put( 'auth' ) } autoComplete="off" /></Field>
					{ place?.config?.auth?.set && <Checkbox checked={ !! c.auth?.clear } onChange={ ( on ) => put( 'auth' )( on ? { clear: true } : '' ) } label={ __( 'Remove the stored Authorization header', 'alastor' ) } /> }
					{ format( [ { value: 'json', label: __( 'JSON, one message with several entries', 'alastor' ) }, { value: 'ndjson', label: __( 'JSON lines, one entry in each line', 'alastor' ) }, { value: 'cef', label: __( 'CEF lines', 'alastor' ) } ] ) }
				</>
			);
		case 'syslog':
			return (
				<>
					<Field label={ __( 'Host name', 'alastor' ) } required help={ __( 'The certificate of the server has to fit this name.', 'alastor' ) }><Input mono value={ c.host || '' } onChange={ put( 'host' ) } placeholder="logs.example.org" autoComplete="off" /></Field>
					<Field label={ __( 'Port', 'alastor' ) }><Input type="number" min={ 1 } max={ 65535 } width={ 120 } value={ c.port ?? 6514 } onChange={ put( 'port' ) } /></Field>
					{ format( [ { value: 'json', label: __( 'RFC 5424 with JSON', 'alastor' ) }, { value: 'cef', label: __( 'RFC 5424 with CEF', 'alastor' ) } ] ) }
					<Field label={ __( 'Certificate authority', 'alastor' ) } optional help={ __( 'Only for a server with a certificate you made yourself. Paste the public certificate, never a private key.', 'alastor' ) }><Textarea mono rows={ 4 } value={ c.ca || '' } onChange={ put( 'ca' ) } placeholder="-----BEGIN CERTIFICATE-----" spellCheck={ false } /></Field>
				</>
			);
		case 'storage':
			return (
				<>
					<Field label={ __( 'Endpoint', 'alastor' ) } required help={ __( 'Host name of the storage, without the bucket.', 'alastor' ) }><Input mono value={ c.endpoint || '' } onChange={ put( 'endpoint' ) } placeholder="s3.eu-central-1.amazonaws.com" autoComplete="off" /></Field>
					<Field label={ __( 'Region', 'alastor' ) } required><Input mono value={ c.region || '' } onChange={ put( 'region' ) } placeholder="eu-central-1" autoComplete="off" /></Field>
					<Field label={ __( 'Bucket', 'alastor' ) } required><Input mono value={ c.bucket || '' } onChange={ put( 'bucket' ) } autoComplete="off" /></Field>
					<Field label={ __( 'Folder', 'alastor' ) } optional><Input mono value={ c.prefix ?? 'alastor-log' } onChange={ put( 'prefix' ) } autoComplete="off" /></Field>
					<Field label={ __( 'Access key', 'alastor' ) } required={ ! place } help={ kept( 'key' ) || __( 'Give this key only the right to write new files.', 'alastor' ) }><Input mono value={ c.key || '' } onChange={ put( 'key' ) } autoComplete="off" /></Field>
					<Field label={ __( 'Secret key', 'alastor' ) } required={ ! place } help={ kept( 'secret' ) }><Input type="password" value={ c.secret || '' } onChange={ put( 'secret' ) } autoComplete="off" /></Field>
					<Checkbox checked={ !! c.path_style } onChange={ put( 'path_style' ) } label={ __( 'Put the bucket into the path of the address', 'alastor' ) } help={ __( 'Some storage servers that you run yourself need this.', 'alastor' ) } />
				</>
			);
		default:
			return <Field label={ __( 'Webhook address', 'alastor' ) } required={ ! place } help={ kept( 'url' ) || __( 'Create it in the settings of the channel. Whoever knows it can write to the channel, so it is stored encrypted.', 'alastor' ) }><Input type="url" value={ c.url || '' } onChange={ put( 'url' ) } autoComplete="off" /></Field>;
	}
}

/** Set up a new place or change one. Saving never sends anything. */
export function PlaceForm( { type, place, data, onClose } ) {
	const [ v, set ] = useState( () => start( type, place ) );
	const save = useAction( () => {
		// An empty secret means "keep".
		const config = Object.fromEntries( Object.entries( v.config ).filter( ( [ k, x ] ) => ! ( [ 'url', 'secret', 'auth', 'key', 'code' ].includes( k ) && x === '' ) ) );
		if ( place && type === 'site' && ! config.code ) {
			delete config.url;
			delete config.key;
		}
		return api.post( place ? `/logexport/targets/${ place.id }` : '/logexport/targets', { ...v, type, config } );
	} );
	const mail = type === 'email';
	const all = ! v.areas.length;
	const pick = ( id, on ) => set( { ...v, areas: on ? [ ...v.areas, id ] : v.areas.filter( ( a ) => a !== id ) } );
	return (
		<Drawer open onClose={ onClose } title={ place ? sprintf( /* translators: %s: name of a place. */ __( 'Change "%s"', 'alastor' ), place.name ) : data.types.find( ( t ) => t.id === type )?.label } description={ PLACES()[ type ]?.text }
			onSubmit={ () => {
				save.run().then( ( r ) => {
					reload();
					onClose();
					toast.ok( __( 'Saved', 'alastor' ), r.enabled ? undefined : { detail: __( 'The copy is off. Look at the text, then turn it on.', 'alastor' ) } );
					go( `/logexport/place/${ r.id }` );
				}, () => {} );
			} }
			footer={ <><Button onClick={ onClose }>{ __( 'Cancel', 'alastor' ) }</Button><Button type="submit" variant="primary" busy={ save.busy }>{ __( 'Save', 'alastor' ) }</Button></> }>
			<div className="al-stack al-stack--loose">
				{ save.error && <ErrorState error={ save.error } compact /> }
				{ place?.enabled && <Notice>{ __( 'If you change what is sent, or where to, the copy is turned off until you have seen the new text. A new name alone changes nothing.', 'alastor' ) }</Notice> }
				<Field label={ __( 'Name', 'alastor' ) } optional help={ __( 'For your own list.', 'alastor' ) }><Input value={ v.name } maxLength={ 80 } onChange={ ( name ) => set( { ...v, name } ) } /></Field>
				<Where type={ type } v={ v } set={ set } place={ place } data={ data } />
				{ ! mail && <Field label={ __( 'Entries', 'alastor' ) } help={ __( 'Changes of this copy itself are always sent.', 'alastor' ) }><Select value={ v.min_level } onChange={ ( min_level ) => set( { ...v, min_level } ) } options={ LEVELS() } /></Field> }
				{ ! mail && (
					<Field group label={ __( 'Areas', 'alastor' ) } help={ all ? __( 'All areas are sent. Tick some to send only those.', 'alastor' ) : undefined }>
						<div className="al-logexport-areas">{ data.areas.map( ( a ) => <Checkbox key={ a.id } checked={ v.areas.includes( a.id ) } onChange={ ( on ) => pick( a.id, on ) } label={ a.label } /> ) }</div>
					</Field>
				) }
				{ ( ! mail || v.config.attach === 'entries' ) && (
					<Field group label={ __( 'People in the entries', 'alastor' ) }>
						<Radios value={ v.people } onChange={ ( people ) => set( { ...v, people } ) } options={ [
							{ value: 'masked', label: __( 'Leave names out', 'alastor' ), help: __( 'No user names or email addresses, and shortened IP addresses. The number of the user account stays. A comparison still notices every change.', 'alastor' ) },
							{ value: 'full', label: __( 'Include names and IP addresses', 'alastor' ), help: __( 'Shows after a break-in who did what. These are personal data, so choose a place that only you can read.', 'alastor' ) },
						] } />
					</Field>
				) }
			</div>
		</Drawer>
	);
}

function TurnOn( { place } ) {
	const [ everything, setEverything ] = useState( false );
	return (
		<Section title={ __( 'Turn on', 'alastor' ) } description={ __( 'Nothing leaves this site before you turn the copy on.', 'alastor' ) }>
			<div className="al-stack">
				{ ! place.started_at && place.type !== 'email' && <Checkbox checked={ everything } onChange={ setEverything } label={ __( 'Also send the entries that are in the log now', 'alastor' ) } /> }
				<div className="al-row"><ConfirmAction variant="primary" disabled={ ! place.readable } path={ `/logexport/targets/${ place.id }/enable` } args={ { everything } } label={ __( 'Turn on the copy', 'alastor' ) } title={ sprintf( /* translators: %s: name of a place. */ __( 'Turn on "%s"?', 'alastor' ), place.name ) } confirmLabel={ __( 'Turn on', 'alastor' ) } onDone={ reload } /></div>
			</div>
		</Section>
	);
}

export function Place( { id } ) {
	const state = useApi( '/logexport', { poll: 30000 } );
	const sample = useApi( `/logexport/targets/${ id }/sample` );
	const [ edit, setEdit ] = useState( false );
	const test = useAction( () => api.post( `/logexport/targets/${ id }/test` ) );
	const send = useAction( () => api.post( `/logexport/targets/${ id }/send` ) );
	const retry = useAction( () => api.post( `/logexport/targets/${ id }/retry` ) );
	const say = ( a ) => a.run().then( ( r ) => {
		toast.ok( r.message );
		reload();
	}, ( e ) => {
		toast.error( e );
		reload();
	} );
	const place = state.data?.targets.find( ( t ) => t.id === Number( id ) );
	const areas = place?.areas.length ? state.data.areas.filter( ( a ) => place.areas.includes( a.id ) ).map( ( a ) => a.label ).join( ', ' ) : __( 'All areas', 'alastor' );
	const mail = place?.type === 'email';
	return (
		<Page title={ place?.name || __( 'Copy of the log', 'alastor' ) } back={ { to: '/logexport', label: __( 'Log copies', 'alastor' ) } } intro={ place && place.type_label !== place.name ? place.type_label : undefined }
			actions={ place && <><Button icon="edit" onClick={ () => setEdit( true ) }>{ __( 'Change', 'alastor' ) }</Button><Button icon="send" busy={ test.busy } disabled={ ! place.readable } onClick={ () => say( test ) }>{ __( 'Send a test', 'alastor' ) }</Button></> }>
			<Load state={ state } isEmpty={ () => ! place } empty={ <Empty title={ __( 'This place is not in the list any more', 'alastor' ) } action={ <Button href="/logexport">{ __( 'Show all places', 'alastor' ) }</Button> } /> }>{ () => (
				<>
					<div className="al-stack">
						{ ! place.readable && <Notice tone="danger" title={ __( 'The saved address or key can no longer be read', 'alastor' ) }>{ __( 'This happens when the security keys in wp-config.php change. Choose "Change" and enter it again.', 'alastor' ) }</Notice> }
						{ place.last_error && <Notice tone={ place.fails >= 3 ? 'danger' : 'warning' } title={ __( 'The last attempt failed', 'alastor' ) } actions={ place.enabled && <Button size="sm" busy={ send.busy } onClick={ () => say( send ) }>{ __( 'Try now', 'alastor' ) }</Button> }><p>{ place.last_error }</p><p className="al-dim"><Time value={ place.last_error_at } />{ place.enabled && place.next_try > state.data.now && <>. { sprintf( /* translators: %s: time. */ __( 'Next attempt: %s. Entries wait in their order until then.', 'alastor' ), fmt.datetime( place.next_try ) ) }</> }</p></Notice> }
						{ place.refused > 0 && <Notice tone="warning" title={ sprintf( /* translators: %s: number. */ __( 'Entries that this place did not accept: %s', 'alastor' ), fmt.number( place.refused ) ) } actions={ <Button size="sm" busy={ retry.busy } onClick={ () => say( retry ) }>{ __( 'Send all of them again', 'alastor' ) }</Button> }>{ __( 'It answered that their content is wrong or too large. The reason is in the list below. They are kept there for 30 days.', 'alastor' ) }</Notice> }
						<Rows items={ [
							{ label: __( 'State', 'alastor' ), value: <PlaceState place={ place } /> },
							{ label: __( 'Goes to', 'alastor' ), value: <span className="al-mono al-logexport-wrap">{ place.where }</span> },
							! mail && { label: __( 'Level', 'alastor' ), value: LEVELS().find( ( l ) => l.value === place.min_level ).label },
							! mail && { label: __( 'Areas', 'alastor' ), value: areas },
							{ label: __( 'People', 'alastor' ), value: mail && place.config.attach !== 'entries' ? __( 'Not in the message', 'alastor' ) : place.people === 'full' ? __( 'With user names and IP addresses', 'alastor' ) : __( 'Without names, IP addresses shortened', 'alastor' ) },
							{ label: __( 'Last sent', 'alastor' ), value: place.last_ok_at ? <Time value={ place.last_ok_at } /> : __( 'Nothing yet', 'alastor' ) },
							{ label: mail ? __( 'Messages sent', 'alastor' ) : __( 'Entries sent', 'alastor' ), value: fmt.number( place.sent_total ) },
							{ label: __( 'Waiting', 'alastor' ), value: <>{ fmt.number( place.waiting + place.unread ) }{ place.oldest && <span className="al-dim"> · <Time value={ place.oldest } prefix={ __( 'oldest', 'alastor' ) } /></span> }</> },
						] } />
					</div>
					<Section title={ __( 'Exactly this is sent', 'alastor' ) } description={ sample.data && ! sample.data.real ? __( 'No entry of the log fits this place yet, so this is the text of a test.', 'alastor' ) : mail ? __( 'Made from the entries of today. The real message covers a whole day.', 'alastor' ) : __( 'Made from the newest entries that fit. Passwords, tokens and keys are replaced by [redacted].', 'alastor' ) }>
						<Load state={ sample }>{ ( s ) => <div className="al-stack">{ s.parts.map( ( p ) => <Code key={ p.label } block wrap label={ p.label } maxHeight={ 360 }>{ p.text }</Code> ) }</div> }</Load>
					</Section>
					{ place.enabled ? (
						<Section title={ __( 'Delivery', 'alastor' ) } actions={ <Button icon="refresh" busy={ send.busy } onClick={ () => say( send ) }>{ __( 'Send what waits', 'alastor' ) }</Button> }><Delivery target={ place.id } /></Section>
					) : <TurnOn place={ place } /> }
					<Section title={ __( 'End this copy', 'alastor' ) } description={ __( 'What was copied before stays at the other place. ALASTOR first sends what still waits and a last note there.', 'alastor' ) }>
						<div className="al-row">
							{ place.enabled && <ConfirmAction path={ `/logexport/targets/${ place.id }/disable` } args={ {} } label={ __( 'Turn off', 'alastor' ) } title={ __( 'Turn off this copy?', 'alastor' ) } onDone={ reload } /> }
							<ConfirmAction danger icon="trash" path={ `/logexport/targets/${ place.id }/delete` } args={ {} } label={ __( 'Remove', 'alastor' ) } title={ __( 'Remove this place?', 'alastor' ) } onDone={ () => {
								go( '/logexport' );
								reload();
							} } />
						</div>
					</Section>
					{ edit && <PlaceForm type={ place.type } place={ place } data={ state.data } onClose={ () => {
						setEdit( false );
						sample.reload();
					} } /> }
				</>
			) }</Load>
		</Page>
	);
}
