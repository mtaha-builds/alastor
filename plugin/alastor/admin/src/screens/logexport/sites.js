/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Button, Cell, Code, ConfirmAction, Copy, DataTable, Dialog, Empty, ErrorState, Field, Input, Load, Notice, Page, Search, Section, Status, Textarea, Time, Toolbar, api, fmt, go, useAction, useApi, useRoute } from '../../kit';
import { Rows, reload } from './shared';

function Connect( { onClose } ) {
	const [ name, setName ] = useState( '' );
	const [ code, setCode ] = useState( '' );
	const add = useAction( () => api.post( '/logexport/sources', { name } ) );
	if ( code ) {
		return (
			<Dialog open onClose={ onClose } title={ __( 'Connection code', 'alastor' ) } description={ __( 'On the other site, open ALASTOR, "Log copies", choose "Second WordPress site of yours" and paste this code there.', 'alastor' ) } footer={ <Button variant="primary" onClick={ onClose }>{ __( 'I have copied it', 'alastor' ) }</Button> }>
				<div className="al-stack">
					<Notice tone="warning">{ __( 'The code is shown only now. Whoever has it can add entries to this list and read the ones that came with it, so send it only to yourself.', 'alastor' ) }</Notice>
					<Field label={ __( 'Code', 'alastor' ) } aside={ <Copy value={ code }>{ __( 'Copy', 'alastor' ) }</Copy> }><Textarea mono readOnly rows={ 5 } value={ code } onChange={ () => {} } /></Field>
				</div>
			</Dialog>
		);
	}
	return (
		<Dialog open onClose={ onClose } size="sm" title={ __( 'Connect a site', 'alastor' ) } onSubmit={ () => add.run().then( ( r ) => {
			setCode( r.code );
			reload();
		}, () => {} ) } footer={ <><Button onClick={ onClose }>{ __( 'Cancel', 'alastor' ) }</Button><Button type="submit" variant="primary" busy={ add.busy } disabled={ ! name.trim() }>{ __( 'Make the code', 'alastor' ) }</Button></> }>
			<div className="al-stack">
				<Field label={ __( 'Name of the other site', 'alastor' ) } required help={ __( 'As you want to see it in this list.', 'alastor' ) }><Input value={ name } maxLength={ 80 } onChange={ setName } data-autofocus /></Field>
				{ add.error && <ErrorState error={ add.error } compact /> }
			</div>
		</Dialog>
	);
}

const State = ( { s } ) => {
	if ( ! s.readable ) {
		return <Status value="problem">{ __( 'Connect again', 'alastor' ) }</Status>;
	}
	if ( ! s.last_at ) {
		return <Status value="unknown">{ __( 'Nothing arrived yet', 'alastor' ) }</Status>;
	}
	return s.silent ? <Status value="problem">{ __( 'Went quiet', 'alastor' ) }</Status> : <Status value="ok">{ __( 'Sends', 'alastor' ) }</Status>;
};

function Entries( { source } ) {
	const { query } = useRoute();
	return (
		<Page title={ source.name } intro={ __( 'The log of this site, as it arrived here.', 'alastor' ) } back={ { to: '/logexport/sites', label: __( 'Other sites', 'alastor' ) } }>
			<div className="al-stack">
				{ source.silent && <Notice tone="danger" title={ __( 'This site went quiet', 'alastor' ) }>{ __( 'A connected site sends something at least once a day. Its copy may have been turned off, or the site is down. Check it from another device.', 'alastor' ) }</Notice> }
				{ source.conflicts > 0 && <Notice tone="warning" title={ sprintf( /* translators: %s: number. */ __( 'Second versions received: %s', 'alastor' ), fmt.number( source.conflicts ) ) }>{ __( 'The site sent another text under a number that was used before. Both are kept here. This happens after a database was restored from a backup, or when someone changed the log there.', 'alastor' ) }</Notice> }
				{ ! source.readable && <Notice tone="danger" title={ __( 'The key of this connection can no longer be read', 'alastor' ) }>{ __( 'This happens when the security keys in wp-config.php change. The entries are still here. Make a new code and enter it on the other site.', 'alastor' ) }</Notice> }
				<Rows items={ [
					{ label: __( 'State', 'alastor' ), value: <State s={ source } /> },
					{ label: __( 'Connected', 'alastor' ), value: source.through_hub ? __( 'Through the hub', 'alastor' ) : __( 'With a code', 'alastor' ) },
					{ label: __( 'Last contact', 'alastor' ), value: source.last_at ? <Time value={ source.last_at } /> : __( 'Never', 'alastor' ) },
					{ label: __( 'Entries', 'alastor' ), value: fmt.number( source.entries ) },
				] } />
			</div>
			<div>
				<Toolbar><Search value={ query.search } onChange={ ( search ) => go( { search }, { replace: true } ) } placeholder={ __( 'Search the entries', 'alastor' ) } /></Toolbar>
				<DataTable label={ sprintf( /* translators: %s: name of a site. */ __( 'Log of %s', 'alastor' ), source.name ) } path={ `/logexport/sources/${ source.id }/entries` } params={ { search: query.search } } syncUrl dense
					filtered={ !! query.search } onClearFilters={ () => go( { search: '' }, { replace: true } ) } empty={ <Empty title={ __( 'Nothing arrived yet', 'alastor' ) } /> }
					rowLabel={ ( r ) => r.message } detail={ ( r ) => <Code block wrap label={ __( 'Entry as it arrived', 'alastor' ) }>{ JSON.stringify( r.record, null, 2 ) }</Code> }
					columns={ [
						{ id: 'message', label: __( 'Entry', 'alastor' ), lines: 2, render: ( r ) => <Cell title={ r.message } detail={ [ r.event_id ? `#${ r.event_id }` : '', r.record?.user?.name, r.record?.source?.ip ].filter( Boolean ).join( ' · ' ) } /> },
						{ id: 'created_at', label: __( 'Written there', 'alastor' ), priority: 2, width: 170, nowrap: true, render: ( r ) => fmt.datetime( r.created_at ) },
						{ id: 'received_at', label: __( 'Arrived here', 'alastor' ), priority: 3, width: 150, nowrap: true, render: ( r ) => <Time value={ r.received_at } /> },
					] } />
			</div>
			<Section title={ __( 'Delete this copy', 'alastor' ) }><div className="al-row"><ConfirmAction danger icon="trash" path={ `/logexport/sources/${ source.id }/delete` } args={ {} } requireText={ source.name } label={ __( 'Delete', 'alastor' ) } title={ sprintf( /* translators: %s: name of a site. */ __( 'Delete the log of "%s"?', 'alastor' ), source.name ) } onDone={ () => {
				go( '/logexport/sites' );
				reload();
			} } /></div></Section>
		</Page>
	);
}

/** One connected site has a page of its own, with its name as the title. */
export function OneSite( { id } ) {
	const state = useApi( '/logexport' );
	const one = state.data?.sources.find( ( s ) => s.id === Number( id ) );
	if ( one ) {
		return <Entries source={ one } />;
	}
	return (
		<Page title={ __( 'Log of another site', 'alastor' ) } back={ { to: '/logexport/sites', label: __( 'Other sites', 'alastor' ) } }>
			<Load state={ state }>{ () => <Empty title={ __( 'This site is not in the list any more', 'alastor' ) } action={ <Button href="/logexport/sites">{ __( 'Show all sites', 'alastor' ) }</Button> } /> }</Load>
		</Page>
	);
}

export function Sites() {
	const state = useApi( '/logexport' );
	const [ adding, setAdding ] = useState( false );
	return (
		<Load state={ state }>{ ( d ) => {
			const add = <Button variant="primary" icon="plus" disabled={ ! d.https } onClick={ () => setAdding( true ) }>{ __( 'Connect a site', 'alastor' ) }</Button>;
			return (
				<div className="al-stack al-stack--loose">
					{ ! d.https && <Notice title={ __( 'This site has no https address', 'alastor' ) }>{ __( 'Other sites send their log only over https, so none can be connected with a code here. Many hosts offer a free certificate.', 'alastor' ) }</Notice> }
					<Section title={ __( 'Logs that this site keeps', 'alastor' ) } description={ __( 'This site can be the second place for your other sites. They add entries here and can read them back, but they cannot change or delete any.', 'alastor' ) } actions={ d.sources.length > 0 && add }>
						<DataTable label={ __( 'Connected sites', 'alastor' ) } rows={ d.sources } rowLabel={ ( s ) => s.name } onRow={ ( s ) => go( `/logexport/sites/${ s.id }` ) }
							empty={ <Empty art="sites" title={ __( 'This site keeps no log of another site', 'alastor' ) } action={ add }>{ __( 'Only needed if you have more than one WordPress site.', 'alastor' ) }</Empty> }
							columns={ [
								{ id: 'name', label: __( 'Site', 'alastor' ), sortable: true, render: ( s ) => <Cell title={ s.name } /> },
								{ id: 'state', label: __( 'State', 'alastor' ), width: 180, render: ( s ) => <State s={ s } /> },
								{ id: 'entries', label: __( 'Entries', 'alastor' ), sortable: true, priority: 2, width: 110, align: 'end', render: ( s ) => fmt.number( s.entries ) },
								{ id: 'last_at', label: __( 'Last contact', 'alastor' ), sortable: true, priority: 2, width: 150, nowrap: true, render: ( s ) => ( s.last_at ? <Time value={ s.last_at } /> : __( 'Never', 'alastor' ) ) },
							] } />
					</Section>
					{ adding && <Connect onClose={ () => setAdding( false ) } /> }
				</div>
			);
		} }</Load>
	);
}
