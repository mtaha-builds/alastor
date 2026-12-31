/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Cell, Checkbox, Code, ConfirmAction, DataTable, Drawer, Empty, Filter, Hash, KeyValue, Link, Load, Menu, Notice, Page, Path, Search, Skeleton, StaleNote, ErrorState, Tag, Time, Toolbar, api, fmt, toast, useAction, useApi, useRoute } from '../../kit';
import { refreshAll } from '../findings/shared';

const KINDS = () => ( {
	quarantine: __( 'Quarantined', 'alastor' ),
	before_clean: __( 'Before a clean-up', 'alastor' ),
	evidence: __( 'Evidence', 'alastor' ),
	copy: __( 'Safety copy', 'alastor' ),
	baseline: __( 'For comparison', 'alastor' ),
} );
const kindLabel = ( k ) => KINDS()[ k ] || k.replace( /_/g, ' ' );
// A comparison copy belongs to a running check, which would lose its reference.
const removable = ( i ) => i.state !== 'deleted' && i.kind !== 'baseline';
const STATE = () => ( {
	stored: [ 'neutral', 'dot', __( 'Stored', 'alastor' ) ],
	restored: [ 'medium', 'back', __( 'Restored', 'alastor' ) ],
	deleted: [ 'neutral', 'cross', __( 'Deleted', 'alastor' ) ],
} );
const State = ( { value } ) => {
	const [ tone, shape, label ] = STATE()[ value ] || [ 'neutral', 'dot', value ];
	return <Tag plain tone={ tone } shape={ shape }>{ label }</Tag>;
};

/** Puts one file back. When another file is in the way, the owner chooses to replace it. */
function Restore( { item, onClose } ) {
	const [ replace, setReplace ] = useState( false );
	return (
		<ConfirmAction
			key={ String( replace ) }
			path={ `/incident/quarantine/${ item.id }/restore` }
			args={ { overwrite: replace } }
			open
			onClose={ onClose }
			title={ __( 'Restore this file?', 'alastor' ) }
			confirmLabel={ __( 'Restore file', 'alastor' ) }
			danger={ item.kind !== 'copy' }
			preview={ async () => {
				try {
					return await api.preview( `/incident/quarantine/${ item.id }/restore`, { overwrite: replace } );
				} catch ( e ) {
					if ( e.code === 'alastor_vault_exists' && ! replace ) {
						setReplace( true );
						return new Promise( () => {} ); // This dialog is replaced by the one that also stores the other file.
					}
					throw e;
				}
			} }
			onDone={ refreshAll }
		/>
	);
}

function Details( { item, onClose, onRestore, onDelete } ) {
	const [ show, setShow ] = useState( false );
	const gone = item.state === 'deleted';
	const content = useApi( show && ! gone ? `/incident/quarantine/${ item.id }/content` : null, { cache: false } );
	const [ checked, setChecked ] = useState( null );
	const verify = useAction( () => api.post( `/incident/quarantine/${ item.id }/verify` ) );
	return (
		<Drawer open onClose={ onClose } size="lg" title={ item.path.split( '/' ).pop() } description={ <Path value={ item.path } copy /> } footer={ ! gone && (
			<>
				{ removable( item ) && <Button variant="danger" onClick={ onDelete }>{ __( 'Delete for good', 'alastor' ) }</Button> }
				<Button onClick={ onRestore }>{ __( 'Restore', 'alastor' ) }</Button>
			</>
		) }>
			<div className="al-stack">
				<KeyValue items={ [
					{ label: __( 'State', 'alastor' ), value: <State value={ item.state } />, help: item.state !== 'stored' && fmt.datetime( item.changed_at ) },
					{ label: __( 'Why it is here', 'alastor' ), value: kindLabel( item.kind ), help: item.reason },
					{ label: __( 'Finding', 'alastor' ), value: item.finding_id > 0 && <Link to={ `/findings/${ item.finding_id }` }>{ item.finding_title || sprintf( /* translators: %d: number */ __( 'Finding %d', 'alastor' ), item.finding_id ) }</Link> },
					{ label: __( 'Incident', 'alastor' ), value: item.incident_id > 0 && <Link to={ `/incidents/${ item.incident_id }` }>{ sprintf( /* translators: %d: number */ __( 'Incident %d', 'alastor' ), item.incident_id ) }</Link> },
					{ label: __( 'Stored', 'alastor' ), value: fmt.datetime( item.created_at ), help: item.by },
					{ label: __( 'Size', 'alastor' ), value: fmt.bytes( item.size ) },
					{ label: __( 'Permissions', 'alastor' ), value: <span className="al-mono">{ item.perms }</span> },
					{ label: __( 'File last changed', 'alastor' ), value: fmt.datetime( item.mtime ) },
					{ label: 'SHA-256', value: <Hash value={ item.sha256 } full /> },
					{ label: __( 'Original place', 'alastor' ), value: item.occupied ? __( 'A file is there now.', 'alastor' ) : __( 'No file is there.', 'alastor' ) },
				] } />
				{ gone ? <p className="al-dim">{ __( 'The stored bytes were deleted. This record stays.', 'alastor' ) }</p> : (
					<div className="al-stack">
						<div className="al-row">
							<Button size="sm" icon="check" busy={ verify.busy } onClick={ () => verify.run().then( ( r ) => setChecked( r.ok ), toast.error ) }>{ __( 'Check the stored copy', 'alastor' ) }</Button>
							{ ! show && <Button size="sm" icon="eye" onClick={ () => setShow( true ) }>{ __( 'Show content as text', 'alastor' ) }</Button> }
						</div>
						{ checked !== null && <Notice live tone={ checked ? 'ok' : 'danger' }>{ checked ? __( 'The stored copy matches its recorded hash.', 'alastor' ) : __( 'The stored copy is missing or damaged. It cannot be restored.', 'alastor' ) }</Notice> }
						{ show && (
							<Load state={ content } skeleton={ <Skeleton height={ 220 } /> }>{ ( c ) => (
								c.binary ? <Notice>{ __( 'This is not a text file, so there is nothing to show.', 'alastor' ) }</Notice> : (
									<>
										<Code block label={ __( 'Shown as text. It does not run.', 'alastor' ) } maxHeight={ 480 } copy={ false }>{ c.text }</Code>
										{ c.cut && <p className="al-dim">{ __( 'Only the first 200 KB are shown.', 'alastor' ) }</p> }
									</>
								)
							) }</Load>
						) }
					</div>
				) }
			</div>
		</Drawer>
	);
}

function QuarantineScreen() {
	const state = useApi( '/incident/quarantine' );
	const { query, go } = useRoute();
	const [ restoring, setRestoring ] = useState( null );
	const [ deleting, setDeleting ] = useState( null ); // { ids, clear }
	const d = state.data;
	const all = d?.items;
	const kind = query.kind || '';
	const old = query.old === '1';
	const search = ( query.search || '' ).toLowerCase();
	const base = all?.filter( ( i ) => old || i.state !== 'deleted' );
	const rows = base?.filter( ( i ) => ( ! kind || i.kind === kind ) && ( ! search || `${ i.path } ${ i.reason } ${ i.sha256 }`.toLowerCase().includes( search ) ) );
	const open = query.id && all?.find( ( i ) => String( i.id ) === String( query.id ) );
	const set = ( q ) => go( q, { replace: true } );
	const kinds = [ ...new Set( ( base || [] ).map( ( i ) => i.kind ) ) ];
	const held = ( all || [] ).filter( ( i ) => i.state !== 'deleted' ).length;
	return (
		<Page
			title={ __( 'Quarantine', 'alastor' ) }
			intro={ __( 'Files that ALASTOR took off the site or copied before a change. They are encrypted, so they can neither run nor be opened from the web.', 'alastor' ) }
			meta={ d && held > 0 && <span className="al-dim">{ sprintf( /* translators: 1: number of files, 2: size */ _n( '%1$s file, %2$s', '%1$s files, %2$s', held, 'alastor' ), fmt.number( held ), fmt.bytes( d.size ) ) }{ '. ' }{ d.outside_web ? __( 'Stored outside the web folder.', 'alastor' ) : __( 'Stored in wp-content, protected and encrypted.', 'alastor' ) }</span> }
		>
			{ state.error && ! d ? <ErrorState error={ state.error } onRetry={ state.reload } /> : (
				<div>
					{ state.stale && <StaleNote state={ state } /> }
					{ d && ! d.ready && <Notice tone="warning" title={ __( 'The vault folder is missing', 'alastor' ) }>{ __( 'ALASTOR creates it again with the next file. If files were stored before, they cannot be restored until the folder is back.', 'alastor' ) }</Notice> }
					<Toolbar>
						<Search value={ query.search } onChange={ ( v ) => set( { search: v } ) } placeholder={ __( 'Path, reason or hash', 'alastor' ) } label={ __( 'Search stored files', 'alastor' ) } />
						<Filter label={ __( 'Why', 'alastor' ) } value={ kind } onChange={ ( v ) => set( { kind: v } ) } options={ kinds.map( ( k ) => ( { value: k, label: kindLabel( k ), count: base.filter( ( i ) => i.kind === k ).length } ) ) } />
						<Checkbox label={ __( 'Show deleted', 'alastor' ) } checked={ old } onChange={ ( on ) => set( { old: on ? '1' : '' } ) } />
					</Toolbar>
					<DataTable
						label={ __( 'Stored files', 'alastor' ) } rows={ rows } sort={ { by: 'created_at', dir: 'desc' } }
						filtered={ !! ( kind || search ) } onClearFilters={ () => set( { kind: '', search: '' } ) }
						empty={ <Empty art="vault" title={ __( 'No stored files', 'alastor' ) } action={ <Button href="/findings">{ __( 'Go to Findings', 'alastor' ) }</Button> }>{ __( 'When you move a file to quarantine or change one through ALASTOR, the original is kept here.', 'alastor' ) }</Empty> }
						rowLabel={ ( r ) => r.path } onRow={ ( r ) => set( { id: r.id } ) }
						selectable={ removable }
						bulk={ ( list, clear ) => <Button size="sm" variant="danger" onClick={ () => setDeleting( { ids: list.map( ( r ) => r.id ), clear } ) }>{ __( 'Delete for good', 'alastor' ) }</Button> }
						columns={ [
							{ id: 'path', label: __( 'File', 'alastor' ), sortable: true, firstDir: 'asc', lines: 2, render: ( r ) => <Cell title={ <Path value={ r.path } short max={ 56 } /> } detail={ r.reason } /> },
							{ id: 'kind', label: __( 'Why', 'alastor' ), sortable: true, width: 150, priority: 2, render: ( r ) => kindLabel( r.kind ) },
							{ id: 'state', label: __( 'State', 'alastor' ), sortable: true, width: 116, priority: 2, render: ( r ) => <State value={ r.state } /> },
							{ id: 'size', label: __( 'Size', 'alastor' ), sortable: true, width: 92, align: 'end', priority: 3, render: ( r ) => fmt.bytes( r.size ) },
							{ id: 'created_at', label: __( 'Stored', 'alastor' ), sortable: true, width: 124, nowrap: true, priority: 3, render: ( r ) => <Time value={ r.created_at } /> },
							{ id: 'more', label: __( 'Actions', 'alastor' ), hideLabel: true, width: 52, align: 'end', render: ( r ) => <Menu label={ sprintf( /* translators: %s: path */ __( 'Actions for %s', 'alastor' ), r.path ) } items={ [
								{ label: __( 'Details', 'alastor' ), icon: 'info', onSelect: () => set( { id: r.id } ) },
								r.state !== 'deleted' && { label: __( 'Restore', 'alastor' ), icon: 'undo', onSelect: () => setRestoring( r ) },
								removable( r ) && '-',
								removable( r ) && { label: __( 'Delete for good', 'alastor' ), icon: 'trash', danger: true, onSelect: () => setDeleting( { ids: [ r.id ] } ) },
							] } /> },
						] }
					/>
					{ d?.cut && <p className="al-dim">{ __( 'Only the newest 1,000 entries are listed. "wp alastor quarantine list" shows the same number; delete old ones to see earlier ones.', 'alastor' ) }</p> }
				</div>
			) }
			{ open && ! restoring && ! deleting && <Details key={ open.id } item={ open } onClose={ () => set( { id: '' } ) } onRestore={ () => setRestoring( open ) } onDelete={ () => setDeleting( { ids: [ open.id ] } ) } /> }
			{ restoring && <Restore item={ restoring } onClose={ () => setRestoring( null ) } /> }
			{ deleting && <ConfirmAction path="/incident/quarantine/delete" args={ { ids: deleting.ids } } open danger onClose={ () => setDeleting( null ) } title={ __( 'Delete for good?', 'alastor' ) } confirmLabel={ __( 'Delete for good', 'alastor' ) } onDone={ () => {
				deleting.clear?.();
				refreshAll();
			} } /> }
		</Page>
	);
}

export default {
	id: 'quarantine',
	group: 'operations',
	order: 12,
	label: __( 'Quarantine', 'alastor' ),
	icon: 'quarantine',
	keywords: 'restore deleted files vault evidence',
	component: QuarantineScreen,
};
