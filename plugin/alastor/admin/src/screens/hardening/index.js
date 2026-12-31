/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { __, sprintf } from '@wordpress/i18n';
import { Button, Cell, Code, ConfirmAction, DataTable, Empty, Filter, KeyValue, Load, Notice, Page, Search, Tag, Time, Toolbar, api, fmt, invalidate, toast, useAction, useApi, useRoute } from '../../kit';
import './style.scss';

const STATES = () => ( {
	problem: [ 'high', 'high', __( 'Problem', 'alastor' ) ],
	attention: [ 'medium', 'medium', __( 'Can be better', 'alastor' ) ],
	unknown: [ 'neutral', 'ask', __( 'Not tested', 'alastor' ) ],
	info: [ 'info', 'info', __( 'For information', 'alastor' ) ],
	ok: [ 'ok', 'ok', __( 'Good', 'alastor' ) ],
} );
const RANK = { problem: 4, attention: 3, unknown: 2, info: 1, ok: 0 };
const State = ( { value } ) => <Tag plain tone={ STATES()[ value ][ 0 ] } shape={ STATES()[ value ][ 1 ] }>{ STATES()[ value ][ 2 ] }</Tag>;

function Fix( { row, onDone } ) {
	if ( row.can_undo ) {
		return <ConfirmAction size="sm" icon="undo" path={ `/hardening/${ row.id }/undo` } args={ {} } label={ __( 'Undo', 'alastor' ) } about={ row.title } title={ sprintf( /* translators: %s: name of a check */ __( 'Undo: %s', 'alastor' ), row.title ) } confirmLabel={ __( 'Undo the change', 'alastor' ) } onDone={ onDone } />;
	}
	if ( ! row.can_apply ) {
		return row.manual && [ 'problem', 'attention' ].includes( row.state ) ? <span className="al-dim">{ __( 'By hand', 'alastor' ) }</span> : null;
	}
	const keys = row.id === 'salts';
	return <ConfirmAction size="sm" danger={ keys } path={ `/hardening/${ row.id }/apply` } args={ {} } label={ keys ? __( 'New keys', 'alastor' ) : __( 'Apply', 'alastor' ) } about={ row.title } title={ keys ? __( 'Replace the security keys?', 'alastor' ) : sprintf( /* translators: %s: name of a check */ __( 'Apply: %s', 'alastor' ), row.title ) } confirmLabel={ keys ? __( 'Replace and sign everyone out', 'alastor' ) : __( 'Apply and test', 'alastor' ) } onDone={ ( a ) => {
		onDone( a );
		if ( keys ) {
			setTimeout( () => window.location.reload(), 2500 );
		}
	} } />;
}

function HardeningScreen() {
	const { query, go } = useRoute();
	const set = ( v ) => go( v, { replace: true } );
	const state = useApi( '/hardening' );
	const check = useAction( () => api.post( '/hardening/check', {} ) );
	const done = () => invalidate( '/hardening', '/findings', '/overview' );
	const run = () => check.run().then( ( d ) => {
		state.setData( d );
		invalidate( '/findings', '/overview' );
		toast.ok( __( 'All checks are done.', 'alastor' ) );
	}, toast.error );
	return (
		<Page
			title={ __( 'Hardening', 'alastor' ) }
			intro={ __( 'Settings that make an attack harder. Each fix shows what it changes first and is tested afterwards. All of them can be undone, except new security keys.', 'alastor' ) }
			actions={ <Button variant="primary" icon="refresh" busy={ check.busy } onClick={ run }>{ __( 'Check now', 'alastor' ) }</Button> }
			meta={ state.data && ( state.data.probed_at ? <span className="al-dim">{ __( 'Tested', 'alastor' ) } <Time value={ state.data.probed_at } /></span> : <span className="al-dim">{ __( 'Not tested yet', 'alastor' ) }</span> ) }
		>
			<Load state={ state }>
				{ ( d ) => {
					const rows = d.items.filter( ( i ) => ( ! query.group || i.group === query.group ) && ( ! query.state || i.state === query.state ) && ( ! query.search || `${ i.title } ${ i.current }`.toLowerCase().includes( query.search.toLowerCase() ) ) );
					const count = ( s ) => d.items.filter( ( i ) => i.state === s ).length;
					return (
						<div className="al-stack al-stack--loose">
							{ ! d.probed_at && <Notice tone="info" title={ __( 'Some checks need a test of the site', 'alastor' ) }>{ __( 'ALASTOR opens a few pages of this site like a visitor. This takes some seconds. Nothing is sent to other services.', 'alastor' ) }</Notice> }
							{ d.probed_at && d.reach === false && <Notice tone="warning" title={ __( 'The site cannot open its own pages', 'alastor' ) }>{ __( 'ALASTOR cannot test the outside, and it does not change wp-config.php or .htaccess without that test.', 'alastor' ) } { d.reach_error }</Notice> }
							{ d.stale && <Notice tone="warning" title={ __( 'The last test is more than three days old', 'alastor' ) } /> }
							<div>
								<Toolbar>
									<Search value={ query.search } onChange={ ( search ) => set( { search } ) } placeholder={ __( 'Search checks', 'alastor' ) } />
									<Filter label={ __( 'Area', 'alastor' ) } value={ query.group } onChange={ ( group ) => set( { group } ) } options={ Object.entries( d.groups ).map( ( [ value, label ] ) => ( { value, label } ) ) } />
									<Filter label={ __( 'State', 'alastor' ) } value={ query.state } onChange={ ( s ) => set( { state: s } ) } options={ Object.keys( STATES() ).map( ( value ) => ( { value, label: STATES()[ value ][ 2 ], mark: <Tag plain tone={ STATES()[ value ][ 0 ] } shape={ STATES()[ value ][ 1 ] } />, count: count( value ) } ) ) } />
								</Toolbar>
								<DataTable
									label={ __( 'Hardening checks', 'alastor' ) } rows={ rows } perPage={ 50 } sort={ { by: 'state', dir: 'desc' } }
									filtered={ !! ( query.search || query.group || query.state ) } onClearFilters={ () => set( { search: '', group: '', state: '' } ) }
									empty={ <Empty title={ __( 'No checks', 'alastor' ) } /> } rowLabel={ ( r ) => r.title }
									detail={ ( r ) => (
										<div className="al-stack al-hardening-detail">
											<KeyValue items={ [
												{ label: __( 'Benefit', 'alastor' ), value: r.benefit },
												{ label: __( 'Risk of the change', 'alastor' ), value: r.risk },
												{ label: __( 'Compatibility', 'alastor' ), value: r.compat },
												{ label: __( 'By hand', 'alastor' ), value: r.manual },
											] } />
											{ r.snippet && <Code block copy label={ __( 'Rule for nginx', 'alastor' ) }>{ r.snippet }</Code> }
										</div>
									) }
									columns={ [
										{ id: 'title', label: __( 'What should be the case', 'alastor' ), lines: 2, sortable: true, firstDir: 'asc', sortValue: ( r ) => r.title, render: ( r ) => <Cell title={ r.title } detail={ <span className="al-hardening-now">{ r.current }</span> } /> },
										{ id: 'state', label: __( 'State', 'alastor' ), width: 150, sortable: true, sortValue: ( r ) => RANK[ r.state ], render: ( r ) => <span className="al-stack al-stack--tight"><State value={ r.state } />{ r.applied && <span className="al-dim al-hardening-by">{ __( 'Set by ALASTOR', 'alastor' ) }</span> }</span> },
										{ id: 'group', label: __( 'Area', 'alastor' ), priority: 4, width: 170, render: ( r ) => <span className="al-dim">{ d.groups[ r.group ] }</span> },
										{ id: 'fix', label: __( 'Fix', 'alastor' ), hideLabel: true, priority: 2, align: 'end', width: 120, render: ( r ) => <Fix row={ r } onDone={ done } /> },
									] }
								/>
							</div>
							<p className="al-dim">{ sprintf( /* translators: %s: number */ __( '%s checks. A good state lowers the risk; it does not replace updates and backups.', 'alastor' ), fmt.number( d.items.length ) ) }</p>
						</div>
					);
				} }
			</Load>
		</Page>
	);
}

export default {
	id: 'hardening', group: 'protection', order: 60, label: __( 'Hardening', 'alastor' ), icon: 'hardening', component: HardeningScreen,
	keywords: 'settings headers xmlrpc htaccess wp-config salts debug permissions',
};
