/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { ConfirmAction, DataTable, Empty, Facts, Fold, Folds, Link, Load, Page, Section, Select, SettingsForm, Status, Time, boot, fmt, invalidate, useApi } from '../../kit';
import { generalFields } from '../settings/fields';

const admin = ( file ) => ( boot.site?.admin_url || 'admin.php' ).replace( /admin\.php$/, '' ) + file;

function Stored() {
	const state = useApi( '/tools/data' );
	const [ days, setDays ] = useState( 30 );
	return (
		<Section title={ __( 'Delete stored records', 'alastor' ) } description={ __( 'ALASTOR deletes old records by itself. Here you can do it earlier.', 'alastor' ) } actions={ <Select label={ __( 'Which records', 'alastor' ) } value={ days } onChange={ setDays } options={ [ { value: 90, label: __( 'Older than 90 days', 'alastor' ) }, { value: 30, label: __( 'Older than 30 days', 'alastor' ) }, { value: 7, label: __( 'Older than 7 days', 'alastor' ) }, { value: 0, label: __( 'All of them', 'alastor' ) } ] } /> }>
			<Load state={ state }>
				{ ( { items } ) => <DataTable label={ __( 'Stored records', 'alastor' ) } rows={ items } perPage={ 25 } rowLabel={ ( r ) => r.label } columns={ [
					{ id: 'label', label: __( 'Kind', 'alastor' ) },
					{ id: 'count', label: __( 'Records', 'alastor' ), align: 'end', width: 100, render: ( r ) => fmt.number( r.count ) },
					{ id: 'oldest', label: __( 'Oldest', 'alastor' ), width: 150, priority: 2, render: ( r ) => ( r.oldest ? <Time value={ r.oldest } /> : <span className="al-dim">{ __( 'none', 'alastor' ) }</span> ) },
					{ id: 'delete', label: __( 'Action', 'alastor' ), hideLabel: true, width: 110, render: ( r ) => <ConfirmAction size="sm" icon="trash" label={ __( 'Delete', 'alastor' ) } about={ r.label } title={ __( 'Delete records?', 'alastor' ) } danger disabled={ ! r.count } path={ `/tools/data/${ r.id }` } args={ { days } } onDone={ () => invalidate( '/tools/data', '/activity', '/reports', '/channels', '/jobs' ) } /> },
				] } /> }
			</Load>
		</Section>
	);
}

/** First what can leave this site, kind by kind. What stays is one click away, with the same details. */
function Kinds( { data } ) {
	const out = data.filter( ( d ) => d.leaves_site );
	const kept = data.filter( ( d ) => ! d.leaves_site );
	return (
		<Section title={ __( 'What is stored', 'alastor' ) }>
			<div className="al-stack al-stack--loose">
				<Facts
					lead={ out.length ? sprintf( /* translators: 1: number, 2: number */ __( '%1$s of %2$s kinds of data can leave this site.', 'alastor' ), fmt.number( out.length ), fmt.number( data.length ) ) : __( 'No kind of data in this list leaves this site.', 'alastor' ) }
					more={ out.length ? __( 'Each line says where it goes and how long it is kept.', 'alastor' ) : undefined }
					rows={ out.map( ( d, i ) => ( { id: i, value: __( 'Leaves', 'alastor' ), tone: 'medium', title: d.data, text: [ d.purpose, d.stored, d.retention ].filter( Boolean ).map( ( t ) => t.replace( /[.\s]+$/, '' ) + '.' ).join( ' ' ) } ) ) }
				/>
				{ kept.length > 0 && (
					<Folds>
						<Fold title={ __( 'Stays on your server', 'alastor' ) } now={ sprintf( /* translators: %s: number */ _n( '%s kind of data', '%s kinds of data', kept.length, 'alastor' ), fmt.number( kept.length ) ) }>
							<DataTable label={ __( 'Stored data that stays on your server', 'alastor' ) } rows={ kept.map( ( d, i ) => ( { ...d, id: i } ) ) } perPage={ 50 } rowLabel={ ( r ) => r.data } columns={ [
								{ id: 'data', label: __( 'Data', 'alastor' ), render: ( r ) => <>{ r.data }<br /><span className="al-dim">{ r.purpose }</span></> },
								{ id: 'stored', label: __( 'Where', 'alastor' ), width: 190, priority: 2 },
								{ id: 'retention', label: __( 'How long', 'alastor' ), width: 190, priority: 3 },
							] } />
						</Fold>
					</Folds>
				) }
			</div>
		</Section>
	);
}

function PrivacyScreen() {
	const state = useApi( '/privacy/hosts' );
	return (
		<Page title={ __( 'Privacy', 'alastor' ) } intro={ __( 'What ALASTOR stores, where it goes, and how to get rid of it. ALASTOR has no account, no tracking and no server of its own.', 'alastor' ) }>
			<Load state={ state }>
				{ ( { hosts, data } ) => (
					<>
						<Kinds data={ data } />
						<Section title={ __( 'Outside addresses', 'alastor' ) } description={ __( 'ALASTOR can contact only the hosts on this list. As with every web request, the host sees the IP address of your server.', 'alastor' ) }>
							<DataTable label={ __( 'Outside addresses', 'alastor' ) } rows={ hosts } rowKey="host" perPage={ 50 } rowLabel={ ( r ) => r.host } empty={ <Empty compact title={ __( 'None', 'alastor' ) }>{ __( 'No active part of ALASTOR contacts another server.', 'alastor' ) }</Empty> } columns={ [
								{ id: 'host', label: __( 'Host', 'alastor' ), mono: true, width: 230 },
								{ id: 'purpose', label: __( 'Why, and what is sent', 'alastor' ), priority: 2, render: ( r ) => <>{ r.purpose }{ r.sends && <><br /><span className="al-dim">{ r.sends }</span></> }</> },
								{ id: 'last_at', label: __( 'Last contact', 'alastor' ), width: 190, priority: 2, render: ( r ) => <><Time value={ r.last_at } />{ r.last_error && <p><Status value="failed" /> <span className="al-dim">{ r.last_error }</span></p> }</> },
								{ id: 'requests', label: __( 'Requests', 'alastor' ), align: 'end', width: 90, priority: 3, render: ( r ) => fmt.number( r.requests ) },
							] } />
						</Section>
					</>
				) }
			</Load>
			<SettingsForm module="general" fields={ generalFields( [ 'event_retention_days', 'finding_retention_days', 'delete_data_on_uninstall' ] ) } onSaved={ () => invalidate( '/privacy', '/activity' ) } />
			<Stored />
			<Section title={ __( 'Requests from people', 'alastor' ) } description={ __( 'ALASTOR works with the privacy tools of WordPress. They ask the person to confirm by email first.', 'alastor' ) }>
				<ul className="al-bullets">
					<li><Link to={ admin( 'export-personal-data.php' ) }>{ __( 'Export the data of a person', 'alastor' ) }</Link>. { __( 'Includes the records of the user account: activity log, login log, known devices, firewall log, passkeys and the list of administrators.', 'alastor' ) }</li>
					<li><Link to={ admin( 'erase-personal-data.php' ) }>{ __( 'Erase the data of a person', 'alastor' ) }</Link>. { __( 'Removes name and IP address from the logs of that user and deletes the known devices. What happened stays, and the seal of the log stays valid. Records with only an IP address, findings, incidents, reports and backups are not searched.', 'alastor' ) }</li>
					<li><Link to={ admin( 'options-privacy.php?tab=policyguide' ) }>{ __( 'Text for your privacy policy', 'alastor' ) }</Link>. { __( 'A suggestion to adapt to your site. It is not legal advice.', 'alastor' ) }</li>
				</ul>
			</Section>
		</Page>
	);
}

export default { id: 'privacy', group: 'configuration', order: 60, label: __( 'Privacy', 'alastor' ), icon: 'privacy', component: PrivacyScreen, keywords: 'data retention gdpr erase export hosts personal' };
