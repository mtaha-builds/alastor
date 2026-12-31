/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __ } from '@wordpress/i18n';
import { Cell, DataTable, Empty, KeyValue, Link, Page, Status, Time, fmt, useApi } from '../../kit';
import { TABS } from './common';

export function Restores() {
	const s = useApi( '/backup/restores' );
	return (
		<Page title={ __( 'Restores', 'alastor' ) } intro={ __( 'Every restore on this site, what it replaced, and the safety copy that was made first.', 'alastor' ) } tabs={ TABS( 'restores' ) }>
			<DataTable
				label={ __( 'Restores', 'alastor' ) }
				rows={ s.error ? [] : s.data?.items }
				empty={ s.error ? <Empty title={ s.error.title }>{ s.error.hint }</Empty> : <Empty art="copies" title={ __( 'Nothing has been restored', 'alastor' ) }>{ __( 'Open a backup and choose what to bring back.', 'alastor' ) }</Empty> }
				rowLabel={ ( j ) => fmt.datetime( j.created_at ) }
				detail={ ( j ) => (
					<KeyValue items={ [
						{ label: __( 'Files and folders written', 'alastor' ), value: j.summary.files },
						{ label: __( 'Files and folders that were the same already', 'alastor' ), value: j.summary.files_same },
						{ label: __( 'Tables replaced', 'alastor' ), value: j.summary.tables },
						{ label: __( 'Tables compared row by row afterwards', 'alastor' ), value: j.summary.tables_equal },
						{ label: __( 'Answer of the home page afterwards', 'alastor' ), value: j.summary.home_status === 0 ? __( 'No answer', 'alastor' ) : j.summary.home_status },
						{ label: __( 'Files that are not in the backup', 'alastor' ), value: j.summary.added ? j.summary.added.n : null },
						{ label: __( 'Safety copy', 'alastor' ), value: j.summary.safety_id ? <Link to={ `/backups/${ j.summary.safety_id }` }>{ __( 'Open', 'alastor' ) }</Link> : null },
						{ label: __( 'Cause', 'alastor' ), value: j.error },
						{ label: __( 'Warnings', 'alastor' ), value: j.warnings.length ? <ul className="al-bullets">{ j.warnings.map( ( w, i ) => <li key={ i }>{ w }</li> ) }</ul> : null },
					] } />
				) }
				columns={ [
					{ id: 'created_at', label: __( 'Started', 'alastor' ), lines: 2, render: ( j ) => <Cell title={ <Time value={ j.created_at } exact /> } detail={ j.summary.text || j.error || j.phase } /> },
					{ id: 'state', label: __( 'Result', 'alastor' ), width: 200, render: ( j ) => <Status value={ j.state } /> },
					{ id: 'actor', label: __( 'By', 'alastor' ), priority: 3, nowrap: true, render: ( j ) => j.actor || j.source },
					{ id: 'backup', label: __( 'Backup', 'alastor' ), priority: 2, render: ( j ) => <Link to={ `/backups/${ j.backup_id }` }>{ __( 'Open', 'alastor' ) }</Link> },
					{ id: 'after', label: __( 'What is left to do', 'alastor' ), priority: 2, render: ( j ) => <Link to={ `/backups/restores/${ j.id }` }>{ __( 'Show', 'alastor' ) }</Link> },
				] }
			/>
		</Page>
	);
}
