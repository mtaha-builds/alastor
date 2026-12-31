/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, DataTable, JobProgress, Link, Notice, Page, Section, Skeleton, Tag, Time, boot, fmt, invalidate, useJob } from '../../kit';
import { JobText } from './common';

const admin = ( file ) => ( boot.site?.admin_url || 'admin.php' ).replace( /admin\.php$/, '' ) + file;

/** One restore: how far it is, and afterwards what is still to do. */
export function AfterPage( { id } ) {
	const run = useJob( id, { onFinish: () => invalidate( '/backup', '/overview', '/findings', '/scanner' ) } );
	const { job } = run;
	const good = job && ! run.open && ( job.state.startsWith( 'completed' ) || job.summary?.safety_id !== undefined ); // Stopped after everything was back is good too.
	return (
		<Page
			narrow title={ good ? __( 'The site is back', 'alastor' ) : __( 'Restore', 'alastor' ) } back={ { to: '/backups/restores', label: __( 'Restores', 'alastor' ) } }
			intro={ good ? ( job.summary?.added ? __( 'Three things are left. They keep the same problem from coming back.', 'alastor' ) : __( 'Two things are left. They keep the same problem from coming back.', 'alastor' ) ) : undefined }
		>
			{ run.loading && ! job && <Skeleton lines={ 5 } /> }
			<JobProgress run={ run }>{ ( j ) => <JobText job={ j } /> }</JobProgress>
			{ job && ! run.open && ! good && <p><Button href="/backups">{ __( 'Backups', 'alastor' ) }</Button></p> }
			{ good && <Rest s={ job.summary } ended={ job.finished_at } /> }
		</Page>
	);
}

function Rest( { s, ended } ) {
	const scan = useJob( { type: 'scanner.scan' }, { onFinish: () => invalidate( '/overview', '/findings', '/backup' ) } );
	const since = scan.job && scan.job.created_at >= ended; // An older scan read the site from before the restore.
	const a = s.added;
	const apart = a && [
		a.left?.length > 0 && sprintf( /* translators: %s: list of folders */ __( 'Not compared, because backups leave them out: %s.', 'alastor' ), a.left.join( ', ' ) ),
		a.big > 0 && sprintf( /* translators: %s: number */ _n( '%s file is larger than the limit for backups, so it was not compared either.', '%s files are larger than the limit for backups, so they were not compared either.', a.big, 'alastor' ), fmt.number( a.big ) ),
	].filter( Boolean ).join( ' ' );
	return (
		<>
			<Section title={ __( '1. Scan the site', 'alastor' ) } description={ __( 'A restore puts back what was in the backup. It does not remove what was added later.', 'alastor' ) }>
				{ since ? <JobProgress run={ scan }>{ () => <Link to="/findings">{ __( 'See the findings', 'alastor' ) }</Link> }</JobProgress>
					: <Button variant="primary" icon="scan" busy={ scan.busy === 'start' } onClick={ () => scan.start( { mode: 'full' } ) }>{ __( 'Start a full scan', 'alastor' ) }</Button> }
			</Section>
			{ s.unlisted && <Notice tone="warning" title={ __( 'Added files were not listed', 'alastor' ) }>{ __( 'The restore is complete. Only the list of files that were added since the backup is missing, and one of them could be from an attacker. Wait for the full scan and look at its findings.', 'alastor' ) }</Notice> }
			{ a && (
				<Section title={ __( '2. Look at files that are not in the backup', 'alastor' ) } description={ a.n
					? sprintf( /* translators: %s: number */ _n( '%s file was added since then and is still there. Do you know it?', '%s files were added since then and are still there. Do you know them?', a.n, 'alastor' ), fmt.number( a.n ) )
					: __( 'No added file was found in the folders that were compared.', 'alastor' ) }>
					{ apart && <p className="al-dim">{ apart }</p> }
					{ a.n > 0 && (
						<>
							{ a.code > 0 && <Notice tone="warning">{ sprintf( /* translators: %s: number */ _n( '%s of them is a program file that the server can run. Look at it first.', '%s of them are program files that the server can run. Look at them first.', a.code, 'alastor' ), fmt.number( a.code ) ) }</Notice> }
							<DataTable dense label={ __( 'Files that are not in the backup', 'alastor' ) } rows={ a.items } rowKey="path" perPage={ 20 } columns={ [
								{ id: 'path', label: __( 'File', 'alastor' ), render: ( f ) => <span className="al-backups-added"><span className="al-mono">{ f.path }</span>{ f.code && <Tag plain tone="medium">{ __( 'Program file', 'alastor' ) }</Tag> }</span> },
								{ id: 'at', label: __( 'Changed', 'alastor' ), nowrap: true, priority: 2, render: ( f ) => <Time value={ f.at } exact /> },
								{ id: 'size', label: __( 'Size', 'alastor' ), align: 'end', nowrap: true, priority: 3, render: ( f ) => fmt.bytes( f.size ) },
							] } />
							{ a.n > a.items.length && <p className="al-dim">{ sprintf( /* translators: 1: number, 2: number */ __( '%1$s of %2$s are shown. The scan reads all of them.', 'alastor' ), fmt.number( a.items.length ), fmt.number( a.n ) ) }</p> }
						</>
					) }
				</Section>
			) }
			<Section title={ a ? __( '3. Close the way in', 'alastor' ) : __( '2. Close the way in', 'alastor' ) }>
				<ul className="al-bullets">
					<li>{ __( 'Change the passwords of all administrators. The old passwords are valid again.', 'alastor' ) } <a href={ admin( 'users.php?role=administrator' ) }>{ __( 'Open the users', 'alastor' ) }</a></li>
					<li>{ __( 'Install the updates. The versions from the time of the backup are back.', 'alastor' ) } <a href={ admin( 'update-core.php' ) }>{ __( 'Open the updates', 'alastor' ) }</a></li>
					<li>{ __( 'Change the passwords of your hosting, database and FTP if somebody may know them.', 'alastor' ) }</li>
				</ul>
			</Section>
			{ s.safety_id > 0 && <p className="al-dim">{ __( 'What was replaced is in the safety copy.', 'alastor' ) } <Link to={ `/backups/${ s.safety_id }` }>{ __( 'Open the safety copy', 'alastor' ) }</Link></p> }
		</>
	);
}
