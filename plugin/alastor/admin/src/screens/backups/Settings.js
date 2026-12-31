/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Load, Notice, Page, Section, SettingsForm, api, invalidate, useAction, useApi } from '../../kit';
import { TABS, whatLabel } from './common';

const s3 = ( v ) => v.destination === 's3';
const ftps = ( v ) => v.destination === 'ftps';
const sftp = ( v ) => v.destination === 'sftp';

function fields( status ) {
	const when = __( 'When', 'alastor' );
	const update = __( 'Before updates', 'alastor' );
	const keep = __( 'How many to keep', 'alastor' );
	const scope = __( 'What is left out', 'alastor' );
	const crypt = __( 'Encryption', 'alastor' );
	const place = __( 'Second place', 'alastor' );
	return [
		{ id: 'schedule', groupNow: ( v ) => ( v.schedule === 'off' ? __( 'Only by hand.', 'alastor' ) : sprintf( /* translators: 1: such as "Every day", 2: time, 3: such as "Database and files" */ __( '%1$s at %2$s. %3$s.', 'alastor' ), { daily: __( 'Every day', 'alastor' ), weekly: __( 'Every week', 'alastor' ), alastor_monthly: __( 'Every 30 days', 'alastor' ) }[ v.schedule ], v.schedule_at, whatLabel( v.schedule_what ) ) ), group: when, type: 'select', label: __( 'Schedule', 'alastor' ), options: [
			{ value: 'off', label: __( 'Off', 'alastor' ) },
			{ value: 'daily', label: __( 'Every day', 'alastor' ) },
			{ value: 'weekly', label: __( 'Every week', 'alastor' ) },
			{ value: 'alastor_monthly', label: __( 'Every 30 days', 'alastor' ) },
		], help: __( 'WordPress starts scheduled work with the first visit after the set time.', 'alastor' ) },
		{ id: 'schedule_at', group: when, type: 'time', label: __( 'Time', 'alastor' ), when: ( v ) => v.schedule !== 'off' },
		{ id: 'schedule_what', group: when, type: 'select', label: __( 'What to save', 'alastor' ), when: ( v ) => v.schedule !== 'off', options: [
			{ value: 'both', label: __( 'Database and files', 'alastor' ) },
			{ value: 'db', label: __( 'Database', 'alastor' ) },
			{ value: 'files', label: __( 'Files', 'alastor' ) },
		] },
		{ id: 'before_update', groupNow: ( v ) => ( { off: __( 'Nothing is saved.', 'alastor' ), files_only: __( 'The old files are saved.', 'alastor' ), with_database: __( 'The old files and the database are saved.', 'alastor' ) }[ v.before_update ] ), group: update, type: 'radio', label: __( 'Save what an update replaces', 'alastor' ), options: [
			{ value: 'off', label: __( 'No', 'alastor' ) },
			{ value: 'files_only', label: __( 'The old files', 'alastor' ), help: __( 'The folder of the plugin or theme, or the files of WordPress.', 'alastor' ) },
			{ value: 'with_database', label: __( 'The old files and the database', 'alastor' ), help: __( 'Updates start later. In a row of updates the database is saved once in 15 minutes.', 'alastor' ) },
		] },
		{ id: 'update_needs_backup', group: update, type: 'switch', label: __( 'Stop the update when the backup is not complete within 90 seconds', 'alastor' ), when: ( v ) => v.before_update !== 'off', warning: ( v ) => v.update_needs_backup && __( 'Automatic security updates are stopped too when a backup fails.', 'alastor' ) },
		{ id: 'check_new', groupNow: ( v ) => ( v.check_new ? __( 'A new backup of the whole site is checked for harmful code.', 'alastor' ) : __( 'Nothing is checked until you start it.', 'alastor' ) ), group: __( 'After a backup', 'alastor' ), type: 'switch', label: __( 'Check each new backup of the whole site for harmful code', 'alastor' ), help: __( 'ALASTOR reads the finished backup on this server in small steps, only while nothing else is running. Nothing leaves the server. When this is off, you have to check a backup yourself before ALASTOR can say whether it is clean.', 'alastor' ) },
		{ id: 'keep_scheduled', groupNow: ( v ) => sprintf( /* translators: 1, 2, 3: numbers */ __( 'Scheduled: %1$s. Before updates: %2$s. Before restores: %3$s.', 'alastor' ), v.keep_scheduled, v.keep_update, v.keep_safety ), group: keep, groupHelp: __( 'Older ones are deleted here and in your storage. Backups made by hand, backups marked to keep, and the newest verified scheduled backup are never deleted by these rules.', 'alastor' ), type: 'number', label: __( 'Scheduled backups', 'alastor' ), min: 1, max: 365 },
		{ id: 'keep_update', group: keep, type: 'number', label: __( 'Backups before updates', 'alastor' ), min: 1, max: 100, help: __( 'Copies that are named in the list of updates stay as long as that list says.', 'alastor' ) },
		{ id: 'keep_safety', group: keep, type: 'number', label: __( 'Safety copies before restores', 'alastor' ), min: 1, max: 100 },
		{ id: 'keep_days', group: keep, type: 'number', label: __( 'Longest time', 'alastor' ), unit: __( 'days', 'alastor' ), min: 0, max: 3650, help: __( '0 means no limit.', 'alastor' ) },
		{ id: 'exclude', groupNow: ( v ) => [ v.exclude?.length ? sprintf( /* translators: %d: number */ _n( '%d folder or file.', '%d folders or files.', v.exclude.length, 'alastor' ), v.exclude.length ) : __( 'No folder.', 'alastor' ), v.max_file_mb > 0 && sprintf( /* translators: %s: number */ __( 'Files over %s MB.', 'alastor' ), v.max_file_mb ) ].filter( Boolean ).join( ' ' ), group: scope, type: 'list', mono: true, label: __( 'Folders and files to leave out', 'alastor' ), placeholder: 'wp-content/cache', help: __( 'Relative to the WordPress folder. * stands for any part of a name.', 'alastor' ) },
		{ id: 'max_file_mb', group: scope, type: 'number', label: __( 'Largest file', 'alastor' ), unit: 'MB', min: 0, help: __( 'Larger files are left out and listed as a warning. 0 means no limit.', 'alastor' ) },
		{ id: 'part_mb', group: scope, type: 'number', label: __( 'Size of one archive file', 'alastor' ), unit: 'MB', min: 10, max: 2000 },
		{ id: 'reserve_mb', group: scope, type: 'number', label: __( 'Disk space that must stay free', 'alastor' ), unit: 'MB', min: 20 },
		{ id: 'encrypt', groupNow: ( v ) => ( v.encrypt ? __( 'On.', 'alastor' ) : __( 'Off. The files can be read by whoever gets them.', 'alastor' ) ), group: crypt, type: 'switch', label: __( 'Encrypt new backups', 'alastor' ), help: __( 'Without encryption, everybody who gets the files can read the whole site, including the password hashes of all users.', 'alastor' ) },
		{ id: 'passphrase', group: crypt, type: 'secret', label: __( 'Passphrase', 'alastor' ), when: ( v ) => v.encrypt || v.passphrase?.set, help: __( 'At least 12 characters. Write it down outside this site: on another server a backup opens only with the passphrase it was made with, and nobody can recover it.', 'alastor' ) },
		{ id: 'destination', groupNow: ( v ) => ( { none: __( 'None, only this server.', 'alastor' ), s3: __( 'S3-compatible storage.', 'alastor' ), ftps: __( 'FTP server with TLS.', 'alastor' ), sftp: __( 'SFTP server.', 'alastor' ) }[ v.destination ] ), group: place, type: 'select', label: __( 'Storage', 'alastor' ), options: [
			{ value: 'none', label: __( 'None, only this server', 'alastor' ) },
			{ value: 's3', label: __( 'S3-compatible storage', 'alastor' ) },
			{ value: 'ftps', label: __( 'FTP server with TLS', 'alastor' ) },
			...( status.has_ssh2 ? [ { value: 'sftp', label: __( 'SFTP server', 'alastor' ) } ] : [] ),
		], help: status.has_ssh2 ? undefined : __( 'SFTP is not offered, because this server does not have the PHP extension ssh2.', 'alastor' ), warning: ( v ) => v.destination !== 'none' && ! v.encrypt && __( 'Encryption is off. Whoever can open the storage can read the backups.', 'alastor' ) },
		{ id: 'send_plain', group: place, type: 'switch', label: __( 'Send backups without encryption', 'alastor' ), help: __( 'Needed only when encryption is off. The storage then gets everything on your site in readable form, including personal data and password hashes.', 'alastor' ), when: ( v ) => v.destination !== 'none' && ! v.encrypt },
		{ id: 's3_endpoint', group: place, type: 'text', mono: true, label: __( 'Endpoint', 'alastor' ), placeholder: 'https://s3.eu-central-1.amazonaws.com', when: s3 },
		{ id: 's3_region', group: place, type: 'text', mono: true, label: __( 'Region', 'alastor' ), when: s3 },
		{ id: 's3_bucket', group: place, type: 'text', mono: true, label: __( 'Bucket', 'alastor' ), when: s3 },
		{ id: 's3_prefix', group: place, type: 'text', mono: true, label: __( 'Folder', 'alastor' ), optional: true, when: s3 },
		{ id: 's3_key', group: place, type: 'secret', label: __( 'Access key', 'alastor' ), when: s3, help: __( 'Use a key that may only read, write and delete in this bucket.', 'alastor' ) },
		{ id: 's3_secret', group: place, type: 'secret', label: __( 'Secret key', 'alastor' ), when: s3 },
		{ id: 's3_path_style', group: place, type: 'switch', label: __( 'Put the bucket name in the path', 'alastor' ), help: __( 'Some storages need this, for example those on your own server.', 'alastor' ), when: s3 },
		{ id: 'ftps_host', group: place, type: 'text', mono: true, label: __( 'Host', 'alastor' ), when: ftps },
		{ id: 'ftps_port', group: place, type: 'number', label: __( 'Port', 'alastor' ), min: 1, max: 65535, when: ftps },
		{ id: 'ftps_implicit', group: place, type: 'switch', label: __( 'TLS from the start (port 990)', 'alastor' ), when: ftps },
		{ id: 'ftps_user', group: place, type: 'text', mono: true, label: __( 'User name', 'alastor' ), when: ftps },
		{ id: 'ftps_password', group: place, type: 'secret', label: __( 'Password', 'alastor' ), when: ftps },
		{ id: 'ftps_path', group: place, type: 'text', mono: true, label: __( 'Folder', 'alastor' ), optional: true, when: ftps },
		{ id: 'sftp_host', group: place, type: 'text', mono: true, label: __( 'Host', 'alastor' ), when: sftp },
		{ id: 'sftp_port', group: place, type: 'number', label: __( 'Port', 'alastor' ), min: 1, max: 65535, when: sftp },
		{ id: 'sftp_fingerprint', group: place, type: 'text', mono: true, label: __( 'Key fingerprint of the server (SHA-1)', 'alastor' ), when: sftp, help: __( 'Leave it empty and test the connection: the message shows the fingerprint to compare with the one from your host.', 'alastor' ) },
		{ id: 'sftp_user', group: place, type: 'text', mono: true, label: __( 'User name', 'alastor' ), when: sftp },
		{ id: 'sftp_password', group: place, type: 'secret', label: __( 'Password', 'alastor' ), when: sftp },
		{ id: 'sftp_path', group: place, type: 'text', mono: true, label: __( 'Folder', 'alastor' ), optional: true, when: sftp },
		{ id: 'read_back', group: place, type: 'switch', label: __( 'Read every copy back after sending it', 'alastor' ), help: __( 'Without this only the size is compared, and the copy is not shown as checked. Your storage provider may charge for downloads.', 'alastor' ), when: ( v ) => v.destination !== 'none' },
		{ id: 'keep_local', group: place, type: 'switch', label: __( 'Keep the files on this server too', 'alastor' ), help: __( 'When this is off, the files here are removed only after the copy was read back and matched.', 'alastor' ), when: ( v ) => v.destination !== 'none' },
	];
}

export function BackupSettings() {
	const state = useApi( '/backup' );
	return (
		<Page narrow title={ __( 'Backup settings', 'alastor' ) } tabs={ TABS( 'settings' ) }>
			<Load state={ state }>
				{ ( { status } ) => (
					<>
						<SettingsForm module="backup" fields={ fields( status ) } onSaved={ () => invalidate( '/backup' ) } />
						{ status.destination !== 'none' && <Connection /> }
						<Section title={ __( 'Backup folder', 'alastor' ) }>
							<p className="al-mono al-backups-folder">{ status.folder || __( 'Not available', 'alastor' ) }</p>
							<p className="al-dim">{ status.outside_web ? __( 'It is outside the web folder, so no address leads to it.', 'alastor' ) : status.web_test.result === 'open' ? __( 'It is inside the web folder, and a test file in it could be opened from the web. To move it, set ALASTOR_VAULT_DIR in wp-config.php to a folder outside the web folder.', 'alastor' ) : status.must_encrypt ? __( 'It is inside the web folder, and this server ignores the rule file that should protect it, so backups are made only with encryption. To move it, set ALASTOR_VAULT_DIR in wp-config.php to a folder outside the web folder.', 'alastor' ) : status.web_test.result !== 'closed' ? __( 'It is inside the web folder. ALASTOR put a rule file there, but could not test yet whether the server obeys it. Keep encryption on. To move it, set ALASTOR_VAULT_DIR in wp-config.php to a folder outside the web folder.', 'alastor' ) : __( 'It is inside the web folder, and a test file in it could not be opened from the web. To move it, set ALASTOR_VAULT_DIR in wp-config.php to a folder outside the web folder.', 'alastor' ) }</p>
						</Section>
					</>
				) }
			</Load>
		</Page>
	);
}

function Connection() {
	const [ result, setResult ] = useState( null );
	const test = useAction( () => api.post( '/backup/destination/test', {}, { timeout: 120000 } ) );
	return (
		<Section
			title={ __( 'Connection test', 'alastor' ) }
			description={ __( 'Writes a small file into the saved storage, reads it back and deletes it. Save your changes first.', 'alastor' ) }
			actions={ <Button icon="refresh" busy={ test.busy } onClick={ () => test.run().then( setResult, ( e ) => setResult( { ok: false, message: e.message || e.title } ) ) }>{ __( 'Test connection', 'alastor' ) }</Button> }
		>
			{ result && <Notice live tone={ result.ok ? 'ok' : 'danger' } title={ result.ok ? __( 'The storage works', 'alastor' ) : __( 'The storage does not work yet', 'alastor' ) }>{ result.message }</Notice> }
		</Section>
	);
}
