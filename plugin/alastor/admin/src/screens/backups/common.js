/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __ } from '@wordpress/i18n';
import { Notice, Status, Tabs, Tag, Time, fmt } from '../../kit';

export const kindLabel = ( kind ) =>
	( {
		manual: __( 'Made by hand', 'alastor' ),
		scheduled: __( 'Scheduled', 'alastor' ),
		update: __( 'Before an update', 'alastor' ),
		safety: __( 'Safety copy before a restore', 'alastor' ),
		found: __( 'Found again', 'alastor' ),
	}[ kind ] || kind );

export const whatLabel = ( what ) =>
	( { both: __( 'Database and files', 'alastor' ), db: __( 'Database', 'alastor' ), files: __( 'Files', 'alastor' ) }[ what ] || what );

export const TABS = ( active ) => (
	<Tabs label={ __( 'Backups', 'alastor' ) } value={ active } items={ [
		{ id: 'list', label: __( 'Backups', 'alastor' ), to: '/backups' },
		{ id: 'restores', label: __( 'Restores', 'alastor' ), to: '/backups/restores' },
		{ id: 'settings', label: __( 'Settings', 'alastor' ), to: '/backups/settings' },
	] } />
);

/** "Verified" appears only after the files were read back and matched. */
export function Verified( { backup: b } ) {
	if ( b.state === 'creating' ) {
		return <Status value="running">{ __( 'Being made', 'alastor' ) }</Status>;
	}
	if ( b.state === 'failed' ) {
		return <Status value="failed">{ __( 'Not completed', 'alastor' ) }</Status>;
	}
	if ( b.verify_error ) {
		return <Status value="failed">{ __( 'Damaged', 'alastor' ) }</Status>;
	}
	return b.verified_at ? <Status value="ok">{ __( 'Verified', 'alastor' ) }</Status> : <Status value="unknown">{ __( 'Not verified', 'alastor' ) }</Status>;
}

export function Where( { backup: b } ) {
	return (
		<span className="al-row">
			{ b.local && <Tag plain>{ __( 'This server', 'alastor' ) }</Tag> }
			{ b.remote && <Tag plain tone={ b.remote_ok_at ? 'ok' : 'neutral' } shape={ b.remote_ok_at ? 'ok' : 'ask' }>{ __( 'Storage', 'alastor' ) }</Tag> }
			{ ! b.local && ! b.remote && <span className="al-dim">{ '\u2013' }</span> }
		</span>
	);
}

/** A finished job of any backup type: the sentence the server wrote. */
export const JobText = ( { job } ) =>
	job.summary?.text ? <Notice tone={ job.summary.ok === false ? 'danger' : 'ok' }>{ job.summary.text }</Notice> : null;

export const When = ( { value } ) => ( value ? <><Time value={ value } exact /> <span className="al-dim">({ fmt.relative( value ) })</span></> : null );
