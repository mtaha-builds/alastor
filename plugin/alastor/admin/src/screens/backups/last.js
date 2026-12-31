/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Notice, Skeleton, Status, api, errorText, fmt, go, invalidate, toast, useAction, useApi } from '../../kit';

/** Whether harmful code was found in what a backup holds. Only the server decides this. */
export function CleanState( { backup: b } ) {
	const now = b.clean?.level;
	if ( ! now ) {
		return null;
	}
	if ( b.checking ) {
		return <Status value="running">{ __( 'Being checked', 'alastor' ) }</Status>;
	}
	return now === 'clean' ? <Status value="ok">{ __( 'No harmful code was found', 'alastor' ) }</Status>
		: now === 'problems' ? <Status value="attention">{ __( 'Made while problems were open', 'alastor' ) }</Status>
			: <Status value="unknown">{ __( 'Not checked', 'alastor' ) }</Status>;
}

/** What is only in the storage, or locked, is made readable first. The page for the way back offers that. */
export const lookInside = ( b ) => ! b.local || ! b.openable ? go( '/backups/back' ) : api.post( `/backup/${ b.id }/start`, { job: 'scan' } ).then( ( out ) => {
	invalidate( '/backup' );
	return out;
}, toast.error );

/** The way back, wherever a serious problem is on the screen. It opens the page that explains and asks. */
export function GoBack( { size, variant, only } ) {
	const { data } = useApi( '/backup/last' );
	if ( ! data || data.blocked || ( ! data.clean && ( only || ! data.check ) ) ) {
		return null;
	}
	return <Button size={ size } variant={ variant } icon="undo" href="/backups/back">{ data.clean ? __( 'Go back to the last clean backup', 'alastor' ) : __( 'Look for a clean backup', 'alastor' ) }</Button>;
}

/** Suggests a schedule with its size and the free space. Nothing is switched on without a click. */
export function SchedulePlan( { always } ) {
	const state = useApi( '/backup/plan' );
	const save = useAction( ( schedule ) => api.put( '/settings/backup', { schedule } ).then( () => {
		toast.ok( __( 'The schedule is on', 'alastor' ) );
		invalidate( '/backup', '/overview', '/settings/backup' );
	} ) );
	const p = state.data;
	if ( ! p ) {
		return state.error ? <Notice tone="danger">{ errorText( state.error ) }</Notice> : always ? <Skeleton lines={ 3 } /> : null;
	}
	if ( p.schedule !== 'off' ) {
		return always ? <Notice tone="ok" title={ __( 'Backups are made by themselves', 'alastor' ) } actions={ <Button size="sm" href="/backups/settings">{ __( 'Change', 'alastor' ) }</Button> }>{ { daily: __( 'Every day', 'alastor' ), weekly: __( 'Every week', 'alastor' ), alastor_monthly: __( 'Every month', 'alastor' ) }[ p.schedule ] }{ ', ' }{ p.at }</Notice> : null;
	}
	const size = fmt.bytes( p.size );
	const lines = [
		p.basis === 'backup' ? sprintf( /* translators: %s: size */ __( 'The last backup took %s.', 'alastor' ), size )
			: p.basis === 'files' ? sprintf( /* translators: %s: size */ __( 'One backup needs up to %s.', 'alastor' ), size )
				: sprintf( /* translators: %s: size */ __( 'One backup may need %s or more. The first one will show it.', 'alastor' ), size ),
		p.free !== null && sprintf( /* translators: %s: size */ __( '%s are free on the disk.', 'alastor' ), fmt.bytes( p.free ) ),
		p.room !== null && p.room >= 1 && p.room < p.keep && sprintf( /* translators: %s: number of backups */ _n( 'There is room for about %s backup.', 'There is room for about %s backups.', p.room, 'alastor' ), fmt.number( p.room ) ),
		sprintf( /* translators: %s: number of backups */ _n( 'The last %s is kept, older ones are deleted.', 'The last %s are kept, older ones are deleted.', p.keep, 'alastor' ), fmt.number( p.keep ) ),
	].filter( Boolean );
	return (
		<Notice tone={ p.blocked ? 'warning' : 'info' } title={ __( 'Make backups by themselves?', 'alastor' ) } actions={ p.blocked ? <Button size="sm" href="/backups/settings">{ __( 'Open the backup settings', 'alastor' ) }</Button> : <>
			<Button size="sm" busy={ save.busy } onClick={ () => save.run( 'weekly' ).catch( toast.error ) }>{ __( 'Every week', 'alastor' ) }</Button>
			<Button size="sm" busy={ save.busy } onClick={ () => save.run( 'daily' ).catch( toast.error ) }>{ __( 'Every day', 'alastor' ) }</Button>
		</> }>
			{ p.blocked || __( 'Then there is a way back when something happens. They are made at night and stay on this server.', 'alastor' ) } { lines.join( ' ' ) }
		</Notice>
	);
}
