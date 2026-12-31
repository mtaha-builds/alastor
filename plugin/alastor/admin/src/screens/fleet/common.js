/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Button, ConfirmAction, Menu, Status, go, invalidate, useApi } from '../../kit';

export const host = ( url ) => String( url || '' ).replace( /^https?:\/\//, '' ).replace( /\/$/, '' );

export const LEVELS = [ 'problem', 'unknown', 'attention', 'ok' ];
export const levelLabel = ( level ) => ( {
	problem: __( 'Problem', 'alastor' ),
	unknown: __( 'Not known', 'alastor' ),
	attention: __( 'To look at', 'alastor' ),
	ok: __( 'No reason to act', 'alastor' ),
}[ level ] || level );
export const Level = ( { value } ) => <Status value={ value }>{ levelLabel( value ) }</Status>;

const TASKS = () => ( {
	queued: [ 'queued', __( 'Waiting for the site', 'alastor' ) ],
	sent: [ 'running', __( 'Fetched by the site', 'alastor' ) ],
	done: [ 'success', __( 'Done', 'alastor' ) ],
	failed: [ 'failed', __( 'Failed', 'alastor' ) ],
	refused: [ 'blocked', __( 'Refused by the site', 'alastor' ) ],
	expired: [ 'outdated', __( 'Not sent any more', 'alastor' ) ],
} );
export const taskStates = () => Object.entries( TASKS() ).map( ( [ value, [ , label ] ] ) => ( { value, label } ) );
export const TaskState = ( { value } ) => {
	const [ status, label ] = TASKS()[ value ] || [ 'unknown', value ];
	return <Status value={ status }>{ label }</Status>;
};

export const CHECKS = () => [
	{ id: 'scan_quick', label: __( 'Quick malware scan', 'alastor' ), icon: 'scan', right: 'checks' },
	{ id: 'scan_full', label: __( 'Full malware scan', 'alastor' ), icon: 'scan', right: 'checks' },
	{ id: 'integrity', label: __( 'File check', 'alastor' ), icon: 'integrity', right: 'checks' },
	{ id: 'persistence', label: __( 'Check of the return paths', 'alastor' ), icon: 'persistence', right: 'checks' },
	{ id: 'vulnerabilities', label: __( 'Vulnerability check', 'alastor' ), icon: 'vulnerabilities', right: 'checks' },
	{ id: 'files', label: __( 'New file record', 'alastor' ), icon: 'file', right: 'files' },
];

export const refresh = () => invalidate( '/fleet', '/overview' );

/** Opens the preview for one action on several sites. The server decides per site what is possible. */
export function Act( { todo, onClose, onDone } ) {
	if ( ! todo ) {
		return null;
	}
	return (
		<ConfirmAction
			open onClose={ onClose } path="/fleet/hub/do" args={ todo.args } title={ todo.title } confirmLabel={ todo.confirm } danger={ todo.args.do === 'remove' }
			onDone={ ( answer ) => {
				refresh();
				onDone?.( answer, todo );
			} }
		/>
	);
}

/** Buttons for one or more sites: start a check, send a template or a pack, remove. */
export function SiteActions( { ids, size = 'sm', ended, onDone } ) {
	const [ todo, setTodo ] = useState( null );
	const sets = useApi( '/fleet/hub/templates' );
	const ask = ( args, title, confirm ) => setTodo( { args: { ...args, sites: ids }, title, confirm } );
	const templates = sets.data?.items || [];
	const packs = sets.data?.packs || [];
	return (
		<>
			{ ! ended && <Menu trigger={ __( 'Start a check', 'alastor' ) } size={ size } variant="default" items={ CHECKS().map( ( c ) => ( { label: c.label, icon: c.icon, onSelect: () => ask( { do: 'check', check: c.id }, sprintf( /* translators: %s: name of a check. */ __( '%s: start it?', 'alastor' ), c.label ), __( 'Start', 'alastor' ) ) } ) ) } /> }
			{ ! ended && <Menu trigger={ __( 'Send', 'alastor' ) } size={ size } variant="default" items={ [
				...templates.map( ( t ) => ( { label: sprintf( /* translators: %s: name of a template. */ __( 'Template %s', 'alastor' ), t.name ), icon: 'settings', onSelect: () => ask( { do: 'template', set: t.id }, __( 'Send this template?', 'alastor' ), __( 'Send', 'alastor' ) ) } ) ),
				...packs.map( ( p ) => ( { label: sprintf( /* translators: %s: name of a rule pack. */ __( 'Rule pack %s', 'alastor' ), p.name ), icon: 'rules', onSelect: () => ask( { do: 'rules', set: p.id }, __( 'Send this rule pack?', 'alastor' ), __( 'Send', 'alastor' ) ) } ) ),
				...( templates.length || packs.length ? [ '-' ] : [] ),
				{ label: __( 'Make a template', 'alastor' ), icon: 'plus', href: '/fleet/templates/new' },
			] } /> }
			<Button size={ size } variant="quiet" icon="trash" onClick={ () => ask( { do: 'remove' }, ids.length === 1 ? __( 'Remove this site from the hub?', 'alastor' ) : __( 'Remove these sites from the hub?', 'alastor' ), __( 'Remove', 'alastor' ) ) }>{ __( 'Remove', 'alastor' ) }</Button>
			<Act todo={ todo } onClose={ () => setTodo( null ) } onDone={ ( answer, done ) => {
				setTodo( null );
				onDone?.( answer, done );
				if ( answer?.batch ) {
					go( '/fleet/tasks', { query: { batch: answer.batch } } );
				}
			} } />
		</>
	);
}
