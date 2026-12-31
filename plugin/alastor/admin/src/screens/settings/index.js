/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useMemo, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, ConfirmAction, ErrorState, KeyValue, Load, Notice, Page, Section, Select, SettingsForm, api, fmt, go, invalidate, toast, useApi, useRoute } from '../../kit';
import { HostFacts } from './Host';
import { allScreens } from '../../app/registry';
import { fieldsFor, homeOf } from './fields';
import { choice, nameOf } from './names';
import './style.scss';

/** The present values of a part whose form is on its own screen. Read only, so that no value is changed without its explanation. */
function Values( { section } ) {
	const state = useApi( `/settings/${ section.id }` );
	const show = ( key, kind, value ) => {
		if ( kind === 'secret' ) {
			return value?.set || ( typeof value === 'string' && value ) ? __( 'stored, encrypted', 'alastor' ) : __( 'not set', 'alastor' );
		}
		if ( kind === 'switch' ) {
			return value ? __( 'on', 'alastor' ) : __( 'off', 'alastor' );
		}
		if ( Array.isArray( value ) && value.every( ( v ) => typeof v !== 'object' ) ) {
			return value.length ? value.join( ', ' ) : __( 'empty', 'alastor' );
		}
		if ( value && typeof value === 'object' ) {
			return sprintf( /* translators: %d: number */ _n( '%d entry', '%d entries', Object.keys( value ).length, 'alastor' ), Object.keys( value ).length );
		}
		return value === '' || value === null || value === undefined ? __( 'empty', 'alastor' ) : typeof value === 'string' ? choice( value ) : fmt.number( value );
	};
	return <Load state={ state }>{ ( d ) => <KeyValue items={ Object.entries( section.kinds ).map( ( [ key, kind ] ) => ( { label: nameOf( section.id, key ), value: show( key, kind, ( d.values || d )[ key ] ) } ) ) } /> }</Load>;
}

function SectionPage( { section } ) {
	const fields = useMemo( () => fieldsFor( section.id ), [ section.id ] );
	const [ turn, setTurn ] = useState( 0 );
	const home = homeOf( section.id, allScreens().map( ( s ) => s.id ) );
	return (
		<div className="al-stack al-stack--loose">
			<div className="al-row al-row--between">
				<h2 className="al-settings-title">{ section.label }</h2>
				<div className="al-row">
					{ home && <Button size="sm" variant={ fields ? 'quiet' : 'primary' } iconEnd="arrow-right" href={ home }>{ fields ? __( 'Open its screen', 'alastor' ) : __( 'Change these settings', 'alastor' ) }</Button> }
					<ConfirmAction size="sm" variant="quiet" icon="undo" path={ `/tools/reset/${ section.id }` } args={ {} } label={ __( 'Reset', 'alastor' ) } about={ section.label } title={ sprintf( /* translators: %s: part of ALASTOR */ __( 'Reset %s?', 'alastor' ), section.label ) } danger onDone={ () => {
						invalidate( '/settings', '/tools' );
						setTurn( turn + 1 );
					} } />
				</div>
			</div>
			{ fields ? <SettingsForm key={ `${ section.id }-${ turn }` } module={ section.id } fields={ fields } onSaved={ () => invalidate( '/tools/sections' ) } /> : (
				<>
					<p className="al-dim">{ __( 'What is set now. The screen of this part explains each setting and lets you change it.', 'alastor' ) }</p>
					<Values key={ turn } section={ section } />
				</>
			) }
		</div>
	);
}

function Transfer() {
	const input = useRef( null );
	const [ file, setFile ] = useState( null );
	const [ open, setOpen ] = useState( false );
	const [ error, setError ] = useState( null );
	const [ busy, setBusy ] = useState( false );
	const save = async () => {
		setBusy( true );
		await api.download( '/tools/export' ).catch( toast.error );
		setBusy( false );
	};
	const pick = async ( e ) => {
		const f = e.target.files[ 0 ];
		e.target.value = '';
		setError( null );
		if ( ! f ) {
			return;
		}
		if ( f.size > 1048576 ) {
			setError( { message: __( 'This file is larger than 1 MB, so it is not an ALASTOR settings file.', 'alastor' ), data: { status: 400 } } );
			return;
		}
		setFile( { name: f.name, text: await f.text() } );
		setOpen( true );
	};
	return (
		<div className="al-stack al-stack--loose">
			<h2 className="al-settings-title">{ __( 'Export and import', 'alastor' ) }</h2>
			<Section level={ 3 } title={ __( 'Export', 'alastor' ) } description={ __( 'Saves all settings in one JSON file. Passwords, tokens and secret addresses are left out, and the file names them, so you know what to enter again.', 'alastor' ) }>
				<div><Button icon="download" busy={ busy } onClick={ save }>{ __( 'Export settings', 'alastor' ) }</Button></div>
			</Section>
			<Section level={ 3 } title={ __( 'Import', 'alastor' ) } description={ __( 'Reads a file from this or another site. You see every change before it is made.', 'alastor' ) }>
				<input ref={ input } type="file" accept="application/json,.json" className="al-sr" tabIndex={ -1 } aria-label={ __( 'Settings file', 'alastor' ) } onChange={ pick } />
				<div><Button icon="upload" onClick={ () => input.current.click() }>{ __( 'Choose a file', 'alastor' ) }</Button></div>
				{ error && <ErrorState error={ error } compact /> }
				{ file && <ConfirmAction open={ open } onClose={ () => setOpen( false ) } path="/tools/import" args={ { text: file.text } } title={ sprintf( /* translators: %s: file name */ __( 'Import %s', 'alastor' ), file.name ) } confirmLabel={ __( 'Import', 'alastor' ) } onDone={ () => invalidate() } /> }
			</Section>
		</div>
	);
}

function SettingsScreen() {
	const { parts } = useRoute();
	const state = useApi( '/tools/sections' );
	const at = parts[ 0 ] || 'general';
	return (
		<Page title={ __( 'Settings', 'alastor' ) } intro={ __( 'Every part of ALASTOR, what is set, and where to change it.', 'alastor' ) }>
			<Load state={ state }>
				{ ( { items } ) => {
					const links = [ ...items.map( ( s ) => ( { id: s.id, label: s.label, changed: s.changed } ) ), { id: 'transfer', label: __( 'Export and import', 'alastor' ) } ];
					const section = items.find( ( s ) => s.id === at );
					return (
						<div className="al-settings-layout">
							<nav aria-label={ __( 'Parts of the settings', 'alastor' ) } className="al-settings-nav">
								<ul>{ links.map( ( l ) => <li key={ l.id }><a href={ `#/settings/${ l.id }` } aria-current={ l.id === at ? 'page' : undefined }>{ l.label }{ l.changed > 0 && <span className="al-dim" title={ __( 'Settings that differ from the original', 'alastor' ) }>{ fmt.number( l.changed ) }<span className="al-sr"> { __( 'changed', 'alastor' ) }</span></span> }</a></li> ) }</ul>
							</nav>
							<div className="al-settings-pick"><Select label={ __( 'Part of the settings', 'alastor' ) } value={ at } options={ links.map( ( l ) => ( { value: l.id, label: l.label } ) ) } onChange={ ( v ) => go( `/settings/${ v }` ) } /></div>
							<div>{ at === 'transfer' ? <Transfer /> : section ? <><SectionPage key={ at } section={ section } />{ at === 'general' && <HostFacts /> }</> : <Notice tone="warning" title={ __( 'This part has no settings', 'alastor' ) }>{ __( 'Choose another one from the list.', 'alastor' ) }</Notice> }</div>
						</div>
					);
				} }
			</Load>
		</Page>
	);
}

export default {
	id: 'settings', group: 'configuration', order: 10, label: __( 'Settings', 'alastor' ), icon: 'settings', component: SettingsScreen,
	keywords: 'general proxy import export reset options',
	pages: [ { to: '/settings/transfer', label: __( 'Export or import settings', 'alastor' ) } ],
};
