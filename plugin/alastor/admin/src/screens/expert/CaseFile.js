/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useMemo, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Checkbox, Code, ErrorState, Field, Hash, Input, KeyValue, Load, Notice, Search, Section, Severity, Tabs, Textarea, api, fmt, saveBlob, toast, useAction, useApi } from '../../kit';

function Files( { files, max, value, onChange } ) {
	const [ search, setSearch ] = useState( '' );
	const shown = files.filter( ( f ) => value.includes( f.id ) || ! search || ( f.path + ' ' + f.title ).toLowerCase().includes( search.toLowerCase() ) );
	if ( ! files.length ) {
		return <p className="al-dim">{ __( 'No finding points at a file that is still here, so there is no file to add.', 'alastor' ) }</p>;
	}
	return (
		<div className="al-stack">
			{ files.length > 8 && <Search value={ search } onChange={ setSearch } placeholder={ __( 'Search files', 'alastor' ) } /> }
			<div className="al-expert-files" tabIndex={ 0 } role="group" aria-label={ __( 'Files', 'alastor' ) }>
				{ shown.map( ( f ) => (
					<Checkbox key={ f.id } checked={ value.includes( f.id ) } disabled={ ! value.includes( f.id ) && value.length >= max } onChange={ ( on ) => onChange( on ? [ ...value, f.id ] : value.filter( ( id ) => id !== f.id ) ) }
						label={ <span className="al-mono al-expert-path">{ f.path }</span> } help={ <span className="al-row"><Severity level={ f.severity } /> { f.title }{ f.quarantined && <span className="al-dim">{ __( '(in quarantine)', 'alastor' ) }</span> }</span> } />
				) ) }
				{ ! shown.length && <p className="al-dim">{ __( 'No file matches.', 'alastor' ) }</p> }
			</div>
		</div>
	);
}

function Result( { file, old } ) {
	const [ view, setView ] = useState( 'html' );
	const save = ( type ) => {
		saveBlob( new Blob( [ file[ type ] ], { type: type === 'html' ? 'text/html;charset=utf-8' : 'application/json;charset=utf-8' } ), `${ file.name }.${ type }` );
		toast.ok( __( 'Saved on your computer', 'alastor' ) );
	};
	return (
		<div className="al-stack al-stack--loose">
			{ old && <Notice tone="warning" live title={ __( 'You changed the selection', 'alastor' ) }>{ __( 'This preview still shows the earlier one. Create it again before you save.', 'alastor' ) }</Notice> }
			{ file.warnings.map( ( w ) => <Notice key={ w } tone="warning">{ w }</Notice> ) }
			<div className="al-columns al-expert-columns">
				<div className="al-stack al-stack--tight">
					<h3>{ __( 'In the file', 'alastor' ) }</h3>
					<KeyValue items={ file.contains.map( ( c ) => ( {
						label: c.title,
						/* translators: 1: number of entries in the file, 2: number of all entries */
						value: c.rows === null ? __( 'included', 'alastor' ) : c.total > c.rows ? sprintf( __( '%1$s of %2$s entries', 'alastor' ), fmt.number( c.rows ), fmt.number( c.total ) ) : sprintf( /* translators: %s: number of entries */ _n( '%s entry', '%s entries', c.rows, 'alastor' ), fmt.number( c.rows ) ),
					} ) ) } />
				</div>
				<div className="al-stack al-stack--tight">
					<h3>{ __( 'Left out', 'alastor' ) }</h3>
					<ul className="al-bullets al-dim">{ file.left_out.map( ( l ) => <li key={ l }>{ l }</li> ) }</ul>
				</div>
			</div>
			<Notice title={ __( 'Read it before you pass it on', 'alastor' ) }>{ __( 'ALASTOR takes out the passwords and keys it knows and recognises, but it can miss something, such as a name inside a file name. Both files hold the same information.', 'alastor' ) }</Notice>
			<div className="al-stack">
				<div className="al-row al-row--between">
					<Tabs label={ __( 'Preview', 'alastor' ) } value={ view } onChange={ setView } items={ [ { id: 'html', label: __( 'Page (HTML)', 'alastor' ) }, { id: 'json', label: __( 'Data (JSON)', 'alastor' ) } ] } />
					<div className="al-row">
						<Button size="sm" icon="download" disabled={ old } onClick={ () => save( 'html' ) }>{ __( 'Save HTML', 'alastor' ) }</Button>
						<Button size="sm" icon="download" disabled={ old } onClick={ () => save( 'json' ) }>{ __( 'Save JSON', 'alastor' ) }</Button>
					</div>
				</div>
				{ view === 'html' ? <iframe className="al-expert-frame" sandbox="" srcDoc={ file.html } title={ __( 'Preview of the case file', 'alastor' ) } /> : <Code block wrap label="JSON" maxHeight={ 560 }>{ file.json }</Code> }
				<p className="al-dim al-expert-hash"><span>{ __( 'SHA-256 of this file, so the other side can check that it is unchanged:', 'alastor' ) }</span> <Hash value={ file[ `${ view }_sha256` ] } length={ 16 } /></p>
			</div>
		</div>
	);
}

function Form( { data } ) {
	const [ parts, setParts ] = useState( () => data.parts.filter( ( p ) => p.on ).map( ( p ) => p.id ) );
	const [ files, setFiles ] = useState( [] );
	const [ message, setMessage ] = useState( '' );
	const [ contact, setContact ] = useState( '' );
	const [ made, setMade ] = useState( null );
	const result = useRef( null );
	const body = useMemo( () => ( { parts, files, message, contact } ), [ parts, files, message, contact ] );
	const create = useAction( () => api.post( '/expert/case', body, { timeout: 120000 } ) );
	const toggle = ( id, on ) => setParts( on ? [ ...parts, id ] : parts.filter( ( p ) => p !== id ) );
	const run = ( e ) => {
		e.preventDefault();
		create.run().then( ( file ) => setMade( { file, body } ), () => {} );
	};
	useEffect( () => {
		if ( made ) {
			result.current?.scrollIntoView( { block: 'start' } );
			result.current?.focus( { preventScroll: true } );
		}
	}, [ made ] );
	const list = ( isPrivate ) => data.parts.filter( ( p ) => p.private === isPrivate ).map( ( p ) => (
		<Checkbox key={ p.id } checked={ parts.includes( p.id ) } onChange={ ( on ) => toggle( p.id, on ) } label={ p.label } disabled={ p.id === 'notes' && ! data.has_notes } help={ p.id === 'notes' && ! data.has_notes ? __( 'You have not written any notes in the guide yet.', 'alastor' ) : p.help } />
	) );
	return (
		<>
			<p className="al-expert-measure">{ __( 'The file is made from results that are already stored on this site and is saved by your browser. ALASTOR does not send it to anybody and keeps no copy. You decide who gets it.', 'alastor' ) }</p>
			<form onSubmit={ run } className="al-stack al-stack--loose">
				<div className="al-columns al-expert-columns">
					<Field group label={ __( 'Include', 'alastor' ) } help={ __( 'The address of the site and the versions of WordPress, PHP and the database are always in the file.', 'alastor' ) }><div className="al-stack">{ list( false ) }</div></Field>
					<Field group label={ __( 'Add only if the specialist needs it', 'alastor' ) } help={ __( 'These can hold personal data. You are responsible for whom you give it to.', 'alastor' ) }><div className="al-stack">{ list( true ) }</div></Field>
				</div>
				<Field group label={ __( 'Whole files', 'alastor' ) } optional help={
					/* translators: %d: number of files */
					sprintf( __( 'At most %d, and the first 100 KB of each. Files that hold passwords, such as wp-config.php, are never added.', 'alastor' ), data.max_files )
				}><Files files={ data.files } max={ data.max_files } value={ files } onChange={ setFiles } /></Field>
				<div className="al-columns al-expert-columns">
					<Field label={ __( 'Message to the specialist', 'alastor' ) } optional><Textarea rows={ 4 } maxLength={ 5000 } value={ message } onChange={ setMessage } /></Field>
					<Field label={ __( 'How to reach you', 'alastor' ) } optional help={ __( 'Appears in the file exactly as you write it.', 'alastor' ) }><Input maxLength={ 500 } value={ contact } onChange={ setContact } /></Field>
				</div>
				{ create.error && <ErrorState error={ create.error } compact /> }
				<div><Button type="submit" variant="primary" icon="eye" busy={ create.busy }>{ __( 'Create and preview', 'alastor' ) }</Button></div>
			</form>
			{ made && <div ref={ result } tabIndex={ -1 } className="al-expert-result"><Section title={ __( 'Preview', 'alastor' ) }><Result file={ made.file } old={ made.body !== body } /></Section></div> }
		</>
	);
}

export default function CaseFile() {
	const state = useApi( '/expert/case' );
	return <Load state={ state }>{ ( data ) => <Form data={ data } /> }</Load>;
}
