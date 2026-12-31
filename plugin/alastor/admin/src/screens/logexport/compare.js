/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Button, ErrorState, Field, JobProgress, Load, Notice, Section, Textarea, api, invalidate, toast, useAction, useApi, useJob } from '../../kit';
import { Difference, reload } from './shared';

const sealTitle = ( { state, day } ) => {
	const of = day === 'now' ? __( 'a downloaded file', 'alastor' ) : day;
	if ( state === 'same' ) {
		return sprintf( /* translators: %s: date. */ __( 'Seal of %s: the log is unchanged', 'alastor' ), of );
	}
	return state === 'differs'
		? sprintf( /* translators: %s: date. */ __( 'Seal of %s: the log was changed', 'alastor' ), of )
		: sprintf( /* translators: %s: date. */ __( 'Seal of %s: cannot be checked', 'alastor' ), of );
};
const SEAL = { same: 'ok', differs: 'danger', unknown: 'warning' };

function FileResult( { r } ) {
	return (
		<div className="al-stack">
			{ r.seals.map( ( s, i ) => <Notice key={ i } live tone={ SEAL[ s.state ] } title={ sealTitle( s ) }>{ s.text }</Notice> ) }
			{ r.entries && <Difference result={ r.entries } /> }
			{ r.cut && <Notice tone="warning">{ __( 'The file has more than 50,000 entries. Only the first ones were compared.', 'alastor' ) }</Notice> }
		</div>
	);
}

export function Compare() {
	const last = useApi( '/logexport/compare/last' );
	const run = useJob( { type: 'logexport.compare' }, { onFinish: () => {
		invalidate( '/logexport/compare/last' );
		reload();
	} } );
	const [ text, setText ] = useState( '' );
	const [ result, setResult ] = useState( null );
	const input = useRef( null );
	const check = useAction( ( body ) => api.post( '/logexport/compare', body ) );
	const save = useAction( () => api.download( '/logexport/seal' ) );
	const go = ( body ) => {
		setResult( null );
		check.run( body ).then( setResult, () => {} );
	};
	return (
		<>
			<Section title={ __( 'With a second site', 'alastor' ) } description={ __( 'ALASTOR reads the copy back and compares every entry with the log here.', 'alastor' ) }>
				<Load state={ last }>{ ( d ) => ( d.places.length ? (
					<div className="al-stack al-stack--loose">
						{ run.open ? <JobProgress run={ run } unit={ __( 'entries', 'alastor' ) } /> : <div className="al-row"><Button variant="primary" icon="compare" busy={ run.busy === 'start' } onClick={ () => run.start( { target_id: 0 } ) }>{ __( 'Compare now', 'alastor' ) }</Button></div> }
						{ ! run.open && run.job?.state === 'failed' && <Notice tone="danger" title={ __( 'The last comparison did not finish', 'alastor' ) }>{ run.job.error }</Notice> }
						{ ( d.summary?.results || [] ).map( ( r ) => <Difference key={ r.target_id } result={ r } name={ r.name } at={ d.at } /> ) }
						{ ! d.summary && <p className="al-dim">{ __( 'Not compared yet.', 'alastor' ) }</p> }
					</div>
				) : <p className="al-dim">{ __( 'No copy goes to a second site or hub. Copies at other places can be compared below.', 'alastor' ) }</p> ) }</Load>
			</Section>
			<Section title={ __( 'With a message or file', 'alastor' ) } description={ __( 'Paste the line from a daily seal, or choose a file: the attachment of the seal, or entries that you exported from your log server. JSON, syslog and CEF are understood. Nothing is stored.', 'alastor' ) }>
				<div className="al-stack">
					<Field label={ __( 'Text of the copy', 'alastor' ) }><Textarea mono rows={ 5 } value={ text } onChange={ setText } placeholder="ALASTOR-SEAL/1 site=…" spellCheck={ false } /></Field>
					<div className="al-row">
						<Button busy={ check.busy } disabled={ ! text.trim() } onClick={ () => go( { text } ) }>{ __( 'Compare the text', 'alastor' ) }</Button>
						<input ref={ input } type="file" className="al-sr" tabIndex={ -1 } aria-label={ __( 'File with a copy of the log', 'alastor' ) } onChange={ ( e ) => {
							const file = e.target.files[ 0 ];
							e.target.value = '';
							if ( file ) {
								const body = new window.FormData();
								body.append( 'file', file );
								go( body );
							}
						} } />
						<Button icon="upload" disabled={ check.busy } onClick={ () => input.current.click() }>{ __( 'Choose a file', 'alastor' ) }</Button>
					</div>
					{ check.error && <ErrorState error={ check.error } compact /> }
					{ result && <FileResult r={ result } /> }
				</div>
			</Section>
			<Section title={ __( 'Keep a seal yourself', 'alastor' ) } description={ __( 'A small text file with one checksum for each entry that is in the log now, without names. Put it in a safe place, for example before you let someone work on the site, and compare it later. It needs no setup.', 'alastor' ) }>
				<div className="al-row"><Button icon="download" busy={ save.busy } onClick={ () => save.run().catch( toast.error ) }>{ __( 'Download the seal', 'alastor' ) }</Button></div>
			</Section>
			<p className="al-dim al-logexport-text">{ __( 'The log is tamper-evident: a comparison shows entries that were changed, deleted or added after they were copied. It cannot show an entry that someone kept from being written at all, or one that was changed before it was sent.', 'alastor' ) }</p>
		</>
	);
}
