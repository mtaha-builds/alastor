/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useCallback, useEffect, useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Button, ConfirmAction, ErrorState, Icon, Link, Notice, Path, Skeleton, api, invalidate, statusLabel, toError, useAlive } from '../../kit';
import { FindingAction, WITH_LINES, refreshAll } from './shared';

const NAME = 'alastor_rolled_back'; // The site stopped answering, so the plugin took its change back.
const targetOf = ( id ) => ( id === 'file.quarantine' ? __( 'The encrypted store. Nothing can run there.', 'alastor' ) : '' );

/** What an action changes, written before it runs. All of it is the answer of the plugin, warnings included. */
function Plan( { action, preview } ) {
	const objects = ( preview.changes || [] ).filter( ( c ) => c && typeof c === 'object' );
	const rest = ( preview.changes || [] ).filter( ( c ) => typeof c === 'string' );
	const to = targetOf( action.id );
	return (
		<dl className="al-plan">
			{ objects.map( ( c, i ) => <div key={ i }><dt>{ to ? __( 'From', 'alastor' ) : c.label }</dt><dd>{ c.path && <Path value={ c.path } /> }{ ( c.detail || c.from ) && <span className="al-dim">{ c.detail || `${ c.from } \u2192 ${ c.to }` }</span> }</dd></div> ) }
			{ to && <div><dt>{ __( 'To', 'alastor' ) }</dt><dd>{ to }</dd></div> }
			{ rest.length > 0 && <div><dt>{ __( 'Then', 'alastor' ) }</dt><dd>{ rest.map( ( t, i ) => <p key={ i }>{ t }</p> ) }</dd></div> }
			{ preview.undo && <div><dt>{ __( 'Undo', 'alastor' ) }</dt><dd>{ preview.undo }</dd></div> }
			{ action.id === 'file.quarantine' && <div><dt>{ __( 'Not solved', 'alastor' ) }</dt><dd>{ __( 'How the file came in. That is the next step after this one.', 'alastor' ) }</dd></div> }
		</dl>
	);
}

/** The heading of the panel. It takes the focus when its text changes, so that nobody is left at the top of the page. */
function Say( { children, take, icon } ) {
	const ref = useRef( null );
	useEffect( () => {
		if ( take ) {
			ref.current?.focus( { preventScroll: true } );
			ref.current?.scrollIntoView( { block: 'nearest' } );
		}
	}, [ take, children ] );
	return <h2 id="al-repair" ref={ ref } tabIndex={ -1 }>{ icon && <Icon name={ icon } size={ 16 } /> }{ children }</h2>;
}

function After( { f, out, onUndone } ) {
	const [ asking, setAsking ] = useState( false );
	const people = f.related.filter( ( r ) => r.type === 'user' );
	const others = f.related.filter( ( r ) => r.kind === 'finding' && r.type !== 'user' );
	return (
		<>
			<p>{ out.message }{ out.checked === true && ` ${ __( 'The site still answered afterwards.', 'alastor' ) }` }</p>
			{ out.undo_id > 0 && <div className="al-row"><Button icon="undo" onClick={ () => setAsking( true ) }>{ __( 'Undo', 'alastor' ) }</Button><Link to={ `/quarantine?id=${ out.undo_id }` }>{ __( 'See the stored copy', 'alastor' ) }</Link></div> }
			<h3>{ __( 'Still worth doing', 'alastor' ) }</h3>
			<ol className="al-after">
				{ people.map( ( r ) => <li key={ r.id }><Link to={ r.link }>{ sprintf( /* translators: %s: login name or title */ __( 'Look at the account: %s', 'alastor' ), r.object || r.title ) }</Link><span>{ r.why.join( ' ' ) }</span></li> ) }
				<li><Link to="/activity?days=7">{ __( 'Look for how it came in', 'alastor' ) }</Link><span>{ __( 'Sign-ins and changes of the last 7 days.', 'alastor' ) }</span></li>
				{ others.length > 0 && <li><Link to={ others[ 0 ].link }>{ others[ 0 ].title }</Link><span>{ others[ 0 ].why.join( ' ' ) }</span></li> }
				<li><Link to="/overview">{ __( 'Check the site again', 'alastor' ) }</Link><span>{ __( 'One removed file is not proof that there is no second one.', 'alastor' ) }</span></li>
			</ol>
			{ asking && <ConfirmAction open path={ `/incident/quarantine/${ out.undo_id }/restore` } title={ __( 'Put the file back?', 'alastor' ) } label={ __( 'Put it back', 'alastor' ) } confirmLabel={ __( 'Put it back', 'alastor' ) } danger onClose={ () => setAsking( false ) } onDone={ onUndone } /> }
		</>
	);
}

/**
 * The repair of one finding, beside its evidence. The preview is part of the page, so one press is enough and
 * nothing is hidden behind it. While the server works there are no invented steps: it answers once, at the end.
 */
export function Repair( { f, first, onStatus } ) {
	const inline = first && ! WITH_LINES.includes( first.id );
	const path = first && `/incident/findings/${ f.id }/actions/${ first.id }`;
	const [ s, setS ] = useState( { step: 'plan' } );
	const [ dialog, setDialog ] = useState( false );
	const alive = useAlive();
	const put = useCallback( ( next ) => alive.current && setS( next ), [ alive ] );
	const load = useCallback( async ( take ) => {
		put( { step: 'plan', take } );
		try {
			put( { step: 'plan', take, ...( await api.preview( path ) ) } );
		} catch ( e ) {
			put( { step: 'plan', take, error: toError( e ) } );
		}
	}, [ path, put ] );
	// Opened or closed with the status dialog: the button that was pressed is gone, so the heading takes the focus.
	const was = useRef( f.open );
	useEffect( () => {
		const changed = was.current !== f.open;
		was.current = f.open;
		if ( f.open && inline ) {
			load( changed );
		} else if ( changed && s.step !== 'work' && s.step !== 'done' ) {
			put( { step: 'plan', take: true } );
		}
	}, [ inline, load, f.open ] ); // eslint-disable-line react-hooks/exhaustive-deps

	const act = async () => {
		const { preview, token } = s;
		put( { step: 'work', preview } );
		try {
			const out = await api.confirm( path, undefined, token );
			if ( out?.ok === false ) {
				throw toError( { code: 'alastor_failed', message: out.message, data: { status: 500 } } );
			}
			put( { step: 'done', out } );
			refreshAll();
		} catch ( e ) {
			const error = toError( e );
			put( { step: error.code === NAME ? 'back' : 'failed', error } );
			invalidate( '/incident/quarantine', '/activity' );
		}
	};
	const undone = () => {
		refreshAll();
		put( { step: 'undone' } );
	};
	const other = <button type="button" className="al-know" onClick={ () => onStatus( 'dismissed' ) }>{ f.object_type === 'file' ? __( 'I know this file', 'alastor' ) : __( 'I know this', 'alastor' ) }</button>;

	let title;
	let body;
	if ( s.step === 'work' ) {
		title = first.id === 'file.quarantine' ? __( 'Moving the file to quarantine', 'alastor' ) : first.label;
		body = <><span className="al-repair__work" aria-hidden="true" /><p>{ s.preview.summary }</p><p className="al-dim">{ __( 'The server does this in one go and answers at the end. This can take up to a minute.', 'alastor' ) }</p></>;
	} else if ( s.step === 'done' ) {
		title = first.id === 'file.quarantine' ? __( 'The file is off your site.', 'alastor' ) : __( 'The repair is done.', 'alastor' );
		body = <After f={ f } out={ s.out } onUndone={ undone } />;
	} else if ( s.step === 'undone' ) {
		title = __( 'The file is back where it was.', 'alastor' );
		body = <><p>{ __( 'The finding counts as open again after the next check. Until then it can be opened by hand.', 'alastor' ) }</p>{ ! f.open && <Button onClick={ () => onStatus( 'reopened' ) }>{ __( 'Open again', 'alastor' ) }</Button> }</>;
	} else if ( s.step === 'back' ) {
		// The server uses one code for "put back" and for "could not be put back". Only its own words say which.
		const back = s.error.data?.restored;
		title = back ? ( first.id === 'file.quarantine' ? __( 'The site needs this file. It is back.', 'alastor' ) : __( 'The old file is back.', 'alastor' ) ) : __( 'The site stopped answering after the change.', 'alastor' );
		body = <><p role="alert">{ s.error.message }</p><p>{ back ? __( 'Nothing changed. The finding stays open.', 'alastor' ) : __( 'The finding stays open.', 'alastor' ) }</p><div className="al-row"><Button href={ f.incident ? `/incidents/${ f.incident.id }` : '/incidents/plan' }>{ __( 'Clean up in the right order', 'alastor' ) }</Button></div></>;
	} else if ( s.step === 'failed' ) {
		title = __( 'The repair did not work.', 'alastor' );
		body = <><ErrorState compact error={ s.error } /><p>{ __( 'The finding stays open. Read the file list again before you repeat it: a lost connection does not say whether the server had finished.', 'alastor' ) }</p><Button icon="refresh" onClick={ () => {
			invalidate( `/incident/findings/${ f.id }` );
			load( true );
		} }>{ __( 'Look again', 'alastor' ) }</Button></>;
	} else if ( ! f.open ) {
		title = f.status === 'dismissed' ? __( 'You said that you know this.', 'alastor' ) : sprintf( /* translators: %s: status, such as Resolved */ __( 'This finding is closed: %s', 'alastor' ), statusLabel( f.status ) );
		body = <>{ f.status_reason && <blockquote>{ f.status_reason }</blockquote> }<p className="al-dim">{ f.status_by_name } { __( 'The reason is in the activity log.', 'alastor' ) }</p><div className="al-row"><Button onClick={ () => onStatus( 'reopened' ) }>{ __( 'Open again', 'alastor' ) }</Button></div></>;
	} else if ( ! first ) {
		title = f.protected ? __( 'ALASTOR does not touch this by itself', 'alastor' ) : __( 'What to do', 'alastor' );
		body = <><p>{ f.protected || f.advice || __( 'There is no automatic repair for this.', 'alastor' ) }</p>{ f.protected && f.advice && <p>{ f.advice }</p> }<div className="al-row"><Button onClick={ () => onStatus( 'resolved' ) }>{ __( 'I repaired it myself', 'alastor' ) }</Button>{ other }</div></>;
	} else {
		title = first.label;
		body = (
			<>
				<p>{ s.preview?.summary || first.description }</p>
				{ s.preview?.warnings?.map( ( w ) => <Notice key={ w } tone="warning">{ w }</Notice> ) }
				{ s.error ? <><ErrorState compact error={ s.error } /><Button icon="refresh" onClick={ () => load( true ) }>{ __( 'Try again', 'alastor' ) }</Button></> : (
					<div className="al-repair__do">
						<Button variant="primary" className="al-btn--facet" iconEnd="arrow-right" disabled={ inline && ! s.token } onClick={ inline ? act : () => setDialog( true ) }>{ inline ? first.label : __( 'See every changed line', 'alastor' ) }</Button>
						{ other }
					</div>
				) }
				{ inline && ! s.error && ( s.preview ? <Plan action={ first } preview={ s.preview } /> : <Skeleton lines={ 4 } /> ) }
			</>
		);
	}
	return (
		<section className={ `al-repair is-${ s.step }` } aria-labelledby="al-repair">
			<Say take={ s.step !== 'plan' || s.take } icon={ s.step === 'done' ? 'check' : undefined }>{ title }</Say>
			{ body }
			{ dialog && <FindingAction id={ f.id } action={ first } open title={ first.label } onClose={ () => setDialog( false ) } onDone={ ( out ) => setS( { step: 'done', out } ) } /> }
		</section>
	);
}
