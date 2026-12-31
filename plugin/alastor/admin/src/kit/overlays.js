/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useId, useRef, useState, useSyncExternalStore } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { api, errorText, toError } from './api';
import { Button, Code, Icon, Path, cx } from './primitives';
import { Popover, Portal, Scrim, closeLabel, rove, useAnchor, useModal } from './layer';
import { named } from './fmt';
import { useFlip, useGrow } from './motion';
import { ErrorState, Notice, Skeleton } from './feedback';
import { Field, Input, Textarea } from './forms';
import { useAlive } from './hooks';
import { Level } from './level';

/* ---------- Toasts ---------- */

let toasts = [];
let nextId = 1;
const subs = new Set();
const publish = ( list ) => {
	toasts = list;
	subs.forEach( ( fn ) => fn() );
};
const dismiss = ( id ) => publish( toasts.filter( ( t ) => t.id !== id ) );

/** toast( 'Saved' ), toast.ok( title, opts ), toast.error( errorOrText, opts ), toast.info( … ). */
export function toast( title, opts = {} ) {
	const id = nextId++;
	const item = { id, title, kind: 'ok', ...opts };
	publish( [ ...toasts.filter( ( t ) => ! ( t.title === title && t.detail === item.detail ) ), item ].slice( -4 ) );
	return () => dismiss( id );
}
toast.ok = ( title, opts ) => toast( title, { ...opts, kind: 'ok' } );
toast.info = ( title, opts ) => toast( title, { ...opts, kind: 'info' } );
toast.error = ( e, opts ) => toast( typeof e === 'string' ? e : errorText( e ), { ...opts, kind: 'error' } );
export const useToast = () => toast;

const onVisible = ( fn ) => {
	document.addEventListener( 'visibilitychange', fn );
	return () => document.removeEventListener( 'visibilitychange', fn );
};

function ToastItem( { item } ) {
	const [ hold, setHold ] = useState( false );
	const away = useSyncExternalStore( onVisible, () => document.hidden ); // Nobody reads it in a hidden tab.
	const stay = item.duration ?? ( item.kind === 'error' ? 0 : item.action ? 9000 : 5000 );
	useEffect( () => {
		if ( ! stay || hold || away ) {
			return undefined;
		}
		const t = setTimeout( () => dismiss( item.id ), stay );
		return () => clearTimeout( t );
	}, [ stay, hold, away, item.id ] );
	return (
		<div className="al-toast" onPointerEnter={ () => setHold( true ) } onPointerLeave={ () => setHold( false ) } onFocus={ () => setHold( true ) } onBlur={ () => setHold( false ) }>
			<Icon name={ item.kind === 'error' ? 'error' : item.kind === 'info' ? 'info' : 'ok' } className={ `al-tone--${ item.kind === 'error' ? 'critical' : item.kind }` } />
			<div className="al-toast__text">
				<p>{ item.title }</p>
				{ item.detail && <p className="al-dim">{ item.detail }</p> }
			</div>
			{ item.action && (
				<Button size="sm" onClick={ () => {
					dismiss( item.id );
					item.action.run();
				} }>{ item.action.label }</Button>
			) }
			<Button variant="quiet" size="sm" icon="close" aria-label={ __( 'Dismiss', 'alastor' ) } onClick={ () => dismiss( item.id ) } />
		</div>
	);
}

export function ToastHost() {
	const list = useSyncExternalStore( ( fn ) => {
		subs.add( fn );
		return () => subs.delete( fn );
	}, () => toasts );
	const box = useRef( null );
	useFlip( box );
	return (
		<Portal>
			<div ref={ box } className="al-toasts" role="log" aria-live="polite" aria-label={ __( 'Messages', 'alastor' ) }>{ list.map( ( t ) => <ToastItem key={ t.id } item={ t } /> ) }</div>
		</Portal>
	);
}

/* ---------- Dialog and drawer ---------- */

function Modal( { kind, open, onClose, title, description, footer, children, size = 'md', locked, role = 'dialog', onSubmit } ) {
	const id = useId();
	const ref = useModal( open, onClose, { locked } );
	useGrow( ref, open && kind === 'dialog' );
	if ( ! open ) {
		return null;
	}
	const inner = (
		<>
			<header className="al-modal__head">
				<div>
					<h2 id={ `${ id }t` } tabIndex={ -1 } data-al-heading>{ title }</h2>
					{ description && <div id={ `${ id }d` } className="al-dim">{ description }</div> }
				</div>
				<Button variant="quiet" icon="close" aria-label={ closeLabel() } onClick={ onClose } disabled={ locked } />
			</header>
			<div className="al-modal__body"><Level.Provider value={ 3 }>{ children }</Level.Provider></div>
			{ footer && <footer className="al-modal__foot">{ footer }</footer> }
		</>
	);
	return (
		<Scrim kind={ kind } onPress={ () => ! locked && onClose?.() }>
			<div ref={ ref } className={ cx( `al-${ kind }`, `al-${ kind }--${ size }` ) } role={ role } aria-modal="true" aria-labelledby={ `${ id }t` } aria-describedby={ description ? `${ id }d` : undefined } tabIndex={ -1 }>
				{ onSubmit ? <form className="al-modal__form" onSubmit={ onSubmit } noValidate>{ inner }</form> : inner }
			</div>
		</Scrim>
	);
}

/** The browser must not send the form itself: that would load the page again. */
const submitted = ( onSubmit ) => onSubmit && ( ( e ) => {
	e.preventDefault();
	e.stopPropagation();
	onSubmit( e );
} );

/** size: sm 420, md 560, lg 820, xl 980. Give `onSubmit` to make it a form that Enter submits. */
export const Dialog = ( { onSubmit, ...props } ) => <Modal kind="dialog" { ...props } onSubmit={ submitted( onSubmit ) } />;

/** A side panel for detail next to a list. size: md 480, lg 720. `onSubmit` as for Dialog. */
export const Drawer = ( { onSubmit, ...props } ) => <Modal kind="drawer" { ...props } onSubmit={ submitted( onSubmit ) } />;

/* ---------- Confirmed actions ---------- */

function Change( { change } ) {
	if ( typeof change === 'string' ) {
		return <li>{ change }</li>;
	}
	const { label, text, path, from, to, detail, code } = change || {};
	return (
		<li>
			{ ( label || text ) && <span>{ label || text }</span> }
			{ path && <Path value={ path } /> }
			{ ( from !== undefined || to !== undefined ) && (
				<span className="al-change">
					<span className="al-mono al-dim">{ from === undefined || from === null || from === '' ? __( 'nothing', 'alastor' ) : String( from ) }</span>
					<Icon name="arrow-right" size={ 12 } label={ __( 'becomes', 'alastor' ) } />
					<span className="al-mono">{ to === undefined || to === null || to === '' ? __( 'nothing', 'alastor' ) : String( to ) }</span>
				</span>
			) }
			{ detail && <span className="al-dim">{ detail }</span> }
			{ code && <Code block wrap maxHeight={ 240 } label={ __( 'Text of the rule', 'alastor' ) }>{ code }</Code> }
		</li>
	);
}

/** The server's preview: summary, changes, warnings, and whether it can be undone. `nothing` when there is nothing to do. */
export function Preview( { preview, undoText } ) {
	const changes = preview?.changes || [];
	const [ all, setAll ] = useState( false );
	const shown = all ? changes : changes.slice( 0, 8 );
	return (
		<div className="al-stack">
			{ preview?.summary && ( preview.nothing ? <Notice tone="ok">{ preview.summary }</Notice> : <p>{ preview.summary }</p> ) }
			{ changes.length > 0 && (
				<div className="al-preview">
					<h3>{ __( 'What changes', 'alastor' ) }</h3>
					<ul>{ shown.map( ( c, i ) => <Change key={ i } change={ c } /> ) }</ul>
					{ changes.length > shown.length && (
						/* translators: %d: number of further changes */
						<Button variant="link" onClick={ () => setAll( true ) }>{ sprintf( __( 'Show %d more', 'alastor' ), changes.length - shown.length ) }</Button>
					) }
				</div>
			) }
			{ ( preview?.warnings || [] ).map( ( w, i ) => <Notice key={ i } tone="warning">{ typeof w === 'string' ? w : w.text }</Notice> ) }
			{ preview && ! preview.nothing && preview.reversible !== undefined && (
				<p className="al-undo">
					<Icon name={ preview.reversible ? 'undo' : 'warning' } className={ preview.reversible ? 'al-dim' : 'al-tone--high' } />
					{ preview.undo || undoText || ( preview.reversible ? __( 'You can undo this later.', 'alastor' ) : __( 'This cannot be undone.', 'alastor' ) ) }
				</p>
			) }
		</div>
	);
}

/**
 * Asks the server what would change, shows it, and runs only after the owner agrees.
 *
 * With `path`, it talks to a `$r->confirmed()` route. With `preview` and `run` functions it does the same
 * for anything else. Renders its own button unless `open` and `onClose` are given. `wide` when the preview
 * will hold a comparison of lines, so that the dialog has its size from the start.
 *
 * `about`: name of the row the button belongs to, only for screen readers ("Remove: Anna's phone").
 * `dialogSize`: size of the dialog, as for Dialog; it wins over `wide`. `undoText`: replaces "This cannot be undone."
 */
export function ConfirmAction( { path, args, preview: previewFn, run: runFn, open: openProp, onClose, title, label, confirmLabel, icon, variant = 'default', size, danger, disabled, reason, requireText, done, onDone, onError, about, dialogSize, undoText, wide, children } ) {
	const [ openState, setOpen ] = useState( false );
	const controlled = openProp !== undefined;
	const open = controlled ? openProp : openState;
	const [ state, setState ] = useState( {} );
	const [ why, setWhy ] = useState( '' );
	const [ typed, setTyped ] = useState( '' );
	const alive = useAlive();
	const turn = useRef( 0 );

	const load = async () => {
		const mine = ++turn.current;
		setState( { loading: true } );
		try {
			const out = previewFn ? await previewFn() : await api.preview( path, args );
			const next = previewFn && ! out?.preview ? { preview: out } : out;
			if ( alive.current && mine === turn.current ) {
				setState( { preview: next?.preview || {}, token: next?.token } );
			}
		} catch ( e ) {
			if ( alive.current && mine === turn.current ) {
				setState( { loadError: toError( e ) } );
			}
		}
	};
	useEffect( () => {
		if ( open ) {
			setWhy( '' );
			setTyped( '' );
			load();
		} else {
			turn.current++;
		}
	}, [ open ] ); // eslint-disable-line react-hooks/exhaustive-deps

	const close = () => {
		setOpen( false );
		onClose?.();
	};
	const idle = !! state.preview?.nothing; // Nothing to run. The answer can name a better next step.
	const ready = state.preview && ! idle && ! state.busy && ( ! reason || why.trim() ) && ( ! requireText || typed.trim() === requireText );
	const submit = async () => {
		if ( ! ready ) {
			return;
		}
		setState( ( s ) => ( { ...s, busy: true, error: null } ) );
		try {
			const body = reason ? { ...args, reason: why.trim() } : { ...args };
			let token = state.token;
			if ( ! runFn && reason ) {
				// A token fits only the exact arguments it was made for, so ask again with the reason in them.
				const again = await api.preview( path, body );
				if ( JSON.stringify( again.preview ) !== JSON.stringify( state.preview ) ) {
					setState( { preview: again.preview, token: again.token, moved: true } );
					return;
				}
				token = again.token;
			}
			const out = runFn ? await runFn( { token, reason: why.trim() } ) : await api.confirm( path, body, token );
			if ( out && out.ok === false ) {
				throw toError( { code: 'alastor_failed', message: out.message, data: { status: 500 } } );
			}
			toast.ok( ( typeof done === 'function' ? done( out ) : done ) || out?.message || __( 'Done', 'alastor' ) );
			close();
			onDone?.( out );
		} catch ( e ) {
			const error = toError( e );
			if ( alive.current ) {
				// A token works once, so a second try needs a new preview.
				setState( ( s ) => ( { ...s, busy: false, error, spent: ! runFn } ) );
			}
			onError?.( error );
		}
	};

	return (
		<>
			{ ! controlled && <Button variant={ variant } size={ size } icon={ icon } disabled={ disabled } label={ about ? named( label, about ) : undefined } aria-haspopup="dialog" onClick={ () => setOpen( true ) }>{ label }</Button> }
			<Dialog
				open={ !! open }
				onClose={ close }
				onSubmit={ submit }
				locked={ state.busy }
				size={ dialogSize || ( wide ? 'xl' : 'md' ) }
				role={ danger ? 'alertdialog' : 'dialog' }
				title={ title || label }
				footer={
					<>
						<Button onClick={ close } disabled={ state.busy }>{ idle ? __( 'Close', 'alastor' ) : __( 'Cancel', 'alastor' ) }</Button>
						{ idle ? ( state.preview.next && <Button variant="primary" href={ state.preview.next.link }>{ state.preview.next.label }</Button> ) : state.spent && state.error ? (
							<Button variant="primary" icon="refresh" onClick={ load }>{ __( 'Check again', 'alastor' ) }</Button>
						) : (
							<Button type="submit" variant={ danger ? 'danger' : 'primary' } busy={ state.busy } disabled={ ! ready && ! state.busy }>{ confirmLabel || label || __( 'Confirm', 'alastor' ) }</Button>
						) }
					</>
				}
			>
				<div className="al-stack" aria-busy={ state.loading || undefined }>
					{ state.loading && <><span className="al-sr" role="status">{ __( 'Checking what this would change', 'alastor' ) }</span><Skeleton lines={ wide ? 16 : 4 } /></> }
					{ state.loadError && <ErrorState error={ state.loadError } onRetry={ load } compact /> }
					{ state.preview && (
						<div className="al-stack al-appear">
							{ state.moved && <Notice tone="warning" live>{ __( 'Something changed since you opened this. Read it again before you continue.', 'alastor' ) }</Notice> }
							<Preview preview={ state.preview } undoText={ undoText } />
							{ children }
							{ reason && (
								<Field label={ typeof reason === 'string' ? reason : __( 'Reason', 'alastor' ) } required help={ __( 'Kept in the activity log.', 'alastor' ) }>
									<Textarea rows={ 2 } value={ why } onChange={ setWhy } maxLength={ 500 } />
								</Field>
							) }
							{ requireText && (
								/* translators: %s: text to type */
								<Field label={ sprintf( __( 'Type %s to continue', 'alastor' ), requireText ) }>
									<Input value={ typed } onChange={ setTyped } autoComplete="off" spellCheck={ false } mono />
								</Field>
							) }
						</div>
					) }
					{ state.error && <ErrorState error={ state.error } compact /> }
				</div>
			</Dialog>
		</>
	);
}

/** A plain yes/no question for things that need no server preview, such as leaving unsaved changes. */
export function Ask( { open, title, children, confirmLabel, cancelLabel, danger, onConfirm, onClose } ) {
	return (
		<Dialog open={ open } onClose={ onClose } size="sm" role="alertdialog" title={ title } onSubmit={ onConfirm } footer={
			<>
				<Button onClick={ onClose }>{ cancelLabel || __( 'Cancel', 'alastor' ) }</Button>
				<Button type="submit" variant={ danger ? 'danger' : 'primary' }>{ confirmLabel }</Button>
			</>
		}>{ children }</Dialog>
	);
}

/* ---------- Menu ---------- */

/** items: { label, icon, onSelect, href, danger, disabled, detail } or '-' for a divider. */
export function Menu( { items, label, trigger, icon = 'more', align = 'end', size = 'sm', variant = 'quiet' } ) {
	const pop = useAnchor();
	const box = useRef( null );
	const list = items.filter( Boolean );
	useEffect( () => {
		if ( pop.open ) {
			// The layer is placed after paint, so wait for it before moving focus.
			const t = requestAnimationFrame( () => box.current?.querySelector( '[data-item]:not(:disabled)' )?.focus( { preventScroll: true } ) );
			return () => cancelAnimationFrame( t );
		}
		return undefined;
	}, [ pop.open ] );
	return (
		<>
			<Button { ...pop.trigger } variant={ variant } size={ size } icon={ trigger ? undefined : icon } iconEnd={ trigger ? 'chevron-down' : undefined } label={ trigger ? undefined : label || __( 'More actions', 'alastor' ) }>{ trigger }</Button>
			{ pop.open && (
				<Popover anchor={ pop.anchor } onClose={ pop.close } align={ align } role="menu" label={ label || trigger || __( 'More actions', 'alastor' ) } className="al-menu">
					<div ref={ box } role="presentation" onKeyDown={ ( e ) => ( e.key === 'Tab' ? pop.close( true ) : rove( e, box.current ) ) }>
						{ list.map( ( item, i ) =>
							item === '-' ? <hr key={ i } /> : (
								<Button key={ i } variant="menu" role="menuitem" data-item tabIndex={ -1 } icon={ item.icon } href={ item.href } disabled={ item.disabled } className={ item.danger ? 'is-danger' : '' } onClick={ () => {
									pop.close( true );
									item.onSelect?.();
								} }>
									{ item.label }
									{ item.detail && <span className="al-menu__detail">{ item.detail }</span> }
								</Button>
							)
						) }
					</div>
				</Popover>
			) }
		</>
	);
}
