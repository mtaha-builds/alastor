/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { useEffect, useMemo, useRef, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { api, toError } from './api';
import { invalidate, useApi } from './hooks';
import { go, useRoute, useUnsaved } from './router';
import { Button } from './primitives';
import { Checkbox, Field, Input, ListInput, Radios, Select, Switch, Textarea } from './forms';
import { ErrorState, Load, Notice, Skeleton } from './feedback';
import { Ask, toast } from './overlays';
import { Section } from './display';
import { Fold, Folds, Waiting } from './patterns';

const same = ( a, b ) => JSON.stringify( a ) === JSON.stringify( b );
const valuesOf = ( data ) => data?.values || data || {};
const isSet = ( v ) => v === true || ( v && typeof v === 'object' && !! v.set );

function Secret( { value, stored, onChange } ) {
	const [ editing, setEditing ] = useState( false );
	useEffect( () => {
		if ( value === undefined ) {
			setEditing( false );
		}
	}, [ value ] );
	if ( stored && ! editing ) {
		return (
			<div className="al-row">
				<span className="al-dim">{ value === '' ? __( 'Will be removed when you save', 'alastor' ) : __( 'Saved and encrypted', 'alastor' ) }</span>
				<Button size="sm" onClick={ () => setEditing( true ) }>{ __( 'Replace', 'alastor' ) }</Button>
				{ value === '' ? <Button size="sm" variant="quiet" onClick={ () => onChange( undefined ) }>{ __( 'Keep', 'alastor' ) }</Button> : <Button size="sm" variant="quiet" onClick={ () => onChange( '' ) }>{ __( 'Remove', 'alastor' ) }</Button> }
			</div>
		);
	}
	return (
		<div className="al-row al-row--fill">
			<Input type="password" autoComplete="new-password" value={ value || '' } onChange={ ( v ) => onChange( v || undefined ) } data-autofocus={ editing || undefined } />
			{ stored && <Button size="sm" variant="quiet" onClick={ () => {
				setEditing( false );
				onChange( undefined );
			} }>{ __( 'Keep the saved one', 'alastor' ) }</Button> }
		</div>
	);
}

function Control( { field: f, value, stored, onChange, values } ) {
	const disabled = typeof f.disabled === 'function' ? f.disabled( values ) : f.disabled;
	switch ( f.type ) {
		case 'number':
			return <Input type="number" inputMode="numeric" min={ f.min } max={ f.max } step={ f.step } unit={ f.unit } width={ f.width || 140 } value={ value } disabled={ disabled } onChange={ ( v ) => onChange( v === '' ? '' : Number( v ) ) } />;
		case 'select':
			return <Select options={ f.options } value={ value } disabled={ disabled } width={ f.width || 280 } onChange={ onChange } />;
		case 'textarea':
			return <Textarea rows={ f.rows || 4 } mono={ f.mono } value={ value } disabled={ disabled } placeholder={ f.placeholder } onChange={ onChange } />;
		case 'list':
			return <ListInput value={ value || [] } mono={ f.mono !== false } placeholder={ f.placeholder } validate={ f.validate } max={ f.max } onChange={ onChange } />;
		case 'secret':
			return <Secret value={ value } stored={ stored } onChange={ onChange } />;
		case 'time':
			return <Input type="time" width={ 140 } value={ value } disabled={ disabled } onChange={ onChange } />;
		default:
			return <Input type={ f.type === 'email' || f.type === 'url' ? f.type : 'text' } mono={ f.mono } width={ f.width } value={ value } disabled={ disabled } placeholder={ f.placeholder } onChange={ onChange } />;
	}
}

/**
 * A module's settings section, loaded from and saved to /settings/{module}.
 *
 * fields: [ { id, type, label, help, options, min, max, unit, group, when( values ), warning( values ), validate } ].
 * groupHelp is one sentence about the group. groupNow( values ), on its first field, says in one sentence how the
 * group is set now: with three groups or more, all with such a sentence, each group folds. An address that ends
 * in ?field=<id> opens the page at that setting, or at the first one of its group while that setting is hidden.
 * Types: switch, select, radio, checks, number, text, email, url, textarea, list, time, secret, custom.
 */
export function SettingsForm( { module, fields, path, onSaved, children } ) {
	const url = path || `/settings/${ module }`;
	const state = useApi( url );
	const [ draft, setDraft ] = useState( {} );
	const [ errors, setErrors ] = useState( {} );
	const [ failed, setFailed ] = useState( null );
	const [ busy, setBusy ] = useState( false );
	const [ leave, setLeave ] = useState( null );
	const [ tries, setTries ] = useState( 0 );
	const box = useRef( null );
	const wanted = useRoute().query.field;
	const saved = valuesOf( state.data );
	const secrets = useMemo( () => new Set( fields.filter( ( f ) => f.type === 'secret' ).map( ( f ) => f.id ) ), [ fields ] );
	const values = { ...saved, ...draft };
	const changed = Object.keys( draft ).filter( ( k ) => draft[ k ] !== undefined && ( secrets.has( k ) ? draft[ k ] !== '' || isSet( saved[ k ] ) : ! same( draft[ k ], saved[ k ] ) ) );
	const dirty = changed.length > 0;
	useUnsaved( dirty, ( proceed ) => setLeave( () => proceed ) );

	// The search opens the page at one setting. Later than the page itself, which first moves focus to its title.
	const loaded = state.data !== undefined;
	const target = fields.find( ( f ) => f.id === wanted );
	useEffect( () => {
		if ( ! target || ! loaded ) {
			return undefined;
		}
		const t = setTimeout( () => {
			const rows = [ ...( box.current?.querySelectorAll( '[data-setting]' ) || [] ) ];
			const near = fields.filter( ( f ) => ( f.group || '' ) === ( target.group || '' ) ).map( ( f ) => f.id );
			const row = rows.find( ( el ) => el.dataset.setting === wanted ) || rows.find( ( el ) => near.includes( el.dataset.setting ) );
			row?.scrollIntoView( { block: 'center' } );
			row?.querySelector( 'input, select, textarea, button' )?.focus( { preventScroll: true } );
			go( { field: '' }, { replace: true } ); // Done, so the same setting can be looked up again.
		}, 80 );
		return () => clearTimeout( t );
	}, [ wanted, loaded ] ); // eslint-disable-line react-hooks/exhaustive-deps

	const set = ( id, v ) => {
		setDraft( ( d ) => ( { ...d, [ id ]: v } ) );
		setErrors( ( e ) => ( { ...e, [ id ]: undefined } ) );
	};
	const save = async ( e ) => {
		e?.preventDefault();
		const form = e?.currentTarget; // React clears it after the first await.
		if ( ! dirty || busy ) {
			return;
		}
		const bad = {};
		fields.forEach( ( f ) => {
			if ( f.type !== 'list' && f.validate && ( ! f.when || f.when( values ) ) ) {
				const m = f.validate( values[ f.id ], values );
				if ( m ) {
					bad[ f.id ] = m;
				}
			}
		} );
		setErrors( bad );
		setTries( tries + 1 );
		if ( Object.keys( bad ).length ) {
			focusFirst( form );
			return;
		}
		setBusy( true );
		setFailed( null );
		try {
			const out = await api.put( url, Object.fromEntries( changed.map( ( k ) => [ k, draft[ k ] ] ) ) );
			state.setData( out );
			setDraft( {} );
			invalidate( url );
			toast.ok( __( 'Settings saved', 'alastor' ) );
			onSaved?.( valuesOf( out ) );
		} catch ( raw ) {
			const err = toError( raw );
			setErrors( err.fields );
			setTries( tries + 2 );
			setFailed( err );
			focusFirst( form );
		} finally {
			setBusy( false );
		}
	};
	const focusFirst = ( form ) => requestAnimationFrame( () => form?.querySelector?.( '.is-invalid input, .is-invalid select, .is-invalid textarea' )?.focus() );

	// Counted over all fields, so that a switch that hides a group does not turn the whole form around.
	const names = [ ...new Set( fields.map( ( f ) => f.group || '' ) ) ];
	const folds = names.length > 2 && names.every( ( n ) => n && fields.some( ( f ) => f.group === n && f.groupNow ) );
	const groups = [];
	fields.forEach( ( f ) => {
		if ( f.when && ! f.when( values ) ) {
			return;
		}
		const g = f.group || '';
		let hit = groups.find( ( x ) => x.title === g );
		if ( ! hit ) {
			groups.push( ( hit = { title: g, fields: [] } ) );
		}
		hit.description = hit.description || f.groupHelp;
		hit.now = hit.now || f.groupNow;
		hit.fields.push( f );
	} );

	const render = ( f ) => {
		const v = values[ f.id ];
		const warning = f.warning?.( values );
		let body;
		if ( f.type === 'custom' ) {
			body = f.render( { value: v, onChange: ( x ) => set( f.id, x ), set, values, error: errors[ f.id ] } );
		} else if ( f.type === 'switch' ) {
			body = <><Switch label={ f.label } help={ f.help } checked={ !! v } disabled={ typeof f.disabled === 'function' ? f.disabled( values ) : f.disabled } onChange={ ( x ) => set( f.id, x ) } />{ errors[ f.id ] && <p className="al-field__error" role="alert">{ errors[ f.id ] }</p> }</>;
		} else if ( f.type === 'radio' || f.type === 'checks' ) {
			body = (
				<Field group label={ f.label } help={ f.help } error={ errors[ f.id ] }>
					{ f.type === 'radio' ? <Radios options={ f.options } value={ v } onChange={ ( x ) => set( f.id, x ) } /> : (
						<div className="al-stack al-stack--tight">{ f.options.map( ( o ) => <Checkbox key={ o.value } label={ o.label } help={ o.help } checked={ ( v || [] ).includes( o.value ) } onChange={ ( on ) => set( f.id, f.options.map( ( x ) => x.value ).filter( ( x ) => ( x === o.value ? on : ( v || [] ).includes( x ) ) ) ) } /> ) }</div>
					) }
				</Field>
			);
		} else {
			const secret = f.type === 'secret';
			body = <Field label={ f.label } help={ f.help } error={ errors[ f.id ] } required={ f.required } optional={ f.optional } group={ secret && isSet( saved[ f.id ] ) }><Control field={ f } value={ secret ? draft[ f.id ] : v } stored={ secret && isSet( saved[ f.id ] ) } values={ values } onChange={ ( x ) => set( f.id, x ) } /></Field>;
		}
		return <div key={ f.id } className="al-setting" data-setting={ f.id }>{ body }{ warning && <Notice tone="warning">{ warning }</Notice> }</div>;
	};

	const body = ( g ) => <div className="al-settings__fields">{ g.fields.map( render ) }</div>;
	const part = ( g, i ) => {
		const wrong = g.fields.some( ( f ) => errors[ f.id ] );
		const edited = g.fields.some( ( f ) => changed.includes( f.id ) );
		const open = wrong ? `wrong${ tries }` : target && ( target.group || '' ) === g.title ? `field${ wanted }` : edited && 'edited';
		return <Fold key={ g.title } level={ 2 } title={ g.title } about={ g.description } start={ i === 0 && ! target } force={ open }
			now={ wrong ? __( 'Something here needs a correction', 'alastor' ) : edited ? __( 'Changed, not saved yet', 'alastor' ) : g.now( values ) } tone={ wrong ? 'critical' : edited ? 'medium' : undefined }>{ body( g ) }</Fold>;
	};
	return (
		<Load state={ state } skeleton={ folds ? <Waiting rows={ groups.length } /> : <div className="al-stack al-stack--loose">{ fields.slice( 0, 6 ).map( ( f ) => <div key={ f.id } className="al-stack al-stack--tight"><Skeleton width={ 160 } /><Skeleton width={ 280 } height={ 34 } /></div> ) }</div> }>
			{ () => (
				<form className="al-settings" onSubmit={ save } noValidate ref={ box }>
					{ folds ? <Folds>{ groups.map( part ) }</Folds> : groups.map( ( g ) => <Section key={ g.title } title={ g.title || undefined } description={ g.description }>{ body( g ) }</Section> ) }
					{ children?.( { values, set } ) }
					{ failed && <ErrorState error={ failed } compact /> }
					{ ( dirty || busy ) && (
						<div className="al-savebar" role="region" aria-label={ __( 'Unsaved changes', 'alastor' ) }>
							<span role="status">{ __( 'You have unsaved changes', 'alastor' ) }</span>
							<Button variant="quiet" disabled={ busy } onClick={ () => {
								setDraft( {} );
								setErrors( {} );
								setFailed( null );
							} }>{ __( 'Discard', 'alastor' ) }</Button>
							<Button type="submit" variant="primary" busy={ busy }>{ __( 'Save changes', 'alastor' ) }</Button>
						</div>
					) }
					<Ask open={ !! leave } danger title={ __( 'Leave without saving?', 'alastor' ) } confirmLabel={ __( 'Leave', 'alastor' ) } cancelLabel={ __( 'Stay', 'alastor' ) } onClose={ () => setLeave( null ) } onConfirm={ () => {
						const proceed = leave;
						setLeave( null );
						setDraft( {} );
						proceed();
					} }><p>{ __( 'Your changes on this screen will be lost.', 'alastor' ) }</p></Ask>
				</form>
			) }
		</Load>
	);
}
