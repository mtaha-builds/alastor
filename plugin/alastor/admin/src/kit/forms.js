/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { createContext, forwardRef, useContext, useEffect, useId, useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Button, Icon, cx } from './primitives';

const FieldContext = createContext( null );
const useField = ( props ) => {
	const f = useContext( FieldContext );
	return f ? { id: props.id || f.id, 'aria-describedby': f.describedBy, 'aria-invalid': f.invalid || undefined, required: f.required || undefined } : { id: props.id };
};

/** Label, help and error around one control. Pass `group` when it holds several (radios, checkboxes). */
export function Field( { label, help, error, required, optional, children, group, hideLabel, aside } ) {
	const id = useId();
	const describedBy = [ help && `${ id }h`, error && `${ id }e` ].filter( Boolean ).join( ' ' ) || undefined;
	const Tag = group ? 'fieldset' : 'div';
	const Label = group ? 'legend' : 'label';
	return (
		<Tag className={ cx( 'al-field', error && 'is-invalid' ) } aria-describedby={ group ? describedBy : undefined }>
			{ label && (
				<Label className={ cx( 'al-field__label', hideLabel && 'al-sr' ) } htmlFor={ group ? undefined : id }>
					{ label }
					{ optional && <span className="al-dim"> { __( '(optional)', 'alastor' ) }</span> }
					{ required && <span className="al-sr"> { __( '(required)', 'alastor' ) }</span> }
				</Label>
			) }
			{ aside && <div className="al-field__aside">{ aside }</div> }
			<FieldContext.Provider value={ group ? null : { id, describedBy, invalid: !! error, required } }>{ children }</FieldContext.Provider>
			{ help && <p className="al-field__help" id={ `${ id }h` }>{ help }</p> }
			{ error && <p className="al-field__error" id={ `${ id }e` }><Icon name="warning" size={ 14 } />{ error }</p> }
		</Tag>
	);
}

/** onChange receives the value, then the event. */
export const Input = forwardRef( function Input( { value, onChange, mono, unit, width, className, type = 'text', ...rest }, ref ) {
	const field = useField( rest );
	const [ shown, setShown ] = useState( false );
	const input = (
		<input ref={ ref } { ...rest } { ...field } type={ type === 'password' && shown ? 'text' : type } className={ cx( 'al-input', mono && 'al-input--mono', className ) } style={ width && ! unit ? { width } : undefined } value={ value ?? '' } onChange={ ( e ) => onChange?.( e.target.value, e ) } />
	);
	if ( type === 'password' ) {
		return <span className="al-input-wrap" style={ { width } }>{ input }<Button variant="quiet" size="sm" icon={ shown ? 'eye-off' : 'eye' } label={ shown ? __( 'Hide', 'alastor' ) : __( 'Show', 'alastor' ) } onClick={ () => setShown( ! shown ) } /></span>;
	}
	return unit ? <span className="al-input-wrap al-input-wrap--unit" style={ { width: width || 160 } }>{ input }<span className="al-input__unit">{ unit }</span></span> : input;
} );

export const Textarea = forwardRef( function Textarea( { value, onChange, mono, rows = 4, className, ...rest }, ref ) {
	const field = useField( rest );
	return <textarea ref={ ref } rows={ rows } { ...rest } { ...field } className={ cx( 'al-input al-textarea', mono && 'al-input--mono', className ) } value={ value ?? '' } onChange={ ( e ) => onChange?.( e.target.value, e ) } />;
} );

/** options: [ { value, label, disabled } ], or [ { label, options } ] for groups. Values keep their type. */
export const Select = forwardRef( function Select( { value, onChange, options = [], placeholder, width, label, size, className, ...rest }, ref ) {
	const field = useField( rest );
	const flat = options.flatMap( ( o ) => o.options || [ o ] );
	const option = ( o ) => <option key={ String( o.value ) } value={ String( o.value ) } disabled={ o.disabled }>{ o.label }</option>;
	return (
		<span className={ cx( 'al-select', size === 'sm' && 'al-select--sm' ) } style={ width ? { width } : undefined }>
			<select ref={ ref } { ...rest } { ...field } aria-label={ label } className={ cx( 'al-input', className ) } value={ value === undefined || value === null ? '' : String( value ) } onChange={ ( e ) => {
				const hit = flat.find( ( o ) => String( o.value ) === e.target.value );
				onChange?.( hit ? hit.value : '', e );
			} }>
				{ placeholder && <option value="">{ placeholder }</option> }
				{ options.map( ( o ) => ( o.options ? <optgroup key={ o.label } label={ o.label }>{ o.options.map( option ) }</optgroup> : option( o ) ) ) }
			</select>
			<Icon name="chevron-down" size={ 14 } />
		</span>
	);
} );

/** Takes effect at once, or after Save inside a SettingsForm. The label is part of the control. */
export function Switch( { checked, onChange, label, help, disabled, busy, hideLabel } ) {
	const id = useId();
	return (
		<div className={ cx( 'al-switch', disabled && 'is-disabled' ) }>
			<button type="button" role="switch" id={ id } aria-checked={ !! checked } aria-describedby={ help ? `${ id }h` : undefined } aria-labelledby={ `${ id }l` } aria-busy={ busy || undefined } disabled={ disabled } onClick={ () => ! busy && onChange?.( ! checked ) } className="al-switch__track"><span /></button>
			<label htmlFor={ id } id={ `${ id }l` } className={ cx( 'al-switch__label', hideLabel && 'al-sr' ) }>{ label }</label>
			{ help && <p id={ `${ id }h` } className="al-field__help">{ help }</p> }
		</div>
	);
}

export function Checkbox( { checked, indeterminate, onChange, label, help, disabled, hideLabel, ...rest } ) {
	const id = useId();
	const ref = useRef( null );
	useEffect( () => {
		ref.current.indeterminate = !! indeterminate && ! checked;
	}, [ indeterminate, checked ] );
	return (
		<div className={ cx( 'al-check', disabled && 'is-disabled' ) }>
			<input ref={ ref } type="checkbox" id={ id } checked={ !! checked } disabled={ disabled } aria-describedby={ help ? `${ id }h` : undefined } onChange={ ( e ) => onChange?.( e.target.checked, e ) } { ...rest } />
			<label htmlFor={ id } className={ hideLabel ? 'al-sr' : undefined }>{ label }</label>
			{ help && <p id={ `${ id }h` } className="al-field__help">{ help }</p> }
		</div>
	);
}

/** One choice from a few, each with a line of explanation. Put it in a <Field group>. */
export function Radios( { value, onChange, options, name, disabled } ) {
	const auto = useId();
	return (
		<div className="al-radios">
			{ options.map( ( o ) => (
				<label key={ String( o.value ) } className={ cx( 'al-radio', value === o.value && 'is-checked', ( disabled || o.disabled ) && 'is-disabled' ) }>
					<input type="radio" name={ name || auto } checked={ value === o.value } disabled={ disabled || o.disabled } onChange={ () => onChange?.( o.value ) } />
					<span><span className="al-radio__label">{ o.label }</span>{ o.help && <span className="al-field__help">{ o.help }</span> }</span>
				</label>
			) ) }
		</div>
	);
}

/** A list of short texts (paths, IPs, addresses). `validate( text )` returns a message or nothing. */
export function ListInput( { value = [], onChange, placeholder, validate, mono = true, addLabel, max = 500, ...rest } ) {
	const field = useField( rest );
	const [ text, setText ] = useState( '' );
	const [ error, setError ] = useState( '' );
	const input = useRef( null );
	const add = () => {
		const parts = text.split( /[\n,]+/ ).map( ( s ) => s.trim() ).filter( Boolean );
		if ( ! parts.length ) {
			return;
		}
		const bad = parts.map( ( p ) => validate?.( p ) ).find( Boolean );
		if ( bad ) {
			setError( bad );
			return;
		}
		const next = [ ...new Set( [ ...value, ...parts ] ) ];
		if ( next.length > max ) {
			/* translators: %d: maximum number of entries */
			setError( sprintf( __( 'This list holds at most %d entries.', 'alastor' ), max ) );
			return;
		}
		onChange( next );
		setText( '' );
		setError( '' );
	};
	return (
		<div className="al-list-input">
			<div className="al-list-input__add">
				<Input ref={ input } { ...field } mono={ mono } value={ text } placeholder={ placeholder } aria-invalid={ !! error || undefined } onChange={ ( v ) => {
					setText( v );
					setError( '' );
				} } onKeyDown={ ( e ) => {
					if ( e.key === 'Enter' ) {
						e.preventDefault();
						add();
					}
				} } />
				<Button icon="plus" onClick={ add } disabled={ ! text.trim() }>{ addLabel || __( 'Add', 'alastor' ) }</Button>
			</div>
			{ error && <p className="al-field__error" role="alert"><Icon name="warning" size={ 14 } />{ error }</p> }
			{ value.length > 0 && (
				<ul className={ mono ? 'al-mono' : undefined }>
					{ value.map( ( v ) => (
						<li key={ v }>
							<span>{ v }</span>
							<Button variant="quiet" size="sm" icon="close" aria-label={ sprintf( /* translators: %s: list entry */ __( 'Remove %s', 'alastor' ), v ) } onClick={ () => {
								onChange( value.filter( ( x ) => x !== v ) );
								input.current?.focus();
							} } />
						</li>
					) ) }
				</ul>
			) }
		</div>
	);
}
