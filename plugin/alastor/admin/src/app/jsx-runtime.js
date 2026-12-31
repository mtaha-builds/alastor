/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { createElement, Fragment } from '@wordpress/element';

export { Fragment };

export function jsx( type, props, key ) {
	return createElement( type, key === undefined ? props : { ...props, key } );
}

export function jsxs( type, props, key ) {
	const { children, ...rest } = props;
	return createElement( type, key === undefined ? rest : { ...rest, key }, ...children );
}

export function jsxDEV( type, props, key, isStatic ) {
	return isStatic && Array.isArray( props.children ) ? jsxs( type, props, key ) : jsx( type, props, key );
}
