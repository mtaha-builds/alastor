/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

/**
 * Values PHP prints before the bundle, in window.alastorBoot. Every one is optional.
 */
const boot = window.alastorBoot || {};

export default boot;

/** The node that dialogs, menus and toasts are drawn into. It sits above the WordPress admin bar. */
export function portalNode() {
	let node = document.getElementById( 'alastor-portal' );
	if ( ! node ) {
		node = document.createElement( 'div' );
		node.id = 'alastor-portal';
		node.className = 'al al-portal';
		document.body.appendChild( node );
	}
	return node;
}
