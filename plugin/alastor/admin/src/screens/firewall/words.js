/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { __, sprintf } from '@wordpress/i18n';
import { Status } from '../../kit';

export const CATEGORIES = () => ( {
	sqli: __( 'SQL injection', 'alastor' ),
	xss: __( 'Script injection', 'alastor' ),
	traversal: __( 'Reading files', 'alastor' ),
	object: __( 'PHP objects', 'alastor' ),
	command: __( 'Running commands', 'alastor' ),
	upload: __( 'Uploads', 'alastor' ),
	exploit: __( 'Known attacks', 'alastor' ),
	method: __( 'Request method', 'alastor' ),
	bot: __( 'Bots and tools', 'alastor' ),
	patch: __( 'Virtual patch', 'alastor' ),
	custom: __( 'Own rule', 'alastor' ),
	address: __( 'Lists and bans', 'alastor' ),
	rate: __( 'Request limit', 'alastor' ),
	size: __( 'Large requests', 'alastor' ),
	decoy: __( 'Decoy address', 'alastor' ),
	probe: __( 'Search for weak spots', 'alastor' ),
	access: __( 'XML-RPC', 'alastor' ),
} );

export const ACTIONS = () => ( {
	blocked: __( 'Blocked', 'alastor' ),
	monitored: __( 'Would be blocked', 'alastor' ),
	noted: __( 'Noted only', 'alastor' ),
	allowed: __( 'Allowed', 'alastor' ),
} );

export const Action = ( { value } ) => <Status plain value={ { blocked: 'blocked', monitored: 'monitor', noted: 'unknown', allowed: 'allowed' }[ value ] || 'unknown' }>{ ACTIONS()[ value ] || value }</Status>;

export const place = ( where, field ) => {
	const names = {
		path: __( 'Address of the page', 'alastor' ), query: __( 'Address parameter', 'alastor' ), body: __( 'Form or JSON field', 'alastor' ), cookie: __( 'Cookie', 'alastor' ),
		header: __( 'Header', 'alastor' ), method: __( 'Request method', 'alastor' ), file: __( 'Uploaded file', 'alastor' ), file_name: __( 'Name of an uploaded file', 'alastor' ), file_content: __( 'Uploaded file', 'alastor' ), ip: __( 'IP address', 'alastor' ), request: __( 'Request', 'alastor' ),
	};
	const name = names[ where ] || where;
	return field ? sprintf( /* translators: 1: kind of place, 2: field name. */ __( '%1$s "%2$s"', 'alastor' ), name, field ) : name;
};

export const DAYS = () => [
	{ value: '1', label: __( '1 day', 'alastor' ) },
	{ value: '30', label: __( '30 days', 'alastor' ) },
	{ value: '90', label: __( '90 days', 'alastor' ) },
	{ value: '365', label: __( '1 year', 'alastor' ) },
	{ value: '0', label: __( 'No end', 'alastor' ) },
];
