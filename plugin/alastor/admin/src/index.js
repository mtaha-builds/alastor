/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import './styles/index.scss';
import { createRoot } from '@wordpress/element';
import { App } from './app/App';

const mount = document.getElementById( 'alastor-root' );
if ( mount ) {
	createRoot( mount ).render( <App /> );
}
