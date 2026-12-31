/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { Component } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { Button, Code, Copy, Page } from '../kit';

/** One broken screen must not take the rest of the app with it. */
export class ErrorBoundary extends Component {
	state = { error: null };

	static getDerivedStateFromError( error ) {
		return { error };
	}

	componentDidCatch( error, info ) {
		window.console.error( 'ALASTOR', error, info?.componentStack ); // eslint-disable-line no-console
	}

	componentDidUpdate( before ) {
		if ( this.state.error && before.name !== this.props.name ) {
			this.setState( { error: null } );
		}
	}

	render() {
		const { error } = this.state;
		if ( ! error ) {
			return this.props.children;
		}
		const text = `${ this.props.name }\n${ String( error?.stack || error ) }`;
		return (
			<Page title={ __( 'This screen stopped working', 'alastor' ) } narrow intro={ __( 'Protection and running jobs are not affected: they work on the server, not in this page.', 'alastor' ) } actions={ <><Button icon="refresh" variant="primary" onClick={ () => this.setState( { error: null } ) }>{ __( 'Try again', 'alastor' ) }</Button><Copy value={ text } variant="default" size="md">{ __( 'Copy details', 'alastor' ) }</Copy></> }>
				<Code block label={ __( 'Technical details', 'alastor' ) } wrap maxHeight={ 260 }>{ text }</Code>
			</Page>
		);
	}
}
