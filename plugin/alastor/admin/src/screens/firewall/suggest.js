/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, ConfirmAction, Link, Notice, api, fmt, invalidate, toast, useAction } from '../../kit';

const refresh = () => invalidate( '/firewall', '/overview', '/settings/firewall' );

/** After some quiet days: the step from watching to blocking. It waits for a click and can be put away. */
export function Suggest( { days, open, more } ) {
	const hide = useAction( () => api.post( '/firewall/suggestion/hide' ).then( refresh ) );
	return (
		<Notice tone="info" title={ __( 'The firewall could block now', 'alastor' ) } actions={ <>
			<ConfirmAction path="/firewall/mode" args={ { mode: 'block' } } title={ __( 'Switch blocking on?', 'alastor' ) } label={ __( 'Switch blocking on', 'alastor' ) } icon="shield" onDone={ refresh } />
			<Button variant="quiet" busy={ hide.busy } onClick={ () => hide.run().catch( toast.error ) }>{ __( 'Do not suggest this again', 'alastor' ) }</Button>
		</> }>
			{ sprintf( /* translators: %s: number of days */ _n( 'It has watched for %s day, and nobody marked an entry as a normal request.', 'It has watched for %s days, and nobody marked an entry as a normal request.', days, 'alastor' ), fmt.number( days ) ) }{ ' ' }
			{ open > 0
				? sprintf( /* translators: %s: number of entries */ _n( '%s entry has no answer yet. Look at it first.', '%s entries have no answer yet. Look at them first.', open, 'alastor' ), fmt.number( open ) )
				: __( 'Until you switch, attacks are only written down.', 'alastor' ) }{ ' ' }
			{ more && <Link to="/firewall">{ __( 'Show the list', 'alastor' ) }</Link> }
		</Notice>
	);
}
