/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */

import { __, sprintf } from '@wordpress/i18n';
import { useState } from '@wordpress/element';
import { Button, ConfirmAction, Load, Notice, Section, Skeleton, Status, api, fmt, invalidate, useApi, useToast } from '../../kit';

function Trial( { data, onChange } ) {
	const [ busy, setBusy ] = useState( false );
	const toast = useToast();
	const keep = async () => {
		setBusy( true );
		try {
			const out = await api.post( '/firewall/early/keep' );
			toast.ok( out.message );
		} catch ( e ) {
			toast.error( e.message );
			setBusy( false ); // After a success the notice goes away with the new state.
		}
		onChange();
	};
	return (
		<Notice
			tone="info"
			title={ sprintf( /* translators: %s: time of day. */ __( 'Trial run until %s', 'alastor' ), fmt.time( data.until ) ) }
			actions={ <Button size="sm" variant="primary" busy={ busy } onClick={ keep }>{ __( 'Keep it', 'alastor' ) }</Button> }
		>
			{ __( 'Open your site in another window: the first page, a form, the shop, the login. If all is well, keep it. If you do nothing, everything is taken back.', 'alastor' ) }
			{ data.wait > 0 && ' ' + sprintf( /* translators: %s: number of minutes. */ __( 'Your server needs up to %s minutes before the change works everywhere.', 'alastor' ), Math.ceil( data.wait / 60 ) ) }
		</Notice>
	);
}

export function EarlyStart() {
	const state = useApi( '/firewall/early' );
	const refresh = () => invalidate( '/firewall/early', '/overview', '/privacy' );
	return (
		<Section title={ __( 'Start before WordPress', 'alastor' ) } description={ __( 'PHP asks the firewall first, before WordPress and before any program file in the main folder, wp-admin, wp-includes and wp-content. So it also sees files that attackers open directly. Off at the start, because it changes a settings file of your server.', 'alastor' ) }>
			<Load state={ state } skeleton={ <Skeleton lines={ 2 } /> }>{ ( data ) => {
				const on = [ 'trial', 'on', 'broken' ].includes( data.state );
				return (
					<div className="al-stack">
						{ data.state === 'trial' && <Trial data={ data } onChange={ refresh } /> }
						{ data.state === 'broken' && <Notice tone="warning" title={ __( 'It does not start early at the moment. Your site is not affected.', 'alastor' ) }>{ data.fault }</Notice> }
						{ ! on && data.refused && <Notice tone="info" title={ __( 'Not possible on this site', 'alastor' ) }>{ data.refused }</Notice> }
						<div className="al-row">
							<Status value={ data.state === 'on' ? 'on' : data.state === 'off' || data.state === 'leaving' ? 'off' : 'monitor' }>{ { on: __( 'On', 'alastor' ), trial: __( 'On trial', 'alastor' ), broken: __( 'Not working', 'alastor' ) }[ data.state ] || __( 'Off', 'alastor' ) }</Status>
							{ ( on || ! data.refused ) && <ConfirmAction
								path="/firewall/early"
								args={ { on: ! on } }
								label={ on ? __( 'Switch off', 'alastor' ) : __( 'Test and switch on', 'alastor' ) }
								title={ on ? __( 'Switch the start before WordPress off?', 'alastor' ) : __( 'Start the firewall before WordPress?', 'alastor' ) }
								onDone={ refresh }
								onError={ refresh }
							/> }
						</div>
						{ on && data.scope === 'main' && <p>{ __( 'On this server it covers only program files in the main folder. Files in wp-admin and wp-content that are opened directly are not covered.', 'alastor' ) }</p> }
						{ on && <p>{ __( 'Way back by FTP: delete the file alastor-start.php in the main folder. Without it nothing starts early, and the site runs on.', 'alastor' ) }</p> }
					</div>
				);
			} }</Load>
		</Section>
	);
}
