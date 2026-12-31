/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { __, _n, sprintf } from '@wordpress/i18n';
import { Button, Cell, ConfirmAction, DataTable, Empty, Facts, Load, Notice, Page, Search, Section, SettingsForm, Tag, Time, Toolbar, fmt, go, invalidate, useApi, useRoute } from '../../kit';

const refresh = () => invalidate( '/passkeys', '/overview' );

function Keys( { d } ) {
	const { query } = useRoute();
	const usable = d.enabled && ! d.obstacle && ! d.disabled;
	return (
		<div>
			<Toolbar>
				<Search value={ query.search } onChange={ ( search ) => go( { search }, { replace: true } ) } placeholder={ __( 'User or name of the passkey', 'alastor' ) } />
			</Toolbar>
			<DataTable label={ __( 'Passkeys', 'alastor' ) } path="/passkeys" params={ { search: query.search } } syncUrl sort={ { by: 'created_at', dir: 'desc' } }
				filtered={ !! query.search } onClearFilters={ () => go( { search: '' }, { replace: true } ) }
				empty={ <Empty title={ __( 'No passkeys yet', 'alastor' ) } action={ usable ? <Button href={ d.profile }>{ __( 'Open your profile', 'alastor' ) }</Button> : undefined }>{ __( 'Every user adds passkeys on their own profile page, after entering the password again. The button on the login page appears once there is a passkey.', 'alastor' ) }</Empty> }
				columns={ [
					{ id: 'user', label: __( 'User', 'alastor' ), sortable: true, firstDir: 'asc', render: ( r ) => <Cell title={ r.user } detail={ r.display_name !== r.user ? r.display_name : undefined } /> },
					{ id: 'name', label: __( 'Passkey', 'alastor' ), sortable: true, firstDir: 'asc', priority: 2, render: ( r ) => r.name },
					{ id: 'synced', label: __( 'Kept', 'alastor' ), priority: 4, render: ( r ) => <Tag plain>{ r.synced ? __( 'Synced between devices', 'alastor' ) : __( 'On one device', 'alastor' ) }</Tag> },
					{ id: 'created_at', label: __( 'Added', 'alastor' ), sortable: true, priority: 3, nowrap: true, render: ( r ) => <Time value={ r.created_at } /> },
					{ id: 'last_used_at', label: __( 'Last used', 'alastor' ), sortable: true, priority: 2, nowrap: true, render: ( r ) => ( r.last_used_at ? <Time value={ r.last_used_at } /> : __( 'Not used yet', 'alastor' ) ) },
					{ id: 'remove', label: __( 'Remove', 'alastor' ), hideLabel: true, align: 'end', render: ( r ) => (
						<ConfirmAction path={ `/passkeys/${ r.id }/remove` } label={ __( 'Remove', 'alastor' ) } about={ `${ r.name }, ${ r.user }` } size="sm" danger
							/* translators: 1: name of the passkey, 2: user name. */
							title={ sprintf( __( 'Remove "%1$s" of %2$s?', 'alastor' ), r.name, r.user ) } onDone={ refresh } />
					) },
				] } />
		</div>
	);
}

const PasskeyFacts = ( { d } ) => (
	<Facts
		lead={ sprintf( /* translators: 1: such as "3 users", 2: such as "5 passkeys" */ __( '%1$s with %2$s.', 'alastor' ), sprintf( /* translators: %s: number */ _n( '%s user', '%s users', d.users, 'alastor' ), fmt.number( d.users ) ), sprintf( /* translators: %s: number */ _n( '%s passkey', '%s passkeys', d.keys, 'alastor' ), fmt.number( d.keys ) ) ) }
		more={ d.mine ? sprintf( /* translators: %s: number */ _n( '%s of them is yours.', '%s of them are yours.', d.mine, 'alastor' ), fmt.number( d.mine ) ) : __( 'You have none yourself.', 'alastor' ) }
	/>
);

function PasskeysScreen() {
	const state = useApi( '/passkeys/state' );
	return (
		<Page title={ __( 'Passkeys', 'alastor' ) } intro={ __( 'Sign in with a fingerprint, a face, the PIN of a device or a security key. The password and two-step login keep working, so a lost device locks nobody out.', 'alastor' ) }
			actions={ state.data && state.data.enabled && ! state.data.obstacle && ! state.data.disabled && <Button variant="primary" icon="key" href={ state.data.profile }>{ __( 'Add your passkey', 'alastor' ) }</Button> }>
			<Load state={ state }>
				{ ( d ) => (
					<>
						{ d.disabled && <Notice tone="warning" title={ __( 'ALASTOR is switched off', 'alastor' ) }>{ __( 'ALASTOR_DISABLE is set in wp-config.php, so passkeys do not work now. Users sign in with their password.', 'alastor' ) }</Notice> }
						{ d.obstacle && <Notice tone="warning" title={ __( 'Passkeys cannot work on this site yet', 'alastor' ) }>{ d.obstacle }</Notice> }
						{ d.keys > 0 && <PasskeyFacts d={ d } /> }
						<Keys d={ d } />
						<Section title={ __( 'Settings', 'alastor' ) } description={ sprintf( /* translators: %s: host name. */ __( 'Passkeys are tied to the address %s. If the site moves to another host name, they stop working there and users sign in with their password.', 'alastor' ), d.host ) }>
							<SettingsForm module="passkeys" onSaved={ refresh } fields={ [
								{ id: 'enabled', type: 'switch', label: __( 'Allow signing in with a passkey', 'alastor' ), help: __( 'When this is off, the button on the login page and the part on the profile page disappear. Stored passkeys are kept.', 'alastor' ) },
							] } />
						</Section>
					</>
				) }
			</Load>
		</Page>
	);
}

export default {
	id: 'passkeys', group: 'protection', order: 51, label: __( 'Passkeys', 'alastor' ), icon: 'key', keywords: 'webauthn fingerprint face security key fido', component: PasskeysScreen,
};
